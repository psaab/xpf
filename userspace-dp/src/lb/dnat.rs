//! Sharded stateful DNAT (+ optional SNAT/PAT) reverse-session store for the
//! L4 load balancer (IPv4 and IPv6).
//!
//! Shared across all workers because RSS may steer client->VIP forward packets
//! and backend->client reply packets onto different RX queues/workers.
//! 256 cache-line-aligned shards keep lock contention near zero under load,
//! and atomic `state` / `last_seen_ns` inside each entry allow reverse lookups
//! to run strictly under a shared `RwLock::read()` without upgrading to write.
//!
//! SNAT collision protection: when `snat_source` is configured and two distinct
//! clients hit the same backend + backend port with the same ephemeral source
//! port, deterministic port probing allocates an unused translated source port
//! (PAT) without overwriting or hijacking the existing client's reverse mapping,
//! and restores the original client port on return traffic.
//!
//! HA failover contract: standby redundancy groups drop matched VIP traffic
//! before touching `LbDnatStore`, so standby nodes never pollute reverse state.
//! Active takeover accepts new DNAT sessions immediately; for hitless
//! asymmetric-return L4 failover without reverse state sync, use `dsr-l2` or
//! `dsr-encap` with deterministic Maglev hashing.
//!
//! Session aging follows RFC 5382 REQ-5:
//! - Established TCP (client SYN -> backend reply -> client ACK): 7440s (2h 4m)
//! - UDP, incomplete TCP handshakes, and FIN/RST closing TCP: 120s
//!
//! Expiry sweeping runs incrementally off the RX packet hot path (1 shard per
//! housekeeping tick via `sweep_one_shard`), while lookups enforce expiry
//! inline against `now_ns` so expired entries are never matched even before a
//! sweep pass visits their shard.

#[path = "dnat_fwd.rs"]
mod fwd;
#[path = "dnat_shard.rs"]
mod shard;

pub(crate) use fwd::{
    DnatForwardKeyV4, DnatForwardKeyV6, DnatFwdBucketV4, DnatFwdBucketV6, LB_DNAT_FWD_BUCKETS_V4,
    LB_DNAT_FWD_BUCKETS_V6,
};
pub(crate) use shard::{DnatShardV4, DnatShardV6};
#[cfg(test)]
pub(crate) use shard::LB_DNAT_FULL_SCAN_BACKOFF_NS;

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering};

pub(crate) const LB_DNAT_SHARDS: usize = 256;
/// Hard cap per shard (256 * 4096 = 1,048,576 entries per family) to prevent OOM DoS.
pub(crate) const LB_DNAT_MAX_PER_SHARD: usize = 4096;
/// Forward buckets directly swept per housekeeping tick (even when active_v4/v6 == 0).
const LB_DNAT_FWD_SWEEP_BATCH: usize = 16;
/// Stack-allocated reap buffer capacity for reverse-shard expiry (zero heap allocs).
pub(crate) const LB_DNAT_REAP_STACK_CAP: usize = 64;
/// Short idle timeout for embryonic unreplied `New` entries (#20031).
pub(crate) const LB_DNAT_EMBRYONIC_IDLE_NS: u64 = 30 * 1_000_000_000;
pub(crate) const LB_DNAT_IDLE_NS: u64 = 120 * 1_000_000_000;
/// RFC 5382 REQ-5 established TCP idle timeout (2h 4m).
pub(crate) const LB_DNAT_TCP_ESTABLISHED_IDLE_NS: u64 = 7440 * 1_000_000_000;
/// Maximum deterministic PAT probe attempts when `snat_source` collides on client_port.
const SNAT_PAT_MAX_PROBES: u32 = 16;

/// Zone and interface attribution recorded on a stateful DNAT binding so HA
/// replication deltas (forward, reverse, expiry, and bulk export) carry real
/// non-zero zone/ifindex metadata required by Go `userspaceSessionFromDelta` (#20173).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DnatHaMeta {
    pub(crate) ingress_zone: u32,
    pub(crate) egress_zone: u32,
    pub(crate) ingress_ifindex: i32,
    pub(crate) ingress_vlan_id: u16,
    pub(crate) egress_ifindex: i32,
    pub(crate) tx_ifindex: i32,
}

const PROTO_TCP: u8 = 6;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum LbDnatTcpState {
    New = 0,
    Replied = 1,
    Established = 2,
    /// TCP FIN seen: shortened 120s closing timeout, keeps forward affinity for
    /// 4-way graceful close and half-closed (SHUT_WR) streams while bare SYN
    /// bypasses affinity to select an active backend (#19724).
    Closing = 3,
    /// TCP RST seen: immediately drops forward affinity.
    Reset = 4,
}

impl LbDnatTcpState {
    #[inline(always)]
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Replied,
            2 => Self::Established,
            3 => Self::Closing,
            4 => Self::Reset,
            _ => Self::New,
        }
    }
}

#[inline(always)]
fn idle_limit_for(proto: u8, state: LbDnatTcpState) -> u64 {
    if proto == PROTO_TCP && state == LbDnatTcpState::Established {
        LB_DNAT_TCP_ESTABLISHED_IDLE_NS
    } else if state == LbDnatTcpState::New {
        LB_DNAT_EMBRYONIC_IDLE_NS
    } else {
        LB_DNAT_IDLE_NS
    }
}

/// Monotonic relaxed timestamp touch: concurrent worker skew can never move
/// `last_seen_ns` backwards within an entry incarnation (#19856).
#[inline(always)]
fn touch_last_seen_monotonic(last_seen_ns: &AtomicU64, now_ns: u64) {
    if last_seen_ns.load(Ordering::Relaxed) < now_ns {
        last_seen_ns.fetch_max(now_ns, Ordering::Relaxed);
    }
}

/// Retry-safe monotone promotion to `Closing` while keeping `Reset` terminal
/// (#19857). A concurrent `Replied -> Established` ACK promotion between FIN's
/// load and CAS causes a retry that promotes `Established -> Closing`.
#[inline(always)]
fn promote_tcp_state_to_closing(state: &AtomicU8) {
    promote_tcp_state_to_closing_with_hook(state, || {});
}

#[inline(always)]
fn promote_tcp_state_to_closing_with_hook<F: FnMut()>(state: &AtomicU8, mut after_load: F) {
    let mut cur = state.load(Ordering::Relaxed);
    while cur < LbDnatTcpState::Closing as u8 {
        after_load();
        match state.compare_exchange_weak(
            cur,
            LbDnatTcpState::Closing as u8,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return,
            Err(observed) => cur = observed,
        }
    }
}

#[inline(always)]
fn advance_tcp_state_forward(state: &AtomicU8, tcp_flags: u8) {
    if (tcp_flags & TCP_FLAG_RST) != 0 {
        state.fetch_max(LbDnatTcpState::Reset as u8, Ordering::Relaxed);
    } else if (tcp_flags & TCP_FLAG_FIN) != 0 {
        promote_tcp_state_to_closing(state);
    } else if (tcp_flags & TCP_FLAG_ACK) != 0 {
        let _ = state.compare_exchange(
            LbDnatTcpState::Replied as u8,
            LbDnatTcpState::Established as u8,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
}

#[inline(always)]
fn advance_tcp_state_reverse(state: &AtomicU8, tcp_flags: u8) {
    if (tcp_flags & TCP_FLAG_RST) != 0 {
        state.fetch_max(LbDnatTcpState::Reset as u8, Ordering::Relaxed);
    } else if (tcp_flags & TCP_FLAG_FIN) != 0 {
        promote_tcp_state_to_closing(state);
    } else {
        let _ = state.compare_exchange(
            LbDnatTcpState::New as u8,
            LbDnatTcpState::Replied as u8,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
}

#[inline(always)]
fn pat_candidate_port(orig_port: u16, client_salt: u32, step: u32) -> u16 {
    if step == 0 {
        return orig_port;
    }
    let mixed = (orig_port as u32).wrapping_add(step.wrapping_mul(7919))
        ^ client_salt.wrapping_mul(0x9e37_79b9);
    1024 + (mixed % 64512) as u16
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct DnatReverseKeyV4 {
    pub(crate) routing_domain: u32,
    pub(crate) proto: u8,
    pub(crate) backend_ip: u32,
    pub(crate) client_ip: u32,
    pub(crate) backend_port: u16,
    pub(crate) client_port: u16,
}

impl DnatReverseKeyV4 {
    #[inline(always)]
    pub(crate) fn shard_idx(&self) -> usize {
        let mut h = self.backend_ip ^ self.client_ip.rotate_left(13);
        h ^= ((self.backend_port as u32) << 16) | (self.client_port as u32);
        h ^= self.routing_domain.wrapping_mul(0x27d4_eb2d);
        h ^= (self.proto as u32).wrapping_mul(0x9e37_79b9);
        h ^= h >> 16;
        h = h.wrapping_mul(0x85eb_ca6b);
        h ^= h >> 13;
        (h as usize) & (LB_DNAT_SHARDS - 1)
    }
}

pub(crate) struct DnatReverseEntryV4 {
    pub(crate) vip_ip: Ipv4Addr,
    /// Original VIP destination port to restore as source port on return
    /// (0 = port was not remapped).
    pub(crate) vip_port: u16,
    /// Original client source IP to restore as destination IP on return when
    /// SNAT was applied (`None` = no SNAT).
    pub(crate) orig_client_ip: Option<Ipv4Addr>,
    /// Original client source port to restore as destination port on return
    /// when SNAT PAT disambiguated a port collision (0 = unchanged).
    pub(crate) orig_client_port: u16,
    pub(crate) redundancy_group: i32,
    pub(crate) ha_meta: DnatHaMeta,
    pub(crate) generation: u64,
    pub(crate) state: AtomicU8,
    pub(crate) last_seen_ns: AtomicU64,
}

impl DnatReverseEntryV4 {
    #[inline(always)]
    pub(crate) fn tcp_state(&self) -> LbDnatTcpState {
        LbDnatTcpState::from_u8(self.state.load(Ordering::Relaxed))
    }

    #[inline(always)]
    pub(crate) fn is_expired(&self, proto: u8, now_ns: u64) -> bool {
        let state = self.tcp_state();
        let last = self.last_seen_ns.load(Ordering::Relaxed);
        now_ns.saturating_sub(last) > idle_limit_for(proto, state)
    }

    #[inline(always)]
    pub(crate) fn is_reset(&self) -> bool {
        self.tcp_state() == LbDnatTcpState::Reset
    }

    #[inline(always)]
    pub(crate) fn forward_key(&self, rkey: &DnatReverseKeyV4) -> DnatForwardKeyV4 {
        DnatForwardKeyV4 {
            routing_domain: rkey.routing_domain,
            proto: rkey.proto,
            client_ip: self.orig_client_ip.map(u32::from).unwrap_or(rkey.client_ip),
            vip_ip: u32::from(self.vip_ip),
            client_port: if self.orig_client_port != 0 {
                self.orig_client_port
            } else {
                rkey.client_port
            },
            vip_port: if self.vip_port != 0 {
                self.vip_port
            } else {
                rkey.backend_port
            },
        }
    }

    #[inline(always)]
    fn advance_forward(&self, proto: u8, tcp_flags: u8, now_ns: u64) {
        if proto == PROTO_TCP {
            advance_tcp_state_forward(&self.state, tcp_flags);
        }
        touch_last_seen_monotonic(&self.last_seen_ns, now_ns);
    }

    #[inline(always)]
    pub(crate) fn advance_reverse(&self, proto: u8, tcp_flags: u8, now_ns: u64) {
        if proto == PROTO_TCP {
            advance_tcp_state_reverse(&self.state, tcp_flags);
        } else {
            // Promote replied UDP sessions out of embryonic `New` so full-shard
            // embryonic shedding (#20031) protects live replied UDP flows.
            let _ = self.state.compare_exchange(
                LbDnatTcpState::New as u8,
                LbDnatTcpState::Replied as u8,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        touch_last_seen_monotonic(&self.last_seen_ns, now_ns);
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct DnatReverseKeyV6 {
    pub(crate) routing_domain: u32,
    pub(crate) proto: u8,
    pub(crate) backend_ip: [u8; 16],
    pub(crate) client_ip: [u8; 16],
    pub(crate) backend_port: u16,
    pub(crate) client_port: u16,
}

impl DnatReverseKeyV6 {
    #[inline(always)]
    pub(crate) fn shard_idx(&self) -> usize {
        let b0 = u32::from_be_bytes([
            self.backend_ip[12],
            self.backend_ip[13],
            self.backend_ip[14],
            self.backend_ip[15],
        ]);
        let c0 = u32::from_be_bytes([
            self.client_ip[12],
            self.client_ip[13],
            self.client_ip[14],
            self.client_ip[15],
        ]);
        let mut h = b0 ^ c0.rotate_left(13);
        h ^= ((self.backend_port as u32) << 16) | (self.client_port as u32);
        h ^= self.routing_domain.wrapping_mul(0x27d4_eb2d);
        h ^= (self.proto as u32).wrapping_mul(0x9e37_79b9);
        h ^= h >> 16;
        h = h.wrapping_mul(0x85eb_ca6b);
        h ^= h >> 13;
        (h as usize) & (LB_DNAT_SHARDS - 1)
    }
}

pub(crate) struct DnatReverseEntryV6 {
    pub(crate) vip_ip: Ipv6Addr,
    pub(crate) vip_port: u16,
    pub(crate) orig_client_ip: Option<Ipv6Addr>,
    pub(crate) orig_client_port: u16,
    pub(crate) redundancy_group: i32,
    pub(crate) ha_meta: DnatHaMeta,
    pub(crate) generation: u64,
    pub(crate) state: AtomicU8,
    pub(crate) last_seen_ns: AtomicU64,
}

impl DnatReverseEntryV6 {
    #[inline(always)]
    pub(crate) fn tcp_state(&self) -> LbDnatTcpState {
        LbDnatTcpState::from_u8(self.state.load(Ordering::Relaxed))
    }

    #[inline(always)]
    pub(crate) fn is_expired(&self, proto: u8, now_ns: u64) -> bool {
        let state = self.tcp_state();
        let last = self.last_seen_ns.load(Ordering::Relaxed);
        now_ns.saturating_sub(last) > idle_limit_for(proto, state)
    }

    #[inline(always)]
    pub(crate) fn is_reset(&self) -> bool {
        self.tcp_state() == LbDnatTcpState::Reset
    }

    #[inline(always)]
    pub(crate) fn forward_key(&self, rkey: &DnatReverseKeyV6) -> DnatForwardKeyV6 {
        DnatForwardKeyV6 {
            routing_domain: rkey.routing_domain,
            proto: rkey.proto,
            client_ip: self
                .orig_client_ip
                .map(|ip| ip.octets())
                .unwrap_or(rkey.client_ip),
            vip_ip: self.vip_ip.octets(),
            client_port: if self.orig_client_port != 0 {
                self.orig_client_port
            } else {
                rkey.client_port
            },
            vip_port: if self.vip_port != 0 {
                self.vip_port
            } else {
                rkey.backend_port
            },
        }
    }

    #[inline(always)]
    fn advance_forward(&self, proto: u8, tcp_flags: u8, now_ns: u64) {
        if proto == PROTO_TCP {
            advance_tcp_state_forward(&self.state, tcp_flags);
        }
        touch_last_seen_monotonic(&self.last_seen_ns, now_ns);
    }

    #[inline(always)]
    pub(crate) fn advance_reverse(&self, proto: u8, tcp_flags: u8, now_ns: u64) {
        if proto == PROTO_TCP {
            advance_tcp_state_reverse(&self.state, tcp_flags);
        } else {
            let _ = self.state.compare_exchange(
                LbDnatTcpState::New as u8,
                LbDnatTcpState::Replied as u8,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        touch_last_seen_monotonic(&self.last_seen_ns, now_ns);
    }
}

/// Outcome of recording a forward DNAT (+ optional SNAT/PAT) session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnatForwardRecord {
    pub(crate) is_new: bool,
    /// Non-`None` when SNAT PAT remapped the client's source port to avoid collision.
    pub(crate) translated_sport: Option<u16>,
    /// Monotonic generation of this DNAT binding (used as HA sync session_id, #20173).
    pub(crate) generation: u64,
    /// State observed after advancing forward flags (used to emit bounded HA updates, #20173).
    pub(crate) prev_state: LbDnatTcpState,
    pub(crate) state: LbDnatTcpState,
}

/// Generation-bound receipt returned by `peek_reverse_v4` and consumed by
/// `advance_reverse_v4` so a delayed reverse completion never mutates a
/// replacement incarnation installed under the same reverse key (#19858).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnatReverseReceiptV4 {
    pub(super) key: DnatReverseKeyV4,
    pub(super) generation: u64,
}

/// Generation-bound receipt returned by `peek_reverse_v6` and consumed by
/// `advance_reverse_v6` (#19858).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnatReverseReceiptV6 {
    pub(super) key: DnatReverseKeyV6,
    pub(super) generation: u64,
}

/// Return-path translation result for IPv4 DNAT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnatReverseMatchV4 {
    pub(crate) vip_ip: Ipv4Addr,
    pub(crate) vip_port: u16,
    pub(crate) orig_client_ip: Option<Ipv4Addr>,
    /// Original client port to restore on destination port (`None` = unchanged).
    pub(crate) orig_client_port: Option<u16>,
    pub(crate) redundancy_group: i32,
    pub(crate) receipt: DnatReverseReceiptV4,
}

/// Return-path translation result for IPv6 DNAT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DnatReverseMatchV6 {
    pub(crate) vip_ip: Ipv6Addr,
    pub(crate) vip_port: u16,
    pub(crate) orig_client_ip: Option<Ipv6Addr>,
    pub(crate) orig_client_port: Option<u16>,
    pub(crate) redundancy_group: i32,
    pub(crate) receipt: DnatReverseReceiptV6,
}

#[repr(align(64))]
struct SweepCursor(AtomicUsize);

pub(crate) struct LbDnatStore {
    pub(super) shards_v4: Box<[DnatShardV4; LB_DNAT_SHARDS]>,
    pub(super) shards_v6: Box<[DnatShardV6; LB_DNAT_SHARDS]>,
    pub(super) fwd_v4: OnceLock<Box<[DnatFwdBucketV4; LB_DNAT_FWD_BUCKETS_V4]>>,
    pub(super) fwd_v6: OnceLock<Box<[DnatFwdBucketV6; LB_DNAT_FWD_BUCKETS_V6]>>,
    pub(super) active_v4: AtomicU64,
    pub(super) active_v6: AtomicU64,
    pub(super) next_gen: AtomicU64,
    pub(super) saturation_drops: AtomicU64,
    pub(super) embryonic_evictions: AtomicU64,
    pub(super) full_shard_scans: AtomicU64,
    sweep_cursor: SweepCursor,
}

impl Default for LbDnatStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LbDnatStore {
    pub(crate) fn new() -> Self {
        let mut v4 = Vec::with_capacity(LB_DNAT_SHARDS);
        let mut v6 = Vec::with_capacity(LB_DNAT_SHARDS);
        for _ in 0..LB_DNAT_SHARDS {
            v4.push(DnatShardV4::new());
            v6.push(DnatShardV6::new());
        }
        Self {
            shards_v4: v4
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!("exact LB_DNAT_SHARDS")),
            shards_v6: v6
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!("exact LB_DNAT_SHARDS")),
            fwd_v4: OnceLock::new(),
            fwd_v6: OnceLock::new(),
            active_v4: AtomicU64::new(0),
            active_v6: AtomicU64::new(0),
            next_gen: AtomicU64::new(1),
            saturation_drops: AtomicU64::new(0),
            embryonic_evictions: AtomicU64::new(0),
            full_shard_scans: AtomicU64::new(0),
            sweep_cursor: SweepCursor(AtomicUsize::new(0)),
        }
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn saturation_drops(&self) -> u64 {
        self.saturation_drops.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn embryonic_evictions(&self) -> u64 {
        self.embryonic_evictions.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn full_shard_scans(&self) -> u64 {
        self.full_shard_scans.load(Ordering::Relaxed)
    }

    #[inline(always)]
    pub(crate) fn has_active_v4(&self) -> bool {
        self.active_v4.load(Ordering::Relaxed) > 0
    }

    #[inline(always)]
    pub(crate) fn has_active_v6(&self) -> bool {
        self.active_v6.load(Ordering::Relaxed) > 0
    }

    #[inline(always)]
    fn fwd_table_v4(&self) -> &[DnatFwdBucketV4; LB_DNAT_FWD_BUCKETS_V4] {
        self.fwd_v4.get_or_init(DnatFwdBucketV4::alloc_table)
    }

    #[inline(always)]
    fn fwd_table_v6(&self) -> &[DnatFwdBucketV6; LB_DNAT_FWD_BUCKETS_V6] {
        self.fwd_v6.get_or_init(DnatFwdBucketV6::alloc_table)
    }

    /// Lock-free forward-bucket lookup + single shared reverse-shard read of a
    /// live (non-expired, non-reset) DNAT session's backend IP (#19724).
    /// Zero heap allocations; verifies monotonic `generation` to defeat stale-SYN races.
    #[inline]
    pub(crate) fn lookup_forward_binding_v4(
        &self,
        fwd_key: DnatForwardKeyV4,
        now_ns: u64,
    ) -> Option<(DnatReverseKeyV4, i32)> {
        if !self.has_active_v4() {
            return None;
        }
        let table = self.fwd_v4.get()?;
        let (rkey, fwd_gen) = table[fwd_key.bucket_idx()].read_match(fwd_key)?;
        let shard = &self.shards_v4[rkey.shard_idx()];
        let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
        let entry = r.map.get(&rkey)?;
        if entry.generation != fwd_gen
            || entry.is_expired(rkey.proto, now_ns)
            || entry.is_reset()
            || entry.forward_key(&rkey) != fwd_key
        {
            return None;
        }
        Some((rkey, entry.redundancy_group))
    }

    #[inline]
    pub(crate) fn lookup_forward_backend_v4(
        &self,
        fwd_key: DnatForwardKeyV4,
        now_ns: u64,
    ) -> Option<Ipv4Addr> {
        self.lookup_forward_binding_v4(fwd_key, now_ns)
            .map(|(rkey, _)| Ipv4Addr::from(rkey.backend_ip))
    }

    /// Lock-free forward-bucket lookup + single shared reverse-shard read of a
    /// live (non-expired, non-reset) IPv6 DNAT session's binding (#19724, #20032).
    #[inline]
    pub(crate) fn lookup_forward_binding_v6(
        &self,
        fwd_key: DnatForwardKeyV6,
        now_ns: u64,
    ) -> Option<(DnatReverseKeyV6, i32)> {
        if !self.has_active_v6() {
            return None;
        }
        let table = self.fwd_v6.get()?;
        let (rkey, fwd_gen) = table[fwd_key.bucket_idx()].read_match(fwd_key)?;
        let shard = &self.shards_v6[rkey.shard_idx()];
        let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
        let entry = r.map.get(&rkey)?;
        if entry.generation != fwd_gen
            || entry.is_expired(rkey.proto, now_ns)
            || entry.is_reset()
            || entry.forward_key(&rkey) != fwd_key
        {
            return None;
        }
        Some((rkey, entry.redundancy_group))
    }

    /// Lock-free forward-bucket lookup + single shared reverse-shard read of a
    /// live (non-expired, non-reset) IPv6 DNAT session's backend IP (#19724).
    #[inline]
    pub(crate) fn lookup_forward_backend_v6(
        &self,
        fwd_key: DnatForwardKeyV6,
        now_ns: u64,
    ) -> Option<Ipv6Addr> {
        self.lookup_forward_binding_v6(fwd_key, now_ns)
            .map(|(rkey, _)| Ipv6Addr::from(rkey.backend_ip))
    }

    #[inline]
    pub(super) fn insert_forward_v4(
        &self,
        fwd_key: DnatForwardKeyV4,
        rkey: DnatReverseKeyV4,
        generation: u64,
    ) {
        self.fwd_table_v4()[fwd_key.bucket_idx()].insert(fwd_key, rkey, generation);
    }

    #[inline]
    pub(super) fn remove_forward_if_matches_v4(
        &self,
        fwd_key: DnatForwardKeyV4,
        expected_rkey: DnatReverseKeyV4,
        expected_gen: u64,
    ) {
        if let Some(table) = self.fwd_v4.get() {
            table[fwd_key.bucket_idx()].remove_if_matches(fwd_key, expected_rkey, expected_gen);
        }
    }

    #[inline]
    pub(super) fn insert_forward_v6(
        &self,
        fwd_key: DnatForwardKeyV6,
        rkey: DnatReverseKeyV6,
        generation: u64,
    ) {
        self.fwd_table_v6()[fwd_key.bucket_idx()].insert(fwd_key, rkey, generation);
    }

    #[inline]
    pub(super) fn remove_forward_if_matches_v6(
        &self,
        fwd_key: DnatForwardKeyV6,
        expected_rkey: DnatReverseKeyV6,
        expected_gen: u64,
    ) {
        if let Some(table) = self.fwd_v6.get() {
            table[fwd_key.bucket_idx()].remove_if_matches(fwd_key, expected_rkey, expected_gen);
        }
    }

    /// Record or refresh a forward client->VIP->backend DNAT session (IPv4).
    /// Returns `None` if all probe slots collided or the target shard is at capacity.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_forward_v4(
        &self,
        base_key: DnatReverseKeyV4,
        vip_ip: Ipv4Addr,
        vip_port: u16,
        orig_client_ip: Option<Ipv4Addr>,
        redundancy_group: i32,
        tcp_flags: u8,
        now_ns: u64,
    ) -> Option<DnatForwardRecord> {
        self.record_forward_v4_with_meta(
            base_key,
            vip_ip,
            vip_port,
            orig_client_ip,
            redundancy_group,
            DnatHaMeta::default(),
            tcp_flags,
            now_ns,
        )
    }

    /// Record or refresh a forward IPv4 DNAT session with HA zone/ifindex metadata (#20173).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_forward_v4_with_meta(
        &self,
        base_key: DnatReverseKeyV4,
        vip_ip: Ipv4Addr,
        vip_port: u16,
        orig_client_ip: Option<Ipv4Addr>,
        redundancy_group: i32,
        ha_meta: DnatHaMeta,
        tcp_flags: u8,
        now_ns: u64,
    ) -> Option<DnatForwardRecord> {
        let bare_syn = base_key.proto == PROTO_TCP
            && (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN;
        let orig_sport = base_key.client_port;
        let max_probes = if orig_client_ip.is_some() {
            SNAT_PAT_MAX_PROBES
        } else {
            1
        };
        let client_salt = orig_client_ip.map(u32::from).unwrap_or(0);

        // Read-only lookup pass first for non-SYN packets: scan the full probe
        // chain before allocating/reclaiming any slot so an earlier client's
        // expiry at step 0 never causes a live session at step >= 1 to flip
        // translated source ports mid-connection.
        if !bare_syn {
            for step in 0..max_probes {
                let cand_port = pat_candidate_port(orig_sport, client_salt, step);
                let mut key = base_key;
                key.client_port = cand_port;
                let translated_sport = (cand_port != orig_sport).then_some(cand_port);
                let stored_orig_port = if cand_port != orig_sport {
                    orig_sport
                } else {
                    0
                };
                let shard = &self.shards_v4[key.shard_idx()];
                let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
                if let Some(existing) = r.map.get(&key) {
                    if !existing.is_expired(key.proto, now_ns)
                        && existing.vip_ip == vip_ip
                        && existing.vip_port == vip_port
                        && existing.orig_client_ip == orig_client_ip
                        && existing.orig_client_port == stored_orig_port
                        && existing.redundancy_group == redundancy_group
                    {
                        let prev_state = existing.tcp_state();
                        existing.advance_forward(key.proto, tcp_flags, now_ns);
                        let state = existing.tcp_state();
                        return Some(DnatForwardRecord {
                            is_new: false,
                            translated_sport,
                            generation: existing.generation,
                            prev_state,
                            state,
                        });
                    }
                }
            }
        }

        for step in 0..max_probes {
            let cand_port = pat_candidate_port(orig_sport, client_salt, step);
            let mut key = base_key;
            key.client_port = cand_port;
            let translated_sport = (cand_port != orig_sport).then_some(cand_port);
            let stored_orig_port = if cand_port != orig_sport {
                orig_sport
            } else {
                0
            };
            let shard = &self.shards_v4[key.shard_idx()];

            // Write path: insert, refresh same-client SYN, or reclaim expired slot.
            // Stack-allocated reap buffer ensures 0 heap allocations on overwrite/capacity reap.
            let mut expired_fwds = [(
                DnatForwardKeyV4::default(),
                DnatReverseKeyV4::default(),
                0u64,
            ); LB_DNAT_REAP_STACK_CAP];
            let mut expired_len = 0usize;
            let inserted_fwd: DnatForwardKeyV4;
            let entry_gen: u64;
            let entry_state: LbDnatTcpState;
            {
                let mut guard = shard.inner.write().unwrap_or_else(|e| e.into_inner());
                if let Some(existing) = guard.map.get(&key) {
                    let expired = existing.is_expired(key.proto, now_ns);
                    let same_owner = existing.vip_ip == vip_ip
                        && existing.vip_port == vip_port
                        && existing.orig_client_ip == orig_client_ip
                        && existing.orig_client_port == stored_orig_port
                        && existing.redundancy_group == redundancy_group;
                    if !expired && !same_owner {
                        // Never hijack an active session belonging to another client.
                        continue;
                    }
                    if !expired && !bare_syn && same_owner {
                        let prev_state = existing.tcp_state();
                        existing.advance_forward(key.proto, tcp_flags, now_ns);
                        let state = existing.tcp_state();
                        return Some(DnatForwardRecord {
                            is_new: false,
                            translated_sport,
                            generation: existing.generation,
                            prev_state,
                            state,
                        });
                    }
                    if expired && !same_owner && expired_len < LB_DNAT_REAP_STACK_CAP {
                        expired_fwds[expired_len] =
                            (existing.forward_key(&key), key, existing.generation);
                        expired_len += 1;
                    }
                    let already_embryonic =
                        !expired && same_owner && existing.tcp_state() == LbDnatTcpState::New;
                    // Replace same-owner bare-SYN or expired slot (shard len unchanged).
                    entry_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                    let new_entry = DnatReverseEntryV4 {
                        vip_ip,
                        vip_port,
                        orig_client_ip,
                        orig_client_port: stored_orig_port,
                        redundancy_group,
                        ha_meta,
                        generation: entry_gen,
                        state: AtomicU8::new(LbDnatTcpState::New as u8),
                        last_seen_ns: AtomicU64::new(now_ns),
                    };
                    new_entry.advance_forward(key.proto, tcp_flags, now_ns);
                    entry_state = new_entry.tcp_state();
                    inserted_fwd = new_entry.forward_key(&key);
                    guard.map.insert(key, new_entry);
                    // #20031: Do not re-push/pop `new_fifo` when bare-SYN retransmits
                    // an already-embryonic key (key is already tracked in `new_fifo`).
                    if entry_state == LbDnatTcpState::New && !already_embryonic {
                        guard.push_embryonic(key);
                    }
                } else {
                    if guard.map.len() >= LB_DNAT_MAX_PER_SHARD
                        && !guard.try_make_room(
                            now_ns,
                            &self.active_v4,
                            &self.embryonic_evictions,
                            &self.full_shard_scans,
                            &mut expired_fwds,
                            &mut expired_len,
                        )
                    {
                        drop(guard);
                        for &(old_fwd, old_rkey, old_gen) in &expired_fwds[..expired_len] {
                            self.remove_forward_if_matches_v4(old_fwd, old_rkey, old_gen);
                        }
                        self.saturation_drops.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }

                    entry_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                    let new_entry = DnatReverseEntryV4 {
                        vip_ip,
                        vip_port,
                        orig_client_ip,
                        orig_client_port: stored_orig_port,
                        redundancy_group,
                        ha_meta,
                        generation: entry_gen,
                        state: AtomicU8::new(LbDnatTcpState::New as u8),
                        last_seen_ns: AtomicU64::new(now_ns),
                    };
                    new_entry.advance_forward(key.proto, tcp_flags, now_ns);
                    entry_state = new_entry.tcp_state();
                    inserted_fwd = new_entry.forward_key(&key);
                    guard.map.insert(key, new_entry);
                    if entry_state == LbDnatTcpState::New {
                        guard.push_embryonic(key);
                    }
                    self.active_v4.fetch_add(1, Ordering::Relaxed);
                }
            }
            for &(old_fwd, old_rkey, old_gen) in &expired_fwds[..expired_len] {
                self.remove_forward_if_matches_v4(old_fwd, old_rkey, old_gen);
            }
            self.insert_forward_v4(inserted_fwd, key, entry_gen);
            return Some(DnatForwardRecord {
                is_new: true,
                translated_sport,
                generation: entry_gen,
                prev_state: LbDnatTcpState::New,
                state: entry_state,
            });
        }
        self.saturation_drops.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Pure read-only peek of a reverse backend->client DNAT session (IPv4).
    /// Does NOT mutate TCP state or `last_seen_ns`; callers must invoke
    /// `advance_reverse_v4` only after ACL, HA, and rewrite validation pass.
    pub(crate) fn peek_reverse_v4(
        &self,
        key: DnatReverseKeyV4,
        now_ns: u64,
    ) -> Option<DnatReverseMatchV4> {
        let shard = &self.shards_v4[key.shard_idx()];
        let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
        let entry = r.map.get(&key)?;
        if entry.is_expired(key.proto, now_ns) {
            return None;
        }
        Some(DnatReverseMatchV4 {
            vip_ip: entry.vip_ip,
            vip_port: entry.vip_port,
            orig_client_ip: entry.orig_client_ip,
            orig_client_port: (entry.orig_client_port != 0).then_some(entry.orig_client_port),
            redundancy_group: entry.redundancy_group,
            receipt: DnatReverseReceiptV4 {
                key,
                generation: entry.generation,
            },
        })
    }

    /// Advance TCP state and refresh `last_seen_ns` for a reverse IPv4 DNAT session
    /// under a shared `RwLock::read()` lock only if the peeked generation still
    /// matches the live entry (#19858).
    #[cfg(test)]
    pub(crate) fn advance_reverse_v4(
        &self,
        receipt: DnatReverseReceiptV4,
        tcp_flags: u8,
        now_ns: u64,
    ) -> bool {
        let shard = &self.shards_v4[receipt.key.shard_idx()];
        let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = r.map.get(&receipt.key)
            && entry.generation == receipt.generation
            && !entry.is_expired(receipt.key.proto, now_ns)
        {
            entry.advance_reverse(receipt.key.proto, tcp_flags, now_ns);
            return true;
        }
        false
    }

    /// Lookup and refresh a reverse backend->client DNAT session (IPv4).
    /// Runs strictly under a shared `RwLock::read()` lock (no read->write upgrade).
    #[cfg(test)]
    pub(crate) fn lookup_reverse_v4(
        &self,
        key: DnatReverseKeyV4,
        tcp_flags: u8,
        now_ns: u64,
    ) -> Option<DnatReverseMatchV4> {
        let shard = &self.shards_v4[key.shard_idx()];
        let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
        let entry = r.map.get(&key)?;
        if entry.is_expired(key.proto, now_ns) {
            return None;
        }
        entry.advance_reverse(key.proto, tcp_flags, now_ns);
        Some(DnatReverseMatchV4 {
            vip_ip: entry.vip_ip,
            vip_port: entry.vip_port,
            orig_client_ip: entry.orig_client_ip,
            orig_client_port: (entry.orig_client_port != 0).then_some(entry.orig_client_port),
            redundancy_group: entry.redundancy_group,
            receipt: DnatReverseReceiptV4 {
                key,
                generation: entry.generation,
            },
        })
    }

    /// Record or refresh a forward client->VIP->backend DNAT session (IPv6).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_forward_v6(
        &self,
        base_key: DnatReverseKeyV6,
        vip_ip: Ipv6Addr,
        vip_port: u16,
        orig_client_ip: Option<Ipv6Addr>,
        redundancy_group: i32,
        tcp_flags: u8,
        now_ns: u64,
    ) -> Option<DnatForwardRecord> {
        self.record_forward_v6_with_meta(
            base_key,
            vip_ip,
            vip_port,
            orig_client_ip,
            redundancy_group,
            DnatHaMeta::default(),
            tcp_flags,
            now_ns,
        )
    }

    /// Record or refresh a forward IPv6 DNAT session with HA zone/ifindex metadata (#20173).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_forward_v6_with_meta(
        &self,
        base_key: DnatReverseKeyV6,
        vip_ip: Ipv6Addr,
        vip_port: u16,
        orig_client_ip: Option<Ipv6Addr>,
        redundancy_group: i32,
        ha_meta: DnatHaMeta,
        tcp_flags: u8,
        now_ns: u64,
    ) -> Option<DnatForwardRecord> {
        let bare_syn = base_key.proto == PROTO_TCP
            && (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN;
        let orig_sport = base_key.client_port;
        let max_probes = if orig_client_ip.is_some() {
            SNAT_PAT_MAX_PROBES
        } else {
            1
        };
        let client_salt = orig_client_ip
            .map(|ip| {
                let o = ip.octets();
                u32::from_be_bytes([o[12], o[13], o[14], o[15]])
                    ^ u32::from_be_bytes([o[8], o[9], o[10], o[11]]).rotate_left(7)
            })
            .unwrap_or(0);

        if !bare_syn {
            for step in 0..max_probes {
                let cand_port = pat_candidate_port(orig_sport, client_salt, step);
                let mut key = base_key;
                key.client_port = cand_port;
                let translated_sport = (cand_port != orig_sport).then_some(cand_port);
                let stored_orig_port = if cand_port != orig_sport {
                    orig_sport
                } else {
                    0
                };
                let shard = &self.shards_v6[key.shard_idx()];
                let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
                if let Some(existing) = r.map.get(&key) {
                    if !existing.is_expired(key.proto, now_ns)
                        && existing.vip_ip == vip_ip
                        && existing.vip_port == vip_port
                        && existing.orig_client_ip == orig_client_ip
                        && existing.orig_client_port == stored_orig_port
                        && existing.redundancy_group == redundancy_group
                    {
                        let prev_state = existing.tcp_state();
                        existing.advance_forward(key.proto, tcp_flags, now_ns);
                        let state = existing.tcp_state();
                        return Some(DnatForwardRecord {
                            is_new: false,
                            translated_sport,
                            generation: existing.generation,
                            prev_state,
                            state,
                        });
                    }
                }
            }
        }

        for step in 0..max_probes {
            let cand_port = pat_candidate_port(orig_sport, client_salt, step);
            let mut key = base_key;
            key.client_port = cand_port;
            let translated_sport = (cand_port != orig_sport).then_some(cand_port);
            let stored_orig_port = if cand_port != orig_sport {
                orig_sport
            } else {
                0
            };
            let shard = &self.shards_v6[key.shard_idx()];

            let mut expired_fwds = [(
                DnatForwardKeyV6::default(),
                DnatReverseKeyV6::default(),
                0u64,
            ); LB_DNAT_REAP_STACK_CAP];
            let mut expired_len = 0usize;
            let inserted_fwd: DnatForwardKeyV6;
            let entry_gen: u64;
            let entry_state: LbDnatTcpState;
            {
                let mut guard = shard.inner.write().unwrap_or_else(|e| e.into_inner());
                if let Some(existing) = guard.map.get(&key) {
                    let expired = existing.is_expired(key.proto, now_ns);
                    let same_owner = existing.vip_ip == vip_ip
                        && existing.vip_port == vip_port
                        && existing.orig_client_ip == orig_client_ip
                        && existing.orig_client_port == stored_orig_port
                        && existing.redundancy_group == redundancy_group;
                    if !expired && !same_owner {
                        continue;
                    }
                    if !expired && !bare_syn && same_owner {
                        let prev_state = existing.tcp_state();
                        existing.advance_forward(key.proto, tcp_flags, now_ns);
                        let state = existing.tcp_state();
                        return Some(DnatForwardRecord {
                            is_new: false,
                            translated_sport,
                            generation: existing.generation,
                            prev_state,
                            state,
                        });
                    }
                    if expired && !same_owner && expired_len < LB_DNAT_REAP_STACK_CAP {
                        expired_fwds[expired_len] =
                            (existing.forward_key(&key), key, existing.generation);
                        expired_len += 1;
                    }
                    let already_embryonic =
                        !expired && same_owner && existing.tcp_state() == LbDnatTcpState::New;
                    entry_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                    let new_entry = DnatReverseEntryV6 {
                        vip_ip,
                        vip_port,
                        orig_client_ip,
                        orig_client_port: stored_orig_port,
                        redundancy_group,
                        ha_meta,
                        generation: entry_gen,
                        state: AtomicU8::new(LbDnatTcpState::New as u8),
                        last_seen_ns: AtomicU64::new(now_ns),
                    };
                    new_entry.advance_forward(key.proto, tcp_flags, now_ns);
                    entry_state = new_entry.tcp_state();
                    inserted_fwd = new_entry.forward_key(&key);
                    guard.map.insert(key, new_entry);
                    if entry_state == LbDnatTcpState::New && !already_embryonic {
                        guard.push_embryonic(key);
                    }
                } else {
                    if guard.map.len() >= LB_DNAT_MAX_PER_SHARD
                        && !guard.try_make_room(
                            now_ns,
                            &self.active_v6,
                            &self.embryonic_evictions,
                            &self.full_shard_scans,
                            &mut expired_fwds,
                            &mut expired_len,
                        )
                    {
                        drop(guard);
                        for &(old_fwd, old_rkey, old_gen) in &expired_fwds[..expired_len] {
                            self.remove_forward_if_matches_v6(old_fwd, old_rkey, old_gen);
                        }
                        self.saturation_drops.fetch_add(1, Ordering::Relaxed);
                        return None;
                    }

                    entry_gen = self.next_gen.fetch_add(1, Ordering::Relaxed);
                    let new_entry = DnatReverseEntryV6 {
                        vip_ip,
                        vip_port,
                        orig_client_ip,
                        orig_client_port: stored_orig_port,
                        redundancy_group,
                        ha_meta,
                        generation: entry_gen,
                        state: AtomicU8::new(LbDnatTcpState::New as u8),
                        last_seen_ns: AtomicU64::new(now_ns),
                    };
                    new_entry.advance_forward(key.proto, tcp_flags, now_ns);
                    entry_state = new_entry.tcp_state();
                    inserted_fwd = new_entry.forward_key(&key);
                    guard.map.insert(key, new_entry);
                    if entry_state == LbDnatTcpState::New {
                        guard.push_embryonic(key);
                    }
                    self.active_v6.fetch_add(1, Ordering::Relaxed);
                }
            }
            for &(old_fwd, old_rkey, old_gen) in &expired_fwds[..expired_len] {
                self.remove_forward_if_matches_v6(old_fwd, old_rkey, old_gen);
            }
            self.insert_forward_v6(inserted_fwd, key, entry_gen);
            return Some(DnatForwardRecord {
                is_new: true,
                translated_sport,
                generation: entry_gen,
                prev_state: LbDnatTcpState::New,
                state: entry_state,
            });
        }
        self.saturation_drops.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Pure read-only peek of a reverse backend->client DNAT session (IPv6).
    pub(crate) fn peek_reverse_v6(
        &self,
        key: DnatReverseKeyV6,
        now_ns: u64,
    ) -> Option<DnatReverseMatchV6> {
        let shard = &self.shards_v6[key.shard_idx()];
        let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
        let entry = r.map.get(&key)?;
        if entry.is_expired(key.proto, now_ns) {
            return None;
        }
        Some(DnatReverseMatchV6 {
            vip_ip: entry.vip_ip,
            vip_port: entry.vip_port,
            orig_client_ip: entry.orig_client_ip,
            orig_client_port: (entry.orig_client_port != 0).then_some(entry.orig_client_port),
            redundancy_group: entry.redundancy_group,
            receipt: DnatReverseReceiptV6 {
                key,
                generation: entry.generation,
            },
        })
    }

    /// Advance TCP state and refresh `last_seen_ns` for a reverse IPv6 DNAT session
    /// under a shared `RwLock::read()` lock only if the peeked generation still
    /// matches the live entry (#19858).
    #[cfg(test)]
    pub(crate) fn advance_reverse_v6(
        &self,
        receipt: DnatReverseReceiptV6,
        tcp_flags: u8,
        now_ns: u64,
    ) -> bool {
        let shard = &self.shards_v6[receipt.key.shard_idx()];
        let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = r.map.get(&receipt.key)
            && entry.generation == receipt.generation
            && !entry.is_expired(receipt.key.proto, now_ns)
        {
            entry.advance_reverse(receipt.key.proto, tcp_flags, now_ns);
            return true;
        }
        false
    }

    /// Lookup and refresh a reverse backend->client DNAT session (IPv6).
    /// Runs strictly under a shared `RwLock::read()` lock.
    #[cfg(test)]
    pub(crate) fn lookup_reverse_v6(
        &self,
        key: DnatReverseKeyV6,
        tcp_flags: u8,
        now_ns: u64,
    ) -> Option<DnatReverseMatchV6> {
        let shard = &self.shards_v6[key.shard_idx()];
        let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
        let entry = r.map.get(&key)?;
        if entry.is_expired(key.proto, now_ns) {
            return None;
        }
        entry.advance_reverse(key.proto, tcp_flags, now_ns);
        Some(DnatReverseMatchV6 {
            vip_ip: entry.vip_ip,
            vip_port: entry.vip_port,
            orig_client_ip: entry.orig_client_ip,
            orig_client_port: (entry.orig_client_port != 0).then_some(entry.orig_client_port),
            redundancy_group: entry.redundancy_group,
            receipt: DnatReverseReceiptV6 {
                key,
                generation: entry.generation,
            },
        })
    }

    fn sweep_shard_v4(
        &self,
        idx: usize,
        now_ns: u64,
        ha_es: Option<&crate::event_stream::EventStreamWorkerHandle>,
    ) {
        let mut expired_fwds = [(
            DnatForwardKeyV4::default(),
            DnatReverseKeyV4::default(),
            0u64,
        ); LB_DNAT_REAP_STACK_CAP];
        let mut expired_len = 0usize;
        let mut expired_ha = [None; LB_DNAT_REAP_STACK_CAP];
        let mut expired_ha_len = 0usize;
        {
            let mut guard = self.shards_v4[idx]
                .inner
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.sweep_expired(
                now_ns,
                &self.active_v4,
                ha_es.is_some(),
                &mut expired_fwds,
                &mut expired_len,
                &mut expired_ha,
                &mut expired_ha_len,
            );
        }
        for &(fwd, rkey, generation) in &expired_fwds[..expired_len] {
            self.remove_forward_if_matches_v4(fwd, rkey, generation);
        }
        if let Some(es) = ha_es
            && expired_ha_len > 0
        {
            super::ha_sync::emit_expired_dnat_deltas_v4(es, &expired_ha[..expired_ha_len], now_ns);
        }
    }

    fn sweep_shard_v6(
        &self,
        idx: usize,
        now_ns: u64,
        ha_es: Option<&crate::event_stream::EventStreamWorkerHandle>,
    ) {
        let mut expired_fwds = [(
            DnatForwardKeyV6::default(),
            DnatReverseKeyV6::default(),
            0u64,
        ); LB_DNAT_REAP_STACK_CAP];
        let mut expired_len = 0usize;
        let mut expired_ha = [None; LB_DNAT_REAP_STACK_CAP];
        let mut expired_ha_len = 0usize;
        {
            let mut guard = self.shards_v6[idx]
                .inner
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.sweep_expired(
                now_ns,
                &self.active_v6,
                ha_es.is_some(),
                &mut expired_fwds,
                &mut expired_len,
                &mut expired_ha,
                &mut expired_ha_len,
            );
        }
        for &(fwd, rkey, generation) in &expired_fwds[..expired_len] {
            self.remove_forward_if_matches_v6(fwd, rkey, generation);
        }
        if let Some(es) = ha_es
            && expired_ha_len > 0
        {
            super::ha_sync::emit_expired_dnat_deltas_v6(es, &expired_ha[..expired_ha_len], now_ns);
        }
    }

    fn sweep_fwd_bucket_v4(
        &self,
        table: &[DnatFwdBucketV4; LB_DNAT_FWD_BUCKETS_V4],
        bucket_idx: usize,
        now_ns: u64,
    ) {
        let (slots, n) = table[bucket_idx].snapshot_non_empty();
        for &(fwd, rkey, generation) in &slots[..n] {
            let live = {
                let shard = &self.shards_v4[rkey.shard_idx()];
                let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
                matches!(
                    r.map.get(&rkey),
                    Some(entry)
                        if entry.generation == generation
                            && !entry.is_expired(rkey.proto, now_ns)
                            && !entry.is_reset()
                            && entry.forward_key(&rkey) == fwd
                )
            };
            if !live {
                table[bucket_idx].remove_if_matches(fwd, rkey, generation);
            }
        }
    }

    fn sweep_fwd_bucket_v6(
        &self,
        table: &[DnatFwdBucketV6; LB_DNAT_FWD_BUCKETS_V6],
        bucket_idx: usize,
        now_ns: u64,
    ) {
        let (slots, n) = table[bucket_idx].snapshot_non_empty();
        for &(fwd, rkey, generation) in &slots[..n] {
            let live = {
                let shard = &self.shards_v6[rkey.shard_idx()];
                let r = shard.inner.read().unwrap_or_else(|e| e.into_inner());
                matches!(
                    r.map.get(&rkey),
                    Some(entry)
                        if entry.generation == generation
                            && !entry.is_expired(rkey.proto, now_ns)
                            && !entry.is_reset()
                            && entry.forward_key(&rkey) == fwd
                )
            };
            if !live {
                table[bucket_idx].remove_if_matches(fwd, rkey, generation);
            }
        }
    }

    /// Incremental off-hot-path housekeeping sweep: reaps expired entries from
    /// 1 IPv4/IPv6 reverse shard and directly sweeps a fixed batch of forward
    /// buckets (even when active_v4/v6 == 0) with 0 heap allocations.
    pub(crate) fn sweep_one_shard(
        &self,
        now_ns: u64,
        ha_es: Option<&crate::event_stream::EventStreamWorkerHandle>,
    ) {
        let has_v4 = self.has_active_v4();
        let has_v6 = self.has_active_v6();
        let fwd_v4 = self.fwd_v4.get();
        let fwd_v6 = self.fwd_v6.get();
        if !has_v4 && !has_v6 && fwd_v4.is_none() && fwd_v6.is_none() {
            return;
        }
        let tick = self.sweep_cursor.0.fetch_add(1, Ordering::Relaxed);
        let idx = tick & (LB_DNAT_SHARDS - 1);
        if has_v4 {
            self.sweep_shard_v4(idx, now_ns, ha_es);
        }
        if has_v6 {
            self.sweep_shard_v6(idx, now_ns, ha_es);
        }
        if let Some(table) = fwd_v4 {
            let start = tick.wrapping_mul(LB_DNAT_FWD_SWEEP_BATCH) & (LB_DNAT_FWD_BUCKETS_V4 - 1);
            for off in 0..LB_DNAT_FWD_SWEEP_BATCH {
                self.sweep_fwd_bucket_v4(
                    table,
                    (start + off) & (LB_DNAT_FWD_BUCKETS_V4 - 1),
                    now_ns,
                );
            }
        }
        if let Some(table) = fwd_v6 {
            let start = tick.wrapping_mul(LB_DNAT_FWD_SWEEP_BATCH) & (LB_DNAT_FWD_BUCKETS_V6 - 1);
            for off in 0..LB_DNAT_FWD_SWEEP_BATCH {
                self.sweep_fwd_bucket_v6(
                    table,
                    (start + off) & (LB_DNAT_FWD_BUCKETS_V6 - 1),
                    now_ns,
                );
            }
        }
    }

    /// Unconditionally sweep expired entries across all reverse shards and forward buckets.
    #[cfg(test)]
    pub(crate) fn sweep_now(&self, now_ns: u64) {
        for idx in 0..LB_DNAT_SHARDS {
            self.sweep_shard_v4(idx, now_ns, None);
            self.sweep_shard_v6(idx, now_ns, None);
        }
        if let Some(table) = self.fwd_v4.get() {
            for b in 0..LB_DNAT_FWD_BUCKETS_V4 {
                self.sweep_fwd_bucket_v4(table, b, now_ns);
            }
        }
        if let Some(table) = self.fwd_v6.get() {
            for b in 0..LB_DNAT_FWD_BUCKETS_V6 {
                self.sweep_fwd_bucket_v6(table, b, now_ns);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn fwd_live_count_v4(&self) -> usize {
        let Some(table) = self.fwd_v4.get() else {
            return 0;
        };
        table.iter().map(|b| b.snapshot_non_empty().1).sum()
    }

    #[cfg(test)]
    pub(crate) fn fwd_live_count_v6(&self) -> usize {
        let Some(table) = self.fwd_v6.get() else {
            return 0;
        };
        table.iter().map(|b| b.snapshot_non_empty().1).sum()
    }

    /// O(1) total number of live DNAT reverse sessions (v4 + v6).
    #[inline(always)]
    pub(crate) fn active_count(&self) -> usize {
        self.active_v4.load(Ordering::Relaxed) as usize
            + self.active_v6.load(Ordering::Relaxed) as usize
    }
}

#[cfg(test)]
#[path = "dnat_concurrency_19856_tests.rs"]
mod concurrency_tests;
