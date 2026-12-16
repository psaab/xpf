//! Per-worker lock-free 4-way set-associative flow-affinity cache for the L4
//! load balancer (#19580, #20034).
//!
//! Pins established flows to the stable backend IP address first selected for
//! them so Maglev table rebuilds (backend additions, weight changes, or
//! `weight == 0` graceful drains) do not disrupt in-flight TCP connections.
//!
//! Features (#20034):
//! - 4-way set-associative layout (16K sets * 4 ways = 65,536 slots) eliminates
//!   single-slot direct-map collision evictions while preserving the exact same
//!   capacity and zero fast-path heap allocations.
//! - TCP state-aware idle TTL: 7440s (RFC 5382 REQ-5) for established TCP ACK
//!   flows and 120s for UDP, embryonic SYN, and FIN closing / half-closed flows.
//! - Established TCP entries are protected over short-lived/expired entries
//!   during victim selection; TCP RST invalidates immediately while bare SYN
//!   bypasses affinity to select an active backend.
//! - Lazily allocated per address family on first VIP hit (0 bytes when unused).

use std::net::{Ipv4Addr, Ipv6Addr};

/// Number of ways per cache set (#20034).
pub(crate) const LB_FLOW_CACHE_WAYS: usize = 4;
/// Power-of-two number of sets per worker (16K * 4 = 65,536 total slots).
pub(crate) const LB_FLOW_CACHE_SETS: usize = 1 << 14;
const LB_FLOW_CACHE_SET_MASK: usize = LB_FLOW_CACHE_SETS - 1;

/// Short idle TTL for UDP, embryonic SYN, and TCP FIN closing flows (120 seconds).
pub(crate) const LB_FLOW_CACHE_IDLE_NS: u64 = 120 * 1_000_000_000;
/// RFC 5382 REQ-5 idle TTL for established TCP flows (2h 4m = 7440 seconds, #20034).
pub(crate) const LB_FLOW_CACHE_TCP_ESTABLISHED_IDLE_NS: u64 = 7440 * 1_000_000_000;

const PROTO_TCP: u8 = 6;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;

/// Returns true when a forward packet indicates an established TCP flow
/// (ACK set, with no SYN/FIN/RST) eligible for the 7440s idle TTL (#20034).
#[inline(always)]
pub(crate) const fn is_established_tcp_packet(proto: u8, tcp_flags: u8) -> bool {
    proto == PROTO_TCP
        && (tcp_flags & TCP_FLAG_ACK) != 0
        && (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST)) == 0
}

#[inline(always)]
const fn idle_limit_ns(established_tcp: bool) -> u64 {
    if established_tcp {
        LB_FLOW_CACHE_TCP_ESTABLISHED_IDLE_NS
    } else {
        LB_FLOW_CACHE_IDLE_NS
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LbFlowKeyV4 {
    pub(crate) routing_domain: u32,
    pub(crate) src_ip: u32,
    pub(crate) dst_ip: u32,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) proto: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct LbFlowEntryV4 {
    key: LbFlowKeyV4,
    backend_ip: u32,
    last_seen_ns: u64,
    /// Last timestamp when shared DSR affinity was refreshed for this entry (#20034).
    last_shared_sync_ns: u64,
    valid: bool,
    established_tcp: bool,
}

const _: () = assert!(std::mem::align_of::<LbFlowEntryV4>() == 8);
const _: () = assert!(std::mem::size_of::<LbFlowEntryV4>() <= 48);

impl LbFlowEntryV4 {
    #[inline(always)]
    fn is_live(&self, now_ns: u64) -> bool {
        self.valid && now_ns.saturating_sub(self.last_seen_ns) <= idle_limit_ns(self.established_tcp)
    }
}

/// Outcome returned by `FlowCacheV4::insert_tracked` / `FlowCacheV6::insert_tracked`
/// so DSR commits know whether shared affinity state needs an off-hot-path sync.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FlowCacheUpdate {
    pub(crate) needs_shared_sync: bool,
}

pub(crate) struct FlowCacheV4 {
    sets: Box<[[LbFlowEntryV4; LB_FLOW_CACHE_WAYS]; LB_FLOW_CACHE_SETS]>,
}

impl FlowCacheV4 {
    pub(crate) fn new() -> Self {
        let sets = vec![[LbFlowEntryV4::default(); LB_FLOW_CACHE_WAYS]; LB_FLOW_CACHE_SETS]
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact LB_FLOW_CACHE_SETS allocation"));
        Self { sets }
    }

    #[inline(always)]
    pub(crate) fn lookup(&self, key: LbFlowKeyV4, hash: u32, now_ns: u64) -> Option<Ipv4Addr> {
        let set = &self.sets[(hash as usize) & LB_FLOW_CACHE_SET_MASK];
        for entry in set {
            if entry.valid && entry.key == key && entry.is_live(now_ns) {
                return Some(Ipv4Addr::from(entry.backend_ip));
            }
        }
        None
    }

    #[inline(always)]
    pub(crate) fn insert_tracked(
        &mut self,
        key: LbFlowKeyV4,
        hash: u32,
        backend: Ipv4Addr,
        established_tcp: bool,
        now_ns: u64,
        shared_sync_interval_ns: u64,
    ) -> FlowCacheUpdate {
        let set = &mut self.sets[(hash as usize) & LB_FLOW_CACHE_SET_MASK];
        let be_u32 = u32::from(backend);

        // 1. Update matching key in place.
        for entry in set.iter_mut() {
            if entry.valid && entry.key == key {
                let prev_est = entry.established_tcp;
                let prev_be = entry.backend_ip;
                entry.backend_ip = be_u32;
                entry.last_seen_ns = now_ns;
                entry.established_tcp = established_tcp;
                let state_changed = prev_est != established_tcp || prev_be != be_u32;
                let sync_due = shared_sync_interval_ns > 0
                    && (entry.last_shared_sync_ns == 0
                        || now_ns.saturating_sub(entry.last_shared_sync_ns)
                            >= shared_sync_interval_ns);
                let needs_shared_sync = state_changed || sync_due;
                if needs_shared_sync {
                    entry.last_shared_sync_ns = now_ns;
                }
                return FlowCacheUpdate { needs_shared_sync };
            }
        }

        // 2. Claim an empty/expired slot, else oldest non-established slot, else oldest slot.
        let mut victim = 0usize;
        let mut best_priority = u8::MAX;
        let mut oldest_ts = u64::MAX;
        for (i, entry) in set.iter().enumerate() {
            if !entry.is_live(now_ns) {
                victim = i;
                break;
            }
            let prio = if entry.established_tcp { 2 } else { 1 };
            if prio < best_priority || (prio == best_priority && entry.last_seen_ns < oldest_ts) {
                best_priority = prio;
                oldest_ts = entry.last_seen_ns;
                victim = i;
            }
        }
        set[victim] = LbFlowEntryV4 {
            key,
            backend_ip: be_u32,
            last_seen_ns: now_ns,
            last_shared_sync_ns: if shared_sync_interval_ns > 0 {
                now_ns
            } else {
                0
            },
            valid: true,
            established_tcp,
        };
        FlowCacheUpdate {
            needs_shared_sync: true,
        }
    }

    #[inline(always)]
    pub(crate) fn invalidate(&mut self, key: LbFlowKeyV4, hash: u32) {
        let set = &mut self.sets[(hash as usize) & LB_FLOW_CACHE_SET_MASK];
        for entry in set.iter_mut() {
            if entry.valid && entry.key == key {
                entry.valid = false;
                return;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LbFlowKeyV6 {
    pub(crate) routing_domain: u32,
    pub(crate) src_ip: [u8; 16],
    pub(crate) dst_ip: [u8; 16],
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) proto: u8,
}

#[derive(Clone, Copy, Debug, Default)]
struct LbFlowEntryV6 {
    key: LbFlowKeyV6,
    backend_ip: [u8; 16],
    last_seen_ns: u64,
    /// Last timestamp when shared DSR affinity was refreshed for this entry (#20034).
    last_shared_sync_ns: u64,
    valid: bool,
    established_tcp: bool,
}

const _: () = assert!(std::mem::align_of::<LbFlowEntryV6>() == 8);
const _: () = assert!(std::mem::size_of::<LbFlowEntryV6>() <= 80);

impl LbFlowEntryV6 {
    #[inline(always)]
    fn is_live(&self, now_ns: u64) -> bool {
        self.valid && now_ns.saturating_sub(self.last_seen_ns) <= idle_limit_ns(self.established_tcp)
    }
}

pub(crate) struct FlowCacheV6 {
    sets: Box<[[LbFlowEntryV6; LB_FLOW_CACHE_WAYS]; LB_FLOW_CACHE_SETS]>,
}

impl FlowCacheV6 {
    pub(crate) fn new() -> Self {
        let sets = vec![[LbFlowEntryV6::default(); LB_FLOW_CACHE_WAYS]; LB_FLOW_CACHE_SETS]
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact LB_FLOW_CACHE_SETS allocation"));
        Self { sets }
    }

    #[inline(always)]
    pub(crate) fn lookup(&self, key: LbFlowKeyV6, hash: u32, now_ns: u64) -> Option<Ipv6Addr> {
        let set = &self.sets[(hash as usize) & LB_FLOW_CACHE_SET_MASK];
        for entry in set {
            if entry.valid && entry.key == key && entry.is_live(now_ns) {
                return Some(Ipv6Addr::from(entry.backend_ip));
            }
        }
        None
    }

    #[inline(always)]
    pub(crate) fn insert_tracked(
        &mut self,
        key: LbFlowKeyV6,
        hash: u32,
        backend: Ipv6Addr,
        established_tcp: bool,
        now_ns: u64,
        shared_sync_interval_ns: u64,
    ) -> FlowCacheUpdate {
        let set = &mut self.sets[(hash as usize) & LB_FLOW_CACHE_SET_MASK];
        let be_octets = backend.octets();

        for entry in set.iter_mut() {
            if entry.valid && entry.key == key {
                let prev_est = entry.established_tcp;
                let prev_be = entry.backend_ip;
                entry.backend_ip = be_octets;
                entry.last_seen_ns = now_ns;
                entry.established_tcp = established_tcp;
                let state_changed = prev_est != established_tcp || prev_be != be_octets;
                let sync_due = shared_sync_interval_ns > 0
                    && (entry.last_shared_sync_ns == 0
                        || now_ns.saturating_sub(entry.last_shared_sync_ns)
                            >= shared_sync_interval_ns);
                let needs_shared_sync = state_changed || sync_due;
                if needs_shared_sync {
                    entry.last_shared_sync_ns = now_ns;
                }
                return FlowCacheUpdate { needs_shared_sync };
            }
        }

        let mut victim = 0usize;
        let mut best_priority = u8::MAX;
        let mut oldest_ts = u64::MAX;
        for (i, entry) in set.iter().enumerate() {
            if !entry.is_live(now_ns) {
                victim = i;
                break;
            }
            let prio = if entry.established_tcp { 2 } else { 1 };
            if prio < best_priority || (prio == best_priority && entry.last_seen_ns < oldest_ts) {
                best_priority = prio;
                oldest_ts = entry.last_seen_ns;
                victim = i;
            }
        }
        set[victim] = LbFlowEntryV6 {
            key,
            backend_ip: be_octets,
            last_seen_ns: now_ns,
            last_shared_sync_ns: if shared_sync_interval_ns > 0 {
                now_ns
            } else {
                0
            },
            valid: true,
            established_tcp,
        };
        FlowCacheUpdate {
            needs_shared_sync: true,
        }
    }

    #[inline(always)]
    pub(crate) fn invalidate(&mut self, key: LbFlowKeyV6, hash: u32) {
        let set = &mut self.sets[(hash as usize) & LB_FLOW_CACHE_SET_MASK];
        for entry in set.iter_mut() {
            if entry.valid && entry.key == key {
                entry.valid = false;
                return;
            }
        }
    }
}

/// Lazily-allocated per-worker flow-affinity cache for both IPv4 and IPv6.
#[derive(Default)]
pub(crate) struct WorkerLbFlowCache {
    v4: Option<FlowCacheV4>,
    v6: Option<FlowCacheV6>,
}

impl WorkerLbFlowCache {
    #[inline]
    pub(crate) fn v4(&self) -> Option<&FlowCacheV4> {
        self.v4.as_ref()
    }

    #[inline]
    pub(crate) fn v4_mut(&mut self) -> &mut FlowCacheV4 {
        self.v4.get_or_insert_with(FlowCacheV4::new)
    }

    #[inline]
    pub(crate) fn v6(&self) -> Option<&FlowCacheV6> {
        self.v6.as_ref()
    }

    #[inline]
    pub(crate) fn v6_mut(&mut self) -> &mut FlowCacheV6 {
        self.v6.get_or_insert_with(FlowCacheV6::new)
    }
}
