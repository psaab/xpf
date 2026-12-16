//! Userspace-dp Maglev L4 Load Balancer Engine.
//!
//! Architecture (HPC-compliant, lock-free hot path):
//! - Zero cost when 0 VIPs are configured: a single `AtomicBool::load(Relaxed)`
//!   gate skips LB entirely before touching `ArcSwap` or flow caches.
//! - Immutable `LbTable` published via `ArcSwapOption` off the hot path on
//!   config commit or live health-agent backend sync (`sync_lb` control verb).
//!   Control-plane `update_state` mutex is isolated on a separate 64-byte cache
//!   line from hot read-mostly fields.
//! - Weighted Maglev consistent hashing (`M = 65537` prime, validated primality
//!   and upper bound) with `weight == 0` graceful drain and `MaglevTableCache`
//!   deduplication.
//! - Per-worker lock-free 64K direct-mapped flow-affinity cache pinning active
//!   flows by `(routing_domain, 5-tuple)` to stable backend IP across Maglev
//!   rebuilds and drains, with bare-SYN re-hash, FIN/RST invalidation, and
//!   120s idle TTL.
//! - Cache-line-aligned per-worker sharded backend counters (`ShardedBackendCounters`)
//!   carried over by `(vip_key, backend_addr)` across table swaps (cumulative,
//!   zero cross-core cache-line bouncing).
//! - Three forwarding modes for both IPv4 and IPv6: `dsr-l2`, `dsr-encap`
//!   (IP-in-IP), and stateful `dnat` (+ optional `target_port` and `snat_source`
//!   with collision-free PAT) backed by 256-shard cross-worker reverse tracking
//!   with read-lock-only reverse lookup and incremental housekeeping expiry.

pub(crate) mod dnat;
pub(crate) mod dsr_affinity;
pub(crate) mod flow_cache;
pub(crate) mod ha_sync;
pub(crate) mod icmp;
pub(crate) mod maglev;
pub(crate) mod packet;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_20031;
#[cfg(test)]
mod tests_20032;
#[cfg(test)]
mod tests_20034;
#[cfg(test)]
mod tests_20173;

use arc_swap::ArcSwapOption;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub(crate) use dnat::{
    DnatForwardKeyV4, DnatForwardKeyV6, DnatForwardRecord, DnatHaMeta, DnatReverseKeyV4,
    DnatReverseKeyV6, DnatReverseMatchV4, DnatReverseMatchV6, DnatReverseReceiptV4,
    DnatReverseReceiptV6, LbDnatStore,
};
pub(crate) use flow_cache::{
    LbFlowKeyV4, LbFlowKeyV6, WorkerLbFlowCache, is_established_tcp_packet,
};
pub(crate) use maglev::{
    MAGLEV_M, MaglevTableCache, flow_hash_v4, flow_hash_v6, maglev_id_v4, maglev_id_v6,
    validate_table_size,
};

pub(crate) const PROTO_TCP: u8 = 6;
pub(crate) const PROTO_UDP: u8 = 17;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;

/// Number of cache-line-aligned counter slots per backend (indexed by `worker_id % MAX_COUNTER_WORKERS`).
const MAX_COUNTER_WORKERS: usize = 64;

/// Forwarding mode for a load-balancer VIP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LbMode {
    #[default]
    DsrL2,
    DsrEncap,
    Dnat,
}

impl LbMode {
    pub(crate) fn from_str_mode(s: &str) -> Result<Self, String> {
        match s {
            "dsr-l2" => Ok(LbMode::DsrL2),
            "dsr-encap" => Ok(LbMode::DsrEncap),
            "dnat" => Ok(LbMode::Dnat),
            other => Err(format!(
                "unsupported LB mode {other:?} (expected dsr-l2, dsr-encap, or dnat)"
            )),
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            LbMode::DsrL2 => "dsr-l2",
            LbMode::DsrEncap => "dsr-encap",
            LbMode::Dnat => "dnat",
        }
    }
}

/// Cache-line-padded per-worker counter slot preventing false sharing across cores.
#[repr(align(64))]
#[derive(Default)]
pub(crate) struct CounterSlot {
    packets: AtomicU64,
    bytes: AtomicU64,
    connections: AtomicU64,
}

/// Cumulative per-backend counters surviving `ArcSwap` table rebuilds.
pub(crate) struct ShardedBackendCounters {
    slots: Box<[CounterSlot; MAX_COUNTER_WORKERS]>,
}

impl Default for ShardedBackendCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl ShardedBackendCounters {
    pub(crate) fn new() -> Self {
        let mut v = Vec::with_capacity(MAX_COUNTER_WORKERS);
        for _ in 0..MAX_COUNTER_WORKERS {
            v.push(CounterSlot::default());
        }
        Self {
            slots: v
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!("exact MAX_COUNTER_WORKERS")),
        }
    }

    #[inline(always)]
    pub(crate) fn record_packet(&self, worker_id: usize, bytes: u64, new_conn: bool) {
        let slot = &self.slots[worker_id & (MAX_COUNTER_WORKERS - 1)];
        slot.packets.fetch_add(1, Ordering::Relaxed);
        slot.bytes.fetch_add(bytes, Ordering::Relaxed);
        if new_conn {
            slot.connections.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn snapshot(&self) -> (u64, u64, u64) {
        let mut pkts = 0u64;
        let mut bytes = 0u64;
        let mut conns = 0u64;
        for slot in self.slots.iter() {
            pkts = pkts.wrapping_add(slot.packets.load(Ordering::Relaxed));
            bytes = bytes.wrapping_add(slot.bytes.load(Ordering::Relaxed));
            conns = conns.wrapping_add(slot.connections.load(Ordering::Relaxed));
        }
        (pkts, bytes, conns)
    }
}

/// Declarative LB program pushed from the control plane (`sync_lb` control verb).
#[derive(Clone, Debug, Default)]
pub(crate) struct LbProgram {
    pub(crate) vips: Vec<LbVipConfig>,
    /// Optional custom prime table size (0 = default `MAGLEV_M = 65537`).
    pub(crate) table_size: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct LbVipConfig {
    pub(crate) name: String,
    pub(crate) addr: IpAddr,
    pub(crate) proto: u8,
    pub(crate) port: u16,
    pub(crate) mode: LbMode,
    pub(crate) encap_source: Option<IpAddr>,
    pub(crate) snat_source: Option<IpAddr>,
    pub(crate) redundancy_group: i32,
    pub(crate) backends: Vec<LbBackendConfig>,
}

#[derive(Clone, Debug)]
pub(crate) struct LbBackendConfig {
    pub(crate) addr: IpAddr,
    pub(crate) weight: u16,
    /// Optional DNAT destination port override (0 = preserve VIP port).
    pub(crate) target_port: u16,
    /// Optional static destination MAC for DSR-L2 (if unset, resolved via neighbor table).
    pub(crate) mac: Option<[u8; 6]>,
    /// Optional egress interface index hint (0 = resolve via FIB).
    pub(crate) egress_ifindex: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct VipKeyV4 {
    pub(crate) routing_domain: u32,
    pub(crate) addr: Ipv4Addr,
    pub(crate) proto: u8,
    pub(crate) port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct VipKeyV6 {
    pub(crate) routing_domain: u32,
    pub(crate) addr: Ipv6Addr,
    pub(crate) proto: u8,
    pub(crate) port: u16,
}

pub(crate) struct LbBackendV4 {
    pub(crate) addr: Ipv4Addr,
    pub(crate) weight: u16,
    pub(crate) target_port: u16,
    pub(crate) mac: Option<[u8; 6]>,
    pub(crate) egress_ifindex: i32,
    pub(crate) counters: Arc<ShardedBackendCounters>,
}

pub(crate) struct LbVipV4 {
    pub(crate) name: String,
    pub(crate) addr: Ipv4Addr,
    pub(crate) proto: u8,
    pub(crate) port: u16,
    pub(crate) mode: LbMode,
    pub(crate) encap_source: Option<Ipv4Addr>,
    pub(crate) snat_source: Option<Ipv4Addr>,
    pub(crate) redundancy_group: i32,
    pub(crate) backends: Vec<LbBackendV4>,
    pub(crate) table: Option<Arc<[u16]>>,
    pub(crate) by_addr: FxHashMap<Ipv4Addr, usize>,
}

pub(crate) struct LbBackendV6 {
    pub(crate) addr: Ipv6Addr,
    pub(crate) weight: u16,
    pub(crate) target_port: u16,
    pub(crate) mac: Option<[u8; 6]>,
    pub(crate) egress_ifindex: i32,
    pub(crate) counters: Arc<ShardedBackendCounters>,
}

pub(crate) struct LbVipV6 {
    pub(crate) name: String,
    pub(crate) addr: Ipv6Addr,
    pub(crate) proto: u8,
    pub(crate) port: u16,
    pub(crate) mode: LbMode,
    pub(crate) encap_source: Option<Ipv6Addr>,
    pub(crate) snat_source: Option<Ipv6Addr>,
    pub(crate) redundancy_group: i32,
    pub(crate) backends: Vec<LbBackendV6>,
    pub(crate) table: Option<Arc<[u16]>>,
    pub(crate) by_addr: FxHashMap<Ipv6Addr, usize>,
}

/// Immutable compiled load-balancer table published atomically via `ArcSwapOption`.
pub(crate) struct LbTable {
    pub(crate) vips_v4: FxHashMap<VipKeyV4, LbVipV4>,
    pub(crate) by_addr_v4: FxHashMap<Ipv4Addr, SmallVec<[VipKeyV4; 2]>>,
    pub(crate) vips_v6: FxHashMap<VipKeyV6, LbVipV6>,
    pub(crate) by_addr_v6: FxHashMap<Ipv6Addr, SmallVec<[VipKeyV6; 2]>>,
}

impl LbTable {
    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.vips_v4.is_empty() && self.vips_v6.is_empty()
    }
}

/// Read-only planned IPv4 forward decision (ZERO mutations performed yet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LbForwardPlanV4 {
    pub(crate) vip_key: VipKeyV4,
    pub(crate) backend_idx: usize,
    pub(crate) flow_key: LbFlowKeyV4,
    pub(crate) flow_hash: u32,
    pub(crate) mode: LbMode,
    pub(crate) vip_ip: Ipv4Addr,
    pub(crate) vip_port: u16,
    pub(crate) backend_ip: Ipv4Addr,
    pub(crate) target_port: u16,
    pub(crate) encap_source: Option<Ipv4Addr>,
    pub(crate) snat_source: Option<Ipv4Addr>,
    pub(crate) backend_mac: Option<[u8; 6]>,
    pub(crate) egress_ifindex: i32,
    pub(crate) redundancy_group: i32,
    pub(crate) from_cache: bool,
}

/// Read-only planned IPv6 forward decision (ZERO mutations performed yet).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LbForwardPlanV6 {
    pub(crate) vip_key: VipKeyV6,
    pub(crate) backend_idx: usize,
    pub(crate) flow_key: LbFlowKeyV6,
    pub(crate) flow_hash: u32,
    pub(crate) mode: LbMode,
    pub(crate) vip_ip: Ipv6Addr,
    pub(crate) vip_port: u16,
    pub(crate) backend_ip: Ipv6Addr,
    pub(crate) target_port: u16,
    pub(crate) encap_source: Option<Ipv6Addr>,
    pub(crate) snat_source: Option<Ipv6Addr>,
    pub(crate) backend_mac: Option<[u8; 6]>,
    pub(crate) egress_ifindex: i32,
    pub(crate) redundancy_group: i32,
    pub(crate) from_cache: bool,
}

/// Committed forward decision (returned after state/DNAT/counter commit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LbCommitResult {
    /// Non-`None` when SNAT PAT remapped the client's source port to avoid collision.
    pub(crate) translated_sport: Option<u16>,
    /// Populated for `LbMode::Dnat` commits so callers can emit async HA deltas
    /// off the DNAT shard lock (#20173).
    pub(crate) dnat_record: Option<DnatForwardRecord>,
}

/// Decision returned by `LbEngine::select_forward_v4` (convenience wrapper for tests).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LbForwardDecisionV4 {
    pub(crate) mode: LbMode,
    pub(crate) vip_ip: Ipv4Addr,
    pub(crate) vip_port: u16,
    pub(crate) backend_ip: Ipv4Addr,
    pub(crate) target_port: u16,
    pub(crate) encap_source: Option<Ipv4Addr>,
    pub(crate) snat_source: Option<Ipv4Addr>,
    pub(crate) translated_sport: Option<u16>,
    pub(crate) backend_mac: Option<[u8; 6]>,
    pub(crate) egress_ifindex: i32,
    pub(crate) redundancy_group: i32,
    pub(crate) from_cache: bool,
}

/// Decision returned by `LbEngine::select_forward_v6` (convenience wrapper for tests).
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LbForwardDecisionV6 {
    pub(crate) mode: LbMode,
    pub(crate) vip_ip: Ipv6Addr,
    pub(crate) vip_port: u16,
    pub(crate) backend_ip: Ipv6Addr,
    pub(crate) target_port: u16,
    pub(crate) encap_source: Option<Ipv6Addr>,
    pub(crate) snat_source: Option<Ipv6Addr>,
    pub(crate) translated_sport: Option<u16>,
    pub(crate) backend_mac: Option<[u8; 6]>,
    pub(crate) egress_ifindex: i32,
    pub(crate) redundancy_group: i32,
    pub(crate) from_cache: bool,
}

/// Observability snapshot returned to control plane (`lb_stats` verb).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LbStatsSnapshot {
    pub(crate) vips: Vec<LbVipStat>,
    pub(crate) dnat_sessions_active: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LbVipStat {
    pub(crate) name: String,
    pub(crate) address: IpAddr,
    pub(crate) protocol: u8,
    pub(crate) port: u16,
    pub(crate) mode: LbMode,
    pub(crate) backends: Vec<LbBackendStat>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LbBackendStat {
    pub(crate) address: IpAddr,
    pub(crate) weight: u16,
    pub(crate) target_port: u16,
    pub(crate) packets: u64,
    pub(crate) bytes: u64,
    pub(crate) connections: u64,
}

/// Cache-line-isolated control-plane update mutex so control sync never shares
/// a cache line with hot read-mostly `has_vips` / `table` / `dnat`.
#[repr(align(64))]
pub(crate) struct AlignedUpdateState {
    cache: Mutex<MaglevTableCache>,
}

/// Shared load-balancer engine held by `Coordinator` and referenced by workers
/// via `ForwardingState`. `repr(C, align(64))` keeps hot read-mostly fields on
/// cache line 0 and isolates the cold control-plane `update_state` mutex on a
/// separate cache line (`offset_of!(LbEngine, update_state) >= 64`).
#[repr(C, align(64))]
pub(crate) struct LbEngine {
    has_vips: AtomicBool,
    table: ArcSwapOption<LbTable>,
    dnat: Arc<LbDnatStore>,
    dsr_affinity: Arc<dsr_affinity::LbDsrAffinityStore>,
    ha_event_stream: ArcSwapOption<crate::event_stream::EventStreamWorkerHandle>,
    update_state: AlignedUpdateState,
}

impl std::fmt::Debug for LbEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LbEngine")
            .field("has_vips", &self.has_vips.load(Ordering::Relaxed))
            .finish()
    }
}

impl Default for LbEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl LbEngine {
    pub(crate) fn new() -> Self {
        Self {
            has_vips: AtomicBool::new(false),
            table: ArcSwapOption::empty(),
            dnat: Arc::new(LbDnatStore::new()),
            dsr_affinity: Arc::new(dsr_affinity::LbDsrAffinityStore::default()),
            ha_event_stream: ArcSwapOption::empty(),
            update_state: AlignedUpdateState {
                cache: Mutex::new(MaglevTableCache::default()),
            },
        }
    }

    /// Attach the HA event-stream handle once so off-hot-path DNAT expiry sweeps
    /// emit HA `Close` deltas (#20173).
    #[inline]
    pub(crate) fn attach_event_stream_if_unset(
        &self,
        es: &crate::event_stream::EventStreamWorkerHandle,
    ) {
        if self.ha_event_stream.load().is_none() {
            self.ha_event_stream.store(Some(Arc::new(es.clone())));
        }
    }

    /// 1-instruction fast-path check. Returns `false` when 0 VIPs are configured
    /// and no residual DNAT reverse sessions remain active.
    #[inline(always)]
    pub(crate) fn has_vips(&self) -> bool {
        self.has_vips.load(Ordering::Relaxed)
            || self.dnat.has_active_v4()
            || self.dnat.has_active_v6()
    }

    /// Lock-free load of the current compiled `LbTable`.
    #[inline(always)]
    pub(crate) fn load_table(&self) -> arc_swap::Guard<Option<Arc<LbTable>>> {
        self.table.load()
    }

    /// Incremental off-hot-path DNAT expiry sweep (called from worker housekeeping).
    #[inline]
    pub(crate) fn housekeeping_tick(&self, now_ns: u64) {
        let es = self.ha_event_stream.load();
        self.dnat.sweep_one_shard(now_ns, es.as_deref());
    }

    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn dnat_store(&self) -> &Arc<LbDnatStore> {
        &self.dnat
    }

    /// Atomically replace the compiled VIP & Maglev tables off the hot path.
    /// Preserves cumulative per-backend counters for every `(vip_key, backend_addr)`
    /// present in both the previous and new tables.
    pub(crate) fn update_program(&self, program: LbProgram) {
        let mut maglev_cache = self
            .update_state
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let prev = self.table.load_full();

        if program.vips.is_empty() {
            self.table.store(None);
            self.has_vips.store(false, Ordering::Release);
            maglev_cache.sweep();
            return;
        }

        let table_size = validate_table_size(program.table_size).unwrap_or(MAGLEV_M);

        let mut vips_v4: FxHashMap<VipKeyV4, LbVipV4> = FxHashMap::default();
        let mut by_addr_v4: FxHashMap<Ipv4Addr, SmallVec<[VipKeyV4; 2]>> = FxHashMap::default();
        let mut vips_v6: FxHashMap<VipKeyV6, LbVipV6> = FxHashMap::default();
        let mut by_addr_v6: FxHashMap<Ipv6Addr, SmallVec<[VipKeyV6; 2]>> = FxHashMap::default();

        let mut ids = Vec::new();
        let mut weights = Vec::new();

        for vc in program.vips {
            if vc.proto != PROTO_TCP && vc.proto != PROTO_UDP {
                continue;
            }
            match vc.addr {
                IpAddr::V4(vip_v4) => {
                    let key = VipKeyV4 {
                        routing_domain: 0,
                        addr: vip_v4,
                        proto: vc.proto,
                        port: vc.port,
                    };
                    let prev_vip = prev.as_ref().and_then(|t| t.vips_v4.get(&key));
                    let mut backends = Vec::with_capacity(vc.backends.len());
                    let mut by_addr = FxHashMap::default();
                    ids.clear();
                    weights.clear();

                    for bc in vc.backends {
                        let IpAddr::V4(be_v4) = bc.addr else {
                            continue;
                        };
                        if by_addr.contains_key(&be_v4) {
                            continue;
                        }
                        let counters = prev_vip
                            .and_then(|pv| {
                                pv.by_addr
                                    .get(&be_v4)
                                    .map(|&i| pv.backends[i].counters.clone())
                            })
                            .unwrap_or_else(|| Arc::new(ShardedBackendCounters::new()));
                        by_addr.insert(be_v4, backends.len());
                        ids.push(maglev_id_v4(be_v4));
                        weights.push(bc.weight);
                        backends.push(LbBackendV4 {
                            addr: be_v4,
                            weight: bc.weight,
                            target_port: bc.target_port,
                            mac: bc.mac,
                            egress_ifindex: bc.egress_ifindex,
                            counters,
                        });
                    }

                    let maglev_table = maglev_cache.get_or_build(&ids, &weights, table_size);
                    let encap_source = match vc.encap_source {
                        Some(IpAddr::V4(ip)) => Some(ip),
                        _ => None,
                    };
                    let snat_source = match vc.snat_source {
                        Some(IpAddr::V4(ip)) => Some(ip),
                        _ => None,
                    };
                    vips_v4.insert(
                        key,
                        LbVipV4 {
                            name: vc.name,
                            addr: vip_v4,
                            proto: vc.proto,
                            port: vc.port,
                            mode: vc.mode,
                            encap_source,
                            snat_source,
                            redundancy_group: vc.redundancy_group,
                            backends,
                            table: maglev_table,
                            by_addr,
                        },
                    );
                    let list = by_addr_v4.entry(vip_v4).or_default();
                    if !list.contains(&key) {
                        list.push(key);
                    }
                }
                IpAddr::V6(vip_v6) => {
                    let key = VipKeyV6 {
                        routing_domain: 0,
                        addr: vip_v6,
                        proto: vc.proto,
                        port: vc.port,
                    };
                    let prev_vip = prev.as_ref().and_then(|t| t.vips_v6.get(&key));
                    let mut backends = Vec::with_capacity(vc.backends.len());
                    let mut by_addr = FxHashMap::default();
                    ids.clear();
                    weights.clear();

                    for bc in vc.backends {
                        let IpAddr::V6(be_v6) = bc.addr else {
                            continue;
                        };
                        if by_addr.contains_key(&be_v6) {
                            continue;
                        }
                        let counters = prev_vip
                            .and_then(|pv| {
                                pv.by_addr
                                    .get(&be_v6)
                                    .map(|&i| pv.backends[i].counters.clone())
                            })
                            .unwrap_or_else(|| Arc::new(ShardedBackendCounters::new()));
                        by_addr.insert(be_v6, backends.len());
                        ids.push(maglev_id_v6(be_v6));
                        weights.push(bc.weight);
                        backends.push(LbBackendV6 {
                            addr: be_v6,
                            weight: bc.weight,
                            target_port: bc.target_port,
                            mac: bc.mac,
                            egress_ifindex: bc.egress_ifindex,
                            counters,
                        });
                    }

                    let maglev_table = maglev_cache.get_or_build(&ids, &weights, table_size);
                    let encap_source = match vc.encap_source {
                        Some(IpAddr::V6(ip)) => Some(ip),
                        _ => None,
                    };
                    let snat_source = match vc.snat_source {
                        Some(IpAddr::V6(ip)) => Some(ip),
                        _ => None,
                    };
                    vips_v6.insert(
                        key,
                        LbVipV6 {
                            name: vc.name,
                            addr: vip_v6,
                            proto: vc.proto,
                            port: vc.port,
                            mode: vc.mode,
                            encap_source,
                            snat_source,
                            redundancy_group: vc.redundancy_group,
                            backends,
                            table: maglev_table,
                            by_addr,
                        },
                    );
                    let list = by_addr_v6.entry(vip_v6).or_default();
                    if !list.contains(&key) {
                        list.push(key);
                    }
                }
            }
        }

        maglev_cache.sweep();

        let new_table = LbTable {
            vips_v4,
            by_addr_v4,
            vips_v6,
            by_addr_v6,
        };
        let non_empty = !new_table.is_empty();
        if non_empty {
            self.table.store(Some(Arc::new(new_table)));
        } else {
            self.table.store(None);
        }
        self.has_vips.store(non_empty, Ordering::Release);
    }

    /// Pure read-only IPv4 forward VIP + backend selection.
    /// Does NOT mutate flow cache, DNAT store, or counters — callers MUST validate
    /// HA active state, FIB disposition, and egress MACs before calling `commit_forward_v4`.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_forward_v4(
        &self,
        table: &LbTable,
        flow_cache: &WorkerLbFlowCache,
        routing_domain: u32,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        proto: u8,
        tcp_flags: u8,
        now_ns: u64,
    ) -> Option<LbForwardPlanV4> {
        if (proto != PROTO_TCP && proto != PROTO_UDP) || !table.by_addr_v4.contains_key(&dst_ip) {
            return None;
        }
        let vip_key = VipKeyV4 {
            routing_domain,
            addr: dst_ip,
            proto,
            port: dst_port,
        };
        let vip = table.vips_v4.get(&vip_key)?;

        let fh = flow_hash_v4(src_ip, dst_ip, src_port, dst_port, proto)
            ^ routing_domain.wrapping_mul(0x9e37_79b9);
        let fkey = LbFlowKeyV4 {
            routing_domain,
            src_ip: u32::from(src_ip),
            dst_ip: u32::from(dst_ip),
            src_port,
            dst_port,
            proto,
        };
        let bare_syn =
            proto == PROTO_TCP && (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN;
        let mut from_cache = false;
        let be_idx = if !bare_syn {
            let pinned_ip = flow_cache
                .v4()
                .and_then(|c| c.lookup(fkey, fh, now_ns))
                .or_else(|| {
                    if vip.mode == LbMode::Dnat {
                        self.dnat.lookup_forward_backend_v4(
                            DnatForwardKeyV4 {
                                routing_domain,
                                proto,
                                client_ip: u32::from(src_ip),
                                vip_ip: u32::from(dst_ip),
                                client_port: src_port,
                                vip_port: dst_port,
                            },
                            now_ns,
                        )
                    } else {
                        self.dsr_affinity.lookup_v4(fkey, now_ns)
                    }
                });
            if let Some(pinned_ip) = pinned_ip
                && let Some(&idx) = vip.by_addr.get(&pinned_ip)
            {
                from_cache = true;
                idx
            } else {
                let maglev = vip.table.as_deref()?;
                maglev[(fh as usize) % maglev.len()] as usize
            }
        } else {
            let maglev = vip.table.as_deref()?;
            maglev[(fh as usize) % maglev.len()] as usize
        };

        let be = &vip.backends[be_idx];
        Some(LbForwardPlanV4 {
            vip_key,
            backend_idx: be_idx,
            flow_key: fkey,
            flow_hash: fh,
            mode: vip.mode,
            vip_ip: vip.addr,
            vip_port: vip.port,
            backend_ip: be.addr,
            target_port: be.target_port,
            encap_source: vip.encap_source,
            snat_source: vip.snat_source,
            backend_mac: be.mac,
            egress_ifindex: be.egress_ifindex,
            redundancy_group: vip.redundancy_group,
            from_cache,
        })
    }

    /// Commit flow-affinity cache, stateful DNAT reverse entry (with SNAT PAT
    /// collision protection), and sharded backend counters for a verified IPv4 plan.
    /// Returns `None` if DNAT reverse table is full or all SNAT PAT probes collided.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_forward_v4(
        &self,
        table: &LbTable,
        flow_cache: &mut WorkerLbFlowCache,
        plan: &LbForwardPlanV4,
        worker_id: usize,
        ha_meta: DnatHaMeta,
        tcp_flags: u8,
        l3_bytes: u64,
        now_ns: u64,
    ) -> Option<LbCommitResult> {
        let vip = table.vips_v4.get(&plan.vip_key)?;
        let be = vip.backends.get(plan.backend_idx)?;
        let mut new_conn = !plan.from_cache;
        let mut translated_sport = None;
        let mut dnat_record = None;

        if plan.mode == LbMode::Dnat {
            let src_ip = Ipv4Addr::from(plan.flow_key.src_ip);
            let effective_client = plan.snat_source.unwrap_or(src_ip);
            let orig_client = plan.snat_source.is_some().then_some(src_ip);
            let (be_port, restore_vip_port) = if plan.target_port != 0 {
                (plan.target_port, plan.vip_port)
            } else {
                (plan.vip_port, 0)
            };
            let rkey = DnatReverseKeyV4 {
                routing_domain: plan.flow_key.routing_domain,
                proto: plan.flow_key.proto,
                backend_ip: u32::from(plan.backend_ip),
                client_ip: u32::from(effective_client),
                backend_port: be_port,
                client_port: plan.flow_key.src_port,
            };
            let rec = self.dnat.record_forward_v4_with_meta(
                rkey,
                plan.vip_ip,
                restore_vip_port,
                orig_client,
                plan.redundancy_group,
                ha_meta,
                tcp_flags,
                now_ns,
            )?;
            new_conn = rec.is_new;
            translated_sport = rec.translated_sport;
            dnat_record = Some(rec);
        }

        let cache = flow_cache.v4_mut();
        // Keep flow-cache affinity across TCP FIN for BOTH DNAT and DSR so 4-way
        // graceful close and half-closed (SHUT_WR) streams finish on the pinned
        // backend during drain (bare SYN always bypasses affinity); invalidate
        // immediately on RST (#19724, #20034).
        if plan.flow_key.proto == PROTO_TCP && (tcp_flags & TCP_FLAG_RST) != 0 {
            cache.invalidate(plan.flow_key, plan.flow_hash);
            if plan.mode != LbMode::Dnat {
                self.dsr_affinity.invalidate_v4(plan.flow_key);
            }
        } else {
            let est_tcp = is_established_tcp_packet(plan.flow_key.proto, tcp_flags);
            let sync_interval = if plan.mode != LbMode::Dnat {
                dsr_affinity::LB_DSR_SHARED_REFRESH_NS
            } else {
                0
            };
            let upd = cache.insert_tracked(
                plan.flow_key,
                plan.flow_hash,
                plan.backend_ip,
                est_tcp,
                now_ns,
                sync_interval,
            );
            if plan.mode != LbMode::Dnat && (!plan.from_cache || upd.needs_shared_sync) {
                self.dsr_affinity
                    .upsert_v4(plan.flow_key, plan.backend_ip, est_tcp, now_ns);
            }
        }
        be.counters.record_packet(worker_id, l3_bytes, new_conn);

        Some(LbCommitResult {
            translated_sport,
            dnat_record,
        })
    }

    /// Combined plan + commit helper for unit tests.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn select_forward_v4(
        &self,
        table: &LbTable,
        flow_cache: &mut WorkerLbFlowCache,
        worker_id: usize,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        proto: u8,
        tcp_flags: u8,
        l3_bytes: u64,
        now_ns: u64,
    ) -> Option<LbForwardDecisionV4> {
        let plan = self.plan_forward_v4(
            table, flow_cache, 0, src_ip, dst_ip, src_port, dst_port, proto, tcp_flags, now_ns,
        )?;
        let committed = self.commit_forward_v4(
            table,
            flow_cache,
            &plan,
            worker_id,
            DnatHaMeta::default(),
            tcp_flags,
            l3_bytes,
            now_ns,
        )?;
        Some(LbForwardDecisionV4 {
            mode: plan.mode,
            vip_ip: plan.vip_ip,
            vip_port: plan.vip_port,
            backend_ip: plan.backend_ip,
            target_port: plan.target_port,
            encap_source: plan.encap_source,
            snat_source: plan.snat_source,
            translated_sport: committed.translated_sport,
            backend_mac: plan.backend_mac,
            egress_ifindex: plan.egress_ifindex,
            redundancy_group: plan.redundancy_group,
            from_cache: plan.from_cache,
        })
    }

    /// Pure read-only IPv4 reverse DNAT peek (does not mutate state/timestamps).
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peek_reverse_dnat_v4(
        &self,
        routing_domain: u32,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        proto: u8,
        now_ns: u64,
    ) -> Option<DnatReverseMatchV4> {
        if !self.dnat.has_active_v4() || (proto != PROTO_TCP && proto != PROTO_UDP) {
            return None;
        }
        let rkey = DnatReverseKeyV4 {
            routing_domain,
            proto,
            backend_ip: u32::from(src_ip),
            client_ip: u32::from(dst_ip),
            backend_port: src_port,
            client_port: dst_port,
        };
        self.dnat.peek_reverse_v4(rkey, now_ns)
    }

    /// Commit IPv4 reverse DNAT state transition and timestamp after ACL/HA/rewrite pass,
    /// fenced by the peeked generation receipt (#19858), returning any HA lifecycle delta (#20173).
    #[inline]
    pub(crate) fn advance_reverse_dnat_v4(
        &self,
        receipt: DnatReverseReceiptV4,
        tcp_flags: u8,
        now_ns: u64,
    ) -> (bool, Option<crate::session::SessionDelta>) {
        self.dnat
            .advance_reverse_v4_with_delta(receipt, tcp_flags, now_ns)
    }

    /// Hot-path IPv4 reverse DNAT lookup (test convenience combining peek + advance).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lookup_reverse_dnat_v4(
        &self,
        routing_domain: u32,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        proto: u8,
        tcp_flags: u8,
        now_ns: u64,
    ) -> Option<DnatReverseMatchV4> {
        if !self.dnat.has_active_v4() || (proto != PROTO_TCP && proto != PROTO_UDP) {
            return None;
        }
        let rkey = DnatReverseKeyV4 {
            routing_domain,
            proto,
            backend_ip: u32::from(src_ip),
            client_ip: u32::from(dst_ip),
            backend_port: src_port,
            client_port: dst_port,
        };
        self.dnat.lookup_reverse_v4(rkey, tcp_flags, now_ns)
    }

    /// Pure read-only IPv6 forward VIP + backend selection.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_forward_v6(
        &self,
        table: &LbTable,
        flow_cache: &WorkerLbFlowCache,
        routing_domain: u32,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        proto: u8,
        tcp_flags: u8,
        now_ns: u64,
    ) -> Option<LbForwardPlanV6> {
        if (proto != PROTO_TCP && proto != PROTO_UDP) || !table.by_addr_v6.contains_key(&dst_ip) {
            return None;
        }
        let vip_key = VipKeyV6 {
            routing_domain,
            addr: dst_ip,
            proto,
            port: dst_port,
        };
        let vip = table.vips_v6.get(&vip_key)?;

        let fh = flow_hash_v6(src_ip, dst_ip, src_port, dst_port, proto)
            ^ routing_domain.wrapping_mul(0x9e37_79b9);
        let fkey = LbFlowKeyV6 {
            routing_domain,
            src_ip: src_ip.octets(),
            dst_ip: dst_ip.octets(),
            src_port,
            dst_port,
            proto,
        };
        let bare_syn =
            proto == PROTO_TCP && (tcp_flags & (TCP_FLAG_SYN | TCP_FLAG_ACK)) == TCP_FLAG_SYN;
        let mut from_cache = false;
        let be_idx = if !bare_syn {
            let pinned_ip = flow_cache
                .v6()
                .and_then(|c| c.lookup(fkey, fh, now_ns))
                .or_else(|| {
                    if vip.mode == LbMode::Dnat {
                        self.dnat.lookup_forward_backend_v6(
                            DnatForwardKeyV6 {
                                routing_domain,
                                proto,
                                client_ip: src_ip.octets(),
                                vip_ip: dst_ip.octets(),
                                client_port: src_port,
                                vip_port: dst_port,
                            },
                            now_ns,
                        )
                    } else {
                        self.dsr_affinity.lookup_v6(fkey, now_ns)
                    }
                });
            if let Some(pinned_ip) = pinned_ip
                && let Some(&idx) = vip.by_addr.get(&pinned_ip)
            {
                from_cache = true;
                idx
            } else {
                let maglev = vip.table.as_deref()?;
                maglev[(fh as usize) % maglev.len()] as usize
            }
        } else {
            let maglev = vip.table.as_deref()?;
            maglev[(fh as usize) % maglev.len()] as usize
        };

        let be = &vip.backends[be_idx];
        Some(LbForwardPlanV6 {
            vip_key,
            backend_idx: be_idx,
            flow_key: fkey,
            flow_hash: fh,
            mode: vip.mode,
            vip_ip: vip.addr,
            vip_port: vip.port,
            backend_ip: be.addr,
            target_port: be.target_port,
            encap_source: vip.encap_source,
            snat_source: vip.snat_source,
            backend_mac: be.mac,
            egress_ifindex: be.egress_ifindex,
            redundancy_group: vip.redundancy_group,
            from_cache,
        })
    }

    /// Commit flow-affinity cache, stateful DNAT reverse entry, and counters for IPv6.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_forward_v6(
        &self,
        table: &LbTable,
        flow_cache: &mut WorkerLbFlowCache,
        plan: &LbForwardPlanV6,
        worker_id: usize,
        ha_meta: DnatHaMeta,
        tcp_flags: u8,
        l3_bytes: u64,
        now_ns: u64,
    ) -> Option<LbCommitResult> {
        let vip = table.vips_v6.get(&plan.vip_key)?;
        let be = vip.backends.get(plan.backend_idx)?;
        let mut new_conn = !plan.from_cache;
        let mut translated_sport = None;
        let mut dnat_record = None;

        if plan.mode == LbMode::Dnat {
            let src_ip = Ipv6Addr::from(plan.flow_key.src_ip);
            let effective_client = plan.snat_source.unwrap_or(src_ip);
            let orig_client = plan.snat_source.is_some().then_some(src_ip);
            let (be_port, restore_vip_port) = if plan.target_port != 0 {
                (plan.target_port, plan.vip_port)
            } else {
                (plan.vip_port, 0)
            };
            let rkey = DnatReverseKeyV6 {
                routing_domain: plan.flow_key.routing_domain,
                proto: plan.flow_key.proto,
                backend_ip: plan.backend_ip.octets(),
                client_ip: effective_client.octets(),
                backend_port: be_port,
                client_port: plan.flow_key.src_port,
            };
            let rec = self.dnat.record_forward_v6_with_meta(
                rkey,
                plan.vip_ip,
                restore_vip_port,
                orig_client,
                plan.redundancy_group,
                ha_meta,
                tcp_flags,
                now_ns,
            )?;
            new_conn = rec.is_new;
            translated_sport = rec.translated_sport;
            dnat_record = Some(rec);
        }

        let cache = flow_cache.v6_mut();
        if plan.flow_key.proto == PROTO_TCP && (tcp_flags & TCP_FLAG_RST) != 0 {
            cache.invalidate(plan.flow_key, plan.flow_hash);
            if plan.mode != LbMode::Dnat {
                self.dsr_affinity.invalidate_v6(plan.flow_key);
            }
        } else {
            let est_tcp = is_established_tcp_packet(plan.flow_key.proto, tcp_flags);
            let sync_interval = if plan.mode != LbMode::Dnat {
                dsr_affinity::LB_DSR_SHARED_REFRESH_NS
            } else {
                0
            };
            let upd = cache.insert_tracked(
                plan.flow_key,
                plan.flow_hash,
                plan.backend_ip,
                est_tcp,
                now_ns,
                sync_interval,
            );
            if plan.mode != LbMode::Dnat && (!plan.from_cache || upd.needs_shared_sync) {
                self.dsr_affinity
                    .upsert_v6(plan.flow_key, plan.backend_ip, est_tcp, now_ns);
            }
        }
        be.counters.record_packet(worker_id, l3_bytes, new_conn);

        Some(LbCommitResult {
            translated_sport,
            dnat_record,
        })
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn select_forward_v6(
        &self,
        table: &LbTable,
        flow_cache: &mut WorkerLbFlowCache,
        worker_id: usize,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        proto: u8,
        tcp_flags: u8,
        l3_bytes: u64,
        now_ns: u64,
    ) -> Option<LbForwardDecisionV6> {
        let plan = self.plan_forward_v6(
            table, flow_cache, 0, src_ip, dst_ip, src_port, dst_port, proto, tcp_flags, now_ns,
        )?;
        let committed = self.commit_forward_v6(
            table,
            flow_cache,
            &plan,
            worker_id,
            DnatHaMeta::default(),
            tcp_flags,
            l3_bytes,
            now_ns,
        )?;
        Some(LbForwardDecisionV6 {
            mode: plan.mode,
            vip_ip: plan.vip_ip,
            vip_port: plan.vip_port,
            backend_ip: plan.backend_ip,
            target_port: plan.target_port,
            encap_source: plan.encap_source,
            snat_source: plan.snat_source,
            translated_sport: committed.translated_sport,
            backend_mac: plan.backend_mac,
            egress_ifindex: plan.egress_ifindex,
            redundancy_group: plan.redundancy_group,
            from_cache: plan.from_cache,
        })
    }

    /// Pure read-only IPv6 reverse DNAT peek (does not mutate state/timestamps).
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn peek_reverse_dnat_v6(
        &self,
        routing_domain: u32,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        proto: u8,
        now_ns: u64,
    ) -> Option<DnatReverseMatchV6> {
        if !self.dnat.has_active_v6() || (proto != PROTO_TCP && proto != PROTO_UDP) {
            return None;
        }
        let rkey = DnatReverseKeyV6 {
            routing_domain,
            proto,
            backend_ip: src_ip.octets(),
            client_ip: dst_ip.octets(),
            backend_port: src_port,
            client_port: dst_port,
        };
        self.dnat.peek_reverse_v6(rkey, now_ns)
    }

    /// Commit IPv6 reverse DNAT state transition and timestamp after ACL/HA/rewrite pass,
    /// fenced by the peeked generation receipt (#19858), returning any HA lifecycle delta (#20173).
    #[inline]
    pub(crate) fn advance_reverse_dnat_v6(
        &self,
        receipt: DnatReverseReceiptV6,
        tcp_flags: u8,
        now_ns: u64,
    ) -> (bool, Option<crate::session::SessionDelta>) {
        self.dnat
            .advance_reverse_v6_with_delta(receipt, tcp_flags, now_ns)
    }

    /// Hot-path IPv6 reverse DNAT lookup (test convenience combining peek + advance).
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lookup_reverse_dnat_v6(
        &self,
        routing_domain: u32,
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        proto: u8,
        tcp_flags: u8,
        now_ns: u64,
    ) -> Option<DnatReverseMatchV6> {
        if !self.dnat.has_active_v6() || (proto != PROTO_TCP && proto != PROTO_UDP) {
            return None;
        }
        let rkey = DnatReverseKeyV6 {
            routing_domain,
            proto,
            backend_ip: src_ip.octets(),
            client_ip: dst_ip.octets(),
            backend_port: src_port,
            client_port: dst_port,
        };
        self.dnat.lookup_reverse_v6(rkey, tcp_flags, now_ns)
    }

    /// Export per-VIP and per-backend counters for CLI / REST / Prometheus.
    pub(crate) fn stats(&self) -> LbStatsSnapshot {
        let guard = self.table.load();
        let mut snap = LbStatsSnapshot {
            vips: Vec::new(),
            dnat_sessions_active: self.dnat.active_count() as u64,
        };
        let Some(table) = guard.as_deref() else {
            return snap;
        };

        for vip in table.vips_v4.values() {
            let backends = vip
                .backends
                .iter()
                .map(|b| {
                    let (packets, bytes, connections) = b.counters.snapshot();
                    LbBackendStat {
                        address: IpAddr::V4(b.addr),
                        weight: b.weight,
                        target_port: b.target_port,
                        packets,
                        bytes,
                        connections,
                    }
                })
                .collect();
            snap.vips.push(LbVipStat {
                name: vip.name.clone(),
                address: IpAddr::V4(vip.addr),
                protocol: vip.proto,
                port: vip.port,
                mode: vip.mode,
                backends,
            });
        }
        for vip in table.vips_v6.values() {
            let backends = vip
                .backends
                .iter()
                .map(|b| {
                    let (packets, bytes, connections) = b.counters.snapshot();
                    LbBackendStat {
                        address: IpAddr::V6(b.addr),
                        weight: b.weight,
                        target_port: b.target_port,
                        packets,
                        bytes,
                        connections,
                    }
                })
                .collect();
            snap.vips.push(LbVipStat {
                name: vip.name.clone(),
                address: IpAddr::V6(vip.addr),
                protocol: vip.proto,
                port: vip.port,
                mode: vip.mode,
                backends,
            });
        }
        snap.vips.sort_by(|a, b| a.name.cmp(&b.name));
        snap
    }
}
