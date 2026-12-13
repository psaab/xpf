//! Per-worker lock-free direct-mapped flow-affinity cache for the L4 load balancer.
//!
//! Pins established flows to the stable backend IP address first selected for
//! them so Maglev table rebuilds (backend additions, weight changes, or
//! `weight == 0` graceful drains) do not disrupt in-flight TCP connections.
//!
//! Includes routing-domain isolation, idle TTL expiry (`LB_FLOW_CACHE_IDLE_NS`),
//! and explicit invalidation on TCP FIN/RST so stale slots never pin newly
//! reused 5-tuples to a drained backend.
//!
//! Zero heap allocations on lookup/insert. Lazily allocated per address family
//! only when a worker actually processes a VIP packet, so deployments with 0
//! VIPs pay zero memory overhead.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Power-of-two capacity per worker (~64K entries).
pub(crate) const LB_FLOW_CACHE_SIZE: usize = 1 << 16;
const LB_FLOW_CACHE_MASK: usize = LB_FLOW_CACHE_SIZE - 1;

/// Idle TTL for pinned flow-affinity entries (120 seconds).
pub(crate) const LB_FLOW_CACHE_IDLE_NS: u64 = 120 * 1_000_000_000;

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
    valid: bool,
}

pub(crate) struct FlowCacheV4 {
    entries: Box<[LbFlowEntryV4; LB_FLOW_CACHE_SIZE]>,
}

impl FlowCacheV4 {
    pub(crate) fn new() -> Self {
        let entries = vec![LbFlowEntryV4::default(); LB_FLOW_CACHE_SIZE]
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact LB_FLOW_CACHE_SIZE allocation"));
        Self { entries }
    }

    #[inline(always)]
    pub(crate) fn lookup(&self, key: LbFlowKeyV4, hash: u32, now_ns: u64) -> Option<Ipv4Addr> {
        let entry = &self.entries[(hash as usize) & LB_FLOW_CACHE_MASK];
        if entry.valid
            && entry.key == key
            && now_ns.saturating_sub(entry.last_seen_ns) <= LB_FLOW_CACHE_IDLE_NS
        {
            Some(Ipv4Addr::from(entry.backend_ip))
        } else {
            None
        }
    }

    #[inline(always)]
    pub(crate) fn insert(&mut self, key: LbFlowKeyV4, hash: u32, backend: Ipv4Addr, now_ns: u64) {
        let entry = &mut self.entries[(hash as usize) & LB_FLOW_CACHE_MASK];
        entry.key = key;
        entry.backend_ip = u32::from(backend);
        entry.last_seen_ns = now_ns;
        entry.valid = true;
    }

    #[inline(always)]
    pub(crate) fn invalidate(&mut self, key: LbFlowKeyV4, hash: u32) {
        let entry = &mut self.entries[(hash as usize) & LB_FLOW_CACHE_MASK];
        if entry.valid && entry.key == key {
            entry.valid = false;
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
    valid: bool,
}

pub(crate) struct FlowCacheV6 {
    entries: Box<[LbFlowEntryV6; LB_FLOW_CACHE_SIZE]>,
}

impl FlowCacheV6 {
    pub(crate) fn new() -> Self {
        let entries = vec![LbFlowEntryV6::default(); LB_FLOW_CACHE_SIZE]
            .into_boxed_slice()
            .try_into()
            .unwrap_or_else(|_| unreachable!("exact LB_FLOW_CACHE_SIZE allocation"));
        Self { entries }
    }

    #[inline(always)]
    pub(crate) fn lookup(&self, key: LbFlowKeyV6, hash: u32, now_ns: u64) -> Option<Ipv6Addr> {
        let entry = &self.entries[(hash as usize) & LB_FLOW_CACHE_MASK];
        if entry.valid
            && entry.key == key
            && now_ns.saturating_sub(entry.last_seen_ns) <= LB_FLOW_CACHE_IDLE_NS
        {
            Some(Ipv6Addr::from(entry.backend_ip))
        } else {
            None
        }
    }

    #[inline(always)]
    pub(crate) fn insert(&mut self, key: LbFlowKeyV6, hash: u32, backend: Ipv6Addr, now_ns: u64) {
        let entry = &mut self.entries[(hash as usize) & LB_FLOW_CACHE_MASK];
        entry.key = key;
        entry.backend_ip = backend.octets();
        entry.last_seen_ns = now_ns;
        entry.valid = true;
    }

    #[inline(always)]
    pub(crate) fn invalidate(&mut self, key: LbFlowKeyV6, hash: u32) {
        let entry = &mut self.entries[(hash as usize) & LB_FLOW_CACHE_MASK];
        if entry.valid && entry.key == key {
            entry.valid = false;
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
