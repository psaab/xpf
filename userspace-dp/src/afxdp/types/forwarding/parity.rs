// Parity forwarding extensions for #19587:
//   - Static WCMP bucket tables (WcmpBucketTable)
//   - Permanent static ARP/ND neighbor tracking (permanent_neighbors)
//   - RFC 2890 GRE sequence number state (GreSequenceState)
//   - IEEE 802.1ad QinQ ingress/egress tag mapping (QinqEgressTag)
//   - Virtual loopback / logical-tunnel (lt-*) peer endpoints (LoopbackPeerEndpoint)
//
// Grouped into one sub-struct (`ParityForwardingExt`) on `ForwardingState` so
// `ForwardingState` grows by a single field and `ForwardingResolution` stays
// within one 64-byte cache line.

use super::super::*;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Precomputed power-of-2 weighted ECMP bucket table (#19587).
/// Empty for single-path routes (zero allocation). For multi-path routes,
/// `buckets.len()` is a power of two (>= 256) and each entry stores an index
/// into `RouteEntryV*::next_hops`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct WcmpBucketTable {
    buckets: Box<[u16]>,
}

impl WcmpBucketTable {
    #[inline]
    pub(in crate::afxdp) fn from_buckets(buckets: Vec<u16>) -> Self {
        Self {
            buckets: buckets.into_boxed_slice(),
        }
    }

    #[inline]
    pub(in crate::afxdp) fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }

    #[inline]
    pub(in crate::afxdp) fn len(&self) -> usize {
        self.buckets.len()
    }

    #[inline]
    pub(in crate::afxdp) fn as_slice(&self) -> &[u16] {
        &self.buckets
    }

    /// O(1) bitmask-indexed bucket lookup from a mixed 64-bit flow hash.
    #[inline]
    pub(in crate::afxdp) fn pick_index(&self, mixed_hash: u64) -> Option<usize> {
        let len = self.buckets.len();
        if len == 0 {
            return None;
        }
        debug_assert!(len.is_power_of_two());
        Some(self.buckets[(mixed_hash as usize) & (len - 1)] as usize)
    }
}

/// Stacked 802.1ad QinQ egress tag specification for one logical interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct QinqEgressTag {
    /// Outer S-TAG TPID (0x88a8 by default for 802.1ad, or configured TPID).
    pub(in crate::afxdp) outer_tpid: u16,
    /// Outer S-VLAN ID (1..=4094).
    pub(in crate::afxdp) outer_vlan_id: u16,
    /// Inner C-VLAN ID (1..=4094).
    pub(in crate::afxdp) inner_vlan_id: u16,
}

/// One end of a paired virtual loopback / logical-tunnel (`lt-*`) interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct LoopbackPeerEndpoint {
    /// Logical ifindex of the peer `lt-*` unit.
    pub(in crate::afxdp) peer_ifindex: i32,
    /// MAC address of this local `lt-*` end (used as L2 source on egress).
    pub(in crate::afxdp) local_mac: [u8; 6],
    /// MAC address of the peer `lt-*` end (used as L2 destination on egress).
    pub(in crate::afxdp) peer_mac: [u8; 6],
    /// True if this end is administratively disabled.
    pub(in crate::afxdp) admin_disabled: bool,
    /// True if the peer end is administratively disabled.
    pub(in crate::afxdp) peer_admin_disabled: bool,
    /// Effective L3 MTU of this virtual loopback end.
    pub(in crate::afxdp) mtu: usize,
    /// Optional HA redundancy group owning this local `lt-*` end (0 = standalone).
    pub(in crate::afxdp) redundancy_group: i32,
    /// Optional HA redundancy group owning the peer `lt-*` end (0 = standalone).
    pub(in crate::afxdp) peer_redundancy_group: i32,
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct AlignedGreTxSeq {
    tx_seq: AtomicU32,
}

#[repr(align(64))]
#[derive(Debug, Default)]
struct AlignedGreRxSeq {
    /// Bit 32 = initialized flag (`1 << 32`), low 32 bits = `rx_expected_seq`.
    /// Packed into a single `AtomicU64` so first-packet initialization and
    /// subsequent sequence advances execute in one lock-free CAS with zero
    /// 2-atomic initialization race (#19587).
    state: AtomicU64,
    out_of_order_drops: AtomicU64,
    missing_seq_drops: AtomicU64,
}

const GRE_RX_SEQ_INIT_BIT: u64 = 1u64 << 32;

/// Per-tunnel RFC 2890 GRE sequence number counter and decap ordering tracker.
/// TX and RX state reside on distinct 64-byte cache lines to eliminate false
/// sharing between TX encap and RX decap workers across cores (#19587).
#[repr(C)]
#[derive(Debug, Default)]
pub(in crate::afxdp) struct GreSequenceState {
    tx: AlignedGreTxSeq,
    rx: AlignedGreRxSeq,
}

impl GreSequenceState {
    pub(in crate::afxdp) fn new() -> Self {
        Self::default()
    }

    /// Allocate the next monotonic RFC 2890 TX sequence number (0, 1, 2, ...).
    #[inline]
    pub(in crate::afxdp) fn next_tx_seq(&self) -> u32 {
        self.tx.tx_seq.fetch_add(1, Ordering::Relaxed)
    }

    /// Validate and advance the RFC 2890 RX sequence window using modular
    /// signed 32-bit comparison (RFC 2890 §2.2 / Linux ip_gre semantics).
    /// Returns `true` if the packet is in-order/newer and accepted, `false` if
    /// duplicate or out-of-order (and bumps `rx_out_of_order_drops`).
    pub(in crate::afxdp) fn accept_rx_seq(&self, seq: u32) -> bool {
        loop {
            let cur = self.rx.state.load(Ordering::Acquire);
            if (cur & GRE_RX_SEQ_INIT_BIT) == 0 {
                let next = GRE_RX_SEQ_INIT_BIT | u64::from(seq.wrapping_add(1));
                if self
                    .rx
                    .state
                    .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return true;
                }
                continue;
            }
            let expected = cur as u32;
            let delta = seq.wrapping_sub(expected) as i32;
            if delta < 0 {
                self.rx.out_of_order_drops.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            let next = GRE_RX_SEQ_INIT_BIT | u64::from(seq.wrapping_add(1));
            if self
                .rx
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return true;
            }
        }
    }

    #[inline]
    pub(in crate::afxdp) fn note_missing_seq(&self) {
        self.rx.missing_seq_drops.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub(in crate::afxdp) fn rx_out_of_order_drops(&self) -> u64 {
        self.rx.out_of_order_drops.load(Ordering::Relaxed)
    }

    #[inline]
    pub(in crate::afxdp) fn rx_missing_seq_drops(&self) -> u64 {
        self.rx.missing_seq_drops.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn tx_seq_peek(&self) -> u32 {
        self.tx.tx_seq.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn rx_offset_bytes() -> usize {
        std::mem::offset_of!(Self, rx)
    }
}

/// Consolidated #19587 parity extensions attached to `ForwardingState`.
#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct ParityForwardingExt {
    /// Static/permanent `(ifindex, ip)` neighbors immune to dynamic aging/GC.
    pub(in crate::afxdp) permanent_neighbors: FastSet<(i32, IpAddr)>,
    /// Stacked 802.1ad QinQ ingress map: `(bind_ifindex, outer_vlan, inner_vlan) -> logical_ifindex`.
    pub(in crate::afxdp) qinq_to_logical: FastMap<(i32, u16, u16), i32>,
    /// Stacked 802.1ad QinQ egress tags keyed by `egress_ifindex`.
    pub(in crate::afxdp) qinq_egress: FastMap<i32, QinqEgressTag>,
    /// Paired virtual loopback (`lt-*`) peer descriptors keyed by local `logical_ifindex`.
    pub(in crate::afxdp) loopback_peers: FastMap<i32, LoopbackPeerEndpoint>,
    /// RFC 2890 GRE sequence states keyed by `tunnel_endpoint_id`.
    pub(in crate::afxdp) gre_seq_states: FastMap<u16, Arc<GreSequenceState>>,
    /// Precomputed 256-slot static WCMP bucket tables built post-`sort_routes`
    /// and keyed by `(table_name_hash, sorted_route_index)` so same-preference
    /// QNH metric-tier rows on the same prefix never collide, while
    /// `RouteEntryV4` (80 B) and `RouteEntryV6` (112 B) incur zero byte growth
    /// (#19587, #19229).
    pub(in crate::afxdp) wcmp_v4: FastMap<(u64, usize), WcmpBucketTable>,
    pub(in crate::afxdp) wcmp_v6: FastMap<(u64, usize), WcmpBucketTable>,
}

impl ParityForwardingExt {
    #[inline]
    pub(in crate::afxdp) fn is_permanent_neighbor(&self, key: &(i32, IpAddr)) -> bool {
        !self.permanent_neighbors.is_empty() && self.permanent_neighbors.contains(key)
    }

    #[inline]
    pub(in crate::afxdp) fn qinq_egress_tag(&self, egress_ifindex: i32) -> Option<QinqEgressTag> {
        if self.qinq_egress.is_empty() {
            return None;
        }
        self.qinq_egress.get(&egress_ifindex).copied()
    }

    #[inline]
    pub(in crate::afxdp) fn resolve_qinq_logical(
        &self,
        bind_ifindex: i32,
        outer_vlan: u16,
        inner_vlan: u16,
    ) -> Option<i32> {
        if self.qinq_to_logical.is_empty() || inner_vlan == 0 {
            return None;
        }
        self.qinq_to_logical
            .get(&(bind_ifindex, outer_vlan, inner_vlan))
            .copied()
    }

    #[inline]
    pub(in crate::afxdp) fn loopback_peer(&self, ifindex: i32) -> Option<LoopbackPeerEndpoint> {
        if self.loopback_peers.is_empty() {
            return None;
        }
        self.loopback_peers.get(&ifindex).copied()
    }

    #[inline]
    pub(in crate::afxdp) fn gre_seq_state(
        &self,
        tunnel_endpoint_id: u16,
    ) -> Option<&Arc<GreSequenceState>> {
        if self.gre_seq_states.is_empty() {
            return None;
        }
        self.gre_seq_states.get(&tunnel_endpoint_id)
    }

    #[inline]
    pub(in crate::afxdp) fn table_name_hash(table: &str) -> u64 {
        table
            .bytes()
            .fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
                (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
            })
            ^ (table.len() as u64)
    }

    pub(in crate::afxdp) fn register_wcmp_v4_at(
        &mut self,
        table_hash: u64,
        route_idx: usize,
        buckets: WcmpBucketTable,
    ) -> bool {
        if buckets.is_empty() {
            return false;
        }
        self.wcmp_v4.insert((table_hash, route_idx), buckets);
        true
    }

    pub(in crate::afxdp) fn register_wcmp_v6_at(
        &mut self,
        table_hash: u64,
        route_idx: usize,
        buckets: WcmpBucketTable,
    ) -> bool {
        if buckets.is_empty() {
            return false;
        }
        self.wcmp_v6.insert((table_hash, route_idx), buckets);
        true
    }

    #[inline]
    pub(in crate::afxdp) fn wcmp_v4_at(
        &self,
        table: &str,
        route_idx: usize,
    ) -> Option<&WcmpBucketTable> {
        if self.wcmp_v4.is_empty() {
            return None;
        }
        self.wcmp_v4.get(&(Self::table_name_hash(table), route_idx))
    }

    #[inline]
    pub(in crate::afxdp) fn wcmp_v6_at(
        &self,
        table: &str,
        route_idx: usize,
    ) -> Option<&WcmpBucketTable> {
        if self.wcmp_v6.is_empty() {
            return None;
        }
        self.wcmp_v6.get(&(Self::table_name_hash(table), route_idx))
    }
}
