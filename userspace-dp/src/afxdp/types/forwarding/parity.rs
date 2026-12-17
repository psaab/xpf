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
use std::sync::atomic::{AtomicU64, Ordering};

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

    #[cfg(test)]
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

const GRE_TX_SEQ_INIT_BIT: u64 = 1u64 << 63;

#[repr(align(64))]
#[derive(Debug, Default)]
struct AlignedGreTxSeq {
    /// Bit 63 = initialized flag (`GRE_TX_SEQ_INIT_BIT`), low 32 bits = `tx_seq`.
    /// Packed into a single `AtomicU64` so initialization and counter advances
    /// execute atomically with zero 2-atomic TOCTOU race (#20100/#20724), while
    /// preserving 64-byte cache-line isolation from `AlignedGreRxSeq`.
    state: AtomicU64,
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

/// #20100: forward TX sequence headroom applied on HA RG activation / failover
/// so a promoted node's first GRE packet never falls behind a remote RFC 2890 /
/// Linux `ip_gre` `iseq` receiver's retained `i_seqno` (absorbs >1M unsynced
/// in-flight packets while consuming <0.05% of the signed 2^31 forward window).
pub(in crate::afxdp) const GRE_HA_TAKEOVER_SEQ_HEADROOM: u32 = 1 << 20;

/// Stable tunnel-identity key for carrying over RFC 2890 GRE sequence state
/// across link flaps, tunnel ID renumbering, full reconciles, and HA sync (#20100/#20719).
/// Includes the normalized transport routing instance (`""` for default `inet.0`/`inet6.0`,
/// else the transport VRF name) so identical outer tuples in distinct transport VRFs
/// maintain strictly independent TX/RX sequence windows.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(in crate::afxdp) struct GreSeqIdentity {
    pub(in crate::afxdp) outer_family: i32,
    pub(in crate::afxdp) source: IpAddr,
    pub(in crate::afxdp) destination: IpAddr,
    pub(in crate::afxdp) key: u32,
    pub(in crate::afxdp) transport_instance: Arc<str>,
}

impl GreSeqIdentity {
    #[inline]
    pub(in crate::afxdp) fn new(
        outer_family: i32,
        source: IpAddr,
        destination: IpAddr,
        key: u32,
        transport_table: &str,
    ) -> Self {
        let normalized = crate::afxdp::forwarding::transport_instance_of_table(transport_table);
        Self {
            outer_family,
            source,
            destination,
            key,
            transport_instance: Arc::<str>::from(normalized),
        }
    }

    #[inline]
    pub(in crate::afxdp) fn from_endpoint(ep: &crate::afxdp::TunnelEndpoint) -> Self {
        Self::new(
            ep.outer_family,
            ep.source,
            ep.destination,
            ep.key,
            &ep.transport_table,
        )
    }
}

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

    pub(in crate::afxdp) fn with_initial_tx_seq(initial_tx_seq: u32) -> Self {
        Self {
            tx: AlignedGreTxSeq {
                state: AtomicU64::new(GRE_TX_SEQ_INIT_BIT | u64::from(initial_tx_seq)),
            },
            rx: AlignedGreRxSeq::default(),
        }
    }

    /// Reports whether this tunnel's TX sequence counter has been initialized
    /// by either local packet transmission or HA peer synchronization (#20724),
    /// distinguishing an uninitialized cold standby (`tx_seq == 0`, false)
    /// from a live counter that wrapped back to 0 (`tx_seq == 0`, true).
    #[inline]
    pub(in crate::afxdp) fn is_tx_initialized(&self) -> bool {
        (self.tx.state.load(Ordering::Acquire) & GRE_TX_SEQ_INIT_BIT) != 0
    }

    /// Allocate the next monotonic RFC 2890 TX sequence number (0, 1, 2, ...).
    #[inline]
    pub(in crate::afxdp) fn next_tx_seq(&self) -> u32 {
        let cur = self.tx.state.load(Ordering::Relaxed);
        if (cur & GRE_TX_SEQ_INIT_BIT) != 0 {
            return self.tx.state.fetch_add(1, Ordering::Relaxed) as u32;
        }
        self.next_tx_seq_cold()
    }

    #[cold]
    fn next_tx_seq_cold(&self) -> u32 {
        loop {
            let cur = self.tx.state.load(Ordering::Acquire);
            if (cur & GRE_TX_SEQ_INIT_BIT) != 0 {
                return self.tx.state.fetch_add(1, Ordering::Relaxed) as u32;
            }
            let next = GRE_TX_SEQ_INIT_BIT | u64::from((cur as u32).wrapping_add(1));
            if self
                .tx
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return cur as u32;
            }
        }
    }

    /// Read the current next-to-emit TX sequence number.
    #[inline]
    pub(in crate::afxdp) fn current_tx_seq(&self) -> u32 {
        self.tx.state.load(Ordering::Acquire) as u32
    }

    /// Monotonically advance `tx_seq` to at least `floor` using RFC 2890 signed
    /// 32-bit modular comparison so concurrent TX workers never rewind (#20100/#20724).
    /// When the local TX state is uninitialized (e.g. cold standby receiving a
    /// peer counter in `[0x8000_0000, 0xFFFF_FFFF]`), accept `floor`
    /// unconditionally in one atomic CAS.
    pub(in crate::afxdp) fn advance_tx_seq_at_least(&self, floor: u32) -> u32 {
        loop {
            let raw = self.tx.state.load(Ordering::Acquire);
            let initialized = (raw & GRE_TX_SEQ_INIT_BIT) != 0;
            let cur = raw as u32;
            if initialized && (floor.wrapping_sub(cur) as i32) <= 0 {
                return cur;
            }
            let next = GRE_TX_SEQ_INIT_BIT | u64::from(floor);
            if self
                .tx
                .state
                .compare_exchange_weak(raw, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return floor;
            }
        }
    }

    /// Advance `tx_seq` ahead of both the local counter and any cached floor
    /// by `headroom` on HA RG activation/failover in one atomic CAS (#20100/#20724).
    pub(in crate::afxdp) fn advance_tx_seq_for_ha_takeover(
        &self,
        cached_floor: Option<u32>,
        headroom: u32,
    ) -> u32 {
        loop {
            let raw = self.tx.state.load(Ordering::Acquire);
            let initialized = (raw & GRE_TX_SEQ_INIT_BIT) != 0;
            let cur = raw as u32;
            let mut base = cur;
            if let Some(peer) = cached_floor {
                if !initialized || (peer.wrapping_sub(base) as i32) > 0 {
                    base = peer;
                }
            }
            let target = base.wrapping_add(headroom);
            if initialized && target == cur {
                return cur;
            }
            let next = GRE_TX_SEQ_INIT_BIT | u64::from(target);
            if self
                .tx
                .state
                .compare_exchange_weak(raw, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return target;
            }
        }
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

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn rx_out_of_order_drops(&self) -> u64 {
        self.rx.out_of_order_drops.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn rx_missing_seq_drops(&self) -> u64 {
        self.rx.missing_seq_drops.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn tx_seq_peek(&self) -> u32 {
        self.tx.state.load(Ordering::Relaxed) as u32
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn rx_offset_bytes() -> usize {
        std::mem::offset_of!(Self, rx)
    }
}

/// Compact 64-byte (one cache line) lock-free, allocation-free bitset of active
/// RFC VRRP virtual MACs (`00:00:5e:00:01:<vrid>` IPv4 / `00:00:5e:00:02:<vrid>`
/// IPv6) accepted on a routed interface (#20933).
/// 64-byte cache-line-aligned lock-free bitset of admitted RFC VRRP virtual
/// MACs (`00:00:5e:00:01:<vrid>` IPv4 / `00:00:5e:00:02:<vrid>` IPv6) on one
/// routed logical interface (#20933).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct VrrpVmacSet {
    v4: [u64; 4],
    v6: [u64; 4],
}

const _: () = assert!(std::mem::size_of::<VrrpVmacSet>() == 64);

impl VrrpVmacSet {
    /// Insert an RFC VRRP virtual MAC into the bitset. Returns `false` if `mac`
    /// is not in `00:00:5e:00:01:01..ff` or `00:00:5e:00:02:01..ff`.
    #[inline]
    pub(in crate::afxdp) fn insert_mac(&mut self, mac: [u8; 6]) -> bool {
        if mac[0] != 0x00 || mac[1] != 0x00 || mac[2] != 0x5e || mac[3] != 0x00 || mac[5] == 0 {
            return false;
        }
        let word = (mac[5] >> 6) as usize;
        let bit = 1u64 << (mac[5] & 63);
        match mac[4] {
            0x01 => {
                self.v4[word] |= bit;
                true
            }
            0x02 => {
                self.v6[word] |= bit;
                true
            }
            _ => false,
        }
    }

    #[inline]
    pub(in crate::afxdp) fn is_empty(&self) -> bool {
        self.v4 == [0; 4] && self.v6 == [0; 4]
    }

    /// O(1) bit-test whether `dst_mac` (6 bytes) is an admitted RFC VRRP vMAC.
    #[inline]
    pub(in crate::afxdp) fn contains(&self, dst_mac: &[u8]) -> bool {
        if dst_mac.len() < 6
            || dst_mac[0] != 0x00
            || dst_mac[1] != 0x00
            || dst_mac[2] != 0x5e
            || dst_mac[3] != 0x00
        {
            return false;
        }
        let word = (dst_mac[5] >> 6) as usize;
        let bit = 1u64 << (dst_mac[5] & 63);
        match dst_mac[4] {
            0x01 => (self.v4[word] & bit) != 0,
            0x02 => (self.v6[word] & bit) != 0,
            _ => false,
        }
    }

    #[inline]
    pub(in crate::afxdp) fn union_with(&mut self, other: &Self) {
        for i in 0..4 {
            self.v4[i] |= other.v4[i];
            self.v6[i] |= other.v6[i];
        }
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
    /// RFC 2890 GRE sequence states indexed by stable tunnel identity so
    /// reloads, link flaps, and ID renumbering retain monotonic sequence space (#20100).
    pub(in crate::afxdp) gre_seq_by_identity: FastMap<GreSeqIdentity, Arc<GreSequenceState>>,
    /// #20099: `logical_ifindex -> Arc<GreSequenceState>` index cloned onto
    /// bindings on config change for O(1) deferred TX-time sequence stamping
    /// (`None` when no sequence-numbered GRE tunnel is configured).
    pub(in crate::afxdp) gre_seq_by_egress_ifindex:
        Option<Arc<FastMap<i32, Arc<GreSequenceState>>>>,
    /// Precomputed 256-slot static WCMP bucket tables built post-`sort_routes`
    /// and keyed by `(table_name_hash, sorted_route_index)` so same-preference
    /// QNH metric-tier rows on the same prefix never collide, while
    /// `RouteEntryV4` (80 B) and `RouteEntryV6` (112 B) incur zero byte growth
    /// (#19587, #19229).
    pub(in crate::afxdp) wcmp_v4: FastMap<(u64, usize), WcmpBucketTable>,
    pub(in crate::afxdp) wcmp_v6: FastMap<(u64, usize), WcmpBucketTable>,
    /// #20933: per-ifindex RFC VRRP virtual MAC bitsets admitted on routed ingress.
    pub(in crate::afxdp) vrrp_vmacs_by_ifindex: FastMap<i32, VrrpVmacSet>,
    /// #20933: non-owner VRRP VIPs with `no-accept-data` (`Accept_Mode=false`),
    /// scoped by `(routing_domain, ip)` to prevent cross-VRF poisoning.
    pub(in crate::afxdp) vrrp_no_accept_v4: FastSet<(u32, Ipv4Addr)>,
    pub(in crate::afxdp) vrrp_no_accept_v6: FastSet<(u32, Ipv6Addr)>,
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

    /// Borrow the RFC VRRP virtual MAC bitset strictly for `logical_ifindex` (#20933).
    /// Never unions with parent trunk `ingress_ifindex` so VLANs stay isolated.
    #[inline]
    pub(in crate::afxdp) fn vrrp_vmacs_for_logical(
        &self,
        logical_ifindex: i32,
    ) -> Option<&VrrpVmacSet> {
        if self.vrrp_vmacs_by_ifindex.is_empty() {
            return None;
        }
        self.vrrp_vmacs_by_ifindex
            .get(&logical_ifindex)
            .filter(|set| !set.is_empty())
    }

    /// Returns true if `(routing_domain, dst_ip)` is a non-owner VRRP VIP with
    /// `no-accept-data` (`Accept_Mode=false`) and this protocol/ICMP type must
    /// be dropped (#20933). VRRP (proto 112) and IPv6 Neighbor Discovery
    /// (ICMPv6 133..=136) remain allowed.
    #[inline]
    pub(in crate::afxdp) fn vrrp_no_accept_denies(
        &self,
        routing_domain: u32,
        protocol: u8,
        icmp_type: u8,
        dst_ip: IpAddr,
    ) -> bool {
        match dst_ip {
            IpAddr::V4(v4) => {
                if self.vrrp_no_accept_v4.is_empty() {
                    return false;
                }
                if protocol == 112 {
                    return false;
                }
                self.vrrp_no_accept_v4.contains(&(routing_domain, v4))
            }
            IpAddr::V6(v6) => {
                if self.vrrp_no_accept_v6.is_empty() {
                    return false;
                }
                if protocol == 112 || (protocol == 58 && (133..=136).contains(&icmp_type)) {
                    return false;
                }
                self.vrrp_no_accept_v6.contains(&(routing_domain, v6))
            }
        }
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

/// #20915: Default grace period (5 min) during which a removed GRE identity's
/// sequence state is retained in the bounded retired map so transient flaps
/// preserve TX/RX continuity before reclamation.
pub(in crate::afxdp) const GRE_SEQ_RETIRED_GRACE_NS: u64 = 300_000_000_000;
/// #20915: Hard upper bound on retired GRE sequence identities held in memory
/// so configuration churn can never grow `GreSeqCache` unboundedly.
pub(in crate::afxdp) const GRE_SEQ_RETIRED_MAX_ENTRIES: usize = 256;
/// #20724: Upper bound on peer-synced GRE sequence identities accepted into
/// `GreSeqCache::active` when not yet backed by a local tunnel endpoint.
pub(in crate::afxdp) const GRE_SEQ_ACTIVE_PEER_CAP: usize = 4096;

#[derive(Clone, Debug)]
struct GreSeqCacheEntry {
    state: Arc<GreSequenceState>,
}

#[derive(Clone, Debug)]
struct RetiredGreSeqEntry {
    entry: GreSeqCacheEntry,
    retired_at_ns: u64,
    retire_seq: u64,
}

#[derive(Debug, Default)]
struct GreSeqCacheInner {
    active: FastMap<GreSeqIdentity, GreSeqCacheEntry>,
    retired: FastMap<GreSeqIdentity, RetiredGreSeqEntry>,
    next_retire_seq: u64,
    evicted_total: u64,
}

impl GreSeqCacheInner {
    fn prune_retired(&mut self, now_ns: u64, grace_ns: u64, max_retired: usize) {
        if self.retired.is_empty() {
            return;
        }
        let before = self.retired.len();
        self.retired
            .retain(|_, r| now_ns.saturating_sub(r.retired_at_ns) < grace_ns);
        self.evicted_total = self
            .evicted_total
            .saturating_add((before - self.retired.len()) as u64);
        while self.retired.len() > max_retired {
            let oldest_key = self
                .retired
                .iter()
                .min_by_key(|(_, r)| (r.retired_at_ns, r.retire_seq))
                .map(|(k, _)| k.clone());
            let Some(k) = oldest_key else {
                break;
            };
            if self.retired.remove(&k).is_some() {
                self.evicted_total = self.evicted_total.saturating_add(1);
            }
        }
    }
}

/// Control-plane cache retaining per-identity RFC 2890 GRE sequence state and
/// HA peer-synced high-water marks across full reconciles, tunnel flaps, and
/// RG promotions (#20100/#20915). Separates live `active` identities from a
/// grace-period- and capacity-bounded `retired` table so intentionally deleted
/// endpoints are reclaimed instead of leaking for coordinator lifetime.
/// Never touched on the AF_XDP packet fast path.
#[derive(Debug, Default)]
pub(in crate::afxdp) struct GreSeqCache {
    inner: std::sync::Mutex<GreSeqCacheInner>,
}

impl GreSeqCache {
    pub(in crate::afxdp) fn new() -> Self {
        Self::default()
    }

    /// Reattach cached `Arc<GreSequenceState>` handles onto a newly built
    /// `ForwardingState` so full reconciles (`reconcile(None)` -> `Some`),
    /// tunnel flaps, and pre-snapshot peer syncs preserve monotonic TX/RX
    /// sequence continuity (#20100/#20915).
    pub(in crate::afxdp) fn adopt_forwarding(&self, forwarding: &mut ForwardingState) {
        self.adopt_forwarding_at_with_policy(
            forwarding,
            crate::afxdp::monotonic_nanos(),
            GRE_SEQ_RETIRED_GRACE_NS,
            GRE_SEQ_RETIRED_MAX_ENTRIES,
        );
    }

    /// Clock- and policy-parameterized core of `adopt_forwarding` (#20915).
    /// Any active identity absent from the new snapshot (including an empty
    /// snapshot when all sequence-numbered GRE tunnels are deleted) transitions
    /// into `retired` with timestamp `now_ns`, preserving sequence continuity
    /// across transient link/teardown flaps within `grace_ns` while reclaiming
    /// deleted identities once `grace_ns` or `max_retired` is exceeded.
    pub(in crate::afxdp) fn adopt_forwarding_at_with_policy(
        &self,
        forwarding: &mut ForwardingState,
        now_ns: u64,
        grace_ns: u64,
        max_retired: usize,
    ) {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut seen_active: FastSet<GreSeqIdentity> = FastSet::default();
        let mut replacements: Vec<(u16, GreSeqIdentity, Arc<GreSequenceState>)> = Vec::new();
        for (&id, ep) in &forwarding.tunnel_endpoints {
            if ep.kind != TunnelKind::Gre {
                continue;
            }
            let Some(new_state) = forwarding.parity.gre_seq_states.get(&id) else {
                continue;
            };
            let ident = GreSeqIdentity::from_endpoint(ep);
            seen_active.insert(ident.clone());
            if let Some(existing) = guard.active.get(&ident) {
                if new_state.is_tx_initialized() {
                    existing
                        .state
                        .advance_tx_seq_at_least(new_state.current_tx_seq());
                }
                replacements.push((id, ident, Arc::clone(&existing.state)));
            } else if let Some(revived) = guard.retired.remove(&ident) {
                if new_state.is_tx_initialized() {
                    revived
                        .entry
                        .state
                        .advance_tx_seq_at_least(new_state.current_tx_seq());
                }
                let state_arc = Arc::clone(&revived.entry.state);
                guard.active.insert(ident.clone(), revived.entry);
                replacements.push((id, ident, state_arc));
            } else {
                guard.active.insert(
                    ident,
                    GreSeqCacheEntry {
                        state: Arc::clone(new_state),
                    },
                );
            }
        }
        // Move removed identities (including all identities on an empty
        // snapshot) from `active` -> `retired`.
        let departed: Vec<GreSeqIdentity> = guard
            .active
            .keys()
            .filter(|k| !seen_active.contains(*k))
            .cloned()
            .collect();
        for ident in departed {
            if let Some(entry) = guard.active.remove(&ident) {
                let retire_seq = guard.next_retire_seq;
                guard.next_retire_seq = guard.next_retire_seq.wrapping_add(1);
                guard.retired.insert(
                    ident,
                    RetiredGreSeqEntry {
                        entry,
                        retired_at_ns: now_ns,
                        retire_seq,
                    },
                );
            }
        }
        guard.prune_retired(now_ns, grace_ns, max_retired);
        drop(guard);
        let had_states = !forwarding.parity.gre_seq_states.is_empty();
        for (id, ident, state) in replacements {
            forwarding.parity.gre_seq_states.insert(id, Arc::clone(&state));
            forwarding.parity.gre_seq_by_identity.insert(ident, state);
        }
        if had_states {
            crate::afxdp::gre_seq_tx::rebuild_gre_seq_tx_index(forwarding);
        }
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn cache_counts(&self) -> (usize, usize, u64) {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        (guard.active.len(), guard.retired.len(), guard.evicted_total)
    }

    /// Record a peer-synced (or persisted) GRE TX sequence high-water mark and
    /// advance any live sequence state for `ident` monotonically (#20100/#20724).
    /// Returns `false` when an unknown identity is dropped at `GRE_SEQ_ACTIVE_PEER_CAP`.
    pub(in crate::afxdp) fn sync_peer_tx_seq(
        &self,
        ident: GreSeqIdentity,
        peer_tx_seq: u32,
        forwarding: &ForwardingState,
        live_forwarding: Option<&ForwardingState>,
    ) -> bool {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(revived) = guard.retired.remove(&ident) {
            guard.active.entry(ident.clone()).or_insert(revived.entry);
        }
        let known_local = forwarding.parity.gre_seq_by_identity.contains_key(&ident)
            || live_forwarding
                .is_some_and(|lf| lf.parity.gre_seq_by_identity.contains_key(&ident));
        if !guard.active.contains_key(&ident)
            && !known_local
            && guard.active.len() >= GRE_SEQ_ACTIVE_PEER_CAP
        {
            return false;
        }
        let entry = guard.active.entry(ident.clone()).or_insert_with(|| {
            let state = forwarding
                .parity
                .gre_seq_by_identity
                .get(&ident)
                .or_else(|| {
                    live_forwarding.and_then(|lf| lf.parity.gre_seq_by_identity.get(&ident))
                })
                .cloned()
                .unwrap_or_else(|| Arc::new(GreSequenceState::with_initial_tx_seq(peer_tx_seq)));
            GreSeqCacheEntry { state }
        });
        entry.state.advance_tx_seq_at_least(peer_tx_seq);
        if let Some(live) = forwarding.parity.gre_seq_by_identity.get(&ident) {
            if !Arc::ptr_eq(live, &entry.state) {
                live.advance_tx_seq_at_least(peer_tx_seq);
            }
        }
        if let Some(live) = live_forwarding.and_then(|lf| lf.parity.gre_seq_by_identity.get(&ident))
        {
            if !Arc::ptr_eq(live, &entry.state) {
                live.advance_tx_seq_at_least(peer_tx_seq);
            }
        }
        true
    }

    /// Export initialized `(GreSeqIdentity, tx_seq)` snapshots for HA sync or
    /// restart persistence (#20100/#20724). Uninitialized tunnels (`tx_initialized == false`)
    /// are omitted so a cold node never exports a fabricated zero, while a live
    /// counter that wrapped back to 0 (`tx_initialized == true`) IS exported.
    pub(in crate::afxdp) fn snapshot_tx_seqs(
        &self,
        forwarding: &ForwardingState,
        live_forwarding: Option<&ForwardingState>,
    ) -> Vec<(GreSeqIdentity, u32)> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out: FastMap<GreSeqIdentity, u32> = FastMap::default();
        for (ident, entry) in guard.active.iter() {
            if entry.state.is_tx_initialized() {
                out.insert(ident.clone(), entry.state.current_tx_seq());
            }
        }
        for (ident, seq) in &forwarding.parity.gre_seq_by_identity {
            if !seq.is_tx_initialized() {
                continue;
            }
            let tx = seq.current_tx_seq();
            out.entry(ident.clone())
                .and_modify(|cur| {
                    if (tx.wrapping_sub(*cur) as i32) > 0 {
                        *cur = tx;
                    }
                })
                .or_insert(tx);
        }
        if let Some(live) = live_forwarding {
            for (ident, seq) in &live.parity.gre_seq_by_identity {
                if !seq.is_tx_initialized() {
                    continue;
                }
                let tx = seq.current_tx_seq();
                out.entry(ident.clone())
                    .and_modify(|cur| {
                        if (tx.wrapping_sub(*cur) as i32) > 0 {
                            *cur = tx;
                        }
                    })
                    .or_insert(tx);
            }
        }
        out.into_iter().collect()
    }

    /// Advance TX sequence numbers for all GRE endpoints owned by newly
    /// activated HA redundancy groups BEFORE publishing the active HA state,
    /// ensuring the first post-takeover packet is never behind a remote Linux
    /// `ip_gre` `iseq` receiver's retained `i_seqno` (#20100).
    pub(in crate::afxdp) fn advance_for_activated_rgs(
        &self,
        activated_rgs: &[i32],
        forwarding: &ForwardingState,
        live_forwarding: Option<&ForwardingState>,
    ) {
        if activated_rgs.is_empty() {
            return;
        }
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut advanced_idents: FastMap<GreSeqIdentity, u32> = FastMap::default();
        let mut visit = |fwd: &ForwardingState| {
            for (&id, ep) in &fwd.tunnel_endpoints {
                if ep.kind != TunnelKind::Gre {
                    continue;
                }
                let ep_rg_active =
                    ep.redundancy_group > 0 && activated_rgs.contains(&ep.redundancy_group);
                let outer_rg_active = fwd
                    .tunnel_outer_egress_rgs
                    .get(&id)
                    .is_some_and(|rg| *rg > 0 && activated_rgs.contains(rg));
                if !ep_rg_active && !outer_rg_active {
                    continue;
                }
                let Some(seq_state) = fwd.parity.gre_seq_states.get(&id) else {
                    continue;
                };
                let ident = GreSeqIdentity::from_endpoint(ep);
                if let Some(&target) = advanced_idents.get(&ident) {
                    seq_state.advance_tx_seq_at_least(target);
                    continue;
                }
                let cached_floor = guard
                    .active
                    .get(&ident)
                    .or_else(|| guard.retired.get(&ident).map(|r| &r.entry))
                    .filter(|e| !Arc::ptr_eq(&e.state, seq_state) && e.state.is_tx_initialized())
                    .map(|e| e.state.current_tx_seq());
                let new_tx = seq_state
                    .advance_tx_seq_for_ha_takeover(cached_floor, GRE_HA_TAKEOVER_SEQ_HEADROOM);
                if let Some(entry) = guard.active.get_mut(&ident) {
                    if !Arc::ptr_eq(&entry.state, seq_state) {
                        entry.state.advance_tx_seq_at_least(new_tx);
                    }
                } else {
                    guard.retired.remove(&ident);
                    guard.active.insert(
                        ident.clone(),
                        GreSeqCacheEntry {
                            state: Arc::clone(seq_state),
                        },
                    );
                }
                advanced_idents.insert(ident, new_tx);
            }
        };
        visit(forwarding);
        if let Some(live) = live_forwarding {
            visit(live);
        }
    }
}
