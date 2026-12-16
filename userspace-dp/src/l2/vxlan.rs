//! RFC 7348 VXLAN overlay encap/decap engine and EVPN FDB runtime (#19576).
//!
//! Architecture & HPC invariants:
//! - Cache-line-isolated (`#[repr(align(64))]`) persistent atomic VXLAN counters
//!   held on [`SharedL2Runtime`] across forwarding-state swaps.
//! - Zero per-packet heap allocation on encap via [`PooledBuffer`]
//!   (`redirect_pool::checkout_with_capacity`) capped to `L2_MAX_FRAME_BYTES = 4096`.
//! - Zero transit UDP/4789 hijacking: packets are intercepted ONLY when
//!   `has_vxlan` is true, destination IP is locally owned AND matches a configured
//!   `(underlay_routing_domain, local_vtep, dst_port)` endpoint tuple.
//! - Overlay-to-overlay split-horizon: all VXLAN remote VTEPs carry
//!   `VXLAN_SPLIT_HORIZON_GROUP` (`0xFFFF`); frames decapsulated from a remote VTEP
//!   NEVER forward or flood back out to another remote VTEP (local ports + BVI only).
//! - RFC 8200 §8.1: UDPv6 outer checksum is ALWAYS computed over the IPv6 pseudo-header
//!   and full UDP+VXLAN+inner payload, mapping 0x0000 -> 0xFFFF (never zero on IPv6).

use super::acl::{L2AclVerdict, L2FrameFields};
use super::fib::{L2Endpoint, L2LearnOutcome, mac_is_learnable};
use super::forward::{
    L2BviNeighborHint, L2BviPunt, L2DropReason, L2TxTarget, MAX_BUM_FLOOD_MEMBERS,
    prepare_egress_member, strip_outer_vlan_for_bvi_pooled,
};
use super::ndp::{
    build_untagged_arp_reply_for_bvi, build_untagged_ndp_advert_for_bvi, parse_arp_request_for_ip,
    parse_ndp_advert_for_bvi, parse_ndp_solicitation,
};
use super::vlan::L2_MAX_FRAME_BYTES;
use super::{BridgeDomainRuntime, L2State, SharedL2Runtime};
use crate::afxdp::cos::redirect_pool::{PooledBuffer, checkout, checkout_with_capacity};
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// Default IANA UDP destination port for VXLAN (RFC 7348 §5).
pub(crate) const VXLAN_DEFAULT_PORT: u16 = 4789;
/// Fixed 8-byte VXLAN header size (RFC 7348 §5).
pub(crate) const VXLAN_HDR_LEN: usize = 8;
/// VXLAN flags byte I-bit (VNI valid).
pub(crate) const VXLAN_FLAG_I: u8 = 0x08;
/// Reserved overlay split-horizon group shared by all remote VTEPs.
pub(crate) const VXLAN_SPLIT_HORIZON_GROUP: u16 = 0xFFFF;
/// Ephemeral UDP source port base/mask for inner-flow ECMP entropy (49152..=65535).
pub(crate) const VXLAN_SRC_PORT_BASE: u16 = 0xC000;
pub(crate) const VXLAN_SRC_PORT_MASK: u16 = 0x3FFF;
/// Base outer L3+UDP+VXLAN+inner-Eth overhead for IPv4 (50B) and IPv6 (70B) underlays.
pub(crate) const VXLAN_IPV4_OVERHEAD: usize = 20 + 8 + VXLAN_HDR_LEN + 14;
pub(crate) const VXLAN_IPV6_OVERHEAD: usize = 40 + 8 + VXLAN_HDR_LEN + 14;

const ETH_HDR_LEN: usize = 14;
const VLAN_TAG_LEN: usize = 4;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_SCTP: u8 = 132;

/// Wire-ready snapshot of aggregate VXLAN dataplane counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct VxlanStatsSnapshot {
    pub(crate) encap_packets: u64,
    pub(crate) encap_bytes: u64,
    pub(crate) decap_packets: u64,
    pub(crate) decap_bytes: u64,
    pub(crate) head_end_replications: u64,
    pub(crate) split_horizon_dropped: u64,
    pub(crate) invalid_header_dropped: u64,
    pub(crate) unknown_vni_dropped: u64,
    pub(crate) underlay_miss_dropped: u64,
    pub(crate) ha_inactive_dropped: u64,
    pub(crate) pmtu_exceeded: u64,
    pub(crate) pmtu_icmp_sent: u64,
    pub(crate) frame_too_large_dropped: u64,
}

/// Cache-line-isolated persistent atomic VXLAN counters shared across workers (#19576).
#[repr(align(64))]
#[derive(Debug, Default)]
pub(crate) struct VxlanAtomicStats {
    pub(crate) encap_packets: AtomicU64,
    pub(crate) encap_bytes: AtomicU64,
    pub(crate) decap_packets: AtomicU64,
    pub(crate) decap_bytes: AtomicU64,
    pub(crate) head_end_replications: AtomicU64,
    pub(crate) split_horizon_dropped: AtomicU64,
    pub(crate) invalid_header_dropped: AtomicU64,
    pub(crate) unknown_vni_dropped: AtomicU64,
    pub(crate) underlay_miss_dropped: AtomicU64,
    pub(crate) ha_inactive_dropped: AtomicU64,
    pub(crate) pmtu_exceeded: AtomicU64,
    pub(crate) pmtu_icmp_sent: AtomicU64,
    pub(crate) frame_too_large_dropped: AtomicU64,
}

impl VxlanAtomicStats {
    #[inline]
    pub(crate) fn snapshot(&self) -> VxlanStatsSnapshot {
        VxlanStatsSnapshot {
            encap_packets: self.encap_packets.load(Ordering::Relaxed),
            encap_bytes: self.encap_bytes.load(Ordering::Relaxed),
            decap_packets: self.decap_packets.load(Ordering::Relaxed),
            decap_bytes: self.decap_bytes.load(Ordering::Relaxed),
            head_end_replications: self.head_end_replications.load(Ordering::Relaxed),
            split_horizon_dropped: self.split_horizon_dropped.load(Ordering::Relaxed),
            invalid_header_dropped: self.invalid_header_dropped.load(Ordering::Relaxed),
            unknown_vni_dropped: self.unknown_vni_dropped.load(Ordering::Relaxed),
            underlay_miss_dropped: self.underlay_miss_dropped.load(Ordering::Relaxed),
            ha_inactive_dropped: self.ha_inactive_dropped.load(Ordering::Relaxed),
            pmtu_exceeded: self.pmtu_exceeded.load(Ordering::Relaxed),
            pmtu_icmp_sent: self.pmtu_icmp_sent.load(Ordering::Relaxed),
            frame_too_large_dropped: self.frame_too_large_dropped.load(Ordering::Relaxed),
        }
    }
}

/// Live dynamic EVPN-learned state for one bridge domain (pushed via `sync_evpn_fdb`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EvpnLiveDomain {
    pub(crate) vni: u32,
    /// Dynamic EVPN IMET remote VTEPs only (excluding static VTEPs).
    pub(crate) remote_vteps: Vec<IpAddr>,
    /// Pre-merged effective remote VTEPs (static + dynamic EVPN), family-matched & deduped.
    pub(crate) merged_vteps: Arc<[IpAddr]>,
    /// Pre-merged O(1) lookup set for zero-alloc decap VTEP validation.
    pub(crate) merged_vtep_set: Arc<FxHashSet<IpAddr>>,
    pub(crate) remote_macs: Vec<([u8; 6], IpAddr)>,
}

/// Precompute a deduplicated, family-matched slice + O(1) hash set of remote VTEPs.
pub(crate) fn build_effective_vtep_index(
    local_vtep: IpAddr,
    static_vteps: &[IpAddr],
    evpn_vteps: &[IpAddr],
) -> (Arc<[IpAddr]>, Arc<FxHashSet<IpAddr>>) {
    let is_v4 = local_vtep.is_ipv4();
    let mut set: FxHashSet<IpAddr> = FxHashSet::with_capacity_and_hasher(
        static_vteps.len() + evpn_vteps.len(),
        Default::default(),
    );
    let mut list: Vec<IpAddr> = Vec::with_capacity(static_vteps.len() + evpn_vteps.len());
    for &ip in static_vteps.iter().chain(evpn_vteps.iter()) {
        if ip.is_ipv4() == is_v4
            && ip != local_vtep
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && set.insert(ip)
        {
            list.push(ip);
        }
    }
    (Arc::from(list.into_boxed_slice()), Arc::new(set))
}

/// Compiled VXLAN overlay runtime binding for one bridge domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VxlanDomainRuntime {
    pub(crate) vni: u32,
    pub(crate) local_vtep: IpAddr,
    pub(crate) dst_port: u16,
    pub(crate) underlay_routing_instance: String,
    pub(crate) underlay_routing_domain: u32,
    pub(crate) underlay_table_v4: String,
    pub(crate) underlay_table_v6: String,
    pub(crate) underlay_rg: i32,
    pub(crate) ingress_node_replication: bool,
    pub(crate) evpn_enabled: bool,
    pub(crate) static_remote_vteps: Vec<IpAddr>,
    pub(crate) snapshot_evpn_vteps: Vec<IpAddr>,
    /// Snapshot-seeded EVPN Type-2 remote MACs kept separate from `bd.static_macs`
    /// so `sync_evpn_fdb` can cleanly withdraw them and never override static/BVI MACs.
    pub(crate) snapshot_evpn_macs: Vec<([u8; 6], IpAddr)>,
    /// Precomputed effective VTEPs (static + snapshot EVPN) for O(1) zero-alloc fallback.
    pub(crate) fallback_vteps: Arc<[IpAddr]>,
    pub(crate) fallback_vtep_set: Arc<FxHashSet<IpAddr>>,
}

impl VxlanDomainRuntime {
    /// Return the precomputed effective remote VTEP slice (zero heap allocation, O(1)).
    #[inline]
    pub(crate) fn effective_remote_vteps(
        &self,
        bd_id: u16,
        runtime: &SharedL2Runtime,
    ) -> Arc<[IpAddr]> {
        if self.evpn_enabled {
            let live = runtime.evpn_domains.load();
            if let Some(dom) = live.get(&bd_id)
                && dom.vni == self.vni
            {
                return Arc::clone(&dom.merged_vteps);
            }
        }
        Arc::clone(&self.fallback_vteps)
    }

    /// O(1), zero-allocation remote VTEP allowlist check for VXLAN decap.
    /// Returns `(has_allowlist, allowed)`.
    /// When `self.evpn_enabled`, never fails open on an empty effective VTEP set (#19663):
    /// EVPN peers are authoritative, so withdrawing the last EVPN peer denies decap.
    #[inline]
    pub(crate) fn check_allowed_remote_vtep(
        &self,
        bd_id: u16,
        runtime: &SharedL2Runtime,
        remote_vtep: IpAddr,
    ) -> (bool, bool) {
        if self.evpn_enabled {
            let live = runtime.evpn_domains.load();
            if let Some(dom) = live.get(&bd_id)
                && dom.vni == self.vni
            {
                return (true, dom.merged_vtep_set.contains(&remote_vtep));
            }
            return (true, self.fallback_vtep_set.contains(&remote_vtep));
        }
        let has = !self.fallback_vtep_set.is_empty();
        (has, !has || self.fallback_vtep_set.contains(&remote_vtep))
    }

    /// Strict O(1), zero-allocation membership check against the effective remote
    /// VTEP set (returns `false` when empty — never fails open, #19663).
    #[inline]
    pub(crate) fn has_effective_remote_vtep(
        &self,
        bd_id: u16,
        runtime: &SharedL2Runtime,
        remote_vtep: IpAddr,
    ) -> bool {
        if self.evpn_enabled {
            let live = runtime.evpn_domains.load();
            if let Some(dom) = live.get(&bd_id)
                && dom.vni == self.vni
            {
                return dom.merged_vtep_set.contains(&remote_vtep);
            }
        }
        self.fallback_vtep_set.contains(&remote_vtep)
    }
}

/// Per-snapshot VXLAN lookup tables embedded in [`L2State`].
#[derive(Clone, Debug, Default)]
pub(crate) struct VxlanState {
    pub(crate) has_vxlan: bool,
    pub(crate) listen_ports: SmallVec<[u16; 4]>,
    pub(crate) local_vtep_ips: FxHashSet<IpAddr>,
    /// Exact local VTEP termination tuples: `(underlay_routing_domain, local_vtep, dst_port) -> underlay_table`.
    pub(crate) endpoint_index: FxHashMap<(u32, IpAddr, u16), String>,
    /// Decap bridge-domain index: `(underlay_routing_domain, vni) -> bd_idx`.
    pub(crate) decap_index: FxHashMap<(u32, u32), u16>,
}

impl VxlanState {
    #[inline]
    pub(crate) fn matches_port(&self, port: u16) -> bool {
        self.has_vxlan && self.listen_ports.contains(&port)
    }

    #[inline]
    pub(crate) fn endpoint_table(
        &self,
        underlay_domain: u32,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> Option<&str> {
        if !self.has_vxlan {
            return None;
        }
        self.endpoint_index
            .get(&(underlay_domain, dst_ip, dst_port))
            .map(String::as_str)
    }

    #[inline]
    pub(crate) fn lookup_decap_bd<'a>(
        &self,
        domains: &'a [BridgeDomainRuntime],
        underlay_domain: u32,
        vni: u32,
    ) -> Option<&'a BridgeDomainRuntime> {
        let &bd_idx = self.decap_index.get(&(underlay_domain, vni))?;
        domains.get(bd_idx as usize)
    }
}

/// Resolved underlay L2+L3 egress parameters for encapsulating a VXLAN packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VxlanUnderlayTarget {
    pub(crate) egress_ifindex: i32,
    pub(crate) tx_ifindex: i32,
    pub(crate) tx_vlan_id: u16,
    pub(crate) src_mac: [u8; 6],
    pub(crate) dst_mac: [u8; 6],
    pub(crate) mtu: usize,
    pub(crate) redundancy_group: i32,
}

/// Failure reason from VXLAN encapsulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VxlanEncapError {
    FamilyMismatch,
    HaInactive,
    FrameTooLarge,
    MtuExceeded {
        underlay_mtu: usize,
        outer_overhead: usize,
        effective_inner_mtu: usize,
    },
    InvalidInnerFrame,
}

/// Reason a local-VTEP VXLAN ingress packet was dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VxlanDropReason {
    InvalidHeader,
    UnknownVni,
    UnauthorizedSource,
    HaInactive,
    SplitHorizon,
    AclDiscard,
    AclPolicer,
    UnderlayFilterDrop,
    NoMembers,
    MalformedInner,
}

/// Action returned by [`evaluate_vxlan_decap`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum VxlanDecapAction {
    /// Packet is NOT addressed to a local VXLAN endpoint (e.g., transit UDP/4789): leave untouched!
    NotVxlan,
    /// Packet matched our local VXLAN endpoint and was dropped fail-closed (counter recorded).
    Drop(VxlanDropReason),
    /// Inner frame targeted the domain's BVI MAC: enter L3 pipeline on `irb_ifindex`.
    BviTerminate {
        irb_ifindex: i32,
        bd_id: u16,
        untagged_frame: PooledBuffer,
    },
    /// Inner frame was a BVI ARP Request or NDP NS: reply must be VXLAN-encapped back to `remote_vtep`.
    BviOverlayReply {
        irb_ifindex: i32,
        bd_id: u16,
        vni: u32,
        remote_vtep: IpAddr,
        reply_inner_frame: Vec<u8>,
        learned_neighbor: Option<L2BviNeighborHint>,
    },
    /// Inner frame switched to one local physical/VLAN bridge member port.
    UnicastLocalTx(L2TxTarget),
    /// Inner BUM frame flooded ONLY to local bridge member ports (overlay split-horizon enforced!),
    /// with optional BVI punt or overlay ARP/NDP reply.
    FloodLocalTx {
        targets: SmallVec<[L2TxTarget; 8]>,
        bvi_punt: Option<L2BviPunt>,
        bvi_overlay_reply: Option<(u16, u32, IpAddr, Vec<u8>, Option<L2BviNeighborHint>)>,
    },
}

/// Walk an inner Ethernet frame, skipping up to two 802.1Q (`0x8100`) / 802.1ad (`0x88a8`)
/// tags (QinQ), and return `(l3_offset, inner_ethertype)`.
#[inline]
pub(crate) fn inner_l3_offset(inner_frame: &[u8]) -> (usize, u16) {
    if inner_frame.len() < ETH_HDR_LEN {
        return (ETH_HDR_LEN, 0);
    }
    let mut off = ETH_HDR_LEN;
    let mut eth_type = u16::from_be_bytes([inner_frame[12], inner_frame[13]]);
    let mut tags = 0u8;
    while (eth_type == ETHERTYPE_VLAN || eth_type == ETHERTYPE_QINQ) && tags < 2 {
        if off + VLAN_TAG_LEN > inner_frame.len() {
            return (off, eth_type);
        }
        eth_type = u16::from_be_bytes([inner_frame[off + 2], inner_frame[off + 3]]);
        off += VLAN_TAG_LEN;
        tags += 1;
    }
    (off, eth_type)
}

#[inline]
fn fmix32(mut h: u32) -> u32 {
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

#[inline]
fn mix3(a: u32, b: u32, c: u32) -> u32 {
    let mut h =
        a.wrapping_mul(0x9e37_79b1) ^ b.wrapping_mul(0x85eb_ca77) ^ c.wrapping_mul(0xc2b2_ae3d);
    h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    fmix32(h)
}

/// Derive a deterministic outer UDP source port in `49152..=65535` (RFC 7348 §5 / RFC 6335)
/// from the inner Ethernet frame for underlay ECMP fan-out:
/// - IPv4/IPv6 TCP/UDP/SCTP (including behind 802.1Q / QinQ tags): 5-tuple hash
/// - IPv4/IPv6 fragments, ICMP, or other L4: fragment-safe L3 3-tuple hash
/// - Non-IP (ARP, etc.): inner dst_mac + src_mac hash
pub(crate) fn vxlan_entropy_src_port(inner_frame: &[u8]) -> u16 {
    let mut h = 0u32;
    if inner_frame.len() >= ETH_HDR_LEN {
        let (l3, eth_type) = inner_l3_offset(inner_frame);
        match eth_type {
            ETHERTYPE_IPV4 if inner_frame.len() >= l3 + 20 && (inner_frame[l3] >> 4) == 4 => {
                let ihl = ((inner_frame[l3] & 0x0f) as usize) * 4;
                if ihl >= 20 && inner_frame.len() >= l3 + ihl {
                    let src = u32::from_be_bytes([
                        inner_frame[l3 + 12],
                        inner_frame[l3 + 13],
                        inner_frame[l3 + 14],
                        inner_frame[l3 + 15],
                    ]);
                    let dst = u32::from_be_bytes([
                        inner_frame[l3 + 16],
                        inner_frame[l3 + 17],
                        inner_frame[l3 + 18],
                        inner_frame[l3 + 19],
                    ]);
                    let proto = inner_frame[l3 + 9];
                    let frag_field = u16::from_be_bytes([inner_frame[l3 + 6], inner_frame[l3 + 7]]);
                    // Fragment-safe: MF bit (0x2000) or non-zero offset (0x1fff) hashes 3-tuple only.
                    let is_fragment = (frag_field & 0x3fff) != 0;
                    let ports = if !is_fragment
                        && matches!(proto, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_SCTP)
                        && inner_frame.len() >= l3 + ihl + 4
                    {
                        u32::from_be_bytes([
                            inner_frame[l3 + ihl],
                            inner_frame[l3 + ihl + 1],
                            inner_frame[l3 + ihl + 2],
                            inner_frame[l3 + ihl + 3],
                        ])
                    } else {
                        0
                    };
                    h = mix3(src, dst, (u32::from(proto) << 16) ^ ports);
                }
            }
            ETHERTYPE_IPV6 if inner_frame.len() >= l3 + 40 && (inner_frame[l3] >> 4) == 6 => {
                let flow_label = u32::from_be_bytes([
                    0,
                    inner_frame[l3 + 1] & 0x0f,
                    inner_frame[l3 + 2],
                    inner_frame[l3 + 3],
                ]);
                let next_hdr = inner_frame[l3 + 6];
                let s0 = u32::from_be_bytes([
                    inner_frame[l3 + 8],
                    inner_frame[l3 + 9],
                    inner_frame[l3 + 10],
                    inner_frame[l3 + 11],
                ]);
                let s1 = u32::from_be_bytes([
                    inner_frame[l3 + 12],
                    inner_frame[l3 + 13],
                    inner_frame[l3 + 14],
                    inner_frame[l3 + 15],
                ]);
                let s2 = u32::from_be_bytes([
                    inner_frame[l3 + 16],
                    inner_frame[l3 + 17],
                    inner_frame[l3 + 18],
                    inner_frame[l3 + 19],
                ]);
                let s3 = u32::from_be_bytes([
                    inner_frame[l3 + 20],
                    inner_frame[l3 + 21],
                    inner_frame[l3 + 22],
                    inner_frame[l3 + 23],
                ]);
                let d0 = u32::from_be_bytes([
                    inner_frame[l3 + 24],
                    inner_frame[l3 + 25],
                    inner_frame[l3 + 26],
                    inner_frame[l3 + 27],
                ]);
                let d1 = u32::from_be_bytes([
                    inner_frame[l3 + 28],
                    inner_frame[l3 + 29],
                    inner_frame[l3 + 30],
                    inner_frame[l3 + 31],
                ]);
                let d2 = u32::from_be_bytes([
                    inner_frame[l3 + 32],
                    inner_frame[l3 + 33],
                    inner_frame[l3 + 34],
                    inner_frame[l3 + 35],
                ]);
                let d3 = u32::from_be_bytes([
                    inner_frame[l3 + 36],
                    inner_frame[l3 + 37],
                    inner_frame[l3 + 38],
                    inner_frame[l3 + 39],
                ]);
                let src_fold = s0 ^ s1.rotate_left(7) ^ s2.rotate_left(13) ^ s3.rotate_left(19);
                let dst_fold = d0 ^ d1.rotate_left(5) ^ d2.rotate_left(11) ^ d3.rotate_left(17);
                let ports = if matches!(next_hdr, IPPROTO_TCP | IPPROTO_UDP | IPPROTO_SCTP)
                    && inner_frame.len() >= l3 + 44
                {
                    u32::from_be_bytes([
                        inner_frame[l3 + 40],
                        inner_frame[l3 + 41],
                        inner_frame[l3 + 42],
                        inner_frame[l3 + 43],
                    ])
                } else {
                    flow_label
                };
                h = mix3(
                    src_fold,
                    dst_fold,
                    (u32::from(next_hdr) << 16) ^ ports ^ flow_label,
                );
            }
            _ => {
                let m0 = u32::from_be_bytes([
                    inner_frame[0],
                    inner_frame[1],
                    inner_frame[2],
                    inner_frame[3],
                ]);
                let m1 = u32::from_be_bytes([
                    inner_frame[4],
                    inner_frame[5],
                    inner_frame[6],
                    inner_frame[7],
                ]);
                let m2 = u32::from_be_bytes([
                    inner_frame[8],
                    inner_frame[9],
                    inner_frame[10],
                    inner_frame[11],
                ]);
                h = mix3(m0, m1, m2);
            }
        }
    }
    VXLAN_SRC_PORT_BASE | ((h as u16) & VXLAN_SRC_PORT_MASK)
}

/// Fast ones-complement fold helper for IPv4 header and UDPv6 checksums.
#[inline]
pub(crate) fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[inline]
pub(crate) fn ones_complement_add_bytes(mut sum: u32, data: &[u8]) -> u32 {
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    sum
}

/// Compute IPv4 header checksum over a 20-byte header with checksum field zeroed.
#[inline]
pub(crate) fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    fold_ones_complement(ones_complement_add_bytes(0, hdr))
}

/// Compute RFC 8200 §8.1 UDP checksum over IPv6 pseudo-header + full UDP segment.
/// Maps a computed zero checksum to `0xFFFF` (RFC 8200 forbids zero UDPv6 checksums).
pub(crate) fn udpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, udp_segment: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = ones_complement_add_bytes(sum, &src.octets());
    sum = ones_complement_add_bytes(sum, &dst.octets());
    let udp_len = udp_segment.len() as u32;
    sum += (udp_len >> 16) & 0xffff;
    sum += udp_len & 0xffff;
    sum += u32::from(IPPROTO_UDP);
    sum = ones_complement_add_bytes(sum, udp_segment);
    let csum = fold_ones_complement(sum);
    if csum == 0 { 0xFFFF } else { csum }
}

/// Encapsulate `inner_frame` into a complete outer Ethernet (+ optional VLAN) +
/// IPv4/IPv6 + UDP + VXLAN frame inside a [`PooledBuffer`] (zero per-packet heap allocs).
#[allow(clippy::too_many_arguments)]
pub(crate) fn encap_vxlan_into_pooled(
    local_vtep: IpAddr,
    remote_vtep: IpAddr,
    vni: u32,
    dst_port: u16,
    underlay: VxlanUnderlayTarget,
    inner_frame: &[u8],
    ha_active: &impl Fn(i32) -> bool,
) -> Result<L2TxTarget, VxlanEncapError> {
    if inner_frame.len() < ETH_HDR_LEN {
        return Err(VxlanEncapError::InvalidInnerFrame);
    }
    if underlay.redundancy_group > 0 && !ha_active(underlay.redundancy_group) {
        return Err(VxlanEncapError::HaInactive);
    }

    let is_v6 = match (local_vtep, remote_vtep) {
        (IpAddr::V4(_), IpAddr::V4(_)) => false,
        (IpAddr::V6(_), IpAddr::V6(_)) => true,
        _ => return Err(VxlanEncapError::FamilyMismatch),
    };

    let outer_vlan_len = if underlay.tx_vlan_id > 0 {
        VLAN_TAG_LEN
    } else {
        0
    };
    let outer_l2_len = ETH_HDR_LEN + outer_vlan_len;
    let outer_l3_len = if is_v6 { 40 } else { 20 };
    let udp_len = 8 + VXLAN_HDR_LEN + inner_frame.len();
    let outer_ip_total_len = outer_l3_len + udp_len;
    let wire_len = outer_l2_len + outer_ip_total_len;

    if wire_len > L2_MAX_FRAME_BYTES
        || udp_len > u16::MAX as usize
        || outer_ip_total_len > u16::MAX as usize
    {
        return Err(VxlanEncapError::FrameTooLarge);
    }

    let underlay_mtu = if underlay.mtu > 0 { underlay.mtu } else { 1500 };
    let (inner_l2_len, _) = inner_l3_offset(inner_frame);
    let inner_vlan_extra = inner_l2_len.saturating_sub(ETH_HDR_LEN);
    let base_overhead = if is_v6 {
        VXLAN_IPV6_OVERHEAD
    } else {
        VXLAN_IPV4_OVERHEAD
    };
    let outer_overhead = base_overhead + outer_vlan_len + inner_vlan_extra;
    let effective_inner_mtu = underlay_mtu.saturating_sub(outer_overhead);
    // Check outer IP packet length against effective underlay MTU (including outer VLAN if any).
    let effective_underlay_ip_cap = underlay_mtu.saturating_sub(outer_vlan_len);
    if outer_ip_total_len > effective_underlay_ip_cap {
        return Err(VxlanEncapError::MtuExceeded {
            underlay_mtu,
            outer_overhead,
            effective_inner_mtu,
        });
    }

    let src_port = vxlan_entropy_src_port(inner_frame);
    let mut pooled: PooledBuffer = checkout_with_capacity(wire_len);
    // Build outer L2 + L3 + UDP + VXLAN headers directly on the stack (<= 74 bytes)
    // and extend the pooled buffer once with the header + inner payload — avoiding a
    // redundant full-frame zero-fill before copying the inner payload.
    let l3_off = outer_l2_len;
    let udp_off = l3_off + outer_l3_len;
    let vx_off = udp_off + 8;
    let inner_off = vx_off + VXLAN_HDR_LEN;
    let mut hdr = [0u8; 74];

    // Outer Ethernet (+ optional 802.1Q VLAN tag).
    hdr[0..6].copy_from_slice(&underlay.dst_mac);
    hdr[6..12].copy_from_slice(&underlay.src_mac);
    let outer_ethertype = if is_v6 {
        ETHERTYPE_IPV6
    } else {
        ETHERTYPE_IPV4
    };
    if underlay.tx_vlan_id > 0 {
        hdr[12..14].copy_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
        hdr[14..16].copy_from_slice(&(underlay.tx_vlan_id & 0x0FFF).to_be_bytes());
        hdr[16..18].copy_from_slice(&outer_ethertype.to_be_bytes());
    } else {
        hdr[12..14].copy_from_slice(&outer_ethertype.to_be_bytes());
    }

    // Write VXLAN 8-byte header (RFC 7348 §5: I-flag 0x08, reserved bytes 0, 24-bit VNI).
    hdr[vx_off] = VXLAN_FLAG_I;
    hdr[vx_off + 4] = ((vni >> 16) & 0xff) as u8;
    hdr[vx_off + 5] = ((vni >> 8) & 0xff) as u8;
    hdr[vx_off + 6] = (vni & 0xff) as u8;

    // Outer UDP header.
    hdr[udp_off..udp_off + 2].copy_from_slice(&src_port.to_be_bytes());
    hdr[udp_off + 2..udp_off + 4].copy_from_slice(&dst_port.to_be_bytes());
    hdr[udp_off + 4..udp_off + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    hdr[udp_off + 6..udp_off + 8].copy_from_slice(&0u16.to_be_bytes());

    match (local_vtep, remote_vtep) {
        (IpAddr::V4(src_v4), IpAddr::V4(dst_v4)) => {
            let ip = &mut hdr[l3_off..l3_off + 20];
            ip[0] = 0x45;
            ip[1] = 0x00;
            ip[2..4].copy_from_slice(&(outer_ip_total_len as u16).to_be_bytes());
            ip[4..6].copy_from_slice(&0u16.to_be_bytes());
            // RFC 6864 §4: set DF=1 (0x4000) when IPv4 ID is atomic/zero to enable PMTU.
            ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
            ip[8] = 64; // TTL
            ip[9] = IPPROTO_UDP;
            ip[10..12].copy_from_slice(&0u16.to_be_bytes());
            ip[12..16].copy_from_slice(&src_v4.octets());
            ip[16..20].copy_from_slice(&dst_v4.octets());
            let csum = ipv4_header_checksum(ip);
            ip[10..12].copy_from_slice(&csum.to_be_bytes());
            // RFC 7348 §5: UDP checksum 0 is permitted for VXLAN over IPv4.
        }
        (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) => {
            let ip = &mut hdr[l3_off..l3_off + 40];
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            ip[6] = IPPROTO_UDP;
            ip[7] = 64; // Hop limit
            ip[8..24].copy_from_slice(&src_v6.octets());
            ip[24..40].copy_from_slice(&dst_v6.octets());
        }
        _ => unreachable!(),
    }

    pooled.buf.clear();
    pooled.buf.extend_from_slice(&hdr[..inner_off]);
    pooled.buf.extend_from_slice(inner_frame);

    if let (IpAddr::V6(src_v6), IpAddr::V6(dst_v6)) = (local_vtep, remote_vtep) {
        let buf = pooled.buf.as_mut_slice();
        // RFC 8200 §8.1: UDPv6 checksum MUST be computed and MUST NOT be zero.
        let csum = udpv6_checksum(src_v6, dst_v6, &buf[udp_off..wire_len]);
        buf[udp_off + 6..udp_off + 8].copy_from_slice(&csum.to_be_bytes());
    }

    Ok(L2TxTarget {
        egress_ifindex: underlay.egress_ifindex,
        bind_ifindex: underlay.tx_ifindex,
        vlan_id: underlay.tx_vlan_id,
        frame_bytes: pooled,
        cos_queue_id: None,
    })
}

/// Parsed outer IP + UDP header of a candidate VXLAN arrival.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VxlanOuterUdp<'a> {
    pub(crate) outer_src: IpAddr,
    pub(crate) outer_dst: IpAddr,
    pub(crate) udp_src_port: u16,
    pub(crate) udp_dst_port: u16,
    pub(crate) udp_payload: &'a [u8],
}

/// Parse outer Ethernet (+ optional 802.1Q/802.1ad) + non-fragmented IPv4/IPv6 + UDP header.
/// Returns `None` for non-UDP, fragmented IP, or truncated frames (never panics).
pub(crate) fn parse_outer_udp(raw_frame: &[u8]) -> Option<VxlanOuterUdp<'_>> {
    let (l3_off, eth_type) = inner_l3_offset(raw_frame);
    match eth_type {
        ETHERTYPE_IPV4 => {
            if raw_frame.len() < l3_off + 20 || (raw_frame[l3_off] >> 4) != 4 {
                return None;
            }
            let ihl = ((raw_frame[l3_off] & 0x0f) as usize) * 4;
            if ihl < 20 || raw_frame.len() < l3_off + ihl + 8 {
                return None;
            }
            let total_len =
                u16::from_be_bytes([raw_frame[l3_off + 2], raw_frame[l3_off + 3]]) as usize;
            if total_len < ihl + 8 || l3_off + total_len > raw_frame.len() {
                return None;
            }
            // Reject fragmented IPv4 outer packets (MF bit or non-zero fragment offset).
            let frag = u16::from_be_bytes([raw_frame[l3_off + 6], raw_frame[l3_off + 7]]);
            if (frag & 0x3fff) != 0 {
                return None;
            }
            if raw_frame[l3_off + 9] != IPPROTO_UDP {
                return None;
            }
            let udp_off = l3_off + ihl;
            let udp_len =
                u16::from_be_bytes([raw_frame[udp_off + 4], raw_frame[udp_off + 5]]) as usize;
            let ip_end = l3_off + total_len;
            if udp_len < 8 || udp_off + udp_len > ip_end {
                return None;
            }
            let src = Ipv4Addr::new(
                raw_frame[l3_off + 12],
                raw_frame[l3_off + 13],
                raw_frame[l3_off + 14],
                raw_frame[l3_off + 15],
            );
            let dst = Ipv4Addr::new(
                raw_frame[l3_off + 16],
                raw_frame[l3_off + 17],
                raw_frame[l3_off + 18],
                raw_frame[l3_off + 19],
            );
            Some(VxlanOuterUdp {
                outer_src: IpAddr::V4(src),
                outer_dst: IpAddr::V4(dst),
                udp_src_port: u16::from_be_bytes([raw_frame[udp_off], raw_frame[udp_off + 1]]),
                udp_dst_port: u16::from_be_bytes([raw_frame[udp_off + 2], raw_frame[udp_off + 3]]),
                udp_payload: &raw_frame[udp_off + 8..udp_off + udp_len],
            })
        }
        ETHERTYPE_IPV6 => {
            if raw_frame.len() < l3_off + 48 || (raw_frame[l3_off] >> 4) != 6 {
                return None;
            }
            if raw_frame[l3_off + 6] != IPPROTO_UDP {
                return None;
            }
            let payload_len =
                u16::from_be_bytes([raw_frame[l3_off + 4], raw_frame[l3_off + 5]]) as usize;
            if payload_len < 8 || l3_off + 40 + payload_len > raw_frame.len() {
                return None;
            }
            let udp_off = l3_off + 40;
            let udp_len =
                u16::from_be_bytes([raw_frame[udp_off + 4], raw_frame[udp_off + 5]]) as usize;
            let udp_csum = u16::from_be_bytes([raw_frame[udp_off + 6], raw_frame[udp_off + 7]]);
            // RFC 8200 §8.1: UDPv6 zero checksum MUST be discarded on receipt.
            if udp_csum == 0 {
                return None;
            }
            let ip_end = l3_off + 40 + payload_len;
            if udp_len < 8 || udp_off + udp_len > ip_end {
                return None;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&raw_frame[l3_off + 8..l3_off + 24]);
            d.copy_from_slice(&raw_frame[l3_off + 24..l3_off + 40]);
            Some(VxlanOuterUdp {
                outer_src: IpAddr::V6(Ipv6Addr::from(s)),
                outer_dst: IpAddr::V6(Ipv6Addr::from(d)),
                udp_src_port: u16::from_be_bytes([raw_frame[udp_off], raw_frame[udp_off + 1]]),
                udp_dst_port: u16::from_be_bytes([raw_frame[udp_off + 2], raw_frame[udp_off + 3]]),
                udp_payload: &raw_frame[udp_off + 8..udp_off + udp_len],
            })
        }
        _ => None,
    }
}

/// Extract the exact decapsulated inner Ethernet frame slice from a validated
/// outer VXLAN Ethernet frame (honoring outer VLAN tags, IPv4/IPv6 headers,
/// and UDP length trimming). Used on armed-only BVI capture cold paths.
#[inline]
pub(crate) fn vxlan_inner_eth_slice(raw_frame: &[u8]) -> &[u8] {
    parse_outer_udp(raw_frame)
        .and_then(|outer| outer.udp_payload.get(VXLAN_HDR_LEN..))
        .unwrap_or(&[])
}

/// Evaluate an incoming outer Ethernet frame for RFC 7348 VXLAN decapsulation.
///
/// Guarantees:
/// - **Zero transit UDP/4789 hijacking**: returns [`VxlanDecapAction::NotVxlan`] immediately
///   unless `owns_dst_ip(outer_dst)` is true AND `(underlay_domain, outer_dst, udp_dst_port)`
///   is a registered local VXLAN endpoint.
/// - **Strict RFC 7348 header validation**: checks length >= 22B (8B VXLAN + 14B inner Eth),
///   I-flag == 1, all reserved flag/header bytes == 0, and VNI in `1..=16_777_215`.
/// - **Overlay-to-overlay split-horizon**: decapsulated frames NEVER forward or flood to
///   another remote VTEP (only local physical/VLAN ports and local BVI).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_vxlan_decap(
    l2_state: &L2State,
    runtime: &SharedL2Runtime,
    underlay_domain: u32,
    ingress_rg: i32,
    raw_frame: &[u8],
    now_ns: u64,
    owns_dst_ip_in_table: impl Fn(IpAddr, &str) -> bool,
    ha_active: impl Fn(i32) -> bool,
) -> VxlanDecapAction {
    evaluate_vxlan_decap_with_filter(
        l2_state,
        runtime,
        underlay_domain,
        ingress_rg,
        raw_frame,
        now_ns,
        owns_dst_ip_in_table,
        ha_active,
        || true,
    )
}

/// #20027: VXLAN decapsulation with an underlay interface input-filter gate
/// invoked ONLY after confirming the packet targets a configured local VTEP on
/// the VXLAN UDP port, and BEFORE any VXLAN/FDB/L2/BVI side effects.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_vxlan_decap_with_filter(
    l2_state: &L2State,
    runtime: &SharedL2Runtime,
    underlay_domain: u32,
    ingress_rg: i32,
    raw_frame: &[u8],
    now_ns: u64,
    owns_dst_ip_in_table: impl Fn(IpAddr, &str) -> bool,
    ha_active: impl Fn(i32) -> bool,
    mut underlay_filter_allows: impl FnMut() -> bool,
) -> VxlanDecapAction {
    if !l2_state.vxlan.has_vxlan {
        return VxlanDecapAction::NotVxlan;
    }
    let Some(outer) = parse_outer_udp(raw_frame) else {
        return VxlanDecapAction::NotVxlan;
    };
    if !l2_state.vxlan.matches_port(outer.udp_dst_port) {
        return VxlanDecapAction::NotVxlan;
    }
    // CRITICAL transit guard: NEVER hijack transit UDP/4789 traffic not destined to our
    // own configured local VTEP interface IP in the matching underlay routing domain/table!
    let Some(underlay_table) =
        l2_state
            .vxlan
            .endpoint_table(underlay_domain, outer.outer_dst, outer.udp_dst_port)
    else {
        return VxlanDecapAction::NotVxlan;
    };
    if !owns_dst_ip_in_table(outer.outer_dst, underlay_table) {
        return VxlanDecapAction::NotVxlan;
    }
    // #20027: evaluate underlay interface input filter before any VXLAN decap,
    // counter mutation, FDB learning, bridging, or BVI termination.
    if !underlay_filter_allows() {
        return VxlanDecapAction::Drop(VxlanDropReason::UnderlayFilterDrop);
    }

    // Packet is addressed to our local VXLAN endpoint: fail-closed from here on.
    let payload = outer.udp_payload;
    if payload.len() < VXLAN_HDR_LEN + ETH_HDR_LEN {
        runtime
            .vxlan_stats
            .invalid_header_dropped
            .fetch_add(1, Ordering::Relaxed);
        return VxlanDecapAction::Drop(VxlanDropReason::InvalidHeader);
    }

    // Strict RFC 7348 §5 header checks: I-bit MUST be set; all reserved bits/bytes MUST be 0.
    let flags = payload[0];
    if flags != VXLAN_FLAG_I
        || payload[1] != 0
        || payload[2] != 0
        || payload[3] != 0
        || payload[7] != 0
    {
        runtime
            .vxlan_stats
            .invalid_header_dropped
            .fetch_add(1, Ordering::Relaxed);
        return VxlanDecapAction::Drop(VxlanDropReason::InvalidHeader);
    }

    let vni = (u32::from(payload[4]) << 16) | (u32::from(payload[5]) << 8) | u32::from(payload[6]);
    if vni == 0 {
        runtime
            .vxlan_stats
            .invalid_header_dropped
            .fetch_add(1, Ordering::Relaxed);
        return VxlanDecapAction::Drop(VxlanDropReason::InvalidHeader);
    }

    let Some(bd) = l2_state
        .vxlan
        .lookup_decap_bd(&l2_state.domains, underlay_domain, vni)
    else {
        runtime
            .vxlan_stats
            .unknown_vni_dropped
            .fetch_add(1, Ordering::Relaxed);
        return VxlanDecapAction::Drop(VxlanDropReason::UnknownVni);
    };
    let Some(vx) = bd.vxlan.as_ref() else {
        runtime
            .vxlan_stats
            .unknown_vni_dropped
            .fetch_add(1, Ordering::Relaxed);
        return VxlanDecapAction::Drop(VxlanDropReason::UnknownVni);
    };
    if vx.local_vtep != outer.outer_dst || vx.dst_port != outer.udp_dst_port {
        runtime
            .vxlan_stats
            .unknown_vni_dropped
            .fetch_add(1, Ordering::Relaxed);
        return VxlanDecapAction::Drop(VxlanDropReason::UnknownVni);
    }

    // Lease-aware HA active-RG gate on both ingress underlay RG and configured VTEP RG.
    if (ingress_rg > 0 && !ha_active(ingress_rg))
        || (vx.underlay_rg > 0 && !ha_active(vx.underlay_rg))
    {
        runtime
            .vxlan_stats
            .ha_inactive_dropped
            .fetch_add(1, Ordering::Relaxed);
        runtime.stats.inc_drop(L2DropReason::HaInactive);
        return VxlanDecapAction::Drop(VxlanDropReason::HaInactive);
    }

    // Validate underlay source IP: reject self/unspecified/multicast/loopback and enforce
    // configured/EVPN remote VTEP allowlist when populated.
    let remote_vtep = outer.outer_src;
    if remote_vtep == vx.local_vtep
        || remote_vtep.is_unspecified()
        || remote_vtep.is_multicast()
        || remote_vtep.is_loopback()
    {
        runtime
            .vxlan_stats
            .invalid_header_dropped
            .fetch_add(1, Ordering::Relaxed);
        return VxlanDecapAction::Drop(VxlanDropReason::UnauthorizedSource);
    }
    let (_has_allowlist, vtep_allowed) =
        vx.check_allowed_remote_vtep(bd.bd_id, runtime, remote_vtep);
    if !vtep_allowed {
        runtime
            .vxlan_stats
            .invalid_header_dropped
            .fetch_add(1, Ordering::Relaxed);
        return VxlanDecapAction::Drop(VxlanDropReason::UnauthorizedSource);
    }

    let inner_frame = &payload[VXLAN_HDR_LEN..];
    let Some(fields) = L2FrameFields::parse(inner_frame) else {
        runtime
            .vxlan_stats
            .invalid_header_dropped
            .fetch_add(1, Ordering::Relaxed);
        return VxlanDecapAction::Drop(VxlanDropReason::MalformedInner);
    };

    // Bridge-domain input L2 ACL applies to decapsulated inner frames as well.
    if let Some(filter_idx) = bd.filter_input {
        match l2_state.acls.evaluate(filter_idx, &fields, now_ns) {
            L2AclVerdict::Accept => {}
            L2AclVerdict::Discard => {
                runtime.stats.inc_drop(L2DropReason::AclDiscard);
                return VxlanDecapAction::Drop(VxlanDropReason::AclDiscard);
            }
            L2AclVerdict::PolicerDiscard => {
                runtime.stats.inc_drop(L2DropReason::AclPolicer);
                return VxlanDecapAction::Drop(VxlanDropReason::AclPolicer);
            }
        }
    }

    runtime
        .vxlan_stats
        .decap_packets
        .fetch_add(1, Ordering::Relaxed);
    runtime
        .vxlan_stats
        .decap_bytes
        .fetch_add(inner_frame.len() as u64, Ordering::Relaxed);

    // Learn inner source MAC as overlay-learned behind `(vni, remote_vtep)` with
    // `VXLAN_SPLIT_HORIZON_GROUP` so overlay-to-overlay forwarding is structurally impossible,
    // carrying `underlay_rg` (or `ingress_rg`) so `purge_rg` clears it on HA demotion.
    let overlay_rg = if vx.underlay_rg > 0 {
        vx.underlay_rg
    } else {
        ingress_rg.max(0)
    };
    let overlay_ep = L2Endpoint::RemoteVtep {
        vni,
        vtep_ip: remote_vtep,
        split_horizon_group: VXLAN_SPLIT_HORIZON_GROUP,
        redundancy_group: overlay_rg,
    };
    match runtime
        .fib
        .learn(bd.bd_id, fields.src_mac, overlay_ep, now_ns)
    {
        L2LearnOutcome::Learned => {
            runtime.stats.local().learned.fetch_add(1, Ordering::Relaxed);
        }
        L2LearnOutcome::Moved { .. } => {
            runtime.stats.local().moved.fetch_add(1, Ordering::Relaxed);
        }
        L2LearnOutcome::TableFull => {
            runtime.stats.local().learn_full.fetch_add(1, Ordering::Relaxed);
        }
        L2LearnOutcome::Refreshed
        | L2LearnOutcome::StaticProtected
        | L2LearnOutcome::InvalidSourceMac => {}
    }

    let is_bum = (fields.dst_mac[0] & 0x01) != 0;
    if !is_bum {
        // 1. Check BVI unicast termination / unicast ARP/NDP refresh.
        if let Some(bvi) = &bd.bvi
            && fields.dst_mac == bvi.mac
        {
            if bvi.redundancy_group > 0 && !ha_active(bvi.redundancy_group) {
                runtime
                    .vxlan_stats
                    .ha_inactive_dropped
                    .fetch_add(1, Ordering::Relaxed);
                runtime.stats.inc_drop(L2DropReason::HaInactive);
                return VxlanDecapAction::Drop(VxlanDropReason::HaInactive);
            }
            if let Some((reply_frame, hint)) =
                try_build_bvi_overlay_control_reply(bvi, inner_frame, runtime)
            {
                return VxlanDecapAction::BviOverlayReply {
                    irb_ifindex: bvi.irb_ifindex,
                    bd_id: bd.bd_id,
                    vni,
                    remote_vtep,
                    reply_inner_frame: reply_frame,
                    learned_neighbor: hint,
                };
            }
            runtime.stats.local().bvi_punt.fetch_add(1, Ordering::Relaxed);
            let untagged =
                strip_outer_vlan_for_bvi_pooled(inner_frame).unwrap_or_else(|| checkout(inner_frame));
            return VxlanDecapAction::BviTerminate {
                irb_ifindex: bvi.irb_ifindex,
                bd_id: bd.bd_id,
                untagged_frame: untagged,
            };
        }

        // 2. Known-unicast lookup in L2Fib.
        if let Some((dst_ep, _)) = runtime.fib.lookup(bd.bd_id, fields.dst_mac) {
            match dst_ep {
                // OVERLAY-TO-OVERLAY SPLIT-HORIZON: NEVER forward a VXLAN-decapped frame
                // back out to another VXLAN VTEP!
                L2Endpoint::RemoteVtep { .. } => {
                    runtime
                        .vxlan_stats
                        .split_horizon_dropped
                        .fetch_add(1, Ordering::Relaxed);
                    runtime.stats.inc_drop(L2DropReason::SplitHorizon);
                    return VxlanDecapAction::Drop(VxlanDropReason::SplitHorizon);
                }
                L2Endpoint::Bvi { irb_ifindex } => {
                    if let Some(bvi) = &bd.bvi {
                        if bvi.redundancy_group > 0 && !ha_active(bvi.redundancy_group) {
                            runtime
                                .vxlan_stats
                                .ha_inactive_dropped
                                .fetch_add(1, Ordering::Relaxed);
                            runtime.stats.inc_drop(L2DropReason::HaInactive);
                            return VxlanDecapAction::Drop(VxlanDropReason::HaInactive);
                        }
                        if let Some((reply_frame, hint)) =
                            try_build_bvi_overlay_control_reply(bvi, inner_frame, runtime)
                        {
                            return VxlanDecapAction::BviOverlayReply {
                                irb_ifindex: bvi.irb_ifindex,
                                bd_id: bd.bd_id,
                                vni,
                                remote_vtep,
                                reply_inner_frame: reply_frame,
                                learned_neighbor: hint,
                            };
                        }
                    }
                    runtime.stats.local().bvi_punt.fetch_add(1, Ordering::Relaxed);
                    let untagged = strip_outer_vlan_for_bvi_pooled(inner_frame)
                        .unwrap_or_else(|| checkout(inner_frame));
                    return VxlanDecapAction::BviTerminate {
                        irb_ifindex,
                        bd_id: bd.bd_id,
                        untagged_frame: untagged,
                    };
                }
                L2Endpoint::LocalPort { .. } => {
                    if let Some(dst_member) = bd.find_member_by_endpoint(dst_ep) {
                        return match prepare_egress_member(
                            l2_state,
                            bd,
                            dst_member,
                            inner_frame,
                            now_ns,
                            &ha_active,
                        ) {
                            Ok(target) => {
                                runtime.stats.local().known_unicast.fetch_add(1, Ordering::Relaxed);
                                VxlanDecapAction::UnicastLocalTx(target)
                            }
                            Err((reason, _)) => {
                                runtime.stats.inc_drop(reason);
                                VxlanDecapAction::Drop(map_l2_drop_to_vxlan(reason))
                            }
                        };
                    }
                }
            }
        }
    }

    // 3. BUM / unknown-unicast flood to LOCAL bridge ports ONLY (strict overlay split-horizon!).
    runtime.stats.local().flooded.fetch_add(1, Ordering::Relaxed);
    let mut bvi_punt: Option<L2BviPunt> = None;
    let mut bvi_overlay_reply: Option<(u16, u32, IpAddr, Vec<u8>, Option<L2BviNeighborHint>)> =
        None;
    if is_bum
        && let Some(bvi) = &bd.bvi
        && (bvi.redundancy_group <= 0 || ha_active(bvi.redundancy_group))
    {
        if let Some((reply_frame, hint)) =
            try_build_bvi_overlay_control_reply(bvi, inner_frame, runtime)
        {
            bvi_overlay_reply = Some((bd.bd_id, vni, remote_vtep, reply_frame, hint));
        } else {
            let learned_neighbor =
                parse_ndp_advert_for_bvi(inner_frame).map(|na| L2BviNeighborHint {
                    irb_ifindex: bvi.irb_ifindex,
                    ip: IpAddr::V6(na.target_ip),
                    mac: na.target_mac,
                });
            runtime.stats.local().bvi_punt.fetch_add(1, Ordering::Relaxed);
            bvi_punt = Some(L2BviPunt {
                irb_ifindex: bvi.irb_ifindex,
                bd_id: bd.bd_id,
                control_reply: None,
                learned_neighbor,
                punt_to_l3: true,
            });
        }
    }

    let mut targets: SmallVec<[L2TxTarget; 8]> = SmallVec::new();
    for member in &bd.members {
        if member.remote_vtep.is_some() || member.split_horizon_group == VXLAN_SPLIT_HORIZON_GROUP {
            runtime
                .vxlan_stats
                .split_horizon_dropped
                .fetch_add(1, Ordering::Relaxed);
            continue;
        }
        if targets.len() >= MAX_BUM_FLOOD_MEMBERS {
            runtime.stats.local().flood_capped.fetch_add(1, Ordering::Relaxed);
            break;
        }
        match prepare_egress_member(l2_state, bd, member, inner_frame, now_ns, &ha_active) {
            Ok(target) => targets.push(target),
            Err((reason, _)) => runtime.stats.inc_drop(reason),
        }
    }

    if targets.is_empty() && bvi_punt.is_none() && bvi_overlay_reply.is_none() {
        runtime.stats.inc_drop(L2DropReason::NoMembers);
        return VxlanDecapAction::Drop(VxlanDropReason::NoMembers);
    }
    if !targets.is_empty() {
        runtime
            .stats
            .local()
            .flood_copies
            .fetch_add(targets.len() as u64, Ordering::Relaxed);
    }
    VxlanDecapAction::FloodLocalTx {
        targets,
        bvi_punt,
        bvi_overlay_reply,
    }
}

fn try_build_bvi_overlay_control_reply(
    bvi: &super::L2BviRuntime,
    inner_frame: &[u8],
    runtime: &SharedL2Runtime,
) -> Option<(Vec<u8>, Option<L2BviNeighborHint>)> {
    if let Some(req) = parse_arp_request_for_ip(inner_frame)
        && bvi.ipv4_addrs.contains(&req.target_ip)
    {
        if !mac_is_learnable(req.sender_mac) {
            return None;
        }
        let reply = build_untagged_arp_reply_for_bvi(req, bvi.mac, req.target_ip);
        runtime
            .stats
            .local()
            .bvi_arp_replied
            .fetch_add(1, Ordering::Relaxed);
        runtime.stats.local().bvi_punt.fetch_add(1, Ordering::Relaxed);
        let hint = Some(L2BviNeighborHint {
            irb_ifindex: bvi.irb_ifindex,
            ip: IpAddr::V4(req.sender_ip),
            mac: req.sender_mac,
        });
        return Some((reply.to_vec(), hint));
    }
    if let Some(ns) = parse_ndp_solicitation(inner_frame)
        && bvi.ipv6_addrs.contains(&ns.target_ip)
    {
        let reply = build_untagged_ndp_advert_for_bvi(ns, bvi.mac);
        runtime
            .stats
            .local()
            .bvi_arp_replied
            .fetch_add(1, Ordering::Relaxed);
        runtime.stats.local().bvi_punt.fetch_add(1, Ordering::Relaxed);
        let hint = (!ns.src_ip.is_unspecified()).then_some(L2BviNeighborHint {
            irb_ifindex: bvi.irb_ifindex,
            ip: IpAddr::V6(ns.src_ip),
            mac: ns.sender_mac,
        });
        return Some((reply.to_vec(), hint));
    }
    None
}

fn map_l2_drop_to_vxlan(reason: L2DropReason) -> VxlanDropReason {
    match reason {
        L2DropReason::AclDiscard => VxlanDropReason::AclDiscard,
        L2DropReason::AclPolicer => VxlanDropReason::AclPolicer,
        L2DropReason::HaInactive => VxlanDropReason::HaInactive,
        L2DropReason::SplitHorizon | L2DropReason::Hairpin => VxlanDropReason::SplitHorizon,
        L2DropReason::NoMembers | L2DropReason::MtuExceeded => VxlanDropReason::NoMembers,
        L2DropReason::VlanRewrite | L2DropReason::Malformed => VxlanDropReason::MalformedInner,
    }
}
