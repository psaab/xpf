// Per-RX-batch stack-local memos for ingress interface metadata, flat HA
// activeness/lease lookup, and non-TLS policy hit coalescing.
//
// All state here lives strictly on the stack of one
// `poll_binding_process_descriptor_in_view` invocation and never outlives a
// single RX batch, preserving exact HA failover and forwarding-snapshot
// semantics without cross-packet stale state or heap allocations.

use std::collections::BTreeMap;

use crate::afxdp::forwarding::{
    fabric_for_ingress, ingress_is_fabric, ingress_is_fabric_overlay,
    ingress_routing_domain_with_logical, resolve_ingress_logical_ifindex, unknown_ingress_vlan,
};
use crate::afxdp::types::{ForwardingState, HAForwardingLease, HAGroupRuntime};

/// Compact per-RX-batch feature bitmask read once from `&ForwardingState`
/// before the descriptor loop.
///
/// Hoists batch-invariant feature checks (including relaxed atomic loads for
/// `pktio.has_bonds()`, `tailscale.is_claimed_fast()`, and `lb.has_vips()`)
/// into a single 32-bit register so the per-packet fast path pays zero atomic
/// loads and collapses all flow-cache encapsulation detour checks into one
/// bitmask test when none are configured.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct BatchFeatureFlags(u32);

const _: () = assert!(std::mem::size_of::<BatchFeatureFlags>() == 4);
const _: () = assert!(std::mem::align_of::<BatchFeatureFlags>() == 4);

impl BatchFeatureFlags {
    const HAS_BONDS: u32 = 1 << 0;
    const HAS_BRIDGE_DOMAINS: u32 = 1 << 1;
    const HAS_QINQ_INGRESS: u32 = 1 << 2;
    const HAS_QINQ_EGRESS: u32 = 1 << 3;
    const HAS_MPLS: u32 = 1 << 4;
    const HAS_VXLAN: u32 = 1 << 5;
    const HAS_TAILSCALE: u32 = 1 << 6;
    const HAS_LB_VIPS: u32 = 1 << 7;
    const HAS_LOOPBACK_PEERS: u32 = 1 << 8;
    const HAS_WG_TUNNELS: u32 = 1 << 9;
    const HAS_GRE_DECAP: u32 = 1 << 10;

    /// Combined mask for all encapsulation/detour checks consulted by
    /// `flow_cache_hit_encap_requires_pending_forward_with_features`.
    const ENCAP_DETOUR_MASK: u32 =
        Self::HAS_TAILSCALE | Self::HAS_QINQ_EGRESS | Self::HAS_LOOPBACK_PEERS | Self::HAS_MPLS;

    #[inline]
    pub(in crate::afxdp) fn from_forwarding(forwarding: &ForwardingState) -> Self {
        let mut bits = 0u32;
        if forwarding.pktio.as_ref().is_some_and(|p| p.has_bonds()) {
            bits |= Self::HAS_BONDS;
        }
        if forwarding.l2.has_bridge_domains {
            bits |= Self::HAS_BRIDGE_DOMAINS;
        }
        if !forwarding.parity.qinq_to_logical.is_empty() {
            bits |= Self::HAS_QINQ_INGRESS;
        }
        if !forwarding.parity.qinq_egress.is_empty() {
            bits |= Self::HAS_QINQ_EGRESS;
        }
        if forwarding.has_mpls {
            bits |= Self::HAS_MPLS;
        }
        if forwarding.has_vxlan {
            bits |= Self::HAS_VXLAN;
        }
        if forwarding.tailscale.is_claimed_fast() {
            bits |= Self::HAS_TAILSCALE;
        }
        if forwarding.lb.as_ref().is_some_and(|lb| lb.has_vips()) {
            bits |= Self::HAS_LB_VIPS;
        }
        if !forwarding.parity.loopback_peers.is_empty() {
            bits |= Self::HAS_LOOPBACK_PEERS;
        }
        if forwarding.has_wg_tunnels {
            bits |= Self::HAS_WG_TUNNELS;
        }
        if !forwarding.gre_decap_index.is_empty() {
            bits |= Self::HAS_GRE_DECAP;
        }
        Self(bits)
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_bonds(self) -> bool {
        (self.0 & Self::HAS_BONDS) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_bridge_domains(self) -> bool {
        (self.0 & Self::HAS_BRIDGE_DOMAINS) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_qinq_ingress(self) -> bool {
        (self.0 & Self::HAS_QINQ_INGRESS) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_qinq_egress(self) -> bool {
        (self.0 & Self::HAS_QINQ_EGRESS) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_mpls(self) -> bool {
        (self.0 & Self::HAS_MPLS) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_vxlan(self) -> bool {
        (self.0 & Self::HAS_VXLAN) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_tailscale(self) -> bool {
        (self.0 & Self::HAS_TAILSCALE) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_lb_vips(self) -> bool {
        (self.0 & Self::HAS_LB_VIPS) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_loopback_peers(self) -> bool {
        (self.0 & Self::HAS_LOOPBACK_PEERS) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_wg_or_tailscale(self) -> bool {
        (self.0 & (Self::HAS_WG_TUNNELS | Self::HAS_TAILSCALE)) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_gre_decap(self) -> bool {
        (self.0 & Self::HAS_GRE_DECAP) != 0
    }

    #[inline(always)]
    pub(in crate::afxdp) fn has_any_encap_detour(self) -> bool {
        (self.0 & Self::ENCAP_DETOUR_MASK) != 0
    }
}

const BATCH_HA_INLINE_RGS: usize = 16;

/// Flat stack-local snapshot of `&worker_ctx.ha_state` for a single RX batch.
/// RG IDs `0..16` resolve in O(1) via direct array indexing with zero BTreeMap
/// walks; any RG ID outside `0..16` falls back verbatim to `ha_state.get()`.
#[derive(Clone, Copy)]
pub(in crate::afxdp) struct BatchHaTable<'a> {
    ha_state: &'a BTreeMap<i32, HAGroupRuntime>,
    /// `(active, active_lease_until_secs)` for RG IDs `0..16`.
    slots: [(bool, u64); BATCH_HA_INLINE_RGS],
    is_empty: bool,
}

impl<'a> BatchHaTable<'a> {
    #[inline]
    pub(in crate::afxdp) fn from_map(ha_state: &'a BTreeMap<i32, HAGroupRuntime>) -> Self {
        let mut slots = [(false, 0u64); BATCH_HA_INLINE_RGS];
        let is_empty = ha_state.is_empty();
        if !is_empty {
            for (&rg_id, &group) in ha_state {
                if rg_id >= 0 && (rg_id as usize) < BATCH_HA_INLINE_RGS {
                    let lease_until = match group.lease {
                        HAForwardingLease::ActiveUntil(until) if group.active => until,
                        _ => 0,
                    };
                    slots[rg_id as usize] = (group.active, lease_until);
                }
            }
        }
        Self {
            ha_state,
            slots,
            is_empty,
        }
    }

    #[inline]
    pub(in crate::afxdp) fn is_empty(&self) -> bool {
        self.is_empty
    }

    #[inline]
    pub(in crate::afxdp) fn current_lease_until(&self, owner_rg_id: i32) -> u64 {
        if self.is_empty {
            return 0;
        }
        if owner_rg_id >= 0 && (owner_rg_id as usize) < BATCH_HA_INLINE_RGS {
            return self.slots[owner_rg_id as usize].1;
        }
        self.ha_state
            .get(&owner_rg_id)
            .map(|group| match group.lease {
                HAForwardingLease::ActiveUntil(until) if group.active => until,
                _ => 0,
            })
            .unwrap_or(0)
    }

    #[inline]
    pub(in crate::afxdp) fn is_forwarding_active(&self, rg_id: i32, now_secs: u64) -> bool {
        if self.is_empty {
            return false;
        }
        if rg_id >= 0 && (rg_id as usize) < BATCH_HA_INLINE_RGS {
            let (active, until) = self.slots[rg_id as usize];
            return active && until != 0 && now_secs <= until;
        }
        self.ha_state
            .get(&rg_id)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
    }
}

/// Cached pure-function ingress metadata for one `(ingress_ifindex, ingress_vlan_id)`
/// key within a single RX batch under an immutable `ForwardingState`.
#[derive(Clone, Copy, Default)]
pub(super) struct BatchIngressEntry {
    pub(super) unknown_vlan: bool,
    pub(super) logical_ifindex: i32,
    pub(super) fabric_link_ingress: bool,
    pub(super) expected_dst_mac: Option<[u8; 6]>,
    pub(super) has_vrrp_vmacs: bool,
    pub(super) base_routing_domain: u32,
    pub(super) is_fabric_overlay: bool,
}

const _: () = assert!(std::mem::size_of::<BatchIngressEntry>() <= 32);

impl BatchIngressEntry {
    /// Exact mirror of `ingress_destination_mac_accepted_with_logical`.
    #[inline]
    pub(super) fn dst_mac_accepted(&self, forwarding: &ForwardingState, frame: &[u8]) -> bool {
        let Some(dst_mac) = frame.get(..6) else {
            return false;
        };
        if dst_mac[0] & 1 != 0 {
            return true;
        }
        if let Some(expected) = self.expected_dst_mac
            && dst_mac == expected
        {
            return true;
        }
        if self.has_vrrp_vmacs
            && let Some(vmacs) = forwarding.parity.vrrp_vmacs_for_logical(self.logical_ifindex)
            && vmacs.contains(dst_mac)
        {
            return true;
        }
        false
    }
}

/// 1-entry stack-local ingress metadata memo keyed by
/// `(ingress_ifindex, ingress_vlan_id, logical_override)`.
#[derive(Clone, Copy, Default)]
pub(super) struct BatchIngressMemo {
    key: (i32, u16, i32),
    valid: bool,
    entry: BatchIngressEntry,
}

impl BatchIngressMemo {
    #[inline]
    pub(super) fn resolve_with_logical(
        &mut self,
        forwarding: &ForwardingState,
        ingress_ifindex: i32,
        ingress_vlan_id: u16,
        logical_override: Option<i32>,
    ) -> BatchIngressEntry {
        let key = (ingress_ifindex, ingress_vlan_id, logical_override.unwrap_or(0));
        if self.valid && self.key == key {
            return self.entry;
        }
        let unknown_vlan = if logical_override.is_some() {
            false
        } else {
            unknown_ingress_vlan(forwarding, ingress_ifindex, ingress_vlan_id)
        };
        let logical_ifindex = logical_override.unwrap_or_else(|| {
            resolve_ingress_logical_ifindex(forwarding, ingress_ifindex, ingress_vlan_id)
                .unwrap_or(ingress_ifindex)
        });
        let fabric_link_ingress = ingress_is_fabric(forwarding, ingress_ifindex);
        let expected_dst_mac = forwarding
            .egress
            .get(&logical_ifindex)
            .map(|egress| egress.src_mac)
            .filter(|mac| *mac != [0; 6])
            .or_else(|| {
                if logical_ifindex != ingress_ifindex {
                    forwarding
                        .egress
                        .get(&ingress_ifindex)
                        .map(|egress| egress.src_mac)
                        .filter(|mac| *mac != [0; 6])
                } else {
                    None
                }
            })
            .or_else(|| {
                fabric_for_ingress(forwarding, ingress_ifindex)
                    .map(|fabric| fabric.local_mac)
                    .filter(|mac| *mac != [0; 6])
            });
        let has_vrrp_vmacs = forwarding
            .parity
            .vrrp_vmacs_for_logical(logical_ifindex)
            .is_some();
        let base_routing_domain =
            ingress_routing_domain_with_logical(forwarding, logical_ifindex, None);
        let is_fabric_overlay = ingress_is_fabric_overlay(forwarding, ingress_ifindex);
        let entry = BatchIngressEntry {
            unknown_vlan,
            logical_ifindex,
            fabric_link_ingress,
            expected_dst_mac,
            has_vrrp_vmacs,
            base_routing_domain,
            is_fabric_overlay,
        };
        self.key = key;
        self.valid = true;
        self.entry = entry;
        entry
    }
}

#[cfg(test)]
mod tests_vrrp_batch_memo_20933 {
    use super::*;
    use crate::afxdp::types::{EgressInterface, VrrpVmacSet};

    #[test]
    fn batch_ingress_memo_dst_mac_accepted_scoped_to_logical_ifindex_20933() {
        assert!(std::mem::size_of::<BatchIngressEntry>() <= 32);
        assert_eq!(std::mem::size_of::<VrrpVmacSet>(), 64);

        let mut fwd = ForwardingState::default();
        fwd.egress.insert(
            10,
            EgressInterface {
                bind_ifindex: 10,
                vlan_id: 100,
                mtu: 1500,
                src_mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01],
                zone_id: 1,
                redundancy_group: 0,
                primary_v4: None,
                primary_v6: None,
            },
        );
        fwd.egress.insert(
            20,
            EgressInterface {
                bind_ifindex: 10,
                vlan_id: 200,
                mtu: 1500,
                src_mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02],
                zone_id: 1,
                redundancy_group: 0,
                primary_v4: None,
                primary_v6: None,
            },
        );
        // Bind VLAN 100 -> logical 10, VLAN 200 -> logical 20 on trunk ifindex 10.
        fwd.ingress_logical_ifindex.insert((10, 100), 10);
        fwd.ingress_logical_ifindex.insert((10, 200), 20);

        let vmac_v4 = [0x00, 0x00, 0x5e, 0x00, 0x01, 0x0a];
        let mut set10 = VrrpVmacSet::default();
        set10.insert_mac(vmac_v4);
        fwd.parity.vrrp_vmacs_by_ifindex.insert(10, set10);

        let mut memo = BatchIngressMemo::default();
        let mut frame = [0u8; 64];
        frame[0..6].copy_from_slice(&vmac_v4);

        // VLAN 100 (logical 10) admits VRID 10 vMAC.
        let e10 = memo.resolve_with_logical(&fwd, 10, 100, None);
        assert!(e10.has_vrrp_vmacs);
        assert!(e10.dst_mac_accepted(&fwd, &frame));

        // VLAN 200 (logical 20, parent trunk 10) MUST NOT inherit parent's VRID 10 vMAC!
        let e20 = memo.resolve_with_logical(&fwd, 10, 200, None);
        assert!(!e20.has_vrrp_vmacs);
        assert!(!e20.dst_mac_accepted(&fwd, &frame));
    }

    #[test]
    fn batch_feature_flags_hoists_all_features_and_encap_mask() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::Arc;

        assert_eq!(std::mem::size_of::<BatchFeatureFlags>(), 4);
        assert_eq!(std::mem::align_of::<BatchFeatureFlags>(), 4);

        let empty = ForwardingState::default();
        let flags = BatchFeatureFlags::from_forwarding(&empty);
        assert!(!flags.has_bonds());
        assert!(!flags.has_bridge_domains());
        assert!(!flags.has_qinq_ingress());
        assert!(!flags.has_qinq_egress());
        assert!(!flags.has_mpls());
        assert!(!flags.has_vxlan());
        assert!(!flags.has_tailscale());
        assert!(!flags.has_lb_vips());
        assert!(!flags.has_loopback_peers());
        assert!(!flags.has_wg_or_tailscale());
        assert!(!flags.has_gre_decap());
        assert!(!flags.has_any_encap_detour());

        // Non-encap features must NOT set has_any_encap_detour().
        let mut fwd = ForwardingState::default();
        fwd.l2.has_bridge_domains = true;
        fwd.parity.qinq_to_logical.insert((1, 10, 20), 100);
        fwd.has_vxlan = true;
        fwd.has_wg_tunnels = true;
        fwd.gre_decap_index.insert(
            (0, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            vec![1],
        );
        let non_encap = BatchFeatureFlags::from_forwarding(&fwd);
        assert!(non_encap.has_bridge_domains());
        assert!(non_encap.has_qinq_ingress());
        assert!(non_encap.has_vxlan());
        assert!(non_encap.has_wg_or_tailscale());
        assert!(non_encap.has_gre_decap());
        assert!(!non_encap.has_any_encap_detour());

        // Positive branch: has_bonds (atomic load hoisted from PktIoRuntime).
        let pktio = Arc::new(crate::pktio::runtime::PktIoRuntime::new());
        pktio
            .apply_config_with_unwired_for_test(
                vec![crate::pktio::runtime::RuntimePortConfig {
                    name: "p1".into(),
                    driver: crate::pktio::PktIoBackendKind::InMemory,
                    port_id: 1,
                    ifindex: 10,
                    socket_path: String::new(),
                    vnet_hdr: false,
                    gso_enabled: false,
                    mtu: 1500,
                }],
                vec![crate::pktio::runtime::RuntimeBondConfig {
                    bond_if_id: 100,
                    name: "ae0".into(),
                    members: vec![1],
                    active_members: Some(vec![1]),
                    ..Default::default()
                }],
                true,
                true,
                64,
            )
            .expect("apply bond config");
        let mut bond_fwd = ForwardingState::default();
        bond_fwd.pktio = Some(pktio);
        let bond_flags = BatchFeatureFlags::from_forwarding(&bond_fwd);
        assert!(bond_flags.has_bonds());
        assert!(!bond_flags.has_any_encap_detour());

        // Positive branch: has_lb_vips (Option deref + atomic load hoisted from LbEngine).
        let lb = Arc::new(crate::lb::LbEngine::new());
        lb.update_program(crate::lb::LbProgram {
            vips: vec![crate::lb::LbVipConfig {
                name: "vip1".into(),
                addr: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                proto: crate::ip_proto::PROTO_TCP,
                port: 443,
                mode: crate::lb::LbMode::DsrL2,
                encap_source: None,
                snat_source: None,
                redundancy_group: 0,
                backends: vec![crate::lb::LbBackendConfig {
                    addr: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
                    weight: 100,
                    target_port: 0,
                    mac: None,
                    egress_ifindex: 0,
                }],
            }],
            table_size: 0,
        });
        let mut lb_fwd = ForwardingState::default();
        lb_fwd.lb = Some(lb);
        let lb_flags = BatchFeatureFlags::from_forwarding(&lb_fwd);
        assert!(lb_flags.has_lb_vips());
        assert!(!lb_flags.has_any_encap_detour());

        // Positive branch: has_tailscale && !has_wg_tunnels (atomic load hoisted,
        // activates both has_wg_or_tailscale() and has_any_encap_detour()).
        let ts_fwd = ForwardingState::default();
        assert!(!ts_fwd.has_wg_tunnels);
        let privkey_hex = "11".repeat(32);
        ts_fwd
            .tailscale
            .apply_claim(&crate::TailscaleClaimRequest {
                interface: "ts0".into(),
                listen_port: 41641,
                zone: "tailscale".into(),
                ha_active: true,
                tailscale_local_privkey_hex: privkey_hex.into(),
                ..Default::default()
            })
            .expect("claim tailscale");
        let ts_flags = BatchFeatureFlags::from_forwarding(&ts_fwd);
        assert!(ts_flags.has_tailscale());
        assert!(ts_flags.has_wg_or_tailscale());
        assert!(ts_flags.has_any_encap_detour());

        // Positive branch: has_loopback_peers activates has_any_encap_detour().
        let mut lt_fwd = ForwardingState::default();
        lt_fwd.parity.loopback_peers.insert(
            80,
            crate::afxdp::types::LoopbackPeerEndpoint {
                peer_ifindex: 81,
                ..Default::default()
            },
        );
        let lt_flags = BatchFeatureFlags::from_forwarding(&lt_fwd);
        assert!(lt_flags.has_loopback_peers());
        assert!(lt_flags.has_any_encap_detour());

        // Positive branches: has_mpls and has_qinq_egress independently set encap mask.
        let mut mpls_fwd = ForwardingState::default();
        mpls_fwd.has_mpls = true;
        assert!(BatchFeatureFlags::from_forwarding(&mpls_fwd).has_mpls());
        assert!(BatchFeatureFlags::from_forwarding(&mpls_fwd).has_any_encap_detour());

        let mut qinq_fwd = ForwardingState::default();
        qinq_fwd.parity.qinq_egress.insert(
            100,
            crate::afxdp::types::QinqEgressTag {
                outer_vlan_id: 10,
                inner_vlan_id: 20,
                outer_tpid: 0x88a8,
            },
        );
        assert!(BatchFeatureFlags::from_forwarding(&qinq_fwd).has_qinq_egress());
        assert!(BatchFeatureFlags::from_forwarding(&qinq_fwd).has_any_encap_detour());
    }
}
