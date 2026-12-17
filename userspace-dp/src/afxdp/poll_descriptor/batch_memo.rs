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
}
