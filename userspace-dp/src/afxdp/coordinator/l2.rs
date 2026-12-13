//! Coordinator operational queries and status export for native L2 switching (#19575).

use super::*;
use crate::l2::{L2Endpoint, format_mac};
use crate::protocol::{L2BridgeDomainStatus, L2MacEntryStatus, L2StatsStatus};

impl super::Coordinator {
    /// Snapshot aggregate userspace L2 counters for `ProcessStatus::l2_stats`.
    /// Returns `None` when no bridge domains are configured and no L2 events occurred,
    /// keeping `ProcessStatus` byte-identical on L3-only deployments.
    pub fn l2_stats_status(&self) -> Option<L2StatsStatus> {
        let view = self.ha.runtime.load();
        let fwd = view.forwarding();
        let l2 = if fwd.l2.has_bridge_domains {
            &fwd.l2
        } else {
            &self.forwarding.l2
        };
        let rt = if fwd.l2.has_bridge_domains {
            &fwd.l2_runtime
        } else {
            &self.forwarding.l2_runtime
        };
        let snap = rt.stats.snapshot();
        let mac_entries = rt.fib.len() as u64;
        let bd_count = l2.domains.len() as u64;
        if bd_count == 0
            && mac_entries == 0
            && snap.known_unicast == 0
            && snap.flooded == 0
            && snap.learned == 0
            && snap.acl_dropped == 0
            && snap.bvi_punt == 0
            && snap.bvi_inject == 0
        {
            return None;
        }
        Some(L2StatsStatus {
            known_unicast: snap.known_unicast,
            flooded: snap.flooded,
            flood_copies: snap.flood_copies,
            flood_capped: snap.flood_capped,
            hairpin_dropped: snap.hairpin_dropped,
            split_horizon_dropped: snap.split_horizon_dropped,
            no_members_dropped: snap.no_members_dropped,
            learned: snap.learned,
            moved: snap.moved,
            aged: snap.aged,
            learn_full: snap.learn_full,
            acl_dropped: snap.acl_dropped,
            acl_policed_dropped: snap.acl_policed_dropped,
            ha_inactive_dropped: snap.ha_inactive_dropped,
            vlan_rewrite_errors: snap.vlan_rewrite_errors,
            mtu_dropped: snap.mtu_dropped,
            bvi_punt: snap.bvi_punt,
            bvi_inject: snap.bvi_inject,
            bvi_arp_replied: snap.bvi_arp_replied,
            mac_entries,
            bridge_domain_count: bd_count,
        })
    }

    /// Snapshot live MAC table entries (optionally filtered to one bridge-domain name).
    pub fn snapshot_bridge_mac_table(&self, bd_filter: Option<&str>) -> Vec<L2MacEntryStatus> {
        let view = self.ha.runtime.load();
        let fwd = view.forwarding();
        let l2 = if fwd.l2.has_bridge_domains {
            &fwd.l2
        } else {
            &self.forwarding.l2
        };
        let rt = if fwd.l2.has_bridge_domains {
            &fwd.l2_runtime
        } else {
            &self.forwarding.l2_runtime
        };

        let bd_id_filter = match bd_filter {
            Some(name) if !name.is_empty() => match l2.domain_id_by_name(name) {
                Some(id) => Some(id),
                None => return Vec::new(),
            },
            _ => None,
        };

        let now_ns = monotonic_nanos();
        let entries = rt.fib.snapshot_entries(bd_id_filter, false, now_ns);
        entries
            .into_iter()
            .map(|e| {
                let bd_name = l2.domain_name(e.bd_id).to_string();
                let (iface, ifindex, vlan_id, remote_vtep, vni) = match e.endpoint {
                    L2Endpoint::LocalPort {
                        ifindex, vlan_id, ..
                    } => {
                        let name = l2
                            .member_name_by_ifindex
                            .get(&ifindex)
                            .cloned()
                            .unwrap_or_else(|| format!("ifindex:{ifindex}"));
                        (name, ifindex, vlan_id, String::new(), 0)
                    }
                    L2Endpoint::Bvi { irb_ifindex } => {
                        let name = l2
                            .lookup_bvi(irb_ifindex)
                            .map(|(_, b)| b.irb_name.clone())
                            .unwrap_or_else(|| format!("irb:{irb_ifindex}"));
                        (name, irb_ifindex, 0, String::new(), 0)
                    }
                    L2Endpoint::RemoteVtep { vni, vtep_ip, .. } => {
                        (format!("vxlan:{vni}"), 0, 0, vtep_ip.to_string(), vni)
                    }
                };
                L2MacEntryStatus {
                    bridge_domain: bd_name,
                    mac: format_mac(e.mac),
                    interface: iface,
                    ifindex,
                    vlan_id,
                    is_static: e.is_static,
                    age_seconds: e.age_secs,
                    remote_vtep,
                    vni,
                }
            })
            .collect()
    }

    /// Clear dynamic MAC entries (all bridge domains or a single named domain).
    pub fn clear_bridge_mac_table(&self, bd_filter: Option<&str>) -> u64 {
        let view = self.ha.runtime.load();
        let fwd = view.forwarding();
        let l2 = if fwd.l2.has_bridge_domains {
            &fwd.l2
        } else {
            &self.forwarding.l2
        };
        let rt = if fwd.l2.has_bridge_domains {
            &fwd.l2_runtime
        } else {
            &self.forwarding.l2_runtime
        };

        let bd_id_filter = match bd_filter {
            Some(name) if !name.is_empty() => match l2.domain_id_by_name(name) {
                Some(id) => Some(id),
                None => return 0,
            },
            _ => None,
        };
        rt.fib.clear_dynamic(bd_id_filter) as u64
    }

    /// Snapshot operational bridge-domain summaries (optionally filtered to one domain).
    pub fn snapshot_bridge_domains(&self, bd_filter: Option<&str>) -> Vec<L2BridgeDomainStatus> {
        let view = self.ha.runtime.load();
        let fwd = view.forwarding();
        let l2 = if fwd.l2.has_bridge_domains {
            &fwd.l2
        } else {
            &self.forwarding.l2
        };
        let rt = if fwd.l2.has_bridge_domains {
            &fwd.l2_runtime
        } else {
            &self.forwarding.l2_runtime
        };

        let mut out = Vec::with_capacity(l2.domains.len());
        for bd in &l2.domains {
            if let Some(want) = bd_filter
                && !want.is_empty()
                && bd.name != want
            {
                continue;
            }
            let (routing_interface, irb_ifindex, bvi_mac) = match &bd.bvi {
                Some(bvi) => (bvi.irb_name.clone(), bvi.irb_ifindex, format_mac(bvi.mac)),
                None => (String::new(), 0, String::new()),
            };
            let filter_input = bd
                .filter_input
                .and_then(|idx| l2.acls.filters.get(idx))
                .map(|f| f.name.clone())
                .unwrap_or_default();
            let filter_output = bd
                .filter_output
                .and_then(|idx| l2.acls.filters.get(idx))
                .map(|f| f.name.clone())
                .unwrap_or_default();
            out.push(L2BridgeDomainStatus {
                name: bd.name.clone(),
                vlan_ids: bd.vlan_ids.clone(),
                routing_interface,
                irb_ifindex,
                bvi_mac,
                mac_count: rt.fib.count_for_domain(bd.bd_id) as u64,
                mac_table_size: bd.mac_table_size as u64,
                mac_aging_seconds: bd.mac_aging_ns / 1_000_000_000,
                members: bd.members.iter().map(|m| m.name.clone()).collect(),
                filter_input,
                filter_output,
            });
        }
        out
    }
}
