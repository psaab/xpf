//! Coordinator operational queries and status export for native L2 switching (#19575).

use super::*;
use crate::l2::{L2Endpoint, format_mac};
use crate::protocol::{
    EvpnDatabaseEntryStatus, EvpnDomainSyncSnapshot, EvpnLocalMacExportStatus,
    L2BridgeDomainStatus, L2MacEntryStatus, L2StatsStatus, VxlanStatsStatus, VxlanVtepStatus,
};

/// Default/hard ceiling on locally learned EVPN MAC rows returned in one `export_local_fdb` RPC (#19809).
const EVPN_MAX_LOCAL_FDB_EXPORT: usize = 4096;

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
            let (vni, local_vtep, remote_vteps, evpn_enabled) = match &bd.vxlan {
                Some(vx) => (
                    vx.vni,
                    vx.local_vtep.to_string(),
                    vx.effective_remote_vteps(bd.bd_id, rt)
                        .into_iter()
                        .map(|ip| ip.to_string())
                        .collect(),
                    vx.evpn_enabled,
                ),
                None => (0, String::new(), Vec::new(), false),
            };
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
                vni,
                local_vtep,
                remote_vteps,
                evpn_enabled,
            });
        }
        out
    }

    /// Snapshot aggregate userspace VXLAN overlay counters for `ProcessStatus::vxlan_stats` (#19576).
    /// Returns `None` when no VXLAN bridge domains are configured and all counters are zero.
    pub fn vxlan_stats_status(&self) -> Option<VxlanStatsStatus> {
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
        let snap = rt.vxlan_stats.snapshot();
        let mut active_vteps: u64 = 0;
        let mut evpn_remote_macs: u64 = 0;
        let live_evpn = rt.evpn_domains.load();
        for bd in &l2.domains {
            if let Some(vx) = &bd.vxlan {
                active_vteps += vx.effective_remote_vteps(bd.bd_id, rt).len() as u64;
                if let Some(dom) = live_evpn.get(&bd.bd_id) {
                    evpn_remote_macs += dom.remote_macs.len() as u64;
                }
            }
        }
        if !l2.vxlan.has_vxlan
            && active_vteps == 0
            && snap.encap_packets == 0
            && snap.decap_packets == 0
            && snap.head_end_replications == 0
            && snap.split_horizon_dropped == 0
            && snap.invalid_header_dropped == 0
            && snap.unknown_vni_dropped == 0
            && snap.underlay_miss_dropped == 0
            && snap.ha_inactive_dropped == 0
            && snap.pmtu_exceeded == 0
            && snap.pmtu_icmp_sent == 0
            && snap.frame_too_large_dropped == 0
        {
            return None;
        }
        Some(VxlanStatsStatus {
            encap_packets: snap.encap_packets,
            encap_bytes: snap.encap_bytes,
            decap_packets: snap.decap_packets,
            decap_bytes: snap.decap_bytes,
            head_end_replications: snap.head_end_replications,
            split_horizon_dropped: snap.split_horizon_dropped,
            invalid_header_dropped: snap.invalid_header_dropped,
            unknown_vni_dropped: snap.unknown_vni_dropped,
            underlay_miss_dropped: snap.underlay_miss_dropped,
            ha_inactive_dropped: snap.ha_inactive_dropped,
            pmtu_exceeded: snap.pmtu_exceeded,
            pmtu_icmp_sent: snap.pmtu_icmp_sent,
            frame_too_large_dropped: snap.frame_too_large_dropped,
            active_vteps,
            evpn_remote_macs,
        })
    }

    /// Apply a live `sync_evpn_fdb` push from the control plane (#19576).
    pub fn sync_evpn_fdb(&self, updates: &[EvpnDomainSyncSnapshot]) {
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
        rt.sync_evpn_domains(l2, updates, monotonic_nanos());
    }

    /// Snapshot live VXLAN tunnel endpoints for `show ethernet-switching vxlan-tunnel-end-point` (#19576).
    pub fn snapshot_vxlan_vteps(&self) -> Vec<VxlanVtepStatus> {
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

        let now_ns = monotonic_nanos();
        let all_macs = rt.fib.snapshot_entries(None, false, now_ns);
        let live_evpn = rt.evpn_domains.load();
        let mut out = Vec::new();
        for bd in &l2.domains {
            let Some(vx) = &bd.vxlan else {
                continue;
            };
            let evpn_vteps = live_evpn
                .get(&bd.bd_id)
                .map(|d| d.remote_vteps.as_slice())
                .unwrap_or(vx.snapshot_evpn_vteps.as_slice());
            let effective = vx.effective_remote_vteps(bd.bd_id, rt);
            if effective.is_empty() {
                out.push(VxlanVtepStatus {
                    bridge_domain: bd.name.clone(),
                    vni: vx.vni,
                    local_vtep: vx.local_vtep.to_string(),
                    remote_vtep: String::new(),
                    dst_port: vx.dst_port,
                    source: if vx.evpn_enabled {
                        "evpn-idle".to_string()
                    } else {
                        "local".to_string()
                    },
                    underlay_routing_instance: vx.underlay_routing_instance.clone(),
                    mac_count: 0,
                });
                continue;
            }
            for &remote_ip in effective.iter() {
                let is_static = vx.static_remote_vteps.contains(&remote_ip);
                let is_evpn = vx.evpn_enabled && evpn_vteps.contains(&remote_ip);
                let source = match (is_static, is_evpn) {
                    (true, true) => "static+evpn",
                    (true, false) => "static",
                    (false, true) => "evpn",
                    (false, false) => "learned",
                };
                let mac_count = all_macs
                    .iter()
                    .filter(|e| {
                        e.bd_id == bd.bd_id
                            && matches!(
                                e.endpoint,
                                L2Endpoint::RemoteVtep { vni, vtep_ip, .. }
                                    if vni == vx.vni && vtep_ip == remote_ip
                            )
                    })
                    .count() as u64;
                out.push(VxlanVtepStatus {
                    bridge_domain: bd.name.clone(),
                    vni: vx.vni,
                    local_vtep: vx.local_vtep.to_string(),
                    remote_vtep: remote_ip.to_string(),
                    dst_port: vx.dst_port,
                    source: source.to_string(),
                    underlay_routing_instance: vx.underlay_routing_instance.clone(),
                    mac_count,
                });
            }
        }
        out
    }

    /// Snapshot live EVPN MAC/VTEP database for `show evpn database [bridge-domain <name>]` (#19576).
    pub fn snapshot_evpn_database(&self, bd_filter: Option<&str>) -> Vec<EvpnDatabaseEntryStatus> {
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
            .filter_map(|e| {
                let L2Endpoint::RemoteVtep { vni, vtep_ip, .. } = e.endpoint else {
                    return None;
                };
                let bd_name = l2.domain_name(e.bd_id).to_string();
                let origin = if e.is_static {
                    "evpn-type2".to_string()
                } else {
                    "data-plane".to_string()
                };
                Some(EvpnDatabaseEntryStatus {
                    bridge_domain: bd_name,
                    vni,
                    mac: format_mac(e.mac),
                    remote_vtep: vtep_ip.to_string(),
                    origin,
                    age_seconds: e.age_secs,
                })
            })
            .collect()
    }

    /// Export a bounded, deterministic snapshot of locally learned (dynamic `LocalPort`)
    /// AF_XDP bridge MACs on EVPN-enabled bridge domains for FRR EVPN Type-2 origination (#19809).
    /// Excludes static MACs, BVI MACs, remote VTEP MACs, expired MACs, and non-EVPN domains.
    pub fn export_local_evpn_fdb(
        &self,
        bd_filter: Option<&str>,
        limit: u32,
    ) -> (Vec<EvpnLocalMacExportStatus>, bool) {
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
                None => return (Vec::new(), false),
            },
            _ => None,
        };

        let mut evpn_bds: rustc_hash::FxHashMap<u16, (&str, u32, i32)> =
            rustc_hash::FxHashMap::default();
        for bd in &l2.domains {
            if let Some(want) = bd_id_filter
                && bd.bd_id != want
            {
                continue;
            }
            if let Some(vx) = &bd.vxlan
                && vx.evpn_enabled
                && vx.vni > 0
            {
                evpn_bds.insert(bd.bd_id, (bd.name.as_str(), vx.vni, vx.underlay_rg));
            }
        }
        if evpn_bds.is_empty() {
            return (Vec::new(), false);
        }

        let cap = if limit == 0 {
            EVPN_MAX_LOCAL_FDB_EXPORT
        } else {
            (limit as usize).min(EVPN_MAX_LOCAL_FDB_EXPORT)
        };
        let now_ns = monotonic_nanos();
        let (raw, _) = rt
            .fib
            .snapshot_local_dynamic_entries(bd_id_filter, now_ns, 0);
        // Filter, sort by raw key, and truncate BEFORE formatting MAC/interface strings (#19809).
        let mut filtered: Vec<(&str, u32, i32, [u8; 6], i32, u16, i32, u64)> =
            Vec::with_capacity(raw.len());
        for e in raw {
            let Some(&(bd_name, vni, underlay_rg)) = evpn_bds.get(&e.bd_id) else {
                continue;
            };
            let L2Endpoint::LocalPort {
                ifindex,
                vlan_id,
                redundancy_group,
                ..
            } = e.endpoint
            else {
                continue;
            };
            filtered.push((
                bd_name,
                vni,
                underlay_rg,
                e.mac,
                ifindex,
                vlan_id,
                redundancy_group,
                e.age_secs,
            ));
        }
        filtered.sort_by(|a, b| {
            a.0.cmp(b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.3.cmp(&b.3))
        });
        let truncated = if filtered.len() > cap {
            filtered.truncate(cap);
            true
        } else {
            false
        };
        let mut out = Vec::with_capacity(filtered.len());
        for (bd_name, vni, underlay_rg, mac, ifindex, vlan_id, redundancy_group, age_secs) in
            filtered
        {
            let iface = l2
                .member_name_by_ifindex
                .get(&ifindex)
                .cloned()
                .unwrap_or_else(|| format!("ifindex:{ifindex}"));
            let effective_rg = if redundancy_group > 0 {
                redundancy_group
            } else {
                underlay_rg
            };
            out.push(EvpnLocalMacExportStatus {
                bridge_domain: bd_name.to_string(),
                vni,
                mac: format_mac(mac),
                interface: iface,
                ifindex,
                vlan_id,
                redundancy_group: effective_rg,
                age_seconds: age_secs,
            });
        }
        (out, truncated)
    }

    #[cfg(test)]
    pub(crate) fn learn_local_l2_mac_for_test(
        &self,
        bd_name: &str,
        mac: [u8; 6],
        ifindex: i32,
        vlan_id: u16,
        redundancy_group: i32,
    ) -> bool {
        let Some(bd_id) = self.forwarding.l2.domain_id_by_name(bd_name) else {
            return false;
        };
        let now_ns = super::super::monotonic_nanos();
        self.forwarding.l2_runtime.fib.learn(
            bd_id,
            mac,
            crate::l2::L2Endpoint::LocalPort {
                ifindex,
                bind_ifindex: ifindex,
                vlan_id,
                redundancy_group,
                split_horizon_group: 0,
            },
            now_ns,
        );
        true
    }
}
