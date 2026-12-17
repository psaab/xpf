//! Snapshot compiler: `ConfigSnapshot` -> immutable [`L2State`] (#19575).

use super::acl::{
    L2_ACL_MISSING_POLICER_IDX, L2AclAction, L2AclFilter, L2AclState, L2AclTerm, L2MacMatch,
    parse_ether_type,
};
use super::fib::{DEFAULT_MAC_AGING_SECS, DEFAULT_MAC_TABLE_SIZE};
use super::vlan::L2VlanRewriteAction;
use super::{
    BridgeDomainRuntime, L2BviRuntime, L2BviVrrpGroup, L2IngressBinding, L2IngressKey,
    L2MemberRuntime, L2State, L2StaticMacRuntime, SharedL2Runtime, parse_mac,
};
use crate::protocol::{
    BridgeDomainSnapshot, BridgeMemberSnapshot, BridgeStaticMacSnapshot, ConfigSnapshot,
    L2FilterSnapshot, L2FilterTermSnapshot,
};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Compile `snapshot.l2_filters` and `snapshot.bridge_domains` into an immutable [`L2State`],
/// allocating stable per-name `bd_id`s and carrying live ACL counters/policers from `runtime`.
pub(crate) fn build_l2_state(snapshot: &ConfigSnapshot, runtime: &SharedL2Runtime) -> L2State {
    if snapshot.bridge_domains.is_empty() && snapshot.l2_filters.is_empty() {
        return L2State::default();
    }

    let acls = compile_l2_acls(snapshot, &snapshot.l2_filters, runtime);
    let mut state = L2State {
        has_bridge_domains: !snapshot.bridge_domains.is_empty(),
        acls,
        ..Default::default()
    };

    for (idx, bd_snap) in snapshot.bridge_domains.iter().enumerate() {
        if bd_snap.name.is_empty() || state.domains.len() >= (u16::MAX as usize - 1) {
            continue;
        }
        let bd_idx = state.domains.len() as u16;
        let bd_id = runtime.resolve_or_alloc_bd_id(&bd_snap.name);
        if bd_id == 0 {
            continue;
        }
        let bd = compile_bridge_domain(snapshot, bd_snap, bd_idx, bd_id, idx as u16 + 1, &mut state);
        state.domain_by_name.insert(bd.name.clone(), bd_idx);
        state.domain_by_id.insert(bd.bd_id, bd_idx);
        state.domains.push(bd);
    }

    state.has_bridge_domains = !state.domains.is_empty();
    state
}

fn compile_bridge_domain(
    snapshot: &ConfigSnapshot,
    bd_snap: &BridgeDomainSnapshot,
    bd_idx: u16,
    bd_id: u16,
    ordinal: u16,
    state: &mut L2State,
) -> BridgeDomainRuntime {
    let mut vlan_ids: Vec<u16> = Vec::with_capacity(bd_snap.vlan_ids.len());
    for &v in &bd_snap.vlan_ids {
        if (1..=4094).contains(&v) {
            let vid = v as u16;
            if !vlan_ids.contains(&vid) {
                vlan_ids.push(vid);
            }
        }
    }
    let mac_aging_secs = if bd_snap.mac_aging_seconds > 0 {
        u64::from(bd_snap.mac_aging_seconds)
    } else {
        DEFAULT_MAC_AGING_SECS
    };
    let mac_table_size = if bd_snap.mac_table_size > 0 {
        bd_snap.mac_table_size as usize
    } else {
        DEFAULT_MAC_TABLE_SIZE
    };

    let members = compile_bd_members(&bd_snap.members, bd_idx, state);
    let bvi = compile_bd_bvi(snapshot, bd_snap, bd_idx, bd_id, ordinal, state);
    let mut static_macs = compile_bd_static_macs(&bd_snap.static_macs, &members, &vlan_ids);
    let vxlan = compile_bd_vxlan(bd_snap, bd_idx, &mut static_macs, state);

    BridgeDomainRuntime {
        bd_id,
        name: bd_snap.name.clone(),
        vlan_ids,
        mac_aging_ns: mac_aging_secs.saturating_mul(1_000_000_000),
        mac_table_size,
        members,
        bvi,
        static_macs,
        filter_input: state.acls.filter_index(&bd_snap.filter_input),
        filter_output: state.acls.filter_index(&bd_snap.filter_output),
        vxlan,
    }
}

fn compile_bd_vxlan(
    bd_snap: &BridgeDomainSnapshot,
    bd_idx: u16,
    static_macs: &mut Vec<L2StaticMacRuntime>,
    state: &mut L2State,
) -> Option<super::vxlan::VxlanDomainRuntime> {
    let vx_snap = bd_snap.vxlan.as_ref()?;
    if vx_snap.vni == 0 || vx_snap.vni > 0x00FF_FFFF {
        return None;
    }
    let local_vtep = vx_snap.local_vtep.trim().parse::<IpAddr>().ok()?;
    let dst_port = if vx_snap.dst_port > 0 {
        vx_snap.dst_port
    } else {
        super::vxlan::VXLAN_DEFAULT_PORT
    };
    let underlay_ri = vx_snap.underlay_routing_instance.trim().to_string();
    let (underlay_table_v4, underlay_table_v6) = if underlay_ri.is_empty() {
        ("inet.0".to_string(), "inet6.0".to_string())
    } else {
        (
            format!("{underlay_ri}.inet.0"),
            format!("{underlay_ri}.inet6.0"),
        )
    };
    let mut static_remote_vteps = Vec::with_capacity(vx_snap.static_remote_vteps.len());
    for raw in &vx_snap.static_remote_vteps {
        if let Ok(ip) = raw.trim().parse::<IpAddr>()
            && ip.is_ipv4() == local_vtep.is_ipv4()
            && ip != local_vtep
            && !static_remote_vteps.contains(&ip)
        {
            static_remote_vteps.push(ip);
        }
    }
    let mut snapshot_evpn_vteps = Vec::with_capacity(vx_snap.evpn_remote_vteps.len());
    for raw in &vx_snap.evpn_remote_vteps {
        if let Ok(ip) = raw.trim().parse::<IpAddr>()
            && ip.is_ipv4() == local_vtep.is_ipv4()
            && ip != local_vtep
            && !snapshot_evpn_vteps.contains(&ip)
        {
            snapshot_evpn_vteps.push(ip);
        }
    }
    let mut snapshot_evpn_macs = Vec::with_capacity(vx_snap.evpn_remote_macs.len());
    for m in &vx_snap.evpn_remote_macs {
        // Reject snapshot EVPN MAC entries tagged with a mismatched VNI (#19662).
        if m.vni != 0 && m.vni != vx_snap.vni {
            continue;
        }
        if let Some(mac) = parse_mac(&m.mac)
            && let Ok(vtep_ip) = m.remote_vtep.trim().parse::<IpAddr>()
            && vtep_ip.is_ipv4() == local_vtep.is_ipv4()
            && vtep_ip != local_vtep
            && !vtep_ip.is_unspecified()
            && !vtep_ip.is_loopback()
            && !vtep_ip.is_multicast()
            && super::fib::mac_is_learnable(mac)
        {
            snapshot_evpn_macs.push((mac, vtep_ip));
        }
    }
    let _ = static_macs;

    let (fallback_vteps, fallback_vtep_set) = super::vxlan::build_effective_vtep_index(
        local_vtep,
        &static_remote_vteps,
        if vx_snap.evpn_enabled {
            &snapshot_evpn_vteps
        } else {
            &[]
        },
    );
    let local_underlay_table = if local_vtep.is_ipv6() {
        underlay_table_v6.clone()
    } else {
        underlay_table_v4.clone()
    };

    state.vxlan.has_vxlan = true;
    if !state.vxlan.listen_ports.contains(&dst_port) {
        state.vxlan.listen_ports.push(dst_port);
    }
    state.vxlan.local_vtep_ips.insert(local_vtep);
    state.vxlan.endpoint_index.insert(
        (vx_snap.underlay_routing_domain, local_vtep, dst_port),
        local_underlay_table,
    );
    state
        .vxlan
        .decap_index
        .insert((vx_snap.underlay_routing_domain, vx_snap.vni), bd_idx);

    Some(super::vxlan::VxlanDomainRuntime {
        vni: vx_snap.vni,
        local_vtep,
        dst_port,
        underlay_routing_instance: underlay_ri,
        underlay_routing_domain: vx_snap.underlay_routing_domain,
        underlay_table_v4,
        underlay_table_v6,
        underlay_rg: vx_snap.underlay_rg.max(0),
        ingress_node_replication: vx_snap.ingress_node_replication,
        evpn_enabled: vx_snap.evpn_enabled,
        static_remote_vteps,
        snapshot_evpn_vteps,
        snapshot_evpn_macs,
        fallback_vteps,
        fallback_vtep_set,
    })
}

fn compile_bd_members(
    member_snaps: &[BridgeMemberSnapshot],
    bd_idx: u16,
    state: &mut L2State,
) -> Vec<L2MemberRuntime> {
    let mut members = Vec::with_capacity(member_snaps.len());
    for m_snap in member_snaps {
        let bind_ifindex = if m_snap.bind_ifindex > 0 {
            m_snap.bind_ifindex
        } else {
            m_snap.ifindex
        };
        if bind_ifindex <= 0 {
            continue;
        }
        let ifindex = if m_snap.ifindex > 0 {
            m_snap.ifindex
        } else {
            bind_ifindex
        };
        let vlan_id = if (1..=4094).contains(&m_snap.vlan_id) {
            m_snap.vlan_id as u16
        } else {
            0
        };
        let native_vlan_id = if (1..=4094).contains(&m_snap.native_vlan_id) {
            m_snap.native_vlan_id as u16
        } else {
            0
        };
        let member = L2MemberRuntime {
            name: m_snap.name.clone(),
            ifindex,
            bind_ifindex,
            vlan_id,
            native_vlan_id,
            mtu: if m_snap.mtu > 0 { m_snap.mtu as usize } else { 1500 },
            redundancy_group: m_snap.redundancy_group.max(0),
            split_horizon_group: m_snap.split_horizon_group,
            egress_vlan_rewrite: L2VlanRewriteAction::from_config(
                &m_snap.vlan_rewrite_action,
                m_snap.vlan_rewrite_vid,
            ),
            filter_input: state.acls.filter_index(&m_snap.filter_input),
            filter_output: state.acls.filter_index(&m_snap.filter_output),
            link_up: m_snap.link_up.unwrap_or(true),
            remote_vtep: None,
        };
        let member_idx = members.len() as u16;
        state.bridge_bind_ifindexes.insert(bind_ifindex);
        state.ingress_map.insert(
            L2IngressKey {
                bind_ifindex,
                vlan_id,
            },
            L2IngressBinding { bd_idx, member_idx },
        );
        if native_vlan_id != 0 && native_vlan_id == vlan_id {
            state
                .ingress_map
                .entry(L2IngressKey {
                    bind_ifindex,
                    vlan_id: 0,
                })
                .or_insert(L2IngressBinding { bd_idx, member_idx });
        }
        state
            .member_name_by_ifindex
            .insert(ifindex, m_snap.name.clone());
        members.push(member);
    }
    members
}

fn compile_bd_bvi(
    snapshot: &ConfigSnapshot,
    bd_snap: &BridgeDomainSnapshot,
    bd_idx: u16,
    bd_id: u16,
    ordinal: u16,
    state: &mut L2State,
) -> Option<L2BviRuntime> {
    if bd_snap.routing_interface.is_empty() {
        return None;
    }
    let iface_row = snapshot
        .interfaces
        .iter()
        .find(|i| i.name == bd_snap.routing_interface);
    let irb_ifindex = if bd_snap.irb_ifindex > 0 {
        bd_snap.irb_ifindex
    } else {
        iface_row.map(|i| i.ifindex).unwrap_or(0)
    };
    if irb_ifindex <= 0 {
        return None;
    }
    let first_member_mac = bd_snap.members.iter().find_map(|m| {
        snapshot
            .interfaces
            .iter()
            .find(|i| {
                (!m.name.is_empty() && i.name == m.name)
                    || (!m.linux_name.is_empty() && i.linux_name == m.linux_name)
                    || (!m.parent_linux_name.is_empty() && i.linux_name == m.parent_linux_name)
            })
            .and_then(|i| parse_mac(&i.hardware_addr))
    });
    let mac = parse_mac(&bd_snap.bvi_mac)
        .or_else(|| iface_row.and_then(|i| parse_mac(&i.hardware_addr)))
        .unwrap_or_else(|| L2State::derive_bvi_mac_with_seed(&bd_snap.name, first_member_mac));
    let mut ipv4_addrs: Vec<Ipv4Addr> = Vec::new();
    let mut ipv6_addrs: Vec<Ipv6Addr> = Vec::new();
    let mut rg = 0i32;
    if let Some(row) = iface_row {
        rg = row.redundancy_group.max(0);
        for a in &row.addresses {
            let ip_opt = a
                .address
                .parse::<IpNet>()
                .ok()
                .map(|n| n.addr())
                .or_else(|| a.address.parse::<IpAddr>().ok());
            match ip_opt {
                Some(IpAddr::V4(v4)) => ipv4_addrs.push(v4),
                Some(IpAddr::V6(v6)) => ipv6_addrs.push(v6),
                None => {}
            }
        }
    }
    let mut vrrp_groups: Vec<L2BviVrrpGroup> = Vec::with_capacity(bd_snap.vrrp_groups.len());
    for vg in &bd_snap.vrrp_groups {
        if vg.vrid == 0 {
            continue;
        }
        let vmac = parse_mac(&vg.virtual_mac)
            .unwrap_or_else(|| L2BviVrrpGroup::rfc_vmac(vg.is_ipv6, vg.vrid));
        let mut vg_v4: Vec<Ipv4Addr> = Vec::new();
        let mut vg_v6: Vec<Ipv6Addr> = Vec::new();
        for raw in &vg.vips {
            let ip_opt = raw
                .parse::<IpNet>()
                .ok()
                .map(|n| n.addr())
                .or_else(|| raw.parse::<IpAddr>().ok());
            match ip_opt {
                Some(IpAddr::V4(v4)) if !vg.is_ipv6 => {
                    if !vg_v4.contains(&v4) {
                        vg_v4.push(v4);
                    }
                }
                Some(IpAddr::V6(v6)) if vg.is_ipv6 => {
                    if !vg_v6.contains(&v6) {
                        vg_v6.push(v6);
                    }
                }
                _ => {}
            }
        }
        if vg.is_ipv6 {
            let ll = L2BviVrrpGroup::rfc_v6_link_local(vg.vrid);
            if !vg_v6.contains(&ll) {
                vg_v6.push(ll);
            }
        }
        vrrp_groups.push(L2BviVrrpGroup {
            is_v6: vg.is_ipv6,
            active: vg.active,
            vmac,
            ipv4_addrs: vg_v4,
            ipv6_addrs: vg_v6,
        });
    }
    let _ = ordinal;
    state.bvi_by_ifindex.insert(irb_ifindex, bd_idx);
    Some(L2BviRuntime {
        irb_name: bd_snap.routing_interface.clone(),
        irb_ifindex,
        bd_id,
        mac,
        ipv4_addrs,
        ipv6_addrs,
        redundancy_group: rg,
        vrrp_groups,
    })
}

fn compile_bd_static_macs(
    static_snaps: &[BridgeStaticMacSnapshot],
    members: &[L2MemberRuntime],
    bd_vlans: &[u16],
) -> Vec<L2StaticMacRuntime> {
    let mut out = Vec::new();
    for sm in static_snaps {
        let Some(mac) = parse_mac(&sm.mac) else {
            continue;
        };
        let want_vid = if (1..=4094).contains(&sm.vlan_id) {
            sm.vlan_id as u16
        } else {
            0
        };
        let target_member = members
            .iter()
            .find(|m| m.name == sm.interface && (want_vid == 0 || m.vlan_id == want_vid))
            .or_else(|| {
                // Access ports carry wire vlan_id == 0 even when the BD/static-mac names a domain VLAN.
                members.iter().find(|m| {
                    m.name == sm.interface
                        && m.vlan_id == 0
                        && (want_vid == 0 || bd_vlans.is_empty() || bd_vlans.contains(&want_vid))
                })
            });
        if let Some(m) = target_member {
            let resolved_vid = if want_vid != 0 {
                want_vid
            } else if m.vlan_id != 0 {
                m.vlan_id
            } else {
                m.native_vlan_id
            };
            out.push(L2StaticMacRuntime {
                mac,
                vlan_id: resolved_vid,
                endpoint: m.to_endpoint(),
                member_name: m.name.clone(),
            });
        }
    }
    out
}

fn compile_l2_acls(
    snapshot: &ConfigSnapshot,
    l2_filters: &[L2FilterSnapshot],
    runtime: &SharedL2Runtime,
) -> L2AclState {
    let mut acls = L2AclState::default();
    if l2_filters.is_empty() {
        return acls;
    }

    for p in &snapshot.policers {
        if p.name.is_empty() || acls.policer_by_name.contains_key(&p.name) {
            continue;
        }
        let idx = acls.policers.len();
        let spec = super::acl::L2PolicerSpec::from_snapshot(p);
        acls.policers
            .push(runtime.get_or_create_acl_policer(&p.name, spec));
        acls.policer_by_name.insert(p.name.clone(), idx);
    }

    for f in l2_filters {
        if f.name.is_empty() {
            continue;
        }
        let terms = f
            .terms
            .iter()
            .enumerate()
            .map(|(ordinal, t)| compile_l2_acl_term(&f.name, ordinal, t, &acls, runtime))
            .collect();
        let idx = acls.filters.len();
        acls.filter_by_name.insert(f.name.clone(), idx);
        acls.filters.push(L2AclFilter {
            name: f.name.clone(),
            terms,
            implicit_discard_counter: runtime
                .get_or_create_acl_counter(&f.name, "__implicit_discard__"),
        });
    }

    acls
}

fn compile_l2_acl_term(
    filter_name: &str,
    ordinal: usize,
    t: &L2FilterTermSnapshot,
    acls: &L2AclState,
    runtime: &SharedL2Runtime,
) -> L2AclTerm {
    let mut never_match = false;
    let mut src_macs = Vec::with_capacity(t.source_macs.len());
    for s in &t.source_macs {
        match L2MacMatch::parse(s) {
            Some(m) => src_macs.push(m),
            None => never_match = true,
        }
    }
    let mut dst_macs = Vec::with_capacity(t.dest_macs.len());
    for s in &t.dest_macs {
        match L2MacMatch::parse(s) {
            Some(m) => dst_macs.push(m),
            None => never_match = true,
        }
    }
    let mut ether_types = Vec::with_capacity(t.ether_types.len());
    for s in &t.ether_types {
        match parse_ether_type(s) {
            Some(et) => ether_types.push(et),
            None => never_match = true,
        }
    }
    let outer_vlans = parse_vlan_list(&t.vlan_ids, &mut never_match);
    let inner_vlans = parse_vlan_list(&t.inner_vlan_ids, &mut never_match);
    let pcps = t
        .vlan_pcps
        .iter()
        .filter_map(|&v| {
            if (0..=7).contains(&v) {
                Some(v as u8)
            } else {
                never_match = true;
                None
            }
        })
        .collect();

    let action = match t.action.trim().to_ascii_lowercase().as_str() {
        "discard" | "reject" | "deny" => L2AclAction::Discard,
        _ => L2AclAction::Accept,
    };
    let policer_idx = if !t.policer_name.trim().is_empty() {
        Some(
            acls.policer_by_name
                .get(t.policer_name.trim())
                .copied()
                .unwrap_or(L2_ACL_MISSING_POLICER_IDX),
        )
    } else {
        None
    };

    L2AclTerm {
        name: t.name.clone(),
        src_macs,
        dst_macs,
        ether_types,
        outer_vlans,
        inner_vlans,
        pcps,
        action,
        next_term: t.next_term,
        count_name: t.count.clone(),
        policer_idx,
        counter: runtime.get_or_create_acl_counter(filter_name, &format!("{ordinal}:{}", t.name)),
        never_match,
    }
}

fn parse_vlan_list(raw: &[i32], never_match: &mut bool) -> Vec<u16> {
    raw.iter()
        .filter_map(|&v| {
            if (1..=4094).contains(&v) {
                Some(v as u16)
            } else {
                *never_match = true;
                None
            }
        })
        .collect()
}
