//! Compile `ConfigSnapshot.mpls` and `InterfaceSnapshot.family_mpls` into an
//! immutable lock-free `MplsLfib` with counter preservation across reloads.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use smallvec::SmallVec;

use super::*;
use crate::mpls::lfib::compute_total_weight;
use crate::mpls::{
    MPLS_LABEL_IMPLICIT_NULL, MPLS_MAX_STACK_DEPTH, MplsAction, MplsImpositionEntry, MplsLfib,
    MplsLfibBuilder, MplsNexthop, MplsPayloadHint, MplsStaticBase, MplsTtlMode,
    is_dynamic_mpls_source, is_valid_unicast_mac, is_valid_wire_label,
};
use crate::protocol::{MplsImpositionRouteSnapshot, MplsLabelRouteSnapshot};

/// Build the immutable `MplsLfib` for `state` from `snapshot`, carrying forward
/// aggregate and per-label atomic counters from `previous`.
/// Partitions configured static routes from dynamic kernel routes so static config
/// deterministically overrides dynamic kernel routes on the same `in_label` (even
/// when a static route is unresolved or Pop/VrfPop), retains `MplsStaticBase`, and
/// preserves live `sync_mpls_routes` dynamic entries across partial/full `apply_snapshot`
/// rebuilds while MPLS remains configured (#19810).
pub(super) fn build_mpls_lfib(
    snapshot: &ConfigSnapshot,
    state: &ForwardingState,
    previous: Option<&ForwardingState>,
) -> Arc<MplsLfib> {
    let mut builder = MplsLfibBuilder::with_previous(previous.map(|p| p.mpls.as_ref()));
    let (name_to_ifindex, mut enabled_interfaces) = collect_mpls_interfaces(snapshot, &mut builder);
    let mut static_label_routes = Vec::new();
    let mut snapshot_dynamic_routes = Vec::new();
    let mut imposition_routes = Vec::new();

    if let Some(mpls_cfg) = &snapshot.mpls {
        for if_name in &mpls_cfg.enabled_interfaces {
            if let Some(&ifindex) = name_to_ifindex.get(if_name)
                && ifindex > 0
            {
                builder.add_enabled_interface(ifindex, if_name.clone());
                if !enabled_interfaces
                    .iter()
                    .any(|(i, n)| *i == ifindex && n == if_name)
                {
                    enabled_interfaces.push((ifindex, if_name.clone()));
                }
            }
        }
        for lr in &mpls_cfg.label_routes {
            if is_dynamic_mpls_source(&lr.source) {
                snapshot_dynamic_routes.push(lr.clone());
            } else {
                static_label_routes.push(lr.clone());
            }
        }
        imposition_routes = mpls_cfg.imposition_routes.clone();
    }

    let mpls_configured = snapshot.mpls.is_some()
        || !enabled_interfaces.is_empty()
        || !static_label_routes.is_empty()
        || !imposition_routes.is_empty();
    if !mpls_configured {
        return Arc::new(builder.build());
    }

    let (has_live_dynamic_sync, live_dynamic_routes) = match previous {
        Some(prev) if prev.mpls.static_base.has_live_dynamic_sync => {
            (true, prev.mpls.static_base.live_dynamic_routes.clone())
        }
        _ => (false, Vec::new()),
    };

    let active_dynamic: &[MplsLabelRouteSnapshot] = if has_live_dynamic_sync {
        &live_dynamic_routes
    } else {
        &snapshot_dynamic_routes
    };

    let static_in_labels: rustc_hash::FxHashSet<u32> =
        static_label_routes.iter().map(|lr| lr.in_label).collect();
    for lr in active_dynamic {
        if static_in_labels.contains(&lr.in_label) {
            continue;
        }
        install_label_route(lr, state, &name_to_ifindex, &mut builder);
    }
    for lr in &static_label_routes {
        install_label_route(lr, state, &name_to_ifindex, &mut builder);
    }
    for imp in &imposition_routes {
        install_imposition_route(imp, state, &name_to_ifindex, &mut builder);
    }

    builder.set_static_base(MplsStaticBase {
        name_to_ifindex,
        enabled_interfaces,
        static_label_routes,
        imposition_routes,
        live_dynamic_routes,
        has_live_dynamic_sync,
    });

    Arc::new(builder.build())
}

/// Incrementally rebuild `MplsLfib` with updated dynamic kernel `AF_MPLS` label
/// routes (`sync_mpls_routes`), preserving configured static routes (with static
/// strictly winning over dynamic on identical `in_label`), imposition routes, enabled
/// interfaces, and monotonic per-label + aggregate atomic counters (#19810).
/// Refuses to arm `has_mpls` when MPLS is completely unconfigured.
pub(in crate::afxdp) fn rebuild_mpls_lfib_with_dynamic(
    snapshot: Option<&ConfigSnapshot>,
    state: &ForwardingState,
    dynamic_routes: &[MplsLabelRouteSnapshot],
) -> Arc<MplsLfib> {
    let prev = state.mpls.as_ref();
    let snapshot_has_mpls = snapshot.is_some_and(|s| {
        s.mpls.is_some()
            || s.interfaces
                .iter()
                .any(|i| !i.admin_disabled && i.ifindex > 0 && i.family_mpls)
    });
    let base_has_mpls = !prev.static_base.enabled_interfaces.is_empty()
        || !prev.static_base.static_label_routes.is_empty()
        || !prev.static_base.imposition_routes.is_empty();
    if !base_has_mpls && !snapshot_has_mpls {
        return Arc::new(MplsLfib::empty_with_stats(Arc::clone(&prev.stats)));
    }

    let mut base = prev.static_base.clone();
    if base.name_to_ifindex.is_empty()
        && let Some(snap) = snapshot
    {
        let mut dummy = MplsLfibBuilder::new();
        let (names, ifaces) = collect_mpls_interfaces(snap, &mut dummy);
        base.name_to_ifindex = names;
        if base.enabled_interfaces.is_empty() {
            base.enabled_interfaces = ifaces;
        }
    }

    let mut normalized_dynamic = Vec::with_capacity(dynamic_routes.len());
    for lr in dynamic_routes {
        let mut norm = lr.clone();
        if !is_dynamic_mpls_source(&norm.source) {
            norm.source = "kernel".to_string();
        }
        normalized_dynamic.push(norm);
    }

    let static_in_labels: rustc_hash::FxHashSet<u32> = base
        .static_label_routes
        .iter()
        .map(|lr| lr.in_label)
        .collect();

    let mut builder = MplsLfibBuilder::with_previous(Some(prev));
    for (ifindex, name) in &base.enabled_interfaces {
        builder.add_enabled_interface(*ifindex, name.clone());
    }
    for lr in &normalized_dynamic {
        if static_in_labels.contains(&lr.in_label) {
            continue;
        }
        install_label_route(lr, state, &base.name_to_ifindex, &mut builder);
    }
    for lr in &base.static_label_routes {
        install_label_route(lr, state, &base.name_to_ifindex, &mut builder);
    }
    for imp in &base.imposition_routes {
        install_imposition_route(imp, state, &base.name_to_ifindex, &mut builder);
    }
    base.live_dynamic_routes = normalized_dynamic;
    base.has_live_dynamic_sync = true;
    builder.set_static_base(base);
    Arc::new(builder.build())
}

fn collect_mpls_interfaces(
    snapshot: &ConfigSnapshot,
    builder: &mut MplsLfibBuilder,
) -> (FxHashMap<String, i32>, Vec<(i32, String)>) {
    let mut name_to_ifindex: FxHashMap<String, i32> = FxHashMap::default();
    let mut enabled_interfaces: Vec<(i32, String)> = Vec::new();
    for iface in &snapshot.interfaces {
        if iface.admin_disabled || iface.ifindex <= 0 {
            continue;
        }
        name_to_ifindex.insert(iface.name.clone(), iface.ifindex);
        if !iface.linux_name.is_empty() {
            name_to_ifindex.insert(iface.linux_name.clone(), iface.ifindex);
        }
        if iface.family_mpls {
            builder.add_enabled_interface(iface.ifindex, iface.name.clone());
            enabled_interfaces.push((iface.ifindex, iface.name.clone()));
        }
    }
    (name_to_ifindex, enabled_interfaces)
}

fn install_label_route(
    lr: &MplsLabelRouteSnapshot,
    state: &ForwardingState,
    name_to_ifindex: &FxHashMap<String, i32>,
    builder: &mut MplsLfibBuilder,
) {
    let ttl_mode = parse_ttl_mode(&lr.ttl_mode);
    let payload = parse_payload_hint(&lr.payload);
    let source = if lr.source.is_empty() {
        "static".to_string()
    } else {
        lr.source.clone()
    };

    match lr.action.as_str() {
        "pop" => {
            let domain = resolve_vrf_domain(state, &lr.table, lr.table_id);
            let vrf_table = (!lr.table.is_empty()).then(|| lr.table.clone());
            let _ = builder.insert_route(
                lr.in_label,
                MplsAction::Pop {
                    payload,
                    table_id: domain,
                    vrf_table,
                    ttl_mode,
                },
                Vec::new(),
                lr.next_hops.clone(),
                lr.egress_interfaces.clone(),
                lr.table.clone(),
                source,
            );
        }
        "vrf-pop" | "vrf" => {
            let domain = resolve_vrf_domain(state, &lr.table, lr.table_id);
            let _ = builder.insert_route(
                lr.in_label,
                MplsAction::VrfPop {
                    table_id: domain,
                    vrf_table: lr.table.clone(),
                    payload,
                    ttl_mode,
                },
                Vec::new(),
                lr.next_hops.clone(),
                lr.egress_interfaces.clone(),
                lr.table.clone(),
                source,
            );
        }
        "swap" | "php" | "" => {
            let paths = build_egress_paths(lr, state, name_to_ifindex);
            if paths.is_empty() {
                return;
            }
            let total_weight = compute_total_weight(&paths);
            let all_php = lr.action == "php" || paths.iter().all(|p| p.is_php);
            let action = if all_php {
                MplsAction::Php {
                    paths,
                    payload,
                    ttl_mode,
                    total_weight,
                }
            } else {
                MplsAction::Swap {
                    paths,
                    ttl_mode,
                    exp_override: lr.exp_override,
                    total_weight,
                }
            };
            let _ = builder.insert_route(
                lr.in_label,
                action,
                lr.out_labels.clone(),
                lr.next_hops.clone(),
                lr.egress_interfaces.clone(),
                lr.table.clone(),
                source,
            );
        }
        _ => {}
    }
}

fn build_egress_paths(
    lr: &MplsLabelRouteSnapshot,
    state: &ForwardingState,
    name_to_ifindex: &FxHashMap<String, i32>,
) -> SmallVec<[MplsNexthop; 2]> {
    let mut paths = SmallVec::new();
    let path_count = lr
        .next_hops
        .len()
        .max(lr.egress_interfaces.len())
        .max(lr.path_out_labels.len())
        .max(1);
    for idx in 0..path_count {
        let nh_str = lr.next_hops.get(idx).map(String::as_str).unwrap_or("");
        let nh_ip = parse_mpls_nexthop_ip(nh_str);
        let explicit_if = lr
            .egress_interfaces
            .get(idx)
            .and_then(|name| name_to_ifindex.get(name).copied())
            .or_else(|| parse_mpls_nexthop_ifindex(nh_str, name_to_ifindex));
        let raw_labels: &[u32] = if lr.action == "php" {
            &[]
        } else if let Some(per_path) = lr.path_out_labels.get(idx) {
            per_path.as_slice()
        } else {
            lr.out_labels.as_slice()
        };
        let Some((out_labels, is_php)) = normalize_path_labels(raw_labels, lr.action == "php")
        else {
            continue;
        };
        let weight = lr.next_hop_weights.get(idx).copied().unwrap_or(1).max(1);
        if let Some(nh) = resolve_mpls_egress_path(
            state,
            &lr.table,
            nh_ip,
            explicit_if,
            out_labels,
            is_php,
            weight,
        ) {
            paths.push(nh);
        }
    }
    paths
}

fn normalize_path_labels(raw: &[u32], force_php: bool) -> Option<(SmallVec<[u32; 4]>, bool)> {
    if force_php || raw.is_empty() {
        return Some((SmallVec::new(), true));
    }
    if raw.len() == 1 && raw[0] == MPLS_LABEL_IMPLICIT_NULL {
        return Some((SmallVec::new(), true));
    }
    if raw.len() > MPLS_MAX_STACK_DEPTH {
        return None;
    }
    // Reject illegal reserved labels and implicit-null inside multi-label stacks.
    if raw.iter().any(|&l| !is_valid_wire_label(l)) {
        return None;
    }
    Some((raw.iter().copied().collect(), false))
}

fn install_imposition_route(
    imp: &MplsImpositionRouteSnapshot,
    state: &ForwardingState,
    name_to_ifindex: &FxHashMap<String, i32>,
    builder: &mut MplsLfibBuilder,
) {
    if imp.out_labels.is_empty()
        || imp.out_labels.len() > MPLS_MAX_STACK_DEPTH
        || imp.out_labels.iter().any(|&l| !is_valid_wire_label(l))
    {
        return;
    }
    let domain = resolve_vrf_domain(state, &imp.table, imp.table_id);
    let nh_ip = parse_mpls_nexthop_ip(&imp.next_hop);
    // Reserve egress_ifindex == 0 strictly for genuinely unspecified interfaces (#19669).
    // Keep an explicitly interface-bound imposition inactive when its named interface
    // is absent or admin-disabled rather than turning it into a wildcard selector.
    let explicit_if_name = if !imp.egress_interface.trim().is_empty() {
        Some(imp.egress_interface.trim())
    } else {
        imp.next_hop
            .split_once('@')
            .map(|(_, if_name)| if_name.trim())
            .filter(|s| !s.is_empty())
    };
    let egress_ifindex = match explicit_if_name {
        Some(if_name) => {
            let Some(&ifindex) = name_to_ifindex.get(if_name) else {
                return;
            };
            if ifindex <= 0 {
                return;
            }
            ifindex
        }
        None => 0,
    };
    let entry = MplsImpositionEntry {
        out_labels: imp.out_labels.iter().copied().collect(),
        ttl_mode: parse_ttl_mode(&imp.ttl_mode),
        exp_override: imp.exp_override,
    };

    if let Some((v4, plen)) = parse_cidr_v4(&imp.destination) {
        let nh_v4 = match nh_ip {
            Some(IpAddr::V4(ip)) => Some(ip),
            _ => None,
        };
        builder.add_imposition_v4(domain, v4, plen, nh_v4, egress_ifindex, entry);
    } else if let Some((v6, plen)) = parse_cidr_v6(&imp.destination) {
        let nh_v6 = match nh_ip {
            Some(IpAddr::V6(ip)) => Some(ip),
            _ => None,
        };
        builder.add_imposition_v6(domain, v6, plen, nh_v6, egress_ifindex, entry);
    }
}

fn resolve_mpls_egress_path(
    state: &ForwardingState,
    table_hint: &str,
    next_hop: Option<IpAddr>,
    explicit_ifindex: Option<i32>,
    out_labels: SmallVec<[u32; 4]>,
    is_php: bool,
    weight: u16,
) -> Option<MplsNexthop> {
    let egress_ifindex = explicit_ifindex
        .filter(|&i| i > 0)
        .unwrap_or_else(|| lookup_connected_ifindex_lpm(state, table_hint, next_hop));
    if egress_ifindex <= 0 {
        return None;
    }
    let egress = state.egress.get(&egress_ifindex)?;
    if !is_valid_unicast_mac(egress.src_mac) {
        return None;
    }
    let tx_ifindex = if egress.bind_ifindex > 0 {
        egress.bind_ifindex
    } else {
        egress_ifindex
    };
    let dst_mac = next_hop
        .and_then(|ip| state.neighbors.get(&(egress_ifindex, ip)).map(|n| n.mac))
        .filter(|&mac| is_valid_unicast_mac(mac))
        .unwrap_or([0u8; 6]);
    // An Ethernet switching path with neither a valid cached MAC nor an IP
    // next-hop key can never resolve a destination MAC at runtime (#19665).
    if next_hop.is_none() && !is_valid_unicast_mac(dst_mac) {
        return None;
    }

    Some(MplsNexthop {
        egress_ifindex,
        tx_ifindex,
        vlan_id: egress.vlan_id,
        mtu: egress.mtu.min(u16::MAX as usize) as u16,
        redundancy_group: egress.redundancy_group,
        src_mac: egress.src_mac,
        dst_mac,
        next_hop_ip: next_hop,
        weight,
        out_labels,
        is_php,
    })
}

/// Table-scoped longest-prefix-match lookup over connected routes so a shared
/// RFC1918 subnet in a different VRF never hijacks an MPLS nexthop interface.
fn lookup_connected_ifindex_lpm(
    state: &ForwardingState,
    table_hint: &str,
    next_hop: Option<IpAddr>,
) -> i32 {
    match next_hop {
        Some(IpAddr::V4(v4)) => {
            let target_table = if table_hint.is_empty() {
                "inet.0"
            } else {
                table_hint
            };
            state
                .connected_v4
                .iter()
                .filter(|c| {
                    c.prefix.contains(v4)
                        && (c.table == target_table
                            || (table_hint.is_empty() && c.table.is_empty()))
                })
                .max_by_key(|c| c.prefix.prefix_len())
                .map(|c| c.ifindex)
                .unwrap_or(0)
        }
        Some(IpAddr::V6(v6)) => {
            let target_table = if table_hint.is_empty() {
                "inet6.0"
            } else {
                table_hint
            };
            state
                .connected_v6
                .iter()
                .filter(|c| {
                    c.prefix.contains(v6)
                        && (c.table == target_table
                            || (table_hint.is_empty() && c.table.is_empty()))
                })
                .max_by_key(|c| c.prefix.prefix_len())
                .map(|c| c.ifindex)
                .unwrap_or(0)
        }
        None => 0,
    }
}

/// Maps a routing-instance / table name (e.g. `"cust-a.inet.0"`, `"cust-a.inet6.0"`,
/// or `"cust-a"`) to its `ForwardingState.install_tables` routing domain ID.
fn resolve_vrf_domain(state: &ForwardingState, table: &str, hint_id: u32) -> u32 {
    if table.is_empty() || table == "inet.0" || table == "inet6.0" {
        return 0;
    }
    let inst = table
        .strip_suffix(".inet.0")
        .or_else(|| table.strip_suffix(".inet6.0"))
        .unwrap_or(table);
    let want_v4 = format!("{inst}.inet.0");
    let want_v6 = format!("{inst}.inet6.0");
    for (&domain, tables) in &state.install_tables {
        if tables.v4.as_deref() == Some(table)
            || tables.v6.as_deref() == Some(table)
            || tables.v4.as_deref() == Some(want_v4.as_str())
            || tables.v6.as_deref() == Some(want_v6.as_str())
        {
            return domain;
        }
    }
    hint_id
}

fn parse_ttl_mode(raw: &str) -> MplsTtlMode {
    if raw.eq_ignore_ascii_case("pipe") {
        MplsTtlMode::Pipe
    } else {
        MplsTtlMode::Uniform
    }
}

fn parse_payload_hint(raw: &str) -> MplsPayloadHint {
    match raw.to_ascii_lowercase().as_str() {
        "ipv4" | "inet" | "v4" => MplsPayloadHint::Ipv4,
        "ipv6" | "inet6" | "v6" => MplsPayloadHint::Ipv6,
        _ => MplsPayloadHint::Any,
    }
}

fn parse_mpls_nexthop_ip(raw: &str) -> Option<IpAddr> {
    let token = raw.split('@').next().unwrap_or(raw).trim();
    if token.is_empty() {
        return None;
    }
    token.parse::<IpAddr>().ok()
}

fn parse_mpls_nexthop_ifindex(raw: &str, name_to_ifindex: &FxHashMap<String, i32>) -> Option<i32> {
    let (_, if_name) = raw.split_once('@')?;
    name_to_ifindex.get(if_name.trim()).copied()
}

fn parse_cidr_v4(raw: &str) -> Option<(Ipv4Addr, u8)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ip_s, plen_s)) = trimmed.split_once('/') {
        let ip = ip_s.parse::<Ipv4Addr>().ok()?;
        let plen = plen_s.parse::<u8>().ok()?;
        (plen <= 32).then_some((ip, plen))
    } else {
        let ip = trimmed.parse::<Ipv4Addr>().ok()?;
        Some((ip, 32))
    }
}

fn parse_cidr_v6(raw: &str) -> Option<(Ipv6Addr, u8)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ip_s, plen_s)) = trimmed.split_once('/') {
        let ip = ip_s.parse::<Ipv6Addr>().ok()?;
        let plen = plen_s.parse::<u8>().ok()?;
        (plen <= 128).then_some((ip, plen))
    } else {
        let ip = trimmed.parse::<Ipv6Addr>().ok()?;
        Some((ip, 128))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mpls::{MplsIngressOutcome, MplsLabelWord, process_mpls_ingress};
    use crate::protocol::{
        ConfigSnapshot, ControlRequest, InterfaceSnapshot, MplsConfigSnapshot,
        MplsImpositionRouteSnapshot, MplsLabelRouteSnapshot, NeighborSnapshot,
    };

    fn make_labeled_ipv4_pkt(in_label: u32, src_last: u8, dst_last: u8) -> Vec<u8> {
        let mut pkt = vec![0u8; 14 + 4 + 20];
        pkt[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]);
        pkt[6..12].copy_from_slice(&[0x02, 0x99, 0x00, 0x00, 0x00, src_last]);
        pkt[12..14].copy_from_slice(&0x8847u16.to_be_bytes());
        let word = MplsLabelWord {
            label: in_label,
            tc: 0,
            bos: true,
            ttl: 64,
        };
        pkt[14..18].copy_from_slice(&word.encode());
        pkt[18] = 0x45;
        pkt[20..22].copy_from_slice(&20u16.to_be_bytes());
        pkt[26] = 64;
        pkt[30..34].copy_from_slice(&[10, 1, 0, src_last]);
        pkt[34..38].copy_from_slice(&[10, 2, 0, dst_last]);
        pkt
    }

    #[test]
    fn mpls_mixed_swap_php_path_out_labels_json_roundtrip_19664() {
        let base_snap = ConfigSnapshot {
            version: 90,
            generation: 1,
            interfaces: vec![
                InterfaceSnapshot {
                    name: "ge-0/0/0.0".into(),
                    linux_name: "ge-0-0-0".into(),
                    ifindex: 10,
                    hardware_addr: "02:00:00:00:00:0a".into(),
                    mtu: 1500,
                    family_mpls: true,
                    ..Default::default()
                },
                InterfaceSnapshot {
                    name: "ge-0/0/1.0".into(),
                    linux_name: "ge-0-0-1".into(),
                    ifindex: 11,
                    hardware_addr: "02:00:00:00:00:0b".into(),
                    mtu: 1500,
                    family_mpls: true,
                    ..Default::default()
                },
            ],
            neighbors: vec![
                NeighborSnapshot {
                    ifindex: 10,
                    family: "inet".into(),
                    ip: "10.0.0.2".into(),
                    mac: "02:00:00:00:00:22".into(),
                    state: "reachable".into(),
                    ..Default::default()
                },
                NeighborSnapshot {
                    ifindex: 11,
                    family: "inet".into(),
                    ip: "10.0.0.6".into(),
                    mac: "02:00:00:00:00:66".into(),
                    state: "reachable".into(),
                    ..Default::default()
                },
            ],
            mpls: Some(MplsConfigSnapshot {
                enabled_interfaces: vec!["ge-0/0/0.0".into(), "ge-0/0/1.0".into()],
                label_routes: vec![MplsLabelRouteSnapshot {
                    in_label: 100,
                    action: "swap".into(),
                    out_labels: vec![200],
                    path_out_labels: vec![vec![200], vec![]],
                    next_hops: vec!["10.0.0.2".into(), "10.0.0.6".into()],
                    next_hop_weights: vec![1, 1],
                    egress_interfaces: vec!["ge-0/0/0.0".into(), "ge-0/0/1.0".into()],
                    source: "bgp".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let base_req = ControlRequest {
            request_type: "apply_snapshot".into(),
            snapshot: Some(base_snap),
            ..Default::default()
        };
        let empty_inner_json = serde_json::to_string(&base_req).expect("serialize ControlRequest");
        assert!(
            empty_inner_json.contains(r#""path_out_labels":[[200],[]]"#),
            "wire JSON must encode empty inner array: {empty_inner_json}"
        );
        let null_inner_json = empty_inner_json.replace(
            r#""path_out_labels":[[200],[]]"#,
            r#""path_out_labels":[[200],null]"#,
        );
        assert!(null_inner_json.contains(r#""path_out_labels":[[200],null]"#));

        // Explicit outer `"path_out_labels":null` must also decode cleanly as empty Vec.
        let null_outer_json = empty_inner_json.replace(
            r#""path_out_labels":[[200],[]]"#,
            r#""path_out_labels":null"#,
        );
        let null_outer_req: ControlRequest = serde_json::from_str(&null_outer_json)
            .expect("ControlRequest must decode outer null path_out_labels");
        assert!(
            null_outer_req.snapshot.unwrap().mpls.unwrap().label_routes[0]
                .path_out_labels
                .is_empty()
        );

        for req_json in [empty_inner_json, null_inner_json] {
            let req: ControlRequest = serde_json::from_str(&req_json)
                .expect("ControlRequest must decode mixed path_out_labels");
            let snap = req.snapshot.expect("snapshot present");
            let lr = &snap.mpls.as_ref().unwrap().label_routes[0];
            assert_eq!(lr.path_out_labels, vec![vec![200u32], vec![]]);

            let fwd = build_forwarding_state(&snap);
            let entry = fwd
                .mpls
                .lookup(100, true)
                .expect("LFIB label 100 installed");
            match &entry.action {
                MplsAction::Swap { paths, .. } => {
                    assert_eq!(paths.len(), 2, "both swap and PHP paths must be installed");
                    assert!(!paths[0].is_php);
                    assert_eq!(paths[0].out_labels.as_slice(), &[200]);
                    assert_eq!(paths[0].egress_ifindex, 10);
                    assert!(paths[1].is_php);
                    assert!(paths[1].out_labels.is_empty());
                    assert_eq!(paths[1].egress_ifindex, 11);
                }
                other => panic!("expected mixed Swap action, got {other:?}"),
            }

            let mut saw_swap = false;
            let mut saw_php = false;
            let mut out = vec![0u8; 256];
            for i in 1u8..=32 {
                let pkt = make_labeled_ipv4_pkt(100, i, i);
                match process_mpls_ingress(&pkt, 10, &fwd.mpls, &mut out, |nh| Some(nh.dst_mac)) {
                    MplsIngressOutcome::Transmit {
                        egress_ifindex,
                        len,
                        ..
                    } => {
                        let et = u16::from_be_bytes([out[12], out[13]]);
                        if egress_ifindex == 10 {
                            assert_eq!(et, 0x8847);
                            let word = MplsLabelWord::decode([out[14], out[15], out[16], out[17]]);
                            assert_eq!(word.label, 200);
                            saw_swap = true;
                        } else if egress_ifindex == 11 {
                            assert_eq!(et, 0x0800, "PHP path must emit unlabeled IPv4");
                            assert_eq!(len, 14 + 20);
                            saw_php = true;
                        }
                    }
                    other => panic!("unexpected outcome: {other:?}"),
                }
            }
            assert!(
                saw_swap && saw_php,
                "expected both swap and PHP paths exercised"
            );
        }
    }

    #[test]
    fn mpls_interface_only_path_without_nexthop_omitted_while_gateway_forwards_19665() {
        let snap = ConfigSnapshot {
            interfaces: vec![
                InterfaceSnapshot {
                    name: "ge-0/0/0.0".into(),
                    linux_name: "ge-0-0-0".into(),
                    ifindex: 10,
                    hardware_addr: "02:00:00:00:00:0a".into(),
                    mtu: 1500,
                    family_mpls: true,
                    ..Default::default()
                },
                InterfaceSnapshot {
                    name: "ge-0/0/1.0".into(),
                    linux_name: "ge-0-0-1".into(),
                    ifindex: 11,
                    hardware_addr: "02:00:00:00:00:0b".into(),
                    mtu: 1500,
                    family_mpls: true,
                    ..Default::default()
                },
            ],
            neighbors: vec![NeighborSnapshot {
                ifindex: 11,
                ip: "10.0.0.2".into(),
                mac: "02:00:00:00:00:22".into(),
                state: "reachable".into(),
                ..Default::default()
            }],
            mpls: Some(MplsConfigSnapshot {
                enabled_interfaces: vec!["ge-0/0/0.0".into(), "ge-0/0/1.0".into()],
                label_routes: vec![
                    MplsLabelRouteSnapshot {
                        in_label: 110,
                        action: "swap".into(),
                        out_labels: vec![210],
                        egress_interfaces: vec!["ge-0/0/1.0".into()],
                        ..Default::default()
                    },
                    MplsLabelRouteSnapshot {
                        in_label: 111,
                        action: "php".into(),
                        egress_interfaces: vec!["ge-0/0/1.0".into()],
                        ..Default::default()
                    },
                    MplsLabelRouteSnapshot {
                        in_label: 120,
                        action: "swap".into(),
                        out_labels: vec![220],
                        next_hops: vec!["10.0.0.2".into()],
                        egress_interfaces: vec!["ge-0/0/1.0".into()],
                        ..Default::default()
                    },
                    MplsLabelRouteSnapshot {
                        in_label: 121,
                        action: "php".into(),
                        next_hops: vec!["10.0.0.2".into()],
                        egress_interfaces: vec!["ge-0/0/1.0".into()],
                        ..Default::default()
                    },
                    // Initially unresolved gateway-backed path MUST still install so dynamic ARP/NDP can resolve it.
                    MplsLabelRouteSnapshot {
                        in_label: 122,
                        action: "swap".into(),
                        out_labels: vec![222],
                        next_hops: vec!["10.0.0.99".into()],
                        egress_interfaces: vec!["ge-0/0/1.0".into()],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        };

        let fwd = build_forwarding_state(&snap);
        assert!(
            fwd.mpls.lookup(110, true).is_none(),
            "interface-only swap without IP next-hop must not be installed"
        );
        assert!(
            fwd.mpls.lookup(111, true).is_none(),
            "interface-only PHP without IP next-hop must not be installed"
        );
        assert!(
            fwd.mpls.lookup(122, true).is_some(),
            "initially unresolved gateway-backed path must stay installed for live neighbor resolution"
        );

        let mut out = vec![0u8; 256];
        for (in_label, expect_et) in [(120u32, 0x8847u16), (121u32, 0x0800u16)] {
            let pkt = make_labeled_ipv4_pkt(in_label, 1, 2);
            match process_mpls_ingress(&pkt, 10, &fwd.mpls, &mut out, |nh| Some(nh.dst_mac)) {
                MplsIngressOutcome::Transmit { egress_ifindex, .. } => {
                    assert_eq!(egress_ifindex, 11);
                    assert_eq!(&out[0..6], &[0x02, 0x00, 0x00, 0x00, 0x00, 0x22]);
                    assert_eq!(u16::from_be_bytes([out[12], out[13]]), expect_et);
                }
                other => panic!("gateway-backed label {in_label} must transmit, got {other:?}"),
            }
        }
    }

    #[test]
    fn mpls_lsp_prefix_imposition_v4_24_and_v6_64_match_inside_miss_outside_19668() {
        let snap = ConfigSnapshot {
            interfaces: vec![InterfaceSnapshot {
                name: "ge-0/0/0.0".into(),
                linux_name: "ge-0-0-0".into(),
                ifindex: 10,
                hardware_addr: "02:00:00:00:00:0a".into(),
                mtu: 1500,
                family_mpls: true,
                ..Default::default()
            }],
            mpls: Some(MplsConfigSnapshot {
                enabled_interfaces: vec!["ge-0/0/0.0".into()],
                imposition_routes: vec![
                    MplsImpositionRouteSnapshot {
                        table: "inet.0".into(),
                        destination: "198.51.100.0/24".into(),
                        next_hop: "10.0.0.2".into(),
                        out_labels: vec![1002],
                        ..Default::default()
                    },
                    MplsImpositionRouteSnapshot {
                        table: "inet6.0".into(),
                        destination: "2001:db8:cafe::/64".into(),
                        next_hop: "2001:db8:1::2".into(),
                        out_labels: vec![1004],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        };

        let fwd = build_forwarding_state(&snap);
        let nh4 = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        let nh6 = Some(IpAddr::V6("2001:db8:1::2".parse().unwrap()));

        let inside4 = fwd
            .mpls
            .lookup_imposition(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)), 0, 10, nh4)
            .expect("inside /24 must match LSP imposition");
        assert_eq!(inside4.out_labels.as_slice(), &[1002]);
        assert!(
            fwd.mpls
                .lookup_imposition(IpAddr::V4(Ipv4Addr::new(198, 51, 101, 1)), 0, 10, nh4)
                .is_none(),
            "outside /24 must not match LSP imposition"
        );

        let inside6 = fwd
            .mpls
            .lookup_imposition(IpAddr::V6("2001:db8:cafe::99".parse().unwrap()), 0, 10, nh6)
            .expect("inside /64 must match LSP imposition");
        assert_eq!(inside6.out_labels.as_slice(), &[1004]);
        assert!(
            fwd.mpls
                .lookup_imposition(IpAddr::V6("2001:db8:beef::99".parse().unwrap()), 0, 10, nh6)
                .is_none(),
            "outside /64 must not match LSP imposition"
        );
    }

    #[test]
    fn mpls_unresolved_explicit_imposition_interface_stays_inactive_19669() {
        let dst_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let alt_nh = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 2)));

        let snap_absent = ConfigSnapshot {
            interfaces: vec![
                InterfaceSnapshot {
                    name: "ge-0/0/1.0".into(),
                    linux_name: "ge-0-0-1".into(),
                    ifindex: 10,
                    hardware_addr: "02:00:00:00:00:0a".into(),
                    mtu: 1500,
                    admin_disabled: true,
                    family_mpls: true,
                    ..Default::default()
                },
                InterfaceSnapshot {
                    name: "ge-0/0/2.0".into(),
                    linux_name: "ge-0-0-2".into(),
                    ifindex: 20,
                    hardware_addr: "02:00:00:00:00:0b".into(),
                    mtu: 1500,
                    family_mpls: true,
                    ..Default::default()
                },
            ],
            mpls: Some(MplsConfigSnapshot {
                enabled_interfaces: vec!["ge-0/0/1.0".into(), "ge-0/0/2.0".into()],
                imposition_routes: vec![
                    MplsImpositionRouteSnapshot {
                        table: "inet.0".into(),
                        destination: "192.0.2.0/24".into(),
                        egress_interface: "ge-0/0/1.0".into(),
                        out_labels: vec![1000],
                        ..Default::default()
                    },
                    MplsImpositionRouteSnapshot {
                        table: "inet.0".into(),
                        destination: "198.51.100.0/24".into(),
                        next_hop: "10.0.0.2@ge-0/0/1.0".into(),
                        out_labels: vec![1001],
                        ..Default::default()
                    },
                    MplsImpositionRouteSnapshot {
                        table: "inet.0".into(),
                        destination: "203.0.113.0/24".into(),
                        next_hop: "10.0.99.2".into(),
                        out_labels: vec![1002],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        };

        let fwd_absent = build_forwarding_state(&snap_absent);
        assert!(
            fwd_absent
                .mpls
                .lookup_imposition(dst_v4, 0, 20, alt_nh)
                .is_none(),
            "unresolved explicit egress_interface must stay inactive and never match alternate egress 20"
        );
        assert!(
            fwd_absent
                .mpls
                .lookup_imposition(
                    IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
                    0,
                    20,
                    Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
                )
                .is_none(),
            "unresolved @interface suffix must stay inactive and never match alternate egress 20"
        );
        assert_eq!(
            fwd_absent
                .mpls
                .lookup_imposition(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)), 0, 20, alt_nh)
                .expect("genuinely unspecified egress_interface remains active")
                .out_labels
                .as_slice(),
            &[1002]
        );

        let mut snap_restored = snap_absent;
        snap_restored.interfaces[0].admin_disabled = false;
        let fwd_restored = build_forwarding_state(&snap_restored);
        assert_eq!(
            fwd_restored
                .mpls
                .lookup_imposition(dst_v4, 0, 10, alt_nh)
                .expect("restored ge-0/0/1.0 must resume labeling")
                .out_labels
                .as_slice(),
            &[1000]
        );
        assert!(
            fwd_restored
                .mpls
                .lookup_imposition(dst_v4, 0, 20, alt_nh)
                .is_none(),
            "restored ge-0/0/1.0 rule must still not impose on alternate egress 20"
        );
        assert!(
            fwd_restored
                .mpls
                .lookup_imposition(dst_v4, 0, 0, alt_nh)
                .is_none(),
            "egress_ifindex=0 must not match a positive rule.egress_ifindex"
        );
    }
}
