// #19187: per-node FRR/kernel-learned route asymmetry must not let a split
// node (or a newly activating node before FRR reconvergence) revoke a valid
// SNAT flow on its stored fallback egress line.
use super::tests_split_rg_failback_18531::*;
use super::tests_support::*;
use super::*;
use std::num::NonZeroI32;

/// reth0.50 in the captured fw1 snapshot: the WAN gateway fallback VLAN.
const WAN_GATEWAY_UNIT_IFINDEX: i32 = 13;
/// Legacy peer ifindex not present in this node's `forwarding.egress`.
const LEGACY_PEER_EGRESS_IFINDEX: i32 = 211;
/// Learned prefix P hosts (NOT connected prefixes -> DestinationOwner::Unknown).
const LEARNED_DST_V4: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
const LEARNED_DST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0x0198, 0x0051, 0, 0, 0, 7);
/// Interface-scoped pool SNAT addresses (for `to_interface: "reth0.80"`).
const POOL_LAN_HOST_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 242);
const POOL_SNAT_V4: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 7);
const POOL_LAN_HOST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x559, 0x8585, 0xef00, 0, 0, 0, 0x242);
const POOL_SNAT_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x80, 0, 0, 0, 7);

fn learned_dst(family: Family) -> IpAddr {
    match family {
        Family::V4 => IpAddr::V4(LEARNED_DST_V4),
        Family::V6 => IpAddr::V6(LEARNED_DST_V6),
    }
}

fn pool_addrs(family: Family) -> (IpAddr, IpAddr) {
    match family {
        Family::V4 => (IpAddr::V4(POOL_LAN_HOST_V4), IpAddr::V4(POOL_SNAT_V4)),
        Family::V6 => (IpAddr::V6(POOL_LAN_HOST_V6), IpAddr::V6(POOL_SNAT_V6)),
    }
}

/// Snapshot JSON helper based on `snap-split-fw1.json` with default routes via
/// `reth0.50` (egress 13) and optional mutations.
fn split_snapshot_json() -> serde_json::Value {
    let raw = include_str!("testdata_15742h/snap-split-fw1.json");
    let mut v: serde_json::Value = serde_json::from_str(raw).expect("json");
    let mut snap = v["snapshot"].take();
    for iface in snap["interfaces"].as_array_mut().expect("interfaces") {
        if iface["ifindex"].as_i64() == Some(WAN_GATEWAY_UNIT_IFINDEX as i64) {
            iface["connected_rg_peer_owned"] = serde_json::Value::Bool(false);
        }
    }
    let routes = snap["routes"].as_array_mut().expect("routes");
    for (table, family, dst, next_hop) in [
        ("inet.0", "inet", "172.16.50.0/24", None),
        ("inet.0", "inet", "0.0.0.0/0", Some("172.16.50.1")),
        ("inet6.0", "inet6", "2001:559:8585:50::/64", None),
        ("inet6.0", "inet6", "::/0", Some("2001:559:8585:50::1")),
    ] {
        routes.push(serde_json::json!({
            "table": table, "family": family, "destination": dst,
            "next_hops": next_hop.map(|n| vec![n]).unwrap_or_default(),
            "next_hop_weights": [], "discard": false, "reject": false,
            "cluster_terminal": false, "next_table": "", "rule_priority": 0,
            "preference": if next_hop.is_some() { 5 } else { 0 },
        }));
    }
    snap
}

/// Split forwarding with interface-scoped pool SNAT rules on `reth0.80` (both
/// v4 and v6) so fallback onto `reth0.50` fails pool SNAT validation too.
fn split_forwarding_with_iface_scoped_pool() -> ForwardingState {
    let mut snap = split_snapshot_json();
    let rules = snap["source_nat_rules"].as_array_mut().expect("snat rules");
    for rule in rules.iter_mut() {
        if rule["name"] == "pool-snat" {
            rule["to_interface"] = serde_json::Value::String("reth0.80".to_string());
        }
    }
    rules.insert(
        1,
        serde_json::json!({
            "name": "pool-snat6",
            "counter_id": 4004929369u64,
            "from_zone": "lan",
            "to_zone": "wan",
            "from_interface": "",
            "to_interface": "reth0.80",
            "from_routing_instance": "",
            "to_routing_instance": "",
            "source_addresses": ["2001:559:8585:ef00::240/124"],
            "destination_addresses": [],
            "interface_mode": false,
            "off": false,
            "pool_name": "pool-snat6-pool",
            "pool_addresses": ["2001:559:8585:80::7/128"],
            "port_low": 30000,
            "port_high": 49999,
            "pool_no_translation": false,
            "address_persistent": false,
            "persistent_nat": false,
            "persistent_nat_permit_any_remote_host": false,
            "persistent_nat_permit": "",
            "persistent_nat_inactivity_timeout": 0,
            "pool_unusable": false,
            "pool_unusable_reason": "",
            "match_destination_ports": [],
            "match_applications": [],
            "deterministic_mode": 0,
            "deterministic_block_size": 0,
            "deterministic_blocks_per_ip": 0,
            "deterministic_host_base": 0,
            "deterministic_host_count": 0,
            "lenient_match_dropped": false
        }),
    );
    let neighbors = snap["neighbors"].as_array_mut().expect("neighbors");
    for (family, ip) in [
        ("inet", "10.0.61.242"),
        ("inet6", "2001:559:8585:ef00::242"),
    ] {
        neighbors.push(serde_json::json!({
            "interface": "ge-7-0-1",
            "ifindex": LAN_IFINDEX,
            "family": family,
            "ip": ip,
            "mac": "10:66:6a:0b:d0:17",
            "state": "reachable",
            "router": false,
            "link_local": false,
        }));
    }
    let parsed: crate::ConfigSnapshot = serde_json::from_value(snap).expect("decode snapshot");
    build_forwarding_state(&parsed)
}

/// Split forwarding where fallback `reth0.50` (13) belongs to ACTIVE RG2 while
/// peer egress `reth0.80` (14) remains in INACTIVE RG1.
fn active_rg_fallback_forwarding() -> ForwardingState {
    let mut snap = split_snapshot_json();
    for iface in snap["interfaces"].as_array_mut().expect("interfaces") {
        if iface["ifindex"].as_i64() == Some(WAN_GATEWAY_UNIT_IFINDEX as i64) {
            iface["redundancy_group"] = serde_json::Value::from(2);
            iface["connected_rg_peer_owned"] = serde_json::Value::Bool(false);
        }
    }
    let parsed: crate::ConfigSnapshot = serde_json::from_value(snap).expect("decode snapshot");
    build_forwarding_state(&parsed)
}

/// Activated-RG1 forwarding BEFORE FRR relearns prefix P (reth0.80 is local
/// with its connected /24 & /64, default still points to reth0.50; no P route).
fn activated_pre_frr_forwarding(readdress_reth0_80: bool, withdraw_snat: bool) -> ForwardingState {
    let mut snap = split_snapshot_json();
    for iface in snap["interfaces"].as_array_mut().expect("interfaces") {
        if iface["connected_rg_peer_owned"].as_bool() == Some(true) {
            iface["connected_rg_peer_owned"] = serde_json::Value::Bool(false);
        }
        if readdress_reth0_80 && iface["ifindex"].as_i64() == Some(WAN_UNIT_IFINDEX as i64) {
            iface["addresses"] = serde_json::json!([
                {"family": "inet", "address": "169.254.1.2/32", "scope": 0},
                {"family": "inet", "address": "172.16.80.99/24", "scope": 0},
                {"family": "inet6", "address": "2001:559:8585:80::99/64", "scope": 0},
                {"family": "inet6", "address": "fe80::bf:72ff:fe16:101/64", "scope": 253}
            ]);
        }
    }
    let routes = snap["routes"].as_array_mut().expect("routes");
    for (table, family, dst) in [
        ("inet.0", "inet", "172.16.80.0/24"),
        ("inet6.0", "inet6", "2001:559:8585:80::/64"),
    ] {
        routes.push(serde_json::json!({
            "table": table, "family": family, "destination": dst,
            "next_hops": [],
            "next_hop_weights": [], "discard": false, "reject": false,
            "cluster_terminal": false, "next_table": "", "rule_priority": 0,
            "preference": 0,
        }));
    }
    if withdraw_snat {
        snap["source_nat_rules"] = serde_json::json!([]);
    }
    let parsed: crate::ConfigSnapshot = serde_json::from_value(snap).expect("decode snapshot");
    build_forwarding_state(&parsed)
}

/// Activated-RG1 forwarding AFTER FRR relearns prefix P via `reth0.80` (egress 14).
fn activated_converged_forwarding() -> ForwardingState {
    let mut snap = split_snapshot_json();
    for iface in snap["interfaces"].as_array_mut().expect("interfaces") {
        if iface["connected_rg_peer_owned"].as_bool() == Some(true) {
            iface["connected_rg_peer_owned"] = serde_json::Value::Bool(false);
        }
    }
    let routes = snap["routes"].as_array_mut().expect("routes");
    for (table, family, dst, next_hop) in [
        ("inet.0", "inet", "172.16.80.0/24", None),
        ("inet6.0", "inet6", "2001:559:8585:80::/64", None),
        ("inet.0", "inet", "198.51.100.0/24", Some("172.16.80.200")),
        ("inet6.0", "inet6", "2001:db8:198:51::/64", Some("2001:559:8585:80::200")),
    ] {
        routes.push(serde_json::json!({
            "table": table, "family": family, "destination": dst,
            "next_hops": next_hop.map(|n| vec![n]).unwrap_or_default(),
            "next_hop_weights": [], "discard": false, "reject": false,
            "cluster_terminal": false, "next_table": "", "rule_priority": 0,
            "preference": if next_hop.is_some() { 5 } else { 0 },
        }));
    }
    let parsed: crate::ConfigSnapshot = serde_json::from_value(snap).expect("decode snapshot");
    build_forwarding_state(&parsed)
}

fn build_learned_forward(
    forwarding: &ForwardingState,
    family: Family,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    rewrite_src: IpAddr,
    rewrite_src_port: Option<u16>,
    peer_egress_ifindex: i32,
) -> SyncedSessionEntry {
    let mut entry = exported_forward(forwarding, family);
    entry.key.src_ip = src_ip;
    entry.key.dst_ip = dst_ip;
    entry.decision.nat.rewrite_src = Some(rewrite_src);
    entry.decision.nat.rewrite_src_port = rewrite_src_port;
    entry.decision.resolution.egress_ifindex = peer_egress_ifindex;
    entry.decision.resolution.tx_ifindex = WAN_PARENT_IFINDEX;
    entry.decision.resolution.next_hop = Some(dst_ip);
    // Idle (`served = false`): #16217 established-with-traffic guard cannot
    // mask any revocation.
    entry.fwd_packets = 0;
    entry.rev_packets = 0;
    entry
}

fn import_learned_pair(
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    forward: SyncedSessionEntry,
    now_secs: u64,
) -> (SessionTable, crate::session::SessionKey) {
    let key = forward.key.clone();
    let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        forwarding,
        ha,
        &Arc::new(ShardedNeighborMap::default()),
        &forward,
        now_secs,
    )
    .expect("production reverse synthesis must produce the companion");
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(7, 9);
    apply_commands(
        &mut sessions,
        forwarding,
        ha,
        vec![
            WorkerCommand::UpsertSynced(forward),
            WorkerCommand::UpsertSynced(reverse),
        ],
    );
    assert_eq!(sessions.len(), 2, "fixture: imported pair");
    (sessions, key)
}

fn fabric_reply_for(
    forwarding: &ForwardingState,
    family: Family,
    dst_ip: IpAddr,
    snat_ip: IpAddr,
    snat_port: u16,
) -> (Vec<u8>, UserspaceDpMeta) {
    let mut frame = match (dst_ip, snat_ip) {
        (IpAddr::V4(w), IpAddr::V4(s)) => {
            build_txn_tcp_syn_frame_v4(w, s, DPORT, snat_port, TCP_ACK, LOCAL_FABRIC_MAC)
        }
        (IpAddr::V6(w), IpAddr::V6(s)) => {
            build_txn_tcp_frame_v6(w, s, DPORT, snat_port, TCP_ACK, LOCAL_FABRIC_MAC)
        }
        _ => unreachable!("one family"),
    };
    let [_, _, hi, lo] = forwarding.zone_name_to_id["wan"].to_be_bytes();
    frame[6..12].copy_from_slice(&[0x02, 0xbf, 0x72, FABRIC_ZONE_MAC_MAGIC, hi, lo]);
    let mut meta = match family {
        Family::V4 => txn_meta_v4(FABRIC_IFINDEX as u32, TCP_ACK, frame.len() as u16),
        Family::V6 => {
            let mut meta = txn_meta_v6(FABRIC_IFINDEX as u32, frame.len());
            meta.tcp_flags = TCP_ACK;
            meta
        }
    };
    set_flow(&mut meta, dst_ip, snat_ip, DPORT, snat_port);
    (frame, meta)
}

fn wan_reply_for(
    dst_ip: IpAddr,
    snat_ip: IpAddr,
    snat_port: u16,
    ingress_ifindex: i32,
    ingress_vlan_id: u16,
) -> (Vec<u8>, UserspaceDpMeta) {
    let wan_mac = [0x02, 0xbf, 0x72, 0x16, 0x01, 0x01];
    let (frame, mut meta) = match (dst_ip, snat_ip) {
        (IpAddr::V4(w), IpAddr::V4(s)) => {
            let frame = build_txn_tcp_syn_frame_v4(w, s, DPORT, snat_port, TCP_ACK, wan_mac);
            let meta = txn_meta_v4(ingress_ifindex as u32, TCP_ACK, frame.len() as u16);
            (frame, meta)
        }
        (IpAddr::V6(w), IpAddr::V6(s)) => {
            let frame = build_txn_tcp_frame_v6(w, s, DPORT, snat_port, TCP_ACK, wan_mac);
            let mut meta = txn_meta_v6(ingress_ifindex as u32, frame.len());
            meta.tcp_flags = TCP_ACK;
            (frame, meta)
        }
        _ => unreachable!("one family"),
    };
    meta.ingress_vlan_id = ingress_vlan_id;
    set_flow(&mut meta, dst_ip, snat_ip, DPORT, snat_port);
    (frame, meta)
}

fn lan_forward_for(src_ip: IpAddr, dst_ip: IpAddr) -> (Vec<u8>, UserspaceDpMeta) {
    let lan_mac = [0x02, 0xbf, 0x72, 0x16, 0x02, 0x03];
    let (frame, mut meta) = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let frame = build_txn_tcp_syn_frame_v4(s, d, SPORT, DPORT, TCP_ACK, lan_mac);
            let meta = txn_meta_v4(LAN_IFINDEX as u32, TCP_ACK, frame.len() as u16);
            (frame, meta)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let frame = build_txn_tcp_frame_v6(s, d, SPORT, DPORT, TCP_ACK, lan_mac);
            let mut meta = txn_meta_v6(LAN_IFINDEX as u32, frame.len());
            meta.tcp_flags = TCP_ACK;
            (frame, meta)
        }
        _ => unreachable!("one family"),
    };
    set_flow(&mut meta, src_ip, dst_ip, SPORT, DPORT);
    (frame, meta)
}

/// #19187 defect cell (Arm 1): pre-activation split-RG reverse hit on a
/// peer-learned prefix P (NOT connected -> `DestinationOwner::Unknown`) with
/// both interface SNAT and interface-scoped pool SNAT, IPv4 and IPv6, `served =
/// false`. RED without Arm 1 (StaleSourceNat revokes the pair); GREEN with Arm 1.
#[test]
fn pre_activation_split_rg_learned_prefix_reverse_hit_keeps_flow_19187() {
    let forwarding = split_forwarding_with_iface_scoped_pool();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = split_ha(now_secs);
    for family in [Family::V4, Family::V6] {
        let (lan_iface, _, snat_iface) = addrs(family);
        let (lan_pool, snat_pool) = pool_addrs(family);
        let dst = learned_dst(family);
        for (mode, src, snat, snat_port) in [
            ("interface-snat", lan_iface, snat_iface, None),
            ("pool-snat", lan_pool, snat_pool, Some(PAT_PORT)),
        ] {
            let forward = build_learned_forward(
                &forwarding,
                family,
                src,
                dst,
                snat,
                snat_port,
                WAN_UNIT_IFINDEX,
            );
            let (mut sessions, key) = import_learned_pair(&forwarding, &ha, forward, now_secs);
            let (decision, metadata, origin) =
                sessions.entry_with_origin(&key).expect("imported forward");
            assert_eq!(origin, SessionOrigin::SyncImport, "{family:?} {mode}");
            assert_eq!(
                decision.resolution.egress_ifindex, WAN_GATEWAY_UNIT_IFINDEX,
                "premise ({family:?} {mode}): split FIB falls back to reth0.50 (13)"
            );
            assert_eq!(
                metadata.peer_egress_ifindex,
                NonZeroI32::new(WAN_UNIT_IFINDEX),
                "premise ({family:?} {mode}): import captures peer egress reth0.80 (14)"
            );
            let (frame, meta) =
                fabric_reply_for(&forwarding, family, dst, snat, snat_port.unwrap_or(SPORT));
            let out = drive(&mut sessions, &forwarding, &ha, FABRIC, &frame, meta, 1);
            assert_eq!(
                out.session_hit, 1,
                "reply must hit reverse row ({family:?} {mode})"
            );
            assert_eq!(
                (out.snat_revoked, out.closes, sessions.len()),
                (0, 0, 2),
                "#19187 Arm 1 must keep valid SNAT flow on split learned-route fallback \
                 ({family:?} {mode})"
            );
            assert_eq!(
                out.tx,
                [0, 0, 1],
                "reply must be delivered to LAN host ({family:?} {mode})"
            );
            assert_eq!(
                sessions.source_nat_revalidated_config_generation(&key),
                None,
                "declined revalidation must leave source_nat_revalidated unstamped \
                 ({family:?} {mode})"
            );
        }
    }
}

/// #19187 active-RG fallback variant: when the fallback egress (`reth0.50`, 13)
/// belongs to locally ACTIVE RG2 while `peer_egress_ifindex` (`reth0.80`, 14)
/// belongs to INACTIVE RG1, a reverse hit is kept (the peer owns the forward
/// egress) whereas a forward hit attempting to exit locally on the active RG2
/// fallback is still revoked.
#[test]
fn active_rg_fallback_keeps_reverse_and_revokes_forward_19187() {
    let forwarding = active_rg_fallback_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = split_ha(now_secs);
    let (lan, _, snat) = addrs(Family::V4);
    let dst = learned_dst(Family::V4);

    // 1. Reverse hit -> kept.
    let forward = build_learned_forward(
        &forwarding,
        Family::V4,
        lan,
        dst,
        snat,
        None,
        WAN_UNIT_IFINDEX,
    );
    let (mut sessions, key) = import_learned_pair(&forwarding, &ha, forward, now_secs);
    let (decision, metadata, _) = sessions.entry_with_origin(&key).expect("forward row");
    assert_eq!(decision.resolution.egress_ifindex, WAN_GATEWAY_UNIT_IFINDEX);
    assert_eq!(metadata.peer_egress_ifindex, NonZeroI32::new(WAN_UNIT_IFINDEX));
    let (frame, meta) = fabric_reply_for(&forwarding, Family::V4, dst, snat, SPORT);
    let out = drive(&mut sessions, &forwarding, &ha, FABRIC, &frame, meta, 1);
    assert_eq!(out.session_hit, 1);
    assert_eq!(
        (out.snat_revoked, out.closes, sessions.len(), out.tx),
        (0, 0, 2, [0, 0, 1]),
        "reverse hit on active-RG fallback must survive while peer RG1 is inactive"
    );

    // 2. Forward hit on active RG2 fallback -> revoked.
    let forward = build_learned_forward(
        &forwarding,
        Family::V4,
        lan,
        dst,
        snat,
        None,
        WAN_UNIT_IFINDEX,
    );
    let (mut sessions, _) = import_learned_pair(&forwarding, &ha, forward, now_secs);
    let (frame, meta) = lan_forward_for(lan, dst);
    let out = drive(&mut sessions, &forwarding, &ha, LAN, &frame, meta, 1);
    assert_eq!(out.session_hit, 1);
    assert_eq!(
        (out.snat_revoked, sessions.len()),
        (1, 0),
        "forward hit exiting a locally active fallback RG must still revoke invalid SNAT"
    );
}

/// #19187 Arm 2 (post-activation pre-FRR-relearn window):
/// - Valid SNAT survives replies on `reth0.80` (both parent+vlan and
///   logical+vlan) and over fabric, staying UNSTAMPED until FIB converges.
/// - Readdressed `reth0.80` or withdrawn SNAT rules REVOKE immediately.
/// - Once FIB converges onto `reth0.80` (`egress_ifindex == 14`), the next
///   reply validates directly and STAMPS `source_nat_revalidated`.
#[test]
fn post_activation_pre_frr_relearn_window_valid_readdressed_and_converged_19187() {
    let split_fwd = rg_taking_node_forwarding();
    let pre_frr_valid = activated_pre_frr_forwarding(false, false);
    let pre_frr_readdressed = activated_pre_frr_forwarding(true, false);
    let pre_frr_withdrawn = activated_pre_frr_forwarding(false, true);
    let converged_fwd = activated_converged_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let split = split_ha(now_secs);
    let active = owner_ha(now_secs);

    for family in [Family::V4, Family::V6] {
        let (lan, _, snat) = addrs(family);
        let dst = learned_dst(family);

        // (a) Valid SNAT in post-activation pre-FRR window: survives across
        // RefreshOwnerRGS, parent+vlan (6,80), logical+vlan (14,80), and fabric,
        // and stays unstamped until FIB converges.
        for (arrival_label, binding, ingress_ifindex, ingress_vlan, is_fabric) in [
            ("parent+vlan", WAN, WAN_PARENT_IFINDEX, 80, false),
            ("logical+vlan", WAN, WAN_UNIT_IFINDEX, 80, false),
            ("fabric", FABRIC, FABRIC_IFINDEX, 0, true),
        ] {
            let forward = build_learned_forward(
                &split_fwd,
                family,
                lan,
                dst,
                snat,
                None,
                WAN_UNIT_IFINDEX,
            );
            let (mut sessions, key) = import_learned_pair(&split_fwd, &split, forward, now_secs);
            apply_commands(
                &mut sessions,
                &pre_frr_valid,
                &active,
                vec![WorkerCommand::RefreshOwnerRGS { owner_rgs: vec![1] }],
            );
            let (dec, md, _) = sessions.entry_with_origin(&key).expect("forward row");
            assert_eq!(
                dec.resolution.egress_ifindex, WAN_GATEWAY_UNIT_IFINDEX,
                "premise ({family:?} {arrival_label}): pre-FRR refresh still hits fallback 13"
            );
            assert_eq!(
                md.peer_egress_ifindex,
                NonZeroI32::new(WAN_UNIT_IFINDEX),
                "premise ({family:?} {arrival_label}): RefreshOwnerRGS preserves peer_egress_ifindex"
            );

            let (frame, meta) = if is_fabric {
                fabric_reply_for(&pre_frr_valid, family, dst, snat, SPORT)
            } else {
                wan_reply_for(dst, snat, SPORT, ingress_ifindex, ingress_vlan)
            };
            let out = drive(&mut sessions, &pre_frr_valid, &active, binding, &frame, meta, 1);
            assert_eq!(out.session_hit, 1, "{family:?} {arrival_label}");
            assert_eq!(
                (out.snat_revoked, out.closes, sessions.len(), out.tx),
                (0, 0, 2, [0, 0, 1]),
                "#19187 Arm 2 must keep valid SNAT in pre-FRR window ({family:?} {arrival_label})"
            );
            assert_eq!(
                sessions.source_nat_revalidated_config_generation(&key),
                None,
                "#19187 Arm 2 must leave row unstamped until FIB converges ({family:?} {arrival_label})"
            );

            // Now FIB converges (FRR relearns P via reth0.80) and RefreshOwnerRGS heals the line.
            apply_commands(
                &mut sessions,
                &converged_fwd,
                &active,
                vec![WorkerCommand::RefreshOwnerRGS { owner_rgs: vec![1] }],
            );
            let (healed_dec, _, _) = sessions.entry_with_origin(&key).expect("healed forward");
            assert_eq!(
                healed_dec.resolution.egress_ifindex, WAN_UNIT_IFINDEX,
                "converged FIB must heal stored egress onto reth0.80 ({family:?} {arrival_label})"
            );
            let (frame, meta) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
            let out = drive(&mut sessions, &converged_fwd, &active, WAN, &frame, meta, 1);
            assert_eq!(out.session_hit, 1, "{family:?} {arrival_label} post-converge");
            assert_eq!(
                (out.snat_revoked, out.closes, sessions.len(), out.tx),
                (0, 0, 2, [0, 0, 1]),
                "post-convergence reply must keep flow ({family:?} {arrival_label})"
            );
            assert_eq!(
                sessions.source_nat_revalidated_config_generation(&key),
                Some(7),
                "post-convergence reply must stamp source_nat_revalidated ({family:?} {arrival_label})"
            );
        }

        // (b) Readdressed reth0.80 AND withdrawn SNAT rules must REVOKE immediately.
        for (case_name, bad_fwd) in [
            ("readdressed-reth0.80", &pre_frr_readdressed),
            ("withdrawn-snat", &pre_frr_withdrawn),
        ] {
            let forward = build_learned_forward(
                &split_fwd,
                family,
                lan,
                dst,
                snat,
                None,
                WAN_UNIT_IFINDEX,
            );
            let (mut sessions, _key) = import_learned_pair(&split_fwd, &split, forward, now_secs);
            let (frame, meta) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
            let out = drive(&mut sessions, bad_fwd, &active, WAN, &frame, meta, 1);
            assert_eq!(out.session_hit, 1, "{family:?} {case_name}");
            assert_eq!(
                (out.snat_revoked, sessions.len()),
                (1, 0),
                "#19187 Arm 2 must revoke immediately when SNAT is invalid on peer egress \
                 ({family:?} {case_name})"
            );
        }
    }
}

/// Positive controls:
/// - Modern peer agreeing on gateway egress (`13 == 13`) still revokes invalid SNAT.
/// - Standalone (`ha == None`) still revokes even when `peer_egress_ifindex == Some(14)`.
/// - `SessionDomain::upsert_synced_session` stamps `peer_egress_ifindex` only for
///   validated non-tunnel local logical ifindexes (and leaves `None` for legacy
///   peer numbering `211` or tunnel resolutions).
#[test]
fn positive_controls_same_egress_standalone_and_session_import_19187() {
    let forwarding = rg_taking_node_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = split_ha(now_secs);
    let (lan, _, _) = addrs(Family::V4);
    let dst = learned_dst(Family::V4);
    let invalid_snat = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 99));

    // 1. Modern peer with 13 == 13 (peer ALSO routed via reth0.50) -> revokes.
    let forward = build_learned_forward(
        &forwarding,
        Family::V4,
        lan,
        dst,
        invalid_snat,
        None,
        WAN_GATEWAY_UNIT_IFINDEX,
    );
    let (mut sessions, key) = import_learned_pair(&forwarding, &ha, forward, now_secs);
    let (dec, md, _) = sessions.entry_with_origin(&key).expect("forward");
    assert_eq!(dec.resolution.egress_ifindex, WAN_GATEWAY_UNIT_IFINDEX);
    assert_eq!(
        md.peer_egress_ifindex,
        NonZeroI32::new(WAN_GATEWAY_UNIT_IFINDEX)
    );
    let (frame, meta) = fabric_reply_for(&forwarding, Family::V4, dst, invalid_snat, SPORT);
    let out = drive(&mut sessions, &forwarding, &ha, FABRIC, &frame, meta, 1);
    assert_eq!(out.session_hit, 1);
    assert_eq!(
        (out.snat_revoked, sessions.len()),
        (1, 0),
        "modern peer agreeing on egress (13 == 13) must still revoke invalid SNAT"
    );

    // 2. Standalone (ha == None) -> revokes even with peer_egress_ifindex = Some(14).
    let forward = build_learned_forward(
        &forwarding,
        Family::V4,
        lan,
        dst,
        IpAddr::V4(SNAT_IP),
        None,
        WAN_UNIT_IFINDEX,
    );
    let (mut sessions, key) = import_learned_pair(&forwarding, &ha, forward, now_secs);
    let reverse_key = crate::session::reverse_session_key(&key, sessions.entry_with_origin(&key).unwrap().0.nat);
    let (rev_dec, rev_md, rev_origin) = sessions.entry_with_origin(&reverse_key).expect("reverse");
    let flow = SessionFlow {
        src_ip: reverse_key.src_ip,
        dst_ip: reverse_key.dst_ip,
        forward_key: reverse_key.clone(),
    };
    let revoked = poll_descriptor::source_nat_revokes_on_session_hit_for_test(
        &forwarding,
        &mut sessions,
        &reverse_key,
        &rev_md,
        FABRIC_IFINDEX as u32,
        0,
        rev_dec,
        &flow,
        rev_origin,
        Some(false),
        None,
        monotonic_nanos(),
        None,
        true,
        None,
        None,
    );
    assert!(
        revoked,
        "standalone (ha == None) must still revoke diverging peer_egress_ifindex"
    );

    // 3. Coordinator SessionDomain::upsert_synced_session stamping rules.
    let mut coord = Coordinator::new();
    coord.set_forwarding_for_test(forwarding.clone());
    let valid_entry = build_learned_forward(
        &forwarding,
        Family::V4,
        lan,
        dst,
        IpAddr::V4(SNAT_IP),
        None,
        WAN_UNIT_IFINDEX,
    );
    assert_eq!(
        coord.upsert_synced_session(valid_entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coord
            .sessions
            .synced
            .lock()
            .unwrap()
            .get(&valid_entry.key)
            .expect("published")
            .metadata
            .peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "session_import must stamp validated peer_egress_ifindex before publishing to synced"
    );

    let mut legacy_entry = build_learned_forward(
        &forwarding,
        Family::V4,
        lan,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8)),
        IpAddr::V4(SNAT_IP),
        Some(40200),
        LEGACY_PEER_EGRESS_IFINDEX,
    );
    legacy_entry.session_id += 1;
    assert_eq!(
        coord.upsert_synced_session(legacy_entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coord
            .sessions
            .synced
            .lock()
            .unwrap()
            .get(&legacy_entry.key)
            .expect("published")
            .metadata
            .peer_egress_ifindex,
        None,
        "legacy peer ifindex absent from forwarding.egress must leave peer_egress_ifindex None"
    );

    let mut tunnel_entry = build_learned_forward(
        &forwarding,
        Family::V4,
        lan,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        IpAddr::V4(SNAT_IP),
        Some(40201),
        WAN_UNIT_IFINDEX,
    );
    tunnel_entry.session_id += 2;
    tunnel_entry.decision.resolution.tunnel_endpoint_id = 7;
    assert_eq!(
        coord.upsert_synced_session(tunnel_entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coord
            .sessions
            .synced
            .lock()
            .unwrap()
            .get(&tunnel_entry.key)
            .expect("published")
            .metadata
            .peer_egress_ifindex,
        None,
        "tunnel resolution must leave peer_egress_ifindex None"
    );
}

/// #19187 lifecycle controls:
/// - Promotion to `SharedPromote` clears `peer_egress_ifindex` to `None` on
///   both worker and shared rows (for both direct forward promotion and
///   reverse-hit paired forward promotion).
/// - `DemoteOwnerRGS` stamps `peer_egress_ifindex` from the pre-demotion
///   locally-owned `ForwardCandidate`/`MissingNeighbor` resolution before
///   `reresolve_stored_session` rewrites it.
#[test]
fn shared_promote_clears_peer_egress_and_demote_stamps_it_19187() {
    let forwarding = activated_converged_forwarding();
    let split_fwd = rg_taking_node_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let active = owner_ha(now_secs);
    let split = split_ha(now_secs);
    let (lan, _, snat) = addrs(Family::V4);
    let dst = learned_dst(Family::V4);

    // 1. Direct forward promotion to SharedPromote clears peer_egress_ifindex.
    let mut fwd = build_learned_forward(
        &forwarding,
        Family::V4,
        lan,
        dst,
        snat,
        None,
        WAN_UNIT_IFINDEX,
    );
    fwd.metadata.peer_egress_ifindex = NonZeroI32::new(WAN_UNIT_IFINDEX);
    let (mut sessions, key) = import_learned_pair(&forwarding, &active, fwd.clone(), now_secs);
    let (fwd_dec, fwd_md, fwd_origin) = sessions.entry_with_origin(&key).expect("forward");
    assert_eq!(fwd_origin, SessionOrigin::SyncImport);
    assert_eq!(fwd_md.peer_egress_ifindex, NonZeroI32::new(WAN_UNIT_IFINDEX));

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(Mutex::new(FastMap::default()));
    let owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let worker_commands_by_id = WorkerCommandQueues::new(BTreeMap::new());
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &owner_rg_indexes,
        &fwd,
    );
    let shared_refs = session_glue::SharedSessionRefs::detached(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &owner_rg_indexes,
        &[],
        &worker_commands_by_id,
    )
    .with_conntrack_tick(
        session_glue::ConntrackFds { v4: -1, v6: -1 },
        session_glue::Tick::from_ns(now_ns),
    );
    let promoted_md = session_glue::maybe_promote_synced_session(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        shared_refs,
        &forwarding,
        &key,
        fwd_dec,
        fwd_md,
        fwd_origin,
        false,
        PROTO_TCP,
        TCP_ACK,
        session_glue::SessionHitVerdict::Owner,
    );
    assert_eq!(
        promoted_md.peer_egress_ifindex, None,
        "returned promoted metadata must clear peer_egress_ifindex"
    );
    let (_, post_md, post_origin) = sessions.entry_with_origin(&key).expect("promoted forward");
    assert_eq!(post_origin, SessionOrigin::SharedPromote);
    assert_eq!(
        post_md.peer_egress_ifindex, None,
        "worker row promoted to SharedPromote must clear peer_egress_ifindex"
    );
    assert_eq!(
        shared_sessions
            .lock()
            .unwrap()
            .get(&key)
            .expect("shared promoted")
            .metadata
            .peer_egress_ifindex,
        None,
        "shared row promoted to SharedPromote must clear peer_egress_ifindex"
    );

    // 2. DemoteOwnerRGS stamps peer_egress_ifindex before re-resolution.
    let mut cancelled = Vec::new();
    let mut cancelled_seen = FastSet::default();
    session_glue::handle_demote_owner_rgs_for_test(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &split_fwd,
        &split,
        &Arc::new(ShardedNeighborMap::default()),
        vec![1],
        now_ns,
        now_secs,
        &mut cancelled,
        &mut cancelled_seen,
    );
    let (demoted_dec, demoted_md, demoted_origin) =
        sessions.entry_with_origin(&key).expect("demoted forward");
    assert_eq!(demoted_origin, SessionOrigin::SyncImport);
    assert_eq!(
        demoted_md.peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "DemoteOwnerRGS must stamp pre-demotion local egress into peer_egress_ifindex \
         before reresolve_stored_session rewrites decision ({demoted_dec:?})"
    );

    // 3. Reverse-hit paired promotion also clears peer_egress_ifindex on its
    //    promoted forward partner F (worker row + shared row).
    let mut fwd_pair = build_learned_forward(
        &forwarding,
        Family::V4,
        lan,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        snat,
        Some(40210),
        WAN_UNIT_IFINDEX,
    );
    fwd_pair.session_id += 10;
    fwd_pair.metadata.peer_egress_ifindex = NonZeroI32::new(WAN_UNIT_IFINDEX);
    let rev_pair = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        &forwarding,
        &active,
        &Arc::new(ShardedNeighborMap::default()),
        &fwd_pair,
        now_secs,
    )
    .expect("reverse synthesis");
    let (mut sessions, fwd_key) =
        import_learned_pair(&forwarding, &active, fwd_pair.clone(), now_secs);
    let rev_key = rev_pair.key.clone();
    let (rev_dec, rev_md, rev_origin) = sessions.entry_with_origin(&rev_key).expect("reverse row");
    assert_eq!(
        sessions
            .entry_with_origin(&fwd_key)
            .expect("fwd")
            .1
            .peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX)
    );
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(Mutex::new(FastMap::default()));
    let owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let worker_commands_by_id = WorkerCommandQueues::new(BTreeMap::new());
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &owner_rg_indexes,
        &fwd_pair,
    );
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &owner_rg_indexes,
        &rev_pair,
    );
    let shared_refs = session_glue::SharedSessionRefs::detached(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &owner_rg_indexes,
        &[],
        &worker_commands_by_id,
    )
    .with_conntrack_tick(
        session_glue::ConntrackFds { v4: -1, v6: -1 },
        session_glue::Tick::from_ns(now_ns),
    );
    let _ = session_glue::apply_deferred_synced_promotion(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        shared_refs,
        &forwarding,
        &active,
        0,
        crate::afxdp::shared_ops::DeferredSyncedPromotion {
            key: rev_key.clone(),
            decision: rev_dec,
            metadata: rev_md,
            origin: rev_origin,
            fabric_ingress: false,
            now_ns,
            protocol: PROTO_TCP,
            tcp_flags: TCP_ACK,
            ack: None,
        },
    );
    let (_, fwd_post_md, fwd_post_origin) =
        sessions.entry_with_origin(&fwd_key).expect("promoted forward partner");
    assert_eq!(fwd_post_origin, SessionOrigin::SharedPromote);
    assert_eq!(
        fwd_post_md.peer_egress_ifindex, None,
        "reverse-hit paired promotion must clear peer_egress_ifindex on worker forward partner"
    );
    assert_eq!(
        shared_sessions
            .lock()
            .unwrap()
            .get(&fwd_key)
            .expect("shared forward partner")
            .metadata
            .peer_egress_ifindex,
        None,
        "reverse-hit paired promotion must clear peer_egress_ifindex on shared forward partner"
    );
}

/// #19187 Arm 1 predicate table: every one of the 6 gating conditions pinned
/// from both sides.
#[test]
fn arm1_peer_egress_divergence_non_owner_predicate_table_19187() {
    use poll_descriptor::judged_line_is_peer_egress_divergence_non_owner as p;
    use ForwardingDisposition::*;
    use SessionOrigin::*;

    let split_fwd = rg_taking_node_forwarding();
    let active_fallback_fwd = active_rg_fallback_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let split = split_ha(now_secs);
    let owner = owner_ha(now_secs);
    let base = exported_forward(&split_fwd, Family::V4);
    let mk_decision = |disposition, egress_ifindex| SessionDecision {
        resolution: ForwardingResolution {
            disposition,
            egress_ifindex,
            ..base.decision.resolution
        },
        ..base.decision
    };
    let mk_meta = |peer_egress: Option<i32>| {
        let mut md = base.metadata.clone();
        md.peer_egress_ifindex = peer_egress.and_then(NonZeroI32::new);
        md
    };
    // em0 (ifindex 3) has redundancy_group = 0 in snap-split-fw1.json.
    const RG_LESS_IFINDEX: i32 = 3;

    let rows: [(&str, &ForwardingState, Option<&BTreeMap<i32, HAGroupRuntime>>, bool, SessionOrigin, Option<i32>, ForwardingDisposition, i32, bool); 20] = [
        ("reverse SyncImport FC 14!=13 RG1 inactive", &split_fwd, Some(&split), true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, true),
        ("reverse SyncLiveness MissingNeighbor 14!=13 RG1 inactive", &split_fwd, Some(&split), true, SyncLiveness, Some(WAN_UNIT_IFINDEX), MissingNeighbor, WAN_GATEWAY_UNIT_IFINDEX, true),
        ("reverse SharedMaterialize FC 14!=13 RG1 inactive", &split_fwd, Some(&split), true, SharedMaterialize, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, true),
        ("forward SyncImport FC 14!=13 both RG1 inactive", &split_fwd, Some(&split), false, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, true),
        ("reverse on active-RG2 fallback while peer RG1 inactive", &active_fallback_fwd, Some(&split), true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, true),
        ("forward on active-RG2 fallback still judged", &active_fallback_fwd, Some(&split), false, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("standalone (ha == None)", &split_fwd, None, true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("local ForwardFlow origin", &split_fwd, Some(&split), true, ForwardFlow, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("local SharedPromote origin", &split_fwd, Some(&split), true, SharedPromote, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("WorkerLocalImport origin", &split_fwd, Some(&split), true, WorkerLocalImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("FabricRedirect disposition", &split_fwd, Some(&split), true, SyncImport, Some(WAN_UNIT_IFINDEX), FabricRedirect, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("HAInactive disposition", &split_fwd, Some(&split), true, SyncImport, Some(WAN_UNIT_IFINDEX), HAInactive, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("LocalDelivery disposition", &split_fwd, Some(&split), true, SyncImport, Some(WAN_UNIT_IFINDEX), LocalDelivery, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("peer_egress_ifindex None", &split_fwd, Some(&split), true, SyncImport, None, ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("same egress (13 == 13)", &split_fwd, Some(&split), true, SyncImport, Some(WAN_GATEWAY_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("peer egress RG1 active locally", &split_fwd, Some(&owner), true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("peer egress has no RG (rg=0)", &split_fwd, Some(&split), true, SyncImport, Some(RG_LESS_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("peer egress zone mismatch (LAN ifindex 5 vs WAN egress_zone)", &split_fwd, Some(&split), true, SyncImport, Some(LAN_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false),
        ("zero judged egress on reverse hit", &split_fwd, Some(&split), true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, 0, false),
        ("forward hit on RG-less judged egress", &split_fwd, Some(&split), false, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, RG_LESS_IFINDEX, false),
    ];

    for (name, fwd, ha, is_rev, origin, peer, disp, judged_if, want) in rows {
        let md = mk_meta(peer);
        let dec = mk_decision(disp, judged_if);
        assert_eq!(
            p(fwd, ha.map(|h| (h, now_secs)), is_rev, origin, &md, &dec),
            want,
            "Arm 1 predicate row: {name}"
        );
    }
}

/// #19187 Arm 2 predicate table: every one of the 6 gating conditions pinned
/// from both sides.
#[test]
fn arm2_post_activation_reverse_peer_egress_override_predicate_table_19187() {
    use poll_descriptor::post_activation_reverse_peer_egress_override as p;
    use ForwardingDisposition::*;
    use SessionOrigin::*;

    let fwd = activated_pre_frr_forwarding(false, false);
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let owner = owner_ha(now_secs);
    let split = split_ha(now_secs);
    let base = exported_forward(&fwd, Family::V4);
    let mk_decision = |disposition, egress_ifindex| SessionDecision {
        resolution: ForwardingResolution {
            disposition,
            egress_ifindex,
            ..base.decision.resolution
        },
        ..base.decision
    };
    let mk_meta = |peer_egress: Option<i32>| {
        let mut md = base.metadata.clone();
        md.peer_egress_ifindex = peer_egress.and_then(NonZeroI32::new);
        md
    };
    const RG_LESS_IFINDEX: i32 = 3;
    let p14 = NonZeroI32::new(WAN_UNIT_IFINDEX);

    let rows: [(&str, Option<&BTreeMap<i32, HAGroupRuntime>>, bool, SessionOrigin, Option<i32>, ForwardingDisposition, i32, bool, u32, u16, Option<NonZeroI32>); 19] = [
        ("parent+vlan (6, 80) resolves to 14", Some(&owner), true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, p14),
        ("logical+vlan (14, 80) direct match, MissingNeighbor", Some(&owner), true, SyncImport, Some(WAN_UNIT_IFINDEX), MissingNeighbor, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_UNIT_IFINDEX as u32, 80, p14),
        ("fabric_link_ingress on SharedMaterialize", Some(&owner), true, SharedMaterialize, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, true, FABRIC_IFINDEX as u32, 0, p14),
        ("SharedPromote pre-FRR carrying peer_egress_ifindex", Some(&owner), true, SharedPromote, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, p14),
        ("WorkerLocalImport pre-FRR carrying peer_egress_ifindex", Some(&owner), true, WorkerLocalImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, p14),
        ("SharedPromote converged (peer_egress_ifindex None)", Some(&owner), true, SharedPromote, None, ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, None),
        ("standalone (ha == None)", None, true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, None),
        ("forward hit (not reverse)", Some(&owner), false, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, None),
        ("local ForwardFlow origin", Some(&owner), true, ForwardFlow, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, None),
        ("FabricRedirect disposition", Some(&owner), true, SyncImport, Some(WAN_UNIT_IFINDEX), FabricRedirect, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, None),
        ("HAInactive disposition", Some(&owner), true, SyncImport, Some(WAN_UNIT_IFINDEX), HAInactive, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, None),
        ("peer_egress_ifindex None", Some(&owner), true, SyncImport, None, ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, None),
        ("same egress (14 == 14, already converged)", Some(&owner), true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, None),
        ("peer egress RG1 INACTIVE (split_ha)", Some(&split), true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 80, None),
        ("peer egress has no RG (rg=0)", Some(&owner), true, SyncImport, Some(RG_LESS_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, true, FABRIC_IFINDEX as u32, 0, None),
        ("peer egress zone mismatch (LAN ifindex 5 vs WAN egress_zone)", Some(&owner), true, SyncImport, Some(LAN_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, true, FABRIC_IFINDEX as u32, 0, None),
        ("reply arrived on wrong VLAN (6, 50 -> 13 != 14)", Some(&owner), true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_PARENT_IFINDEX as u32, 50, None),
        ("direct child 14 with wrong VLAN (50 != 80)", Some(&owner), true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, WAN_GATEWAY_UNIT_IFINDEX, false, WAN_UNIT_IFINDEX as u32, 50, None),
        ("zero judged egress", Some(&owner), true, SyncImport, Some(WAN_UNIT_IFINDEX), ForwardCandidate, 0, true, FABRIC_IFINDEX as u32, 0, None),
    ];

    for (name, ha, is_rev, origin, peer, disp, judged_if, fabric, arr_if, arr_vlan, want) in rows {
        let md = mk_meta(peer);
        let dec = mk_decision(disp, judged_if);
        assert_eq!(
            p(
                &fwd,
                ha.map(|h| (h, now_secs)),
                is_rev,
                origin,
                &md,
                &dec,
                fabric,
                arr_if,
                arr_vlan,
            ),
            want,
            "Arm 2 predicate row: {name}"
        );
    }
}

/// #19187 layout guard: `Option<NonZeroI32>` (4 B niche-optimized) fits in
/// existing padding so `SessionDecision` stays 120 B (alongside
/// `SESSION_ENTRY_SIZE_18722` = 648 B).
#[test]
fn session_decision_size_unchanged_19187() {
    assert_eq!(std::mem::size_of::<Option<NonZeroI32>>(), 4);
    assert_eq!(std::mem::size_of::<SessionDecision>(), 120);
}

/// #19187 Seat 1 Major #1: multi-reply post-activation pre-FRR test backed by a
/// populated `shared_sessions` map.
/// - Reply #1 triggers Arm 2 (`skip_stamp = true`, `source_nat_revalidated = None`)
///   AND promotes R+F to `SharedPromote` while preserving `peer_egress_ifindex = Some(14)`
///   because F still carries fallback egress 13.
/// - Reply #2 (forced slow-path on the promoting worker AND on a sibling worker
///   holding the replicated `WorkerLocalImport` copy) STILL survives pre-FRR.
/// - Readdressing `reth0.80` or withdrawing SNAT rules during that promoted
///   pre-FRR window STILL revokes immediately.
/// - FIB convergence (`RefreshOwnerRGS` onto `reth0.80` = 14) clears
///   `peer_egress_ifindex = None` and Reply #3 stamps `source_nat_revalidated = Some(7)`.
#[test]
fn post_activation_promoted_multi_reply_and_sibling_worker_19187() {
    let split_fwd = rg_taking_node_forwarding();
    let pre_frr_valid = activated_pre_frr_forwarding(false, false);
    let pre_frr_readdressed = activated_pre_frr_forwarding(true, false);
    let pre_frr_withdrawn = activated_pre_frr_forwarding(false, true);
    let converged_fwd = activated_converged_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let split = split_ha(now_secs);
    let active = owner_ha(now_secs);
    let (lan, _, snat) = addrs(Family::V4);
    let dst = learned_dst(Family::V4);

    let forward = build_learned_forward(
        &split_fwd,
        Family::V4,
        lan,
        dst,
        snat,
        None,
        WAN_UNIT_IFINDEX,
    );
    let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        &split_fwd,
        &split,
        &Arc::new(ShardedNeighborMap::default()),
        &forward,
        now_secs,
    )
    .expect("reverse synthesis");
    let (mut sessions, key) = import_learned_pair(&split_fwd, &split, forward.clone(), now_secs);
    let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    {
        let mut guard = shared.lock().unwrap();
        let mut shared_fwd = forward.clone();
        shared_fwd.metadata.peer_egress_ifindex = NonZeroI32::new(WAN_UNIT_IFINDEX);
        guard.insert(shared_fwd.key.clone(), shared_fwd);
        guard.insert(reverse.key.clone(), reverse.clone());
    }

    // Reply #1 post-activation pre-FRR: survives via Arm 2 AND promotes R+F to
    // SharedPromote while keeping peer_egress_ifindex = Some(14).
    let (frame, meta) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
    let out1 = drive_at_with_shared(
        &mut sessions,
        &pre_frr_valid,
        &active,
        WAN,
        &frame,
        meta,
        7,
        1,
        &shared,
    );
    assert_eq!(out1.session_hit, 1);
    assert_eq!(
        (out1.snat_revoked, out1.closes, sessions.len(), out1.tx),
        (0, 0, 2, [0, 0, 1]),
        "Reply #1 must survive pre-FRR"
    );
    let (fwd_dec1, fwd_md1, fwd_origin1) = sessions.entry_with_origin(&key).expect("promoted fwd");
    assert_eq!(
        fwd_origin1,
        SessionOrigin::SharedPromote,
        "premise: populated shared map promotes forward partner F on Reply #1"
    );
    assert_eq!(fwd_dec1.resolution.egress_ifindex, WAN_GATEWAY_UNIT_IFINDEX);
    assert_eq!(
        fwd_md1.peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "SharedPromote must preserve peer_egress_ifindex while resolution still diverges (13 != 14)"
    );
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&key),
        None,
        "Reply #1 must leave source_nat_revalidated unstamped"
    );

    // Reply #2 on the SAME worker (forced slow-path via fresh flow cache in
    // drive_at_with_shared): must STILL survive even though F is now SharedPromote!
    let (frame2, meta2) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
    let out2 = drive_at_with_shared(
        &mut sessions,
        &pre_frr_valid,
        &active,
        WAN,
        &frame2,
        meta2,
        7,
        2,
        &shared,
    );
    assert_eq!(out2.session_hit, 1);
    assert_eq!(
        (out2.snat_revoked, out2.closes, sessions.len(), out2.tx),
        (0, 0, 2, [0, 0, 1]),
        "Reply #2 after SharedPromote must still survive pre-FRR"
    );
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&key),
        None,
        "Reply #2 must remain unstamped pre-FRR"
    );

    // Sibling worker receiving replicated WorkerLocalImport of the promoted row:
    let sibling_fwd_replica = crate::afxdp::shared_ops::synced_replica_entry(
        shared.lock().unwrap().get(&key).expect("shared promoted fwd"),
    );
    assert_eq!(sibling_fwd_replica.origin, SessionOrigin::WorkerLocalImport);
    assert_eq!(
        sibling_fwd_replica.metadata.peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX)
    );
    let sibling_rev_replica = crate::afxdp::shared_ops::synced_replica_entry(
        shared
            .lock()
            .unwrap()
            .get(&reverse.key)
            .expect("shared promoted rev"),
    );
    let mut sibling_sessions = SessionTable::new();
    sibling_sessions.set_forwarding_revalidation_gen(7, 9);
    apply_commands(
        &mut sibling_sessions,
        &pre_frr_valid,
        &active,
        vec![
            WorkerCommand::UpsertSynced(sibling_fwd_replica),
            WorkerCommand::UpsertSynced(sibling_rev_replica),
        ],
    );
    let (sib_dec, sib_md, sib_origin) = sibling_sessions.entry_with_origin(&key).expect("sib fwd");
    assert_eq!(sib_origin, SessionOrigin::WorkerLocalImport);
    assert_eq!(sib_dec.resolution.egress_ifindex, WAN_GATEWAY_UNIT_IFINDEX);
    assert_eq!(
        sib_md.peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "WorkerLocalImport replica must preserve peer_egress_ifindex while pre-FRR"
    );
    let (frame_sib, meta_sib) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
    let out_sib = drive_at_with_shared(
        &mut sibling_sessions,
        &pre_frr_valid,
        &active,
        WAN,
        &frame_sib,
        meta_sib,
        7,
        1,
        &shared,
    );
    assert_eq!(out_sib.session_hit, 1);
    assert_eq!(
        (out_sib.snat_revoked, out_sib.closes, sibling_sessions.len(), out_sib.tx),
        (0, 0, 2, [0, 0, 1]),
        "Reply on sibling WorkerLocalImport worker must survive pre-FRR"
    );

    // Readdressed / withdrawn SNAT on promoted pre-FRR row must still revoke immediately!
    for (label, bad_fwd) in [
        ("promoted-readdressed", &pre_frr_readdressed),
        ("promoted-withdrawn", &pre_frr_withdrawn),
    ] {
        let mut bad_sessions = SessionTable::new();
        bad_sessions.set_forwarding_revalidation_gen(7, 9);
        let shared_bad = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        {
            let mut guard = shared_bad.lock().unwrap();
            let mut sf = forward.clone();
            sf.metadata.peer_egress_ifindex = NonZeroI32::new(WAN_UNIT_IFINDEX);
            guard.insert(sf.key.clone(), sf);
            guard.insert(reverse.key.clone(), reverse.clone());
        }
        apply_commands(
            &mut bad_sessions,
            &split_fwd,
            &split,
            vec![
                WorkerCommand::UpsertSynced(forward.clone()),
                WorkerCommand::UpsertSynced(reverse.clone()),
            ],
        );
        // Reply #1 under valid pre-FRR promotes to SharedPromote.
        let (f1, m1) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
        let o1 = drive_at_with_shared(&mut bad_sessions, &pre_frr_valid, &active, WAN, &f1, m1, 7, 1, &shared_bad);
        assert_eq!((o1.snat_revoked, bad_sessions.len()), (0, 2), "{label} premise");
        assert_eq!(bad_sessions.entry_with_origin(&key).unwrap().2, SessionOrigin::SharedPromote);
        // Reply #2 under readdressed/withdrawn SNAT revokes immediately.
        let (f2, m2) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
        let o2 = drive_at_with_shared(&mut bad_sessions, bad_fwd, &active, WAN, &f2, m2, 7, 2, &shared_bad);
        assert_eq!(
            (o2.snat_revoked, bad_sessions.len()),
            (1, 0),
            "{label}: promoted pre-FRR row must revoke immediately when SNAT is invalid on peer egress"
        );
    }

    // FIB convergence: RefreshOwnerRGS heals egress to 14 and clears peer_egress_ifindex;
    // Reply #3 validates directly and stamps source_nat_revalidated = Some(7).
    apply_commands(
        &mut sessions,
        &converged_fwd,
        &active,
        vec![WorkerCommand::RefreshOwnerRGS { owner_rgs: vec![1] }],
    );
    let (conv_dec, conv_md, _) = sessions.entry_with_origin(&key).expect("converged fwd");
    assert_eq!(conv_dec.resolution.egress_ifindex, WAN_UNIT_IFINDEX);
    assert_eq!(
        conv_md.peer_egress_ifindex, None,
        "RefreshOwnerRGS must clear peer_egress_ifindex once active owner FIB converges to 14"
    );
    let (frame3, meta3) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
    let out3 = drive_at_with_shared(
        &mut sessions,
        &converged_fwd,
        &active,
        WAN,
        &frame3,
        meta3,
        7,
        3,
        &shared,
    );
    assert_eq!(out3.session_hit, 1);
    assert_eq!((out3.snat_revoked, out3.closes, sessions.len(), out3.tx), (0, 0, 2, [0, 0, 1]));
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&key),
        Some(7),
        "Reply #3 after convergence must stamp source_nat_revalidated"
    );
}

/// #19187 Seat 1 Major #2:
/// - `demote_shared_owner_rgs` stamps `peer_egress_ifindex` across all 3 shared
///   maps (`shared_sessions`, `shared_nat_sessions`, `shared_forward_wire_sessions`).
/// - `handle_demote_owner_rgs` persists `peer_egress_ifindex` even when
///   `reresolve_stored_session` yields `HAInactive` (skipping
///   `refresh_for_ha_transition` to preserve `first_held_ns`).
#[test]
fn demote_shared_maps_and_ha_inactive_worker_stamp_peer_egress_19187() {
    let converged_fwd = activated_converged_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let split = split_ha(now_secs);
    let (lan, _, snat) = addrs(Family::V4);
    let dst = learned_dst(Family::V4);

    // 1. Shared-authority demotion across all 3 maps.
    let mut local_fwd = build_learned_forward(
        &converged_fwd,
        Family::V4,
        lan,
        dst,
        snat,
        None,
        WAN_UNIT_IFINDEX,
    );
    local_fwd.origin = SessionOrigin::ForwardFlow;
    local_fwd.metadata.peer_egress_ifindex = None;
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(Mutex::new(FastMap::default()));
    let owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &owner_rg_indexes,
        &local_fwd,
    );
    let wire_key = crate::session::forward_wire_key(&local_fwd.key, local_fwd.decision.nat);
    assert!(shared_sessions.lock().unwrap().contains_key(&local_fwd.key));
    assert!(shared_wire.lock().unwrap().contains_key(&wire_key));
    assert!(!shared_nat.lock().unwrap().is_empty());

    crate::afxdp::shared_ops::demote_shared_owner_rgs(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &owner_rg_indexes,
        &converged_fwd,
        &Arc::new(ShardedNeighborMap::default()),
        &[1],
    );
    assert_eq!(
        shared_sessions
            .lock()
            .unwrap()
            .get(&local_fwd.key)
            .expect("shared_sessions")
            .metadata
            .peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "demote_shared_owner_rgs must stamp peer_egress_ifindex in shared_sessions"
    );
    assert_eq!(
        shared_wire
            .lock()
            .unwrap()
            .get(&wire_key)
            .expect("shared_forward_wire_sessions")
            .metadata
            .peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "demote_shared_owner_rgs must stamp peer_egress_ifindex in shared_forward_wire_sessions"
    );
    for entry in shared_nat.lock().unwrap().values() {
        assert_eq!(
            entry.metadata.peer_egress_ifindex,
            NonZeroI32::new(WAN_UNIT_IFINDEX),
            "demote_shared_owner_rgs must stamp peer_egress_ifindex in shared_nat_sessions"
        );
    }

    // 2. Worker demotion when `reresolve_stored_session` yields `HAInactive`
    //    (no fabric link configured -> `refresh_for_ha_transition` skipped).
    let mut no_fabric_fwd = rg_taking_node_forwarding();
    no_fabric_fwd.fabrics.clear();
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(7, 9);
    assert!(sessions.install_with_protocol(
        local_fwd.key.clone(),
        local_fwd.decision,
        local_fwd.metadata.clone(),
        now_ns,
        PROTO_TCP,
        TCP_ACK,
    ));
    let mut cancelled = Vec::new();
    let mut cancelled_seen = FastSet::default();
    session_glue::handle_demote_owner_rgs_for_test(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &no_fabric_fwd,
        &split,
        &Arc::new(ShardedNeighborMap::default()),
        vec![1],
        now_ns,
        now_secs,
        &mut cancelled,
        &mut cancelled_seen,
    );
    let (demoted_dec, demoted_md, demoted_origin) =
        sessions.entry_with_origin(&local_fwd.key).expect("demoted row");
    assert_eq!(demoted_origin, SessionOrigin::SyncImport);
    assert_eq!(
        demoted_dec.resolution.egress_ifindex, WAN_UNIT_IFINDEX,
        "premise: HAInactive skipped refresh_for_ha_transition so decision stayed on 14"
    );
    assert_eq!(
        demoted_md.peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "handle_demote_owner_rgs must persist peer_egress_ifindex even on HAInactive skip"
    );
}

/// #19187 Seat 1 Minor #3: cross-zone peer egress ifindex (e.g. a legacy raw
/// ifindex colliding with LAN `reth1.0` = 5 while `egress_zone = wan`) must be
/// rejected at BOTH import capture (`session_import` + `handle_upsert_synced`)
/// and Arm 1 / Arm 2 revalidation.
#[test]
fn cross_zone_peer_egress_rejected_at_import_and_revalidation_19187() {
    let forwarding = rg_taking_node_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let ha = split_ha(now_secs);
    let (lan, _, _) = addrs(Family::V4);
    let dst = learned_dst(Family::V4);
    let invalid_snat = IpAddr::V4(Ipv4Addr::new(172, 16, 80, 99));

    // Import carrying LAN_IFINDEX (5, zone=lan) on a lan->wan session (egress_zone=wan).
    let cross_zone_entry = build_learned_forward(
        &forwarding,
        Family::V4,
        lan,
        dst,
        invalid_snat,
        None,
        LAN_IFINDEX,
    );
    assert_ne!(
        forwarding.egress[&LAN_IFINDEX].zone_id,
        cross_zone_entry.metadata.egress_zone,
        "premise: LAN_IFINDEX belongs to lan zone, not wan"
    );

    // 1. Coordinator session_import rejects cross-zone peer_egress_ifindex.
    let mut coord = Coordinator::new();
    coord.set_forwarding_for_test(forwarding.clone());
    assert_eq!(
        coord.upsert_synced_session(cross_zone_entry.clone()),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        coord
            .sessions
            .synced
            .lock()
            .unwrap()
            .get(&cross_zone_entry.key)
            .expect("published")
            .metadata
            .peer_egress_ifindex,
        None,
        "session_import must reject cross-zone peer_egress_ifindex"
    );

    // 2. Worker handle_upsert_synced rejects cross-zone peer_egress_ifindex and
    //    invalid SNAT still revokes on the reply.
    let (mut sessions, key) =
        import_learned_pair(&forwarding, &ha, cross_zone_entry, now_secs);
    assert_eq!(
        sessions.entry_with_origin(&key).expect("fwd").1.peer_egress_ifindex,
        None,
        "handle_upsert_synced must reject cross-zone peer_egress_ifindex"
    );
    let (frame, meta) = fabric_reply_for(&forwarding, Family::V4, dst, invalid_snat, SPORT);
    let out = drive(&mut sessions, &forwarding, &ha, FABRIC, &frame, meta, 1);
    assert_eq!(out.session_hit, 1);
    assert_eq!(
        (out.snat_revoked, sessions.len()),
        (1, 0),
        "cross-zone colliding raw ifindex must never mask invalid SNAT revocation"
    );
}

/// #19187 Seat 2 Major #1 + Minor #3:
/// - A cold worker receiving Reply #1 post-activation pre-FRR with forward row
///   `F` ONLY in `shared_sessions` (carrying the peer's raw un-reresolved
///   `egress_ifindex = 14`) materializes `F` inside `reverse_hit_forward_partner`
///   and promotes `R`+`F` to `SharedPromote`. Live FIB still diverges (`13 != 14`),
///   so `promoted_peer_egress_ifindex` MUST preserve `peer_egress_ifindex = Some(14)`
///   on the worker row, shared row, and sibling fan-out.
/// - Companion trap (`policy_revalidation.rs`): a reply hitting that un-reresolved
///   materialized `F` (`forwarding_generation.valid == false`) BEFORE `RefreshOwnerRGS`
///   must NOT wipe `peer_egress_ifindex` on `mark_source_nat_revalidated`.
/// - Subsequent pre-FRR `RefreshOwnerRGS` rewrites `F` to fallback `13` and resets
///   `source_nat_revalidated = None` while keeping `peer_egress_ifindex = Some(14)`,
///   so Reply #2 survives on BOTH the promoting worker and a sibling `WorkerLocalImport`
///   worker.
/// - Minor #3 control: a standby (`!is_active`) `UpsertSynced` of `WorkerLocalImport`
///   must NOT clear `peer_egress_ifindex` even when its stored resolution names `14`.
#[test]
fn cold_worker_materialized_forward_partner_pre_frr_survives_refresh_and_reply2_19187() {
    let split_fwd = rg_taking_node_forwarding();
    let pre_frr_valid = activated_pre_frr_forwarding(false, false);
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let split = split_ha(now_secs);
    let active = owner_ha(now_secs);
    let (lan, _, snat) = addrs(Family::V4);
    let dst = learned_dst(Family::V4);

    let mut forward = build_learned_forward(
        &split_fwd,
        Family::V4,
        lan,
        dst,
        snat,
        None,
        WAN_UNIT_IFINDEX,
    );
    // `shared_sessions[F]` carries the peer's raw egress 14 + validated peer_egress_ifindex 14.
    forward.metadata.peer_egress_ifindex = NonZeroI32::new(WAN_UNIT_IFINDEX);
    let reverse = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        &pre_frr_valid,
        &active,
        &Arc::new(ShardedNeighborMap::default()),
        &forward,
        now_secs,
    )
    .expect("reverse synthesis");

    // Cold promoting worker holds ONLY R locally; F exists ONLY in shared_sessions!
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(7, 9);
    apply_commands(
        &mut sessions,
        &pre_frr_valid,
        &active,
        vec![WorkerCommand::UpsertSynced(reverse.clone())],
    );
    assert!(
        sessions.entry_with_origin(&forward.key).is_none(),
        "premise: cold worker does not hold F locally yet"
    );

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(Mutex::new(FastMap::default()));
    let owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let worker_commands_by_id = WorkerCommandQueues::new(BTreeMap::new());
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &owner_rg_indexes,
        &forward,
    );
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &owner_rg_indexes,
        &reverse,
    );
    let shared_refs = session_glue::SharedSessionRefs::detached(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &owner_rg_indexes,
        &[],
        &worker_commands_by_id,
    )
    .with_conntrack_tick(
        session_glue::ConntrackFds { v4: -1, v6: -1 },
        session_glue::Tick::from_ns(now_ns),
    );
    let (rev_dec, rev_md, rev_origin) = sessions.entry_with_origin(&reverse.key).expect("R");

    // Reply #1 promotion path: materializes F via `reverse_hit_forward_partner`
    // (`promote.rs:655`) and promotes R+F to SharedPromote under pre-FRR forwarding.
    let _ = session_glue::apply_deferred_synced_promotion(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        shared_refs,
        &pre_frr_valid,
        &active,
        0,
        crate::afxdp::shared_ops::DeferredSyncedPromotion {
            key: reverse.key.clone(),
            decision: rev_dec,
            metadata: rev_md,
            origin: rev_origin,
            fabric_ingress: false,
            now_ns,
            protocol: PROTO_TCP,
            tcp_flags: TCP_ACK,
            ack: None,
        },
    );
    let (fwd_dec, fwd_md, fwd_origin) = sessions
        .entry_with_origin(&forward.key)
        .expect("materialized & promoted F");
    assert_eq!(fwd_origin, SessionOrigin::SharedPromote);
    assert_eq!(
        fwd_dec.resolution.egress_ifindex, WAN_UNIT_IFINDEX,
        "premise: freshly materialized F still carries raw peer egress 14"
    );
    assert_eq!(
        fwd_md.peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "Seat 2 Major #1: cold-materialized F must keep peer_egress_ifindex while live FIB diverges"
    );
    assert_eq!(
        shared_sessions
            .lock()
            .unwrap()
            .get(&forward.key)
            .expect("shared promoted F")
            .metadata
            .peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "Seat 2 Major #1: shared promoted F must also retain peer_egress_ifindex"
    );

    // Companion trap (`policy_revalidation.rs`): a reply hitting an un-reresolved
    // materialized F (where `egress_ifindex == 14 == peer_egress` and
    // `forwarding_generation.valid == false`) must NOT clear `peer_egress_ifindex`
    // when stamping `source_nat_revalidated`.
    let mut unreresolved_sessions = SessionTable::new();
    unreresolved_sessions.set_forwarding_revalidation_gen(7, 9);
    let mut mat_fwd = forward.clone();
    mat_fwd.origin = SessionOrigin::SharedPromote;
    assert!(unreresolved_sessions.upsert_synced_with_origin(
        mat_fwd.into_session_install(now_ns),
        true,
    ));
    assert!(unreresolved_sessions.upsert_synced_with_origin(
        reverse.clone().into_session_install(now_ns),
        true,
    ));
    let (f_pre, m_pre) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
    let o_pre = drive_at_with_shared(
        &mut unreresolved_sessions,
        &pre_frr_valid,
        &active,
        WAN,
        &f_pre,
        m_pre,
        7,
        1,
        &shared_sessions,
    );
    assert_eq!((o_pre.snat_revoked, unreresolved_sessions.len()), (0, 2));
    assert_eq!(
        unreresolved_sessions
            .entry_with_origin(&forward.key)
            .expect("unreresolved F")
            .1
            .peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "Seat 2 Major #1 companion trap: un-reresolved materialized F must not lose peer_egress_ifindex on stamp"
    );

    // Pre-FRR RefreshOwnerRGS rewrites F onto fallback 13 and resets
    // `source_nat_revalidated = None`, preserving `peer_egress_ifindex = Some(14)`.
    apply_commands(
        &mut sessions,
        &pre_frr_valid,
        &active,
        vec![WorkerCommand::RefreshOwnerRGS { owner_rgs: vec![1] }],
    );
    let (ref_dec, ref_md, _) = sessions.entry_with_origin(&forward.key).expect("refreshed F");
    assert_eq!(ref_dec.resolution.egress_ifindex, WAN_GATEWAY_UNIT_IFINDEX);
    assert_eq!(ref_md.peer_egress_ifindex, NonZeroI32::new(WAN_UNIT_IFINDEX));
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&forward.key),
        None
    );

    // Reply #2 on promoting worker survives!
    let (frame2, meta2) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
    let out2 = drive_at_with_shared(
        &mut sessions,
        &pre_frr_valid,
        &active,
        WAN,
        &frame2,
        meta2,
        7,
        2,
        &shared_sessions,
    );
    assert_eq!(out2.session_hit, 1);
    assert_eq!(
        (out2.snat_revoked, out2.closes, sessions.len(), out2.tx),
        (0, 0, 2, [0, 0, 1]),
        "Reply #2 on promoting worker after pre-FRR RefreshOwnerRGS must survive"
    );

    // Sibling worker receiving replicated WorkerLocalImport of shared promoted F + R:
    let sib_fwd = crate::afxdp::shared_ops::synced_replica_entry(
        shared_sessions
            .lock()
            .unwrap()
            .get(&forward.key)
            .expect("shared F"),
    );
    let sib_rev = crate::afxdp::shared_ops::synced_replica_entry(
        shared_sessions
            .lock()
            .unwrap()
            .get(&reverse.key)
            .expect("shared R"),
    );
    let mut sibling = SessionTable::new();
    sibling.set_forwarding_revalidation_gen(7, 9);
    apply_commands(
        &mut sibling,
        &pre_frr_valid,
        &active,
        vec![
            WorkerCommand::UpsertSynced(sib_fwd.clone()),
            WorkerCommand::UpsertSynced(sib_rev),
        ],
    );
    let (sib_dec, sib_md, sib_origin) = sibling.entry_with_origin(&forward.key).expect("sib F");
    assert_eq!(sib_origin, SessionOrigin::WorkerLocalImport);
    assert_eq!(sib_dec.resolution.egress_ifindex, WAN_GATEWAY_UNIT_IFINDEX);
    assert_eq!(sib_md.peer_egress_ifindex, NonZeroI32::new(WAN_UNIT_IFINDEX));
    let (frame_sib, meta_sib) = wan_reply_for(dst, snat, SPORT, WAN_PARENT_IFINDEX, 80);
    let out_sib = drive_at_with_shared(
        &mut sibling,
        &pre_frr_valid,
        &active,
        WAN,
        &frame_sib,
        meta_sib,
        7,
        1,
        &shared_sessions,
    );
    assert_eq!(out_sib.session_hit, 1);
    assert_eq!(
        (out_sib.snat_revoked, out_sib.closes, sibling.len(), out_sib.tx),
        (0, 0, 2, [0, 0, 1]),
        "Reply #2 on sibling WorkerLocalImport worker must survive"
    );

    // Seat 2 Minor #3 control: standby (`!is_active`) UpsertSynced of a
    // WorkerLocalImport row must NOT clear `peer_egress_ifindex` even if its
    // stored resolution stays on 14 (e.g. standby peer-candidate fallback or
    // converged route while inactive).
    let mut standby_sib = SessionTable::new();
    standby_sib.set_forwarding_revalidation_gen(7, 9);
    let converged_fwd = activated_converged_forwarding();
    apply_commands(
        &mut standby_sib,
        &converged_fwd,
        &split,
        vec![WorkerCommand::UpsertSynced(sib_fwd)],
    );
    assert_eq!(
        standby_sib
            .entry_with_origin(&forward.key)
            .expect("standby sib F")
            .1
            .peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "Seat 2 Minor #3: standby (!is_active) UpsertSynced must not clear peer_egress_ifindex"
    );
}

/// #19187 Seat 2 Major #2: `RefreshOwnerRGS` must NOT strip `peer_egress_ifindex`
/// on still-cluster-synced (`SyncImport`) rows, so repeated `SyncLiveness`
/// re-imports preserve `#19173` incarnation carry (zero flow-cache eviction flap).
#[test]
fn refresh_owner_rgs_preserves_sync_import_peer_egress_and_liveness_epoch_19187() {
    let converged_fwd = activated_converged_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let active = owner_ha(now_secs);
    let (lan, _, snat) = addrs(Family::V4);
    let dst = learned_dst(Family::V4);

    let forward = build_learned_forward(
        &converged_fwd,
        Family::V4,
        lan,
        dst,
        snat,
        None,
        WAN_UNIT_IFINDEX,
    );
    let (mut sessions, key) = import_learned_pair(&converged_fwd, &active, forward.clone(), now_secs);
    let (dec0, md0, origin0) = sessions.entry_with_origin(&key).expect("imported F");
    assert_eq!(origin0, SessionOrigin::SyncImport);
    assert_eq!(dec0.resolution.egress_ifindex, WAN_UNIT_IFINDEX);
    assert_eq!(md0.peer_egress_ifindex, NonZeroI32::new(WAN_UNIT_IFINDEX));

    // RefreshOwnerRGS on converged active owner while row is still SyncImport:
    // must keep peer_egress_ifindex = Some(14).
    apply_commands(
        &mut sessions,
        &converged_fwd,
        &active,
        vec![WorkerCommand::RefreshOwnerRGS { owner_rgs: vec![1] }],
    );
    let (_, md_after_refresh, origin_after_refresh) =
        sessions.entry_with_origin(&key).expect("refreshed F");
    assert_eq!(origin_after_refresh, SessionOrigin::SyncImport);
    assert_eq!(
        md_after_refresh.peer_egress_ifindex,
        NonZeroI32::new(WAN_UNIT_IFINDEX),
        "Seat 2 Major #2: RefreshOwnerRGS must keep peer_egress_ifindex on SyncImport rows"
    );

    // Repeated SyncLiveness re-import must keep the install epoch (#19173).
    let now_ns = monotonic_nanos();
    let epoch_before = sessions
        .backing_install_epoch_for_cache_hit(&key, now_ns)
        .expect("epoch before");
    let mut liveness = forward;
    liveness.origin = SessionOrigin::SyncLiveness;
    liveness.fwd_packets = 10;
    liveness.rev_packets = 10;
    apply_commands(
        &mut sessions,
        &converged_fwd,
        &active,
        vec![WorkerCommand::UpsertSynced(liveness)],
    );
    let epoch_after = sessions
        .backing_install_epoch_for_cache_hit(&key, monotonic_nanos())
        .expect("epoch after");
    assert_eq!(
        epoch_after, epoch_before,
        "Seat 2 Major #2: SyncLiveness re-import after RefreshOwnerRGS must keep #19173 install epoch"
    );
}
