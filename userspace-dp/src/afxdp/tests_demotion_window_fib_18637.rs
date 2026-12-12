// #18637: defense-in-depth for #18620 — a FIB-stale first-hit revalidation
// against a demotion-window FIB (where the snapshot marks the stored egress
// RG `connected_rg_peer_owned` and withdraws its forwarding routes to
// `ClusterTerminalHAInactive` or `NoRoute` while live HA still reports that
// RG forwarding-active) must judge the STORED forward pair against live NAT
// and live zone policy without overwriting the stored resolution or stamping
// either generation, mirroring the reply path's `stored_pair_only` invariant.
//
// Security invariants pinned here:
// 1. Demotion-window `ClusterTerminalHAInactive` (demoted to `DiscardRoute`
//    while HA still says RG1 is active) keeps an intact owner-active SNAT
//    session alive (packet dropped, zero deny-cache entry in reused bindings,
//    no Close, no `#7770` punt seed, stored egress and stale stamps preserved),
//    hands off cleanly to `FabricRedirect` once `SetRGActive(false)` lands,
//    and on FIB heal takes the slow path, resumes WAN TX, and stamps Fresh.
// 2. Demotion-window `NoRoute` (with `connected_rg_peer_owned` skew on RG1)
//    preserves the same stored-pair-only invariant under BOTH default-deny
//    (`policy_deny == 0`, zero deny-cache entry, zero slow-path reinjection)
//    and default-permit (zero slow-path reinjection / no TUN leak).
// 3. Reverse hits during the demotion-window FIB keep the pair and leave
//    `source_nat_revalidated` unstamped.
// 4. Real SNAT rule withdrawal DURING demotion STILL revokes (`StaleSourceNat`).
// 5. Real SNAT interface address removal/readdress DURING demotion STILL
//    revokes (`StaleSourceNat`).
// 6. Real zone policy change (`deny`, `reject`, or rule removal) DURING
//    demotion STILL revokes (`ZonePolicy`).
// 7. Policy config bump where `lan -> wan` STILL permits keeps the session
//    without stamping `policy_revalidated_gen`.
// 8. Real route/zone move to a new valid forwarding egress STILL persists the
//    new egress and re-judges policy & SNAT against the new egress (revoking
//    when unauthorized/stale).
// 9. Genuine operator `DiscardRoute` (`cluster_terminal: false`) STILL fails
//    closed — both on a normal active RG and EVEN during a demotion window.
// 10. Genuine `NoRoute` without FIB/HA `connected_rg_peer_owned` skew STILL
//     fails closed.
// 11. Admitting-interface zone move (`foreign_hit_verdict`) during a demotion
//     window evaluates the stored egress zone (`wan`, not zone 0): revokes
//     under default-permit + explicit deny, and keeps under default-deny +
//     explicit permit.
// 12. Type-constrained ICMP permit hit (`owner_hit_icmp_verdict`) during a
//     demotion window evaluates the stored egress zone (`wan`, not zone 0):
//     `policy_deny == 0`, session survives.
// 13. `#9951` leak-incarnation revocation stays strictly fail-closed even
//     during a demotion-window FIB.
// 14. Split-RG / RG-0 tunnel outer underlay RG skew is recognized cleanly.
// 15. IPv6 routed SNAT parity: demotion-window `::/0` cluster-terminal keeps
//     intact v6 SNAT flow alive, and withdrawing v6 SNAT during demotion
//     revokes.
// 16. Pure predicate truth table isolating EVERY single conjunct of
//     `is_demotion_window_fib_skew_non_forwarding` (incl. Conjunct 1a and
//     Conjunct 2 isolated individually).

use super::tests_split_rg_failback_18531::*;
use super::tests_support::*;
use super::*;

const ROUTED_WAN_HOST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);
const GW_IFINDEX: i32 = 13; // reth0.50 (RG 1)
const GW_SNAT_IP: Ipv4Addr = Ipv4Addr::new(172, 16, 50, 8);
const GW_NEXT_HOP: Ipv4Addr = Ipv4Addr::new(172, 16, 50, 1);
const GW_MAC: [u8; 6] = [0x00, 0x10, 0xdb, 0xff, 0x10, 0x01];
const GW_SRC_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x16, 0x01, 0x01];
const SFMIX_IFINDEX: i32 = 12; // reth2 / sfmix zone

const LAN_HOST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x559, 0x8585, 0xef00, 0, 0, 0, 0x102);
const ROUTED_WAN_HOST_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 9);
const GW_SNAT_IP_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x50, 0, 0, 0, 8);
const GW_NEXT_HOP_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x559, 0x8585, 0x50, 0, 0, 0, 1);

fn raw_split_snapshot_json() -> serde_json::Value {
    let raw = include_str!("testdata_15742h/snap-split-fw1.json");
    let v: serde_json::Value = serde_json::from_str(raw).expect("json");
    v["snapshot"].clone()
}

fn add_gw_neighbor(snap: &mut serde_json::Value) {
    snap["neighbors"]
        .as_array_mut()
        .expect("neighbors")
        .push(serde_json::json!({
            "ifindex": GW_IFINDEX,
            "interface": "ge-7-0-2.50",
            "family": "inet",
            "ip": GW_NEXT_HOP.to_string(),
            "mac": "00:10:db:ff:10:01",
            "state": "reachable",
        }));
}

fn owner_routed_snapshot_json() -> serde_json::Value {
    let mut snap = serde_json::to_value(fw1_owner_snapshot()).expect("serialize");
    add_gw_neighbor(&mut snap);
    // Also restore the active IPv6 WAN default + connected prefix for v6 parity.
    let routes = snap["routes"].as_array_mut().expect("routes");
    routes.retain(|r| !(r["table"] == "inet6.0" && r["destination"] == "::/0"));
    routes.push(serde_json::json!({
        "table": "inet6.0",
        "family": "inet6",
        "destination": "::/0",
        "next_hops": [GW_NEXT_HOP_V6.to_string()],
        "next_hop_weights": [],
        "discard": false,
        "reject": false,
        "cluster_terminal": false,
        "next_table": "",
        "rule_priority": 0,
        "preference": 5,
    }));
    routes.push(serde_json::json!({
        "table": "inet6.0",
        "family": "inet6",
        "destination": "2001:559:8585:50::/64",
        "next_hops": [],
        "next_hop_weights": [],
        "discard": false,
        "reject": false,
        "cluster_terminal": false,
        "next_table": "",
        "rule_priority": 0,
        "preference": 0,
    }));
    snap
}

/// Active RG1 owner snapshot: reth0 units owned locally, default route via
/// `172.16.50.1` / `2001:559:8585:50::1` (reth0.50, egress 13, RG 1).
fn owner_routed_forwarding() -> ForwardingState {
    let decoded: crate::ConfigSnapshot =
        serde_json::from_value(owner_routed_snapshot_json()).expect("decode owner");
    build_forwarding_state(&decoded)
}

/// Demotion-window FIB snapshot: exact captured `snap-split-fw1.json` shape —
/// RG1 interfaces (`reth0.50`, `reth0.80`) marked `connected_rg_peer_owned: true`
/// and `0.0.0.0/0` + `::/0` replaced by pref-200 `discard: true, cluster_terminal: true`.
fn demotion_cluster_terminal_snapshot() -> serde_json::Value {
    let mut snap = raw_split_snapshot_json();
    add_gw_neighbor(&mut snap);
    snap
}

fn demotion_cluster_terminal_forwarding() -> ForwardingState {
    let decoded: crate::ConfigSnapshot =
        serde_json::from_value(demotion_cluster_terminal_snapshot()).expect("decode demotion");
    let state = build_forwarding_state(&decoded);
    assert!(
        state.peer_owned_rgs.contains(&1),
        "fixture: demotion snapshot must record RG1 in peer_owned_rgs"
    );
    state
}

/// Demotion-window FIB where RG1 is marked `connected_rg_peer_owned: true` and
/// `0.0.0.0/0` is completely absent (`NoRoute`, no cluster-terminal fallback).
fn demotion_no_route_forwarding_with_default(default_policy: &str) -> ForwardingState {
    let mut snap = demotion_cluster_terminal_snapshot();
    snap["default_policy"] = serde_json::Value::String(default_policy.to_string());
    snap["routes"]
        .as_array_mut()
        .expect("routes")
        .retain(|r| !(r["table"] == "inet.0" && r["destination"] == "0.0.0.0/0"));
    let decoded: crate::ConfigSnapshot =
        serde_json::from_value(snap).expect("decode demotion no-route");
    let state = build_forwarding_state(&decoded);
    assert!(
        state.peer_owned_rgs.contains(&1),
        "fixture: demotion no-route snapshot must record RG1 in peer_owned_rgs"
    );
    state
}

/// Genuine operator blackhole (`cluster_terminal: false`) for `198.51.100.0/24`.
/// `during_demotion`: if true, RG1 is ALSO marked `connected_rg_peer_owned: true`
/// (proving an operator discard still fails closed even in a demotion window).
fn operator_discard_forwarding(during_demotion: bool) -> ForwardingState {
    let mut snap = if during_demotion {
        demotion_cluster_terminal_snapshot()
    } else {
        owner_routed_snapshot_json()
    };
    snap["routes"]
        .as_array_mut()
        .expect("routes")
        .push(serde_json::json!({
            "table": "inet.0",
            "family": "inet",
            "destination": "198.51.100.0/24",
            "next_hops": [],
            "next_hop_weights": [],
            "discard": true,
            "reject": false,
            "cluster_terminal": false,
            "next_table": "",
            "rule_priority": 0,
            "preference": 5,
        }));
    let decoded: crate::ConfigSnapshot =
        serde_json::from_value(snap).expect("decode operator discard");
    build_forwarding_state(&decoded)
}

/// Active RG1 snapshot (`connected_rg_peer_owned: false`) with `0.0.0.0/0`
/// deleted — genuine `NoRoute` with NO FIB/HA ownership skew.
fn active_no_route_forwarding() -> ForwardingState {
    let mut snap = owner_routed_snapshot_json();
    snap["routes"]
        .as_array_mut()
        .expect("routes")
        .retain(|r| !(r["table"] == "inet.0" && r["destination"] == "0.0.0.0/0"));
    let decoded: crate::ConfigSnapshot =
        serde_json::from_value(snap).expect("decode active no-route");
    let state = build_forwarding_state(&decoded);
    assert!(
        !state.peer_owned_rgs.contains(&1),
        "fixture: active no-route snapshot must NOT mark RG1 peer-owned"
    );
    state
}

fn routed_forward_key() -> crate::session::SessionKey {
    crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(LAN_HOST),
        dst_ip: IpAddr::V4(ROUTED_WAN_HOST),
        src_port: SPORT,
        dst_port: DPORT,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn routed_reverse_key() -> crate::session::SessionKey {
    crate::session::reverse_session_key(
        &routed_forward_key(),
        NatDecision {
            rewrite_src: Some(IpAddr::V4(GW_SNAT_IP)),
            ..NatDecision::default()
        },
    )
}

fn routed_forward_key_v6() -> crate::session::SessionKey {
    crate::session::SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6(LAN_HOST_V6),
        dst_ip: IpAddr::V6(ROUTED_WAN_HOST_V6),
        src_port: SPORT,
        dst_port: DPORT,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

/// Locally-authored established LAN -> routed WAN SNAT session on RG1
/// (`reth0.50`, egress 13, interface SNAT `172.16.50.8`, `LiveEgress`).
fn live_routed_snat_pair(forwarding: &ForwardingState, now_ns: u64) -> SessionTable {
    let now_secs = now_ns / 1_000_000_000;
    let fwd_key = routed_forward_key();
    let fwd_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: GW_IFINDEX,
            tx_ifindex: WAN_PARENT_IFINDEX,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(GW_NEXT_HOP)),
            neighbor_mac: Some(GW_MAC),
            src_mac: Some(GW_SRC_MAC),
            tx_vlan_id: 50,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(GW_SNAT_IP)),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let fwd_metadata = SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: forwarding.zone_name_to_id["lan"],
        egress_zone: forwarding.zone_name_to_id["wan"],
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: LAN_IFINDEX as u32,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: Some(LAN_IFINDEX),
    };
    let synced_fwd = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        key: fwd_key.clone(),
        decision: fwd_decision,
        metadata: fwd_metadata.clone(),
        persistent_lease_hold: None,
        source_nat_static: Some(false),
        leak_incarnation: 0,
        origin: SessionOrigin::ForwardFlow,
        protocol: PROTO_TCP,
        tcp_flags: TCP_ACK,
        generation: 0,
        session_id: (1u64 << 48) | 8637,
        tcp_close_class: 0,
        tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(),
        rev_packets: 100,
        fwd_packets: 100,
        pptp_call_ids: 0,
    };
    let synced_rev = crate::afxdp::shared_ops::synthesized_synced_reverse_entry(
        forwarding,
        &owner_ha(now_secs),
        &Arc::new(ShardedNeighborMap::default()),
        &synced_fwd,
        now_secs,
    )
    .expect("production reverse synthesis must produce the companion");

    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen_with_neighbor(7, 9, 0);
    sessions.set_policy_revalidation_gen(7);
    assert!(
        sessions.upsert_synced_with_origin(
            crate::session::SessionInstall {
                key: fwd_key.clone(),
                decision: fwd_decision,
                metadata: fwd_metadata,
                source_nat_static: Some(false),
                origin: SessionOrigin::ForwardFlow,
                now_ns,
                protocol: PROTO_TCP,
                tcp_flags: TCP_ACK,
                generation: 0,
                session_id: synced_fwd.session_id,
                tcp_close_class: 0,
                tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 100,
                rev_packets: 100,
            },
            false,
        ),
        "fixture: install forward row"
    );
    assert!(
        sessions.upsert_synced_with_origin(
            crate::session::SessionInstall {
                key: synced_rev.key.clone(),
                decision: synced_rev.decision,
                metadata: synced_rev.metadata.clone(),
                source_nat_static: synced_rev.source_nat_static,
                origin: SessionOrigin::ReverseFlow,
                now_ns,
                protocol: PROTO_TCP,
                tcp_flags: TCP_ACK,
                generation: 0,
                session_id: synced_rev.session_id,
                tcp_close_class: 0,
                tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 100,
                rev_packets: 100,
            },
            false,
        ),
        "fixture: install reverse row"
    );
    let warm = drive_routed_lan_ack(&mut sessions, forwarding, &owner_ha(now_secs), 7, 0);
    assert_eq!(warm.session_hit, 1, "fixture: warm packet hits forward row");
    assert_eq!(warm.tx[WAN], 1, "fixture: warm packet forwards out WAN");
    assert_eq!(
        (warm.snat_revoked, warm.policy_revoked, warm.closes),
        (0, 0, 0)
    );
    assert_eq!(
        sessions.source_nat_revalidated_config_generation(&fwd_key),
        Some(7),
        "fixture: warm hit stamped SNAT"
    );
    sessions
}

struct PollOutcome {
    session_hit: u64,
    snat_revoked: u64,
    policy_revoked: u64,
    policy_deny: u64,
    tx: [u64; 3],
    closes: usize,
    slow_path_packets: u64,
    slow_path_drops: u64,
}

#[expect(clippy::too_many_arguments, reason = "test harness")]
fn drive_packet_on_bindings(
    bindings: &mut Vec<BindingWorker>,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    ingress: usize,
    frame: &[u8],
    mut meta: UserspaceDpMeta,
    config_generation: u64,
    neighbor_generation: u64,
) -> PollOutcome {
    meta.config_generation = config_generation;
    let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let tx_before = [
        bindings[WAN]
            .live
            .tx_packets
            .load(std::sync::atomic::Ordering::Relaxed),
        bindings[FABRIC]
            .live
            .tx_packets
            .load(std::sync::atomic::Ordering::Relaxed),
        bindings[LAN]
            .live
            .tx_packets
            .load(std::sync::atomic::Ordering::Relaxed),
    ];
    let sp_pkts_before = bindings[ingress]
        .live
        .slow_path_packets
        .load(std::sync::atomic::Ordering::Relaxed);
    let sp_drops_before = bindings[ingress]
        .live
        .slow_path_drops
        .load(std::sync::atomic::Ordering::Relaxed);
    let (_batch, dbg, _egress) = txn_run_multi_binding_at_generations(
        bindings,
        ingress,
        sessions,
        forwarding,
        ha,
        frame,
        meta,
        &shared,
        config_generation,
        neighbor_generation,
    );
    assert_eq!(dbg.rx, 1, "anti-vacuity: descriptor must reach poll body");
    let tx = |idx: usize| {
        bindings[idx]
            .live
            .tx_packets
            .load(std::sync::atomic::Ordering::Relaxed)
            - tx_before[idx]
    };
    let closes = sessions
        .drain_deltas(64)
        .iter()
        .filter(|d| d.kind == crate::session::SessionDeltaKind::Close)
        .count();
    PollOutcome {
        session_hit: dbg.session_hit,
        snat_revoked: dbg.snat_revoked_sessions,
        policy_revoked: dbg.policy_revoked_sessions,
        policy_deny: dbg.policy_deny,
        tx: [tx(WAN), tx(FABRIC), tx(LAN)],
        closes,
        slow_path_packets: bindings[ingress]
            .live
            .slow_path_packets
            .load(std::sync::atomic::Ordering::Relaxed)
            - sp_pkts_before,
        slow_path_drops: bindings[ingress]
            .live
            .slow_path_drops
            .load(std::sync::atomic::Ordering::Relaxed)
            - sp_drops_before,
    }
}

fn drive_packet(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    ingress: usize,
    frame: &[u8],
    meta: UserspaceDpMeta,
    config_generation: u64,
    neighbor_generation: u64,
) -> PollOutcome {
    let mut b = bindings();
    drive_packet_on_bindings(
        &mut b,
        sessions,
        forwarding,
        ha,
        ingress,
        frame,
        meta,
        config_generation,
        neighbor_generation,
    )
}

fn routed_lan_ack_frame_and_meta() -> (Vec<u8>, UserspaceDpMeta) {
    let frame = build_txn_tcp_syn_frame_v4(
        LAN_HOST,
        ROUTED_WAN_HOST,
        SPORT,
        DPORT,
        TCP_ACK,
        [0x02, 0xbf, 0x72, 0x16, 0x02, 0x03],
    );
    let mut meta = txn_meta_v4(LAN_IFINDEX as u32, TCP_ACK, frame.len() as u16);
    meta.flow_src_addr[..4].copy_from_slice(&LAN_HOST.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&ROUTED_WAN_HOST.octets());
    meta.flow_src_port = SPORT;
    meta.flow_dst_port = DPORT;
    (frame, meta)
}

fn drive_routed_lan_ack(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    config_generation: u64,
    neighbor_generation: u64,
) -> PollOutcome {
    let (frame, meta) = routed_lan_ack_frame_and_meta();
    drive_packet(
        sessions,
        forwarding,
        ha,
        LAN,
        &frame,
        meta,
        config_generation,
        neighbor_generation,
    )
}

fn drive_routed_wan_reply(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    config_generation: u64,
    neighbor_generation: u64,
) -> PollOutcome {
    let frame = build_txn_tcp_syn_frame_v4(
        ROUTED_WAN_HOST,
        GW_SNAT_IP,
        DPORT,
        SPORT,
        TCP_ACK,
        GW_SRC_MAC,
    );
    let mut meta = txn_meta_v4(GW_IFINDEX as u32, TCP_ACK, frame.len() as u16);
    meta.ingress_vlan_id = 50;
    meta.flow_src_addr[..4].copy_from_slice(&ROUTED_WAN_HOST.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&GW_SNAT_IP.octets());
    meta.flow_src_port = DPORT;
    meta.flow_dst_port = SPORT;
    drive_packet(
        sessions,
        forwarding,
        ha,
        WAN,
        &frame,
        meta,
        config_generation,
        neighbor_generation,
    )
}

/// RED on origin/master: in the #18620/#18637 demotion-window FIB
/// (`connected_rg_peer_owned: true`, `0.0.0.0/0` cluster-terminal Null0) while
/// HA still says RG1 is active, the first FIB-stale forward hit previously
/// overwrote the stored egress with `DiscardRoute` (egress 0) and revoked the
/// live SNAT session (`snat_revoked == 1`, Close emitted to peer).
/// With the fix, the packet is dropped (never forwarded on stale route, zero
/// deny-cache seed), the session survives with its real stored egress and stale
/// stamps intact, hands off cleanly to `FabricRedirect` once `SetRGActive(false)`
/// arrives, and on FIB heal re-enters the slow path (proving no deny-cache
/// entry shadowed it), resumes WAN TX, and re-stamps SNAT Fresh.
#[test]
fn demotion_window_cluster_terminal_keeps_owner_active_snat_flow_18637() {
    let owner_fwd = owner_routed_forwarding();
    let demotion_fwd = demotion_cluster_terminal_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);

    // Demotion-window FIB arrives while HA STILL reports RG1 active.
    let hit = drive_routed_lan_ack(&mut sessions, &demotion_fwd, &owner_ha(now_secs), 7, 1);
    assert_eq!(hit.session_hit, 1, "packet must hit live forward session");
    assert_eq!(
        (hit.snat_revoked, hit.policy_revoked, hit.closes),
        (0, 0, 0),
        "demotion-window cluster-terminal FIB must not revoke intact SNAT flow"
    );
    assert_eq!(
        hit.tx, [0, 0, 0],
        "packet itself must take non-forwarding drop disposition (never forward on stale route)"
    );
    assert_eq!(sessions.len(), 2, "both forward and reverse rows survive");

    let (stored, _, _) = sessions
        .entry_with_origin(&routed_forward_key())
        .expect("forward row survives");
    assert_eq!(
        (
            stored.resolution.disposition,
            stored.resolution.egress_ifindex
        ),
        (ForwardingDisposition::ForwardCandidate, GW_IFINDEX),
        "stored forward resolution must stay intact during demotion-window FIB skew"
    );
    assert!(
        matches!(
            sessions.source_nat_revalidation_target(&routed_forward_key()),
            crate::session::SourceNatRevalidationTarget::Stale { .. }
        ),
        "SNAT judgment must stay stale until FIB and HA converge"
    );

    // Recovery A: once SetRGActive(false) lands (split_ha) with the peer-owned
    // gateway route present (the live #18531/#18517 split FIB shape), the next
    // LAN ACK re-resolves to FabricRedirect without revoking or minting a
    // shadowing #7770 punt seed.
    let mut split_gw_snap = owner_routed_snapshot_json();
    for iface in split_gw_snap["interfaces"].as_array_mut().expect("interfaces") {
        if iface["redundancy_group"].as_i64() == Some(1) {
            iface["connected_rg_peer_owned"] = serde_json::Value::Bool(true);
        }
    }
    let split_gw_fwd = build_forwarding_state(
        &serde_json::from_value(split_gw_snap).expect("decode split gw"),
    );
    let handoff = drive_routed_lan_ack(&mut sessions, &split_gw_fwd, &split_ha(now_secs), 7, 1);
    assert_eq!(handoff.session_hit, 1);
    assert_eq!(
        (handoff.snat_revoked, handoff.policy_revoked, handoff.closes),
        (0, 0, 0)
    );
    assert_eq!(
        handoff.tx,
        [0, 1, 0],
        "post-demotion ACK must fabric-redirect via the surviving session"
    );
    assert_eq!(sessions.len(), 2);

    // Recovery B (kills deny-cache suppression mutant): reuse ONE bindings
    // across `skew` and `healed` at identical `(7, 1)` generations. `skew`
    // must NOT seed a DiscardRoute deny-cache entry into `bindings[LAN]`, so
    // `healed` reaches the slow path (`session_hit == 1`), resumes WAN TX,
    // and stamps SNAT Fresh.
    let mut sessions_heal = live_routed_snat_pair(&owner_fwd, now_ns);
    let mut shared_bindings = bindings();
    let (frame, meta) = routed_lan_ack_frame_and_meta();
    let skew = drive_packet_on_bindings(
        &mut shared_bindings,
        &mut sessions_heal,
        &demotion_fwd,
        &owner_ha(now_secs),
        LAN,
        &frame,
        meta,
        7,
        1,
    );
    assert_eq!((skew.snat_revoked, skew.policy_revoked, skew.closes), (0, 0, 0));
    assert_eq!(skew.tx, [0, 0, 0]);
    assert_eq!(
        shared_bindings[LAN].flow.flow_cache.count_active_flows(),
        0,
        "demotion-window DiscardRoute drop must NOT seed a deny-cache entry"
    );
    let healed = drive_packet_on_bindings(
        &mut shared_bindings,
        &mut sessions_heal,
        &owner_fwd,
        &owner_ha(now_secs),
        LAN,
        &frame,
        meta,
        7,
        1,
    );
    assert_eq!(
        healed.session_hit, 1,
        "healed packet must reach the session slow path (not hit a stale deny-cache slot)"
    );
    assert_eq!(
        (healed.snat_revoked, healed.policy_revoked, healed.closes),
        (0, 0, 0)
    );
    assert_eq!(
        healed.tx,
        [1, 0, 0],
        "healed FIB must resume WAN forwarding on the surviving session"
    );
    assert_eq!(sessions_heal.len(), 2);
    assert!(
        matches!(
            sessions_heal.source_nat_revalidation_target(&routed_forward_key()),
            crate::session::SourceNatRevalidationTarget::Fresh
        ),
        "healed hit must re-stamp SNAT Fresh once FIB and HA converge"
    );
}

/// Demotion-window FIB where RG1 is marked `connected_rg_peer_owned` and the
/// default route is absent (`NoRoute`) while HA still says RG1 is active —
/// pinned under BOTH `default-policy deny` (zero spurious `policy_deny`, zero
/// deny-cache seed, zero slow-path reinjection) AND `default-policy permit`
/// (zero fail-open kernel TUN slow-path reinjection).
#[test]
fn demotion_window_no_route_keeps_owner_active_snat_flow_18637() {
    let owner_fwd = owner_routed_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;

    for default_policy in ["deny", "permit"] {
        let demotion_fwd = demotion_no_route_forwarding_with_default(default_policy);
        let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);
        let mut shared_bindings = bindings();
        let (frame, meta) = routed_lan_ack_frame_and_meta();

        let hit = drive_packet_on_bindings(
            &mut shared_bindings,
            &mut sessions,
            &demotion_fwd,
            &owner_ha(now_secs),
            LAN,
            &frame,
            meta,
            7,
            1,
        );
        assert_eq!(hit.session_hit, 1, "default={default_policy}");
        assert_eq!(
            (hit.snat_revoked, hit.policy_revoked, hit.closes),
            (0, 0, 0),
            "default={default_policy}: demotion-window NoRoute must keep intact SNAT session"
        );
        assert_eq!(
            hit.policy_deny, 0,
            "default={default_policy}: demotion-window NoRoute must not emit zone-0 POLICY_DENY"
        );
        assert_eq!(
            (hit.slow_path_packets, hit.slow_path_drops),
            (0, 0),
            "default={default_policy}: demotion-window NoRoute must NEVER reinject to kernel TUN"
        );
        assert_eq!(
            shared_bindings[LAN].flow.flow_cache.count_active_flows(),
            0,
            "default={default_policy}: demotion-window NoRoute must NOT seed a deny-cache entry"
        );
        assert_eq!(hit.tx, [0, 0, 0], "default={default_policy}");
        assert_eq!(sessions.len(), 2, "default={default_policy}");
        let (stored, _, _) = sessions
            .entry_with_origin(&routed_forward_key())
            .expect("forward row survives");
        assert_eq!(
            (
                stored.resolution.disposition,
                stored.resolution.egress_ifindex
            ),
            (ForwardingDisposition::ForwardCandidate, GW_IFINDEX),
            "default={default_policy}"
        );
        assert!(
            matches!(
                sessions.source_nat_revalidation_target(&routed_forward_key()),
                crate::session::SourceNatRevalidationTarget::Stale { .. }
            ),
            "default={default_policy}"
        );

        // Next packet after FIB heal at the same generation must reach the
        // slow path and resume WAN forwarding (proving no deny-cache shadow).
        let healed = drive_packet_on_bindings(
            &mut shared_bindings,
            &mut sessions,
            &owner_fwd,
            &owner_ha(now_secs),
            LAN,
            &frame,
            meta,
            7,
            1,
        );
        assert_eq!(healed.session_hit, 1, "default={default_policy}");
        assert_eq!(healed.tx, [1, 0, 0], "default={default_policy}");
    }
}

/// Reverse hit during a demotion-window FIB keeps the live SNAT pair and
/// leaves the forward row's SNAT stamp stale (never over-stamps).
#[test]
fn demotion_window_reverse_hit_keeps_owner_active_snat_flow_unstamped_18637() {
    let owner_fwd = owner_routed_forwarding();
    let demotion_fwd = demotion_cluster_terminal_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);

    let reply = drive_routed_wan_reply(&mut sessions, &demotion_fwd, &owner_ha(now_secs), 7, 1);
    assert_eq!(reply.session_hit, 1);
    assert_eq!(
        (reply.snat_revoked, reply.policy_revoked, reply.closes),
        (0, 0, 0),
        "reverse hit during demotion-window FIB must keep intact SNAT pair"
    );
    assert_eq!(sessions.len(), 2);
    assert!(
        sessions.entry_with_origin(&routed_reverse_key()).is_some(),
        "reverse row survives"
    );
    assert!(
        matches!(
            sessions.source_nat_revalidation_target(&routed_forward_key()),
            crate::session::SourceNatRevalidationTarget::Stale { .. }
        ),
        "reverse hit during demotion-window FIB skew must leave forward SNAT stale"
    );
}

/// Security control 1: a REAL SNAT rule withdrawal made DURING an RG demotion
/// window MUST STILL REVOKE immediately (`StaleSourceNat`).
#[test]
fn demotion_window_snat_rule_withdrawal_still_revokes_18637() {
    let owner_fwd = owner_routed_forwarding();
    let mut demotion_withdrawn = demotion_cluster_terminal_forwarding();
    demotion_withdrawn.source_nat_rules.clear();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);

    let hit = drive_routed_lan_ack(&mut sessions, &demotion_withdrawn, &owner_ha(now_secs), 7, 1);
    assert_eq!(hit.session_hit, 1);
    assert_eq!(
        hit.snat_revoked, 1,
        "withdrawn SNAT rule during RG demotion MUST still revoke"
    );
    assert_eq!(hit.closes, 1);
    assert_eq!(hit.tx, [0, 0, 0]);
    assert_eq!(sessions.len(), 0, "revoked pair must be torn down");
}

/// Security control 2: a REAL SNAT interface address removal/readdress made
/// DURING an RG demotion window MUST STILL REVOKE immediately (`StaleSourceNat`).
#[test]
fn demotion_window_snat_interface_address_removal_still_revokes_18637() {
    let owner_fwd = owner_routed_forwarding();
    let mut demotion_readdressed = demotion_cluster_terminal_forwarding();
    demotion_readdressed
        .egress
        .get_mut(&GW_IFINDEX)
        .expect("reth0.50 egress row")
        .primary_v4 = Some(Ipv4Addr::new(172, 16, 50, 99));
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);

    let hit = drive_routed_lan_ack(
        &mut sessions,
        &demotion_readdressed,
        &owner_ha(now_secs),
        7,
        1,
    );
    assert_eq!(hit.session_hit, 1);
    assert_eq!(
        hit.snat_revoked, 1,
        "readdressed interface SNAT during RG demotion MUST still revoke"
    );
    assert_eq!(hit.closes, 1);
    assert_eq!(hit.tx, [0, 0, 0]);
    assert_eq!(sessions.len(), 0);
}

/// Security control 3: a REAL zone policy change (`deny`, `reject`, or rule
/// removal) made DURING an RG demotion window MUST STILL REVOKE immediately
/// (`ZonePolicy`).
#[test]
fn demotion_window_policy_deny_and_reject_still_revoke_18637() {
    let owner_fwd = owner_routed_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;

    for action in ["deny", "reject", "remove"] {
        let mut snap = demotion_cluster_terminal_snapshot();
        let policies = snap["policies"].as_array_mut().expect("policies");
        if action == "remove" {
            policies.retain(|p| !(p["from_zone"] == "lan" && p["to_zone"] == "wan"));
        } else {
            for p in policies.iter_mut() {
                if p["from_zone"] == "lan" && p["to_zone"] == "wan" {
                    p["action"] = serde_json::Value::String(action.to_string());
                }
            }
        }
        let decoded: crate::ConfigSnapshot =
            serde_json::from_value(snap).expect("decode policy change");
        let demotion_denied = build_forwarding_state(&decoded);

        let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);
        let hit = drive_routed_lan_ack(&mut sessions, &demotion_denied, &owner_ha(now_secs), 8, 1);
        assert_eq!(hit.session_hit, 1, "action={action}: packet hits session");
        assert_eq!(
            hit.policy_revoked, 1,
            "action={action}: policy change during RG demotion MUST still revoke"
        );
        assert_eq!(hit.closes, 1, "action={action}: teardown emits Close");
        assert_eq!(hit.tx, [0, 0, 0], "action={action}: packet is not forwarded");
        assert_eq!(sessions.len(), 0, "action={action}: pair torn down");
    }
}

/// Policy commit during a demotion window where `lan -> wan` STILL permits:
/// session survives, and policy generation is NOT stamped (matches reply path).
#[test]
fn demotion_window_policy_permit_keeps_session_without_stamping_18637() {
    let owner_fwd = owner_routed_forwarding();
    let demotion_fwd = demotion_cluster_terminal_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);

    let hit = drive_routed_lan_ack(&mut sessions, &demotion_fwd, &owner_ha(now_secs), 8, 1);
    assert_eq!(hit.session_hit, 1);
    assert_eq!((hit.snat_revoked, hit.policy_revoked, hit.closes), (0, 0, 0));
    assert_eq!(sessions.len(), 2);
    let gate = sessions.policy_revalidation_gate(
        &routed_forward_key(),
        crate::session::PolicyGateCurrent::LocalForwarding,
    );
    assert!(
        matches!(gate.target, crate::session::PolicyRevalidationTarget::Stale(_)),
        "policy stamp must remain stale on stored-pair-only permit"
    );
}

/// Security control 4: a REAL route/zone move to another valid forwarding
/// egress (here moving `198.51.100.0/24` onto `lan` via `10.0.61.102`,
/// where the old `reth0.50` SNAT address `172.16.50.8` is invalid) MUST NOT
/// take the demotion-window bypass — it persists the new egress and revokes!
#[test]
fn demotion_window_real_route_move_still_rejudges_and_revokes_18637() {
    let owner_fwd = owner_routed_forwarding();
    let mut snap = demotion_cluster_terminal_snapshot();
    snap["routes"]
        .as_array_mut()
        .expect("routes")
        .push(serde_json::json!({
            "table": "inet.0",
            "family": "inet",
            "destination": "198.51.100.0/24",
            "next_hops": ["10.0.61.102"],
            "next_hop_weights": [],
            "discard": false,
            "reject": false,
            "cluster_terminal": false,
            "next_table": "",
            "rule_priority": 0,
            "preference": 5,
        }));
    let decoded: crate::ConfigSnapshot = serde_json::from_value(snap).expect("decode move");
    let moved_fwd = build_forwarding_state(&decoded);
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);

    let hit = drive_routed_lan_ack(&mut sessions, &moved_fwd, &owner_ha(now_secs), 7, 1);
    assert_eq!(hit.session_hit, 1);
    assert_eq!(
        hit.snat_revoked + hit.policy_revoked,
        1,
        "real route/zone move to a valid forwarding egress must re-judge and revoke"
    );
    assert_eq!(hit.closes, 1);
    assert_eq!(hit.tx, [0, 0, 0]);
    assert_eq!(sessions.len(), 0);
}

/// Security control 5: a genuine operator `DiscardRoute` (`cluster_terminal:
/// false`) MUST STILL fail closed both on an active RG and EVEN during a
/// demotion-window FIB (`connected_rg_peer_owned: true` on RG1).
#[test]
fn genuine_operator_discard_route_still_fails_closed_18637() {
    let owner_fwd = owner_routed_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;

    for during_demotion in [false, true] {
        let discard_fwd = operator_discard_forwarding(during_demotion);
        let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);
        let hit = drive_routed_lan_ack(&mut sessions, &discard_fwd, &owner_ha(now_secs), 7, 1);
        assert_eq!(hit.session_hit, 1, "during_demotion={during_demotion}");
        assert_eq!(
            hit.snat_revoked, 1,
            "genuine operator DiscardRoute must still fail closed (during_demotion={during_demotion})"
        );
        assert_eq!(hit.closes, 1, "during_demotion={during_demotion}");
        assert_eq!(hit.tx, [0, 0, 0], "during_demotion={during_demotion}");
        assert_eq!(sessions.len(), 0, "during_demotion={during_demotion}");
    }
}

/// Security control 6: a genuine `NoRoute` on an active RG that is NOT marked
/// `connected_rg_peer_owned` (no FIB/HA skew) MUST STILL fail closed.
#[test]
fn genuine_no_route_without_peer_owned_skew_still_fails_closed_18637() {
    let owner_fwd = owner_routed_forwarding();
    let no_route_fwd = active_no_route_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);

    let hit = drive_routed_lan_ack(&mut sessions, &no_route_fwd, &owner_ha(now_secs), 7, 1);
    assert_eq!(hit.session_hit, 1);
    assert_eq!(
        hit.snat_revoked, 1,
        "genuine NoRoute without FIB/HA peer-owned skew must still fail closed"
    );
    assert_eq!(hit.closes, 1);
    assert_eq!(hit.tx, [0, 0, 0]);
    assert_eq!(sessions.len(), 0);
}

/// Security control 7 (P1 review fold): admitting-interface zone move during a
/// demotion-window FIB hits `foreign_hit_verdict` (`may_revoke == true`).
/// Judging against the stored forward egress (`wan`, not zone 0):
/// - Under `default-policy permit` + explicit `sfmix -> wan` DENY -> REVOKES!
/// - Under `default-policy deny` + explicit `sfmix -> wan` PERMIT -> KEEPS!
/// (Without passing `judged_hit_decision` to `foreign_hit_verdict`, `to_zone`
/// was 0, so the first arm bypassed the deny and the second arm falsely revoked.)
#[test]
fn demotion_window_admitting_interface_zone_move_judges_stored_egress_18637() {
    let owner_fwd = owner_routed_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;

    let build_moved_demotion = |default_policy: &str, sfmix_to_wan_action: &str| {
        let mut snap = demotion_cluster_terminal_snapshot();
        snap["default_policy"] = serde_json::Value::String(default_policy.to_string());
        // Move the admitting LAN interface (ifindex 5) into zone `sfmix`, and
        // update the SNAT rule's from_zone so SNAT stays valid and zone policy
        // (`foreign_hit_verdict`) is what decides.
        for iface in snap["interfaces"].as_array_mut().expect("interfaces") {
            if iface["ifindex"].as_i64() == Some(LAN_IFINDEX as i64) {
                iface["zone"] = serde_json::Value::String("sfmix".to_string());
            }
        }
        for rule in snap["source_nat_rules"]
            .as_array_mut()
            .expect("source_nat_rules")
        {
            if rule["from_zone"] == "lan" && rule["to_zone"] == "wan" {
                rule["from_zone"] = serde_json::Value::String("sfmix".to_string());
            }
        }
        snap["policies"]
            .as_array_mut()
            .expect("policies")
            .push(serde_json::json!({
                "name": "sfmix-to-wan-18637",
                "from_zone": "sfmix",
                "to_zone": "wan",
                "source_addresses": ["any"],
                "destination_addresses": ["any"],
                "applications": ["any"],
                "action": sfmix_to_wan_action,
            }));
        let decoded: crate::ConfigSnapshot =
            serde_json::from_value(snap).expect("decode moved demotion");
        build_forwarding_state(&decoded)
    };

    // Arm A: default-policy permit + explicit `sfmix -> wan` deny MUST revoke!
    let deny_fwd = build_moved_demotion("permit", "deny");
    let mut sessions_deny = live_routed_snat_pair(&owner_fwd, now_ns);
    let deny_hit = drive_routed_lan_ack(&mut sessions_deny, &deny_fwd, &owner_ha(now_secs), 8, 1);
    assert_eq!(deny_hit.session_hit, 1);
    assert_eq!(
        deny_hit.policy_revoked, 1,
        "admitting-interface zone move into explicit deny under default-permit MUST revoke"
    );
    assert_eq!(deny_hit.closes, 1);
    assert_eq!(sessions_deny.len(), 0);

    // Arm B: default-policy deny + explicit `sfmix -> wan` permit MUST keep!
    let permit_fwd = build_moved_demotion("deny", "permit");
    let mut sessions_permit = live_routed_snat_pair(&owner_fwd, now_ns);
    let permit_hit =
        drive_routed_lan_ack(&mut sessions_permit, &permit_fwd, &owner_ha(now_secs), 8, 1);
    assert_eq!(permit_hit.session_hit, 1);
    assert_eq!(
        (
            permit_hit.snat_revoked,
            permit_hit.policy_revoked,
            permit_hit.policy_deny,
            permit_hit.closes
        ),
        (0, 0, 0, 0),
        "admitting-interface zone move into explicit permit under default-deny must judge stored wan egress and keep"
    );
    assert_eq!(sessions_permit.len(), 2);
}

/// Security control 8 (P1 review fold): type-constrained ICMP permit hit
/// (`owner_hit_icmp_verdict`) during a demotion-window FIB must evaluate
/// against the stored forward egress (`wan`, not zone 0), producing
/// `policy_deny == 0` and keeping the live ICMP session.
#[test]
fn demotion_window_type_constrained_icmp_owner_hit_judges_stored_egress_18637() {
    let add_icmp_permit = |snap: &mut serde_json::Value| {
        let policies = snap["policies"].as_array_mut().expect("policies");
        policies.retain(|p| !(p["from_zone"] == "lan" && p["to_zone"] == "wan"));
        policies.push(serde_json::json!({
            "name": "allow-icmp-ping-18637",
            "from_zone": "lan",
            "to_zone": "wan",
            "source_addresses": ["any"],
            "destination_addresses": ["any"],
            "applications": ["junos-icmp-ping"],
            "application_terms": [{
                "name": "junos-icmp-ping",
                "protocol": "icmp",
                "source_port": "",
                "destination_port": "",
                "icmp_type": 8,
                "icmp_code": null,
                "inactivity_timeout": null,
            }],
            "action": "permit",
        }));
    };

    let mut owner_snap = owner_routed_snapshot_json();
    add_icmp_permit(&mut owner_snap);
    let owner_fwd = build_forwarding_state(
        &serde_json::from_value(owner_snap).expect("decode icmp owner"),
    );
    assert!(
        owner_fwd
            .policy
            .icmp_packet_verdict_may_depend_on_type(PROTO_ICMP),
        "fixture must arm owner_hit_icmp_verdict"
    );

    let mut demotion_snap = demotion_cluster_terminal_snapshot();
    add_icmp_permit(&mut demotion_snap);
    let demotion_fwd = build_forwarding_state(
        &serde_json::from_value(demotion_snap).expect("decode icmp demotion"),
    );

    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let icmp_id: u16 = 0x1234;
    let icmp_fwd_key = crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        src_ip: IpAddr::V4(LAN_HOST),
        dst_ip: IpAddr::V4(ROUTED_WAN_HOST),
        src_port: icmp_id,
        dst_port: 0,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let fwd_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: GW_IFINDEX,
            tx_ifindex: WAN_PARENT_IFINDEX,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(GW_NEXT_HOP)),
            neighbor_mac: Some(GW_MAC),
            src_mac: Some(GW_SRC_MAC),
            tx_vlan_id: 50,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(GW_SNAT_IP)),
            rewrite_src_port: Some(icmp_id),
            source_nat_icmp: Some((8, 0)),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let fwd_metadata = SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: owner_fwd.zone_name_to_id["lan"],
        egress_zone: owner_fwd.zone_name_to_id["wan"],
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: LAN_IFINDEX as u32,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: Some(LAN_IFINDEX),
    };
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen_with_neighbor(7, 9, 0);
    sessions.set_policy_revalidation_gen(7);
    assert!(sessions.upsert_synced_with_origin(
        crate::session::SessionInstall {
            key: icmp_fwd_key,
            decision: fwd_decision,
            metadata: fwd_metadata,
            source_nat_static: Some(false),
            origin: SessionOrigin::ForwardFlow,
            now_ns,
            protocol: PROTO_ICMP,
            tcp_flags: 0,
            generation: 0,
            session_id: (1u64 << 48) | 8638,
            tcp_close_class: 0,
            tcp_handshake_state: 0,
            persistent_lease_hold: None,
            fwd_packets: 10,
            rev_packets: 10,
        },
        false,
    ));

    let frame = build_icmp_echo_frame_v4(
        LAN_HOST,
        ROUTED_WAN_HOST,
        64,
        [0x02, 0xbf, 0x72, 0x16, 0x02, 0x03],
    );
    let mut meta = txn_meta_v4(LAN_IFINDEX as u32, 0, frame.len() as u16);
    meta.protocol = PROTO_ICMP;
    meta.l4_offset = 34;
    meta.payload_offset = 42;
    meta.flow_src_addr[..4].copy_from_slice(&LAN_HOST.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&ROUTED_WAN_HOST.octets());
    meta.flow_src_port = icmp_id;
    meta.flow_dst_port = 0;

    let hit = drive_packet(
        &mut sessions,
        &demotion_fwd,
        &owner_ha(now_secs),
        LAN,
        &frame,
        meta,
        7,
        1,
    );
    assert_eq!(hit.session_hit, 1);
    assert_eq!(
        (hit.policy_deny, hit.snat_revoked, hit.policy_revoked, hit.closes),
        (0, 0, 0, 0),
        "owner_hit_icmp_verdict must judge stored wan egress during demotion-window FIB skew"
    );
    assert_eq!(sessions.len(), 1);
}

/// Security control 9 (P2 review fold): `#9951` leak-incarnation revocation
/// MUST remain strictly fail-closed even during a demotion-window FIB!
#[test]
fn demotion_window_leak_revocation_9951_still_fails_closed_18637() {
    let owner_fwd = owner_routed_forwarding();
    let demotion_fwd = demotion_no_route_forwarding_with_default("deny");
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);

    // Stamp a non-zero leak incarnation that is absent (revoked) in demotion_fwd.
    sessions.stamp_leak_incarnation(&routed_forward_key(), 0x9951);

    let hit = drive_routed_lan_ack(&mut sessions, &demotion_fwd, &owner_ha(now_secs), 7, 1);
    assert_eq!(hit.session_hit, 1);
    assert_eq!(
        hit.snat_revoked, 1,
        "#9951 leak-revoked session must NOT qualify for demotion-window preservation"
    );
    assert_eq!(hit.closes, 1);
    assert_eq!(sessions.len(), 0);
}

/// Security control 10 (P2 review fold): split-RG / RG-0 tunnel whose outer
/// underlay egress belongs to a skewed RG (active in HA + peer-owned in FIB)
/// is recognized by `is_demotion_window_fib_skew_non_forwarding`, while a
/// tunnel with no skewed outer underlay stays fail-closed.
#[test]
fn demotion_window_tunnel_outer_underlay_rg_skew_18637() {
    let mut demotion_fwd = demotion_cluster_terminal_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let active_ha = owner_ha(now_secs);

    // Register an RG-0 logical tunnel interface (ifindex 90) and endpoint id 7.
    let tun_ifindex = 90;
    demotion_fwd.egress.insert(
        tun_ifindex,
        EgressInterface {
            bind_ifindex: tun_ifindex,
            vlan_id: 0,
            mtu: 1400,
            src_mac: [0; 6],
            zone_id: demotion_fwd.zone_name_to_id["wan"],
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        },
    );
    let stored_tun = ForwardingResolution {
        tunnel_endpoint_id: 7,
        outer_egress_ifindex: GW_IFINDEX, // RG 1 (active in HA + peer-owned in FIB)
        ..make_res(ForwardingDisposition::ForwardCandidate, tun_ifindex)
    };
    let fresh_no_route = make_res(ForwardingDisposition::NoRoute, 0);

    assert!(
        crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            stored_tun,
            ForwardingDisposition::NoRoute,
            fresh_no_route,
        ),
        "RG-0 tunnel over skewed outer underlay RG1 must be recognized"
    );

    // Control: tunnel with no outer underlay (`outer_egress_ifindex == 0`) or
    // outer underlay on non-peer-owned RG2 (LAN_IFINDEX) must NOT match.
    let stored_tun_no_outer = ForwardingResolution {
        outer_egress_ifindex: 0,
        ..stored_tun
    };
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            stored_tun_no_outer,
            ForwardingDisposition::NoRoute,
            fresh_no_route,
        ),
        "RG-0 tunnel with no outer underlay must stay fail-closed"
    );
    let stored_tun_non_skewed_outer = ForwardingResolution {
        outer_egress_ifindex: LAN_IFINDEX, // RG 2 (active, NOT in peer_owned_rgs)
        ..stored_tun
    };
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            stored_tun_non_skewed_outer,
            ForwardingDisposition::NoRoute,
            fresh_no_route,
        ),
        "RG-0 tunnel over non-peer-owned outer RG2 must stay fail-closed"
    );
}

/// IPv6 parity (NIT 3): routed IPv6 LAN->WAN interface-SNAT flow survives a
/// demotion-window `::/0` cluster-terminal FIB when v6 SNAT is intact, and
/// revokes immediately when v6 SNAT rules are withdrawn during demotion.
#[test]
fn demotion_window_ipv6_snat_parity_and_withdrawal_18637() {
    let owner_fwd = owner_routed_forwarding();
    let demotion_fwd = demotion_cluster_terminal_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;

    let build_v6_sessions = || {
        let fwd_key = routed_forward_key_v6();
        let fwd_decision = SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: GW_IFINDEX,
                tx_ifindex: WAN_PARENT_IFINDEX,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V6(GW_NEXT_HOP_V6)),
                neighbor_mac: Some(GW_MAC),
                src_mac: Some(GW_SRC_MAC),
                tx_vlan_id: 50,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision {
                rewrite_src: Some(IpAddr::V6(GW_SNAT_IP_V6)),
                ..NatDecision::default()
            },
            install_table_domain: 0,
            install_table_check: 0,
        };
        let fwd_metadata = SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: owner_fwd.zone_name_to_id["lan"],
            egress_zone: owner_fwd.zone_name_to_id["wan"],
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: LAN_IFINDEX as u32,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 1,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: Some(LAN_IFINDEX),
        };
        let mut sessions = SessionTable::new();
        sessions.set_forwarding_revalidation_gen_with_neighbor(7, 9, 0);
        sessions.set_policy_revalidation_gen(7);
        assert!(sessions.upsert_synced_with_origin(
            crate::session::SessionInstall {
                key: fwd_key,
                decision: fwd_decision,
                metadata: fwd_metadata,
                source_nat_static: Some(false),
                origin: SessionOrigin::ForwardFlow,
                now_ns,
                protocol: PROTO_TCP,
                tcp_flags: TCP_ACK,
                generation: 0,
                session_id: (1u64 << 48) | 8639,
                tcp_close_class: 0,
                tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 100,
                rev_packets: 100,
            },
            false,
        ));
        sessions
    };

    let drive_v6_lan_ack = |sessions: &mut SessionTable, fwd: &ForwardingState, neigh_gen: u64| {
        let frame = build_txn_tcp_frame_v6(
            LAN_HOST_V6,
            ROUTED_WAN_HOST_V6,
            SPORT,
            DPORT,
            TCP_ACK,
            [0x02, 0xbf, 0x72, 0x16, 0x02, 0x03],
        );
        let mut meta = txn_meta_v6(LAN_IFINDEX as u32, frame.len());
        meta.tcp_flags = TCP_ACK;
        meta.flow_src_addr.copy_from_slice(&LAN_HOST_V6.octets());
        meta.flow_dst_addr
            .copy_from_slice(&ROUTED_WAN_HOST_V6.octets());
        meta.flow_src_port = SPORT;
        meta.flow_dst_port = DPORT;
        drive_packet(sessions, fwd, &owner_ha(now_secs), LAN, &frame, meta, 7, neigh_gen)
    };

    // Intact v6 SNAT survives demotion-window ::/0 cluster-terminal FIB.
    let mut sessions = build_v6_sessions();
    let warm = drive_v6_lan_ack(&mut sessions, &owner_fwd, 0);
    assert_eq!((warm.session_hit, warm.tx[WAN], warm.snat_revoked), (1, 1, 0));

    let skew = drive_v6_lan_ack(&mut sessions, &demotion_fwd, 1);
    assert_eq!(skew.session_hit, 1);
    assert_eq!(
        (skew.snat_revoked, skew.policy_revoked, skew.closes),
        (0, 0, 0),
        "intact IPv6 SNAT must survive demotion-window ::/0 cluster-terminal FIB"
    );
    assert_eq!(skew.tx, [0, 0, 0]);
    assert_eq!(sessions.len(), 1);

    // Withdrawn v6 SNAT during demotion still revokes immediately.
    let mut demotion_withdrawn = demotion_fwd.clone();
    demotion_withdrawn.source_nat_rules.clear();
    let revoked = drive_v6_lan_ack(&mut sessions, &demotion_withdrawn, 1);
    assert_eq!(revoked.session_hit, 1);
    assert_eq!(
        revoked.snat_revoked, 1,
        "withdrawn IPv6 SNAT during demotion MUST still revoke"
    );
    assert_eq!(revoked.closes, 1);
    assert_eq!(sessions.len(), 0);
}

fn make_res(disposition: ForwardingDisposition, egress_ifindex: i32) -> ForwardingResolution {
    ForwardingResolution {
        disposition,
        local_ifindex: 0,
        egress_ifindex,
        tx_ifindex: egress_ifindex,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

/// Direct truth table isolating EVERY single conjunct of
/// `is_demotion_window_fib_skew_non_forwarding`.
#[test]
fn predicate_truth_table_18637() {
    let demotion_fwd = demotion_cluster_terminal_forwarding();
    let owner_fwd = owner_routed_forwarding();
    let now_secs = monotonic_nanos() / 1_000_000_000;
    let active_ha = owner_ha(now_secs);
    let inactive_ha = split_ha(now_secs);
    let empty_ha: BTreeMap<i32, HAGroupRuntime> = BTreeMap::new();

    let stored_real = ForwardingResolution {
        tx_ifindex: WAN_PARENT_IFINDEX,
        ..make_res(ForwardingDisposition::ForwardCandidate, GW_IFINDEX)
    };
    let fresh_discard = make_res(ForwardingDisposition::DiscardRoute, 0);
    let fresh_no_route = make_res(ForwardingDisposition::NoRoute, 0);
    let fresh_ct = make_res(ForwardingDisposition::ClusterTerminalHAInactive, 0);
    let fresh_redirect = make_res(ForwardingDisposition::FabricRedirect, FABRIC_IFINDEX);

    // Positive controls: ClusterTerminalHAInactive -> DiscardRoute/ClusterTerminal,
    // and NoRoute -> NoRoute, when all 6 conjuncts hold.
    assert!(
        crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::ClusterTerminalHAInactive,
            fresh_discard,
        )
    );
    assert!(
        crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::ClusterTerminalHAInactive,
            fresh_ct,
        )
    );
    assert!(
        crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::NoRoute,
            fresh_no_route,
        )
    );

    // Conjunct 1a isolated: stored disposition is NOT locally forwarding,
    // while egress_ifindex == GW_IFINDEX (present in egress, RG 1 active and
    // peer-owned) so ONLY disposition fails.
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            make_res(ForwardingDisposition::FabricRedirect, GW_IFINDEX),
            ForwardingDisposition::ClusterTerminalHAInactive,
            fresh_discard,
        )
    );
    // Conjunct 1b isolated: stored egress no longer exists in live forwarding.egress.
    let mut missing_egress_fwd = demotion_fwd.clone();
    missing_egress_fwd.egress.remove(&GW_IFINDEX);
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &missing_egress_fwd,
            &active_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::ClusterTerminalHAInactive,
            fresh_discard,
        )
    );
    // Conjunct 2 isolated: RG-0 egress row against active_ha (which has RG0
    // active) AND peer_owned_rgs containing 0, so ONLY `rg > 0` rejects.
    let mut rg0_fwd = demotion_fwd.clone();
    let rg0_ifindex = 99;
    rg0_fwd.egress.insert(
        rg0_ifindex,
        EgressInterface {
            bind_ifindex: rg0_ifindex,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: rg0_fwd.zone_name_to_id["wan"],
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        },
    );
    rg0_fwd.peer_owned_rgs.insert(0);
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &rg0_fwd,
            &active_ha,
            now_secs,
            make_res(ForwardingDisposition::ForwardCandidate, rg0_ifindex),
            ForwardingDisposition::ClusterTerminalHAInactive,
            fresh_discard,
        )
    );
    // Conjunct 3a: standalone (empty HA map).
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &empty_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::ClusterTerminalHAInactive,
            fresh_discard,
        )
    );
    // Conjunct 3b: RG1 is already inactive in HA (not a demotion-window skew).
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &inactive_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::ClusterTerminalHAInactive,
            fresh_discard,
        )
    );
    // Conjunct 4: FIB snapshot does NOT mark RG1 peer-owned.
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &owner_fwd,
            &active_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::ClusterTerminalHAInactive,
            fresh_discard,
        )
    );
    // Conjunct 5a: raw operator DiscardRoute never matches.
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::DiscardRoute,
            fresh_discard,
        )
    );
    // Conjunct 5b: raw operator RejectRoute never matches.
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::RejectRoute,
            make_res(ForwardingDisposition::RejectRoute, 0),
        )
    );
    // Conjunct 5c/6: real forwarding egress move never matches.
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::ForwardCandidate,
            make_res(ForwardingDisposition::ForwardCandidate, SFMIX_IFINDEX),
        )
    );
    // Conjunct 6: fresh FabricRedirect never matches.
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            stored_real,
            ForwardingDisposition::ClusterTerminalHAInactive,
            fresh_redirect,
        )
    );
}
