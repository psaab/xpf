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
//    session alive (packet dropped, no Close, no `#7770` punt seed, stored
//    egress and stale stamps preserved) and hands off cleanly to
//    `FabricRedirect` once `SetRGActive(false)` lands.
// 2. Demotion-window `NoRoute` (with `connected_rg_peer_owned` skew on RG1)
//    preserves the same stored-pair-only invariant.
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
// 11. Pure predicate truth table over all 6 conjuncts of
//     `is_demotion_window_fib_skew_non_forwarding`.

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

/// Active RG1 owner snapshot: reth0 units owned locally, default route via
/// `172.16.50.1` (reth0.50, egress 13, RG 1) with a reachable gateway neighbor.
fn owner_routed_forwarding() -> ForwardingState {
    let mut snap = serde_json::to_value(fw1_owner_snapshot()).expect("serialize");
    add_gw_neighbor(&mut snap);
    let decoded: crate::ConfigSnapshot = serde_json::from_value(snap).expect("decode owner");
    build_forwarding_state(&decoded)
}

/// Demotion-window FIB snapshot: exact captured `snap-split-fw1.json` shape —
/// RG1 interfaces (`reth0.50`, `reth0.80`) marked `connected_rg_peer_owned: true`
/// and `0.0.0.0/0` replaced by pref-200 `discard: true, cluster_terminal: true`.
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
fn demotion_no_route_forwarding() -> ForwardingState {
    let mut snap = demotion_cluster_terminal_snapshot();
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
        let mut s = serde_json::to_value(fw1_owner_snapshot()).expect("serialize");
        add_gw_neighbor(&mut s);
        s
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
    let mut snap = serde_json::to_value(fw1_owner_snapshot()).expect("serialize");
    add_gw_neighbor(&mut snap);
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
    let synced_fwd = SyncedSessionEntry {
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
    // Warm the owner pair with one live forward packet so both policy
    // (`LiveEgress`) and SNAT (`(7, 9, 0)`) are freshly stamped before the
    // demotion-window FIB arrives.
    let warm = drive_routed_lan_ack(&mut sessions, forwarding, &owner_ha(now_secs), 7, 0);
    assert_eq!(warm.session_hit, 1, "fixture: warm packet hits forward row");
    assert_eq!(warm.tx[WAN], 1, "fixture: warm packet forwards out WAN");
    assert_eq!((warm.snat_revoked, warm.policy_revoked, warm.closes), (0, 0, 0));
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
    tx: [u64; 3],
    closes: usize,
}

fn drive_packet(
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
    let shared = Arc::new(Mutex::new(FastMap::default()));
    let mut bindings = bindings();
    let (_batch, dbg, _egress) = txn_run_multi_binding_at_generations(
        &mut bindings,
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
    let tx = |b: &BindingWorker| b.live.tx_packets.load(std::sync::atomic::Ordering::Relaxed);
    let closes = sessions
        .drain_deltas(64)
        .iter()
        .filter(|d| d.kind == crate::session::SessionDeltaKind::Close)
        .count();
    PollOutcome {
        session_hit: dbg.session_hit,
        snat_revoked: dbg.snat_revoked_sessions,
        policy_revoked: dbg.policy_revoked_sessions,
        tx: [
            tx(&bindings[WAN]),
            tx(&bindings[FABRIC]),
            tx(&bindings[LAN]),
        ],
        closes,
    }
}

fn drive_routed_lan_ack(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha: &BTreeMap<i32, HAGroupRuntime>,
    config_generation: u64,
    neighbor_generation: u64,
) -> PollOutcome {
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
/// With the fix, the packet is dropped (never forwarded on stale route), the
/// session survives with its real stored egress and stale stamps intact, and
/// once `SetRGActive(false)` arrives the next packet cleanly fabric-redirects
/// to the new WAN owner with no `#7770` punt seed.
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

    // Stored resolution must NOT have been overwritten with DiscardRoute (egress 0),
    // and SNAT stamp must stay stale so convergence re-judges.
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
    let mut split_gw_snap = serde_json::to_value(fw1_owner_snapshot()).expect("serialize");
    add_gw_neighbor(&mut split_gw_snap);
    for iface in split_gw_snap["interfaces"].as_array_mut().expect("interfaces") {
        if iface["redundancy_group"].as_i64() == Some(1) {
            iface["connected_rg_peer_owned"] = serde_json::Value::Bool(true);
        }
    }
    let split_gw_fwd = build_forwarding_state(
        &serde_json::from_value(split_gw_snap).expect("decode split gw"),
    );
    let handoff = drive_routed_lan_ack(
        &mut sessions,
        &split_gw_fwd,
        &split_ha(now_secs),
        7,
        1,
    );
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

    // Recovery B: if RG1 stays active and the FIB heals back to owner_fwd, the
    // surviving session resumes forwarding out the WAN cleanly and re-stamps.
    let mut sessions_heal = live_routed_snat_pair(&owner_fwd, now_ns);
    let skew = drive_routed_lan_ack(&mut sessions_heal, &demotion_fwd, &owner_ha(now_secs), 7, 1);
    assert_eq!((skew.snat_revoked, skew.policy_revoked, skew.closes), (0, 0, 0));
    let healed = drive_routed_lan_ack(&mut sessions_heal, &owner_fwd, &owner_ha(now_secs), 7, 1);
    assert_eq!(healed.session_hit, 1);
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
}

/// Demotion-window FIB where RG1 is marked `connected_rg_peer_owned` and the
/// default route is absent (`NoRoute`) while HA still says RG1 is active.
#[test]
fn demotion_window_no_route_keeps_owner_active_snat_flow_18637() {
    let owner_fwd = owner_routed_forwarding();
    let demotion_fwd = demotion_no_route_forwarding();
    let now_ns = monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let mut sessions = live_routed_snat_pair(&owner_fwd, now_ns);

    let hit = drive_routed_lan_ack(&mut sessions, &demotion_fwd, &owner_ha(now_secs), 7, 1);
    assert_eq!(hit.session_hit, 1);
    assert_eq!((hit.snat_revoked, hit.policy_revoked, hit.closes), (0, 0, 0));
    assert_eq!(hit.tx, [0, 0, 0]);
    assert_eq!(sessions.len(), 2);
    let (stored, _, _) = sessions
        .entry_with_origin(&routed_forward_key())
        .expect("forward row survives");
    assert_eq!(
        (
            stored.resolution.disposition,
            stored.resolution.egress_ifindex
        ),
        (ForwardingDisposition::ForwardCandidate, GW_IFINDEX)
    );
    assert!(matches!(
        sessions.source_nat_revalidation_target(&routed_forward_key()),
        crate::session::SourceNatRevalidationTarget::Stale { .. }
    ));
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
        // Advance config_generation 7 -> 8 so policy_revalidation_gen is stale.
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
/// egress (here moving `198.51.100.0/24` onto `sfmix` via `10.255.192.41`,
/// where the old `reth0.50` SNAT address `172.16.50.8` is invalid) MUST NOT
/// take the demotion-window bypass — it persists the new egress and revokes!
#[test]
fn demotion_window_real_route_move_still_rejudges_and_revokes_18637() {
    let owner_fwd = owner_routed_forwarding();
    let mut snap = demotion_cluster_terminal_snapshot();
    // Move 198.51.100.0/24 to a valid forwarding route via the LAN-side /
    // sfmix egress (real forwarding move into another zone/interface).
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

/// Direct truth table pinning every single conjunct of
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

    // Conjunct 1a: stored resolution is not locally forwarding.
    assert!(
        !crate::afxdp::session_glue::is_demotion_window_fib_skew_non_forwarding(
            &demotion_fwd,
            &active_ha,
            now_secs,
            fresh_redirect,
            ForwardingDisposition::ClusterTerminalHAInactive,
            fresh_discard,
        )
    );
    // Conjunct 1b: stored egress no longer exists in live forwarding.egress.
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
    // Conjunct 2/3a: standalone (empty HA map).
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
