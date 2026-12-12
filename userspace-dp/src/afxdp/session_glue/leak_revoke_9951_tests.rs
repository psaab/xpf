//! #9951: an established session keeps its cached forwarding resolution
//! across REMOVAL of the inter-VRF leak it rides — a tenancy revocation the
//! documented WAN-failover pinning was not scoped to cover.
//!
//! Cell 1 (the regression): install leak -> miss resolves via the leak ->
//! cache on the session -> remove the leak -> the session hit must re-resolve
//! and be denied (NoRoute), not serve the stale cached leak resolution.
//! RED pre-fix: the hit serves the stale ForwardCandidate.
//!
//! Cells 2-3 (controls, green pre- AND post-fix): a next-hop change in the
//! leak TARGET table still pins (the multi-wan parity decision, which this
//! issue does not re-litigate), and removing an UNRELATED leak leaves the
//! session pinned (revocation is per-leak, never a global epoch).
//! Cells 4-8 cover local/shared promotion, peer rematerialization, demotion,
//! remove/re-add ABA rejection, and reverse-session synthesis. Cells 9-10
//! cover nonzero UpsertSynced sibling installation and bring-up replay.
//! Cells R1-R4 (#10312 follow-up, PR #10399 P1) cover the same provenance
//! for RI-native reverses: the three reverse leak-incarnation arms must
//! stamp the CLIENT RI's leak view, not MAIN.
//! Cells L1-L3 (#19153 fold 2, Codex P2-2) cover a materialize whose current
//! shared row's leak provenance differs from the resolve's capture: a revoked
//! stamp drops the packet; the live stamp, and the core's own zero-to-live
//! derivation, are equal to an unstamped capture.

use super::*;
use crate::session::{ForwardingGenerationStamp, install_table_identity};
use crate::test_zone_ids::TEST_WAN_ZONE_ID;
use crate::{
    ConfigSnapshot, InterfaceAddressSnapshot, InterfaceSnapshot, NeighborSnapshot, RouteSnapshot,
    ZoneSnapshot,
};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

fn leak_key() -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: 55068,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn leak_flow() -> SessionFlow {
    let key = leak_key();
    SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key,
    }
}

fn leak_snapshot() -> ConfigSnapshot {
    super::super::test_fixtures::forwarding_snapshot_with_next_table(true)
}

fn noroute_decision() -> SessionDecision {
    SessionDecision {
        resolution: super::super::no_route_resolution(None),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn leak_metadata() -> SessionMetadata {
    SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 0,
    egress_zone: 0,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 12,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: 0,
    fabric_ingress: false,
    is_reverse: false,
    nat64_reverse: None,
    log_session_init: false,
    log_session_close: false,
    policy_id: 0,
    inactivity_timeout_ns: None,
    policy_counter_idx: 0,
    policy_counter: None,
    nat_scope_ifindex: None, }
}

fn rebuild_with_previous(snapshot: &ConfigSnapshot, previous: &ForwardingState) -> ForwardingState {
    build_forwarding_state_with_policy_counters_and_previous(
        snapshot,
        &crate::policy::PolicyCounterStore::default(),
        &crate::nat::NatCounterStore::default(),
        Some(previous),
    )
    .expect("9951 fixture rebuild")
}

fn install_cached_leak_session(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    flow: &SessionFlow,
    decision: SessionDecision,
) {
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        decision,
        leak_metadata(),
        SessionOrigin::ForwardFlow,
        1_000_000,
        PROTO_TCP,
        0x10,
    ));
    let target = resolution_target_for_session(flow, decision);
    let incarnation =
        crate::afxdp::forwarding::leak_incarnation_for_resolution(forwarding, target, None)
            .expect("9951 fixture resolution must identify its leak");
    sessions.stamp_leak_incarnation(&flow.forward_key, incarnation);
}

fn reverse_worker_entry_fixture(
    forwarding: &ForwardingState,
    neighbors: &Arc<ShardedNeighborMap>,
    origin: SessionOrigin,
) -> (SessionFlow, SyncedSessionEntry, u64) {
    let mut forward_key = leak_key();
    forward_key.src_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    forward_key.dst_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let reverse_key = reverse_session_key(&forward_key, NatDecision::default());
    let reverse = build_reverse_session_from_forward_match(
        forwarding,
        &BTreeMap::new(),
        neighbors,
        ForwardSessionMatch {
            aux: SessionLookupAux::unknown(),
            synced_synthesis: false,
            key: forward_key,
            decision: noroute_decision(),
            metadata: leak_metadata(),
            forwarding_generation: ForwardingGenerationStamp::default(),
        },
        1,
        0,
    );
    assert_eq!(
        reverse.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "9951 reverse fixture must resolve through the leak"
    );
    let incarnation = crate::afxdp::forwarding::leak_incarnation_for_resolution(
        forwarding,
        reverse_key.dst_ip,
        None,
    )
    .expect("9951 reverse fixture leak");
    let reverse_flow = SessionFlow {
        src_ip: reverse_key.src_ip,
        dst_ip: reverse_key.dst_ip,
        forward_key: reverse_key.clone(),
    };
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: reverse_key,
    decision: reverse.decision,
    metadata: reverse.metadata,
    leak_incarnation: incarnation,
    origin,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
    source_nat_static: None, };
    (reverse_flow, entry, incarnation)
}

fn apply_upsert_synced_9951(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    neighbors: &Arc<ShardedNeighborMap>,
    entry: SyncedSessionEntry,
) {
    super::commands::handle_upsert_synced(
        sessions,
        SteeringMap::unshared_for_test(-1),
        forwarding,
        &BTreeMap::new(),
        neighbors,
        entry,
        2_000_000,
        1,
        0,
    );
}

fn resolve_cached_hit(
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    neighbors: &Arc<ShardedNeighborMap>,
    flow: &SessionFlow,
) -> ForwardingResolution {
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let resolved = resolve_flow_session_decision(
        sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(2_000_000, 1),
        },
        forwarding,
        &BTreeMap::new(),
        neighbors,
        flow,
        PROTO_TCP,
        0x10,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("9951 cached session hit");
    resolved.decision.resolution
}

/// #9951 cell 1: the leak a session rides is removed mid-session. The next
/// packet must re-resolve and be denied — the withdrawal of a tenant's
/// permission to reach another VRF, not a next-hop preference change.
#[test]
fn leak_removed_mid_session_reresolves_and_denies_9951() {
    let snapshot = leak_snapshot();
    let with_leak = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = leak_flow();
    let mut sessions = SessionTable::new();

    // Miss-time resolution rides the leak into blue.
    let miss =
        lookup_forwarding_resolution_for_session(&with_leak, &neighbors, &flow, noroute_decision())
            .resolution;
    assert_eq!(
        miss.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise broken: 8.8.8.8 must resolve via the leak"
    );
    assert_eq!(
        miss.egress_ifindex, 12,
        "premise broken: blue egress is ifindex 12"
    );
    assert!(
        miss.neighbor_mac.is_some(),
        "premise broken: the static neighbor must give the cached path a MAC"
    );
    let decision = SessionDecision {
        resolution: miss,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    install_cached_leak_session(&mut sessions, &with_leak, &flow, decision);
    // Sanity: pinned while the leak lives.
    let pinned = resolve_cached_hit(&mut sessions, &with_leak, &neighbors, &flow);
    assert_eq!(
        pinned.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise broken: the session must pin while its leak exists"
    );

    // Remove the v4 leak (routes[0]); the target-table route stays.
    let mut removed = snapshot;
    assert_eq!(
        removed.routes[0].next_table, "blue.inet.0",
        "premise broken: routes[0] must be the v4 leak"
    );
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);

    // Fresh flows are denied without the leak ...
    let fresh = lookup_forwarding_resolution_for_session(
        &without_leak,
        &neighbors,
        &flow,
        noroute_decision(),
    )
    .resolution;
    assert_eq!(
        fresh.disposition,
        ForwardingDisposition::NoRoute,
        "premise broken: without the leak 8.8.8.8 is unroutable"
    );

    // ... and so is the established session. RED pre-fix: stale cached Forward.
    let hit = resolve_cached_hit(&mut sessions, &without_leak, &neighbors, &flow);
    assert_eq!(
        hit.disposition,
        ForwardingDisposition::NoRoute,
        "leak removed mid-session must re-resolve and deny, not serve the \
         stale cached leak resolution (#9951)"
    );
}

/// #9951 cell 2 (control): a next-hop change in the leak TARGET table is the
/// documented WAN-failover pinning case — the established session stays
/// pinned. Green pre-fix (existing behavior) and must stay green post-fix.
#[test]
fn next_hop_change_in_target_table_still_pins_9951() {
    let snapshot = leak_snapshot();
    let with_leak = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = leak_flow();
    let mut sessions = SessionTable::new();

    let miss =
        lookup_forwarding_resolution_for_session(&with_leak, &neighbors, &flow, noroute_decision())
            .resolution;
    assert_eq!(
        miss.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise broken: 8.8.8.8 must resolve via the leak"
    );
    let decision = SessionDecision {
        resolution: miss,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    install_cached_leak_session(&mut sessions, &with_leak, &flow, decision);

    // Retarget blue's 8.8.8.0/24 at an UNRESOLVED gateway (no neighbor): a
    // next-hop change with no alternate — fresh lookups miss the neighbor.
    let mut changed = snapshot;
    assert!(
        changed.routes[1].next_table.is_empty(),
        "premise broken: routes[1] must be blue's forwarding route"
    );
    changed.routes[1].next_hops = vec!["172.16.50.2@ge-0/0/0.50".to_string()];
    let changed_state = rebuild_with_previous(&changed, &with_leak);
    let fresh = lookup_forwarding_resolution_for_session(
        &changed_state,
        &neighbors,
        &flow,
        noroute_decision(),
    )
    .resolution;
    assert_eq!(
        fresh.disposition,
        ForwardingDisposition::MissingNeighbor,
        "premise broken: the retargeted gateway must be unresolved"
    );

    // The established session pins to the failed next-hop (multi-wan parity).
    let hit = resolve_cached_hit(&mut sessions, &changed_state, &neighbors, &flow);
    assert_eq!(
        hit.disposition,
        ForwardingDisposition::ForwardCandidate,
        "a next-hop change in the target table must still pin the established \
         session (documented multi-wan parity, #9951 control)"
    );
    assert_eq!(
        hit.neighbor_mac, decision.resolution.neighbor_mac,
        "pinning means the OLD neighbor, not a re-resolution"
    );
}

/// #9951 cell 3 (control): removing an UNRELATED leak leaves this session
/// pinned — revocation is per-leak. Green pre-fix; kills any global-epoch
/// design post-fix.
#[test]
fn unrelated_leak_removal_leaves_session_pinned_9951() {
    let mut snapshot = leak_snapshot();
    // A second, unrelated leak + its target route.
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "9.9.9.0/24".to_string(),
        next_hops: vec![],
        next_table: "blue.inet.0".to_string(),
        rule_priority: 150,
        mtu: 0,
        ..Default::default()
    });
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        table: "blue.inet.0".to_string(),
        family: "inet".to_string(),
        destination: "9.9.9.0/24".to_string(),
        next_hops: vec!["172.16.50.1@ge-0/0/0.50".to_string()],
        mtu: 0,
        ..Default::default()
    });
    let with_both = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = leak_flow();
    let mut sessions = SessionTable::new();

    let miss =
        lookup_forwarding_resolution_for_session(&with_both, &neighbors, &flow, noroute_decision())
            .resolution;
    assert_eq!(
        miss.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise broken: 8.8.8.8 must resolve via its leak"
    );
    let decision = SessionDecision {
        resolution: miss,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    install_cached_leak_session(&mut sessions, &with_both, &flow, decision);

    // Remove ONLY the unrelated leak, while changing the established leak's
    // target-table next hop to an unresolved gateway. This distinguishes
    // per-leak provenance from a global forwarding epoch.
    snapshot.routes[1].next_hops = vec!["172.16.50.2@ge-0/0/0.50".to_string()];
    snapshot
        .routes
        .retain(|r| !(r.destination == "9.9.9.0/24" && !r.next_table.is_empty()));
    let without_unrelated = rebuild_with_previous(&snapshot, &with_both);
    let fresh = lookup_forwarding_resolution_for_session(
        &without_unrelated,
        &neighbors,
        &flow,
        noroute_decision(),
    )
    .resolution;
    assert_eq!(
        fresh.disposition,
        ForwardingDisposition::MissingNeighbor,
        "premise broken: target-table change must make fresh resolution miss its neighbor"
    );

    let hit = resolve_cached_hit(&mut sessions, &without_unrelated, &neighbors, &flow);
    assert_eq!(
        hit.disposition,
        ForwardingDisposition::ForwardCandidate,
        "removing an UNRELATED leak must not unpin this session (#9951 control)"
    );
    assert_eq!(
        hit.neighbor_mac, decision.resolution.neighbor_mac,
        "unrelated-leak removal must preserve the old cached next hop"
    );
}

/// A promoted shared entry must carry the local leak stamp through
/// eviction/rematerialization; otherwise a worker can resurrect a revoked
/// tenancy from the shared cache after its local row disappears.
#[test]
fn promoted_shared_hit_rechecks_removed_leak_9951() {
    let snapshot = leak_snapshot();
    let with_leak = build_forwarding_state(&snapshot);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = leak_flow();
    let miss =
        lookup_forwarding_resolution_for_session(&with_leak, &neighbors, &flow, noroute_decision())
            .resolution;
    assert_eq!(miss.disposition, ForwardingDisposition::ForwardCandidate);
    let decision = SessionDecision {
        resolution: miss,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        decision,
        leak_metadata(),
        SessionOrigin::SyncImport,
        1_000_000,
        PROTO_TCP,
        0x10,
    ));
    let incarnation =
        crate::afxdp::forwarding::leak_incarnation_for_resolution(&with_leak, flow.dst_ip, None)
            .expect("9951 promotion fixture leak");
    sessions.stamp_leak_incarnation(&flow.forward_key, incarnation);

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    // #18552 (F2): the HA import publishes this row's shared twin before the
    // worker holds it, and the promotion promotes only the incarnation shared names.
    crate::afxdp::testfx::publish_shared_twin_for_test(
        &sessions,
        &flow.forward_key,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
    );
    let shared = SharedSessionRefs {
        sessions: &shared_sessions,
        nat_sessions: &shared_nat_sessions,
        forward_wire_sessions: &shared_forward_wire_sessions,
        owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &[],
        worker_commands_by_id: empty_worker_commands_by_id(),
        conntrack: ConntrackFds { v4: -1, v6: -1 },
        tick: Tick::from_ns(1_500_000),
};
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    maybe_promote_synced_session(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        shared,
        &with_leak,
        &flow.forward_key,
        decision,
        leak_metadata(),
        SessionOrigin::SyncImport,
        false,
        PROTO_TCP,
        0x10,
        SessionHitVerdict::Owner,
    );
    let promoted = shared_sessions
        .lock()
        .expect("shared sessions")
        .get(&flow.forward_key)
        .cloned()
        .expect("promoted shared entry");
    assert_eq!(promoted.origin, SessionOrigin::SharedPromote);
    assert_eq!(promoted.leak_incarnation, incarnation);

    sessions.delete(&flow.forward_key);
    let mut removed = snapshot;
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);
    let resolved = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(2_000_000, 1),
        },
        &without_leak,
        &BTreeMap::new(),
        &neighbors,
        &flow,
        PROTO_TCP,
        0x10,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("rematerialized shared hit");
    assert_eq!(
        resolved.decision.resolution.disposition,
        ForwardingDisposition::NoRoute,
        "promoted shared state must not resurrect a removed leak (#9951)"
    );
}

#[test]
fn removed_and_readded_leak_does_not_resurrect_old_session_9951() {
    let original = leak_snapshot();
    let with_leak = build_forwarding_state(&original);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = leak_flow();
    let mut sessions = SessionTable::new();
    let miss =
        lookup_forwarding_resolution_for_session(&with_leak, &neighbors, &flow, noroute_decision())
            .resolution;
    assert_eq!(miss.disposition, ForwardingDisposition::ForwardCandidate);
    let decision = SessionDecision {
        resolution: miss,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    install_cached_leak_session(&mut sessions, &with_leak, &flow, decision);

    let mut removed = original;
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);
    let readded = rebuild_with_previous(&leak_snapshot(), &without_leak);
    let fresh =
        lookup_forwarding_resolution_for_session(&readded, &neighbors, &flow, noroute_decision())
            .resolution;
    assert_eq!(
        fresh.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise broken: the re-added leak is usable for a new flow"
    );

    let hit = resolve_cached_hit(&mut sessions, &readded, &neighbors, &flow);
    assert_eq!(
        hit.disposition,
        ForwardingDisposition::NoRoute,
        "a removed/re-added leak must not resurrect an old session (#9951 ABA)"
    );
}

#[test]
fn peer_shared_materialize_promote_rechecks_removed_leak_9951() {
    let original = leak_snapshot();
    let with_leak = build_forwarding_state(&original);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = leak_flow();
    let miss =
        lookup_forwarding_resolution_for_session(&with_leak, &neighbors, &flow, noroute_decision())
            .resolution;
    assert_eq!(miss.disposition, ForwardingDisposition::ForwardCandidate);
    let decision = SessionDecision {
        resolution: miss,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let incarnation =
        crate::afxdp::forwarding::leak_incarnation_for_resolution(&with_leak, flow.dst_ip, None)
            .expect("9951 peer fixture leak");
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let peer_entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: flow.forward_key.clone(),
    decision,
    metadata: leak_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    // #18552 fold 3: a current-version peer's non-zero id. A zero-id row is
    // never promoted, and this cell's subject is what promotion carries.
    session_id: 0x1855_2101,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
    source_nat_static: None, };
    publish_shared_session(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &peer_entry,
    );

    let mut sessions = SessionTable::new();
    let first = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(2_000_000, 1),
        },
        &with_leak,
        &BTreeMap::new(),
        &neighbors,
        &flow,
        PROTO_TCP,
        0x10,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("peer shared materialization");
    assert_eq!(
        first.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        sessions.leak_incarnation(&flow.forward_key),
        Some(incarnation)
    );
    let promoted = shared_sessions
        .lock()
        .expect("shared sessions")
        .get(&flow.forward_key)
        .cloned()
        .expect("peer promotion");
    assert_eq!(promoted.origin, SessionOrigin::SharedPromote);
    assert_eq!(promoted.leak_incarnation, incarnation);

    sessions.delete(&flow.forward_key);
    let mut removed = original;
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);
    let second = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(3_000_000, 1),
        },
        &without_leak,
        &BTreeMap::new(),
        &neighbors,
        &flow,
        PROTO_TCP,
        0x10,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("peer shared rematerialization");
    assert_eq!(
        second.decision.resolution.disposition,
        ForwardingDisposition::NoRoute,
        "peer shared provenance must survive promotion and revoke after leak removal"
    );
}

#[test]
fn demoted_shared_leak_rematerialization_rechecks_removed_leak_9951() {
    let original = leak_snapshot();
    let with_leak = build_forwarding_state(&original);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = leak_flow();
    let miss =
        lookup_forwarding_resolution_for_session(&with_leak, &neighbors, &flow, noroute_decision())
            .resolution;
    assert_eq!(miss.disposition, ForwardingDisposition::ForwardCandidate);
    let decision = SessionDecision {
        resolution: miss,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let incarnation =
        crate::afxdp::forwarding::leak_incarnation_for_resolution(&with_leak, flow.dst_ip, None)
            .expect("9951 demotion fixture leak");
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let mut metadata = leak_metadata();
    metadata.owner_rg_id = 1;
    let shared_entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: flow.forward_key.clone(),
    decision,
    metadata,
    leak_incarnation: incarnation,
    origin: SessionOrigin::SharedPromote,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
    source_nat_static: None, };
    publish_shared_session(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &shared_entry,
    );
    demote_shared_owner_rgs(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &with_leak,
        &neighbors,
        &[1],
    );
    assert_eq!(
        shared_sessions
            .lock()
            .expect("shared sessions")
            .get(&flow.forward_key)
            .map(|entry| entry.origin),
        Some(SessionOrigin::SyncImport)
    );

    let mut removed = original;
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let mut sessions = SessionTable::new();
    let first = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(2_000_000, 1),
        },
        &without_leak,
        &BTreeMap::new(),
        &neighbors,
        &flow,
        PROTO_TCP,
        0x10,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("demoted shared materialization");
    assert_eq!(
        first.decision.resolution.disposition,
        ForwardingDisposition::NoRoute
    );
    assert_eq!(
        sessions.leak_incarnation(&flow.forward_key),
        Some(incarnation)
    );

    sessions.delete(&flow.forward_key);
    let second = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(3_000_000, 1),
        },
        &without_leak,
        &BTreeMap::new(),
        &neighbors,
        &flow,
        PROTO_TCP,
        0x10,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("demoted shared rematerialization");
    assert_eq!(
        second.decision.resolution.disposition,
        ForwardingDisposition::NoRoute,
        "demoted shared state must preserve leak provenance after removal"
    );
}

#[test]
fn reverse_synthesis_stamps_and_revokes_leak_riding_session_9951() {
    let original = leak_snapshot();
    let with_leak = build_forwarding_state(&original);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let mut forward_key = leak_key();
    forward_key.src_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    forward_key.dst_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let forward_match = ForwardSessionMatch {
        aux: SessionLookupAux::unknown(),
        synced_synthesis: false,
        key: forward_key.clone(),
        decision: noroute_decision(),
        metadata: leak_metadata(),
        forwarding_generation: ForwardingGenerationStamp::default(),
    };
    let reverse_key = reverse_session_key(&forward_key, NatDecision::default());
    let reverse_flow = SessionFlow {
        src_ip: reverse_key.src_ip,
        dst_ip: reverse_key.dst_ip,
        forward_key: reverse_key.clone(),
    };
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let mut sessions = SessionTable::new();
    let (_, installed) = install_reverse_session_from_forward_match(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &peer_worker_commands,
        crate::afxdp::empty_worker_commands_by_id(),
        &with_leak,
        &BTreeMap::new(),
        &neighbors,
        &reverse_key,
        forward_match,
        1_000_000,
        1,
        0,
        PROTO_TCP,
        0x10,
    );
    assert!(installed, "reverse synthesis fixture must install");
    let incarnation = crate::afxdp::forwarding::leak_incarnation_for_resolution(
        &with_leak,
        reverse_key.dst_ip,
        None,
    )
    .expect("9951 reverse fixture leak");
    assert_eq!(
        sessions.leak_incarnation(&reverse_key),
        Some(incarnation),
        "reverse synthesis must stamp its local session"
    );
    assert_eq!(
        shared_sessions
            .lock()
            .expect("shared sessions")
            .get(&reverse_key)
            .map(|entry| entry.leak_incarnation),
        Some(incarnation),
        "reverse synthesis must publish the same revocation stamp"
    );

    let mut removed = original;
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);
    let hit = resolve_cached_hit(&mut sessions, &without_leak, &neighbors, &reverse_flow);
    assert_eq!(
        hit.disposition,
        ForwardingDisposition::NoRoute,
        "reverse session riding a removed leak must be revoked (#9951)"
    );
}

#[test]
fn worker_local_import_upsert_preserves_nonzero_leak_stamp_9951() {
    let original = leak_snapshot();
    let with_leak = build_forwarding_state(&original);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let (reverse_flow, entry, incarnation) =
        reverse_worker_entry_fixture(&with_leak, &neighbors, SessionOrigin::WorkerLocalImport);

    // A sibling receives a locally published nonzero replica after the leak
    // has already been removed. Reverse UpsertSynced deliberately retains its
    // cached decision, so only preserving the incoming token can revoke it.
    let mut removed = original;
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);
    let mut sessions = SessionTable::new();
    apply_upsert_synced_9951(&mut sessions, &without_leak, &neighbors, entry);
    assert_eq!(
        sessions.leak_incarnation(&reverse_flow.forward_key),
        Some(incarnation),
        "sibling UpsertSynced must preserve its published leak token"
    );
    let hit = resolve_cached_hit(&mut sessions, &without_leak, &neighbors, &reverse_flow);
    assert_eq!(
        hit.disposition,
        ForwardingDisposition::NoRoute,
        "a sibling replay of a removed leak must be revoked, not use synced fallback"
    );
}

#[test]
fn bringup_replay_preserves_nonzero_leak_stamp_9951() {
    let original = leak_snapshot();
    let with_leak = build_forwarding_state(&original);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let (reverse_flow, entry, incarnation) =
        reverse_worker_entry_fixture(&with_leak, &neighbors, SessionOrigin::SharedPromote);
    let replay = synced_replica_entry(&entry);
    assert_eq!(
        replay.origin,
        SessionOrigin::WorkerLocalImport,
        "bring-up replay must map the shared row to a worker replica"
    );

    // This is the late bring-up shape: replay maps the authoritative shared
    // row to a sibling replica after removal, then the worker drains
    // UpsertSynced. The old unconditional recompute erased the token here.
    let mut removed = original;
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);
    let mut sessions = SessionTable::new();
    apply_upsert_synced_9951(&mut sessions, &without_leak, &neighbors, replay);
    assert_eq!(
        sessions.leak_incarnation(&reverse_flow.forward_key),
        Some(incarnation),
        "bring-up replay must preserve the shared row's nonzero leak token"
    );
    let hit = resolve_cached_hit(&mut sessions, &without_leak, &neighbors, &reverse_flow);
    assert_eq!(
        hit.disposition,
        ForwardingDisposition::NoRoute,
        "late bring-up of a removed leak must fail closed"
    );
}
// ── #10312 R-cells (PR #10399 P1): RI-reverse leak provenance ──────────────
//
// Pre-fix the three reverse arms below derived the leak stamp from the MAIN
// view (`None`), which was correct only while reverses were zero-stamped.
// Post-#10312 an RI-native reverse rides its CLIENT instance's leak, so a
// MAIN-derived stamp misses it: the session installs unstamped and the hit
// path (`leak_incarnation_is_live(0) == true`) serves the stale resolution
// across leak removal — a #9951-class revocation bypass in the RI.

const RI_BLUE_IFINDEX: i32 = 12;

const RI_RED_IFINDEX: i32 = 13;

/// R-fixture: blue owns ge-0/0/0.50 (12) and reaches 8.8.8.0/24 ONLY through
/// its leak into red.inet.0. Red target routes use red's own egress, matching
/// #11074's explicit route-table scoping (`forwarding_build/fib.rs:511-524`,
/// pinned by `forwarding_build/tests.rs:5330-5335`); overlapping RI subnets
/// are intentional. MAIN holds an unrelated 9.9.9.0/24 leak for the
/// independence control. Route indices are pinned by premise asserts: [0] blue
/// leak, [1] red target, [2] MAIN leak, [3] MAIN-leak target.
fn ri_leak_snapshot() -> ConfigSnapshot {
    let (domain, _check) = install_table_identity("blue");
    let (red_domain, _) = install_table_identity("red");
    ConfigSnapshot {
        zones: vec![ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        }],
        // The blue-owned member interface is retained as the RI ownership
        // reference; every target route below uses its table's own egress.
        interfaces: vec![InterfaceSnapshot {
            name: "ge-0/0/0.50".to_string(),
            zone: "wan".to_string(),
            routing_instance: "blue".to_string(),
            routing_domain: domain,
            linux_name: "ge-0-0-0.50".to_string(),
            ifindex: RI_BLUE_IFINDEX,
            hardware_addr: "02:bf:72:00:50:08".to_string(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.50.8/24".to_string(),
                scope: 0,
            ..Default::default()
        }],
            ..Default::default()
            },
            // The red target routes below resolve through their own
            // routing-instance egress; overlapping connected subnets in
            // separate RIs are intentional.
            InterfaceSnapshot {
                name: "ge-0/0/0.51".to_string(),
                zone: "wan".to_string(),
                routing_instance: "red".to_string(),
                routing_domain: red_domain,
                linux_name: "ge-0-0-0.51".to_string(),
                ifindex: RI_RED_IFINDEX,
                hardware_addr: "02:bf:72:00:51:08".to_string(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".to_string(),
                    address: "172.16.50.8/24".to_string(),
                    scope: 0,
                ..Default::default()
            }],
                ..Default::default()
            },
        ],
        routes: vec![
            RouteSnapshot {
                reject: false,
            cluster_terminal: false,
                table: "blue.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "8.8.8.0/24".to_string(),
                next_hop_weights: vec![],
                next_hops: vec![],
                discard: false,
                next_table: "red.inet.0".to_string(),
                preference: 0,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
            RouteSnapshot {
                table: "red.inet.0".to_string(),
                reject: false,
            cluster_terminal: false,
                family: "inet".to_string(),
                destination: "8.8.8.0/24".to_string(),
                next_hop_weights: vec![],
                next_hops: vec!["172.16.50.1@ge-0/0/0.51".to_string()],
                discard: false,
                next_table: String::new(),
                preference: 0,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
            RouteSnapshot {
                table: "inet.0".to_string(),
                family: "inet".to_string(),
                reject: false,
            cluster_terminal: false,
                destination: "9.9.9.0/24".to_string(),
                next_hop_weights: vec![],
                next_hops: vec![],
                discard: false,
                next_table: "red.inet.0".to_string(),
                preference: 0,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
            RouteSnapshot {
                table: "red.inet.0".to_string(),
                family: "inet".to_string(),
                destination: "9.9.9.0/24".to_string(),
                reject: false,
            cluster_terminal: false,
                next_hop_weights: vec![],
                next_hops: vec!["172.16.50.1@ge-0/0/0.51".to_string()],
                discard: false,
                next_table: String::new(),
                preference: 0,
                rule_priority: 0,
                mtu: 0, next_table_route: false },
        ],
        neighbors: vec![NeighborSnapshot {
            interface: "ge-0-0-0.51".to_string(),
            ifindex: RI_RED_IFINDEX,
            family: "inet".to_string(),
            ip: "172.16.50.1".to_string(),
            mac: "00:11:22:33:44:55".to_string(),
            state: "reachable".to_string(),
            router: true,
            link_local: false,
            ..Default::default()
        }],
        ..Default::default()
    }
}

/// Mirror of cell 8's synthetic forward, but RI-native: the reply target
/// (8.8.8.8) belongs to the blue member's scope.
fn ri_forward_match() -> (ForwardSessionMatch, SessionKey) {
    let (domain, _check) = install_table_identity("blue");
    let mut forward_key = leak_key();
    forward_key.src_ip = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    forward_key.dst_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    forward_key.routing_domain = domain;
    let forward_match = ForwardSessionMatch {
        aux: SessionLookupAux::unknown(),
        synced_synthesis: false,
        key: forward_key.clone(),
        decision: noroute_decision(),
        metadata: leak_metadata(),
        forwarding_generation: ForwardingGenerationStamp::default(),
    };
    let reverse_key = reverse_session_key(&forward_key, NatDecision::default());
    (forward_match, reverse_key)
}

fn ri_blue_leak_incarnation(forwarding: &ForwardingState, target: IpAddr) -> u64 {
    crate::afxdp::forwarding::leak_incarnation_for_resolution(
        forwarding,
        target,
        Some("blue.inet.0"),
    )
    .expect("premise broken: the blue view must identify its leak")
}

/// R1 (P1-1 RED-on-revert): `install_reverse_session_from_forward_match`
/// stamps the CLIENT leak on the RI reverse; removing that leak revokes it.
#[test]
fn ri_reverse_synthesis_stamps_client_leak_and_revokes_on_removal_10312() {
    let original = ri_leak_snapshot();
    assert_eq!(
        original.routes[0].table, "blue.inet.0",
        "premise broken: routes[0] must be the blue leak"
    );
    assert_eq!(
        original.routes[0].next_table, "red.inet.0",
        "premise broken: routes[0] must leak into red"
    );
    let with_leak = build_forwarding_state(&original);
    assert!(
        with_leak.has_routing_domains,
        "FIXTURE: the membership gate must be armed or this cell is vacuous"
    );
    let (domain, check) = install_table_identity("blue");
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let (forward_match, reverse_key) = ri_forward_match();
    let target = reverse_key.dst_ip;
    assert_eq!(
        target,
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        "premise broken: the reverse target must be the leak-riding address"
    );
    // MAIN-view independence premise: MAIN sees NO leak for this target (its
    // only leak covers 9.9.9.0/24), so a MAIN-derived stamp is unstamped.
    assert!(
        crate::afxdp::forwarding::leak_incarnation_for_resolution(&with_leak, target, None)
            .is_none(),
        "premise broken: the MAIN view must not cover 8.8.8.8"
    );
    let incarnation = ri_blue_leak_incarnation(&with_leak, target);
    let reverse_flow = SessionFlow {
        src_ip: reverse_key.src_ip,
        dst_ip: reverse_key.dst_ip,
        forward_key: reverse_key.clone(),
    };
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let mut sessions = SessionTable::new();
    let (lookup, installed) = install_reverse_session_from_forward_match(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &peer_worker_commands,
        crate::afxdp::empty_worker_commands_by_id(),
        &with_leak,
        &BTreeMap::new(),
        &neighbors,
        &reverse_key,
        forward_match,
        1_000_000,
        1,
        0,
        PROTO_TCP,
        0x10,
    );
    assert!(installed, "reverse synthesis fixture must install");
    assert_eq!(
        lookup.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise broken: the RI reverse must ride the blue leak"
    );
    assert_eq!(
        lookup.decision.resolution.egress_ifindex, RI_RED_IFINDEX,
        "premise broken: the red target route resolves via its member interface"
    );
    assert_eq!(
        (
            lookup.decision.install_table_domain,
            lookup.decision.install_table_check
        ),
        (domain, check),
        "premise broken: #10312 stamps the native client identity on the reverse"
    );
    assert_eq!(
        sessions.leak_incarnation(&reverse_key),
        Some(incarnation),
        "P1-1: the RI reverse must stamp its CLIENT leak, not the MAIN view"
    );
    assert_eq!(
        shared_sessions
            .lock()
            .expect("shared sessions")
            .get(&reverse_key)
            .map(|entry| entry.leak_incarnation),
        Some(incarnation),
        "P1-1: reverse synthesis must publish the same CLIENT revocation stamp"
    );

    let mut removed = original;
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);
    let hit = resolve_cached_hit(&mut sessions, &without_leak, &neighbors, &reverse_flow);
    assert_eq!(
        hit.disposition,
        ForwardingDisposition::NoRoute,
        "removing the client-RI leak must revoke the RI reverse, not serve \
         the stale cached leak resolution (#10312)"
    );
}

/// R2 (control, GREEN pre- and post-fix): removing the UNRELATED MAIN leak
/// leaves the RI reverse pinned — revocation is per-leak, never global.
#[test]
fn unrelated_main_leak_removal_leaves_ri_reverse_pinned_10312() {
    let original = ri_leak_snapshot();
    assert_eq!(
        original.routes[2].table, "inet.0",
        "premise broken: routes[2] must be the MAIN leak"
    );
    assert_eq!(
        original.routes[2].next_table, "red.inet.0",
        "premise broken: routes[2] must leak into red"
    );
    let with_leak = build_forwarding_state(&original);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let (forward_match, reverse_key) = ri_forward_match();
    let reverse_flow = SessionFlow {
        src_ip: reverse_key.src_ip,
        dst_ip: reverse_key.dst_ip,
        forward_key: reverse_key.clone(),
    };
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let mut sessions = SessionTable::new();
    let (_, installed) = install_reverse_session_from_forward_match(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &peer_worker_commands,
        crate::afxdp::empty_worker_commands_by_id(),
        &with_leak,
        &BTreeMap::new(),
        &neighbors,
        &reverse_key,
        forward_match,
        1_000_000,
        1,
        0,
        PROTO_TCP,
        0x10,
    );
    assert!(installed, "reverse synthesis fixture must install");
    let pinned = resolve_cached_hit(&mut sessions, &with_leak, &neighbors, &reverse_flow);
    assert_eq!(
        pinned.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise broken: the RI reverse must pin while its leak exists"
    );

    let mut removed = original;
    removed.routes.remove(2);
    let without_main_leak = rebuild_with_previous(&removed, &with_leak);
    let hit = resolve_cached_hit(&mut sessions, &without_main_leak, &neighbors, &reverse_flow);
    assert_eq!(
        hit.disposition,
        ForwardingDisposition::ForwardCandidate,
        "CONTROL: removing an unrelated MAIN leak must leave the RI reverse pinned"
    );
    assert_eq!(
        hit.egress_ifindex, RI_RED_IFINDEX,
        "CONTROL: the pinned RI reverse must keep its target-table egress"
    );
}

/// R3 (P1-2 RED-on-revert): a zero-token HA-imported RI reverse recomputes
/// its CLIENT leak stamp on UpsertSynced (wire imports always arrive zero).
#[test]
fn peer_upsert_recomputes_ri_reverse_leak_stamp_10312() {
    let original = ri_leak_snapshot();
    let with_leak = build_forwarding_state(&original);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let (forward_match, reverse_key) = ri_forward_match();
    let incarnation = ri_blue_leak_incarnation(&with_leak, reverse_key.dst_ip);
    let reverse = build_reverse_session_from_forward_match(
        &with_leak,
        &BTreeMap::new(),
        &neighbors,
        forward_match,
        1,
        0,
    );
    assert_eq!(
        reverse.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise broken: the RI reverse must ride the blue leak"
    );
    assert!(
        reverse.metadata.is_reverse,
        "premise broken: the synthesized companion must be a reverse entry"
    );
    let entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: reverse_key.clone(),
    decision: reverse.decision,
    metadata: reverse.metadata,
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
    source_nat_static: None, };
    let mut sessions = SessionTable::new();
    apply_upsert_synced_9951(&mut sessions, &with_leak, &neighbors, entry);
    assert_eq!(
        sessions.leak_incarnation(&reverse_key),
        Some(incarnation),
        "P1-2: an HA-imported RI reverse must recompute its CLIENT leak \
         stamp, not install unstamped off the MAIN view"
    );
}

/// R4 (P1-3 RED-on-revert): materializing a zero-token peer-published RI
/// reverse recomputes its CLIENT leak stamp — and the stamp revokes once
/// the client leak is removed.
#[test]
fn shared_materialize_recomputes_ri_reverse_leak_stamp_10312() {
    let original = ri_leak_snapshot();
    let with_leak = build_forwarding_state(&original);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let (forward_match, reverse_key) = ri_forward_match();
    let incarnation = ri_blue_leak_incarnation(&with_leak, reverse_key.dst_ip);
    let reverse = build_reverse_session_from_forward_match(
        &with_leak,
        &BTreeMap::new(),
        &neighbors,
        forward_match,
        1,
        0,
    );
    assert_eq!(
        reverse.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise broken: the RI reverse must ride the blue leak"
    );
    let reverse_flow = SessionFlow {
        src_ip: reverse_key.src_ip,
        dst_ip: reverse_key.dst_ip,
        forward_key: reverse_key.clone(),
    };
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let peer_entry = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: reverse_key.clone(),
    decision: reverse.decision,
    metadata: reverse.metadata,
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    // #18552 fold 3: a current-version peer's non-zero id. A zero-id row is
    // never promoted, and this cell's subject is what promotion carries.
    session_id: 0x1855_2101,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
    source_nat_static: None, };
    publish_shared_session(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &peer_entry,
    );

    let mut sessions = SessionTable::new();
    let first = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(2_000_000, 1),
        },
        &with_leak,
        &BTreeMap::new(),
        &neighbors,
        &reverse_flow,
        PROTO_TCP,
        0x10,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("peer shared materialization");
    assert_eq!(
        first.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "premise broken: the materialized RI reverse must forward while its leak exists"
    );
    assert_eq!(
        sessions.leak_incarnation(&reverse_key),
        Some(incarnation),
        "P1-3: a materialized RI reverse must recompute its CLIENT leak \
         stamp, not install unstamped off the MAIN view"
    );

    sessions.delete(&reverse_key);
    let mut removed = original;
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);
    let second = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(3_000_000, 1),
        },
        &without_leak,
        &BTreeMap::new(),
        &neighbors,
        &reverse_flow,
        PROTO_TCP,
        0x10,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("peer shared rematerialization");
    assert_eq!(
        second.decision.resolution.disposition,
        ForwardingDisposition::NoRoute,
        "peer shared RI-reverse provenance must survive promotion and revoke \
         after client-leak removal"
    );
}

/// R5 (fail-closed guard): an invalid RI identity must not reinterpret
/// `None` as MAIN and stamp an unrelated MAIN-view leak.
#[test]
fn unresolvable_ri_provenance_never_stamps_main_leak_10312() {
    let forwarding = build_forwarding_state(&ri_leak_snapshot());
    let target = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
    let main_incarnation =
        crate::afxdp::forwarding::leak_incarnation_for_resolution(&forwarding, target, None)
            .expect("premise broken: MAIN must have a matching leak");
    let (domain, check) = install_table_identity("blue");
    let decision = SessionDecision {
        resolution: noroute_decision().resolution,
        nat: NatDecision::default(),
        install_table_domain: domain,
        install_table_check: check.wrapping_add(1),
    };
    assert!(
        matches!(
            resolve_install_table_for_session(&forwarding, decision, target),
            InstallTable::Unresolvable
        ),
        "premise broken: the mismatched RI identity must be unresolvable"
    );
    assert_eq!(
        leak_incarnation_for_session(&forwarding, decision, target),
        None,
        "R5: Unresolvable must not stamp MAIN incarnation {main_incarnation}"
    );
}

// ---------------------------------------------------------------------------
// #19153 fold 2 (Codex P2-2): a materialize compares the current shared row's
// leak provenance with the capture's before it installs anything.
// ---------------------------------------------------------------------------

/// What one poll-path materialize left behind (cells L1-L3).
struct LeakCapture19153 {
    divergence: crate::afxdp::session_glue::MaterializeDivergence,
    /// The worker row's origin and leak stamp.
    worker: Option<(SessionOrigin, Option<u64>)>,
    shared_origin: Option<SessionOrigin>,
    /// The removed leak's incarnation (revoked on the re-added view).
    old: u64,
    /// The re-added leak's incarnation (live).
    live: u64,
}

/// One resolve + Owner verdict + materialize of peer row A (leak stamp 0, as
/// an HA import publishes it; this worker holds no row) on the forwarding
/// view where the flow's leak was removed and re-added with identical
/// geometry. `b_stamp(old, live)` is the leak stamp of the row B the
/// capture..claim hook publishes (same incarnation and content otherwise);
/// `None` publishes nothing.
fn materialize_leak_capture_19153(b_stamp: Option<fn(u64, u64) -> u64>) -> LeakCapture19153 {
    let original = leak_snapshot();
    let with_leak = build_forwarding_state(&original);
    let neighbors = Arc::new(ShardedNeighborMap::new());
    let flow = leak_flow();
    let miss =
        lookup_forwarding_resolution_for_session(&with_leak, &neighbors, &flow, noroute_decision())
            .resolution;
    assert_eq!(miss.disposition, ForwardingDisposition::ForwardCandidate);
    let decision = SessionDecision {
        resolution: miss,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let old = crate::afxdp::forwarding::leak_incarnation_for_resolution(&with_leak, flow.dst_ip, None)
        .expect("19153 fixture: the original leak");
    let mut removed = original;
    removed.routes.remove(0);
    let without_leak = rebuild_with_previous(&removed, &with_leak);
    let readded = rebuild_with_previous(&leak_snapshot(), &without_leak);
    let live = crate::afxdp::forwarding::leak_incarnation_for_resolution(&readded, flow.dst_ip, None)
        .expect("19153 fixture: the re-added leak");
    assert_ne!(old, live, "premise: a re-added leak is a new incarnation");

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let a = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key: flow.forward_key.clone(),
    decision,
    metadata: leak_metadata(),
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0x1915_3951,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
    source_nat_static: None, };
    publish_shared_session(
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &a,
    );
    if let Some(b_stamp) = b_stamp {
        let mut b = a.clone();
        b.leak_incarnation = b_stamp(old, live);
        let (sessions, nat, wire, indexes) = (
            Arc::clone(&shared_sessions),
            Arc::clone(&shared_nat_sessions),
            Arc::clone(&shared_forward_wire_sessions),
            shared_owner_rg_indexes.clone(),
        );
        set_materialize_before_claim_hook_for_test(move || {
            publish_shared_session(&sessions, &nat, &wire, &indexes, &b);
        });
    }

    let mut sessions = SessionTable::new();
    let resolved = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_parts(2_000_000, 1),
        },
        &readded,
        &BTreeMap::new(),
        &neighbors,
        &flow,
        PROTO_TCP,
        0x10,
        12,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("19153 fixture: the shared hit resolves");
    LeakCapture19153 {
        divergence: resolved.materialize_divergence,
        worker: sessions
            .entry_with_origin(&flow.forward_key)
            .map(|(_, _, origin)| (origin, sessions.leak_incarnation(&flow.forward_key))),
        shared_origin: shared_sessions
            .lock()
            .expect("shared sessions")
            .get(&flow.forward_key)
            .map(|entry| entry.origin),
        old,
        live,
    }
}

/// L1 (Codex P2-2): the resolve captured A unstamped and resolved it on the
/// live leak; before the claim, shared became B, the same incarnation and
/// geometry but stamped with the REMOVED leak's incarnation. Resolving B
/// would revoke it (#9951 ABA), so A's decision does not describe B: Drop.
/// B is installed with its own stamp, nothing is promoted.
#[test]
fn capture_replacement_with_a_revoked_leak_stamp_drops_19153() {
    let got = materialize_leak_capture_19153(Some(|old, _live| old));
    assert_eq!(
        got.divergence,
        crate::afxdp::session_glue::MaterializeDivergence::Drop,
        "a current row carrying the revoked leak incarnation must not let the capture's decision stand"
    );
    assert_eq!(
        got.worker,
        Some((SessionOrigin::SharedMaterialize, Some(got.old))),
        "B must be installed with its own (revoked) provenance, as current content"
    );
    assert_eq!(
        got.shared_origin,
        Some(SessionOrigin::SyncImport),
        "the capture-derived promotion ran (published SharedPromote) for a dropped packet"
    );
}

/// L2: B is stamped with the LIVE leak incarnation (a sibling materialized
/// and stamped it). An unstamped capture resolves on current forwarding,
/// which is that incarnation, so the two are equal: no drop, the promotion
/// stands.
#[test]
fn capture_replacement_with_the_live_leak_stamp_is_equal_19153() {
    let got = materialize_leak_capture_19153(Some(|_old, live| live));
    assert_eq!(
        got.divergence,
        crate::afxdp::session_glue::MaterializeDivergence::None,
        "the live stamp is what an unstamped capture resolved under"
    );
    assert_eq!(got.worker, Some((SessionOrigin::SharedPromote, Some(got.live))));
    assert_eq!(got.shared_origin, Some(SessionOrigin::SharedPromote));
}

/// L3, the legitimate derivation the lead named: no race at all. The core
/// recomputes a zero token from current forwarding for a peer-synced row and
/// stamps the live incarnation, which differs from the capture's raw 0. That
/// is the same incarnation the resolve used, so it must not read as a
/// divergence: every takeover materialize of a leak-riding flow would drop
/// its first packet if it did.
#[test]
fn zero_leak_stamp_derived_from_the_live_leak_is_equal_19153() {
    let got = materialize_leak_capture_19153(None);
    assert_eq!(
        got.divergence,
        crate::afxdp::session_glue::MaterializeDivergence::None,
        "the zero-to-live derivation must not classify as a divergence"
    );
    assert_eq!(
        got.worker,
        Some((SessionOrigin::SharedPromote, Some(got.live))),
        "the derived stamp is the live incarnation, and the promotion stands"
    );
    assert_eq!(got.shared_origin, Some(SessionOrigin::SharedPromote));
}
