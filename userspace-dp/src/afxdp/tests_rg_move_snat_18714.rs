//! #18714: Regression tests for rapid repeated `RG=all` move SNAT revocations
//! (`loss:fw0 snat_revoked` on `to node1` moves 3 & 5):
//!
//! 1. Local `ReverseFlow` creation (`poll_descriptor/mod.rs`) must propagate
//!    `source_nat_static` onto both the local reverse row and the published
//!    `shared_sessions[R_wire]` row (matching `synthesized_synced_reverse_entry`
//!    and `install_reverse_session_from_forward_match`).
//! 2. `reverse_hit_forward_partner` (`session_glue/promote.rs`) must re-resolve
//!    a standby / non-forwarding forward partner `F` against the live active FIB
//!    before publishing `SharedPromote` to `shared_sessions[F]`, so a reverse
//!    worker without local `F` never observes `SharedPromote` + `egress 0`
//!    (`ClusterTerminalHAInactive` / `DiscardRoute` / `NoRoute`) and revokes
//!    every reply with `StaleSourceNat { canonical_key: None }`.
//! 3. When live FIB is still in the post-activation lag window (both local and
//!    shared `F` still resolve to terminal `egress_ifindex <= 0`),
//!    `reverse_hit_forward_partner` defers promotion (suppressing flow-cache
//!    seeding) instead of flipping `F` to `SharedPromote` with `egress 0`; and
//!    when a forward hit on `W_fwd` observes `SyncedRowIncarnation::SharedLocal`
//!    while `shared_sessions[F]` holds a non-forwarding resolution, it repairs
//!    `shared_sessions[F].decision.resolution` in place under the held permit.
//! 4. Peer-synced rows with `egress_ifindex <= 0` and
//!    `ForwardingDisposition::NoRoute` (produced by `build_synced_session_entry`
//!    when `req.egress_ifindex == 0`) decline SNAT revocation alongside
//!    `DiscardRoute | ClusterTerminalHAInactive`, while still revoking once a
//!    real egress is present and the SNAT rule is withdrawn.

use std::net::IpAddr;
use std::sync::Arc;

use super::poll_descriptor::source_nat_revokes_on_session_hit_for_test;
use super::session_glue::{
    ConntrackFds, SharedSessionRefs, Tick, apply_deferred_synced_promotion,
    maybe_promote_synced_session_with_conntrack,
};
use super::shared_ops::{
    DeferredSyncedPromotion, ShardedSharedSessions, publish_shared_session,
    synthesized_synced_reverse_entry,
};
use super::tests_split_rg_failback_18531::{
    LAN, LAN_HOST, LAN_IFINDEX, SNAT_IP, WAN_HOST, WAN_UNIT_IFINDEX, bindings,
    fw1_owner_forwarding, imported_pair_entry, owner_ha, set_flow,
};
use super::tests_support::{
    build_txn_tcp_syn_frame_v4, txn_meta_v4, txn_run_multi_binding_with_shared_maps,
};
use super::types::{FastMap, SharedSessionOwnerRgIndexes, WorkerCommandQueues};
use super::{
    ForwardingDisposition, ForwardingResolution, SessionFlow, SessionHitVerdict,
    ShardedNeighborMap, SteeringMap,
};
use crate::ip_proto::PROTO_TCP;
use crate::session::{SessionKey, SessionOrigin, SessionTable, reverse_session_key};

fn tcp_forward_key(src_port: u16, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(LAN_HOST),
        dst_ip: IpAddr::V4(WAN_HOST),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

#[test]
fn local_reverse_flow_preserves_source_nat_static_provenance_18714() {
    let mut forwarding = fw1_owner_forwarding();
    forwarding
        .neighbors
        .entry((LAN_IFINDEX, IpAddr::V4(LAN_HOST)))
        .or_insert(super::NeighborEntry {
            mac: [0x10, 0x66, 0x6a, 0xfd, 0x4b, 0x5c],
        });
    forwarding
        .neighbors
        .entry((WAN_UNIT_IFINDEX, IpAddr::V4(WAN_HOST)))
        .or_insert(super::NeighborEntry {
            mac: [0x10, 0x66, 0x6a, 0x8b, 0x91, 0xa4],
        });
    let now_ns = super::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let ha = owner_ha(now_secs);

    let shared_sessions = Arc::new(ShardedSharedSessions::new());
    let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_owner_rg = SharedSessionOwnerRgIndexes::default();

    let mut w_fwd = SessionTable::new();
    w_fwd.set_session_id_namespace(0, 1);
    w_fwd.set_forwarding_revalidation_gen(7, 9);

    let sport = 45_111;
    let dport = 5201;
    let syn_frame = build_txn_tcp_syn_frame_v4(
        LAN_HOST,
        WAN_HOST,
        sport,
        dport,
        crate::tcp_flags::TCP_SYN,
        [0x02, 0xbf, 0x72, 0x16, 0x02, 0x03],
    );
    let mut syn_meta = txn_meta_v4(
        LAN_IFINDEX as u32,
        crate::tcp_flags::TCP_SYN,
        syn_frame.len() as u16,
    );
    set_flow(&mut syn_meta, IpAddr::V4(LAN_HOST), IpAddr::V4(WAN_HOST), sport, dport);

    let mut b = bindings();
    let (_, dbg, _) = txn_run_multi_binding_with_shared_maps(
        &mut b,
        LAN,
        &mut w_fwd,
        &forwarding,
        &ha,
        &syn_frame,
        syn_meta,
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        7,
        9,
    );
    assert_eq!(dbg.session_create, 2, "must install forward + reverse pair");

    let fwd_key = tcp_forward_key(sport, dport);
    let fwd_entry = shared_sessions
        .get_cloned(&fwd_key)
        .expect("published forward session");
    assert_eq!(
        fwd_entry.source_nat_static,
        Some(false),
        "anti-vacuity: forward flow uses dynamic interface SNAT"
    );

    let rev_key = reverse_session_key(&fwd_key, fwd_entry.decision.nat);
    let rev_shared = shared_sessions
        .get_cloned(&rev_key)
        .expect("published local reverse companion");
    assert_eq!(
        rev_shared.source_nat_static,
        Some(false),
        "#18714: published local ReverseFlow must preserve forward source_nat_static provenance"
    );
    let rev_local = w_fwd
        .synced_entry_for(&rev_key)
        .expect("local reverse companion in worker table");
    assert_eq!(
        rev_local.source_nat_static,
        Some(false),
        "#18714: local ReverseFlow table entry must preserve forward source_nat_static provenance"
    );
}

#[test]
fn reverse_hit_promote_re_resolves_standby_forward_partner_18714() {
    let mut forwarding = fw1_owner_forwarding();
    forwarding
        .neighbors
        .entry((LAN_IFINDEX, IpAddr::V4(LAN_HOST)))
        .or_insert(super::NeighborEntry {
            mac: [0x10, 0x66, 0x6a, 0xfd, 0x4b, 0x5c],
        });
    forwarding
        .neighbors
        .entry((WAN_UNIT_IFINDEX, IpAddr::V4(WAN_HOST)))
        .or_insert(super::NeighborEntry {
            mac: [0x10, 0x66, 0x6a, 0x8b, 0x91, 0xa4],
        });
    let now_ns = super::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let ha = owner_ha(now_secs);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());

    let shared_sessions = Arc::new(ShardedSharedSessions::new());
    let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_owner_rg = SharedSessionOwnerRgIndexes::default();

    let fwd_key = tcp_forward_key(45_222, 5201);
    let mut fwd_shared = imported_pair_entry(&forwarding, fwd_key.clone(), IpAddr::V4(SNAT_IP));
    fwd_shared.origin = SessionOrigin::SyncImport;
    fwd_shared.session_id = (2u64 << 48) | 18_714;
    fwd_shared.source_nat_static = Some(false);
    fwd_shared.metadata.owner_rg_id = 1;
    // Standby-FIB resolution stored before RG1 converged on fw0 (e.g. from
    // standby `UpsertSynced` while connected prefix was peer-owned).
    let standby_terminal = ForwardingResolution {
        disposition: ForwardingDisposition::ClusterTerminalHAInactive,
        local_ifindex: 0,
        egress_ifindex: 0,
        tx_ifindex: 0,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: WAN_UNIT_IFINDEX,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    fwd_shared.decision.resolution = standby_terminal;

    let rev_shared = synthesized_synced_reverse_entry(
        &forwarding,
        &ha,
        &dynamic_neighbors,
        &fwd_shared,
        now_secs,
    )
    .expect("synthesized reverse companion");
    let rev_key = rev_shared.key.clone();

    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &fwd_shared,
    );
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &rev_shared,
    );

    // Worker W1 holds local standby-terminal F and active-resolved R_wire.
    let mut w1 = SessionTable::new();
    w1.set_session_id_namespace(0, 1);
    w1.set_forwarding_revalidation_gen(7, 10);
    assert!(w1.upsert_synced_with_origin(fwd_shared.clone().into_session_install(now_ns), false));
    assert!(w1.upsert_synced_with_origin(rev_shared.clone().into_session_install(now_ns), false));

    let peer_cmds: Vec<Arc<super::WorkerCommandQueue>> = Vec::new();
    let cmds_by_id = WorkerCommandQueues::new(std::collections::BTreeMap::new());
    let shared_refs = SharedSessionRefs {
        sessions: &shared_sessions,
        nat_sessions: &shared_nat,
        forward_wire_sessions: &shared_wire,
        owner_rg_indexes: &shared_owner_rg,
        peer_worker_commands: &peer_cmds,
        worker_commands_by_id: &cmds_by_id,
        conntrack: ConntrackFds { v4: -1, v6: -1 },
        tick: Tick::from_ns(now_ns),
    };

    let promotion = DeferredSyncedPromotion {
        key: rev_key.clone(),
        decision: rev_shared.decision,
        metadata: rev_shared.metadata.clone(),
        origin: SessionOrigin::SyncImport,
        fabric_ingress: false,
        protocol: PROTO_TCP,
        tcp_flags: crate::tcp_flags::TCP_ACK,
        now_ns,
        ack: None,
    };
    let (_, suppresses_seed) = apply_deferred_synced_promotion(
        &mut w1,
        SteeringMap::unshared_for_test(-1),
        shared_refs,
        &forwarding,
        &ha,
        1,
        promotion,
    );
    assert!(
        !suppresses_seed,
        "when live FIB has converged, reverse-hit promotion must succeed immediately"
    );

    let promoted_fwd = shared_sessions
        .get_cloned(&fwd_key)
        .expect("promoted forward in shared_sessions");
    assert_eq!(promoted_fwd.origin, SessionOrigin::SharedPromote);
    assert_eq!(
        promoted_fwd.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "#18714: reverse_hit_forward_partner must re-resolve standby ClusterTerminalHAInactive before publishing SharedPromote"
    );
    assert_eq!(
        promoted_fwd.decision.resolution.egress_ifindex, WAN_UNIT_IFINDEX,
        "#18714: promoted shared forward must carry the live WAN egress, not 0"
    );

    // Sibling reverse worker W2 (no local F) now validates a reply against
    // `shared_sessions[F]` — must NOT StaleSourceNat!
    let mut w2 = SessionTable::new();
    w2.set_session_id_namespace(0, 2);
    w2.set_forwarding_revalidation_gen(7, 10);
    assert!(w2.upsert_synced_with_origin(rev_shared.clone().into_session_install(now_ns), false));
    let rev_flow = SessionFlow {
        src_ip: rev_key.src_ip,
        dst_ip: rev_key.dst_ip,
        forward_key: rev_key.clone(),
    };
    let revoked = source_nat_revokes_on_session_hit_for_test(
        &forwarding,
        &mut w2,
        &rev_key,
        &rev_shared.metadata,
        WAN_UNIT_IFINDEX as u32,
        80,
        rev_shared.decision,
        &rev_flow,
        SessionOrigin::SyncImport,
        Some(false),
        None,
        now_ns,
        None,
        false,
        Some((&ha, now_secs)),
        Some(&shared_sessions),
    );
    assert!(
        !revoked,
        "#18714: sibling reverse worker must not StaleSourceNat after reverse-hit promotion"
    );
}

#[test]
fn reverse_hit_promote_defers_when_fib_still_terminal_and_shared_local_heals_18714() {
    let mut forwarding_converged = fw1_owner_forwarding();
    forwarding_converged
        .neighbors
        .entry((LAN_IFINDEX, IpAddr::V4(LAN_HOST)))
        .or_insert(super::NeighborEntry {
            mac: [0x10, 0x66, 0x6a, 0xfd, 0x4b, 0x5c],
        });
    forwarding_converged
        .neighbors
        .entry((WAN_UNIT_IFINDEX, IpAddr::V4(WAN_HOST)))
        .or_insert(super::NeighborEntry {
            mac: [0x10, 0x66, 0x6a, 0x8b, 0x91, 0xa4],
        });

    // Lagging FIB during post-activation window: WAN destination still resolves
    // to ClusterTerminalHAInactive (egress 0) because connected prefix is not
    // yet installed locally.
    let mut forwarding_lagging = forwarding_converged.clone();
    forwarding_lagging.connected_v4.retain(|r| r.ifindex != WAN_UNIT_IFINDEX);
    forwarding_lagging.routes_v4.clear();

    let now_ns = super::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let ha = owner_ha(now_secs);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());

    let shared_sessions = Arc::new(ShardedSharedSessions::new());
    let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_owner_rg = SharedSessionOwnerRgIndexes::default();

    let fwd_key = tcp_forward_key(45_333, 5201);
    let mut fwd_shared =
        imported_pair_entry(&forwarding_converged, fwd_key.clone(), IpAddr::V4(SNAT_IP));
    fwd_shared.origin = SessionOrigin::SyncImport;
    fwd_shared.session_id = (2u64 << 48) | 18_715;
    fwd_shared.source_nat_static = Some(false);
    fwd_shared.metadata.owner_rg_id = 1;
    fwd_shared.decision.resolution = ForwardingResolution {
        disposition: ForwardingDisposition::ClusterTerminalHAInactive,
        local_ifindex: 0,
        egress_ifindex: 0,
        tx_ifindex: 0,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: WAN_UNIT_IFINDEX,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };

    let rev_shared = synthesized_synced_reverse_entry(
        &forwarding_converged,
        &ha,
        &dynamic_neighbors,
        &fwd_shared,
        now_secs,
    )
    .expect("synthesized reverse companion");
    let rev_key = rev_shared.key.clone();

    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &fwd_shared,
    );
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &rev_shared,
    );

    let mut w1 = SessionTable::new();
    w1.set_session_id_namespace(0, 1);
    w1.set_forwarding_revalidation_gen(7, 10);
    assert!(w1.upsert_synced_with_origin(fwd_shared.clone().into_session_install(now_ns), false));
    assert!(w1.upsert_synced_with_origin(rev_shared.clone().into_session_install(now_ns), false));

    let peer_cmds: Vec<Arc<super::WorkerCommandQueue>> = Vec::new();
    let cmds_by_id = WorkerCommandQueues::new(std::collections::BTreeMap::new());
    let shared_refs = SharedSessionRefs {
        sessions: &shared_sessions,
        nat_sessions: &shared_nat,
        forward_wire_sessions: &shared_wire,
        owner_rg_indexes: &shared_owner_rg,
        peer_worker_commands: &peer_cmds,
        worker_commands_by_id: &cmds_by_id,
        conntrack: ConntrackFds { v4: -1, v6: -1 },
        tick: Tick::from_ns(now_ns),
    };

    // Part A: while FIB still lags (terminal egress 0), reverse-hit promotion
    // MUST defer rather than publishing SharedPromote + egress 0.
    let promotion = DeferredSyncedPromotion {
        key: rev_key.clone(),
        decision: rev_shared.decision,
        metadata: rev_shared.metadata.clone(),
        origin: SessionOrigin::SyncImport,
        fabric_ingress: false,
        protocol: PROTO_TCP,
        tcp_flags: crate::tcp_flags::TCP_ACK,
        now_ns,
        ack: None,
    };
    let (_, suppresses_seed) = apply_deferred_synced_promotion(
        &mut w1,
        SteeringMap::unshared_for_test(-1),
        shared_refs,
        &forwarding_lagging,
        &ha,
        1,
        promotion,
    );
    assert!(
        suppresses_seed,
        "#18714: reverse-hit promotion must defer (suppress flow-cache seed) while F is still terminal egress 0"
    );
    let still_synced = shared_sessions
        .get_cloned(&fwd_key)
        .expect("forward remains in shared_sessions");
    assert_eq!(
        still_synced.origin,
        SessionOrigin::SyncImport,
        "#18714: deferred reverse-hit promotion must keep shared F SyncImport while FIB lags"
    );

    // Part B: SharedLocal healing — if shared F is already SharedPromote with a
    // stale non-forwarding resolution, a forward hit on W2 with a fresh live
    // ForwardCandidate heals `shared_sessions[F].decision.resolution` in place.
    let mut poisoned_shared_fwd = fwd_shared.clone();
    poisoned_shared_fwd.origin = SessionOrigin::SharedPromote;
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &poisoned_shared_fwd,
    );

    let mut w2 = SessionTable::new();
    w2.set_session_id_namespace(0, 2);
    w2.set_forwarding_revalidation_gen(7, 10);
    assert!(w2.upsert_synced_with_origin(fwd_shared.clone().into_session_install(now_ns), false));

    let live_fwd_decision = imported_pair_entry(
        &forwarding_converged,
        fwd_key.clone(),
        IpAddr::V4(SNAT_IP),
    )
    .decision;
    assert_eq!(
        live_fwd_decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(live_fwd_decision.resolution.egress_ifindex, WAN_UNIT_IFINDEX);

    let mut resolved = super::shared_ops::ResolvedFlowSessionDecision {
        key: fwd_key.clone(),
        session_id: fwd_shared.session_id,
        timeout_secs: 300,
        decision: live_fwd_decision,
        source_nat_static: Some(false),
        metadata: fwd_shared.metadata.clone(),
        origin: SessionOrigin::SyncImport,
        source_nat_validation_key: None,
        created: false,
        install_failed: false,
        authority_deferred: false,
        deferred_forwarding_revalidation: None,
        deferred_synced_promotion: Some(DeferredSyncedPromotion {
            key: fwd_key.clone(),
            decision: live_fwd_decision,
            metadata: fwd_shared.metadata.clone(),
            origin: SessionOrigin::SyncImport,
            fabric_ingress: false,
            protocol: PROTO_TCP,
            tcp_flags: crate::tcp_flags::TCP_ACK,
            now_ns,
            ack: None,
        }),
        promotion_deferred: false,
        materialize_divergence: super::session_glue::MaterializeDivergence::None,
        deferred_shared_materialization: None,
        deferred_synced_purge: None,
        fabric_adopted: false,
        demotion_window_stored_pair_only: false,
    };
    let mut evicted = Vec::new();
    maybe_promote_synced_session_with_conntrack(
        &mut w2,
        SteeringMap::unshared_for_test(-1),
        shared_refs,
        &forwarding_converged,
        &ha,
        crate::tcp_flags::TCP_ACK,
        2,
        SessionHitVerdict::Owner,
        &mut resolved,
        &mut evicted,
    );
    let healed = shared_sessions
        .get_cloned(&fwd_key)
        .expect("healed shared forward");
    assert_eq!(
        healed.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate,
        "#18714: SharedLocal forward hit must heal stale non-forwarding resolution on shared_sessions[F]"
    );
    assert_eq!(healed.decision.resolution.egress_ifindex, WAN_UNIT_IFINDEX);
}

#[test]
fn peer_synced_no_route_egress_zero_declines_snat_revocation_18714() {
    let forwarding = fw1_owner_forwarding();
    let now_ns = super::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let ha = owner_ha(now_secs);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());

    let shared_sessions = Arc::new(ShardedSharedSessions::new());
    let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_owner_rg = SharedSessionOwnerRgIndexes::default();

    let fwd_key = tcp_forward_key(45_444, 5201);
    let mut fwd_no_route = imported_pair_entry(&forwarding, fwd_key.clone(), IpAddr::V4(SNAT_IP));
    fwd_no_route.origin = SessionOrigin::SyncImport;
    fwd_no_route.session_id = (2u64 << 48) | 18_716;
    fwd_no_route.source_nat_static = Some(false);
    // Exact shape produced by `build_synced_session_entry` when `req.egress_ifindex == 0`.
    fwd_no_route.decision.resolution = ForwardingResolution {
        disposition: ForwardingDisposition::NoRoute,
        local_ifindex: 0,
        egress_ifindex: 0,
        tx_ifindex: 0,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    // Zero packet counters so the #16217 established-traffic arm cannot mask this.
    fwd_no_route.fwd_packets = 0;
    fwd_no_route.rev_packets = 0;
    fwd_no_route.last_served_ns = 0;

    let rev_shared = synthesized_synced_reverse_entry(
        &forwarding,
        &ha,
        &dynamic_neighbors,
        &fwd_no_route,
        now_secs,
    )
    .expect("synthesized reverse companion");
    let rev_key = rev_shared.key.clone();

    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &fwd_no_route,
    );
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &rev_shared,
    );

    let mut w_rev = SessionTable::new();
    w_rev.set_session_id_namespace(0, 3);
    w_rev.set_forwarding_revalidation_gen(7, 10);
    assert!(w_rev.upsert_synced_with_origin(rev_shared.clone().into_session_install(now_ns), false));

    let rev_flow = SessionFlow {
        src_ip: rev_key.src_ip,
        dst_ip: rev_key.dst_ip,
        forward_key: rev_key.clone(),
    };
    let revoked_no_route = source_nat_revokes_on_session_hit_for_test(
        &forwarding,
        &mut w_rev,
        &rev_key,
        &rev_shared.metadata,
        WAN_UNIT_IFINDEX as u32,
        80,
        rev_shared.decision,
        &rev_flow,
        SessionOrigin::SyncImport,
        Some(false),
        None,
        now_ns,
        None,
        false,
        Some((&ha, now_secs)),
        Some(&shared_sessions),
    );
    assert!(
        !revoked_no_route,
        "#18714: peer-synced forward with NoRoute + egress 0 must decline SNAT revocation until locally resolved"
    );

    // Negative control: once the row has a real egress and the dynamic SNAT
    // rule is withdrawn, it MUST still revoke!
    let mut forwarding_withdrawn = forwarding.clone();
    forwarding_withdrawn.source_nat_rules.clear();
    let mut fwd_real_egress = imported_pair_entry(&forwarding, fwd_key, IpAddr::V4(SNAT_IP));
    fwd_real_egress.origin = SessionOrigin::SyncImport;
    fwd_real_egress.session_id = fwd_no_route.session_id;
    fwd_real_egress.source_nat_static = Some(false);
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &fwd_real_egress,
    );
    let revoked_withdrawn = source_nat_revokes_on_session_hit_for_test(
        &forwarding_withdrawn,
        &mut w_rev,
        &rev_key,
        &rev_shared.metadata,
        WAN_UNIT_IFINDEX as u32,
        80,
        rev_shared.decision,
        &rev_flow,
        SessionOrigin::SyncImport,
        Some(false),
        None,
        now_ns,
        None,
        false,
        Some((&ha, now_secs)),
        Some(&shared_sessions),
    );
    assert!(
        revoked_withdrawn,
        "negative control: withdrawn SNAT rule with real egress MUST still revoke"
    );
}

#[test]
fn reverse_hit_promote_preserves_shared_forwarding_resolution_when_live_fib_lags_18714() {
    // Seat 3 Finding #3: exercise the `shared_forwarding` fallback branch in
    // `reverse_hit_forward_partner` — local F still carries standby
    // `ClusterTerminalHAInactive (egress 0)` and live FIB has not converged
    // yet, while `shared_sessions[F]` already carries the same incarnation with
    // a valid live forwarding egress (matching owner RG & egress zone).
    let forwarding_converged = fw1_owner_forwarding();
    let mut forwarding_lagging = forwarding_converged.clone();
    forwarding_lagging
        .connected_v4
        .retain(|r| r.ifindex != WAN_UNIT_IFINDEX);
    forwarding_lagging.routes_v4.clear();
    assert_eq!(
        super::forwarding::lookup_forwarding_resolution_inner_ecmp(
            &forwarding_lagging,
            None,
            IpAddr::V4(WAN_HOST),
            None,
            None,
        )
        .resolution
        .egress_ifindex,
        0,
        "#18714 anti-vacuity: lagging FIB must resolve WAN_HOST to egress 0 so shared_forwarding fallback is exercised"
    );

    let now_ns = super::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let ha = owner_ha(now_secs);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());

    let shared_sessions = Arc::new(ShardedSharedSessions::new());
    let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_owner_rg = SharedSessionOwnerRgIndexes::default();

    let fwd_key = tcp_forward_key(45_555, 5201);
    let mut fwd_shared_good =
        imported_pair_entry(&forwarding_converged, fwd_key.clone(), IpAddr::V4(SNAT_IP));
    fwd_shared_good.origin = SessionOrigin::SyncImport;
    fwd_shared_good.session_id = (2u64 << 48) | 18_717;
    fwd_shared_good.source_nat_static = Some(false);
    assert_eq!(
        fwd_shared_good.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        fwd_shared_good.decision.resolution.egress_ifindex,
        WAN_UNIT_IFINDEX
    );

    let mut fwd_local_stale = fwd_shared_good.clone();
    fwd_local_stale.decision.resolution = ForwardingResolution {
        disposition: ForwardingDisposition::ClusterTerminalHAInactive,
        local_ifindex: 0,
        egress_ifindex: 0,
        tx_ifindex: 0,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: WAN_UNIT_IFINDEX,
        route_mtu: 1500,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };

    let rev_shared = synthesized_synced_reverse_entry(
        &forwarding_converged,
        &ha,
        &dynamic_neighbors,
        &fwd_shared_good,
        now_secs,
    )
    .expect("synthesized reverse companion");
    let rev_key = rev_shared.key.clone();

    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &fwd_shared_good,
    );
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &rev_shared,
    );

    let mut w1 = SessionTable::new();
    w1.set_session_id_namespace(0, 1);
    w1.set_forwarding_revalidation_gen(7, 10);
    assert!(w1.upsert_synced_with_origin(fwd_local_stale.into_session_install(now_ns), false));
    assert!(w1.upsert_synced_with_origin(rev_shared.clone().into_session_install(now_ns), false));

    let peer_cmds: Vec<Arc<super::WorkerCommandQueue>> = Vec::new();
    let cmds_by_id = WorkerCommandQueues::new(std::collections::BTreeMap::new());
    let shared_refs = SharedSessionRefs {
        sessions: &shared_sessions,
        nat_sessions: &shared_nat,
        forward_wire_sessions: &shared_wire,
        owner_rg_indexes: &shared_owner_rg,
        peer_worker_commands: &peer_cmds,
        worker_commands_by_id: &cmds_by_id,
        conntrack: ConntrackFds { v4: -1, v6: -1 },
        tick: Tick::from_ns(now_ns),
    };

    let promotion = DeferredSyncedPromotion {
        key: rev_key,
        decision: rev_shared.decision,
        metadata: rev_shared.metadata.clone(),
        origin: SessionOrigin::SyncImport,
        fabric_ingress: false,
        protocol: PROTO_TCP,
        tcp_flags: crate::tcp_flags::TCP_ACK,
        now_ns,
        ack: None,
    };
    let (_, suppresses_seed) = apply_deferred_synced_promotion(
        &mut w1,
        SteeringMap::unshared_for_test(-1),
        shared_refs,
        &forwarding_lagging,
        &ha,
        1,
        promotion,
    );
    assert!(
        !suppresses_seed,
        "#18714: reverse-hit promotion must succeed using shared_sessions[F]'s valid forwarding egress when live FIB lags"
    );
    let promoted = shared_sessions
        .get_cloned(&fwd_key)
        .expect("promoted shared forward");
    assert_eq!(promoted.origin, SessionOrigin::SharedPromote);
    assert_eq!(
        promoted.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        promoted.decision.resolution.egress_ifindex, WAN_UNIT_IFINDEX,
        "#18714: shared_forwarding fallback must preserve WAN_UNIT_IFINDEX instead of publishing egress 0"
    );
}

#[test]
fn shared_local_healing_does_not_overwrite_peer_owned_fabric_redirect_18714() {
    // Seat 1 Major #1: in a split-RG topology where F's owner RG is peer-owned
    // (inactive locally), `SharedLocal` healing MUST NOT overwrite a legitimate
    // `FabricRedirect` resolution on `shared_sessions[F]` with a local egress.
    let forwarding = fw1_owner_forwarding();
    let now_ns = super::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    // RG 1 (WAN / F's owner RG) is INACTIVE on this node (peer-owned).
    let mut ha = owner_ha(now_secs);
    ha.get_mut(&1).expect("rg 1").active = false;

    let shared_sessions = Arc::new(ShardedSharedSessions::new());
    let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_wire = Arc::new(std::sync::Mutex::new(FastMap::default()));
    let shared_owner_rg = SharedSessionOwnerRgIndexes::default();

    let fwd_key = tcp_forward_key(45_666, 5201);
    let live_fwd = imported_pair_entry(&forwarding, fwd_key.clone(), IpAddr::V4(SNAT_IP));
    assert_eq!(live_fwd.metadata.owner_rg_id, 1);

    let mut shared_fabric = live_fwd.clone();
    shared_fabric.origin = SessionOrigin::SharedPromote;
    shared_fabric.session_id = (2u64 << 48) | 18_718;
    shared_fabric.decision.resolution = ForwardingResolution {
        disposition: ForwardingDisposition::FabricRedirect,
        local_ifindex: 0,
        egress_ifindex: 4,
        tx_ifindex: 4,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: WAN_UNIT_IFINDEX,
        route_mtu: 1500,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    publish_shared_session(
        &shared_sessions,
        &shared_nat,
        &shared_wire,
        &shared_owner_rg,
        &shared_fabric,
    );

    let mut local_synced = shared_fabric.clone();
    local_synced.origin = SessionOrigin::SyncImport;
    let mut w2 = SessionTable::new();
    w2.set_session_id_namespace(0, 2);
    w2.set_forwarding_revalidation_gen(7, 10);
    assert!(w2.upsert_synced_with_origin(local_synced.clone().into_session_install(now_ns), false));

    let peer_cmds: Vec<Arc<super::WorkerCommandQueue>> = Vec::new();
    let cmds_by_id = WorkerCommandQueues::new(std::collections::BTreeMap::new());
    let shared_refs = SharedSessionRefs {
        sessions: &shared_sessions,
        nat_sessions: &shared_nat,
        forward_wire_sessions: &shared_wire,
        owner_rg_indexes: &shared_owner_rg,
        peer_worker_commands: &peer_cmds,
        worker_commands_by_id: &cmds_by_id,
        conntrack: ConntrackFds { v4: -1, v6: -1 },
        tick: Tick::from_ns(now_ns),
    };

    let mut resolved = super::shared_ops::ResolvedFlowSessionDecision {
        key: fwd_key.clone(),
        session_id: shared_fabric.session_id,
        timeout_secs: 300,
        decision: live_fwd.decision,
        source_nat_static: Some(false),
        metadata: local_synced.metadata.clone(),
        origin: SessionOrigin::SyncImport,
        source_nat_validation_key: None,
        created: false,
        install_failed: false,
        authority_deferred: false,
        deferred_forwarding_revalidation: None,
        deferred_synced_promotion: Some(DeferredSyncedPromotion {
            key: fwd_key.clone(),
            decision: live_fwd.decision,
            metadata: local_synced.metadata.clone(),
            origin: SessionOrigin::SyncImport,
            fabric_ingress: false,
            protocol: PROTO_TCP,
            tcp_flags: crate::tcp_flags::TCP_ACK,
            now_ns,
            ack: None,
        }),
        promotion_deferred: false,
        materialize_divergence: super::session_glue::MaterializeDivergence::None,
        deferred_shared_materialization: None,
        deferred_synced_purge: None,
        fabric_adopted: false,
        demotion_window_stored_pair_only: false,
    };
    let mut evicted = Vec::new();
    maybe_promote_synced_session_with_conntrack(
        &mut w2,
        SteeringMap::unshared_for_test(-1),
        shared_refs,
        &forwarding,
        &ha,
        crate::tcp_flags::TCP_ACK,
        2,
        SessionHitVerdict::Owner,
        &mut resolved,
        &mut evicted,
    );

    let after = shared_sessions
        .get_cloned(&fwd_key)
        .expect("shared forward remains");
    assert_eq!(
        after.decision.resolution.disposition,
        ForwardingDisposition::FabricRedirect,
        "#18714: SharedLocal healing must NEVER overwrite a peer-owned split-RG FabricRedirect"
    );
    assert_eq!(after.decision.resolution.egress_ifindex, 4);
}

#[test]
fn peer_synced_no_route_egress_zero_negative_controls_still_revoke_18714() {
    // Seat 1 Major #3: peer-synced `NoRoute` + `egress_ifindex <= 0` decline is
    // strictly scoped to plain dynamic SNAT (`stored_static == Some(false)`, no
    // DNAT/NAT64/NPTv6, non-empty `source_nat_rules`, and not a forward hit
    // carrying a live forwarding egress). Every negative control below MUST
    // still revoke.
    let forwarding = fw1_owner_forwarding();
    let now_ns = super::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let ha = owner_ha(now_secs);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());

    let no_route_res = ForwardingResolution {
        disposition: ForwardingDisposition::NoRoute,
        local_ifindex: 0,
        egress_ifindex: 0,
        tx_ifindex: 0,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };

    // Helper to build a fresh NoRoute + egress 0 synced forward + reverse pair.
    let make_pair = |fwd_port: u16,
                     session_id: u64,
                     source_nat_static: Option<bool>,
                     mutate_fwd: &dyn Fn(&mut crate::afxdp::SyncedSessionEntry)| {
        let shared_sessions = Arc::new(ShardedSharedSessions::new());
        let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
        let shared_wire = Arc::new(std::sync::Mutex::new(FastMap::default()));
        let shared_owner_rg = SharedSessionOwnerRgIndexes::default();

        let fwd_key = tcp_forward_key(fwd_port, 5201);
        let mut fwd = imported_pair_entry(&forwarding, fwd_key.clone(), IpAddr::V4(SNAT_IP));
        fwd.origin = SessionOrigin::SyncImport;
        fwd.session_id = session_id;
        fwd.source_nat_static = source_nat_static;
        fwd.decision.resolution = no_route_res;
        fwd.fwd_packets = 0;
        fwd.rev_packets = 0;
        fwd.last_served_ns = 0;
        mutate_fwd(&mut fwd);

        let rev = synthesized_synced_reverse_entry(
            &forwarding,
            &ha,
            &dynamic_neighbors,
            &fwd,
            now_secs,
        )
        .expect("synthesized reverse companion");

        publish_shared_session(
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            &fwd,
        );
        publish_shared_session(
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            &rev,
        );
        (shared_sessions, fwd, rev)
    };

    // Control 1: `source_nat_rules.is_empty()` MUST still revoke even on NoRoute + egress 0.
    {
        let mut fwd_empty_rules = forwarding.clone();
        fwd_empty_rules.source_nat_rules.clear();
        let (shared_sessions, _fwd, rev) = make_pair(45_701, (2u64 << 48) | 18_719, Some(false), &|_| {});
        let mut w_rev = SessionTable::new();
        w_rev.set_session_id_namespace(0, 3);
        w_rev.set_forwarding_revalidation_gen(7, 10);
        assert!(w_rev.upsert_synced_with_origin(rev.clone().into_session_install(now_ns), false));
        let rev_flow = SessionFlow {
            src_ip: rev.key.src_ip,
            dst_ip: rev.key.dst_ip,
            forward_key: rev.key.clone(),
        };
        assert!(
            source_nat_revokes_on_session_hit_for_test(
                &fwd_empty_rules,
                &mut w_rev,
                &rev.key,
                &rev.metadata,
                WAN_UNIT_IFINDEX as u32,
                80,
                rev.decision,
                &rev_flow,
                SessionOrigin::SyncImport,
                Some(false),
                None,
                now_ns,
                None,
                false,
                Some((&ha, now_secs)),
                Some(&shared_sessions),
            ),
            "#18714 control 1: peer-synced NoRoute + egress 0 MUST revoke when source_nat_rules is empty"
        );
    }

    // Control 2: withdrawn DNAT (`rewrite_dst.is_some()`) MUST still revoke on NoRoute + egress 0.
    {
        let (shared_sessions, _fwd, rev) = make_pair(
            45_702,
            (2u64 << 48) | 18_720,
            Some(false),
            &|f| {
                f.decision.nat.rewrite_dst = Some(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 9)));
            },
        );
        let mut w_rev = SessionTable::new();
        w_rev.set_session_id_namespace(0, 3);
        w_rev.set_forwarding_revalidation_gen(7, 10);
        assert!(w_rev.upsert_synced_with_origin(rev.clone().into_session_install(now_ns), false));
        let rev_flow = SessionFlow {
            src_ip: rev.key.src_ip,
            dst_ip: rev.key.dst_ip,
            forward_key: rev.key.clone(),
        };
        assert!(
            source_nat_revokes_on_session_hit_for_test(
                &forwarding,
                &mut w_rev,
                &rev.key,
                &rev.metadata,
                WAN_UNIT_IFINDEX as u32,
                80,
                rev.decision,
                &rev_flow,
                SessionOrigin::SyncImport,
                Some(false),
                None,
                now_ns,
                None,
                false,
                Some((&ha, now_secs)),
                Some(&shared_sessions),
            ),
            "#18714 control 2: peer-synced NoRoute + egress 0 with withdrawn DNAT MUST revoke"
        );
    }

    // Control 2b: withdrawn NAT64 (`nat64 = true` on a real IPv6->IPv4 NAT64
    // session) MUST still revoke on NoRoute + egress 0.
    {
        let shared_sessions = Arc::new(ShardedSharedSessions::new());
        let shared_nat = Arc::new(std::sync::Mutex::new(FastMap::default()));
        let shared_wire = Arc::new(std::sync::Mutex::new(FastMap::default()));
        let shared_owner_rg = SharedSessionOwnerRgIndexes::default();

        let nat64_fwd_key = SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6("2001:db8:61::10".parse().expect("nat64 src v6")),
            dst_ip: IpAddr::V6("64:ff9b::ac10:50c8".parse().expect("nat64 dst v6")),
            src_port: 45_705,
            dst_port: 5201,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let mut nat64_fwd = imported_pair_entry(&forwarding, tcp_forward_key(45_705, 5201), IpAddr::V4(SNAT_IP));
        nat64_fwd.key = nat64_fwd_key.clone();
        nat64_fwd.origin = SessionOrigin::SyncImport;
        nat64_fwd.session_id = (2u64 << 48) | 18_723;
        nat64_fwd.source_nat_static = Some(false);
        nat64_fwd.decision.resolution = no_route_res;
        nat64_fwd.decision.nat.nat64 = true;
        nat64_fwd.decision.nat.rewrite_src = Some(IpAddr::V4(SNAT_IP));
        nat64_fwd.decision.nat.rewrite_dst = Some(IpAddr::V4(WAN_HOST));
        nat64_fwd.metadata.nat_scope_ifindex = Some(LAN_IFINDEX);
        nat64_fwd.fwd_packets = 0;
        nat64_fwd.rev_packets = 0;
        nat64_fwd.last_served_ns = 0;

        let mut nat64_rev = nat64_fwd.clone();
        nat64_rev.key = reverse_session_key(&nat64_fwd_key, nat64_fwd.decision.nat);
        nat64_rev.metadata.is_reverse = true;
        nat64_rev.metadata.nat64_reverse = Some(crate::nat64::Nat64ReverseInfo {
            orig_src_v6: "2001:db8:61::10".parse().expect("orig src v6"),
            orig_dst_v6: "64:ff9b::ac10:50c8".parse().expect("orig dst v6"),
        });

        publish_shared_session(
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            &nat64_fwd,
        );
        publish_shared_session(
            &shared_sessions,
            &shared_nat,
            &shared_wire,
            &shared_owner_rg,
            &nat64_rev,
        );

        let mut w_rev = SessionTable::new();
        w_rev.set_session_id_namespace(0, 3);
        w_rev.set_forwarding_revalidation_gen(7, 10);
        assert!(w_rev.upsert_synced_with_origin(nat64_rev.clone().into_session_install(now_ns), false));
        let rev_flow = SessionFlow {
            src_ip: nat64_rev.key.src_ip,
            dst_ip: nat64_rev.key.dst_ip,
            forward_key: nat64_rev.key.clone(),
        };
        assert!(
            source_nat_revokes_on_session_hit_for_test(
                &forwarding,
                &mut w_rev,
                &nat64_rev.key,
                &nat64_rev.metadata,
                WAN_UNIT_IFINDEX as u32,
                80,
                nat64_rev.decision,
                &rev_flow,
                SessionOrigin::SyncImport,
                Some(false),
                None,
                now_ns,
                None,
                false,
                Some((&ha, now_secs)),
                Some(&shared_sessions),
            ),
            "#18714 control 2b: peer-synced NoRoute + egress 0 with withdrawn NAT64 MUST revoke"
        );
    }

    // Control 2c: withdrawn NPTv6 (`nptv6 = true`) MUST still revoke on NoRoute + egress 0.
    {
        let (shared_sessions, _fwd, rev) = make_pair(
            45_706,
            (2u64 << 48) | 18_724,
            Some(false),
            &|f| {
                f.decision.nat.nptv6 = true;
            },
        );
        let mut w_rev = SessionTable::new();
        w_rev.set_session_id_namespace(0, 3);
        w_rev.set_forwarding_revalidation_gen(7, 10);
        assert!(w_rev.upsert_synced_with_origin(rev.clone().into_session_install(now_ns), false));
        let rev_flow = SessionFlow {
            src_ip: rev.key.src_ip,
            dst_ip: rev.key.dst_ip,
            forward_key: rev.key.clone(),
        };
        assert!(
            source_nat_revokes_on_session_hit_for_test(
                &forwarding,
                &mut w_rev,
                &rev.key,
                &rev.metadata,
                WAN_UNIT_IFINDEX as u32,
                80,
                rev.decision,
                &rev_flow,
                SessionOrigin::SyncImport,
                Some(false),
                None,
                now_ns,
                None,
                false,
                Some((&ha, now_secs)),
                Some(&shared_sessions),
            ),
            "#18714 control 2c: peer-synced NoRoute + egress 0 with withdrawn NPTv6 MUST revoke"
        );
    }

    // Control 3: `stored_static == Some(true)` (withdrawn static SNAT) MUST still revoke.
    {
        let (shared_sessions, _fwd, rev) = make_pair(45_703, (2u64 << 48) | 18_721, Some(true), &|_| {});
        let mut w_rev = SessionTable::new();
        w_rev.set_session_id_namespace(0, 3);
        w_rev.set_forwarding_revalidation_gen(7, 10);
        assert!(w_rev.upsert_synced_with_origin(rev.clone().into_session_install(now_ns), false));
        let rev_flow = SessionFlow {
            src_ip: rev.key.src_ip,
            dst_ip: rev.key.dst_ip,
            forward_key: rev.key.clone(),
        };
        assert!(
            source_nat_revokes_on_session_hit_for_test(
                &forwarding,
                &mut w_rev,
                &rev.key,
                &rev.metadata,
                WAN_UNIT_IFINDEX as u32,
                80,
                rev.decision,
                &rev_flow,
                SessionOrigin::SyncImport,
                Some(true),
                None,
                now_ns,
                None,
                false,
                Some((&ha, now_secs)),
                Some(&shared_sessions),
            ),
            "#18714 control 3: peer-synced NoRoute + egress 0 with withdrawn static SNAT MUST revoke"
        );
    }

    // Control 4: forward hit carrying a live ForwardCandidate egress with a
    // withdrawn SNAT rule (different pool / interface address so non-empty
    // `source_nat_rules` fails validation) MUST NOT decline on stored NoRoute.
    {
        let mut fwd_changed_snat = forwarding.clone();
        for rule in &mut fwd_changed_snat.source_nat_rules {
            rule.from_zone = "other-zone".to_string();
        }
        assert!(!fwd_changed_snat.source_nat_rules.is_empty());

        let (shared_sessions, fwd, _rev) = make_pair(45_704, (2u64 << 48) | 18_722, Some(false), &|_| {});
        let mut w_fwd = SessionTable::new();
        w_fwd.set_session_id_namespace(0, 4);
        w_fwd.set_forwarding_revalidation_gen(7, 10);
        assert!(w_fwd.upsert_synced_with_origin(fwd.clone().into_session_install(now_ns), false));

        let live_fwd_decision =
            imported_pair_entry(&forwarding, fwd.key.clone(), IpAddr::V4(SNAT_IP)).decision;
        let fwd_flow = SessionFlow {
            src_ip: fwd.key.src_ip,
            dst_ip: fwd.key.dst_ip,
            forward_key: fwd.key.clone(),
        };
        assert!(
            source_nat_revokes_on_session_hit_for_test(
                &fwd_changed_snat,
                &mut w_fwd,
                &fwd.key,
                &fwd.metadata,
                LAN_IFINDEX as u32,
                0,
                live_fwd_decision,
                &fwd_flow,
                SessionOrigin::SyncImport,
                Some(false),
                None,
                now_ns,
                None,
                false,
                Some((&ha, now_secs)),
                Some(&shared_sessions),
            ),
            "#18714 control 4: forward hit with live egress + withdrawn SNAT rule MUST revoke even if stored row is NoRoute + egress 0"
        );
    }
}

/// #18714 (split-RG `snat_revoked_sessions_total` follow-up):
/// On `fw0` during split-RG (RG 1 WAN on `fw1`, RG 2 LAN on `fw0`), fabric RX
/// worker `W_fab != W_lan` holds a synthesized canonical reverse entry
/// `R_canonical` (`rewrite_dst_port: None`, `forward_ingress_vlan_id: Some(0)`,
/// and `source_nat_icmp: Some((8, 0))` / `Some((128, 0))` for ICMPv4/ICMPv6).
/// When `fw1` promotes RG 1 and HA-syncs `F` back to `fw0`, HA wire materializes
/// `rewrite_src_port: Some(key.src_port)` and BPF-mirror sweeps may drop
/// `source_nat_icmp: None` onto `shared_sessions[F]` without touching `W_fab`'s
/// `R_canonical`. Subsequent `R_canonical` hits on `W_fab` MUST still resolve
/// `shared_sessions[F]` via semantic canonical NAT matching and decline
/// non-owner RG 1 egress with **0 `snat_revoked`** across IPv4 and IPv6
/// (TCP, UDP, and ICMP/ICMPv6).
#[test]
fn policy_revalidation_split_rg_canonical_reverse_round_trip_snat_v4_v6_18714() {
    use super::tests_split_rg_failback_18531::{FABRIC_IFINDEX, split_ha};
    use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_UDP};
    use crate::nat::NatDecision;
    use std::net::Ipv6Addr;

    let forwarding = fw1_owner_forwarding();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let now_ns = super::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let ha_owner = owner_ha(now_secs);
    let ha_split = split_ha(now_secs);

    let lan_v6: Ipv6Addr = "2001:559:8585:ef00::102".parse().expect("lan v6");
    let wan_v6: Ipv6Addr = "2001:559:8585:80::200".parse().expect("wan v6");
    let snat_v6: Ipv6Addr = "2001:559:8585:80::8".parse().expect("snat v6");

    let cases: [(&str, u8, u8, IpAddr, IpAddr, IpAddr, u16, u16, Option<(u8, u8)>); 6] = [
        (
            "v4-tcp",
            libc::AF_INET as u8,
            PROTO_TCP,
            IpAddr::V4(LAN_HOST),
            IpAddr::V4(WAN_HOST),
            IpAddr::V4(SNAT_IP),
            46_201,
            5201,
            None,
        ),
        (
            "v4-udp",
            libc::AF_INET as u8,
            PROTO_UDP,
            IpAddr::V4(LAN_HOST),
            IpAddr::V4(WAN_HOST),
            IpAddr::V4(SNAT_IP),
            46_202,
            5201,
            None,
        ),
        (
            "v4-icmp",
            libc::AF_INET as u8,
            PROTO_ICMP,
            IpAddr::V4(LAN_HOST),
            IpAddr::V4(WAN_HOST),
            IpAddr::V4(SNAT_IP),
            0x4b11,
            0,
            Some((8, 0)),
        ),
        (
            "v6-tcp",
            libc::AF_INET6 as u8,
            PROTO_TCP,
            IpAddr::V6(lan_v6),
            IpAddr::V6(wan_v6),
            IpAddr::V6(snat_v6),
            46_203,
            5201,
            None,
        ),
        (
            "v6-udp",
            libc::AF_INET6 as u8,
            PROTO_UDP,
            IpAddr::V6(lan_v6),
            IpAddr::V6(wan_v6),
            IpAddr::V6(snat_v6),
            46_204,
            5201,
            None,
        ),
        (
            "v6-icmpv6",
            libc::AF_INET6 as u8,
            PROTO_ICMPV6,
            IpAddr::V6(lan_v6),
            IpAddr::V6(wan_v6),
            IpAddr::V6(snat_v6),
            0x4b12,
            0,
            Some((128, 0)),
        ),
    ];

    for (idx, (label, af, proto, src_ip, dst_ip, snat_ip, sport, dport, icmp_meta)) in
        cases.into_iter().enumerate()
    {
        let shared = Arc::new(ShardedSharedSessions::new());
        let fwd_key = SessionKey {
            addr_family: af,
            protocol: proto,
            src_ip,
            dst_ip,
            src_port: sport,
            dst_port: dport,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let sid = (5u64 << 48) | (18_800 + idx as u64);

        // 1. Original local forward decision on fw0 before round-trip sync:
        //    interface-mode SNAT (`rewrite_src_port: None`, ICMP type/code set).
        let local_fwd_nat = NatDecision {
            rewrite_src: Some(snat_ip),
            rewrite_src_port: None,
            source_nat_icmp: icmp_meta,
            ..NatDecision::default()
        };
        let mut local_fwd = imported_pair_entry(&forwarding, fwd_key.clone(), snat_ip);
        local_fwd.protocol = proto;
        local_fwd.origin = SessionOrigin::ForwardFlow;
        local_fwd.session_id = sid;
        local_fwd.source_nat_static = Some(false);
        local_fwd.decision.nat = local_fwd_nat;
        local_fwd.metadata.owner_rg_id = 1;

        let rev_wire_from_local = synthesized_synced_reverse_entry(
            &forwarding,
            &ha_owner,
            &dynamic_neighbors,
            &local_fwd,
            now_secs,
        )
        .expect("synthesized reverse wire companion");

        // Local R_canonical on W_fab != W_lan synthesized from local_fwd:
        // carries `rewrite_dst_port: None`, `source_nat_icmp: icmp_meta`, and
        // `forward_ingress_vlan_id: Some(0)`.
        let mut rev_canonical_key = crate::session::reverse_canonical_key(&fwd_key, local_fwd_nat);
        rev_canonical_key.routing_domain = 0;
        let rev_canonical_nat = local_fwd_nat.reverse(src_ip, dst_ip, sport, dport);
        assert_eq!(rev_canonical_nat.rewrite_dst_port, None);
        assert_eq!(rev_canonical_nat.source_nat_icmp, icmp_meta);

        let rev_canonical_dec = super::SessionDecision {
            resolution: rev_wire_from_local.decision.resolution,
            nat: rev_canonical_nat,
            install_table_domain: 0,
            install_table_check: 0,
        };
        let mut rev_canonical_meta = rev_wire_from_local.metadata.clone();
        rev_canonical_meta.forward_ingress_vlan_id = Some(0);
        rev_canonical_meta.fabric_ingress = false;
        rev_canonical_meta.nat_scope_ifindex = Some(LAN_IFINDEX);

        // 2. Round-tripped synced forward entry from fw1 overwrites
        //    `shared_sessions[F]` with `rewrite_src_port: Some(sport)` and
        //    BPF-mirror sweep `source_nat_icmp: None`, while W_fab retains its
        //    original `R_canonical`.
        let mut synced_fwd = local_fwd.clone();
        synced_fwd.origin = SessionOrigin::SyncImport;
        synced_fwd.decision.nat.rewrite_src_port = Some(sport);
        synced_fwd.decision.nat.source_nat_icmp = None;
        synced_fwd.metadata.forward_ingress_vlan_id = None;
        let synced_rev_wire = synthesized_synced_reverse_entry(
            &forwarding,
            &ha_owner,
            &dynamic_neighbors,
            &synced_fwd,
            now_secs,
        )
        .expect("synthesized round-trip reverse wire");
        shared.insert(synced_fwd.key.clone(), synced_fwd);
        shared.insert(synced_rev_wire.key.clone(), synced_rev_wire);

        // W_fab holds ONLY R_canonical (no local forward F).
        let mut w_fab = SessionTable::new();
        w_fab.set_session_id_namespace(1, 5);
        w_fab.set_forwarding_revalidation_gen(7, 11);
        assert!(
            w_fab.install_with_protocol_with_origin_and_source_nat_with_session_id(
                rev_canonical_key.clone(),
                rev_canonical_dec,
                rev_canonical_meta.clone(),
                SessionOrigin::ReverseFlow,
                1_000_000,
                proto,
                if proto == PROTO_TCP {
                    crate::tcp_flags::TCP_ACK
                } else {
                    0
                },
                Some(false),
                sid,
            )
        );

        let flow = SessionFlow {
            src_ip: rev_canonical_key.src_ip,
            dst_ip: rev_canonical_key.dst_ip,
            forward_key: rev_canonical_key.clone(),
        };
        let revoc = super::poll_descriptor::source_nat_revocation_for_test(
            &forwarding,
            &mut w_fab,
            &rev_canonical_key,
            &rev_canonical_meta,
            FABRIC_IFINDEX as u32,
            0,
            rev_canonical_dec,
            &flow,
            SessionOrigin::ReverseFlow,
            Some(false),
            2_000_000,
            true,
            Some((&ha_split, now_secs)),
            Some(&shared),
            5,
        );
        assert!(
            revoc.is_none(),
            "#18714 ({label}): split-RG R_canonical hit on W_fab against round-tripped \
             shared_sessions[F] (`None` vs `Some(src_port)`, ICMP sweep `None`) MUST NOT \
             revoke SNAT, got {revoc:?}"
        );
    }
}

/// #18714 fail-closed negative controls for semantic canonical reverse matching:
/// - Actual PAT port change on `F` (`Some(40_001)` when `key.src_port != 40_001`)
///   vs `R_canonical` `rewrite_dst_port: None` MUST STILL fail closed.
/// - Mismatched explicit reverse port (`Some(40_002)` vs `Some(40_001)` / `Some(orig)`)
///   MUST STILL fail closed.
/// - Conflicting `source_nat_icmp` (`Some((8, 0))` vs `Some((13, 0))`) MUST STILL
///   fail closed.
/// - Genuinely withdrawn SNAT rule on the active owner RG MUST STILL revoke with
///   `StaleSourceNat` even when `R_canonical` matches round-tripped `F`.
#[test]
fn policy_revalidation_split_rg_canonical_reverse_fail_closed_controls_18714() {
    use super::tests_split_rg_failback_18531::{FABRIC_IFINDEX, split_ha};
    use crate::ip_proto::PROTO_ICMP;
    use crate::nat::NatDecision;

    let forwarding = fw1_owner_forwarding();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let now_ns = super::monotonic_nanos();
    let now_secs = now_ns / 1_000_000_000;
    let ha_owner = owner_ha(now_secs);
    let ha_split = split_ha(now_secs);

    let run = |fwd_state: &super::ForwardingState,
               ha_eval: &std::collections::BTreeMap<i32, super::HAGroupRuntime>,
               proto: u8,
               sport: u16,
               dport: u16,
               fwd_nat: NatDecision,
               rev_nat: NatDecision| {
        let shared = Arc::new(ShardedSharedSessions::new());
        let fwd_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: proto,
            src_ip: IpAddr::V4(LAN_HOST),
            dst_ip: IpAddr::V4(WAN_HOST),
            src_port: sport,
            dst_port: dport,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let sid = (5u64 << 48) | 18_901;
        let mut fwd = imported_pair_entry(&forwarding, fwd_key.clone(), IpAddr::V4(SNAT_IP));
        fwd.protocol = proto;
        fwd.origin = SessionOrigin::SyncImport;
        fwd.session_id = sid;
        fwd.source_nat_static = Some(false);
        fwd.decision.nat = fwd_nat;
        fwd.metadata.forward_ingress_vlan_id = None;
        fwd.metadata.owner_rg_id = 1;

        let rev_wire = synthesized_synced_reverse_entry(
            &forwarding,
            &ha_owner,
            &dynamic_neighbors,
            &fwd,
            now_secs,
        )
        .expect("synthesized reverse wire");
        shared.insert(fwd.key.clone(), fwd);
        shared.insert(rev_wire.key.clone(), rev_wire.clone());

        let mut rev_canonical_key = crate::session::reverse_canonical_key(&fwd_key, fwd_nat);
        rev_canonical_key.routing_domain = 0;
        let rev_dec = super::SessionDecision {
            resolution: rev_wire.decision.resolution,
            nat: rev_nat,
            install_table_domain: 0,
            install_table_check: 0,
        };
        let mut rev_meta = rev_wire.metadata.clone();
        rev_meta.forward_ingress_vlan_id = Some(0);
        rev_meta.fabric_ingress = false;
        rev_meta.nat_scope_ifindex = Some(LAN_IFINDEX);

        let mut w_fab = SessionTable::new();
        w_fab.set_session_id_namespace(1, 5);
        w_fab.set_forwarding_revalidation_gen(7, 11);
        assert!(
            w_fab.install_with_protocol_with_origin_and_source_nat_with_session_id(
                rev_canonical_key.clone(),
                rev_dec,
                rev_meta.clone(),
                SessionOrigin::ReverseFlow,
                1_000_000,
                proto,
                if proto == PROTO_TCP {
                    crate::tcp_flags::TCP_ACK
                } else {
                    0
                },
                Some(false),
                sid,
            )
        );
        let flow = SessionFlow {
            src_ip: rev_canonical_key.src_ip,
            dst_ip: rev_canonical_key.dst_ip,
            forward_key: rev_canonical_key.clone(),
        };
        super::poll_descriptor::source_nat_revocation_for_test(
            fwd_state,
            &mut w_fab,
            &rev_canonical_key,
            &rev_meta,
            FABRIC_IFINDEX as u32,
            0,
            rev_dec,
            &flow,
            SessionOrigin::ReverseFlow,
            Some(false),
            2_000_000,
            true,
            Some((ha_eval, now_secs)),
            Some(&shared),
            5,
        )
    };

    // Negative 1: actual PAT port change on F (`Some(40_001)` != `sport = 46_301`)
    // against local `R_canonical` with `rewrite_dst_port: None` MUST fail closed.
    let pat_fwd_nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(SNAT_IP)),
        rewrite_src_port: Some(40_001),
        ..NatDecision::default()
    };
    let portless_rev_nat = NatDecision {
        rewrite_dst: Some(IpAddr::V4(LAN_HOST)),
        rewrite_dst_port: None,
        ..NatDecision::default()
    };
    assert!(
        run(&forwarding, &ha_split, PROTO_TCP, 46_301, 5201, pat_fwd_nat, portless_rev_nat)
            .is_some(),
        "#18714 negative 1: PAT forward port Some(40_001) != src_port against R_canonical None MUST fail closed"
    );

    // Negative 2: explicit reverse dst_port mismatch (`Some(40_002)` != `46_301`)
    // against PAT forward (`Some(40_001)`) MUST fail closed.
    let wrong_port_rev_nat = NatDecision {
        rewrite_dst: Some(IpAddr::V4(LAN_HOST)),
        rewrite_dst_port: Some(40_002),
        ..NatDecision::default()
    };
    assert!(
        run(&forwarding, &ha_split, PROTO_TCP, 46_301, 5201, pat_fwd_nat, wrong_port_rev_nat)
            .is_some(),
        "#18714 negative 2: mismatched explicit reverse dst_port Some(40_002) MUST fail closed"
    );

    // Negative 3: conflicting `source_nat_icmp` (`Some((8, 0))` vs `Some((13, 0))`)
    // MUST fail closed.
    let icmp_fwd_nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(SNAT_IP)),
        rewrite_src_port: Some(0x4b22),
        source_nat_icmp: Some((13, 0)),
        ..NatDecision::default()
    };
    let icmp_rev_nat = NatDecision {
        rewrite_dst: Some(IpAddr::V4(LAN_HOST)),
        rewrite_dst_port: None,
        source_nat_icmp: Some((8, 0)),
        ..NatDecision::default()
    };
    assert!(
        run(&forwarding, &ha_split, PROTO_ICMP, 0x4b22, 0, icmp_fwd_nat, icmp_rev_nat).is_some(),
        "#18714 negative 3: conflicting source_nat_icmp Some((8, 0)) vs Some((13, 0)) MUST fail closed"
    );

    // Negative 4: genuinely withdrawn SNAT rule on the active owner RG MUST
    // still revoke (`StaleSourceNat`) even when R_canonical semantically matches
    // round-tripped F. Anti-vacuity: the identical active-owner call passes
    // before `source_nat_rules.clear()`.
    let rt_fwd_nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(SNAT_IP)),
        rewrite_src_port: Some(46_302),
        ..NatDecision::default()
    };
    assert!(
        run(
            &forwarding,
            &ha_owner,
            PROTO_TCP,
            46_302,
            5201,
            rt_fwd_nat,
            portless_rev_nat,
        )
        .is_none(),
        "#18714 anti-vacuity: active-owner round-tripped SNAT must pass before rule withdrawal"
    );
    let mut withdrawn_forwarding = forwarding.clone();
    withdrawn_forwarding.source_nat_rules.clear();
    let revoc = run(
        &withdrawn_forwarding,
        &ha_owner,
        PROTO_TCP,
        46_302,
        5201,
        rt_fwd_nat,
        portless_rev_nat,
    );
    assert!(
        revoc.is_some(),
        "#18714 negative 4: genuinely withdrawn SNAT rule on active owner RG MUST still revoke"
    );
}

/// #18714: direct unit pin on `NatDecision::semantically_eq_forward` and
/// `NatDecision::reverse_canonical_matches`.
#[test]
fn nat_decision_semantic_equivalence_18714() {
    use crate::nat::NatDecision;

    let src = IpAddr::V4(LAN_HOST);
    let dst = IpAddr::V4(WAN_HOST);
    let snat_ip = IpAddr::V4(SNAT_IP);
    let sport = 46_400;
    let dport = 5201;

    let local_iface = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: None,
        source_nat_icmp: Some((8, 0)),
        ..NatDecision::default()
    };
    let synced_round_trip = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: Some(sport),
        source_nat_icmp: None,
        ..NatDecision::default()
    };
    let pat_other = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: Some(40_001),
        source_nat_icmp: None,
        ..NatDecision::default()
    };
    let pat_other_2 = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: Some(40_002),
        source_nat_icmp: None,
        ..NatDecision::default()
    };
    let icmp_conflict = NatDecision {
        rewrite_src: Some(snat_ip),
        rewrite_src_port: Some(sport),
        source_nat_icmp: Some((13, 0)),
        ..NatDecision::default()
    };

    // Forward semantic equivalence
    assert!(local_iface.semantically_eq_forward(synced_round_trip, sport, dport));
    assert!(synced_round_trip.semantically_eq_forward(local_iface, sport, dport));
    assert!(!local_iface.semantically_eq_forward(pat_other, sport, dport));
    assert!(!pat_other.semantically_eq_forward(pat_other_2, sport, dport));
    assert!(!local_iface.semantically_eq_forward(icmp_conflict, sport, dport));
    assert!(!local_iface.semantically_eq_forward(
        NatDecision {
            nat64: true,
            ..synced_round_trip
        },
        sport,
        dport
    ));
    assert!(!local_iface.semantically_eq_forward(
        NatDecision {
            nptv6: true,
            ..synced_round_trip
        },
        sport,
        dport
    ));

    // Symmetric DNAT preserved-port equivalence vs actual DNAT port change
    let local_dnat = NatDecision {
        rewrite_dst: Some(src),
        rewrite_dst_port: None,
        ..NatDecision::default()
    };
    let synced_dnat_same = NatDecision {
        rewrite_dst: Some(src),
        rewrite_dst_port: Some(dport),
        ..NatDecision::default()
    };
    let dnat_port_change = NatDecision {
        rewrite_dst: Some(src),
        rewrite_dst_port: Some(8443),
        ..NatDecision::default()
    };
    assert!(local_dnat.semantically_eq_forward(synced_dnat_same, sport, dport));
    assert!(!local_dnat.semantically_eq_forward(dnat_port_change, sport, dport));

    // Reverse canonical matching (SNAT, DNAT, IP/NAT64/NPTv6, pool-PAT at src_port)
    let local_rev = local_iface.reverse(src, dst, sport, dport);
    assert!(synced_round_trip.reverse_canonical_matches(src, dst, sport, dport, local_rev));
    assert!(!pat_other.reverse_canonical_matches(src, dst, sport, dport, local_rev));
    assert!(!icmp_conflict.reverse_canonical_matches(src, dst, sport, dport, local_rev));
    // #18792 S3-F1: reverse carrying `Some(sport)` (indistinguishable from a PAT reverse)
    // against forward `None` MUST remain rejected.
    let pat_like_rev = NatDecision {
        rewrite_dst: Some(src),
        rewrite_dst_port: Some(sport),
        ..NatDecision::default()
    };
    assert!(!local_iface.reverse_canonical_matches(src, dst, sport, dport, pat_like_rev));
    // Pool-mode PAT that happened to allocate `allocated_port == src_port` matches
    // its own exact PAT reverse (`Some(sport)`) as well as preserved-port `None`.
    assert!(synced_round_trip.reverse_canonical_matches(src, dst, sport, dport, pat_like_rev));
    // Symmetric DNAT reverse canonical matching
    let local_dnat_rev = local_dnat.reverse(src, dst, sport, dport);
    assert!(synced_dnat_same.reverse_canonical_matches(src, dst, sport, dport, local_dnat_rev));
    assert!(!dnat_port_change.reverse_canonical_matches(src, dst, sport, dport, local_dnat_rev));
    let dnat_pat_like_rev = NatDecision {
        rewrite_src: Some(dst),
        rewrite_src_port: Some(dport),
        ..NatDecision::default()
    };
    assert!(!local_dnat.reverse_canonical_matches(src, dst, sport, dport, dnat_pat_like_rev));
    // Exact IP / NAT64 / NPTv6 mismatches fail closed on `reverse_canonical_matches`
    let wrong_rev_dst_ip = NatDecision {
        rewrite_dst: Some(dst),
        ..local_rev
    };
    assert!(!synced_round_trip.reverse_canonical_matches(src, dst, sport, dport, wrong_rev_dst_ip));
    assert!(!synced_round_trip.reverse_canonical_matches(
        src,
        dst,
        sport,
        dport,
        NatDecision {
            nat64: true,
            ..local_rev
        }
    ));
    assert!(!synced_round_trip.reverse_canonical_matches(
        src,
        dst,
        sport,
        dport,
        NatDecision {
            nptv6: true,
            ..local_rev
        }
    ));
}
