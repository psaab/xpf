//! #9752: a PBR `then routing-instance` session keeps its installing table.
//!
//! Formation (filter term -> stamp) is pinned in
//! `frame/tests_parse_forward_pbr.rs::install_table_stamp_matrix_9752`; these
//! cells prove the stamped table is HONORED on every downstream re-resolve and
//! that an unresolvable stamp serves terminal — never default-table leakage.
//!
//! Fixture: `lan` ingress (ifindex 24, unnumbered); `blue` owns ge-0-0-2 (12,
//! 172.16.50.0/24, RG 1); the default table owns ge-0-0-3 (13,
//! 172.16.60.0/24, RG 1). 8.8.8.8 is reachable in BOTH tables via divergent
//! gateways, each with a static reachable neighbor — so a wrong-table lookup
//! still resolves, and the test fails on the wrong EGRESS (13), not on
//! NoRoute. 1.1.1.1 is reachable in the default table ONLY (blue carries just
//! the 8.8.8.8/32 host route), which lets the validation cells distinguish "no
//! X-table candidate" from "no candidate at all".

use super::super::types::{RuntimeView, RuntimeViewChannel, RuntimeViewReader, ValidationState};
use super::*;
use crate::afxdp::worker_queue::{MAX_PENDING_WORKER_COMMANDS, WORKER_COMMAND_QUEUE_DROPS};
use crate::session::{ForwardingGenerationStamp, install_table_identity};
use crate::{
    ConfigSnapshot, InterfaceAddressSnapshot, InterfaceSnapshot, NeighborSnapshot, RouteSnapshot,
    ZoneSnapshot,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;

const BLUE_IFINDEX: i32 = 12;
const DEFAULT_IFINDEX: i32 = 13;
const LAN_IFINDEX: i32 = 24;
const RG1: i32 = 1;
const NOW_NS: u64 = 1_000_000_000;
const NOW_SECS: u64 = 1;

fn blue_stamp() -> (u32, u32) {
    // Keyed by INSTANCE name (the miss path stamps
    // `install_table_identity(routing_instance)`); the registry row preforms
    // `blue.inet.0` / `blue.inet6.0` from it.
    install_table_identity("blue")
}

fn pbr_snapshot() -> ConfigSnapshot {
    let mut snapshot = super::super::test_fixtures::policy_deny_snapshot();
    snapshot.zones = vec![
        ZoneSnapshot {
            name: "lan".to_string(),
            id: 1,
            ..Default::default()
        },
        ZoneSnapshot {
            name: "wan".to_string(),
            id: 2,
            ..Default::default()
        },
        // The inherited `dmz->wan/allow-other` policy references dmz; keep
        // the zone so the snapshot stays coherent (policy is inert here —
        // these cells never drive the miss path).
        ZoneSnapshot {
            name: "dmz".to_string(),
            id: 3,
            ..Default::default()
        },
    ];
    snapshot.interfaces = vec![
        InterfaceSnapshot {
            name: "reth1.0".to_string(),
            zone: "lan".to_string(),
            linux_name: "ge-0-0-1".to_string(),
            ifindex: LAN_IFINDEX,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/2".to_string(),
            zone: "wan".to_string(),
            egress_zone: "wan".to_string(),
            linux_name: "ge-0-0-2".to_string(),
            ifindex: BLUE_IFINDEX,
            routing_instance: "blue".to_string(),
            hardware_addr: "02:bf:72:00:02:0c".to_string(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.50.1/24".to_string(),
                scope: 0,
            ..Default::default()
        }],
            redundancy_group: RG1,
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/3".to_string(),
            zone: "wan".to_string(),
            linux_name: "ge-0-0-3".to_string(),
            egress_zone: "wan".to_string(),
            ifindex: DEFAULT_IFINDEX,
            hardware_addr: "02:bf:72:00:03:0d".to_string(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".to_string(),
                address: "172.16.60.1/24".to_string(),
                scope: 0,
            ..Default::default()
        }],
            redundancy_group: RG1,
            ..Default::default()
        },
    ];
    snapshot.routes = vec![
        RouteSnapshot {
            table: "blue.inet.0".to_string(),
            family: "inet".to_string(),
            destination: "8.8.8.8/32".to_string(),
            next_hops: vec!["172.16.50.254".to_string()],
            mtu: 0,
            ..Default::default()
        },
        RouteSnapshot {
            table: "inet.0".to_string(),
            family: "inet".to_string(),
            destination: "0.0.0.0/0".to_string(),
            next_hops: vec!["172.16.60.254".to_string()],
            mtu: 0,
            ..Default::default()
        },
    ];
    snapshot.neighbors = vec![
        NeighborSnapshot {
            interface: "ge-0-0-2".to_string(),
            ifindex: BLUE_IFINDEX,
            family: "inet".to_string(),
            ip: "172.16.50.254".to_string(),
            mac: "00:aa:bb:cc:dd:01".to_string(),
            state: "reachable".to_string(),
            ..Default::default()
        },
        NeighborSnapshot {
            interface: "ge-0-0-3".to_string(),
            ifindex: DEFAULT_IFINDEX,
            family: "inet".to_string(),
            ip: "172.16.60.254".to_string(),
            mac: "00:aa:bb:cc:dd:02".to_string(),
            state: "reachable".to_string(),
            ..Default::default()
        },
    ];
    snapshot
}

fn pbr_state() -> ForwardingState {
    super::super::forwarding_build::build_forwarding_state(&pbr_snapshot())
}

// The #6592 canary reads each file standalone and cannot see the `#[cfg(test)]`
// on this module's `mod` line, so the construction below needs the redundant
// attribute plus the marker — the same dance as
// `first_policy_purge_rotation_9526_tests.rs`.
#[cfg(test)]
fn publish_pbr_view(
    channel: &RuntimeViewChannel,
    generation: u64,
    forwarding: Arc<ForwardingState>,
) {
    channel.publish(Arc::new(RuntimeView::new(
        // runtime-view-canary: test-local
        ValidationState {
            snapshot_installed: true,
            config_generation: generation,
            fib_generation: generation as u32,
            neighbor_generation: 0,
        },
        forwarding,
    )));
}

fn pbr_key() -> SessionKey {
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

fn pbr_flow() -> SessionFlow {
    let key = pbr_key();
    SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key,
    }
}

fn pbr_metadata() -> SessionMetadata {
    SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
    egress_zone: 2,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
    ingress_vlan_id: 0,
    forward_ingress_vlan_id: None,
    owner_rg_id: RG1,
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

fn unusable_resolution() -> ForwardingResolution {
    ForwardingResolution {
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
    }
}

fn stamped_decision(resolution: ForwardingResolution) -> SessionDecision {
    let (domain, check) = blue_stamp();
    SessionDecision {
        resolution,
        nat: NatDecision::default(),
        install_table_domain: domain,
        install_table_check: check,
    }
}

fn unstamped_decision(resolution: ForwardingResolution) -> SessionDecision {
    SessionDecision {
        resolution,
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn active_ha() -> BTreeMap<i32, HAGroupRuntime> {
    BTreeMap::from([(
        RG1,
        HAGroupRuntime {
            active: true,
            watchdog_timestamp: NOW_SECS,
            lease: HAGroupRuntime::active_lease_until(NOW_SECS, NOW_SECS),
        },
    )])
}

fn inactive_ha() -> BTreeMap<i32, HAGroupRuntime> {
    BTreeMap::from([(
        RG1,
        HAGroupRuntime {
            active: false,
            watchdog_timestamp: 0,
            lease: HAForwardingLease::Inactive,
        },
    )])
}

struct SharedMaps {
    sessions: Arc<crate::afxdp::ShardedSharedSessions>,
    nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    owner_rg_indexes: SharedSessionOwnerRgIndexes,
    peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>>,
}

fn shared_maps() -> SharedMaps {
    SharedMaps {
        sessions: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
        nat_sessions: Arc::new(Mutex::new(FastMap::default())),
        forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
        owner_rg_indexes: SharedSessionOwnerRgIndexes::default(),
        peer_worker_commands: Vec::new(),
    }
}

/// C1: a synced hit re-resolves in the installing table and keeps the stamp.
#[test]
fn synced_hit_reresolves_in_installing_table_keeps_stamp() {
    let forwarding = pbr_state();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        stamped_decision(unusable_resolution()),
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    let shared = shared_maps();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolved = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared.sessions,
            nat_sessions: &shared.nat_sessions,
            forward_wire_sessions: &shared.forward_wire_sessions,
            owner_rg_indexes: &shared.owner_rg_indexes,
            peer_worker_commands: &shared.peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_ns(NOW_NS),
        },
        &forwarding,
        &active_ha(),
        &dynamic_neighbors,
        &pbr_flow(),
        PROTO_TCP,
        0x18,
        LAN_IFINDEX,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("synced session must hit");
    assert_eq!(
        resolved.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved.decision.resolution.egress_ifindex, BLUE_IFINDEX);
    let (domain, check) = blue_stamp();
    assert_eq!(resolved.decision.install_table_domain, domain);
    assert_eq!(resolved.decision.install_table_check, check);
}

/// C8 (control): a zero-stamped session still resolves in the default table.
#[test]
fn unstamped_hit_resolves_in_default_table() {
    let forwarding = pbr_state();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        unstamped_decision(unusable_resolution()),
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    let shared = shared_maps();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let resolved = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared.sessions,
            nat_sessions: &shared.nat_sessions,
            forward_wire_sessions: &shared.forward_wire_sessions,
            owner_rg_indexes: &shared.owner_rg_indexes,
            peer_worker_commands: &shared.peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_ns(NOW_NS),
        },
        &forwarding,
        &active_ha(),
        &dynamic_neighbors,
        &pbr_flow(),
        PROTO_TCP,
        0x18,
        LAN_IFINDEX,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("synced session must hit");
    assert_eq!(
        resolved.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        resolved.decision.resolution.egress_ifindex, DEFAULT_IFINDEX,
        "zero stamp must keep default-table behavior bit-exact"
    );
}

/// C2 (round 4 item 4, chain link R1): the installing table flows
/// producer → transport → import → re-resolution → resend. The request is
/// the GO BUILDER's verified output (the cluster link's installed row
/// through `buildSessionSyncRequestV4`, via the shared
/// `synced_request_9752.json` golden) — no hand-written envelope, no field
/// extraction: every byte this hop consumes was produced by the prior hop.
/// A second import — the SAME golden with the stamp zeroed and the
/// generation bumped (the old-sender shape, derived programmatically) —
/// then proves the resend leg: the stamp is preserved AND the
/// re-resolution stays blue.
#[test]
fn synced_import_reresolves_in_installing_table() {
    use crate::protocol::SessionSyncRequest;
    use crate::server::helpers::build_synced_session_entry;
    use rustc_hash::FxHashMap;

    let forwarding = pbr_state();
    let mut sessions = SessionTable::new();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../pkg/dataplane/userspace/testdata/synced_request_9752.json"
    );
    let req_json: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(path).expect("read the shared request golden"),
    )
    .expect("request golden parses");
    // Pin the chain's load-bearing content at this hop.
    assert_eq!(
        req_json.get("operation").and_then(|v| v.as_str()),
        Some("upsert")
    );
    assert_eq!(
        req_json.get("src_ip").and_then(|v| v.as_str()),
        Some("10.0.61.102")
    );
    assert_eq!(
        req_json.get("dst_ip").and_then(|v| v.as_str()),
        Some("8.8.8.8")
    );
    let (want_domain, want_check) = blue_stamp();
    assert_eq!(
        req_json
            .get("install_table_domain")
            .and_then(|v| v.as_u64()),
        Some(want_domain as u64)
    );
    assert_eq!(
        req_json.get("install_table_check").and_then(|v| v.as_u64()),
        Some(want_check as u64)
    );
    // Round 5 item 2: the builder falls back to the mirror-preserved
    // SessionID when RTFlow is absent, so the incarnation rides the
    // request even for mirror-sourced resends (this also closes #10103).
    // The resend leg below therefore exercises EXPLICIT same-incarnation
    // preservation, not the unknown-id rule.
    assert_eq!(
        req_json.get("session_id").and_then(|v| v.as_u64()),
        Some(77),
        "the request golden must carry the incarnation id"
    );
    let req: SessionSyncRequest = serde_json::from_value(req_json.clone()).expect("request parses");
    let zones = FxHashMap::from_iter([
        ("lan".to_string(), crate::test_zone_ids::TEST_LAN_ZONE_ID),
        ("wan".to_string(), crate::test_zone_ids::TEST_WAN_ZONE_ID),
    ]);
    // Wire 1 is Present(0): `routing_domain_from_wire` maps the request's
    // default-instance encoding back to tenant 0, which is what the
    // coordinator passes here in production.
    let entry = build_synced_session_entry(&req, &zones, 0).expect("import");
    // Producer → import leg pinned: the installer receives the emitted stamp
    // on the PBR tuple.
    assert_eq!(entry.key, pbr_key());
    let (want_domain, want_check) = blue_stamp();
    assert_eq!(entry.decision.install_table_domain, want_domain);
    assert_eq!(entry.decision.install_table_check, want_check);
    super::commands::handle_upsert_synced(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &forwarding,
        &active_ha(),
        &Arc::new(ShardedNeighborMap::new()),
        entry,
        NOW_NS,
        NOW_SECS,
        0,
    );
    let (decision, _, _) = sessions
        .entry_with_origin(&pbr_key())
        .expect("imported session must exist");
    assert_eq!(
        decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(decision.resolution.egress_ifindex, BLUE_IFINDEX);
    assert_eq!(decision.install_table_domain, want_domain);
    assert_eq!(decision.install_table_check, want_check);
    // Resend leg: the SAME golden transformed into the old-sender shape —
    // stamp zeroed, generation bumped (derived programmatically, not
    // hand-written) — through the same import + worker path. The stamp is
    // preserved AND the re-resolution stays in the installing table
    // (resolving with the incoming (0,0) would install a default-table
    // resolution under the preserved stamp).
    let mut resend_json = req_json;
    resend_json["install_table_domain"] = serde_json::Value::from(0);
    resend_json["install_table_check"] = serde_json::Value::from(0);
    resend_json["generation"] = serde_json::Value::from(11);
    let resend_req: SessionSyncRequest =
        serde_json::from_value(resend_json).expect("resend parses");
    let resend = build_synced_session_entry(&resend_req, &zones, 0).expect("re-import");
    assert_eq!(resend.decision.install_table_domain, 0);
    super::commands::handle_upsert_synced(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &forwarding,
        &active_ha(),
        &Arc::new(ShardedNeighborMap::new()),
        resend,
        NOW_NS,
        NOW_SECS,
        0,
    );
    let (decision, _, _) = sessions
        .entry_with_origin(&pbr_key())
        .expect("re-imported session must exist");
    assert_eq!(
        decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(
        decision.resolution.egress_ifindex, BLUE_IFINDEX,
        "a stamp-less resend must not downgrade the resolution to the default table"
    );
    assert_eq!(decision.install_table_domain, want_domain);
    assert_eq!(decision.install_table_check, want_check);
}

/// C3: owner-RG refresh re-resolves in the installing table.
#[test]
fn owner_rg_refresh_reresolves_in_installing_table() {
    let forwarding = pbr_state();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        stamped_decision(unusable_resolution()),
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    // Standby-owned (RG inactive): refresh recomputes in blue, then HA
    // enforcement gates it to HAInactive. The TABLE is proven by the egress
    // (12 = blue); the disposition proves the gate still applies.
    let items = super::commands::collect_refresh_owner_rgs_items(
        &sessions,
        &forwarding,
        &inactive_ha(),
        &Arc::new(ShardedNeighborMap::new()),
        NOW_SECS,
    );
    let (_, decision, _, _, _) = items
        .iter()
        .find(|(item_key, ..)| *item_key == key)
        .expect("refreshed session must be present");
    assert_eq!(
        decision.resolution.disposition,
        ForwardingDisposition::HAInactive
    );
    assert_eq!(decision.resolution.egress_ifindex, BLUE_IFINDEX);
}

/// C4: a real MissingNeighbor seed install reseeds in its installing table.
/// The seed decision comes from the REAL miss-path table lookup (neighbor
/// absent => MissingNeighbor), stamped by the REAL stamp fn, installed under
/// the REAL seed origin; the reseed is a dynamic-neighbor learn followed by
/// the REAL hit path. Nothing hand-stamped except fixture + metadata.
#[test]
fn missing_neighbor_seed_install_and_reseed_stay_in_table() {
    use super::super::forwarding::lookup_forwarding_resolution_in_table_with_dynamic;
    use super::super::types::NeighborEntry;
    // Neighbor-absent blue: route + connected present, no neighbor anywhere.
    let mut snapshot = pbr_snapshot();
    snapshot.neighbors.retain(|n| n.ip != "172.16.50.254");
    let forwarding = super::super::forwarding_build::build_forwarding_state(&snapshot);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let dst = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    // Real miss-path lookup in X with no neighbor => MissingNeighbor seed.
    let miss = lookup_forwarding_resolution_in_table_with_dynamic(
        &forwarding,
        &dynamic_neighbors,
        dst,
        Some("blue.inet.0"),
    )
    .resolution;
    assert_eq!(miss.disposition, ForwardingDisposition::MissingNeighbor);
    // Real stamp fn: a neighbor-miss resolved in X still stamps X.
    let (domain, check) =
        super::super::forwarding::install_table_stamp_for_miss(Some(blue_stamp()), true, miss);
    assert_eq!((domain, check), blue_stamp());
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        SessionDecision {
            resolution: miss,
            nat: NatDecision::default(),
            install_table_domain: domain,
            install_table_check: check,
        },
        pbr_metadata(),
        SessionOrigin::MissingNeighborSeed,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    // Reseed trigger: the gateway neighbor is learned dynamically.
    dynamic_neighbors.insert(
        (BLUE_IFINDEX, IpAddr::V4(Ipv4Addr::new(172, 16, 50, 254))),
        NeighborEntry {
            mac: [0, 0xaa, 0xbb, 0xcc, 0xdd, 0x01],
        },
    );
    // Real hit path over the seed.
    let shared = shared_maps();
    let resolved = resolve_flow_session_decision(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        SharedSessionRefs {
            sessions: &shared.sessions,
            nat_sessions: &shared.nat_sessions,
            forward_wire_sessions: &shared.forward_wire_sessions,
            owner_rg_indexes: &shared.owner_rg_indexes,
            peer_worker_commands: &shared.peer_worker_commands,
            worker_commands_by_id: empty_worker_commands_by_id(),
            conntrack: ConntrackFds { v4: -1, v6: -1 },
            tick: Tick::from_ns(NOW_NS),
        },
        &forwarding,
        &active_ha(),
        &dynamic_neighbors,
        &pbr_flow(),
        PROTO_TCP,
        0x18,
        LAN_IFINDEX,
        0,
        false,
        false,
        0,
        0,
        crate::afxdp::session_glue::SessionHitVerdict::Owner,
    )
    .expect("seeded session must hit");
    assert_eq!(
        resolved.decision.resolution.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved.decision.resolution.egress_ifindex, BLUE_IFINDEX);
}

/// C4b: the name resolver exposes the stamped table to validation callers.
#[test]
fn install_table_name_resolver_exposes_stamped_table() {
    let forwarding = pbr_state();
    assert_eq!(
        install_table_name_for_session(
            &forwarding,
            stamped_decision(unusable_resolution()),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ),
        Some("blue.inet.0")
    );
    assert_eq!(
        install_table_name_for_session(
            &forwarding,
            unstamped_decision(unusable_resolution()),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        ),
        None
    );
}

/// C5 (control): the reverse session resolves in the DEFAULT table, unstamped.
/// PBR is directional — the forward leg was steered into blue, but the return
/// leg routes back to the client (10.0.61.102) via the normal FIB, exactly as
/// the miss path installs it (no PBR evaluation on session install). Inheriting
/// the blue stamp here would blackhole the return (blue has no 10/8 route).
#[test]
fn reverse_session_resolves_unstamped_in_default() {
    let forwarding = pbr_state();
    let forward = ForwardSessionMatch {
        aux: SessionLookupAux::unknown(),
        synced_synthesis: false,
        key: pbr_key(),
        decision: stamped_decision(unusable_resolution()),
        metadata: pbr_metadata(),
        forwarding_generation: ForwardingGenerationStamp::default(),
    };
    let lookup = super::super::shared_ops::build_reverse_session_from_forward_match(
        &forwarding,
        &active_ha(),
        &Arc::new(ShardedNeighborMap::new()),
        forward,
        NOW_SECS,
        0,
    );
    assert_eq!(lookup.decision.install_table_domain, 0);
    assert_eq!(lookup.decision.install_table_check, 0);
    assert_eq!(lookup.decision.resolution.egress_ifindex, DEFAULT_IFINDEX);
}

/// #10312 F9 (RED-on-revert): an RI-native forward's reverse companion
/// resolves the original client in the member's instance table, and carries
/// that same native identity for later re-resolves. The forward PBR stamp is
/// deliberately irrelevant here; the flow domain is the client ingress scope.
#[test]
fn native_ri_reverse_session_stays_in_client_instance_10312() {
    let mut snapshot = pbr_snapshot();
    let (domain, check) = blue_stamp();
    snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == BLUE_IFINDEX)
        .expect("blue member")
        .routing_domain = domain;
    let forwarding = super::super::forwarding_build::build_forwarding_state(&snapshot);
    assert!(forwarding.has_routing_domains);
    let src = IpAddr::V4(Ipv4Addr::new(172, 16, 50, 102));
    let dst = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    let flow = SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: src,
            dst_ip: dst,
            src_port: 55_068,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: domain,
        },
    };
    let (context, reverse_decision) = super::super::shared_ops::reverse_session_decision_for_flow(
        &forwarding,
        &active_ha(),
        &Arc::new(ShardedNeighborMap::new()),
        &flow,
        BLUE_IFINDEX,
        0,
        2,
        false,
        NOW_SECS,
        false,
        NatDecision::default(),
    );
    assert_eq!(
        context.resolution.egress_ifindex, BLUE_IFINDEX,
        "reverse client lookup must stay in blue, not use MAIN/WAN"
    );
    assert_eq!(context.install_table.as_deref(), Some("blue.inet.0"));
    assert_eq!(
        (context.install_table_domain, context.install_table_check),
        (domain, check)
    );
    assert_eq!(
        reverse_decision.resolution.egress_ifindex, BLUE_IFINDEX,
        "the session-miss reverse decision must install blue egress, not MAIN/WAN"
    );
    assert_eq!(reverse_decision.install_table_domain, domain);
    assert_eq!(reverse_decision.install_table_check, check);
}

/// C6: demote preserves the stamp (failover does not lose the table).
#[test]
fn demote_preserves_installing_table() {
    let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        stamped_decision(unusable_resolution()),
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    commands
        .lock()
        .expect("commands lock")
        .push_back(WorkerCommand::DemoteOwnerRGS {
            owner_rgs: vec![RG1],
        });
    let forwarding = pbr_state();
    apply_worker_commands(
        &commands,
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &forwarding,
        &inactive_ha(),
        &Arc::new(ShardedNeighborMap::new()),
        0,
        &mut VecDeque::new(),
    );
    let (decision, _, _) = sessions
        .entry_with_origin(&key)
        .expect("demoted session must survive");
    let (domain, check) = blue_stamp();
    assert_eq!(decision.install_table_domain, domain);
    assert_eq!(decision.install_table_check, check);
}

/// C10: terminal matrix — unknown / mismatched / absent stamps serve terminal
/// (never default-table leakage), without touching the ifindex-0 counter.
#[test]
fn unresolvable_stamp_serves_terminal_not_default() {
    let forwarding = pbr_state();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let before = super::super::forwarding::LOCAL_DELIVERY_IFINDEX0.load(Ordering::Relaxed);
    // Unknown domain (no such table): terminal.
    let unknown = SessionDecision {
        resolution: unusable_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 999_999_999,
        install_table_check: 1,
    };
    let resolved = lookup_forwarding_resolution_for_session(
        &forwarding,
        &dynamic_neighbors,
        &pbr_flow(),
        unknown,
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::TableUnavailable,
        "unknown stamp must be terminal"
    );
    assert_ne!(
        resolved.egress_ifindex, DEFAULT_IFINDEX,
        "unknown stamp must not leak into the default table"
    );
    // Mismatched check (right domain band, wrong table): terminal.
    let (domain, check) = blue_stamp();
    let mismatched = SessionDecision {
        resolution: unusable_resolution(),
        nat: NatDecision::default(),
        install_table_domain: domain,
        install_table_check: check.wrapping_add(1),
    };
    let resolved = lookup_forwarding_resolution_for_session(
        &forwarding,
        &dynamic_neighbors,
        &pbr_flow(),
        mismatched,
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::TableUnavailable,
        "mismatched stamp must be terminal"
    );
    // Absent for family (blue.inet.0 has no v6 half): a v6 target is terminal.
    let v6_flow = SessionFlow {
        src_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        forward_key: SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
            dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            src_port: 55068,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let resolved = lookup_forwarding_resolution_for_session(
        &forwarding,
        &dynamic_neighbors,
        &v6_flow,
        stamped_decision(unusable_resolution()),
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::TableUnavailable,
        "family-absent stamp must be terminal"
    );
    assert_eq!(
        super::super::forwarding::LOCAL_DELIVERY_IFINDEX0.load(Ordering::Relaxed),
        before,
        "terminal-for-unresolvable must not bump the table-owned-no-ifindex counter"
    );
}

/// C12: validation judges the X-table candidate (not default) on both arms.
#[test]
fn validation_judges_installing_table_candidate() {
    use super::super::forwarding::cached_flow_decision_valid;
    let forwarding = pbr_state();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    // Active HA: the arm enforces the local candidate BEFORE matching, so an
    // empty HA map would wrap it to HAInactive and the arm could never fire.
    let ha = active_ha();
    // 1.1.1.1: default covers it, blue does not. A cached FabricRedirect is
    // INVALID under the default table (a local candidate appears) but VALID
    // under blue (no blue candidate) — proving the table threads.
    let cached_redirect = ForwardingResolution {
        disposition: ForwardingDisposition::FabricRedirect,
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
    let target_default_only = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
    assert!(
        !cached_flow_decision_valid(
            &forwarding,
            &ha,
            &dynamic_neighbors,
            NOW_SECS,
            0,
            false,
            target_default_only,
            None,
            cached_redirect,
        ),
        "default table has a local candidate: redirect must invalidate"
    );
    assert!(
        cached_flow_decision_valid(
            &forwarding,
            &ha,
            &dynamic_neighbors,
            NOW_SECS,
            0,
            false,
            target_default_only,
            Some("blue.inet.0"),
            cached_redirect,
        ),
        "blue has no candidate for 1.1.1.1: redirect must stay valid"
    );
    // 8.8.8.8: BOTH tables cover it — invalid under both (the X lookup fires).
    let target_both = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    assert!(
        !cached_flow_decision_valid(
            &forwarding,
            &ha,
            &dynamic_neighbors,
            NOW_SECS,
            0,
            false,
            target_both,
            Some("blue.inet.0"),
            cached_redirect,
        ),
        "blue has a local candidate for 8.8.8.8: redirect must invalidate"
    );
}

/// C13: retirement — a session whose table vanishes is purged by the walk.
#[test]
fn purge_removes_session_whose_table_vanished() {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        stamped_decision(unusable_resolution()),
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    // Rotate: the new forwarding half has NO blue table (default only).
    let mut rotated_snapshot = pbr_snapshot();
    rotated_snapshot.routes.retain(|r| r.table == "inet.0");
    // Presence includes connected routes: re-home the blue interface into the
    // default table too, so `blue` vanishes from the registry entirely (the
    // realistic "instance deleted" rotation).
    for iface in &mut rotated_snapshot.interfaces {
        if iface.ifindex == BLUE_IFINDEX {
            iface.routing_instance.clear();
        }
    }
    let rotated = Arc::new(super::super::forwarding_build::build_forwarding_state(
        &rotated_snapshot,
    ));
    publish_pbr_view(&channel, 8, rotated.clone());
    let shared = shared_maps();
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    let purged = purge.step(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &shared.peer_worker_commands,
        &rotated,
        &reader,
        8,
        NOW_NS,
        0,
        &mut evicted,
    );
    assert_eq!(purged, 1, "the blue-stamped session must be purged");
    assert!(sessions.entry_with_origin(&key).is_none());
    assert_eq!(evicted, vec![key]);
}

/// C15: precedence pins — validated-then-early-return and zero-stamp bypass.
#[test]
fn install_table_precedence_pins() {
    let forwarding = pbr_state();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    // A zero-stamped LocalDelivery resolution is served WITHOUT consulting the
    // registry — even when the registry is empty (proves the bypass precedes
    // validation rather than validation preceding the bypass for unstamped).
    let empty = ForwardingState::default();
    let local_delivery = ForwardingResolution {
        disposition: ForwardingDisposition::LocalDelivery,
        local_ifindex: LAN_IFINDEX,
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
    let resolved = lookup_forwarding_resolution_for_session(
        &empty,
        &dynamic_neighbors,
        &pbr_flow(),
        unstamped_decision(local_delivery),
    )
    .resolution;
    assert_eq!(resolved.disposition, ForwardingDisposition::LocalDelivery);
    // A blue-stamped session against an empty registry is terminal (proves
    // validation precedes the cached/lookup fallback for STAMPED sessions).
    let resolved = lookup_forwarding_resolution_for_session(
        &empty,
        &dynamic_neighbors,
        &pbr_flow(),
        stamped_decision(unusable_resolution()),
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::TableUnavailable,
        "stamped session with no registry must be terminal"
    );
    // Sanity: the same stamped decision against the live table forwards blue.
    let resolved = lookup_forwarding_resolution_for_session(
        &forwarding,
        &dynamic_neighbors,
        &pbr_flow(),
        stamped_decision(unusable_resolution()),
    )
    .resolution;
    assert_eq!(resolved.egress_ifindex, BLUE_IFINDEX);
}

/// C16: refused replication counts the drop and keeps the valid entry.
#[test]
fn refused_replication_counts_drop_keeps_valid_entry() {
    use crate::afxdp::worker_queue::push_bounded;
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        stamped_decision(unusable_resolution()),
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    // Fill a recipient queue to the bound so the conditional replicate refuses.
    let recipient = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    {
        let mut queue = recipient.lock().expect("recipient lock");
        for _ in 0..MAX_PENDING_WORKER_COMMANDS {
            assert!(push_bounded(
                &mut queue,
                WorkerCommand::DeleteSynced(key.clone())
            ));
        }
    }
    let drops_before = WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed);
    // Rotate away blue so the walk wants to replicate a delete for the key.
    let mut rotated_snapshot = pbr_snapshot();
    rotated_snapshot.routes.retain(|r| r.table == "inet.0");
    // Presence includes connected routes: re-home the blue interface into the
    // default table too, so `blue` vanishes from the registry entirely (the
    // realistic "instance deleted" rotation).
    for iface in &mut rotated_snapshot.interfaces {
        if iface.ifindex == BLUE_IFINDEX {
            iface.routing_instance.clear();
        }
    }
    let rotated = Arc::new(super::super::forwarding_build::build_forwarding_state(
        &rotated_snapshot,
    ));
    publish_pbr_view(&channel, 8, rotated.clone());
    let shared = shared_maps();
    let peer_cmds = vec![recipient.clone()];
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    let purged = purge.step(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &peer_cmds,
        &rotated,
        &reader,
        8,
        NOW_NS,
        0,
        &mut evicted,
    );
    assert_eq!(purged, 1);
    assert!(
        WORKER_COMMAND_QUEUE_DROPS.load(Ordering::Relaxed) > drops_before,
        "a refused replicate must count the drop"
    );
    assert_eq!(
        recipient.lock().expect("recipient lock").len(),
        MAX_PENDING_WORKER_COMMANDS,
        "a refused queue must keep its committed prefix intact"
    );
}

fn pbr_key_for(src_port: u16, dst: Ipv4Addr) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(dst),
        src_port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

/// C11: per-flow ECMP spread is preserved WITHIN the installing table.
#[test]
fn ecmp_spread_preserved_within_installing_table() {
    let mut snapshot = pbr_snapshot();
    snapshot.routes.push(RouteSnapshot {
        reject: false,
        table: "blue.inet.0".to_string(),
        family: "inet".to_string(),
        destination: "9.9.9.9/32".to_string(),
        next_hops: vec!["172.16.50.253".to_string(), "172.16.50.254".to_string()],
        mtu: 0,
        ..Default::default()
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-2".to_string(),
        ifindex: BLUE_IFINDEX,
        family: "inet".to_string(),
        ip: "172.16.50.253".to_string(),
        mac: "00:aa:bb:cc:dd:03".to_string(),
        state: "reachable".to_string(),
        ..Default::default()
    });
    let forwarding = super::super::forwarding_build::build_forwarding_state(&snapshot);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let dst = Ipv4Addr::new(9, 9, 9, 9);
    let mut next_hops = std::collections::BTreeSet::new();
    for src_port in 40000..40010u16 {
        let key = pbr_key_for(src_port, dst);
        let flow = SessionFlow {
            src_ip: key.src_ip,
            dst_ip: key.dst_ip,
            forward_key: key,
        };
        let resolved = lookup_forwarding_resolution_for_session(
            &forwarding,
            &dynamic_neighbors,
            &flow,
            stamped_decision(unusable_resolution()),
        )
        .resolution;
        assert_eq!(
            resolved.disposition,
            ForwardingDisposition::ForwardCandidate,
            "port {src_port}: must forward"
        );
        assert_eq!(
            resolved.egress_ifindex, BLUE_IFINDEX,
            "port {src_port}: must stay in blue, not leak to default"
        );
        next_hops.insert(resolved.next_hop);
    }
    assert!(
        next_hops.len() >= 2,
        "distinct flows must spread across blue ECMP members, got {next_hops:?}"
    );
}

/// C14: a NAT64 v6->v4 rewrite reads family presence off the POST-NAT target.
#[test]
fn nat64_reresolve_uses_post_nat_family_table() {
    let forwarding = pbr_state();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    // v6 flow, but NAT64 rewrites the target to v4 8.8.8.8. Blue has v4
    // presence only: post-NAT family (v4) -> blue.inet.0 -> egress 12. A
    // pre-NAT family read (v6) would find blue.inet6.0 absent -> terminal.
    let key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6(Ipv6Addr::LOCALHOST),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0x808, 0x808)),
        src_port: 55068,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key,
    };
    let (domain, check) = blue_stamp();
    let decision = SessionDecision {
        resolution: unusable_resolution(),
        nat: NatDecision {
            nat64: true,
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
            ..NatDecision::default()
        },
        install_table_domain: domain,
        install_table_check: check,
    };
    let resolved =
        lookup_forwarding_resolution_for_session(&forwarding, &dynamic_neighbors, &flow, decision)
            .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::ForwardCandidate
    );
    assert_eq!(resolved.egress_ifindex, BLUE_IFINDEX);
}

/// C10 (any-table): an unscoped-NAT-owned target stays local even when the
/// installing table is unresolvable — table-independent local wins over
/// terminal, without touching the ifindex-0 counter.
#[test]
fn unresolvable_stamp_serves_any_table_local() {
    let mut forwarding = pbr_state();
    let target = Ipv4Addr::new(8, 8, 8, 8);
    forwarding.local_v4.insert(target);
    forwarding.local_nat_any_table_v4.insert(target);
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let before = super::super::forwarding::LOCAL_DELIVERY_IFINDEX0.load(Ordering::Relaxed);
    let unknown = SessionDecision {
        resolution: unusable_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 999_999_999,
        install_table_check: 1,
    };
    let resolved = lookup_forwarding_resolution_for_session(
        &forwarding,
        &dynamic_neighbors,
        &pbr_flow(),
        unknown,
    )
    .resolution;
    assert_eq!(resolved.disposition, ForwardingDisposition::LocalDelivery);
    assert_eq!(resolved.local_ifindex, 0);
    assert_eq!(
        super::super::forwarding::LOCAL_DELIVERY_IFINDEX0.load(Ordering::Relaxed),
        before
    );
}

/// #12086: an interface-NAT local outcome requires a known resolving table.
/// Even when the address has an owner row, an unresolvable session stamp must
/// not take a table-free LocalDelivery shortcut.
#[test]
fn unresolvable_stamp_does_not_serve_interface_nat_local_12086() {
    let mut forwarding = pbr_state();
    let address = Ipv4Addr::new(8, 8, 8, 8);
    forwarding
        .interface_nat_v4
        .entry(address)
        .or_default()
        .insert("inet.0".to_string(), LAN_IFINDEX);
    forwarding
        .interface_nat_tables_v4
        .entry(address)
        .or_default()
        .insert("inet.0".to_string());
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let unknown = SessionDecision {
        resolution: unusable_resolution(),
        nat: NatDecision::default(),
        install_table_domain: 999_999_999,
        install_table_check: 1,
    };
    let resolved = lookup_forwarding_resolution_for_session(
        &forwarding,
        &dynamic_neighbors,
        &pbr_flow(),
        unknown,
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::TableUnavailable
    );
}

/// #12086 R1-F3: a session carrying the `blue` installing-table stamp must
/// not use a default-instance interface-NAT address during re-resolution.
/// The interface-NAT arm precedes the FIB lookup, so forcing its table
/// argument to `None` would incorrectly return LocalDelivery here. The
/// stamped blue FIB has no route to the default-owned address and remains
/// NoRoute.
#[test]
fn stamped_reresolve_scopes_interface_nat_to_install_table_12086() {
    let mut snapshot = pbr_snapshot();
    snapshot.source_nat_rules = vec![crate::SourceNATRuleSnapshot {
        name: "interface-snat".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["0.0.0.0/0".to_string()],
        interface_mode: true,
        ..Default::default()
    }];
    let forwarding = super::super::forwarding_build::build_forwarding_state(&snapshot);
    let target = Ipv4Addr::new(172, 16, 60, 1);
    assert!(
        forwarding
            .interface_nat_tables_v4
            .get(&target)
            .is_some_and(|tables| tables.contains("inet.0")),
        "fixture target must be owned by the default table",
    );
    assert!(
        !forwarding
            .interface_nat_tables_v4
            .get(&target)
            .is_some_and(|tables| tables.contains("blue.inet.0")),
        "fixture target must not be owned by blue",
    );
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut flow = pbr_flow();
    flow.dst_ip = IpAddr::V4(target);
    flow.forward_key.dst_ip = IpAddr::V4(target);
    let resolved = lookup_forwarding_resolution_for_session(
        &forwarding,
        &dynamic_neighbors,
        &flow,
        stamped_decision(unusable_resolution()),
    )
    .resolution;
    assert_eq!(
        resolved.disposition,
        ForwardingDisposition::NoRoute,
        "the session re-resolve must honor its blue stamp instead of \
         claiming a default-table interface-NAT address",
    );
}

/// C7/C10b: a tunnel-marked stored resolution takes the tunnel arm with no
/// table interaction — stamped or not, the outcome is identical and never a
/// blue FIB result.
#[test]
fn tunnel_resolution_bypasses_install_table() {
    let forwarding = pbr_state();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let tunneled = ForwardingResolution {
        disposition: ForwardingDisposition::NoRoute,
        local_ifindex: 0,
        egress_ifindex: 0,
        tx_ifindex: 0,
        tunnel_endpoint_id: 99,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    let stamped = lookup_forwarding_resolution_for_session(
        &forwarding,
        &dynamic_neighbors,
        &pbr_flow(),
        stamped_decision(tunneled),
    )
    .resolution;
    let unstamped = lookup_forwarding_resolution_for_session(
        &forwarding,
        &dynamic_neighbors,
        &pbr_flow(),
        unstamped_decision(tunneled),
    )
    .resolution;
    assert_eq!(stamped.disposition, unstamped.disposition);
    assert_eq!(stamped.egress_ifindex, unstamped.egress_ifindex);
    assert_ne!(
        stamped.egress_ifindex, BLUE_IFINDEX,
        "tunnel arm must never serve a blue FIB result"
    );
}

/// GPT-3: re-requests during an active walk must not restart the cursor —
/// 300 stale entries (>1 budget of 256) with a re-arm before EVERY pass
/// still complete. Pre-fix the second pass re-examined vacant slots 0-256
/// forever and slots 256-300 starved.
#[test]
fn purge_rearm_mid_walk_does_not_starve_beyond_budget() {
    use super::install_table_purge::INSTALL_TABLE_PURGE_BUDGET;
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let dst = Ipv4Addr::new(8, 8, 8, 8);
    let total = INSTALL_TABLE_PURGE_BUDGET + 44;
    for i in 0..total {
        let key = pbr_key_for(30000 + i as u16, dst);
        assert!(
            sessions.install_with_protocol_with_origin(
                key,
                stamped_decision(unusable_resolution()),
                pbr_metadata(),
                SessionOrigin::SyncImport,
                NOW_NS,
                PROTO_TCP,
                0x18,
            ),
            "install {i}"
        );
    }
    let mut rotated_snapshot = pbr_snapshot();
    rotated_snapshot.routes.retain(|r| r.table == "inet.0");
    for iface in &mut rotated_snapshot.interfaces {
        if iface.ifindex == BLUE_IFINDEX {
            iface.routing_instance.clear();
        }
    }
    let rotated = Arc::new(super::super::forwarding_build::build_forwarding_state(
        &rotated_snapshot,
    ));
    publish_pbr_view(&channel, 8, rotated.clone());
    let shared = shared_maps();
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    let mut evicted = Vec::new();
    let mut purged_total = 0usize;
    let mut passes = 0u32;
    purge.arm(8);
    while purge.is_running() && passes < 10 {
        purge.arm(8); // re-request every pass: retained, never restarting
        purged_total += purge.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &shared.peer_worker_commands,
            &rotated,
            &reader,
            8,
            NOW_NS,
            0,
            &mut evicted,
        );
        passes += 1;
    }
    assert!(
        !purge.is_running(),
        "walk must complete despite per-pass re-arms ({passes} passes)"
    );
    assert_eq!(purged_total, total);
    assert_eq!(evicted.len(), total);
    for i in 0..total {
        assert!(
            sessions
                .entry_with_origin(&pbr_key_for(30000 + i as u16, dst))
                .is_none()
        );
    }
}

fn rotated_blue_gone_state() -> ForwardingState {
    let mut rotated_snapshot = pbr_snapshot();
    rotated_snapshot.routes.retain(|r| r.table == "inet.0");
    // Presence includes connected routes: re-home the blue interface into the
    // default table too, so `blue` vanishes from the registry entirely (the
    // realistic "instance deleted" rotation).
    for iface in &mut rotated_snapshot.interfaces {
        if iface.ifindex == BLUE_IFINDEX {
            iface.routing_instance.clear();
        }
    }
    super::super::forwarding_build::build_forwarding_state(&rotated_snapshot)
}

fn synced_entry_for(
    key: &SessionKey,
    decision: SessionDecision,
    metadata: SessionMetadata,
) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0, last_served_ns: 0,
        key: key.clone(),
    decision,
    metadata,
    leak_incarnation: 0,
    origin: SessionOrigin::SyncImport,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id: 0,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0u64,
        fwd_packets: 0,
        pptp_call_ids: 0,
            persistent_lease_hold: None,
        source_nat_static: None,
    }
}

fn flush_deltas_for_test(
    deltas: &[SessionDelta],
    shared: &SharedMaps,
    peer_queue: &Arc<crate::afxdp::WorkerCommandQueue>,
    forwarding: &ForwardingState,
    shared_runtime: &RuntimeViewReader,
    event_stream: &Option<crate::event_stream::EventStreamWorkerHandle>,
    current_sessions: Option<&mut SessionTable>,
) {
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from(""),
        ifindex: -1,
    };

    let recent_session_deltas = Arc::new(Mutex::new(VecDeque::new()));
    let peer_worker_commands = vec![peer_queue.clone()];
    let mut worker_lossless_wedged = false;
    flush_session_deltas(
        &ident,
        None,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        deltas,
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &recent_session_deltas,
        &peer_worker_commands,
        crate::afxdp::empty_worker_commands_by_id(),
        event_stream,
        forwarding,
        shared_runtime,
        &mut worker_lossless_wedged,
        &mut false,
        current_sessions,
    );
}

/// GPT-2a: a table re-added between scan and teardown skips everything —
/// no local churn, no delta, and the (empty) flush preserves shared state.
#[test]
fn purge_table_readd_skips_all_through_flush() {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let decision = stamped_decision(unusable_resolution());
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    let shared = shared_maps();
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, decision, pbr_metadata()),
    );
    // Latest re-adds blue while the step still scans the rotated view.
    publish_pbr_view(&channel, 8, forwarding.clone());
    let rotated = rotated_blue_gone_state();
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_cmds = vec![peer_queue.clone()];
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    let purged = purge.step(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &peer_cmds,
        &rotated,
        &reader,
        8,
        NOW_NS,
        0,
        &mut evicted,
    );
    assert_eq!(purged, 0, "re-added table must skip all teardown");
    assert!(sessions.entry_with_origin(&key).is_some());
    assert!(evicted.is_empty());
    let deltas = sessions.drain_deltas(64);
    assert!(deltas.is_empty(), "no close may be emitted on re-add skip");
    flush_deltas_for_test(
        &deltas,
        &shared,
        &peer_queue,
        &rotated,
        &reader,
        &None,
        None,
    );
    assert!(shared.sessions.lock().expect("lock").contains_key(&key));
    assert!(peer_queue.lock().expect("lock").is_empty());
}

/// GPT-2b: a fenced decline (shared stamp changed under the walk) emits no
/// close — the flush that follows must preserve the shared entry and queue
/// nothing, even though local teardown ran.
#[test]
fn purge_fence_decline_emits_no_close_through_flush() {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let decision = stamped_decision(unusable_resolution());
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    // Shared entry carries a DIFFERENT nonzero stamp: predicate-true under
    // the rotated view (unknown domain) but stamp-mismatched, so the fence
    // declines on identity alone.
    let mut diverged = decision;
    diverged.install_table_domain = 12345;
    diverged.install_table_check = 999;
    let shared = shared_maps();
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, diverged, pbr_metadata()),
    );
    let rotated = Arc::new(rotated_blue_gone_state());
    publish_pbr_view(&channel, 8, rotated.clone());
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_cmds = vec![peer_queue.clone()];
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    let purged = purge.step(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &peer_cmds,
        &rotated,
        &reader,
        8,
        NOW_NS,
        0,
        &mut evicted,
    );
    assert_eq!(purged, 1, "local teardown still runs on decline");
    assert!(sessions.entry_with_origin(&key).is_none());
    assert_eq!(evicted, vec![key.clone()]);
    let deltas = sessions.drain_deltas(64);
    assert!(deltas.is_empty(), "decline must emit no close");
    flush_deltas_for_test(
        &deltas,
        &shared,
        &peer_queue,
        &rotated,
        &reader,
        &None,
        None,
    );
    assert!(
        shared.sessions.lock().expect("lock").contains_key(&key),
        "fenced shared entry must survive the flush"
    );
    assert!(
        peer_queue.lock().expect("lock").is_empty(),
        "decline must replicate nothing"
    );
}

/// GPT-2c: a rejected (ambiguous) companion survives the forward close's
/// flush — no reverse derivation, no ordinary replicate. The forward close
/// carries the purge-retirement flag; the peer queue holds exactly the one
/// conditional delete the walk sent, nothing the drain added.
#[test]
fn purge_rejected_companion_survives_close_flush() {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let decision = stamped_decision(unusable_resolution());
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    // Simultaneous-open forward squatting the derived reverse slot: the
    // backlink check rejects it (not reverse), so the purge preserves it.
    let rk = reverse_session_key(&key, NatDecision::default());
    assert_ne!(rk, key);
    assert!(sessions.install_with_protocol_with_origin(
        rk.clone(),
        unstamped_decision(unusable_resolution()),
        pbr_metadata(),
        SessionOrigin::ForwardFlow,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    let shared = shared_maps();
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, decision, pbr_metadata()),
    );
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(
            &rk,
            unstamped_decision(unusable_resolution()),
            pbr_metadata(),
        ),
    );
    let rotated = Arc::new(rotated_blue_gone_state());
    publish_pbr_view(&channel, 8, rotated.clone());
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_cmds = vec![peer_queue.clone()];
    // Clear install-time deltas (F2's Open) so the ring holds exactly what
    // the walk emits.
    sessions.drain_deltas(64);
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    let purged = purge.step(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &peer_cmds,
        &rotated,
        &reader,
        8,
        NOW_NS,
        0,
        &mut evicted,
    );
    assert_eq!(purged, 1);
    assert!(sessions.entry_with_origin(&key).is_none());
    assert!(
        sessions.entry_with_origin(&rk).is_some(),
        "rejected companion stays local"
    );
    let deltas = sessions.drain_deltas(64);
    assert_eq!(deltas.len(), 1, "exactly the forward close");
    assert_eq!(deltas[0].kind, SessionDeltaKind::Close);
    assert_eq!(deltas[0].key, key);
    assert!(
        deltas[0].purge_retirement,
        "purge close must carry the retirement flag"
    );
    {
        let q = peer_queue.lock().expect("lock");
        assert_eq!(q.len(), 1, "walk sends exactly the conditional delete");
        assert!(
            matches!(
                &q[0],
                WorkerCommand::DeleteSyncedIfTableUnknown { key: k, .. } if *k == key
            ),
            "unexpected peer command: {:?}",
            q[0]
        );
    }
    flush_deltas_for_test(
        &deltas,
        &shared,
        &peer_queue,
        &rotated,
        &reader,
        &None,
        None,
    );
    assert!(
        !shared.sessions.lock().expect("lock").contains_key(&key),
        "removed forward stays removed"
    );
    assert!(
        shared.sessions.lock().expect("lock").contains_key(&rk),
        "rejected companion must survive the close flush (no reverse derivation)"
    );
    assert!(
        sessions.entry_with_origin(&rk).is_some(),
        "rejected companion stays local through flush"
    );
    let q = peer_queue.lock().expect("lock");
    assert_eq!(
        q.len(),
        1,
        "drain must add no ordinary replicate for a purge close, got {q:?}"
    );
}

/// GPT-3: a table re-added AFTER the walk removed the entry but BEFORE the
/// drain must not lose the NEW authority. Step retires F1 (close emitted);
/// blue comes back; traffic reinstalls F1 (local + shared); the drain then
/// sees a purge close that is stale under CURRENT truth and must drop the
/// whole delta — shared survives, no HA close is queued, no replicate added.
#[test]
fn purge_close_after_table_readd_preserves_new_authority_through_flush() {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let decision = stamped_decision(unusable_resolution());
    let install = |sessions: &mut SessionTable| {
        assert!(sessions.install_with_protocol_with_origin(
            key.clone(),
            decision,
            pbr_metadata(),
            SessionOrigin::SyncImport,
            NOW_NS,
            PROTO_TCP,
            0x18,
        ));
    };
    install(&mut sessions);
    sessions.drain_deltas(64);
    let shared = shared_maps();
    let publish = |shared: &SharedMaps| {
        publish_shared_session(
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &synced_entry_for(&key, decision, pbr_metadata()),
        );
    };
    publish(&shared);
    let rotated = Arc::new(rotated_blue_gone_state());
    publish_pbr_view(&channel, 8, rotated.clone());
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_cmds = vec![peer_queue.clone()];
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    assert_eq!(
        purge.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &peer_cmds,
            &rotated,
            &reader,
            8,
            NOW_NS,
            0,
            &mut evicted,
        ),
        1
    );
    let deltas = sessions.drain_deltas(64);
    assert_eq!(deltas.len(), 1);
    assert!(deltas[0].purge_retirement);
    // Blue comes back; traffic reinstalls before the drain runs.
    publish_pbr_view(&channel, 9, forwarding.clone());
    install(&mut sessions);
    sessions.drain_deltas(64); // drop the reinstall Open; flush only the stale Close
    publish(&shared);
    assert!(shared.sessions.lock().expect("lock").contains_key(&key));
    let (handle, rx) = crate::event_stream::test_worker_handle_connected(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let handle = Some(handle);
    // PRODUCTION ORDERING (round 3): the drain receives the STALE cached
    // snapshot (blue still gone, as refreshed before the re-add) and must
    // re-read CURRENT truth through the reader (blue back). Handing flush
    // the fresh view directly would bypass the ordering being pinned.
    flush_deltas_for_test(
        &deltas,
        &shared,
        &peer_queue,
        &rotated,
        &reader,
        &handle,
        None,
    );
    assert!(
        shared.sessions.lock().expect("lock").contains_key(&key),
        "reinstalled shared authority must survive a stale purge close"
    );
    assert!(
        sessions.entry_with_origin(&key).is_some(),
        "reinstalled local entry must survive"
    );
    assert!(
        std::iter::from_fn(|| rx.try_recv().ok()).count() == 0,
        "stale purge close must queue no HA/event frame"
    );
    let q = peer_queue.lock().expect("lock");
    assert!(
        q.iter()
            .all(|c| matches!(c, WorkerCommand::DeleteSyncedIfTableUnknown { .. })),
        "drain must add no ordinary replicate for a stale purge close, got {q:?}"
    );
}

/// Round 3 item 1 (Rust half): unknown-never-default on re-import. A (0,0)
/// re-import over a stamped entry of the SAME incarnation is an old sender's
/// resend — the previous stamp is preserved. Production shape: the real
/// `SyncedSessionEntry → into_session_install → upsert_synced_with_origin`
/// import primitive on a real `SessionTable` (lossless, unlike the Go BPF
/// mirror, so the previous entry is a sound source).
#[test]
fn reimport_zero_stamp_preserves_same_incarnation() {
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let mut first = synced_entry_for(
        &key,
        stamped_decision(unusable_resolution()),
        pbr_metadata(),
    );
    first.session_id = 77;
    assert!(sessions.upsert_synced_with_origin(first.into_session_install(NOW_NS), true));
    let mut resend = synced_entry_for(
        &key,
        unstamped_decision(unusable_resolution()),
        pbr_metadata(),
    );
    resend.session_id = 77;
    assert!(sessions.upsert_synced_with_origin(resend.into_session_install(NOW_NS), true));
    let (decision, _, _) = sessions.entry_with_origin(&key).expect("entry must exist");
    let (domain, check) = blue_stamp();
    assert_eq!(decision.install_table_domain, domain);
    assert_eq!(decision.install_table_check, check);
}

/// A new incarnation stating (0,0) applies it — no inheritance.
#[test]
fn reimport_zero_stamp_new_incarnation_applies() {
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let mut first = synced_entry_for(
        &key,
        stamped_decision(unusable_resolution()),
        pbr_metadata(),
    );
    first.session_id = 77;
    assert!(sessions.upsert_synced_with_origin(first.into_session_install(NOW_NS), true));
    let mut resend = synced_entry_for(
        &key,
        unstamped_decision(unusable_resolution()),
        pbr_metadata(),
    );
    resend.session_id = 78;
    assert!(sessions.upsert_synced_with_origin(resend.into_session_install(NOW_NS), true));
    let (decision, _, _) = sessions.entry_with_origin(&key).expect("entry must exist");
    assert_eq!(decision.install_table_domain, 0);
    assert_eq!(decision.install_table_check, 0);
}

/// An explicit nonzero stamp overwrites, even over a stamped entry.
#[test]
fn reimport_stamped_overwrites() {
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let mut first = synced_entry_for(
        &key,
        unstamped_decision(unusable_resolution()),
        pbr_metadata(),
    );
    first.session_id = 77;
    assert!(sessions.upsert_synced_with_origin(first.into_session_install(NOW_NS), true));
    let mut resend = synced_entry_for(
        &key,
        stamped_decision(unusable_resolution()),
        pbr_metadata(),
    );
    resend.session_id = 77;
    assert!(sessions.upsert_synced_with_origin(resend.into_session_install(NOW_NS), true));
    let (decision, _, _) = sessions.entry_with_origin(&key).expect("entry must exist");
    let (domain, check) = blue_stamp();
    assert_eq!(decision.install_table_domain, domain);
    assert_eq!(decision.install_table_check, check);
}

/// Round 4 item 3, presence leg: the table is STILL gone but traffic
/// reinstalls AFTER the guard's table answer. The predicate holds under
/// current truth, yet the close predates the live entry — only the removal
/// bound to its own authorization (decline-on-present under one hold)
/// saves it: shared survives, no HA close is queued. A check-then-delete
/// re-checked too early destroys the republish. Production ordering:
/// stale snapshot + fresh reader + post-guard publish.
#[test]
fn purge_close_after_reinstall_without_readd_drops_through_flush() {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let decision = stamped_decision(unusable_resolution());
    let install = |sessions: &mut SessionTable| {
        assert!(sessions.install_with_protocol_with_origin(
            key.clone(),
            decision,
            pbr_metadata(),
            SessionOrigin::SyncImport,
            NOW_NS,
            PROTO_TCP,
            0x18,
        ));
    };
    install(&mut sessions);
    sessions.drain_deltas(64);
    let shared = shared_maps();
    let publish = |shared: &SharedMaps| {
        publish_shared_session(
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &synced_entry_for(&key, decision, pbr_metadata()),
        );
    };
    publish(&shared);
    let rotated = Arc::new(rotated_blue_gone_state());
    publish_pbr_view(&channel, 8, rotated.clone());
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_cmds = vec![peer_queue.clone()];
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    assert_eq!(
        purge.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &peer_cmds,
            &rotated,
            &reader,
            8,
            NOW_NS,
            0,
            &mut evicted,
        ),
        1
    );
    let deltas = sessions.drain_deltas(64);
    assert_eq!(deltas.len(), 1);
    assert!(deltas[0].purge_retirement);
    // NO re-add: blue stays gone. The drain guard's TABLE answer is PROCEED
    // (evaluate it explicitly: a republish must be what saves this close,
    // not the table leg).
    assert!(
        super::install_table_purge::install_table_purge_predicate(
            reader.load().forwarding(),
            &deltas[0].key,
            &deltas[0].decision,
        ),
        "FIXTURE: the table leg must say live, or this cell cannot pin the atomic presence leg"
    );
    // The concurrent window: traffic reinstalls AFTER the guard's table
    // answer and before the drain's atomic removal. Only a removal bound
    // to its own authorization survives this ordering — a check-then-delete
    // re-checked too early destroys the republish.
    install(&mut sessions);
    sessions.drain_deltas(64);
    publish(&shared);
    let (handle, rx) = crate::event_stream::test_worker_handle_connected(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let handle = Some(handle);
    flush_deltas_for_test(
        &deltas,
        &shared,
        &peer_queue,
        &rotated,
        &reader,
        &handle,
        None,
    );
    assert!(
        shared.sessions.lock().expect("lock").contains_key(&key),
        "republished shared authority must survive a close that predates it"
    );
    assert!(
        std::iter::from_fn(|| rx.try_recv().ok()).count() == 0,
        "a close that predates a republish must queue no HA/event frame"
    );
}

/// Round 3 item 3, incarnation interleave: queue A's close, install B on the
/// same bare tuple under a different routing domain, then flush the delayed
/// close. The stale A close must preserve B in both the local table and shared
/// authority, and must cancel no queued B traffic.
#[test]
fn purge_close_reinstall_scoped_survivor_skips_flush_10512() {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let decision = stamped_decision(unusable_resolution());
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    sessions.drain_deltas(64);
    let shared = shared_maps();
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, decision, pbr_metadata()),
    );
    let rotated = Arc::new(rotated_blue_gone_state());
    publish_pbr_view(&channel, 8, rotated.clone());
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_cmds = vec![peer_queue.clone()];
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    assert_eq!(
        purge.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &peer_cmds,
            &rotated,
            &reader,
            8,
            NOW_NS,
            0,
            &mut evicted,
        ),
        1
    );
    let deltas = sessions.drain_deltas(64);
    assert_eq!(deltas.len(), 1);
    let mut replacement_key = key.clone();
    replacement_key.routing_domain = 9;
    let replacement_decision = stamped_decision(unusable_resolution());
    assert!(sessions.install_with_protocol_with_origin(
        replacement_key.clone(),
        replacement_decision,
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS + 1,
        PROTO_TCP,
        0x18,
    ));
    let replacement_id = sessions.session_id_for(&replacement_key);
    assert_ne!(replacement_id, 0);
    sessions.drain_deltas(64);
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&replacement_key, replacement_decision, pbr_metadata()),
    );
    assert!(
        super::super::session_delta::close_delta_is_stale_incarnation(
            &deltas[0],
            None,
            &shared.sessions,
            &shared.owner_rg_indexes,
        ),
        "delayed A close must be stale after scoped B reinstall"
    );
    assert_eq!(
        super::super::session_delta::purge_close_cancel_keys(&deltas[0], true),
        None,
        "stale A close must not cancel B queued traffic"
    );
    let (handle, rx) = crate::event_stream::test_worker_handle_connected(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let handle = Some(handle);
    flush_deltas_for_test(
        &deltas,
        &shared,
        &peer_queue,
        &rotated,
        &reader,
        &handle,
        Some(&mut sessions),
    );
    // A stale close is dropped by the flush: no HA or RT_FLOW teardown for B.
    assert_eq!(
        std::iter::from_fn(|| rx.try_recv().ok()).count(),
        0,
        "stale A close must queue no teardown for B"
    );
    assert!(
        sessions.session_id_for(&replacement_key) == replacement_id,
        "scoped replacement remains live after delayed close"
    );
    assert!(
        shared
            .sessions
            .lock()
            .expect("lock")
            .contains_key(&replacement_key),
        "shared scoped replacement remains live after delayed close"
    );
    assert!(matches!(
        super::super::shared_ops::remove_shared_session_if(
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &replacement_key,
            |_| true,
        ),
        super::super::shared_ops::SharedRemoval::Removed(_)
    ));
    assert!(
        !super::super::session_delta::close_delta_is_stale_incarnation(
            &deltas[0],
            None,
            &shared.sessions,
            &shared.owner_rg_indexes,
        ),
        "removing the replacement must remove its bare-tuple index scope"
    );

    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, decision, pbr_metadata()),
    );
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&replacement_key, replacement_decision, pbr_metadata()),
    );
    assert!(
        super::super::session_delta::close_delta_is_stale_incarnation(
            &deltas[0],
            None,
            &shared.sessions,
            &shared.owner_rg_indexes,
        ),
        "a second live scope must remain visible in a colliding shared bucket"
    );
    assert!(matches!(
        super::super::shared_ops::remove_shared_session_if(
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &replacement_key,
            |_| true,
        ),
        super::super::shared_ops::SharedRemoval::Removed(_)
    ));
    assert!(
        !super::super::session_delta::close_delta_is_stale_incarnation(
            &deltas[0],
            None,
            &shared.sessions,
            &shared.owner_rg_indexes,
        ),
        "removing one scope must collapse the bucket to the surviving exact scope"
    );

    shared
        .owner_rg_indexes
        .clear(&shared.sessions, &shared.forward_wire_sessions);
    assert!(
        !super::super::session_delta::close_delta_is_stale_incarnation(
            &deltas[0],
            None,
            &shared.sessions,
            &shared.owner_rg_indexes,
        ),
        "clearing shared sessions must clear their bare-tuple index"
    );
}

/// Negative control for the scoped-reinstall interleave: with no replacement,
/// the purge close remains live and emits the HA + RT_FLOW pair.
#[test]
fn purge_close_without_reinstall_flushes_through_flush() {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let decision = stamped_decision(unusable_resolution());
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    sessions.drain_deltas(64);
    sessions.account_packet(&key, 321, 0x10, 12);
    sessions.account_packet(&key, 654, 0x18, 20);
    let shared = shared_maps();
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, decision, pbr_metadata()),
    );
    let rotated = Arc::new(rotated_blue_gone_state());
    publish_pbr_view(&channel, 8, rotated.clone());
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_cmds = vec![peer_queue.clone()];
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    assert_eq!(
        purge.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &peer_cmds,
            &rotated,
            &reader,
            8,
            NOW_NS,
            0,
            &mut evicted,
        ),
        1
    );
    let deltas = sessions.drain_deltas(64);
    assert_eq!(deltas[0].counters.fwd_packets, 2);
    assert_eq!(deltas[0].counters.fwd_bytes, 975);
    assert_eq!(deltas[0].created_ns, NOW_NS);
    assert_eq!(deltas[0].last_seen_ns, NOW_NS);
    assert_eq!(deltas.len(), 1);
    let (handle, rx) = crate::event_stream::test_worker_handle_connected(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let handle = Some(handle);
    flush_deltas_for_test(
        &deltas,
        &shared,
        &peer_queue,
        &rotated,
        &reader,
        &handle,
        None,
    );
    assert_eq!(
        std::iter::from_fn(|| rx.try_recv().ok()).count(),
        2,
        "a live purge close must queue the HA + RT_FLOW frame pair"
    );
    assert!(
        !shared.sessions.lock().expect("lock").contains_key(&key),
        "a live purge close retires the shared entry"
    );
}
fn cancel_keys_test_delta(purge_retirement: bool) -> SessionDelta {
    SessionDelta {
        app_id: 0,
        provenance: crate::session::ExportProvenance::Incremental,
        kind: SessionDeltaKind::Close,
        key: pbr_key(),
        decision: stamped_decision(unusable_resolution()),
        metadata: pbr_metadata(),
        policy_generation: 0,
        origin: SessionOrigin::ForwardFlow,
        fabric_redirect_sync: false,
        created_ns: 0,
        last_seen_ns: 0,
        counters: crate::session::SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0,
        session_id: 0,
        bulk_resync: false,
        is_admission: false,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        pptp_call_ids: 0,
        purge_retirement,
        source_nat_static: None,
    }
}

/// Round 3 item 3, flow-cancel gating: cancelled flows are DROPPED, so the
/// pre-flush cleanup must cancel nothing for a close the drain will drop,
/// exactly the retiring key for a live purge close, and the pair for an
/// ordinary close. Pure over the production key derivation (a `BindingWorker`
/// needs real XSK rings and cannot be built in a unit test); the staleness
/// input is the same fence the flush regression pins above.
#[test]
fn purge_close_cancel_keys_matrix() {
    use super::super::session_delta::purge_close_cancel_keys;
    // Stale purge close: cancel nothing.
    assert_eq!(
        purge_close_cancel_keys(&cancel_keys_test_delta(true), true),
        None,
        "a close the drain will drop must cancel no queued flows"
    );
    // Live purge close: exactly the retiring key (key twice: no derivation).
    let live = purge_close_cancel_keys(&cancel_keys_test_delta(true), false)
        .expect("a live purge close cancels its key");
    assert_eq!(live, (pbr_key(), pbr_key()));
    // Ordinary close: the pair.
    let ordinary = purge_close_cancel_keys(&cancel_keys_test_delta(false), false)
        .expect("an ordinary close cancels");
    assert_eq!(ordinary.0, pbr_key());
    assert_ne!(
        ordinary.1,
        pbr_key(),
        "an ordinary close derives the reverse companion"
    );
    // Non-close deltas never cancel.
    let mut open = cancel_keys_test_delta(false);
    open.kind = SessionDeltaKind::Open;
    assert_eq!(purge_close_cancel_keys(&open, false), None);
}

/// Round 3 item 3, table leg alone: blue comes back but nothing reinstalls.
/// The predicate fails under current truth, so the drain drops the close
/// even though no republish proves staleness — the observable is purely the
/// swallowed HA close (this is the cell that pins leg 1; the re-add WITH
/// reinstall above would still drop via leg 2 if leg 1 died).
#[test]
fn purge_close_after_readd_without_reinstall_drops_through_flush() {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let decision = stamped_decision(unusable_resolution());
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    sessions.drain_deltas(64);
    let shared = shared_maps();
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, decision, pbr_metadata()),
    );
    let rotated = Arc::new(rotated_blue_gone_state());
    publish_pbr_view(&channel, 8, rotated.clone());
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_cmds = vec![peer_queue.clone()];
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    assert_eq!(
        purge.step(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &peer_cmds,
            &rotated,
            &reader,
            8,
            NOW_NS,
            0,
            &mut evicted,
        ),
        1
    );
    let deltas = sessions.drain_deltas(64);
    assert_eq!(deltas.len(), 1);
    // Blue comes back; NOTHING reinstalls.
    publish_pbr_view(&channel, 9, forwarding.clone());
    let (handle, rx) = crate::event_stream::test_worker_handle_connected(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let handle = Some(handle);
    flush_deltas_for_test(
        &deltas,
        &shared,
        &peer_queue,
        &rotated,
        &reader,
        &handle,
        None,
    );
    assert!(
        std::iter::from_fn(|| rx.try_recv().ok()).count() == 0,
        "a close for a re-added table must queue no HA/event frame"
    );
}

/// Round 4 sub-point (d): NON-PBR (ordinary) closes bypass the stale check
/// entirely. Even with both purge-stale conditions present (table valid
/// under current truth AND shared republished), an ordinary close flushes
/// fully: HA + RT_FLOW frames, shared retirement, and sibling delete
/// replication. A misclassified suppression here would drop delete
/// replication and strand the peer + siblings.
#[test]
fn ordinary_close_bypasses_the_stale_check_through_flush() {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let decision = stamped_decision(unusable_resolution());
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::ForwardFlow,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    sessions.drain_deltas(64);
    let shared = shared_maps();
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, decision, pbr_metadata()),
    );
    // Explicit-close production ordering: remove, then emit an ORDINARY close.
    let closed_id = sessions.session_id_for(&key);
    sessions.delete(&key);
    sessions.emit_close_delta_with_origin(
        key.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::ForwardFlow,
        false,
        closed_id,
    );
    let deltas = sessions.drain_deltas(64);
    assert_eq!(deltas.len(), 1);
    assert!(!deltas[0].purge_retirement);
    // Both purge-stale conditions hold — and must be irrelevant.
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, decision, pbr_metadata()),
    );
    let (handle, rx) = crate::event_stream::test_worker_handle_connected(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let handle = Some(handle);
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    flush_deltas_for_test(
        &deltas,
        &shared,
        &peer_queue,
        &forwarding,
        &reader,
        &handle,
        None,
    );
    assert!(
        std::iter::from_fn(|| rx.try_recv().ok()).count() == 2,
        "an ordinary close must queue the HA + RT_FLOW frame pair"
    );
    assert!(
        !shared.sessions.lock().expect("lock").contains_key(&key),
        "an ordinary close retires shared authority"
    );
    let q = peer_queue.lock().expect("lock");
    assert!(
        q.iter()
            .any(|c| matches!(c, WorkerCommand::DeleteLocalSibling(k) if k == &key)),
        "an ordinary close must replicate the forward delete, got {q:?}"
    );
}

/// Round 5 item 10: reverse imports normalize to (0,0) at the trust boundary.
/// Defense-in-depth (Go never sends stamped reverses today): a stamped
/// reverse would re-resolve a reply in a table chosen for the forward flow.
#[test]
fn reverse_import_normalizes_stamp_to_default() {
    use crate::protocol::SessionSyncRequest;
    use crate::server::helpers::build_synced_session_entry;
    use rustc_hash::FxHashMap;

    let (domain, check) = blue_stamp();
    let req_json = serde_json::json!({
        "operation": "upsert",
        "addr_family": 2,
        "protocol": 6,
        "src_ip": "8.8.8.8",
        "dst_ip": "10.0.61.102",
        "src_port": 443,
        "dst_port": 55068,
        "ingress_zone": "wan",
        "egress_zone": "lan",
        "ingress_zone_id": 2,
        "egress_zone_id": 1,
        "owner_rg_id": 1,
        "is_reverse": true,
        "generation": 10,
        "session_id": 77,
        "tunnel_discriminator": 0,
        "install_table_domain": domain,
        "install_table_check": check,
    });
    let req: SessionSyncRequest = serde_json::from_value(req_json).expect("request parses");
    let zones = FxHashMap::from_iter([
        ("lan".to_string(), crate::test_zone_ids::TEST_LAN_ZONE_ID),
        ("wan".to_string(), crate::test_zone_ids::TEST_WAN_ZONE_ID),
    ]);
    let entry = build_synced_session_entry(&req, &zones, 0).expect("import");
    assert_eq!(entry.decision.install_table_domain, 0);
    assert_eq!(entry.decision.install_table_check, 0);
}

/// Round 5 item 2: a (0,0) re-import with the id OMITTED (double-zero: no
/// identity from either field) preserves the stored stamp. Unknown means
/// "cannot order", and nothing re-stamps to default — so keep known-good.
/// (With the builder fallback, mirror-sourced resends carry the SessionID
/// and take the explicit same/new-incarnation paths above; this cell pins
/// the residual unknown rule, not the common case.)
#[test]
fn reimport_zero_stamp_omitted_id_preserves() {
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let mut first = synced_entry_for(
        &key,
        stamped_decision(unusable_resolution()),
        pbr_metadata(),
    );
    first.session_id = 77;
    assert!(sessions.upsert_synced_with_origin(first.into_session_install(NOW_NS), true));
    let mut resend = synced_entry_for(
        &key,
        unstamped_decision(unusable_resolution()),
        pbr_metadata(),
    );
    resend.session_id = 0;
    assert!(sessions.upsert_synced_with_origin(resend.into_session_install(NOW_NS), true));
    let (decision, _, _) = sessions.entry_with_origin(&key).expect("entry must exist");
    let (domain, check) = blue_stamp();
    assert_eq!(decision.install_table_domain, domain);
    assert_eq!(decision.install_table_check, check);
}

/// Colliding-ordinary-close fixture: worker holds live B while shared
/// holds dead A + live B on the same bare tuple (domains 7/8).
struct CollidingClose10512 {
    sessions: SessionTable,
    shared: SharedMaps,
    key_a: SessionKey,
    key_b: SessionKey,
    id_a: u64,
    id_b: u64,
    decision: SessionDecision,
}

fn colliding_close_fixture10512(octet: u8) -> CollidingClose10512 {
    let mut sessions = SessionTable::new();
    // TEST-NET tuples unique per cell: the tuple gate is process-global
    // and tests run in parallel — sharing pbr_key() flakes on permits.
    let mut base = pbr_key();
    base.src_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet));
    base.dst_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet));
    base.src_port = 45000 + octet as u16;
    let mut key_a = base.clone();
    key_a.routing_domain = 7;
    let mut key_b = base;
    key_b.routing_domain = 8;
    let decision = stamped_decision(unusable_resolution());
    assert!(sessions.install_with_protocol_with_origin(
        key_a.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::ForwardFlow,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    sessions.drain_deltas(64);
    let id_a = sessions.session_id_for(&key_a);
    assert_ne!(id_a, 0, "A must mint a live identity");
    sessions.delete(&key_a);
    assert!(sessions.install_with_protocol_with_origin(
        key_b.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::ForwardFlow,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    // Drain B's install delta: cells emit exactly one close each.
    sessions.drain_deltas(64);
    let id_b = sessions.session_id_for(&key_b);
    assert_ne!(id_b, 0, "B must mint a live identity");
    let shared = shared_maps();
    let mut entry_a = synced_entry_for(&key_a, decision, pbr_metadata());
    entry_a.session_id = id_a;
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &entry_a,
    );
    let mut entry_b = synced_entry_for(&key_b, decision, pbr_metadata());
    entry_b.session_id = id_b;
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &entry_b,
    );
    CollidingClose10512 {
        sessions,
        shared,
        key_a,
        key_b,
        id_a,
        id_b,
        decision,
    }
}

fn flush_handle10512() -> (
    Arc<ForwardingState>,
    RuntimeViewReader,
    Option<crate::event_stream::EventStreamWorkerHandle>,
    std::sync::mpsc::Receiver<crate::event_stream::EventFrame>,
) {
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let (handle, rx) = crate::event_stream::test_worker_handle_connected(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    (forwarding, channel.reader(), Some(handle), rx)
}

/// M1: a stale ordinary close (A closed, B live on the same bare tuple)
/// still retires shared-A exactly, replicates conditionally, and emits
/// its scoped close — while B stays live and B's later close flushes
/// normally. The explicit close carries the id captured at delete time.
#[test]
fn colliding_ordinary_close_retires_a_keeps_b10512() {
    let mut fx = colliding_close_fixture10512(201);
    let (forwarding, reader, handle, rx) = flush_handle10512();
    // Explicit-close production ordering with the M1 producer fix: the
    // id is captured BEFORE the (already done) delete and rides along.
    fx.sessions.emit_close_delta_with_origin(
        fx.key_a.clone(),
        fx.decision,
        pbr_metadata(),
        SessionOrigin::ForwardFlow,
        false,
        fx.id_a,
    );
    let deltas = fx.sessions.drain_deltas(64);
    assert_eq!(deltas.len(), 1);
    assert_eq!(
        deltas[0].session_id, fx.id_a,
        "explicit close must carry the captured id"
    );
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    flush_deltas_for_test(
        &deltas,
        &fx.shared,
        &peer_queue,
        &forwarding,
        &reader,
        &handle,
        Some(&mut fx.sessions),
    );
    assert!(
        !fx.shared
            .sessions
            .lock()
            .expect("lock")
            .contains_key(&fx.key_a),
        "stale ordinary close must retire shared-A"
    );
    assert!(
        fx.shared
            .sessions
            .lock()
            .expect("lock")
            .contains_key(&fx.key_b),
        "shared-B must survive A's close"
    );
    assert_ne!(
        fx.sessions.session_id_for(&fx.key_b),
        0,
        "worker-B must stay live"
    );
    assert!(
        std::iter::from_fn(|| rx.try_recv().ok()).count() == 2,
        "a handled stale close must emit its scoped HA + RT_FLOW pair"
    );
    let expected_rev = reverse_session_key(&fx.key_a, fx.decision.nat);
    // #15784: the stale-close producer must capture the companion
    // incarnation BEFORE removing the reverse shared entry. This fixture
    // publishes no shared reverse row, so the capture is 0 (uncaptured);
    // the worker then preserves any live companion rather than treating
    // 0 as a wildcard.
    let q = peer_queue.lock().expect("lock");
    assert!(
        q.iter().any(|c| matches!(c,
            WorkerCommand::DeleteLocalSiblingConditional { key, expected_id, companion, companion_expected_id }
            if key == &fx.key_a && *expected_id == fx.id_a && companion.as_ref() == Some(&expected_rev) && *companion_expected_id == 0)),
        "stale close must replicate conditionally with the derived companion, got {q:?}"
    );
    drop(q);
    // B's later close is live and flushes normally (no poisoning: the
    // shared fallback no longer sees a stranded A for this tuple).
    let id_b = fx.sessions.session_id_for(&fx.key_b);
    fx.sessions.delete(&fx.key_b);
    fx.sessions.emit_close_delta_with_origin(
        fx.key_b.clone(),
        fx.decision,
        pbr_metadata(),
        SessionOrigin::ForwardFlow,
        false,
        id_b,
    );
    let deltas_b = fx.sessions.drain_deltas(64);
    assert_eq!(deltas_b.len(), 1, "B's close must drain exactly one delta");
    // Fresh event handle: the test handle is rate-limited and already
    // carried A's pair; B's emit gets a clean channel.
    let (_, _, handle_b, rx_b) = flush_handle10512();
    flush_deltas_for_test(
        &deltas_b,
        &fx.shared,
        &peer_queue,
        &forwarding,
        &reader,
        &handle_b,
        Some(&mut fx.sessions),
    );
    assert!(
        !fx.shared
            .sessions
            .lock()
            .expect("lock")
            .contains_key(&fx.key_b),
        "B's later close must flush normally (no M1 poison)"
    );
    assert!(
        std::iter::from_fn(|| rx_b.try_recv().ok()).count() == 2,
        "B's close must emit its own pair"
    );
}

/// M1 fail-closed floor: an identity-less stale close (0, uncaptured)
/// cannot scope anything — it drops with the loss latch (resync heals
/// the peer) rather than touching exact-keyed rows it cannot verify.
#[test]
fn colliding_ordinary_close_without_identity_drops10512() {
    let mut fx = colliding_close_fixture10512(202);
    let (forwarding, reader, handle, rx) = flush_handle10512();
    fx.sessions.emit_close_delta_with_origin(
        fx.key_a.clone(),
        fx.decision,
        pbr_metadata(),
        SessionOrigin::ForwardFlow,
        false,
        0,
    );
    let deltas = fx.sessions.drain_deltas(64);
    let peer_queue: Arc<crate::afxdp::WorkerCommandQueue> = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    flush_deltas_for_test(
        &deltas,
        &fx.shared,
        &peer_queue,
        &forwarding,
        &reader,
        &handle,
        Some(&mut fx.sessions),
    );
    assert!(
        fx.shared
            .sessions
            .lock()
            .expect("lock")
            .contains_key(&fx.key_a),
        "identity-less stale close must not retire unverifiable rows"
    );
    assert!(
        std::iter::from_fn(|| rx.try_recv().ok()).count() == 0,
        "identity-less stale close must emit nothing"
    );
    assert!(
        peer_queue.lock().expect("lock").is_empty(),
        "identity-less stale close must replicate nothing"
    );
}

/// Manual release-mode churn measurement for #11299. It keeps 100k unrelated
/// rows in both local and shared tables while close checks and publishers
/// contend on the shared-session mutex. Run with:
/// `cargo test --release close_check_and_publish_churn_11299 -- --ignored --nocapture`
#[test]
#[ignore = "MEASUREMENT: manual loaded shared-session churn (#11299)"]
fn close_check_and_publish_churn_11299() {
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    struct PublisherDone(std::sync::Arc<AtomicUsize>);
    impl Drop for PublisherDone {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Release);
        }
    }

    const LIVE_ROWS: u32 = 100_000;
    const PUBLISHERS: usize = 4;
    const PUBLISHES_PER_WORKER: usize = 1_000;

    let close_key = pbr_key();
    let mut close_table = SessionTable::new();
    close_table.emit_close_delta_with_origin(
        close_key,
        unstamped_decision(unusable_resolution()),
        pbr_metadata(),
        SessionOrigin::ForwardFlow,
        false,
        0,
    );
    let close_delta = std::sync::Arc::new(
        close_table
            .drain_deltas(1)
            .pop()
            .expect("close delta was queued"),
    );

    let shared = std::sync::Arc::new(shared_maps());
    for index in 0..LIVE_ROWS {
        let mut key = pbr_key();
        key.src_ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000_u32 + index));
        key.src_port = index as u16;
        key.dst_port = 80;
        publish_shared_session(
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &synced_entry_for(
                &key,
                unstamped_decision(unusable_resolution()),
                pbr_metadata(),
            ),
        );
    }

    let publishers_remaining = std::sync::Arc::new(AtomicUsize::new(PUBLISHERS));
    let publisher_mutations_inflight = std::sync::Arc::new(AtomicUsize::new(0));
    let start_gate = std::sync::Arc::new(Barrier::new(PUBLISHERS + 2));
    let close_shared = std::sync::Arc::clone(&shared);
    let close_gate = std::sync::Arc::clone(&start_gate);
    let close_delta_for_worker = std::sync::Arc::clone(&close_delta);
    let close_remaining = std::sync::Arc::clone(&publishers_remaining);
    let close_mutations = std::sync::Arc::clone(&publisher_mutations_inflight);
    let close_worker = thread::spawn(move || {
        let mut local_sessions = SessionTable::new();
        for index in 0..LIVE_ROWS {
            let mut key = pbr_key();
            key.src_ip = IpAddr::V4(Ipv4Addr::from(0x0a00_0000_u32 + index));
            key.src_port = index as u16;
            key.dst_port = 80;
            assert!(local_sessions.install_with_protocol_with_origin(
                key,
                unstamped_decision(unusable_resolution()),
                pbr_metadata(),
                SessionOrigin::ForwardFlow,
                NOW_NS + u64::from(index),
                PROTO_TCP,
                0x18,
            ));
            if index % 256 == 255 {
                local_sessions.drain_deltas(256);
            }
        }
        local_sessions.drain_deltas(256);
        close_gate.wait();
        let started = Instant::now();
        let mut close_checks = 0usize;
        let mut overlapping_close_checks = 0usize;
        while close_remaining.load(Ordering::Acquire) > 0 {
            let overlapping_before = close_mutations.load(Ordering::Acquire) > 0;
            assert!(
                !super::super::session_delta::close_delta_is_stale_incarnation(
                    &close_delta_for_worker,
                    Some(&local_sessions),
                    &close_shared.sessions,
                    &close_shared.owner_rg_indexes,
                )
            );
            let overlapping_after = close_mutations.load(Ordering::Acquire) > 0;
            close_checks += 1;
            if overlapping_before || overlapping_after {
                overlapping_close_checks += 1;
            }
        }
        (started.elapsed(), close_checks, overlapping_close_checks)
    });

    let mut publish_workers = Vec::with_capacity(PUBLISHERS);
    for worker_id in 0..PUBLISHERS {
        let publish_shared = std::sync::Arc::clone(&shared);
        let publish_gate = std::sync::Arc::clone(&start_gate);
        let publishers_remaining = std::sync::Arc::clone(&publishers_remaining);
        let publisher_mutations = std::sync::Arc::clone(&publisher_mutations_inflight);
        publish_workers.push(thread::spawn(move || {
            let _counter_exempt = crate::afxdp::counter_test_lock::CounterExempt::new();
            let _publisher_done = PublisherDone(publishers_remaining);
            publish_gate.wait();
            let mut latencies = Vec::with_capacity(PUBLISHES_PER_WORKER);
            for sequence in 0..PUBLISHES_PER_WORKER {
                let identity =
                    0x0b00_0000_u32 + (worker_id * PUBLISHES_PER_WORKER + sequence) as u32;
                let mut key = pbr_key();
                key.src_ip = IpAddr::V4(Ipv4Addr::from(identity));
                key.src_port = identity as u16;
                key.dst_port = 80;
                let entry = synced_entry_for(
                    &key,
                    unstamped_decision(unusable_resolution()),
                    pbr_metadata(),
                );
                publisher_mutations.fetch_add(1, Ordering::AcqRel);
                let started = Instant::now();
                publish_shared_session(
                    &publish_shared.sessions,
                    &publish_shared.nat_sessions,
                    &publish_shared.forward_wire_sessions,
                    &publish_shared.owner_rg_indexes,
                    &entry,
                );
                latencies.push(started.elapsed());
                super::super::shared_ops::remove_shared_session(
                    &publish_shared.sessions,
                    &publish_shared.nat_sessions,
                    &publish_shared.forward_wire_sessions,
                    &publish_shared.owner_rg_indexes,
                    &key,
                );
                publisher_mutations.fetch_sub(1, Ordering::Release);
            }
            latencies
        }));
    }

    start_gate.wait();
    let started = Instant::now();
    let (close_elapsed, close_checks, overlapping_close_checks) =
        close_worker.join().expect("close worker completed");
    let mut publish_latencies = Vec::with_capacity(PUBLISHERS * PUBLISHES_PER_WORKER);
    for worker in publish_workers {
        publish_latencies.extend(worker.join().expect("publish worker completed"));
    }
    let elapsed = started.elapsed();
    assert_eq!(publish_latencies.len(), PUBLISHERS * PUBLISHES_PER_WORKER);
    assert!(close_checks > 0, "close checker did not run");
    assert!(
        overlapping_close_checks > 0,
        "close checks did not overlap publishing"
    );
    publish_latencies.sort_unstable();
    let p99 = publish_latencies[publish_latencies.len() * 99 / 100];
    let max = *publish_latencies.last().expect("publish samples exist");
    eprintln!(
        "loaded close churn: rows={LIVE_ROWS} close_checks={close_checks} \
         overlapping_close_checks={overlapping_close_checks} publishes={} elapsed_ms={} \
         close_checks_per_s={:.0} publish_p99_us={} publish_max_us={}",
        publish_latencies.len(),
        elapsed.as_millis(),
        close_checks as f64 / close_elapsed.as_secs_f64(),
        p99.as_micros(),
        max.as_micros(),
    );
    assert!(
        elapsed < Duration::from_secs(30),
        "indexed close checks starved concurrent publishes: {elapsed:?}"
    );
}

/// #13673: a transition-debt op is the deferred replay of a refused
/// Demote/Refresh worker command. If its re-resolve observes a terminal
/// TableUnavailable outcome (here: a valid `blue` stamp whose check is
/// corrupted), the deferred dispatch must arm this worker's install-table
/// purge exactly as the in-band WorkerCommand arms do -- otherwise the
/// stale entry is never purge-walked. Control: a live-table re-resolve
/// through the same debt path must not arm the purge.
#[test]
fn transition_debt_terminal_observation_arms_purge_13673() {
    const W_DEMOTE: u32 = 120;
    const W_REFRESH: u32 = 121;
    const W_CONTROL: u32 = 122;
    let forwarding = pbr_state();

    let run_debt = |worker_id: u32,
                    demote: bool,
                    ha: BTreeMap<i32, HAGroupRuntime>,
                    terminal: bool|
     -> SessionTable {
        crate::afxdp::worker_queue::clear_transition_debt(worker_id);
        let _ = super::take_install_table_purge_flag(worker_id);
        let mut sessions = SessionTable::new();
        let mut decision = stamped_decision(unusable_resolution());
        if terminal {
            decision.install_table_check = decision.install_table_check.wrapping_add(1);
        }
        assert!(sessions.install_with_protocol_with_origin(
            pbr_key(),
            decision,
            pbr_metadata(),
            SessionOrigin::SyncImport,
            NOW_NS,
            PROTO_TCP,
            0x18,
        ));
        if demote {
            crate::afxdp::worker_queue::record_transition_debt(worker_id, &[RG1], &[], false, 0);
        } else {
            crate::afxdp::worker_queue::record_transition_debt(worker_id, &[], &[RG1], false, 0);
        }
        let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        apply_worker_commands(
            &commands,
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            -1,
            -1,
            &forwarding,
            &ha,
            &Arc::new(ShardedNeighborMap::new()),
            worker_id,
            &mut VecDeque::new(),
        );
        sessions
    };

    // Demote arm: RG inactive so the demote survives the stale filter.
    let _ = run_debt(W_DEMOTE, true, inactive_ha(), true);
    assert!(
        super::take_install_table_purge_flag(W_DEMOTE),
        "terminal transition-debt Demote must arm the install-table purge (#13673)"
    );
    // Refresh arm: RG active so the refresh survives the stale filter.
    let _ = run_debt(W_REFRESH, false, active_ha(), true);
    assert!(
        super::take_install_table_purge_flag(W_REFRESH),
        "terminal transition-debt Refresh must arm the install-table purge (#13673)"
    );
    // Negative control: same debt demote, live `blue` table.
    let _ = run_debt(W_CONTROL, true, inactive_ha(), false);
    assert!(
        !super::take_install_table_purge_flag(W_CONTROL),
        "live-table transition-debt Demote must not arm the purge (#13673)"
    );
}

/// #13670: a fenced decline must preserve the live session's global state.
/// The shared entry carries a different stamp, so `remove_shared_session_if`
/// declines; NAT release and BPF steering/conntrack deletes must wait for the
/// fence instead of running ahead of it. Pre-fix this test observes the
/// steering delete and the released pool port despite the decline.
#[test]
fn purge_fence_decline_preserves_nat_and_bpf_state_13670() {
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    crate::afxdp::bpf_map::clear_session_map_writes();
    let channel = RuntimeViewChannel::default();
    let forwarding = Arc::new(pbr_state());
    publish_pbr_view(&channel, 7, forwarding.clone());
    let reader = channel.reader();
    let mut sessions = SessionTable::new();
    let key = pbr_key();
    let nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
        rewrite_src_port: Some(40000),
        ..NatDecision::default()
    };
    let mut decision = stamped_decision(unusable_resolution());
    decision.nat = nat;
    let mut forwarding = (*forwarding).clone();
    forwarding.source_nat_rules =
        crate::nat::parse_source_nat_rules(&[crate::SourceNATRuleSnapshot {
            name: "pool-snat".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "p".to_string(),
            pool_addresses: vec!["203.0.113.1/32".to_string()],
            port_low: 1024,
            port_high: 65535,
            ..crate::SourceNATRuleSnapshot::default()
        }]);
    crate::nat::reserve_synced_source_nat_allocation_for_worker(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        &key,
        nat,
        false,
        None,
        NOW_NS,
        0,
        crate::nat::SyncedSourceNatDomains::default(),
    );
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules)[0].used_ports,
        1,
        "precondition: the forward flow holds one pool port"
    );
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    let mut diverged = decision;
    diverged.install_table_domain = 12345;
    diverged.install_table_check = 999;
    let shared = shared_maps();
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, diverged, pbr_metadata()),
    );
    let mut purge_forwarding = rotated_blue_gone_state();
    purge_forwarding.source_nat_rules = forwarding.source_nat_rules.clone();
    let rotated = Arc::new(purge_forwarding);
    publish_pbr_view(&channel, 8, rotated.clone());
    let forwarding = Arc::new(forwarding);
    assert!(super::install_table_purge::install_table_purge_predicate(
        &rotated, &key, &decision,
    ));
    assert!(super::install_table_purge::install_table_purge_predicate(
        reader.load().forwarding(),
        &key,
        &decision,
    ));
    let session_map = SteeringMap::unshared_for_test(crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD);
    crate::afxdp::bpf_map::publish_live_session_entry(session_map, &key, nat, false)
        .expect("seed live steering rows");
    let seeded_writes = crate::afxdp::bpf_map::session_map_writes();
    assert!(
        !seeded_writes.is_empty(),
        "precondition: steering rows were seeded"
    );
    let seeded_row_count = seeded_writes.len();
    let mut purge = super::install_table_purge::InstallTablePurge::default();
    purge.arm(8);
    let mut evicted = Vec::new();
    let purged = purge.step(
        &mut sessions,
        session_map,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &shared.peer_worker_commands,
        &rotated,
        &reader,
        8,
        NOW_NS,
        0,
        &mut evicted,
    );
    assert_eq!(purged, 1);
    assert!(shared.sessions.lock().expect("lock").contains_key(&key));
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules)[0].used_ports,
        1,
        "fence decline must not release the live session's NAT port"
    );
    let writes = crate::afxdp::bpf_map::session_map_writes();
    assert_eq!(
        writes.len(),
        seeded_row_count,
        "a declined fence must preserve seeded steering rows without deletes"
    );
    assert!(
        writes.iter().all(|write| write.value.is_some()),
        "fence decline must not delete the live session's BPF steering rows"
    );

    // The same teardown still cleans resources when its shared fence accepts.
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        decision,
        pbr_metadata(),
        SessionOrigin::SyncImport,
        NOW_NS,
        PROTO_TCP,
        0x18,
    ));
    publish_shared_session(
        &shared.sessions,
        &shared.nat_sessions,
        &shared.forward_wire_sessions,
        &shared.owner_rg_indexes,
        &synced_entry_for(&key, decision, pbr_metadata()),
    );
    crate::afxdp::bpf_map::clear_session_map_writes();
    crate::afxdp::bpf_map::publish_live_session_entry(session_map, &key, nat, false)
        .expect("seed accepted-removal steering rows");
    let mut accepted_purge = super::install_table_purge::InstallTablePurge::default();
    accepted_purge.arm(8);
    let mut accepted_evictions = Vec::new();
    assert_eq!(
        accepted_purge.step(
            &mut sessions,
            session_map,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
            &shared.sessions,
            &shared.nat_sessions,
            &shared.forward_wire_sessions,
            &shared.owner_rg_indexes,
            &shared.peer_worker_commands,
            &rotated,
            &reader,
            8,
            NOW_NS,
            0,
            &mut accepted_evictions,
        ),
        1,
        "an accepted fence should purge the stale session"
    );
    assert!(!shared.sessions.lock().expect("lock").contains_key(&key));
    assert_eq!(
        crate::nat::source_nat_pool_statuses(&forwarding.source_nat_rules)[0].used_ports,
        0,
        "accepted removal must release the NAT port"
    );
    assert!(
        crate::afxdp::bpf_map::session_map_writes()
            .iter()
            .any(|write| write.value.is_none()),
        "accepted removal must delete the seeded BPF steering rows"
    );
}
