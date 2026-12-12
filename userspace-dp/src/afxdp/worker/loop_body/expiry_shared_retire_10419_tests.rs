use super::*;
use crate::afxdp::shared_ops::publish_shared_session;
use crate::afxdp::types::SharedSessionOwnerRgIndexes;
use crate::afxdp::worker::SyncedSessionEntry;
use crate::nat::NatDecision;
use crate::session::{ExpiredSession, SessionDecision, SessionKey, SessionMetadata, SessionOrigin};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

// These cells bind the #10419 retirement predicate to both pieces of identity
// carried by the local expiry record. A revert that removes only the helper
// call, drops the session-id fence, or broadens it to ordinary origins goes RED.
type SharedMap = Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>;

struct SharedMaps {
    sessions: std::sync::Arc<crate::afxdp::ShardedSharedSessions>,
    nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    owner_rg_indexes: SharedSessionOwnerRgIndexes,
}

impl SharedMaps {
    fn new() -> Self {
        Self {
            sessions: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            nat_sessions: Arc::new(Mutex::new(FastMap::default())),
            forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            owner_rg_indexes: SharedSessionOwnerRgIndexes::default(),
        }
    }

    fn publish(&self, entry: &SyncedSessionEntry) {
        publish_shared_session(
            &self.sessions,
            &self.nat_sessions,
            &self.forward_wire_sessions,
            &self.owner_rg_indexes,
            entry,
        );
    }
}

fn key(src_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port,
        dst_port: 5201,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn decision() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 50, 1))),
            neighbor_mac: Some([0, 1, 2, 3, 4, 5]),
            src_mac: Some([6, 7, 8, 9, 10, 11]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn metadata() -> SessionMetadata {
    SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
    egress_zone: 2,
    ingress_zone_check: 0,
    egress_zone_check: 0,
    ingress_ifindex: 0,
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
    nat_scope_ifindex: None, }
}

fn entry(key: SessionKey, origin: SessionOrigin, session_id: u64) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,  sibling_last_seen_ns: 0, last_served_ns: 0, key,
    decision: decision(),
    metadata: metadata(),
    leak_incarnation: 0,
    origin,
    protocol: PROTO_TCP,
    tcp_flags: 0x10,
    generation: 0,
    session_id,
    tcp_close_class: 0, tcp_handshake_state: 0, rev_packets: 0u64, fwd_packets: 0, pptp_call_ids: 0,
            persistent_lease_hold: None,
    source_nat_static: None, }
}

fn expired(entry: &SyncedSessionEntry) -> ExpiredSession {
    ExpiredSession {
        key: entry.key.clone(),
        decision: entry.decision,
        metadata: entry.metadata.clone(),
        persistent_lease_hold: None,
        origin: entry.origin,
        session_id: entry.session_id,
        close_class: 0,
        install_epoch: 0,
        overflow_close: None,
    }
}

fn retire(maps: &SharedMaps, entries: &[ExpiredSession]) {
    super::retire_expired_missing_neighbor_seeds(
        entries,
        &maps.sessions,
        &maps.nat_sessions,
        &maps.forward_wire_sessions,
        &maps.owner_rg_indexes,
    );
}

#[test]
fn expired_missing_neighbor_seed_retires_shared_wire_state_10419() {
    let maps = SharedMaps::new();
    let seed = entry(key(5201), SessionOrigin::MissingNeighborSeed, 41);
    maps.publish(&seed);

    retire(&maps, &[expired(&seed)]);

    assert!(
        maps.sessions.lock_recover_for_test()
            .get(&seed.key)
            .is_none(),
        "the expired seed's primary shared row must be removed"
    );
    assert!(
        crate::afxdp::shared_ops::lock_shared_recover(&maps.nat_sessions)
            .values()
            .all(|candidate| candidate.session_id != seed.session_id),
        "the expired seed's shared NAT aliases must be removed"
    );
    assert!(
        crate::afxdp::shared_ops::lock_shared_recover(&maps.forward_wire_sessions)
            .values()
            .all(|candidate| candidate.session_id != seed.session_id),
        "the expired seed's shared wire aliases must be removed"
    );
}

#[test]
fn seed_retirement_preserves_same_key_replacement_10419() {
    let maps = SharedMaps::new();
    let key = key(5202);
    let expired_seed = entry(key.clone(), SessionOrigin::MissingNeighborSeed, 41);
    let replacement = entry(key, SessionOrigin::MissingNeighborSeed, 42);
    maps.publish(&expired_seed);
    maps.publish(&replacement);

    retire(&maps, &[expired(&expired_seed)]);

    let stored = maps.sessions.lock_recover_for_test()
        .get(&replacement.key)
        .cloned()
        .expect("same-key replacement must remain published");
    assert_eq!(stored.session_id, replacement.session_id);
    assert_eq!(stored.origin, replacement.origin);
}

#[test]
fn seed_retirement_preserves_same_id_non_seed_replacement_10419() {
    let maps = SharedMaps::new();
    let replacement = entry(key(5203), SessionOrigin::ForwardFlow, 41);
    maps.publish(&replacement);

    let expired_seed = entry(
        replacement.key.clone(),
        SessionOrigin::MissingNeighborSeed,
        replacement.session_id,
    );
    retire(&maps, &[expired(&expired_seed)]);

    let stored = maps.sessions.lock_recover_for_test()
        .get(&replacement.key)
        .cloned()
        .expect("a non-seed same-id replacement must remain published");
    assert_eq!(stored.origin, SessionOrigin::ForwardFlow);
    assert_eq!(stored.session_id, replacement.session_id);
}

/// #10419 wiring guard: the helper cells above bind seed retirement, while
/// this production-order pin binds the worker bridge that drains ordinary
/// expiry Close deltas before the next poll. Removing the bridge or moving
/// seed retirement after resource teardown makes this cell RED.
///
/// #13075: the expiry walk moved verbatim into
/// `run_session_housekeeping` (housekeeping.rs), which `worker_loop` calls
/// before `poll_binding` every tick. The ordered steps are therefore read
/// from housekeeping.rs, and mod.rs is pinned to call the housekeeping fn
/// before the poll — the same production order, one module boundary over.
#[test]
fn worker_loop_orders_expiry_teardown_before_poll_10419() {
    let src = include_str!("housekeeping.rs");
    let executable_lines: Vec<_> = src
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .collect();
    let expiry = executable_lines
        .iter()
        .position(|line| line.starts_with("let expired_entries = sessions.expire_stale_entries_ha"))
        .expect("worker loop must run the expiry walk");
    let retire = executable_lines
        .iter()
        .position(|line| line.starts_with("retire_expired_missing_neighbor_seeds("))
        .expect("worker loop must retire published seed state");
    // #18831: a93d83a400 (#13814) made the reap return deferred conntrack
    // deletes, so the call is now `let deferred_conntrack_deletes =
    // reap_expired_sessions(` and no longer starts the trimmed line.
    let reap = executable_lines
        .iter()
        .position(|line| line.contains("= reap_expired_sessions("))
        .expect("worker loop must reap expiry resources");
    // #19026 (cycle 2): the ring drain is `drain_ring_bounded` (which runs
    // `drain_and_flush_all_impl`, parking a blocked head at the RX bound), and
    // the overflow suffix is flushed only after it.
    let drain = executable_lines
        .iter()
        .enumerate()
        .skip(reap)
        .find(|(_, line)| line.starts_with("if drain_ring_bounded("))
        .map(|(index, _)| index)
        .expect("worker loop must drain expiry teardown");
    let overflow = executable_lines
        .iter()
        .enumerate()
        .skip(drain)
        .find(|(_, line)| line.starts_with("let Some(rest) = flush_overflow_chunks("))
        .map(|(index, _)| index)
        .expect("worker loop must flush the retained expiry overflow records");
    let helper = executable_lines
        .iter()
        .position(|line| line.starts_with("fn drain_ring_bounded("))
        .expect("the bounded ring drain must exist");
    assert!(
        executable_lines
            .iter()
            .skip(helper)
            .take_while(|line| !line.starts_with("fn flush_overflow_chunks("))
            .any(|line| line.starts_with("let _ = drain_and_flush_all_impl(")),
        "the bounded ring drain must drain and flush the ring"
    );
    assert!(
        expiry < retire && retire < reap && reap < drain && drain < overflow,
        "expiry must retire seeds, reap resources, drain Close deltas, then flush overflow"
    );
    // The poll half of the original pin: housekeeping must run before the
    // per-tick `poll_binding` sweep in the loop that calls it.
    let loop_src = include_str!("mod.rs");
    let loop_lines: Vec<_> = loop_src
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//"))
        .collect();
    let housekeeping = loop_lines
        .iter()
        .position(|line| line.starts_with("if run_session_housekeeping("))
        .expect("worker loop must call session housekeeping");
    let poll = loop_lines
        .iter()
        .position(|line| line.starts_with("if poll_binding("))
        .expect("worker loop must poll bindings");
    assert!(
        housekeeping < poll,
        "session housekeeping (expiry teardown) must run before poll_binding"
    );
}

/// #19147: the missing-neighbor seed retire removes the seed's shared entry,
/// and so must release the coordinator's steering claim on its rows (#9560
/// round 3). The index set carries a coordinator steering handle, as
/// `Coordinator::new` attaches one, over the recorder-only steering map.
#[test]
fn seed_retirement_releases_the_coordinator_steering_claim_19147() {
    use crate::afxdp::bpf_map::{RECORDER_ONLY_MAP_FD, SteeringHolder, SteeringRowOwners};
    let maps = SharedMaps::new();
    let owners = Arc::new(SteeringRowOwners::default());
    let bpf_maps = Arc::new(arc_swap::ArcSwap::from_pointee(crate::afxdp::coordinator::BpfMaps {
        session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
            fd: RECORDER_ONLY_MAP_FD,
        }),
        ..Default::default()
    }));
    maps.owner_rg_indexes
        .attach_coordinator_steering(Arc::clone(&owners), bpf_maps);
    let seed = entry(key(5209), SessionOrigin::MissingNeighborSeed, 49);
    maps.publish(&seed);
    crate::afxdp::bpf_map::publish_session_map_entry_for_session(
        crate::afxdp::bpf_map::SteeringMap {
            fd: RECORDER_ONLY_MAP_FD,
            owners: &owners,
            holder: SteeringHolder::Coordinator,
        },
        &seed.key,
        seed.decision,
        &seed.metadata,
        false,
        false,
    )
    .expect("FIXTURE: the coordinator claim must publish");
    assert!(
        owners.held_row_count_for(&seed.key, SteeringHolder::Coordinator) > 0,
        "FIXTURE: the coordinator must hold the seed's rows"
    );

    retire(&maps, &[expired(&seed)]);

    assert!(
        maps.sessions.lock_recover_for_test()
            .get(&seed.key)
            .is_none(),
        "FIXTURE: the expired seed's shared row must be removed"
    );
    assert_eq!(
        owners.held_row_count_for(&seed.key, SteeringHolder::Coordinator),
        0,
        "the seed retire's removal must release the coordinator's steering claim"
    );
}
