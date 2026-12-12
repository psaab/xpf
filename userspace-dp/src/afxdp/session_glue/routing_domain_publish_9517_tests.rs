//! #9517: bind the WIRING of the routing-domain demotion, not only the
//! predicate it calls.
//!
//! `uses_kernel_local_session_map_entry` is pinned by
//! `routing_domains_demote_kernel_local_to_redirect_9517` in `bpf_map_tests.rs`.
//! That cell cannot see a caller that hands the predicate the wrong flag: the
//! first mutation run severed `forwarding.has_routing_domains` at the worker
//! publish site and every test still passed, because the only effect is a BPF
//! map write and an unprivileged `cargo test` cannot create a map.
//!
//! These cells drive the REAL worker publish path against a map fd that is
//! valid-looking but never a map, and read what it ATTEMPTED to write through
//! the `SESSION_MAP_WRITES` seam in `bpf_map`. The syscalls fail, which is the
//! point: the recorder sees the write before the kernel refuses it.
//!
//! Scope: `publish_worker_session_map_entry` is the ONLY live consumer of the
//! flag. Every other threaded site reaches `publish_session_map_entry_for_session`,
//! which hardcodes `SessionOrigin::ForwardFlow`, so the peer-synced clause of the
//! predicate is false there and the flag cannot change what they publish today.

use super::*;
use crate::afxdp::bpf_map::{SessionMapWriteRecord, clear_session_map_writes, session_map_writes};
use crate::test_zone_ids::*;
use std::net::Ipv4Addr;

/// Not negative, so `publish_worker_session_map_entry` does not take its
/// `session_map.fd < 0` early return; never an open BPF map, so every syscall
/// fails harmlessly after the recorder has seen it.
const NOT_A_MAP_FD: c_int = i32::MAX;

pub(super) fn host_bound_key() -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1)),
        src_port: 40000,
        dst_port: 22,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn local_delivery() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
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
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn synced_forward_metadata() -> SessionMetadata {
    SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_TRUST_ZONE_ID,
    egress_zone: TEST_TRUST_ZONE_ID,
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

/// What the worker publish path attempts for one peer-synced, host-bound,
/// non-tunnel forward session — the exact shape the kernel-local predicate
/// selects — on a node whose forwarding state says `has_routing_domains`.
fn worker_publish_writes(
    has_routing_domains: bool,
    allow_replace_local: bool,
) -> Vec<SessionMapWriteRecord> {
    worker_publish_writes_for(host_bound_key(), has_routing_domains, allow_replace_local)
}

fn worker_publish_writes_for(
    key: SessionKey,
    has_routing_domains: bool,
    allow_replace_local: bool,
) -> Vec<SessionMapWriteRecord> {
    let forwarding = ForwardingState {
        has_routing_domains,
        ..ForwardingState::default()
    };
    clear_session_map_writes();
    publish_worker_session_map_entry(
        SteeringMap::unshared_for_test(NOT_A_MAP_FD),
        &forwarding,
        &key,
        local_delivery(),
        &synced_forward_metadata(),
        SessionOrigin::SyncImport,
        allow_replace_local,
    );
    session_map_writes()
}

/// #16026: the worker publish path must read THIS node's
/// `has_multiple_zones` and demote the same way. Driven through the real
/// publish path against the recorder, so a call site that hands the
/// predicate the wrong flag is visible.
fn worker_publish_writes_multi_zone(has_multiple_zones: bool) -> Vec<SessionMapWriteRecord> {
    let forwarding = ForwardingState {
        has_multiple_zones,
        ..ForwardingState::default()
    };
    clear_session_map_writes();
    publish_worker_session_map_entry(
        SteeringMap::unshared_for_test(NOT_A_MAP_FD),
        &forwarding,
        &host_bound_key(),
        local_delivery(),
        &synced_forward_metadata(),
        SessionOrigin::SyncImport,
        false,
    );
    session_map_writes()
}

fn pass_to_kernel_writes(writes: &[SessionMapWriteRecord]) -> usize {
    writes
        .iter()
        .filter(|w| w.value == Some(USERSPACE_SESSION_ACTION_PASS_TO_KERNEL))
        .count()
}

fn deletes(writes: &[SessionMapWriteRecord]) -> usize {
    writes.iter().filter(|w| w.value.is_none()).count()
}

/// #9560 round 3: the kernel-local publish must not DELETE before it writes.
///
/// The path used to release the entry's whole old row set before attempting the new
/// publish. If either write then failed, the session was left with no rows at all — the
/// failure-safe migration `publish_entry` exists to provide (release the rows the new
/// decision does not name, and only after every write succeeded) was bypassed by the one
/// path that needed it. Ordering is what makes that observable without injecting a write
/// failure: no delete may precede the first write.
#[test]
fn the_kernel_local_publish_writes_before_it_deletes_9560() {
    // has_routing_domains=FALSE is the KERNEL-LOCAL branch. With routing domains the
    // #9517 demotion publishes REDIRECT instead, so `true` never reaches the path this
    // cell is NAMED for — and the cell passed `true`. Measured: the mutant that
    // restores the pre-delete SURVIVED against `true`, because its
    // `if uses_kernel_local { .. }` never executed.
    let writes = worker_publish_writes(false, false);
    assert_eq!(
        pass_to_kernel_writes(&writes),
        1,
        "FIXTURE: the publish must take the KERNEL-LOCAL branch, or this cell is named \
         for a path it never executes — which is exactly how it went green over a \
         restored pre-delete. Writes: {writes:?}"
    );
    let first_write = writes.iter().position(|w| w.value.is_some());
    let first_delete = writes.iter().position(|w| w.value.is_none());
    assert!(
        first_write.is_some(),
        "fixture: the publish must write at least one row, or the ordering below is \
         vacuous. Writes: {writes:?}"
    );
    if let Some(delete_at) = first_delete {
        assert!(
            delete_at > first_write.expect("write"),
            "a row was DELETED before the new row set was written: a failed write then \
             leaves the session with no rows at all (#9560 round 3). Writes: {writes:?}"
        );
    }
}

#[test]
fn the_worker_publish_reads_this_nodes_routing_domain_flag_9517() {
    let single_instance = worker_publish_writes(false, false);
    assert_eq!(
        pass_to_kernel_writes(&single_instance),
        1,
        "control: on a node WITHOUT routing domains this session must be \
         published PASS_TO_KERNEL, or the fixture never reaches the kernel-local \
         branch and every assertion below is vacuous. Writes: {single_instance:?}"
    );

    let multi_instance = worker_publish_writes(true, false);
    assert_eq!(
        pass_to_kernel_writes(&multi_instance),
        0,
        "with routing domains the 40-byte steering key cannot tell two domains \
         apart, so a PASS_TO_KERNEL row here would overwrite another domain's \
         REDIRECT row and hand its packets to the kernel past zone policy. The \
         worker publish must read THIS node's `has_routing_domains` and demote \
         to REDIRECT (#9517). Writes: {multi_instance:?}"
    );
    assert!(
        multi_instance.iter().any(
            |w| w.key == host_bound_key() && w.value == Some(USERSPACE_SESSION_ACTION_REDIRECT)
        ),
        "the demoted session must still be PUBLISHED, as REDIRECT — demotion \
         routes it through the helper, it must not drop the steering row. \
         Writes: {multi_instance:?}"
    );
    assert_eq!(
        deletes(&multi_instance),
        0,
        "the kernel-local verdict also decides whether a stale live row is \
         DELETED before the publish. A demoted session has no kernel-local row \
         to replace, so a delete here means that verdict was computed without \
         the routing-domain flag — a window with NO steering row for the tuple \
         on every republish (#9517). Writes: {multi_instance:?}"
    );
}

/// The forced-live-redirect branch (`allow_replace_local`) must reach the same
/// answer. With routing domains both branches publish REDIRECT, so this cell
/// pins the OUTCOME, not which branch produced it.
#[test]
fn a_replace_local_publish_is_demoted_the_same_way_9517() {
    let multi_instance = worker_publish_writes(true, true);
    assert_eq!(
        pass_to_kernel_writes(&multi_instance),
        0,
        "a replace-local publish on a routing-domain node must not write \
         PASS_TO_KERNEL either (#9517). Writes: {multi_instance:?}"
    );
    assert_eq!(
        deletes(&multi_instance),
        0,
        "and must not delete the live row first (#9517). Writes: {multi_instance:?}"
    );
}

/// The GRE arm needs no routing domains: on a SINGLE-instance node the worker
/// publish must still demote a session whose key carries a tunnel discriminator,
/// because the steering row it would write is shared with every other tunnel
/// between the same endpoints. Driven through the real publish path so the KEY
/// the path hands the predicate is bound, not only the predicate.
#[test]
fn a_keyed_gre_session_is_demoted_on_a_single_instance_node_9517() {
    let plain = worker_publish_writes_for(host_bound_key(), false, false);
    assert_eq!(
        pass_to_kernel_writes(&plain),
        1,
        "control: the same session with no discriminator is published PASS_TO_KERNEL \
         on a single-instance node, or the demotion below is vacuous. Writes: {plain:?}"
    );
    let keyed = SessionKey {
        protocol: 47,
        src_port: 0,
        dst_port: 0,
        discriminator: crate::session::TunnelDiscriminator::Keyed(7),
        ..host_bound_key()
    };
    let writes = worker_publish_writes_for(keyed.clone(), false, false);
    assert_eq!(
        pass_to_kernel_writes(&writes),
        0,
        "two keyed GRE tunnels between one endpoint pair share one 40-byte steering \
         row on ANY node, so this session must be published REDIRECT (#9517). \
         Writes: {writes:?}"
    );
    assert!(
        writes
            .iter()
            .any(|w| w.key == keyed && w.value == Some(USERSPACE_SESSION_ACTION_REDIRECT)),
        "and still PUBLISHED, as REDIRECT. Writes: {writes:?}"
    );
    assert_eq!(
        deletes(&writes),
        0,
        "with no stale kernel-local row deleted first. Writes: {writes:?}"
    );
}

/// #16026: the same wiring for the zone arm — the worker publish must
/// read `has_multiple_zones` from THIS node's forwarding state.
#[test]
fn the_worker_publish_reads_this_nodes_multiple_zones_flag_16026() {
    let single_zone = worker_publish_writes_multi_zone(false);
    assert_eq!(
        pass_to_kernel_writes(&single_zone),
        1,
        "control: on a single-zone node this session must be published \
         PASS_TO_KERNEL, or the fixture never reaches the kernel-local \
         branch. Writes: {single_zone:?}"
    );
    let multi_zone = worker_publish_writes_multi_zone(true);
    assert_eq!(
        pass_to_kernel_writes(&multi_zone),
        0,
        "with multiple zones the 40-byte steering key cannot tell two \
         zones apart, so a PASS_TO_KERNEL row here would be honoured for \
         a packet arriving in another zone on a shared netdev. The worker \
         publish must demote to REDIRECT (#16026). Writes: {multi_zone:?}"
    );
    assert!(
        multi_zone.iter().any(
            |w| w.key == host_bound_key() && w.value == Some(USERSPACE_SESSION_ACTION_REDIRECT)
        ),
        "the demoted session must still be PUBLISHED, as REDIRECT. \
         Writes: {multi_zone:?}"
    );
    assert_eq!(deletes(&multi_zone), 0, "with no stale row deleted first. Writes: {multi_zone:?}");
}

/// #16026 fold: a PASS row published under single-zone state must be
/// demoted when the node rotates to multi-zone — the publish-side flag
/// alone only governs NEW publishes, so without this sweep the stale
/// zoneless row lives until its session ends. Drives the REAL sweep
/// (`demote_kernel_local_sessions_for_multiple_zones`) over a session
/// table holding one peer-synced LocalDelivery entry, against the
/// recorder: the sweep must attempt REDIRECT for that key, no PASS,
/// and the no-transition control must attempt nothing.
#[test]
fn single_to_multi_zone_rotation_demotes_published_pass_16026() {
    use crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD;
    let mut sessions = SessionTable::new();
    let key = host_bound_key();
    assert!(sessions.install_with_protocol_with_origin(
        key.clone(),
        local_delivery(),
        synced_forward_metadata(),
        SessionOrigin::SyncImport,
        1,
        PROTO_TCP,
        TCP_FLAG_SYN,
    ));
    let multi_forwarding = ForwardingState {
        has_multiple_zones: true,
        ..ForwardingState::default()
    };
    let ha_state = BTreeMap::new();

    // No transition: nothing is republished.
    clear_session_map_writes();
    let not_demoted = demote_kernel_local_sessions_for_multiple_zones(
        &sessions,
        SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
        &multi_forwarding,
        &ha_state,
        1,
        false,
    );
    assert_eq!(not_demoted, 0, "no transition must demote nothing");
    assert!(
        session_map_writes().is_empty(),
        "no transition must write nothing, got {:?}",
        session_map_writes()
    );

    // Transition: the already-published entry is republished REDIRECT.
    clear_session_map_writes();
    let demoted = demote_kernel_local_sessions_for_multiple_zones(
        &sessions,
        SteeringMap::unshared_for_test(RECORDER_ONLY_MAP_FD),
        &multi_forwarding,
        &ha_state,
        1,
        true,
    );
    assert_eq!(demoted, 1, "the one peer-synced LocalDelivery session must demote");
    let writes = session_map_writes();
    assert_eq!(
        pass_to_kernel_writes(&writes),
        0,
        "the demotion must not re-write PASS. Writes: {writes:?}"
    );
    assert!(
        writes.iter().any(|w| w.key == key
            && w.value == Some(USERSPACE_SESSION_ACTION_REDIRECT)),
        "the demotion must republish the entry as REDIRECT. Writes: {writes:?}"
    );
}
