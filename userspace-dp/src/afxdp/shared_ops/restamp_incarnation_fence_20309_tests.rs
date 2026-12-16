//! #20309: incarnation fencing on `rev_packets`, single/batch handshake
//! Established restamps, and forward-wire alias handshake restamps.

use super::*;
use crate::nat::NatDecision;
use crate::session::{SessionDecision, SessionKey, SessionMetadata, SessionOrigin, TcpHandshakeState};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

fn test_key_and_nat() -> (SessionKey, NatDecision) {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 2, 20)),
        src_port: 44444,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10))),
        rewrite_src_port: Some(55555),
        ..NatDecision::default()
    };
    (key, nat)
}

fn test_resolution() -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 12,
        tx_ifindex: 12,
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

fn test_metadata(is_reverse: bool) -> SessionMetadata {
    SessionMetadata {
        ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        nat_scope_ifindex: None,
        peer_egress_ifindex: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse,
        forward_wire_alias_origin: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
    }
}

fn make_opening_entry(
    key: SessionKey,
    nat: NatDecision,
    session_id: u64,
    is_reverse: bool,
) -> SyncedSessionEntry {
    SyncedSessionEntry {
        key,
        decision: SessionDecision {
            resolution: test_resolution(),
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: test_metadata(is_reverse),
        origin: SessionOrigin::ForwardFlow,
        protocol: crate::ip_proto::PROTO_TCP,
        tcp_flags: crate::tcp_flags::TCP_SYN,
        generation: 0,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Opening.to_wire(),
        source_nat_static: None,
        pptp_call_ids: 0,
        fwd_packets: 1,
        rev_packets: 0,
        last_activity_ns: 1_000,
        last_served_ns: 0,
        sibling_last_seen_ns: 0,
        persistent_lease_hold: None,
        leak_incarnation: 0,
        created_ns: 1_000,
        expires_after_ns: 20_000_000_000,
        seen_rg_epoch: 0,
        first_held_ns: 0,
        materialized_workers: 0,
    }
}

#[test]
fn stale_incarnation_rev_packets_and_handshake_restamp_fenced_20309() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let wire_map: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
        Arc::new(Mutex::new(FastMap::default()));
    let (fwd_key, nat) = test_key_and_nat();
    let rev_key = crate::session::reverse_session_key(&fwd_key, nat);
    let wire_key = crate::session::forward_wire_key(&fwd_key, nat);
    let s1 = 0x0001_0000_0000_0011u64;
    let s2 = 0x0001_0000_0000_0022u64;
    let opening = TcpHandshakeState::Opening.to_wire();

    let fwd_s2 = make_opening_entry(fwd_key.clone(), nat, s2, false);
    let rev_s2 = make_opening_entry(rev_key.clone(), nat, s2, true);
    shared.insert(fwd_key.clone(), fwd_s2.clone());
    shared.insert(rev_key.clone(), rev_s2);
    wire_map
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(wire_key.clone(), fwd_s2);

    // Stale worker retaining established S1 invokes all three follow-up restamps.
    restamp_shared_rev_packets_for_incarnation(&shared, &fwd_key, nat, s1, 42);
    restamp_shared_handshake_established_for_incarnation(&shared, &fwd_key, nat, s1);
    let alias_changed = restamp_shared_forward_wire_established_for_incarnations(
        &wire_map,
        &[(fwd_key.clone(), nat, s1)],
    );
    assert!(alias_changed.is_empty(), "stale S1 must not promote S2 wire alias");

    shared.with_entry(&fwd_key, |e| {
        let e = e.expect("fwd S2");
        assert_eq!(e.session_id, s2);
        assert_eq!(e.rev_packets, 0, "stale S1 must not stamp rev_packets onto S2");
        assert_eq!(e.tcp_handshake_state, opening, "stale S1 must leave S2 Opening");
        assert_eq!(e.expires_after_ns, 20_000_000_000);
    });
    shared.with_entry(&rev_key, |e| {
        let e = e.expect("rev S2");
        assert_eq!(e.rev_packets, 0);
        assert_eq!(e.tcp_handshake_state, opening);
    });
    let wire_guard = wire_map.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(wire_guard.get(&wire_key).expect("wire S2").tcp_handshake_state, opening);
}

#[test]
fn stale_incarnation_batch_and_same_incarnation_restamp_20309() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let wire_map: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>> =
        Arc::new(Mutex::new(FastMap::default()));
    let (fwd_key, nat) = test_key_and_nat();
    let rev_key = crate::session::reverse_session_key(&fwd_key, nat);
    let wire_key = crate::session::forward_wire_key(&fwd_key, nat);
    let s1 = 0x0002_0000_0000_0001u64;
    let s2 = 0x0002_0000_0000_0002u64;
    let opening = TcpHandshakeState::Opening.to_wire();
    let established = TcpHandshakeState::Established.to_wire();

    let fwd_s2 = make_opening_entry(fwd_key.clone(), nat, s2, false);
    let rev_s2 = make_opening_entry(rev_key.clone(), nat, s2, true);
    shared.insert(fwd_key.clone(), fwd_s2.clone());
    shared.insert(rev_key.clone(), rev_s2);
    wire_map
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(wire_key.clone(), fwd_s2);

    // Periodic ct_slice batch with stale S1 must NOT advance S2.
    let stale_batch = restamp_shared_handshakes_established_for_incarnations(
        &shared,
        &[(fwd_key.clone(), nat, s1)],
    );
    assert!(stale_batch.is_empty());
    shared.with_entry(&fwd_key, |e| {
        assert_eq!(e.expect("fwd").tcp_handshake_state, opening);
    });

    // Matching S2 DOES advance forward, reverse, rev_packets, and wire alias.
    restamp_shared_rev_packets_for_incarnation(&shared, &fwd_key, nat, s2, 7);
    let live_batch = restamp_shared_handshakes_established_for_incarnations(
        &shared,
        &[(fwd_key.clone(), nat, s2)],
    );
    assert_eq!(live_batch.len(), 1);
    let alias_live = restamp_shared_forward_wire_established_for_incarnations(
        &wire_map,
        &[(fwd_key.clone(), nat, s2)],
    );
    assert_eq!(alias_live.len(), 1);

    shared.with_entry(&fwd_key, |e| {
        let e = e.expect("fwd S2");
        assert_eq!(e.rev_packets, 7);
        assert_eq!(e.tcp_handshake_state, established);
        assert_eq!(e.expires_after_ns, 0);
    });
    shared.with_entry(&rev_key, |e| {
        let e = e.expect("rev S2");
        assert_eq!(e.rev_packets, 7);
        assert_eq!(e.tcp_handshake_state, established);
        assert_eq!(e.expires_after_ns, 0);
    });
    let wire_guard = wire_map.lock().unwrap_or_else(|e| e.into_inner());
    let wire_entry = wire_guard.get(&wire_key).expect("wire S2");
    assert_eq!(wire_entry.tcp_handshake_state, established);
    assert_eq!(wire_entry.expires_after_ns, 0);
}
