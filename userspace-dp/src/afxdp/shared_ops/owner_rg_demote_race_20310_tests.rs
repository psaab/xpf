//! #20310: prove `demote_shared_owner_rgs` re-checks `entry.metadata.owner_rg_id`
//! under each row's shard lock so a key republished to an active RG between
//! index snapshot and shard lock is never demoted or stripped of authority/clocks.

use super::owner_rg::BEFORE_DEMOTE_ENTRY_LOCK_20310;
use super::*;
use crate::nat::NatDecision;
use crate::session::{SessionDecision, SessionKey, SessionMetadata, SessionOrigin};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

fn test_entry(src_port: u16, owner_rg_id: i32, session_id: u64) -> SyncedSessionEntry {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 10, 2, 2)),
        src_port,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))),
        rewrite_src_port: Some(src_port.wrapping_add(1000)),
        ..NatDecision::default()
    };
    SyncedSessionEntry {
        key,
        decision: SessionDecision {
            resolution: ForwardingResolution {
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
            },
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: SessionMetadata {
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            nat_scope_ifindex: None,
            peer_egress_ifindex: None,
            owner_rg_id,
            fabric_ingress: false,
            is_reverse: false,
            forward_wire_alias_origin: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
        },
        origin: SessionOrigin::ForwardFlow,
        protocol: crate::ip_proto::PROTO_TCP,
        tcp_flags: crate::tcp_flags::TCP_ACK,
        generation: 0,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(),
        source_nat_static: None,
        pptp_call_ids: 0,
        fwd_packets: 10,
        rev_packets: 5,
        last_activity_ns: 5_000,
        last_served_ns: 5_000,
        sibling_last_seen_ns: 0,
        persistent_lease_hold: None,
        leak_incarnation: 0,
        created_ns: 1_000,
        expires_after_ns: 0,
        seen_rg_epoch: 0,
        first_held_ns: 0,
        materialized_workers: 0,
    }
}

#[test]
fn demote_skips_row_republished_to_active_rg_between_snapshot_and_lock_20310() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let nat_map = Arc::new(Mutex::new(FastMap::default()));
    let wire_map = Arc::new(Mutex::new(FastMap::default()));
    let indexes = SharedSessionOwnerRgIndexes::default();
    let forwarding = ForwardingState::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());

    let r1_entry = test_entry(41000, 1, 101);
    let key = r1_entry.key.clone();
    let r2_entry = test_entry(41000, 2, 202);

    publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &r1_entry);
    indexes
        .unowned_local_authority
        .mark_key_under_shared_lock(&key);
    indexes
        .live_served_clocks
        .publish_forward(&key, 101, SessionOrigin::SharedPromote, 9_999);

    // Interleave: between owner_rg_session_keys(&[1]) and with_entry_mut(&key),
    // republish `key` under active RG 2 with fresh authority and live-served clock.
    let shared_c = Arc::clone(&shared);
    let nat_c = Arc::clone(&nat_map);
    let wire_c = Arc::clone(&wire_map);
    let indexes_c = indexes.clone();
    let r2_c = r2_entry.clone();
    BEFORE_DEMOTE_ENTRY_LOCK_20310.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_k: &SessionKey| {
            publish_shared_session(&shared_c, &nat_c, &wire_c, &indexes_c, &r2_c);
            indexes_c
                .unowned_local_authority
                .mark_key_under_shared_lock(&r2_c.key);
            indexes_c.live_served_clocks.publish_forward(
                &r2_c.key,
                202,
                SessionOrigin::SharedPromote,
                12_345,
            );
        }));
    });

    demote_shared_owner_rgs(
        &shared,
        &nat_map,
        &wire_map,
        &indexes,
        &forwarding,
        &dynamic_neighbors,
        &[1],
    );

    shared.with_entry(&key, |entry| {
        let entry = entry.expect("R2 row must remain present");
        assert_eq!(entry.metadata.owner_rg_id, 2);
        assert_eq!(
            entry.origin,
            SessionOrigin::ForwardFlow,
            "R1 demotion must NOT rewrite R2 row to SyncImport (#20310)"
        );
    });
    assert!(
        indexes.unowned_local_authority.contains_fast(&key),
        "R2 unowned_local_authority must survive R1 demotion (#20310)"
    );
    assert_eq!(
        indexes.live_served_clocks.read_for_incarnation(&key, 202),
        12_345,
        "R2 live_served_clocks must survive R1 demotion (#20310)"
    );
    let wire_key = crate::session::forward_wire_key(&key, r2_entry.decision.nat);
    let wire_guard = wire_map.lock().unwrap_or_else(|e| e.into_inner());
    assert_eq!(
        wire_guard.get(&wire_key).expect("wire R2").origin,
        SessionOrigin::ForwardFlow
    );
}

#[test]
fn demote_same_rg_still_rewrites_origin_and_clears_authority_and_clocks_20310() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let nat_map = Arc::new(Mutex::new(FastMap::default()));
    let wire_map = Arc::new(Mutex::new(FastMap::default()));
    let indexes = SharedSessionOwnerRgIndexes::default();
    let forwarding = ForwardingState::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());

    let r1_entry = test_entry(42000, 1, 303);
    let key = r1_entry.key.clone();
    publish_shared_session(&shared, &nat_map, &wire_map, &indexes, &r1_entry);
    indexes
        .unowned_local_authority
        .mark_key_under_shared_lock(&key);
    indexes
        .live_served_clocks
        .publish_forward(&key, 303, SessionOrigin::SharedPromote, 7_777);
    assert_eq!(
        indexes.live_served_clocks.read_for_incarnation(&key, 303),
        7_777
    );

    demote_shared_owner_rgs(
        &shared,
        &nat_map,
        &wire_map,
        &indexes,
        &forwarding,
        &dynamic_neighbors,
        &[1],
    );

    shared.with_entry(&key, |entry| {
        let entry = entry.expect("demoted row");
        assert_eq!(entry.origin, SessionOrigin::SyncImport);
    });
    assert!(!indexes.unowned_local_authority.contains_fast(&key));
    assert_eq!(indexes.live_served_clocks.read_for_incarnation(&key, 303), 0);
}
