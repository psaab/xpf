//! #20311: incarnation scoping and in-place replacement eviction for shared
//! `synced_app_ids` and `fwd_group_decisions` side tables.

use super::*;
use crate::nat::NatDecision;
use crate::session::{SessionDecision, SessionKey, SessionMetadata, SessionOrigin};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

fn entry_for(
    src_port: u16,
    session_id: u64,
    rewrite_port: Option<u16>,
    is_reverse: bool,
) -> SyncedSessionEntry {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 20, 2, 2)),
        src_port,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let nat = NatDecision {
        rewrite_src: rewrite_port.map(|_| IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))),
        rewrite_src_port: rewrite_port,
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
        fwd_packets: 1,
        rev_packets: 1,
        last_activity_ns: 1_000,
        last_served_ns: 1_000,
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
fn in_place_replacement_evicts_and_incarnation_fences_side_tables_20311() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let s1 = 0x0001_0000_0000_0001u64;
    let s2 = 0x0001_0000_0000_0002u64;
    let e1 = entry_for(45000, s1, Some(50001), false);
    let key = e1.key.clone();

    shared.insert(key.clone(), e1.clone());
    shared.set_synced_dpi_verdict(&key, s1, 42, Some(3), Some(46));
    shared.set_fwd_group_decision_for_session(&key, s1, 0x0105);
    assert_eq!(shared.synced_app_id_for_session(&key, s1), 42);
    assert_eq!(shared.fwd_group_decision_for_session(&key, s1), 0x0105);
    // Even before replacement, another incarnation cannot read S1's side facts.
    assert_eq!(shared.synced_app_id_for_session(&key, s2), 0);
    assert_eq!(shared.fwd_group_decision_for_session(&key, s2), 0);

    // Same-incarnation update preserves both side tables.
    shared.insert(key.clone(), e1);
    assert_eq!(shared.synced_app_id_for_session(&key, s1), 42);
    assert_eq!(shared.fwd_group_decision_for_session(&key, s1), 0x0105);

    // In-place replacement by S2 without remove evicts both side tables atomically.
    let e2 = entry_for(45000, s2, Some(50001), false);
    shared.insert(key.clone(), e2);
    assert_eq!(shared.synced_dpi_state(&key), None);
    assert_eq!(shared.synced_app_id(&key), 0);
    assert_eq!(shared.fwd_group_decision(&key), 0);
    assert_eq!(shared.fwd_group_decision_for_session(&key, s2), 0);

    // Stale S1 late writer cannot poison S2's side tables after replacement.
    shared.set_synced_dpi_verdict(&key, s1, 99, Some(2), None);
    shared.set_fwd_group_decision_for_session(&key, s1, 0x0207);
    assert_eq!(shared.synced_dpi_state(&key), None);
    assert_eq!(shared.fwd_group_decision_for_session(&key, s2), 0);

    // S2 can publish and read its own fresh side-table entries.
    shared.set_synced_dpi_verdict(&key, s2, 77, None, None);
    shared.set_fwd_group_decision_for_session(&key, s2, 0x0309);
    assert_eq!(shared.synced_app_id_for_session(&key, s2), 77);
    assert_eq!(shared.fwd_group_decision_for_session(&key, s2), 0x0309);
}

#[test]
fn zero_id_ha_nat_or_direction_replacement_evicts_side_tables_20311() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let ha1 = entry_for(46000, 0, Some(51001), false);
    let key = ha1.key.clone();
    shared.insert(key.clone(), ha1.clone());
    shared.set_synced_app_id(&key, 88);
    shared.set_fwd_group_decision(&key, 0x0402);

    // Same HA NAT + direction update preserves side tables.
    shared.insert(key.clone(), ha1);
    assert_eq!(shared.synced_app_id(&key), 88);
    assert_eq!(shared.fwd_group_decision(&key), 0x0402);

    // Different NAT tuple on same 5-tuple with session_id == 0 evicts both.
    let ha2 = entry_for(46000, 0, Some(51002), false);
    shared.insert(key.clone(), ha2);
    assert_eq!(shared.synced_app_id(&key), 0);
    assert_eq!(shared.fwd_group_decision(&key), 0);
}

#[test]
fn miss_install_post_publish_fwd_group_survives_s1_to_s2_replacement_20311() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let s1 = 0x0001_0000_0000_0101u64;
    let s2 = 0x0001_0000_0000_0202u64;
    let e1 = entry_for(47000, s1, Some(52001), false);
    let key = e1.key.clone();
    shared.insert(key.clone(), e1);
    shared.set_fwd_group_decision_for_session(&key, s1, 0x0101);
    assert_eq!(shared.fwd_group_decision_for_session(&key, s1), 0x0101);

    // Miss-install sequence (#20311): publish S2 row FIRST (evicting S1's side
    // state), then write S2's forwarding-group decision scoped to `s2`.
    let e2 = entry_for(47000, s2, Some(52002), false);
    shared.insert(key.clone(), e2);
    assert_eq!(
        shared.fwd_group_decision_for_session(&key, s2),
        0,
        "S1 side decision must be evicted on S2 publish before S2 writes"
    );
    shared.set_fwd_group_decision_for_session(&key, s2, 0x0202);
    assert_eq!(
        shared.fwd_group_decision_for_session(&key, s2),
        0x0202,
        "S2 miss-install forwarding-group decision must survive S1 -> S2 replacement (#20311)"
    );
    assert_eq!(
        shared.fwd_group_decision_for_session(&key, s1),
        0,
        "S2 decision must be bound to session_id == s2, not wildcard 0 (#20311)"
    );
}

#[test]
fn stale_writer_after_remove_cannot_resurrect_orphan_side_table_entries_20311() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let s1 = 0x0001_0000_0000_0301u64;
    let e1 = entry_for(48000, s1, Some(53001), false);
    let key = e1.key.clone();
    shared.insert(key.clone(), e1);

    // Primary row is removed (closing S1 and clearing side tables).
    assert!(shared.remove(&key).is_some());

    // Stale S1 worker racing after remove MUST NOT resurrect orphaned entries.
    shared.set_synced_dpi_verdict(&key, s1, 60502, Some(2), Some(46));
    shared.set_fwd_group_decision_for_session(&key, s1, 0x0505);
    assert_eq!(
        shared.synced_dpi_state(&key),
        None,
        "stale S1 DPI write after row removal must be declined (#20311)"
    );
    assert_eq!(
        shared.fwd_group_decision(&key),
        0,
        "stale S1 fwd_group write after row removal must be declined (#20311)"
    );

    // A subsequent zero-ID HA import on the same 5-tuple must see clean state.
    let ha_zero = entry_for(48000, 0, Some(53002), false);
    shared.insert(key.clone(), ha_zero);
    assert_eq!(shared.synced_app_id_for_session(&key, 0), 0);
    assert_eq!(shared.fwd_group_decision_for_session(&key, 0), 0);
}
