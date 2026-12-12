//! Regression tests for #19313: remove-then-restore and narrow-then-widen
//! commit pairs rebuild SNAT / NAT64 pool allocators empty (or without dropped
//! ports); lazy revalidation must confirm/re-reserve surviving sessions in the
//! live generation's allocator and fail closed when another flow already owns
//! the translated identity.

use super::*;
use crate::nat::{
    NatCounterStore, NatDecision, NatHolder, NatScopeCtx, SourceNatLookup,
    match_source_nat_result_for_tuple_with_icmp, parse_source_nat_rules_with_previous,
    release_source_nat_allocation_for_worker, rollback_source_nat_allocation_for_worker,
};
use crate::nat64::{Nat64State, release_nat64_allocation_for_worker};
use crate::protocol::{NAT64RuleSnapshot, SourceNATRuleSnapshot};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const NOW_GEN1: u64 = 10_000_000_000;
const NOW_GEN2: u64 = 20_000_000_000;
const NOW_GEN3: u64 = 30_000_000_000;
const NOW_RELEASE: u64 = 40_000_000_000;

fn snat_forwarding_with_rules(rules: Vec<crate::nat::SourceNatRule>) -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    forwarding.zone_id_to_name.insert(1, "lan".to_string());
    forwarding.zone_id_to_name.insert(2, "wan".to_string());
    forwarding.ifindex_to_zone_id.insert(10, 1);
    forwarding.ifindex_to_zone_id.insert(20, 2);
    forwarding.ifindex_unambiguous_zone_id.insert(10, 1);
    forwarding.ifindex_unambiguous_zone_id.insert(20, 2);
    forwarding.egress.insert(
        20,
        crate::afxdp::EgressInterface {
            bind_ifindex: 20,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0, 0, 0, 0, 0x20],
            zone_id: 2,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(198, 51, 100, 1)),
            primary_v6: None,
        },
    );
    forwarding.source_nat_rules = rules;
    forwarding
}

fn pool_snap(
    pool_name: &str,
    pool_addr: &str,
    port_low: u16,
    port_high: u16,
    no_translation: bool,
    persistent_nat: bool,
) -> SourceNATRuleSnapshot {
    SourceNATRuleSnapshot {
        name: format!("rule-{pool_name}"),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["10.0.1.0/24".to_string()],
        pool_name: pool_name.to_string(),
        pool_addresses: vec![pool_addr.to_string()],
        port_low,
        port_high,
        pool_no_translation: no_translation,
        persistent_nat,
        persistent_nat_inactivity_timeout: if persistent_nat { 60 } else { 0 },
        ..Default::default()
    }
}

fn forward_decision_for(nat: NatDecision) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 20,
            tx_ifindex: 20,
            tunnel_endpoint_id: 0,
            next_hop: None,
            neighbor_mac: None,
            src_mac: None,
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 1500,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat,
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn forward_metadata_for(is_reverse: bool, nat_scope_ifindex: Option<i32>) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: if is_reverse { 2 } else { 1 },
        egress_zone: if is_reverse { 1 } else { 2 },
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: if is_reverse { 20 } else { 10 },
        ingress_vlan_id: 0,
        owner_rg_id: 0,
        fabric_ingress: false,
        is_reverse,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 1,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        forward_ingress_vlan_id: None,
        nat_scope_ifindex,
    }
}

fn tcp_v4_key(src: Ipv4Addr, src_port: u16, dst: Ipv4Addr, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: libc::IPPROTO_TCP as u8,
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        src_port,
        dst_port,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    }
}

fn synced_entry_for(
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    session_id: u64,
) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        key: key.clone(),
        decision,
        metadata: metadata.clone(),
        source_nat_static,
        leak_incarnation: 0,
        origin,
        protocol: key.protocol,
        tcp_flags: 0x10,
        generation: 0,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: crate::session::TcpHandshakeState::Established.to_wire(),
        rev_packets: 0,
        fwd_packets: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
    }
}

fn allocate_pool_flow(
    forwarding: &ForwardingState,
    key: &SessionKey,
    now_ns: u64,
    worker_id: u32,
) -> SourceNatLookup {
    let mut matched_counter = None;
    match_source_nat_result_for_tuple_with_icmp(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        &NatScopeCtx::default(),
        "lan",
        "wan",
        key.src_ip,
        key.dst_ip,
        Some(key.protocol),
        key.src_port,
        key.dst_port,
        forwarding.egress[&20].primary_v4,
        forwarding.egress[&20].primary_v6,
        now_ns,
        false,
        false,
        None,
        NatHolder::Worker(worker_id),
        &mut matched_counter,
    )
}

fn install_local_forward_session(
    sessions: &mut SessionTable,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    session_id: u64,
) {
    let entry = synced_entry_for(key, decision, metadata, origin, source_nat_static, session_id);
    assert!(sessions.upsert_synced_with_origin(entry.into_session_install(NOW_GEN1), false));
    sessions.mark_source_nat_revalidated(key, source_nat_static);
}

#[test]
fn snat_remove_then_restore_revalidation_rereserves_and_releases_19313() {
    let counters = NatCounterStore::default();
    let snap = pool_snap("pool-a", "203.0.113.10/32", 1024, 1025, false, false);

    // Gen 1: pool-a active; Session A allocates (203.0.113.10, 1024).
    let gen1_rules =
        parse_source_nat_rules_with_previous(&[snap.clone()], None, &counters, NOW_GEN1);
    let gen1 = snat_forwarding_with_rules(gen1_rules);
    let key_a = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 1),
        40000,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_a) = allocate_pool_flow(&gen1, &key_a, NOW_GEN1, 0) else {
        panic!("expected gen1 allocation for session A");
    };
    assert_eq!(
        nat_a.rewrite_src,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
    );
    let port_a = nat_a.rewrite_src_port.expect("session A port");
    assert!((1024..=1025).contains(&port_a));
    let other_port = if port_a == 1024 { 1025 } else { 1024 };

    let decision_a = forward_decision_for(nat_a);
    let metadata_a = forward_metadata_for(false, Some(10));
    let flow_a = SessionFlow {
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        forward_key: key_a.clone(),
    };
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions,
        &key_a,
        decision_a,
        &metadata_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        101,
    );

    // Gen 2: remove pool-a (rollback / deactivate / failed pool); session A stays idle.
    let gen2_rules = parse_source_nat_rules_with_previous(
        &[],
        Some(&gen1.source_nat_rules),
        &counters,
        NOW_GEN2,
    );
    sessions.set_forwarding_revalidation_gen(2, 2);

    // Gen 3: restore pool-a; fresh allocator starts completely empty.
    let gen3_rules =
        parse_source_nat_rules_with_previous(&[snap], Some(&gen2_rules), &counters, NOW_GEN3);
    assert_eq!(
        gen3_rules[0].pool_allocator.live_flow_count(),
        0,
        "gen3 restored pool starts with an empty allocator"
    );
    let gen3 = snat_forwarding_with_rules(gen3_rules);
    sessions.set_forwarding_revalidation_gen(3, 3);

    // Session A wakes up in Gen 3: revalidation must pass AND re-reserve (203.0.113.10, 1024).
    let revocation = source_nat_revocation_on_session_hit_with_demotion_window(
        &gen3,
        &mut sessions,
        &key_a,
        &metadata_a,
        metadata_a.ingress_ifindex,
        metadata_a.ingress_vlan_id,
        decision_a,
        &flow_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        None,
        NOW_GEN3,
        None,
        false,
        None,
        None,
        false,
        0,
    );
    assert!(
        revocation.is_none(),
        "idle session A must survive remove-then-restore when its port is still free"
    );
    assert_eq!(
        gen3.source_nat_rules[0].pool_allocator.live_flow_count(),
        1,
        "revalidation must re-reserve session A in gen3's allocator"
    );

    // A new flow B in Gen 3 MUST NOT collide with session A on port 1024.
    let key_b = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 2),
        40001,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_b) = allocate_pool_flow(&gen3, &key_b, NOW_GEN3, 0) else {
        panic!("expected gen3 allocation for flow B");
    };
    assert_eq!(
        nat_b.rewrite_src,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)))
    );
    assert_eq!(
        nat_b.rewrite_src_port,
        Some(other_port),
        "new flow B must receive a distinct port, never session A's live port {port_a}"
    );
    assert_eq!(gen3.source_nat_rules[0].pool_allocator.live_flow_count(), 2);

    // Closing session A cleanly frees its re-reserved port without touching flow B.
    release_source_nat_allocation_for_worker(
        &gen3.iface_nat_allocators,
        &gen3.source_nat_rules,
        &key_a,
        nat_a,
        false,
        NOW_RELEASE,
        0,
    );
    assert_eq!(gen3.source_nat_rules[0].pool_allocator.live_flow_count(), 1);
    release_source_nat_allocation_for_worker(
        &gen3.iface_nat_allocators,
        &gen3.source_nat_rules,
        &key_b,
        nat_b,
        false,
        NOW_RELEASE,
        0,
    );
    assert_eq!(
        gen3.source_nat_rules[0].pool_allocator.live_flow_count(),
        0,
        "releasing both sessions must leave zero leaked allocations"
    );
}

#[test]
fn snat_narrow_then_widen_port_range_rereserves_and_blocks_collision_19313() {
    let counters = NatCounterStore::default();
    let wide = pool_snap("pool-nw", "203.0.113.20/32", 1024, 1025, false, false);

    // Gen 1: [1024..=1025]; flow X and session A claim both ports.
    let gen1_rules =
        parse_source_nat_rules_with_previous(&[wide.clone()], None, &counters, NOW_GEN1);
    let gen1 = snat_forwarding_with_rules(gen1_rules);
    let key_x = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 10),
        41000,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let key_a = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 11),
        41001,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_x) = allocate_pool_flow(&gen1, &key_x, NOW_GEN1, 0) else {
        panic!("expected gen1 allocation for flow X");
    };
    let SourceNatLookup::Matched(nat_a) = allocate_pool_flow(&gen1, &key_a, NOW_GEN1, 0) else {
        panic!("expected gen1 allocation for session A");
    };
    let port_x = nat_x.rewrite_src_port.expect("flow X port");
    let port_a = nat_a.rewrite_src_port.expect("session A port");
    assert_ne!(port_x, port_a);
    let narrow = pool_snap("pool-nw", "203.0.113.20/32", port_x, port_x, false, false);

    let decision_a = forward_decision_for(nat_a);
    let metadata_a = forward_metadata_for(false, Some(10));
    let flow_a = SessionFlow {
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        forward_key: key_a.clone(),
    };
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions,
        &key_a,
        decision_a,
        &metadata_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        201,
    );

    // Gen 2: narrow to [1024..=1024] -> reseed drops 1025 while session A stays idle.
    let gen2_rules = parse_source_nat_rules_with_previous(
        &[narrow],
        Some(&gen1.source_nat_rules),
        &counters,
        NOW_GEN2,
    );
    assert_eq!(gen2_rules[0].pool_allocator.live_flow_count(), 1);

    // Gen 3: widen back to [1024..=1025] -> gen3 carries flow X (1024) but lacks session A (1025).
    let gen3_rules =
        parse_source_nat_rules_with_previous(&[wide], Some(&gen2_rules), &counters, NOW_GEN3);
    assert_eq!(gen3_rules[0].pool_allocator.live_flow_count(), 1);
    let gen3 = snat_forwarding_with_rules(gen3_rules);
    sessions.set_forwarding_revalidation_gen(3, 3);

    // Session A wakes up and re-reserves 1025.
    let revocation = source_nat_revocation_on_session_hit_with_demotion_window(
        &gen3,
        &mut sessions,
        &key_a,
        &metadata_a,
        metadata_a.ingress_ifindex,
        metadata_a.ingress_vlan_id,
        decision_a,
        &flow_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        None,
        NOW_GEN3,
        None,
        false,
        None,
        None,
        false,
        0,
    );
    assert!(revocation.is_none(), "session A must re-reserve port {port_a}");
    assert_eq!(gen3.source_nat_rules[0].pool_allocator.live_flow_count(), 2);

    // Both ports [1024, 1025] are now occupied; flow B must see exhaustion instead of colliding on `port_a`.
    let key_b = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 12),
        41002,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    assert!(
        matches!(
            allocate_pool_flow(&gen3, &key_b, NOW_GEN3, 0),
            SourceNatLookup::Unavailable(_)
        ),
        "widened pool with {port_x} (X) and re-reserved {port_a} (A) must be exhausted"
    );

    release_source_nat_allocation_for_worker(
        &gen3.iface_nat_allocators,
        &gen3.source_nat_rules,
        &key_a,
        nat_a,
        false,
        NOW_RELEASE,
        0,
    );
    assert_eq!(gen3.source_nat_rules[0].pool_allocator.live_flow_count(), 1);
}

#[test]
fn snat_remove_then_restore_collision_fails_closed_without_evicting_incumbent_19313() {
    let counters = NatCounterStore::default();
    let snap = pool_snap("pool-col", "203.0.113.30/32", 1024, 1025, false, false);

    // Gen 1: session A allocates (203.0.113.30, 1024).
    let gen1_rules =
        parse_source_nat_rules_with_previous(&[snap.clone()], None, &counters, NOW_GEN1);
    let gen1 = snat_forwarding_with_rules(gen1_rules);
    let key_a = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 21),
        42000,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_a) = allocate_pool_flow(&gen1, &key_a, NOW_GEN1, 0) else {
        panic!("expected gen1 allocation for session A");
    };
    let port_a = nat_a.rewrite_src_port.expect("session A port");
    let other_port = if port_a == 1024 { 1025 } else { 1024 };

    let decision_a = forward_decision_for(nat_a);
    let metadata_a = forward_metadata_for(false, Some(10));
    let flow_a = SessionFlow {
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        forward_key: key_a.clone(),
    };

    // Gen 2 removes pool; Gen 3 restores pool empty.
    let gen2_rules = parse_source_nat_rules_with_previous(
        &[],
        Some(&gen1.source_nat_rules),
        &counters,
        NOW_GEN2,
    );
    let gen3_rules =
        parse_source_nat_rules_with_previous(&[snap], Some(&gen2_rules), &counters, NOW_GEN3);
    let gen3 = snat_forwarding_with_rules(gen3_rules);

    // Flow B arrives FIRST in Gen 3 and legitimately claims `port_a` (accounting for
    // randomized starting cursor inside [1024..=1025]).
    let key_b1 = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 22),
        42001,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let key_b2 = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 24),
        42003,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_b1) = allocate_pool_flow(&gen3, &key_b1, NOW_GEN3, 0) else {
        panic!("expected gen3 allocation for flow B1");
    };
    let nat_b = if nat_b1.rewrite_src_port == Some(port_a) {
        nat_b1
    } else {
        let SourceNatLookup::Matched(nat_b2) = allocate_pool_flow(&gen3, &key_b2, NOW_GEN3, 0)
        else {
            panic!("expected gen3 allocation for flow B2");
        };
        release_source_nat_allocation_for_worker(
            &gen3.iface_nat_allocators,
            &gen3.source_nat_rules,
            &key_b1,
            nat_b1,
            false,
            NOW_GEN3,
            0,
        );
        nat_b2
    };
    assert_eq!(nat_b.rewrite_src_port, Some(port_a));

    // Forward hit for stale session A MUST fail closed and revoke.
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions,
        &key_a,
        decision_a,
        &metadata_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        301,
    );
    sessions.set_forwarding_revalidation_gen(3, 3);
    let revocation = source_nat_revocation_on_session_hit_with_demotion_window(
        &gen3,
        &mut sessions,
        &key_a,
        &metadata_a,
        metadata_a.ingress_ifindex,
        metadata_a.ingress_vlan_id,
        decision_a,
        &flow_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        None,
        NOW_GEN3,
        None,
        false,
        None,
        None,
        false,
        0,
    )
    .expect("stale session A colliding with flow B must be revoked");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));

    // Reverse hit on an established VLAN-less peer-synced session A MUST ALSO revoke
    // (never declined by the #16217 VLAN-less reverse-hit decline).
    let mut rev_sessions = SessionTable::new();
    rev_sessions.set_forwarding_revalidation_gen(3, 3);
    let rev_key_a = crate::session::reverse_session_key(&key_a, nat_a);
    let rev_decision_a = SessionDecision {
        nat: nat_a.reverse(key_a.src_ip, key_a.dst_ip, key_a.src_port, key_a.dst_port),
        ..decision_a
    };
    let rev_metadata_a = forward_metadata_for(true, Some(10));
    let mut fwd_entry_synced = synced_entry_for(
        &key_a,
        decision_a,
        &metadata_a,
        SessionOrigin::SyncImport,
        Some(false),
        302,
    );
    fwd_entry_synced.metadata.forward_ingress_vlan_id = None;
    assert!(rev_sessions.upsert_synced_with_origin(fwd_entry_synced.into_session_install(NOW_GEN1), false));
    rev_sessions.account_packet(&key_a, 64, 0x10, 0);
    assert!(rev_sessions.forward_established_with_traffic(&key_a));
    let rev_entry_synced = synced_entry_for(
        &rev_key_a,
        rev_decision_a,
        &rev_metadata_a,
        SessionOrigin::SyncImport,
        Some(false),
        302,
    );
    assert!(rev_sessions.upsert_synced_with_origin(rev_entry_synced.into_session_install(NOW_GEN1), false));
    let rev_flow_a = SessionFlow {
        src_ip: rev_key_a.src_ip,
        dst_ip: rev_key_a.dst_ip,
        forward_key: rev_key_a.clone(),
    };
    let rev_revocation = source_nat_revocation_on_session_hit_with_demotion_window(
        &gen3,
        &mut rev_sessions,
        &rev_key_a,
        &rev_metadata_a,
        rev_metadata_a.ingress_ifindex,
        rev_metadata_a.ingress_vlan_id,
        rev_decision_a,
        &rev_flow_a,
        SessionOrigin::SyncImport,
        Some(false),
        None,
        NOW_GEN3,
        None,
        false,
        None,
        None,
        false,
        0,
    )
    .expect("collision on reverse hit must revoke even for established VLAN-less synced rows");
    assert!(matches!(
        rev_revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));

    // Tearing down stale session A must NOT disturb flow B's live reservation on port 1024.
    release_source_nat_allocation_for_worker(
        &gen3.iface_nat_allocators,
        &gen3.source_nat_rules,
        &key_a,
        nat_a,
        false,
        NOW_RELEASE,
        0,
    );
    assert_eq!(gen3.source_nat_rules[0].pool_allocator.live_flow_count(), 1);
    let key_c = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 23),
        42002,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_c) =
        allocate_pool_flow(&gen3, &key_c, NOW_GEN3 + 120_000_000_000, 0)
    else {
        panic!("expected gen3 allocation for flow C");
    };
    assert_eq!(
        nat_c.rewrite_src_port,
        Some(other_port),
        "flow B's port {port_a} must stay occupied after session A teardown"
    );
}

#[test]
fn snat_remove_then_restore_address_only_and_persistent_rereserve_19313() {
    let counters = NatCounterStore::default();

    // (a) Address-only (`port no-translation`) remove-then-restore re-reserves reverse token.
    let ao_snap = pool_snap("pool-ao", "203.0.113.40/32", 0, 0, true, false);
    let gen1_ao = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[ao_snap.clone()],
        None,
        &counters,
        NOW_GEN1,
    ));
    let key_ao_a = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 31),
        43000,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_ao_a) = allocate_pool_flow(&gen1_ao, &key_ao_a, NOW_GEN1, 0)
    else {
        panic!("expected gen1 address-only allocation");
    };
    assert_eq!(nat_ao_a.rewrite_src_port, None);
    let gen2_ao = parse_source_nat_rules_with_previous(
        &[],
        Some(&gen1_ao.source_nat_rules),
        &counters,
        NOW_GEN2,
    );
    let gen3_ao = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[ao_snap],
        Some(&gen2_ao),
        &counters,
        NOW_GEN3,
    ));
    assert_eq!(
        gen3_ao.source_nat_rules[0].pool_allocator.live_flow_count(),
        0
    );
    let dec_ao_a = forward_decision_for(nat_ao_a);
    let meta_ao_a = forward_metadata_for(false, Some(10));
    let flow_ao_a = SessionFlow {
        src_ip: key_ao_a.src_ip,
        dst_ip: key_ao_a.dst_ip,
        forward_key: key_ao_a.clone(),
    };
    let mut sessions_ao = SessionTable::new();
    sessions_ao.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions_ao,
        &key_ao_a,
        dec_ao_a,
        &meta_ao_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        401,
    );
    sessions_ao.set_forwarding_revalidation_gen(3, 3);
    assert!(
        source_nat_revocation_on_session_hit_with_demotion_window(
            &gen3_ao,
            &mut sessions_ao,
            &key_ao_a,
            &meta_ao_a,
            meta_ao_a.ingress_ifindex,
            meta_ao_a.ingress_vlan_id,
            dec_ao_a,
            &flow_ao_a,
            SessionOrigin::ForwardFlow,
            Some(false),
            None,
            NOW_GEN3,
            None,
            false,
            None,
            None,
            false,
            0,
        )
        .is_none()
    );
    assert_eq!(
        gen3_ao.source_nat_rules[0].pool_allocator.live_flow_count(),
        1
    );
    // Colliding address-only flow (same remote + same preserved src_port) must be refused.
    let key_ao_b = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 32),
        43000,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    assert!(
        matches!(
            allocate_pool_flow(&gen3_ao, &key_ao_b, NOW_GEN3, 0),
            SourceNatLookup::Unavailable(_)
        ),
        "re-reserved address-only token must block colliding preserved-port flow"
    );
    release_source_nat_allocation_for_worker(
        &gen3_ao.iface_nat_allocators,
        &gen3_ao.source_nat_rules,
        &key_ao_a,
        nat_ao_a,
        false,
        NOW_RELEASE,
        0,
    );
    assert_eq!(
        gen3_ao.source_nat_rules[0].pool_allocator.live_flow_count(),
        0
    );

    // (b) Persistent-NAT remove-then-restore: two surviving sessions from one client
    // rejoin one persistent lease instead of colliding with each other.
    let p_snap = pool_snap("pool-pers", "203.0.113.41/32", 1024, 1026, false, true);
    let gen1_p = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[p_snap.clone()],
        None,
        &counters,
        NOW_GEN1,
    ));
    let key_p1 = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 41),
        44000,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let key_p2 = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 41),
        44000,
        Ipv4Addr::new(198, 51, 100, 10),
        443,
    );
    let SourceNatLookup::Matched(nat_p1) = allocate_pool_flow(&gen1_p, &key_p1, NOW_GEN1, 0) else {
        panic!("expected gen1 persistent allocation 1");
    };
    let SourceNatLookup::Matched(nat_p2) = allocate_pool_flow(&gen1_p, &key_p2, NOW_GEN1, 0) else {
        panic!("expected gen1 persistent allocation 2");
    };
    let port_p = nat_p1.rewrite_src_port.expect("persistent port");
    assert_eq!(nat_p2.rewrite_src_port, Some(port_p));

    let gen2_p = parse_source_nat_rules_with_previous(
        &[],
        Some(&gen1_p.source_nat_rules),
        &counters,
        NOW_GEN2,
    );
    let gen3_p = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[p_snap],
        Some(&gen2_p),
        &counters,
        NOW_GEN3,
    ));
    let mut sessions_p = SessionTable::new();
    sessions_p.set_forwarding_revalidation_gen(1, 1);
    let meta_p = forward_metadata_for(false, Some(10));
    let dec_p1 = forward_decision_for(nat_p1);
    let dec_p2 = forward_decision_for(nat_p2);
    install_local_forward_session(
        &mut sessions_p,
        &key_p1,
        dec_p1,
        &meta_p,
        SessionOrigin::ForwardFlow,
        Some(false),
        411,
    );
    install_local_forward_session(
        &mut sessions_p,
        &key_p2,
        dec_p2,
        &meta_p,
        SessionOrigin::ForwardFlow,
        Some(false),
        412,
    );
    sessions_p.set_forwarding_revalidation_gen(3, 3);

    for (key, dec) in [(&key_p1, dec_p1), (&key_p2, dec_p2)] {
        let flow = SessionFlow {
            src_ip: key.src_ip,
            dst_ip: key.dst_ip,
            forward_key: key.clone(),
        };
        assert!(
            source_nat_revocation_on_session_hit_with_demotion_window(
                &gen3_p,
                &mut sessions_p,
                key,
                &meta_p,
                meta_p.ingress_ifindex,
                meta_p.ingress_vlan_id,
                dec,
                &flow,
                SessionOrigin::ForwardFlow,
                Some(false),
                None,
                NOW_GEN3,
                None,
                false,
                None,
                None,
                false,
                0,
            )
            .is_none(),
            "persistent-NAT sibling session must rejoin its restored lease"
        );
    }
    let snap_after_rejoin = gen3_p.source_nat_rules[0].pool_allocator.snapshot();
    assert_eq!(snap_after_rejoin.live_flows, 2);
    assert_eq!(snap_after_rejoin.used_ports, 1);
    assert_eq!(snap_after_rejoin.persistent_leases, 1);

    let key_other = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 42),
        44001,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_other) = allocate_pool_flow(&gen3_p, &key_other, NOW_GEN3, 0)
    else {
        panic!("expected gen3 persistent allocation for distinct client");
    };
    assert_ne!(
        nat_other.rewrite_src_port,
        Some(port_p),
        "distinct client must not collide on rejoined persistent lease port {port_p}"
    );

    // (c) #19313 / #8121: active revalidation joining an IMPORTED (`imported: true`)
    // persistent idle lease promotes it to `imported: false` (export-eligible).
    release_source_nat_allocation_for_worker(
        &gen1_p.iface_nat_allocators,
        &gen1_p.source_nat_rules,
        &key_p1,
        nat_p1,
        false,
        NOW_GEN1,
        0,
    );
    release_source_nat_allocation_for_worker(
        &gen1_p.iface_nat_allocators,
        &gen1_p.source_nat_rules,
        &key_p2,
        nat_p2,
        false,
        NOW_GEN1,
        0,
    );
    let exported = gen1_p.source_nat_rules[0]
        .pool_allocator
        .export_idle_leases(NOW_GEN1);
    assert_eq!(
        exported.len(),
        1,
        "gen1 idle persistent lease must export cleanly"
    );
    let gen3_imp = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[pool_snap(
            "pool-pers",
            "203.0.113.41/32",
            1024,
            1026,
            false,
            true,
        )],
        Some(&gen2_p),
        &counters,
        NOW_GEN3,
    ));
    let pool_addrs = [IpAddr::V4(Ipv4Addr::new(203, 0, 113, 41))];
    let _ = gen3_imp.source_nat_rules[0]
        .pool_allocator
        .import_idle_lease(&exported[0], &pool_addrs, 60_000_000_000, NOW_GEN3);
    assert!(
        gen3_imp.source_nat_rules[0]
            .pool_allocator
            .export_idle_leases(NOW_GEN3)
            .is_empty(),
        "imported idle lease must start non-exportable (`imported: true`)"
    );
    let mut sessions_imp = SessionTable::new();
    sessions_imp.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions_imp,
        &key_p1,
        dec_p1,
        &meta_p,
        SessionOrigin::ForwardFlow,
        Some(false),
        413,
    );
    sessions_imp.set_forwarding_revalidation_gen(3, 3);
    let flow_p1 = SessionFlow {
        src_ip: key_p1.src_ip,
        dst_ip: key_p1.dst_ip,
        forward_key: key_p1.clone(),
    };
    assert!(
        source_nat_revocation_on_session_hit_with_demotion_window(
            &gen3_imp,
            &mut sessions_imp,
            &key_p1,
            &meta_p,
            meta_p.ingress_ifindex,
            meta_p.ingress_vlan_id,
            dec_p1,
            &flow_p1,
            SessionOrigin::ForwardFlow,
            Some(false),
            None,
            NOW_GEN3,
            None,
            false,
            None,
            None,
            false,
            0,
        )
        .is_none(),
        "active revalidation must join imported persistent lease"
    );
    release_source_nat_allocation_for_worker(
        &gen3_imp.iface_nat_allocators,
        &gen3_imp.source_nat_rules,
        &key_p1,
        nat_p1,
        false,
        NOW_RELEASE,
        0,
    );
    assert_eq!(
        gen3_imp.source_nat_rules[0]
            .pool_allocator
            .export_idle_leases(NOW_RELEASE)
            .len(),
        1,
        "#19313/#8121: joining an imported persistent lease during active revalidation must promote `imported: false` so it becomes export-eligible"
    );
}

#[test]
fn nat64_remove_then_restore_rereserves_and_collision_fails_closed_19313() {
    let snap = NAT64RuleSnapshot {
        name: "nat64-restore".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.10".to_string()],
        port_low: 1024,
        port_high: 1025,
        from_zone: "lan".to_string(),
        ..Default::default()
    };
    let gen1_nat64 = Nat64State::from_snapshots_with_previous(&[snap.clone()], None, 1, NOW_GEN1);
    let src_a: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6409".parse().unwrap();
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 9);
    let key_a = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: libc::IPPROTO_TCP as u8,
        src_ip: IpAddr::V6(src_a),
        dst_ip: IpAddr::V6(dst_v6),
        src_port: 50000,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let (pool_ip_a, port_a) = gen1_nat64
        .allocate_source_for_worker(0, &key_a, dst_v4, NOW_GEN1, 0, &[], None)
        .expect("gen1 NAT64 allocation for session A");
    assert_eq!(pool_ip_a, Ipv4Addr::new(198, 51, 100, 10));
    assert!((1024..=1025).contains(&port_a));
    let other_port = if port_a == 1024 { 1025 } else { 1024 };

    let nat_a = NatDecision {
        rewrite_src: Some(IpAddr::V4(pool_ip_a)),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        rewrite_src_port: Some(port_a),
        nat64: true,
        ..NatDecision::default()
    };
    let decision_a = forward_decision_for(nat_a);
    let metadata_a = forward_metadata_for(false, Some(10));
    let flow_a = SessionFlow {
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        forward_key: key_a.clone(),
    };

    // Gen 2 removes NAT64 prefix; Gen 3 restores it empty.
    let gen2_nat64 = Nat64State::from_snapshots_with_previous(&[], Some(&gen1_nat64), 2, NOW_GEN2);
    let gen3_nat64 =
        Nat64State::from_snapshots_with_previous(&[snap.clone()], Some(&gen2_nat64), 3, NOW_GEN3);
    assert_eq!(gen3_nat64.prefixes[0].port_allocator.live_flow_count(), 0);
    let mut gen3 = snat_forwarding_with_rules(Vec::new());
    gen3.nat64 = gen3_nat64;

    // Sub-case 1: Session A wakes up before flow B -> re-reserves 1024; flow B gets 1025.
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions,
        &key_a,
        decision_a,
        &metadata_a,
        SessionOrigin::ForwardFlow,
        None,
        501,
    );
    sessions.set_forwarding_revalidation_gen(3, 3);
    assert!(
        source_nat_revocation_on_session_hit_with_demotion_window(
            &gen3,
            &mut sessions,
            &key_a,
            &metadata_a,
            metadata_a.ingress_ifindex,
            metadata_a.ingress_vlan_id,
            decision_a,
            &flow_a,
            SessionOrigin::ForwardFlow,
            None,
            None,
            NOW_GEN3,
            None,
            false,
            None,
            None,
            false,
            0,
        )
        .is_none(),
        "NAT64 session A must survive remove-then-restore and re-reserve port {port_a}"
    );
    assert_eq!(gen3.nat64.prefixes[0].port_allocator.live_flow_count(), 1);

    let key_b = SessionKey {
        src_ip: IpAddr::V6("2001:db8:1::2".parse().unwrap()),
        src_port: 50001,
        ..key_a.clone()
    };
    let (pool_ip_b, port_b) = gen3
        .nat64
        .allocate_source_for_worker(0, &key_b, dst_v4, NOW_GEN3, 0, &[], None)
        .expect("gen3 NAT64 allocation for flow B");
    assert_eq!(pool_ip_b, Ipv4Addr::new(198, 51, 100, 10));
    assert_eq!(
        port_b, other_port,
        "NAT64 flow B must get a distinct port, never colliding on session A's {port_a}"
    );
    release_nat64_allocation_for_worker(&gen3.nat64, &key_a, nat_a, false, NOW_RELEASE, 0);
    assert_eq!(gen3.nat64.prefixes[0].port_allocator.live_flow_count(), 1);

    // Sub-case 2: Flow B claims `port_a` FIRST -> stale NAT64 session A fails closed without touching B.
    let gen3b_nat64 =
        Nat64State::from_snapshots_with_previous(&[snap.clone()], Some(&gen2_nat64), 3, NOW_GEN3);
    let mut gen3b = snat_forwarding_with_rules(Vec::new());
    gen3b.nat64 = gen3b_nat64;
    let key_b2 = SessionKey {
        src_ip: IpAddr::V6("2001:db8:1::3".parse().unwrap()),
        src_port: 50002,
        ..key_a.clone()
    };
    let (_, port_b_first) = gen3b
        .nat64
        .allocate_source_for_worker(0, &key_b, dst_v4, NOW_GEN3, 0, &[], None)
        .expect("flow B claims a port first");
    let expected_live_after_a_release = if port_b_first == port_a {
        1
    } else {
        let (_, port_b2) = gen3b
            .nat64
            .allocate_source_for_worker(0, &key_b2, dst_v4, NOW_GEN3, 0, &[], None)
            .expect("flow B2 claims port_a");
        assert_eq!(port_b2, port_a);
        2
    };

    let mut sessions_b = SessionTable::new();
    sessions_b.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions_b,
        &key_a,
        decision_a,
        &metadata_a,
        SessionOrigin::ForwardFlow,
        None,
        502,
    );
    sessions_b.set_forwarding_revalidation_gen(3, 3);
    let revocation = source_nat_revocation_on_session_hit_with_demotion_window(
        &gen3b,
        &mut sessions_b,
        &key_a,
        &metadata_a,
        metadata_a.ingress_ifindex,
        metadata_a.ingress_vlan_id,
        decision_a,
        &flow_a,
        SessionOrigin::ForwardFlow,
        None,
        None,
        NOW_GEN3,
        None,
        false,
        None,
        None,
        false,
        0,
    )
    .expect("colliding NAT64 session A must fail closed");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
    assert!(
        revocation.allocation_conflict,
        "NAT64 allocation conflict revocation must set allocation_conflict"
    );
    release_nat64_allocation_for_worker(&gen3b.nat64, &key_a, nat_a, false, NOW_RELEASE, 0);
    assert_eq!(
        gen3b.nat64.prefixes[0].port_allocator.live_flow_count(),
        expected_live_after_a_release,
        "revoking stale NAT64 session A must leave flow B's allocation intact"
    );

    // Sub-case 3: Legacy `scope_known == false` scans all matching `/96` prefixes
    // to find the prefix whose pool owns `translated_src` (even if it is the 2nd prefix).
    let snap_other = NAT64RuleSnapshot {
        name: "nat64-other".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["198.51.100.99".to_string()],
        port_low: 1024,
        port_high: 1025,
        from_zone: "dmz".to_string(),
        ..Default::default()
    };
    let gen3_multi =
        Nat64State::from_snapshots_with_previous(&[snap_other, snap], None, 3, NOW_GEN3);
    let mut fwd_multi = snat_forwarding_with_rules(Vec::new());
    fwd_multi.nat64 = gen3_multi;
    let mut legacy_meta = forward_metadata_for(false, None);
    legacy_meta.fabric_ingress = true;
    legacy_meta.ingress_zone = 0;
    legacy_meta.ingress_ifindex = 0;
    legacy_meta.ingress_vlan_id = 0;
    legacy_meta.forward_ingress_vlan_id = None;
    legacy_meta.nat_scope_ifindex = None;
    let mut sessions_legacy = SessionTable::new();
    sessions_legacy.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions_legacy,
        &key_a,
        decision_a,
        &legacy_meta,
        SessionOrigin::SyncImport,
        None,
        503,
    );
    sessions_legacy.set_forwarding_revalidation_gen(3, 3);
    assert!(
        source_nat_revocation_on_session_hit_with_demotion_window(
            &fwd_multi,
            &mut sessions_legacy,
            &key_a,
            &legacy_meta,
            0,
            0,
            decision_a,
            &flow_a,
            SessionOrigin::SyncImport,
            None,
            None,
            NOW_GEN3,
            None,
            false,
            None,
            None,
            false,
            0,
        )
        .is_none(),
        "legacy scope-less NAT64 revalidation must match the second /96 prefix owning translated_src"
    );
    assert_eq!(
        fwd_multi.nat64.prefixes[1].port_allocator.live_flow_count(),
        1,
        "second /96 prefix must have re-reserved legacy NAT64 session A"
    );

    // Sub-case 4: Pre-reserve `iface_allocs` ownership check on NAT64 revalidation (#19313 Major 3):
    // when an interface-SNAT allocator already owns `(pool_ip_a, port_a)` for this flow, NAT64
    // revalidation must fail closed BEFORE inserting into the NAT64 pool allocator.
    let mut gen3_iface_conflict = Nat64State::from_snapshots_with_previous(
        &[NAT64RuleSnapshot {
            name: "nat64-iface-col".to_string(),
            prefix: "64:ff9b::/96".to_string(),
            pool_addresses: vec!["198.51.100.10".to_string()],
            port_low: 1024,
            port_high: 1025,
            from_zone: "lan".to_string(),
            ..Default::default()
        }],
        None,
        3,
        NOW_GEN3,
    );
    let mut fwd_iface = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[SourceNATRuleSnapshot {
            name: "iface-snat-col".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.99.0.0/24".to_string()],
            interface_mode: true,
            ..Default::default()
        }],
        None,
        &NatCounterStore::default(),
        NOW_GEN3,
    ));
    fwd_iface.egress.get_mut(&20).unwrap().primary_v4 = Some(pool_ip_a);
    let iface_key = tcp_v4_key(Ipv4Addr::new(10, 99, 0, 1), port_a, dst_v4, key_a.dst_port);
    let SourceNatLookup::Matched(iface_nat) =
        allocate_pool_flow(&fwd_iface, &iface_key, NOW_GEN3, 0)
    else {
        panic!("expected interface SNAT allocation on {pool_ip_a}:{port_a}");
    };
    assert_eq!(iface_nat.rewrite_src, Some(IpAddr::V4(pool_ip_a)));
    gen3_iface_conflict.prefixes[0].iface_allocs = Some(Arc::clone(&fwd_iface.iface_nat_allocators));
    fwd_iface.nat64 = gen3_iface_conflict;
    let mut sessions_iface = SessionTable::new();
    sessions_iface.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions_iface,
        &key_a,
        decision_a,
        &metadata_a,
        SessionOrigin::ForwardFlow,
        None,
        504,
    );
    sessions_iface.set_forwarding_revalidation_gen(3, 3);
    let iface_rev = source_nat_revocation_on_session_hit_with_demotion_window(
        &fwd_iface,
        &mut sessions_iface,
        &key_a,
        &metadata_a,
        metadata_a.ingress_ifindex,
        metadata_a.ingress_vlan_id,
        decision_a,
        &flow_a,
        SessionOrigin::ForwardFlow,
        None,
        None,
        NOW_GEN3,
        None,
        false,
        None,
        None,
        false,
        0,
    )
    .expect("NAT64 revalidation must fail closed when interface SNAT owns the tuple");
    assert!(iface_rev.allocation_conflict);
    assert_eq!(
        fwd_iface.nat64.prefixes[0].port_allocator.live_flow_count(),
        0,
        "pre-reserve iface_allocs conflict must leave NAT64 pool allocator untouched"
    );
}

#[test]
fn snat_remove_then_restore_multi_worker_holders_and_ha_release_parity_19313() {
    let counters = NatCounterStore::default();
    let snap = pool_snap("pool-mw", "203.0.113.50/32", 1024, 1025, false, false);

    let gen1_rules =
        parse_source_nat_rules_with_previous(&[snap.clone()], None, &counters, NOW_GEN1);
    let gen1 = snat_forwarding_with_rules(gen1_rules);
    let mut key_a = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 51),
        45000,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    // #18713: UDP exercises post-release small-pool quarantine on CheckOnly below.
    key_a.protocol = libc::IPPROTO_UDP as u8;
    let SourceNatLookup::Matched(nat_a) = allocate_pool_flow(&gen1, &key_a, NOW_GEN1, 0) else {
        panic!("expected gen1 allocation");
    };
    let port_a = nat_a.rewrite_src_port.expect("session A port");
    let other_port = if port_a == 1024 { 1025 } else { 1024 };
    let decision_a = forward_decision_for(nat_a);
    let metadata_a = forward_metadata_for(false, Some(10));
    let flow_a = SessionFlow {
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        forward_key: key_a.clone(),
    };

    // Both worker 0 and worker 1 hold local copies (sibling replication / HA sync).
    let mut sessions_w0 = SessionTable::new();
    let mut sessions_w1 = SessionTable::new();
    sessions_w0.set_forwarding_revalidation_gen(1, 1);
    sessions_w1.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions_w0,
        &key_a,
        decision_a,
        &metadata_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        601,
    );
    install_local_forward_session(
        &mut sessions_w1,
        &key_a,
        decision_a,
        &metadata_a,
        SessionOrigin::WorkerLocalImport,
        Some(false),
        601,
    );

    // Gen 2 drops pool; Gen 3 restores it empty.
    let gen2_rules = parse_source_nat_rules_with_previous(
        &[],
        Some(&gen1.source_nat_rules),
        &counters,
        NOW_GEN2,
    );
    let gen3_rules =
        parse_source_nat_rules_with_previous(&[snap], Some(&gen2_rules), &counters, NOW_GEN3);
    let gen3 = snat_forwarding_with_rules(gen3_rules);
    sessions_w0.set_forwarding_revalidation_gen(3, 3);
    sessions_w1.set_forwarding_revalidation_gen(3, 3);

    // Worker 2 has NO local forward row (only a reverse hit resolved via shared_sessions):
    // #19313: non-owning (`canonical_key == None`) paths MUST run in read-only CheckOnly mode
    // and NEVER mint an unowned `holders == 0` reservation that could leak across expiry.
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    {
        let mut shared = shared_sessions.lock().unwrap();
        shared.insert(
            key_a.clone(),
            synced_entry_for(
                &key_a,
                decision_a,
                &metadata_a,
                SessionOrigin::ForwardFlow,
                Some(false),
                601,
            ),
        );
    }
    let rev_key_a = crate::session::reverse_session_key(&key_a, nat_a);
    let rev_dec_a = SessionDecision {
        nat: nat_a.reverse(key_a.src_ip, key_a.dst_ip, key_a.src_port, key_a.dst_port),
        ..decision_a
    };
    let rev_meta_a = forward_metadata_for(true, Some(10));
    let rev_flow_a = SessionFlow {
        src_ip: rev_key_a.src_ip,
        dst_ip: rev_key_a.dst_ip,
        forward_key: rev_key_a.clone(),
    };
    let mut sessions_w2 = SessionTable::new();
    sessions_w2.set_forwarding_revalidation_gen(3, 3);
    assert!(
        source_nat_revocation_on_session_hit_with_demotion_window(
            &gen3,
            &mut sessions_w2,
            &rev_key_a,
            &rev_meta_a,
            rev_meta_a.ingress_ifindex,
            rev_meta_a.ingress_vlan_id,
            rev_dec_a,
            &rev_flow_a,
            SessionOrigin::WorkerLocalImport,
            Some(false),
            None,
            NOW_GEN3,
            None,
            false,
            None,
            Some(&shared_sessions),
            false,
            2,
        )
        .is_none()
    );
    assert_eq!(
        gen3.source_nat_rules[0].pool_allocator.live_flow_count(),
        0,
        "shared_companion (canonical_key == None) must be read-only and never mint a holders==0 reservation"
    );
    // Companionless `NoLocalEntry` reverse hit (no shared_sessions) must ALSO be read-only.
    let mut no_local_rev_meta = rev_meta_a.clone();
    no_local_rev_meta.forward_ingress_vlan_id = Some(0);
    no_local_rev_meta.ingress_zone = 2;
    no_local_rev_meta.egress_zone = 1;
    let mut no_local_rev_dec = rev_dec_a;
    no_local_rev_dec.resolution.egress_ifindex = 10;
    assert!(
        source_nat_revocation_on_session_hit_with_demotion_window(
            &gen3,
            &mut sessions_w2,
            &rev_key_a,
            &no_local_rev_meta,
            20,
            0,
            no_local_rev_dec,
            &rev_flow_a,
            SessionOrigin::WorkerLocalImport,
            Some(false),
            None,
            NOW_GEN3,
            None,
            false,
            None,
            None,
            false,
            2,
        )
        .is_none()
    );
    assert_eq!(
        gen3.source_nat_rules[0].pool_allocator.live_flow_count(),
        0,
        "companionless NoLocalEntry reverse hit must never mint a holders==0 reservation"
    );

    // Worker 0 and Worker 1 revalidate their local forward rows -> OR bits 0 and 1.
    for (sessions, wid, origin) in [
        (&mut sessions_w0, 0u32, SessionOrigin::ForwardFlow),
        (&mut sessions_w1, 1u32, SessionOrigin::WorkerLocalImport),
    ] {
        assert!(
            source_nat_revocation_on_session_hit_with_demotion_window(
                &gen3,
                sessions,
                &key_a,
                &metadata_a,
                metadata_a.ingress_ifindex,
                metadata_a.ingress_vlan_id,
                decision_a,
                &flow_a,
                origin,
                Some(false),
                None,
                NOW_GEN3,
                None,
                false,
                None,
                None,
                false,
                wid,
            )
            .is_none()
        );
    }
    assert_eq!(gen3.source_nat_rules[0].pool_allocator.live_flow_count(), 1);

    // Worker 1 expires first: clears bit(1), leaving bit(0) active -> port `port_a` stays protected!
    release_source_nat_allocation_for_worker(
        &gen3.iface_nat_allocators,
        &gen3.source_nat_rules,
        &key_a,
        nat_a,
        false,
        NOW_RELEASE,
        1,
    );
    assert_eq!(
        gen3.source_nat_rules[0].pool_allocator.live_flow_count(),
        1,
        "worker 1 expiry must keep port {port_a} reserved while worker 0 still holds it"
    );
    let mut key_b = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 52),
        45001,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    key_b.protocol = libc::IPPROTO_UDP as u8;
    let SourceNatLookup::Matched(nat_b) = allocate_pool_flow(&gen3, &key_b, NOW_GEN3, 0) else {
        panic!("expected gen3 allocation for flow B");
    };
    assert_eq!(nat_b.rewrite_src_port, Some(other_port));

    // Worker 0 closes: clears bit(0) -> port `port_a` cleanly freed!
    release_source_nat_allocation_for_worker(
        &gen3.iface_nat_allocators,
        &gen3.source_nat_rules,
        &key_a,
        nat_a,
        false,
        NOW_RELEASE,
        0,
    );
    assert_eq!(
        gen3.source_nat_rules[0].pool_allocator.live_flow_count(),
        1,
        "after worker 0 and worker 1 release, only flow B must remain (zero phantom worker-2 holder)"
    );
    // Racing `shared_companion` hit on Worker 2 after Worker 0 freed the allocator (before
    // `shared_sessions` cleanup finishes):
    // - During quarantine (`NOW_RELEASE`), CheckOnly fails closed AND mints nothing.
    // - Even after quarantine expires (`now_post_quarantine`), CheckOnly MUST NOT re-mint a
    //   leaked `holders == 0` record!
    let w2_quarantine = source_nat_revocation_on_session_hit_with_demotion_window(
        &gen3,
        &mut sessions_w2,
        &rev_key_a,
        &rev_meta_a,
        rev_meta_a.ingress_ifindex,
        rev_meta_a.ingress_vlan_id,
        rev_dec_a,
        &rev_flow_a,
        SessionOrigin::WorkerLocalImport,
        Some(false),
        None,
        NOW_RELEASE,
        None,
        false,
        None,
        Some(&shared_sessions),
        false,
        2,
    )
    .expect("CheckOnly hit during post-release port quarantine must fail closed");
    assert!(w2_quarantine.allocation_conflict);
    assert_eq!(
        gen3.source_nat_rules[0].pool_allocator.live_flow_count(),
        1,
        "racing shared_companion hit during quarantine must not re-mint a leaked reservation"
    );
    let now_post_quarantine = NOW_RELEASE + 120_000_000_000;
    assert!(
        source_nat_revocation_on_session_hit_with_demotion_window(
            &gen3,
            &mut sessions_w2,
            &rev_key_a,
            &rev_meta_a,
            rev_meta_a.ingress_ifindex,
            rev_meta_a.ingress_vlan_id,
            rev_dec_a,
            &rev_flow_a,
            SessionOrigin::WorkerLocalImport,
            Some(false),
            None,
            now_post_quarantine,
            None,
            false,
            None,
            Some(&shared_sessions),
            false,
            2,
        )
        .is_none()
    );
    assert_eq!(
        gen3.source_nat_rules[0].pool_allocator.live_flow_count(),
        1,
        "racing shared_companion hit after quarantine must remain read-only (zero leaked holders==0 record)"
    );
    // And once Flow C claims `port_a` (past quarantine), Worker 2's CheckOnly hit MUST fail closed!
    let mut key_c = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 53),
        45002,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    key_c.protocol = libc::IPPROTO_UDP as u8;
    let SourceNatLookup::Matched(nat_c) =
        allocate_pool_flow(&gen3, &key_c, now_post_quarantine, 0)
    else {
        panic!("expected flow C allocation on freed port {port_a}");
    };
    assert_eq!(nat_c.rewrite_src_port, Some(port_a));
    let w2_conflict = source_nat_revocation_on_session_hit_with_demotion_window(
        &gen3,
        &mut sessions_w2,
        &rev_key_a,
        &rev_meta_a,
        rev_meta_a.ingress_ifindex,
        rev_meta_a.ingress_vlan_id,
        rev_dec_a,
        &rev_flow_a,
        SessionOrigin::WorkerLocalImport,
        Some(false),
        None,
        now_post_quarantine,
        None,
        false,
        None,
        Some(&shared_sessions),
        false,
        2,
    )
    .expect("CheckOnly shared_companion hit must fail closed when Flow C owns port");
    assert!(w2_conflict.allocation_conflict);
}

#[test]
fn snat_revalidation_does_not_displace_newer_same_flow_incumbent_19313() {
    let counters = NatCounterStore::default();
    let snap = pool_snap("pool-inc", "203.0.113.60/32", 1024, 1025, false, false);
    let gen3 = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[snap],
        None,
        &counters,
        NOW_GEN3,
    ));

    // Occupy port 1024 with another flow so the newer incarnation of key_a gets 1025.
    let key_other = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 61),
        46000,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let key_a = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 62),
        46001,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_other) = allocate_pool_flow(&gen3, &key_other, NOW_GEN3, 0)
    else {
        panic!("expected other allocation");
    };
    let SourceNatLookup::Matched(nat_new_a) = allocate_pool_flow(&gen3, &key_a, NOW_GEN3, 0)
    else {
        panic!("expected newer allocation for key_a");
    };
    let other_port = nat_other.rewrite_src_port.expect("other port");
    let new_a_port = nat_new_a.rewrite_src_port.expect("new_a port");
    assert_ne!(other_port, new_a_port);

    // Free key_other cleanly via rollback (no quarantine) AND advance past the 60s
    // #16035 small-pool quarantine window, with a positive control proving `other_port`
    // is unquarantined and claimable at `now_unquarantined` (so mutating
    // `replace_incumbent = true` genuinely FAILS this test!).
    rollback_source_nat_allocation_for_worker(
        &gen3.iface_nat_allocators,
        &gen3.source_nat_rules,
        &key_other,
        nat_other,
        false,
        NOW_GEN3,
        0,
    );
    let now_unquarantined = NOW_GEN3 + 120_000_000_000;
    let key_probe = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 69),
        46009,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_probe) =
        allocate_pool_flow(&gen3, &key_probe, now_unquarantined, 0)
    else {
        panic!("positive control: other_port {other_port} must be unquarantined and claimable");
    };
    assert_eq!(nat_probe.rewrite_src_port, Some(other_port));
    rollback_source_nat_allocation_for_worker(
        &gen3.iface_nat_allocators,
        &gen3.source_nat_rules,
        &key_probe,
        nat_probe,
        false,
        now_unquarantined,
        0,
    );

    // A stale session record for key_a claiming OLD `other_port` hits revalidation
    // while `shared_sessions` already holds the newer incarnation (`nat_new_a`, id 702).
    let stale_nat_a = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 60))),
        rewrite_src_port: Some(other_port),
        ..NatDecision::default()
    };
    let stale_decision = forward_decision_for(stale_nat_a);
    let metadata_a = forward_metadata_for(false, Some(10));
    let flow_a = SessionFlow {
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        forward_key: key_a.clone(),
    };
    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions,
        &key_a,
        stale_decision,
        &metadata_a,
        SessionOrigin::SyncImport,
        Some(false),
        701,
    );
    sessions.set_forwarding_revalidation_gen(3, 3);

    // Must fail closed WITHOUT displacing key_a's live incumbent at port `new_a_port`.
    let revocation = source_nat_revocation_on_session_hit_with_demotion_window(
        &gen3,
        &mut sessions,
        &key_a,
        &metadata_a,
        metadata_a.ingress_ifindex,
        metadata_a.ingress_vlan_id,
        stale_decision,
        &flow_a,
        SessionOrigin::SyncImport,
        Some(false),
        None,
        now_unquarantined,
        None,
        false,
        None,
        None,
        false,
        0,
    )
    .expect("stale tuple for a flow with a newer live incumbent must fail closed");
    assert!(matches!(
        revocation.reason,
        PolicyRevocationReason::StaleSourceNat
    ));
    assert!(
        revocation.allocation_conflict,
        "stale incumbent conflict must set allocation_conflict"
    );

    // Invoke real terminal teardown on the stale row while `shared_sessions` holds
    // the newer incarnation `nat_new_a` (id 702): both `shared_sessions` and the
    // live allocator incumbent at `new_a_port` must survive intact.
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = crate::afxdp::SharedSessionOwnerRgIndexes::default();
    let peer_queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_worker_commands = vec![Arc::clone(&peer_queue)];
    {
        let mut shared = shared_sessions.lock().unwrap();
        shared.insert(
            key_a.clone(),
            synced_entry_for(
                &key_a,
                forward_decision_for(nat_new_a),
                &metadata_a,
                SessionOrigin::ForwardFlow,
                Some(false),
                702,
            ),
        );
    }
    crate::afxdp::session_glue::delete_terminal_filtered_session_with_options(
        &mut sessions,
        crate::afxdp::SteeringMap::unshared_for_test(-1),
        crate::afxdp::SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            conntrack: crate::afxdp::ConntrackFds { v4: -1, v6: -1 },
            tick: crate::afxdp::Tick::from_ns(now_unquarantined),
        },
        &gen3,
        &key_a,
        revocation.decision,
        &revocation.metadata,
        revocation.origin,
        0,
        revocation.allocation_conflict,
    );
    assert!(sessions.entry_with_origin(&key_a).is_none());
    {
        let shared = shared_sessions.lock().unwrap();
        let kept = shared
            .get(&key_a)
            .expect("newer incarnation in shared_sessions must survive stale teardown");
        assert_eq!(kept.session_id, 702);
        assert_eq!(kept.decision.nat, nat_new_a);
    }
    {
        let queued = peer_queue.lock().unwrap();
        assert_eq!(queued.len(), 1);
        assert!(matches!(
            &queued[0],
            crate::afxdp::WorkerCommand::DeleteLocalSiblingConditional {
                key,
                expected_id: 701,
                companion: None,
                ..
            } if *key == key_a
        ));
    }

    // Releasing the newer incarnation at `new_a_port` must succeed (proving it was never displaced).
    release_source_nat_allocation_for_worker(
        &gen3.iface_nat_allocators,
        &gen3.source_nat_rules,
        &key_a,
        nat_new_a,
        false,
        now_unquarantined + 10_000_000_000,
        0,
    );
    assert_eq!(
        gen3.source_nat_rules[0].pool_allocator.live_flow_count(),
        0,
        "live incumbent at port {new_a_port} must survive stale revalidation and teardown intact"
    );
}

#[test]
fn snat_allocation_conflict_teardown_preserves_colliding_flow_b_19313() {
    let counters = NatCounterStore::default();
    let snap = pool_snap("pool-b1", "203.0.113.70/32", 1024, 1025, false, false);

    // Gen 1: Flow A claims (203.0.113.70, port_a) talking to 198.51.100.9:80.
    let gen1 = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[snap.clone()],
        None,
        &counters,
        NOW_GEN1,
    ));
    let key_a = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 21),
        42000,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_a) = allocate_pool_flow(&gen1, &key_a, NOW_GEN1, 0) else {
        panic!("expected gen1 allocation for Flow A");
    };
    let port_a = nat_a.rewrite_src_port.expect("Flow A port");

    // Gen 2 drops pool; Gen 3 restores empty.
    let gen2_rules = parse_source_nat_rules_with_previous(
        &[],
        Some(&gen1.source_nat_rules),
        &counters,
        NOW_GEN2,
    );
    let gen3 = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[snap],
        Some(&gen2_rules),
        &counters,
        NOW_GEN3,
    ));

    // Flow B targets the EXACT SAME dst (198.51.100.9:80) and claims `port_a` in Gen 3,
    // so Flow A and Flow B share the IDENTICAL reverse SessionKey (`rev_key`).
    let key_b1 = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 22),
        42001,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let key_b2 = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 23),
        42002,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_b1) = allocate_pool_flow(&gen3, &key_b1, NOW_GEN3, 0) else {
        panic!("expected gen3 allocation for Flow B1");
    };
    let (key_b, nat_b) = if nat_b1.rewrite_src_port == Some(port_a) {
        (key_b1, nat_b1)
    } else {
        let SourceNatLookup::Matched(nat_b2) = allocate_pool_flow(&gen3, &key_b2, NOW_GEN3, 0)
        else {
            panic!("expected gen3 allocation for Flow B2");
        };
        rollback_source_nat_allocation_for_worker(
            &gen3.iface_nat_allocators,
            &gen3.source_nat_rules,
            &key_b1,
            nat_b1,
            false,
            NOW_GEN3,
            0,
        );
        (key_b2, nat_b2)
    };
    assert_eq!(nat_b.rewrite_src_port, Some(port_a));
    let rev_key = crate::session::reverse_session_key(&key_a, nat_a);
    assert_eq!(
        rev_key,
        crate::session::reverse_session_key(&key_b, nat_b),
        "Flow A and Flow B must collide on the exact same reverse SessionKey"
    );

    let dec_a = forward_decision_for(nat_a);
    let dec_b = forward_decision_for(nat_b);
    let rev_dec_b = SessionDecision {
        nat: nat_b.reverse(key_b.src_ip, key_b.dst_ip, key_b.src_port, key_b.dst_port),
        ..dec_b
    };
    let rev_dec_a = SessionDecision {
        nat: nat_a.reverse(key_a.src_ip, key_a.dst_ip, key_a.src_port, key_a.dst_port),
        ..dec_a
    };
    let meta_fwd = forward_metadata_for(false, Some(10));
    let meta_rev = forward_metadata_for(true, Some(10));
    let flow_a = SessionFlow {
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        forward_key: key_a.clone(),
    };

    // Sub-case (a): Worker 0 local table has stale Flow A (`key_a`, id 801) AND live Flow B
    // forward (`key_b`, id 802) + live Flow B reverse (`rev_key`, id 802).
    // `shared_sessions` and peer Worker 1 hold the same entries.
    let mut sessions_w0 = SessionTable::new();
    sessions_w0.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions_w0,
        &key_a,
        dec_a,
        &meta_fwd,
        SessionOrigin::ForwardFlow,
        Some(false),
        801,
    );
    sessions_w0.set_forwarding_revalidation_gen(3, 3);
    install_local_forward_session(
        &mut sessions_w0,
        &key_b,
        dec_b,
        &meta_fwd,
        SessionOrigin::ForwardFlow,
        Some(false),
        802,
    );
    assert!(sessions_w0.upsert_synced_with_origin(
        synced_entry_for(
            &rev_key,
            rev_dec_b,
            &meta_rev,
            SessionOrigin::ReverseFlow,
            Some(false),
            802,
        )
        .into_session_install(NOW_GEN3),
        false,
    ));

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = crate::afxdp::SharedSessionOwnerRgIndexes::default();
    {
        let mut shared = shared_sessions.lock().unwrap();
        shared.insert(
            key_a.clone(),
            synced_entry_for(&key_a, dec_a, &meta_fwd, SessionOrigin::ForwardFlow, Some(false), 801),
        );
        shared.insert(
            key_b.clone(),
            synced_entry_for(&key_b, dec_b, &meta_fwd, SessionOrigin::ForwardFlow, Some(false), 802),
        );
        shared.insert(
            rev_key.clone(),
            synced_entry_for(
                &rev_key,
                rev_dec_b,
                &meta_rev,
                SessionOrigin::ReverseFlow,
                Some(false),
                802,
            ),
        );
    }
    let peer_queue = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_worker_commands = vec![Arc::clone(&peer_queue)];

    let revocation = source_nat_revocation_on_session_hit_with_demotion_window(
        &gen3,
        &mut sessions_w0,
        &key_a,
        &meta_fwd,
        meta_fwd.ingress_ifindex,
        meta_fwd.ingress_vlan_id,
        dec_a,
        &flow_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        None,
        NOW_GEN3,
        None,
        false,
        None,
        None,
        false,
        0,
    )
    .expect("colliding Flow A must be revoked");
    assert_eq!(revocation.canonical_key.as_ref(), Some(&key_a));
    assert!(revocation.allocation_conflict);

    crate::afxdp::session_glue::delete_terminal_filtered_session_with_options(
        &mut sessions_w0,
        crate::afxdp::SteeringMap::unshared_for_test(-1),
        crate::afxdp::SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            conntrack: crate::afxdp::ConntrackFds { v4: -1, v6: -1 },
            tick: crate::afxdp::Tick::from_ns(NOW_GEN3),
        },
        &gen3,
        &key_a,
        revocation.decision,
        &revocation.metadata,
        revocation.origin,
        0,
        revocation.allocation_conflict,
    );

    // Flow A is gone locally & in shared_sessions; Flow B forward AND colliding reverse survive!
    assert!(sessions_w0.entry_with_origin(&key_a).is_none());
    assert!(
        sessions_w0.entry_with_origin(&key_b).is_some(),
        "Flow B forward row must survive locally"
    );
    assert_eq!(
        sessions_w0.session_id_for(&rev_key),
        802,
        "Flow B colliding reverse row must survive locally"
    );
    {
        let shared = shared_sessions.lock().unwrap();
        assert!(!shared.contains_key(&key_a));
        assert_eq!(shared.get(&key_b).map(|e| e.session_id), Some(802));
        assert_eq!(
            shared.get(&rev_key).map(|e| e.session_id),
            Some(802),
            "Flow B colliding reverse row must survive in shared_sessions"
        );
    }
    // Install identical state on peer Worker 1 and drain queued sibling commands to verify
    // Flow B's forward & reverse rows survive on sibling workers too.
    let mut sessions_w1 = SessionTable::new();
    sessions_w1.set_forwarding_revalidation_gen(3, 3);
    install_local_forward_session(
        &mut sessions_w1,
        &key_a,
        dec_a,
        &meta_fwd,
        SessionOrigin::WorkerLocalImport,
        Some(false),
        801,
    );
    install_local_forward_session(
        &mut sessions_w1,
        &key_b,
        dec_b,
        &meta_fwd,
        SessionOrigin::WorkerLocalImport,
        Some(false),
        802,
    );
    assert!(sessions_w1.upsert_synced_with_origin(
        synced_entry_for(
            &rev_key,
            rev_dec_b,
            &meta_rev,
            SessionOrigin::WorkerLocalImport,
            Some(false),
            802,
        )
        .into_session_install(NOW_GEN3),
        false,
    ));
    {
        let mut queued = peer_queue.lock().unwrap();
        assert_eq!(queued.len(), 1, "must fan out only Flow A's conditional delete");
        assert!(matches!(
            &queued[0],
            crate::afxdp::WorkerCommand::DeleteLocalSiblingConditional {
                key,
                expected_id: 801,
                companion: None,
                ..
            } if *key == key_a
        ));
        while let Some(cmd) = queued.pop_front() {
            if let crate::afxdp::WorkerCommand::DeleteLocalSiblingConditional {
                key,
                expected_id,
                ..
            } = cmd
                && sessions_w1.session_id_for(&key) == expected_id
            {
                sessions_w1.delete(&key);
            }
        }
    }
    assert!(sessions_w1.entry_with_origin(&key_a).is_none());
    assert_eq!(
        sessions_w1.session_id_for(&key_b),
        802,
        "Flow B forward row must survive on peer Worker 1"
    );
    assert_eq!(
        sessions_w1.session_id_for(&rev_key),
        802,
        "Flow B colliding reverse row must survive on peer Worker 1"
    );
    assert_eq!(
        gen3.source_nat_rules[0].pool_allocator.live_flow_count(),
        1,
        "Flow B's live Gen 3 port allocation must stay intact"
    );

    // Sub-case (b): Worker 0 locally still holds Flow A's OWN stale reverse row (`rev_key`, id 801),
    // while `shared_sessions[rev_key]` ALREADY holds live Flow B's reverse row (`rev_key`, id 802).
    // Teardown removes Worker 0's local stale pair WITHOUT deleting Flow B's `shared_sessions[rev_key]`
    // and fans out only conditional id=801 sibling deletes!
    let mut sessions_w0b = SessionTable::new();
    sessions_w0b.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions_w0b,
        &key_a,
        dec_a,
        &meta_fwd,
        SessionOrigin::ForwardFlow,
        Some(false),
        801,
    );
    assert!(sessions_w0b.upsert_synced_with_origin(
        synced_entry_for(
            &rev_key,
            rev_dec_a,
            &meta_rev,
            SessionOrigin::ReverseFlow,
            Some(false),
            801,
        )
        .into_session_install(NOW_GEN1),
        false,
    ));
    peer_queue.lock().unwrap().clear();
    crate::afxdp::session_glue::delete_terminal_filtered_session_with_options(
        &mut sessions_w0b,
        crate::afxdp::SteeringMap::unshared_for_test(-1),
        crate::afxdp::SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            conntrack: crate::afxdp::ConntrackFds { v4: -1, v6: -1 },
            tick: crate::afxdp::Tick::from_ns(NOW_GEN3),
        },
        &gen3,
        &key_a,
        revocation.decision,
        &revocation.metadata,
        revocation.origin,
        0,
        revocation.allocation_conflict,
    );
    assert!(sessions_w0b.entry_with_origin(&key_a).is_none());
    assert!(sessions_w0b.entry_with_origin(&rev_key).is_none());
    {
        let shared = shared_sessions.lock().unwrap();
        assert_eq!(
            shared.get(&rev_key).map(|e| e.session_id),
            Some(802),
            "Flow B's live reverse row in shared_sessions must survive local stale companion teardown"
        );
    }
    {
        let mut queued = peer_queue.lock().unwrap();
        assert_eq!(queued.len(), 2);
        assert!(queued.iter().all(|cmd| matches!(
            cmd,
            crate::afxdp::WorkerCommand::DeleteLocalSiblingConditional {
                expected_id: 801,
                companion: None,
                ..
            }
        )));
        while let Some(cmd) = queued.pop_front() {
            if let crate::afxdp::WorkerCommand::DeleteLocalSiblingConditional {
                key,
                expected_id,
                ..
            } = cmd
                && sessions_w1.session_id_for(&key) == expected_id
            {
                sessions_w1.delete(&key);
            }
        }
    }
    assert_eq!(
        sessions_w1.session_id_for(&rev_key),
        802,
        "Flow B colliding reverse row on peer Worker 1 must survive id=801 conditional delete"
    );
    assert_eq!(gen3.source_nat_rules[0].pool_allocator.live_flow_count(), 1);
}

#[test]
fn snat_and_nat64_cross_domain_conflict_releases_carryover_and_mode_guards_19313() {
    let counters = NatCounterStore::default();

    // (a) Carried-over SNAT pool allocation revoked by a generation-N cross-domain
    // conflict (`iface_allocs`) MUST cleanly release its carried-over reservation
    // via `delete_terminal_filtered_session_with_options(..., true)` (zero leak),
    // while leaving the foreign interface-SNAT flow intact.
    let snat_ip = Ipv4Addr::new(203, 0, 113, 80);
    let snap_snat = pool_snap("pool-carry", "203.0.113.80/32", 1024, 1025, false, false);
    let gen1_snat = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[snap_snat.clone()],
        None,
        &counters,
        NOW_GEN1,
    ));
    let key_a = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 81),
        47000,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_a) = allocate_pool_flow(&gen1_snat, &key_a, NOW_GEN1, 0)
    else {
        panic!("expected gen1 SNAT pool allocation");
    };
    let port_a = nat_a.rewrite_src_port.expect("SNAT port_a");
    let dec_a = forward_decision_for(nat_a);
    let meta_a = forward_metadata_for(false, Some(10));
    let flow_a = SessionFlow {
        src_ip: key_a.src_ip,
        dst_ip: key_a.dst_ip,
        forward_key: key_a.clone(),
    };

    // Gen 2 carries over `pool-carry` (live_flow_count == 1) AND adds an interface-SNAT
    // rule on `snat_ip` that claims `(snat_ip, port_a)` for a foreign client talking to
    // the same remote destination.
    let iface_snap = SourceNATRuleSnapshot {
        name: "iface-overlap".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["10.99.0.0/24".to_string()],
        interface_mode: true,
        ..Default::default()
    };
    let mut gen2_snat = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[snap_snat, iface_snap],
        Some(&gen1_snat.source_nat_rules),
        &counters,
        NOW_GEN2,
    ));
    assert_eq!(
        gen2_snat.source_nat_rules[0].pool_allocator.live_flow_count(),
        1,
        "pool-carry must carry over session A into Gen 2"
    );
    gen2_snat.egress.get_mut(&20).unwrap().primary_v4 = Some(snat_ip);
    let key_iface = tcp_v4_key(
        Ipv4Addr::new(10, 99, 0, 81),
        port_a,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_iface) =
        allocate_pool_flow(&gen2_snat, &key_iface, NOW_GEN2, 0)
    else {
        panic!("expected Gen 2 interface SNAT allocation on {snat_ip}:{port_a}");
    };
    assert_eq!(nat_iface.rewrite_src, Some(IpAddr::V4(snat_ip)));

    let mut sessions = SessionTable::new();
    sessions.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions,
        &key_a,
        dec_a,
        &meta_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        901,
    );
    sessions.set_forwarding_revalidation_gen(2, 2);

    let rev = source_nat_revocation_on_session_hit_with_demotion_window(
        &gen2_snat,
        &mut sessions,
        &key_a,
        &meta_a,
        meta_a.ingress_ifindex,
        meta_a.ingress_vlan_id,
        dec_a,
        &flow_a,
        SessionOrigin::ForwardFlow,
        Some(false),
        None,
        NOW_GEN2,
        None,
        false,
        None,
        None,
        false,
        0,
    )
    .expect("carried-over SNAT session colliding with Gen 2 iface_allocs must revoke");
    assert!(rev.allocation_conflict);

    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = crate::afxdp::SharedSessionOwnerRgIndexes::default();
    let peer_worker_commands = Vec::new();
    crate::afxdp::session_glue::delete_terminal_filtered_session_with_options(
        &mut sessions,
        crate::afxdp::SteeringMap::unshared_for_test(-1),
        crate::afxdp::SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            conntrack: crate::afxdp::ConntrackFds { v4: -1, v6: -1 },
            tick: crate::afxdp::Tick::from_ns(NOW_GEN2),
        },
        &gen2_snat,
        &key_a,
        rev.decision,
        &rev.metadata,
        rev.origin,
        0,
        rev.allocation_conflict,
    );
    assert_eq!(
        gen2_snat.source_nat_rules[0].pool_allocator.live_flow_count(),
        0,
        "carried-over SNAT allocation revoked by cross-domain conflict must be freed (zero leak)"
    );
    assert_eq!(
        gen2_snat
            .iface_nat_allocators
            .allocator_if_present(IpAddr::V4(snat_ip))
            .expect("iface allocator present")
            .live_flow_count(),
        1,
        "foreign interface-SNAT reservation must survive carried-over SNAT teardown"
    );

    // (b) Carried-over NAT64 allocation revoked by a generation-N cross-domain conflict
    // (`iface_allocs`) MUST cleanly release its carried-over NAT64 reservation (zero leak).
    let nat64_ip = Ipv4Addr::new(198, 51, 100, 10);
    let nat64_snap = NAT64RuleSnapshot {
        name: "nat64-carry".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec![nat64_ip.to_string()],
        port_low: 1024,
        port_high: 1025,
        from_zone: "lan".to_string(),
        ..Default::default()
    };
    let gen1_nat64 =
        Nat64State::from_snapshots_with_previous(&[nat64_snap.clone()], None, 1, NOW_GEN1);
    let src_v6: Ipv6Addr = "2001:db8:2::1".parse().unwrap();
    let dst_v6: Ipv6Addr = "64:ff9b::c633:6409".parse().unwrap();
    let dst_v4 = Ipv4Addr::new(198, 51, 100, 9);
    let key_n64 = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: libc::IPPROTO_TCP as u8,
        src_ip: IpAddr::V6(src_v6),
        dst_ip: IpAddr::V6(dst_v6),
        src_port: 51000,
        dst_port: 443,
        discriminator: crate::session::TunnelDiscriminator::None,
        routing_domain: 0,
    };
    let (pool_ip_n64, port_n64) = gen1_nat64
        .allocate_source_for_worker(0, &key_n64, dst_v4, NOW_GEN1, 0, &[], None)
        .expect("gen1 NAT64 allocation");
    assert_eq!(pool_ip_n64, nat64_ip);
    let nat_n64 = NatDecision {
        rewrite_src: Some(IpAddr::V4(pool_ip_n64)),
        rewrite_dst: Some(IpAddr::V4(dst_v4)),
        rewrite_src_port: Some(port_n64),
        nat64: true,
        ..NatDecision::default()
    };
    let dec_n64 = forward_decision_for(nat_n64);
    let flow_n64 = SessionFlow {
        src_ip: key_n64.src_ip,
        dst_ip: key_n64.dst_ip,
        forward_key: key_n64.clone(),
    };

    let mut gen2_nat64 = Nat64State::from_snapshots_with_previous(
        &[nat64_snap],
        Some(&gen1_nat64),
        2,
        NOW_GEN2,
    );
    assert_eq!(
        gen2_nat64.prefixes[0].port_allocator.live_flow_count(),
        1,
        "NAT64 session must carry over into Gen 2"
    );
    let mut fwd_n64 = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[SourceNATRuleSnapshot {
            name: "iface-n64-overlap".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["10.98.0.0/24".to_string()],
            interface_mode: true,
            ..Default::default()
        }],
        None,
        &NatCounterStore::default(),
        NOW_GEN2,
    ));
    fwd_n64.egress.get_mut(&20).unwrap().primary_v4 = Some(nat64_ip);
    let key_n64_iface = tcp_v4_key(Ipv4Addr::new(10, 98, 0, 1), port_n64, dst_v4, 443);
    assert!(matches!(
        allocate_pool_flow(&fwd_n64, &key_n64_iface, NOW_GEN2, 0),
        SourceNatLookup::Matched(_)
    ));
    gen2_nat64.prefixes[0].iface_allocs = Some(Arc::clone(&fwd_n64.iface_nat_allocators));
    fwd_n64.nat64 = gen2_nat64;

    let mut sessions_n64 = SessionTable::new();
    sessions_n64.set_forwarding_revalidation_gen(1, 1);
    install_local_forward_session(
        &mut sessions_n64,
        &key_n64,
        dec_n64,
        &meta_a,
        SessionOrigin::ForwardFlow,
        None,
        902,
    );
    sessions_n64.set_forwarding_revalidation_gen(2, 2);
    let rev_n64 = source_nat_revocation_on_session_hit_with_demotion_window(
        &fwd_n64,
        &mut sessions_n64,
        &key_n64,
        &meta_a,
        meta_a.ingress_ifindex,
        meta_a.ingress_vlan_id,
        dec_n64,
        &flow_n64,
        SessionOrigin::ForwardFlow,
        None,
        None,
        NOW_GEN2,
        None,
        false,
        None,
        None,
        false,
        0,
    )
    .expect("carried-over NAT64 session colliding with Gen 2 iface_allocs must revoke");
    assert!(rev_n64.allocation_conflict);
    crate::afxdp::session_glue::delete_terminal_filtered_session_with_options(
        &mut sessions_n64,
        crate::afxdp::SteeringMap::unshared_for_test(-1),
        crate::afxdp::SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            conntrack: crate::afxdp::ConntrackFds { v4: -1, v6: -1 },
            tick: crate::afxdp::Tick::from_ns(NOW_GEN2),
        },
        &fwd_n64,
        &key_n64,
        rev_n64.decision,
        &rev_n64.metadata,
        rev_n64.origin,
        0,
        rev_n64.allocation_conflict,
    );
    assert_eq!(
        fwd_n64.nat64.prefixes[0].port_allocator.live_flow_count(),
        0,
        "carried-over NAT64 allocation revoked by cross-domain conflict must be freed (zero leak)"
    );
    assert_eq!(
        fwd_n64
            .iface_nat_allocators
            .allocator_if_present(IpAddr::V4(nat64_ip))
            .expect("iface allocator present")
            .live_flow_count(),
        1,
        "foreign interface-SNAT reservation must survive carried-over NAT64 teardown"
    );

    // (c1) Same-5-tuple, same-(ip, port), mismatched `address_only` mode guard:
    // stale PAT (`rewrite_src_port = Some(1024)`) teardown MUST NOT release a live
    // `port no-translation` (`address_only = true`) incumbent on the same 5-tuple!
    let ao_snap = pool_snap("pool-mode-ao", "203.0.113.81/32", 0, 0, true, false);
    let fwd_ao = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[ao_snap],
        None,
        &counters,
        NOW_GEN3,
    ));
    let key_m1 = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 82),
        1024,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_live_ao) = allocate_pool_flow(&fwd_ao, &key_m1, NOW_GEN3, 0)
    else {
        panic!("expected live address-only allocation");
    };
    assert_eq!(nat_live_ao.rewrite_src_port, None);
    let stale_pat_nat = NatDecision {
        rewrite_src: nat_live_ao.rewrite_src,
        rewrite_src_port: Some(1024),
        ..NatDecision::default()
    };
    let mut sessions_m1 = SessionTable::new();
    install_local_forward_session(
        &mut sessions_m1,
        &key_m1,
        forward_decision_for(stale_pat_nat),
        &meta_a,
        SessionOrigin::SyncImport,
        Some(false),
        903,
    );
    crate::afxdp::session_glue::delete_terminal_filtered_session_with_options(
        &mut sessions_m1,
        crate::afxdp::SteeringMap::unshared_for_test(-1),
        crate::afxdp::SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            conntrack: crate::afxdp::ConntrackFds { v4: -1, v6: -1 },
            tick: crate::afxdp::Tick::from_ns(NOW_GEN3),
        },
        &fwd_ao,
        &key_m1,
        forward_decision_for(stale_pat_nat),
        &meta_a,
        SessionOrigin::SyncImport,
        0,
        true,
    );
    assert_eq!(
        fwd_ao.source_nat_rules[0].pool_allocator.live_flow_count(),
        1,
        "stale PAT teardown must NOT unlink live address_only incumbent on same (flow, ip, port)"
    );
    release_source_nat_allocation_for_worker(
        &fwd_ao.iface_nat_allocators,
        &fwd_ao.source_nat_rules,
        &key_m1,
        nat_live_ao,
        false,
        NOW_RELEASE,
        0,
    );
    assert_eq!(fwd_ao.source_nat_rules[0].pool_allocator.live_flow_count(), 0);

    // (c2) Mirror: stale `port no-translation` (`rewrite_src_port = None`) teardown
    // MUST NOT release a live PAT (`address_only = false`) incumbent on the same 5-tuple!
    let pat_snap = pool_snap("pool-mode-pat", "203.0.113.82/32", 1024, 1024, false, false);
    let fwd_pat = snat_forwarding_with_rules(parse_source_nat_rules_with_previous(
        &[pat_snap],
        None,
        &counters,
        NOW_GEN3,
    ));
    let key_m2 = tcp_v4_key(
        Ipv4Addr::new(10, 0, 1, 83),
        1024,
        Ipv4Addr::new(198, 51, 100, 9),
        80,
    );
    let SourceNatLookup::Matched(nat_live_pat) = allocate_pool_flow(&fwd_pat, &key_m2, NOW_GEN3, 0)
    else {
        panic!("expected live PAT allocation");
    };
    assert_eq!(nat_live_pat.rewrite_src_port, Some(1024));
    let stale_ao_nat = NatDecision {
        rewrite_src: nat_live_pat.rewrite_src,
        rewrite_src_port: None,
        ..NatDecision::default()
    };
    let mut sessions_m2 = SessionTable::new();
    install_local_forward_session(
        &mut sessions_m2,
        &key_m2,
        forward_decision_for(stale_ao_nat),
        &meta_a,
        SessionOrigin::SyncImport,
        Some(false),
        904,
    );
    crate::afxdp::session_glue::delete_terminal_filtered_session_with_options(
        &mut sessions_m2,
        crate::afxdp::SteeringMap::unshared_for_test(-1),
        crate::afxdp::SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat_sessions,
            forward_wire_sessions: &shared_forward_wire_sessions,
            owner_rg_indexes: &shared_owner_rg_indexes,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            conntrack: crate::afxdp::ConntrackFds { v4: -1, v6: -1 },
            tick: crate::afxdp::Tick::from_ns(NOW_GEN3),
        },
        &fwd_pat,
        &key_m2,
        forward_decision_for(stale_ao_nat),
        &meta_a,
        SessionOrigin::SyncImport,
        0,
        true,
    );
    assert_eq!(
        fwd_pat.source_nat_rules[0].pool_allocator.live_flow_count(),
        1,
        "stale address_only teardown must NOT unlink live PAT incumbent on same (flow, ip, port)"
    );
    release_source_nat_allocation_for_worker(
        &fwd_pat.iface_nat_allocators,
        &fwd_pat.source_nat_rules,
        &key_m2,
        nat_live_pat,
        false,
        NOW_RELEASE,
        0,
    );
    assert_eq!(fwd_pat.source_nat_rules[0].pool_allocator.live_flow_count(), 0);
}
