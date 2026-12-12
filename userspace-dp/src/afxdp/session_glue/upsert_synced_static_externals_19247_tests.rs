//! #19247: `handle_upsert_synced` and HA session import must not rebuild
//! `StaticNatTable::external_identities()` per session on worker poll threads
//! or during HA import, and non-NAT flows must skip source-NAT reservation
//! altogether while preserving SNAT, NAT64, and persistent-NAT inbound holds.

use super::*;
use crate::afxdp::forwarding_build::build_forwarding_state;
use crate::afxdp::test_fixtures::nat_snapshot;
use crate::afxdp::testfx::{test_metadata, test_resolution};
use crate::ip_proto::PROTO_TCP;
use crate::nat::{
    NatDecision, NatHolder, NatScopeCtx, PersistentNatPermit, SourceNatFlowKey, SourceNatLookup,
    match_source_nat_result_for_tuple, release_source_nat_allocation,
};
use crate::protocol::{
    NAT64RuleSnapshot, Nptv6RuleSnapshot, SourceNATRuleSnapshot, StaticNATRuleSnapshot,
};
use crate::session::{SessionDecision, SessionKey, SessionOrigin, SessionTable};
use crate::test_zone_ids::{TEST_LAN_ZONE_ID, TEST_WAN_ZONE_ID};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

const STATIC_RULE_COUNT: usize = 1_000;
const NOW_NS: u64 = 10_000_000_000;
const NOW_SECS: u64 = 10;
const WORKER_ID: u32 = 1;

fn build_state_with_static_rules(static_rule_count: usize) -> ForwardingState {
    let mut snap = nat_snapshot();
    snap.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "snat-pool-19247".into(),
        from_zone: "lan".into(),
        to_zone: "wan".into(),
        source_addresses: vec!["10.0.61.0/24".into()],
        pool_name: "pool-19247".into(),
        pool_addresses: vec!["203.0.113.10/32".into()],
        port_low: 40_000,
        port_high: 40_001,
        ..SourceNATRuleSnapshot::default()
    }];
    snap.nptv6_rules = vec![Nptv6RuleSnapshot {
        name: "npt-19247".into(),
        from_zone: "wan".into(),
        internal_prefix: "fd00:1924:7000::/48".into(),
        external_prefix: "2001:db8:1924::/48".into(),
    }];
    snap.nat64_rules = vec![NAT64RuleSnapshot {
        name: "nat64-19247".into(),
        prefix: "64:ff9b::/96".into(),
        pool_addresses: vec!["203.0.113.20".into()],
        ..NAT64RuleSnapshot::default()
    }];
    snap.static_nat_rules = (0..static_rule_count)
        .map(|i| {
            let hi = (i / 250) as u8;
            let lo = (i % 250 + 1) as u8;
            StaticNATRuleSnapshot {
                name: format!("static-19247-{i}"),
                from_zone: "wan".into(),
                from_interface: "reth0.0".into(),
                from_routing_instance: "default".into(),
                external_ip: format!("198.51.{hi}.{lo}"),
                internal_ip: format!("10.200.{hi}.{lo}"),
                ..StaticNATRuleSnapshot::default()
            }
        })
        .collect();
    build_forwarding_state(&snap)
}

fn forward_key_v4(src_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        src_port,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn forward_synced_entry(
    key: SessionKey,
    nat: NatDecision,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    session_id: u64,
) -> SyncedSessionEntry {
    let mut metadata = test_metadata();
    metadata.ingress_zone = TEST_LAN_ZONE_ID;
    metadata.egress_zone = TEST_WAN_ZONE_ID;
    metadata.is_reverse = false;
    metadata.owner_rg_id = 0;
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        key,
        decision: SessionDecision {
            resolution: test_resolution(),
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata,
        source_nat_static,
        leak_incarnation: 1,
        origin,
        protocol: PROTO_TCP,
        tcp_flags: crate::tcp_flags::TCP_ACK,
        generation: 1,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0,
        fwd_packets: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
    }
}

fn measure_upsert_allocs(
    forwarding: &ForwardingState,
    entry: SyncedSessionEntry,
) -> (SessionTable, u64) {
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    // Pre-warm the session table once with an unrelated key so hash-table
    // initial bucket allocation does not add noise to the comparison.
    let warmup = forward_synced_entry(
        forward_key_v4(30_000),
        NatDecision::default(),
        SessionOrigin::WorkerLocalImport,
        None,
        1,
    );
    super::commands::handle_upsert_synced(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        forwarding,
        &ha_state,
        &dynamic_neighbors,
        warmup,
        NOW_NS,
        NOW_SECS,
        WORKER_ID,
    );

    let ((), allocs) = crate::test_alloc::count_allocs(|| {
        super::commands::handle_upsert_synced(
            &mut sessions,
            SteeringMap::unshared_for_test(-1),
            forwarding,
            &ha_state,
            &dynamic_neighbors,
            entry,
            NOW_NS + 1_000,
            NOW_SECS,
            WORKER_ID,
        );
    });
    (sessions, allocs)
}

/// #19247: non-NAT `WorkerLocalImport` forward replica on a sibling worker must
/// perform O(1) allocations independent of static-NAT rule count (0 extra allocs
/// at 1,000 static NAT host rules vs 0 rules).
#[test]
fn non_nat_worker_local_import_upsert_scales_o1_with_1000_static_rules_19247() {
    let state_0 = build_state_with_static_rules(0);
    let state_1000 = build_state_with_static_rules(STATIC_RULE_COUNT);

    let key = forward_key_v4(41_001);
    let entry_0 = forward_synced_entry(
        key.clone(),
        NatDecision::default(),
        SessionOrigin::WorkerLocalImport,
        None,
        19_247_001,
    );
    let entry_1000 = forward_synced_entry(
        key.clone(),
        NatDecision::default(),
        SessionOrigin::WorkerLocalImport,
        None,
        19_247_001,
    );

    let (sessions_0, allocs_0) = measure_upsert_allocs(&state_0, entry_0);
    let (sessions_1000, allocs_1000) = measure_upsert_allocs(&state_1000, entry_1000);

    assert!(sessions_0.entry_with_origin(&key).is_some());
    assert!(sessions_1000.entry_with_origin(&key).is_some());
    assert_eq!(
        allocs_1000, allocs_0,
        "non-NAT WorkerLocalImport upsert must not scale allocations with {STATIC_RULE_COUNT} static rules (0-rule allocs={allocs_0}, 1000-rule allocs={allocs_1000})"
    );
}

/// #19247: SNAT `SyncImport` forward replica with 1,000 static NAT host rules
/// must perform O(1) allocations independent of static-NAT rule count (both for
/// known-dynamic `Some(false)` and unknown-provenance `None`) while preserving
/// exact SNAT pool reservation and static-external no-reservation parity.
#[test]
fn snat_sync_import_upsert_scales_o1_and_preserves_reservation_parity_19247() {
    let state_0 = build_state_with_static_rules(0);
    let state_1000 = build_state_with_static_rules(STATIC_RULE_COUNT);

    let key = forward_key_v4(42_001);
    let snat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        rewrite_src_port: Some(40_000),
        ..NatDecision::default()
    };

    // (a) Unknown provenance (`None`) exercises `static_externals.covers_address(...)`
    // inside `reserve_synced_source_nat_allocation_with_holder`.
    let entry_0 = forward_synced_entry(
        key.clone(),
        snat,
        SessionOrigin::SyncImport,
        None,
        19_247_002,
    );
    let entry_1000 = forward_synced_entry(
        key.clone(),
        snat,
        SessionOrigin::SyncImport,
        None,
        19_247_002,
    );

    let (sessions_0, allocs_0) = measure_upsert_allocs(&state_0, entry_0);
    let (sessions_1000, allocs_1000) = measure_upsert_allocs(&state_1000, entry_1000);

    assert!(sessions_0.entry_with_origin(&key).is_some());
    assert!(sessions_1000.entry_with_origin(&key).is_some());
    assert_eq!(
        allocs_1000, allocs_0,
        "SNAT SyncImport (source_nat_static=None) upsert must not scale allocations with {STATIC_RULE_COUNT} static rules (0-rule allocs={allocs_0}, 1000-rule allocs={allocs_1000})"
    );

    // (b) Known-dynamic provenance (`Some(false)`) exercises the dynamic SNAT
    // pool reservation path with a distinct port.
    let dyn_key = forward_key_v4(42_010);
    let dyn_snat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        rewrite_src_port: Some(40_001),
        ..NatDecision::default()
    };
    let dyn_entry_0 = forward_synced_entry(
        dyn_key.clone(),
        dyn_snat,
        SessionOrigin::SyncImport,
        Some(false),
        19_247_010,
    );
    let dyn_entry_1000 = forward_synced_entry(
        dyn_key.clone(),
        dyn_snat,
        SessionOrigin::SyncImport,
        Some(false),
        19_247_010,
    );
    let (dyn_sessions_0, dyn_allocs_0) = measure_upsert_allocs(&state_0, dyn_entry_0);
    let (dyn_sessions_1000, dyn_allocs_1000) = measure_upsert_allocs(&state_1000, dyn_entry_1000);
    assert!(dyn_sessions_0.entry_with_origin(&dyn_key).is_some());
    assert!(dyn_sessions_1000.entry_with_origin(&dyn_key).is_some());
    assert_eq!(
        dyn_allocs_1000, dyn_allocs_0,
        "SNAT SyncImport (source_nat_static=Some(false)) upsert must not scale allocations with {STATIC_RULE_COUNT} static rules (0-rule allocs={dyn_allocs_0}, 1000-rule allocs={dyn_allocs_1000})"
    );

    // Reservation parity: port 40_000 on 203.0.113.10 is held by WORKER_ID in
    // `state_1000`, so a DIFFERENT flow trying to reserve that same tuple must
    // be refused.
    let conflicting_key = forward_key_v4(42_002);
    let refused = crate::nat::reserve_synced_source_nat_allocation_untracked(
        &state_1000.iface_nat_allocators,
        &state_1000.source_nat_rules,
        &conflicting_key,
        snat,
        false,
        Some(("lan", "wan")),
        NOW_NS + 2_000,
        crate::nat::SyncedSourceNatDomains {
            source_nat_static: Some(false),
            static_externals: None,
            nptv6_externals: None,
        },
    );
    assert!(
        !refused,
        "SNAT SyncImport must still reserve the translated pool port for WORKER_ID"
    );

    // Static-external parity: an unknown-provenance import whose `rewrite_src`
    // IS one of the 1,000 static externals must still recognize static ownership
    // and create zero interface allocators.
    let static_key = forward_key_v4(42_003);
    let static_nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 3, 250))),
        ..NatDecision::default()
    };
    let static_entry = forward_synced_entry(
        static_key,
        static_nat,
        SessionOrigin::SyncImport,
        None,
        19_247_003,
    );
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    super::commands::handle_upsert_synced(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &state_1000,
        &ha_state,
        &dynamic_neighbors,
        static_entry,
        NOW_NS + 3_000,
        NOW_SECS,
        WORKER_ID,
    );
    assert_eq!(
        state_1000.iface_nat_allocators.retained_len(),
        0,
        "unknown-provenance static external must still skip interface-allocator booking"
    );
}

/// #19247: gating `handle_upsert_synced` on `rewrite_src.is_some()` must NOT
/// break NAT64 reservation (which has `nat64: true`) or persistent-NAT inbound
/// DNAT-only holds (which have `rewrite_dst: Some(_)`, `rewrite_src: None`).
#[test]
fn nat64_and_persistent_inbound_hold_preserved_in_upsert_synced_19247() {
    // 1. NAT64 reservation parity
    let state = build_state_with_static_rules(STATIC_RULE_COUNT);
    let nat64_key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6("2001:db8::7".parse::<Ipv6Addr>().expect("v6 src")),
        dst_ip: IpAddr::V6("64:ff9b::5db8:d822".parse::<Ipv6Addr>().expect("v6 dst")),
        src_port: 43_001,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let nat64_decision = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 20))),
        rewrite_src_port: Some(45_000),
        nat64: true,
        ..NatDecision::default()
    };
    let nat64_entry = forward_synced_entry(
        nat64_key.clone(),
        nat64_decision,
        SessionOrigin::SyncImport,
        None,
        19_247_004,
    );
    let mut sessions = SessionTable::new();
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    super::commands::handle_upsert_synced(
        &mut sessions,
        SteeringMap::unshared_for_test(-1),
        &state,
        &ha_state,
        &dynamic_neighbors,
        nat64_entry,
        NOW_NS,
        NOW_SECS,
        WORKER_ID,
    );
    let mut conflicting_nat64_key = nat64_key;
    conflicting_nat64_key.src_port += 1;
    let conflicting_nat64 = crate::nat64::reserve_synced_nat64_allocation(
        &state.nat64,
        &conflicting_nat64_key,
        nat64_decision,
        false,
        NOW_NS + 1_000,
    );
    assert!(
        !conflicting_nat64,
        "NAT64 SyncImport must still reserve its NAT64 pool port"
    );

    // 2. Persistent-NAT inbound DNAT-only flow (`rewrite_src == None`)
    let mut snap = nat_snapshot();
    snap.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "persistent-pool-19247".into(),
        from_zone: "lan".into(),
        to_zone: "wan".into(),
        source_addresses: vec!["0.0.0.0/0".into()],
        pool_name: "persistent-pool-19247".into(),
        pool_addresses: vec!["203.0.113.10/32".into()],
        port_low: 40_000,
        port_high: 40_000,
        persistent_nat: true,
        persistent_nat_permit_any_remote_host: true,
        persistent_nat_inactivity_timeout: 5,
        ..SourceNATRuleSnapshot::default()
    }];
    let p_state = build_forwarding_state(&snap);
    let internal_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let remote_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let mut counter = None;
    let outbound_nat = match match_source_nat_result_for_tuple(
        &p_state.iface_nat_allocators,
        &p_state.source_nat_rules,
        &NatScopeCtx::default(),
        "lan",
        "wan",
        internal_ip,
        remote_ip,
        Some(PROTO_TCP),
        12_345,
        443,
        None,
        None,
        NOW_NS,
        false,
        false,
        NatHolder::Untracked,
        &mut counter,
    ) {
        SourceNatLookup::Matched(nat) => nat,
        other => panic!("expected persistent SNAT match: {other:?}"),
    };
    let translated_ip = outbound_nat.rewrite_src.expect("translated ip");
    let translated_port = outbound_nat.rewrite_src_port.expect("translated port");
    let outbound_key = forward_key_v4(12_345);
    release_source_nat_allocation(
        &p_state.iface_nat_allocators,
        &p_state.source_nat_rules,
        &outbound_key,
        outbound_nat,
        false,
        NOW_NS + 1,
    );
    let inbound_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: remote_ip,
        dst_ip: translated_ip,
        src_port: 443,
        dst_port: translated_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let inbound_entry = forward_synced_entry(
        inbound_key.clone(),
        NatDecision {
            rewrite_dst: Some(internal_ip),
            rewrite_dst_port: Some(12_345),
            ..NatDecision::default()
        },
        SessionOrigin::SyncImport,
        None,
        19_247_005,
    );
    let mut p_sessions = SessionTable::new();
    super::commands::handle_upsert_synced(
        &mut p_sessions,
        SteeringMap::unshared_for_test(-1),
        &p_state,
        &ha_state,
        &dynamic_neighbors,
        inbound_entry,
        NOW_NS + 100,
        NOW_SECS,
        WORKER_ID,
    );
    assert!(
        p_sessions.persistent_lease_hold_for(&inbound_key).is_some(),
        "DNAT-only persistent-NAT inbound SyncImport must retain its persistent lease hold"
    );
    let inbound_flows = p_state.source_nat_rules[0]
        .pool_allocator
        .debug_persistent_lease_for_flow(
            &SourceNatFlowKey {
                protocol: PROTO_TCP,
                src_ip: internal_ip,
                dst_ip: remote_ip,
                src_port: 12_345,
                dst_port: 443,
                routing_scope: 0,
            },
            PersistentNatPermit::AnyRemoteHost,
        )
        .expect("persistent lease remains installed")
        .inbound_flows;
    assert!(
        inbound_flows >= 1,
        "persistent lease inbound refcount must remain active after DNAT-only upsert"
    );
}

/// #19247: `StaticNatTable::external_identities()` and
/// `Nptv6State::externals_slice()` are memoized once at snapshot build time,
/// return stable borrowed pointers with zero heap allocations, and match host,
/// port-mapped, and block static rules identically.
#[test]
fn memoized_static_and_nptv6_externals_are_zero_alloc_and_exact_19247() {
    let (empty, empty_allocs) =
        crate::test_alloc::count_allocs(|| crate::nat::StaticNatTable::default());
    assert_eq!(
        empty_allocs, 0,
        "StaticNatTable::default() must perform zero heap allocations"
    );
    assert!(empty.external_identities().is_none());

    let mut snap = nat_snapshot();
    snap.nptv6_rules = vec![Nptv6RuleSnapshot {
        name: "npt-19247".into(),
        from_zone: "wan".into(),
        internal_prefix: "fd00:1924:7000::/48".into(),
        external_prefix: "2001:db8:1924::/48".into(),
    }];
    snap.static_nat_rules = (0..STATIC_RULE_COUNT)
        .map(|i| {
            let hi = (i / 250) as u8;
            let lo = (i % 250 + 1) as u8;
            StaticNATRuleSnapshot {
                name: format!("static-host-{i}"),
                from_zone: "wan".into(),
                from_interface: "reth0.0".into(),
                from_routing_instance: "default".into(),
                external_ip: format!("198.51.{hi}.{lo}"),
                internal_ip: format!("10.200.{hi}.{lo}"),
                ..StaticNATRuleSnapshot::default()
            }
        })
        .collect();
    // Port-mapped host static rule + block static rule + invalid rule (dropped).
    snap.static_nat_rules.push(StaticNATRuleSnapshot {
        name: "static-portmap".into(),
        from_zone: "wan".into(),
        external_ip: "203.0.113.50".into(),
        internal_ip: "10.200.50.50".into(),
        match_destination_port: 8443,
        mapped_port: 443,
        ..StaticNATRuleSnapshot::default()
    });
    snap.static_nat_rules.push(StaticNATRuleSnapshot {
        name: "static-block".into(),
        from_zone: "wan".into(),
        external_ip: "203.0.114.0/24".into(),
        internal_ip: "10.201.0.0/24".into(),
        ..StaticNATRuleSnapshot::default()
    });
    snap.static_nat_rules.push(StaticNATRuleSnapshot {
        name: "static-invalid-dropped".into(),
        from_zone: "wan".into(),
        external_ip: "not-an-ip".into(),
        internal_ip: "10.202.0.1".into(),
        ..StaticNATRuleSnapshot::default()
    });

    let state = build_forwarding_state(&snap);

    let (first_static, allocs_static_1) =
        crate::test_alloc::count_allocs(|| state.static_nat.external_identities());
    let (second_static, allocs_static_2) =
        crate::test_alloc::count_allocs(|| state.static_nat.external_identities());
    assert_eq!(
        allocs_static_1, 0,
        "external_identities() must not allocate"
    );
    assert_eq!(
        allocs_static_2, 0,
        "external_identities() must not allocate"
    );
    let first_static = first_static.expect("populated static externals");
    let second_static = second_static.expect("populated static externals");
    assert!(
        std::ptr::eq(first_static, second_static),
        "external_identities() must return a stable memoized reference"
    );
    assert_eq!(first_static.entry_count(), STATIC_RULE_COUNT + 2);

    // Exact ownership / coverage checks across host, port-mapped, block, and miss.
    let host_ip: IpAddr = "198.51.3.250".parse().expect("host ip");
    assert!(first_static.covers_address(host_ip));
    assert!(first_static.owns(host_ip, 12345));

    let portmap_ip: IpAddr = "203.0.113.50".parse().expect("portmap ip");
    assert!(first_static.covers_address(portmap_ip));
    assert!(first_static.owns(portmap_ip, 8443));
    assert!(!first_static.owns(portmap_ip, 8444));

    let block_ip: IpAddr = "203.0.114.77".parse().expect("block ip");
    assert!(first_static.covers_address(block_ip));
    assert!(first_static.owns(block_ip, 55555));

    let miss_ip: IpAddr = "192.0.2.99".parse().expect("miss ip");
    assert!(!first_static.covers_address(miss_ip));
    assert!(!first_static.owns(miss_ip, 443));

    let (first_npt, allocs_npt_1) =
        crate::test_alloc::count_allocs(|| state.nptv6.externals_slice());
    let (second_npt, allocs_npt_2) =
        crate::test_alloc::count_allocs(|| state.nptv6.externals_slice());
    assert_eq!(allocs_npt_1, 0, "externals_slice() must not allocate");
    assert_eq!(allocs_npt_2, 0, "externals_slice() must not allocate");
    assert_eq!(first_npt.len(), 1);
    assert!(
        std::ptr::eq(first_npt.as_ptr(), second_npt.as_ptr()),
        "externals_slice() must borrow the memoized slice without cloning"
    );
}

/// #19247: HA coordinator `upsert_synced_session` must scale O(1) in heap
/// allocations with 1,000 static NAT host rules for both non-NAT and SNAT
/// imports while preserving SNAT reservation / conflict refusal parity.
#[test]
fn ha_session_import_scales_o1_with_1000_static_rules_19247() {
    let measure_ha_import = |static_rules: usize,
                             nat: NatDecision,
                             key_port: u16|
     -> (Coordinator, u64) {
        let mut coordinator = Coordinator::new();
        coordinator.set_forwarding_for_test(build_state_with_static_rules(static_rules));
        // Register a live worker so `upsert_synced_session` exercises
        // `reserve_synced_translation` on the real HA import path.
        let commands = Arc::new(crate::afxdp::WorkerCommandQueue::new());
        let handle = WorkerHandle {
            stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
            heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
            commands,
            session_export_ack: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
            runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
            cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
        };
        coordinator
            .workers
            .register(0, WorkerRuntimeRecord::for_test(handle), None);
        // Warm up the coordinator's synced session table once so initial map
        // capacity does not skew the allocation delta.
        let warmup = forward_synced_entry(
            forward_key_v4(31_000),
            NatDecision::default(),
            SessionOrigin::SyncImport,
            None,
            19_247_100,
        );
        assert_eq!(
            coordinator.upsert_synced_session(warmup),
            SyncedImportOutcome::Applied
        );

        let entry = forward_synced_entry(
            forward_key_v4(key_port),
            nat,
            SessionOrigin::SyncImport,
            None,
            19_247_101,
        );
        let (outcome, allocs) =
            crate::test_alloc::count_allocs(|| coordinator.upsert_synced_session(entry));
        assert_eq!(outcome, SyncedImportOutcome::Applied);
        (coordinator, allocs)
    };

    // Prime any one-time thread-local / global `Once` initializers before
    // comparing 0-rule vs 1,000-rule allocation counts.
    let _ = measure_ha_import(0, NatDecision::default(), 43_999);

    // (a) Non-NAT HA SyncImport
    let (_, non_nat_0) = measure_ha_import(0, NatDecision::default(), 44_001);
    let (_, non_nat_1000) = measure_ha_import(STATIC_RULE_COUNT, NatDecision::default(), 44_001);
    assert!(
        non_nat_1000 <= non_nat_0 + 4 && non_nat_1000 < 32,
        "non-NAT HA SyncImport must stay O(1) with {STATIC_RULE_COUNT} static rules (0-rule={non_nat_0}, 1000-rule={non_nat_1000})"
    );

    // (b) SNAT HA SyncImport + conflict refusal parity
    let snat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        rewrite_src_port: Some(40_000),
        ..NatDecision::default()
    };
    let (_, snat_0) = measure_ha_import(0, snat, 44_002);
    let (coord_1000, snat_1000) = measure_ha_import(STATIC_RULE_COUNT, snat, 44_002);
    assert!(
        snat_1000 <= snat_0 + 4 && snat_1000 < 64,
        "SNAT HA SyncImport must stay O(1) with {STATIC_RULE_COUNT} static rules (0-rule={snat_0}, 1000-rule={snat_1000})"
    );

    // A second flow claiming the same translated pool port must be refused.
    let conflicting = forward_synced_entry(
        forward_key_v4(44_003),
        snat,
        SessionOrigin::SyncImport,
        Some(false),
        19_247_102,
    );
    assert_eq!(
        coord_1000.upsert_synced_session(conflicting),
        SyncedImportOutcome::RejectedReserve,
        "HA SyncImport must still refuse a conflicting SNAT pool tuple"
    );

    // (c) Coordinator DNAT-only persistent-NAT inbound hold parity:
    // `needs_persistent_inbound` must keep acquiring the persistent lease hold
    // even when `rewrite_src` is `None`.
    let mut p_snap = nat_snapshot();
    p_snap.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "ha-persistent-pool-19247".into(),
        from_zone: "lan".into(),
        to_zone: "wan".into(),
        source_addresses: vec!["0.0.0.0/0".into()],
        pool_name: "ha-persistent-pool-19247".into(),
        pool_addresses: vec!["203.0.113.10/32".into()],
        port_low: 40_000,
        port_high: 40_000,
        persistent_nat: true,
        persistent_nat_permit_any_remote_host: true,
        persistent_nat_inactivity_timeout: 5,
        ..SourceNATRuleSnapshot::default()
    }];
    let p_state = build_forwarding_state(&p_snap);
    let internal_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102));
    let remote_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let mut counter = None;
    let outbound_nat = match match_source_nat_result_for_tuple(
        &p_state.iface_nat_allocators,
        &p_state.source_nat_rules,
        &NatScopeCtx::default(),
        "lan",
        "wan",
        internal_ip,
        remote_ip,
        Some(PROTO_TCP),
        12_345,
        443,
        None,
        None,
        crate::afxdp::monotonic_nanos(),
        false,
        false,
        NatHolder::Untracked,
        &mut counter,
    ) {
        SourceNatLookup::Matched(nat) => nat,
        other => panic!("expected persistent SNAT match: {other:?}"),
    };
    let translated_ip = outbound_nat.rewrite_src.expect("translated ip");
    let translated_port = outbound_nat.rewrite_src_port.expect("translated port");
    release_source_nat_allocation(
        &p_state.iface_nat_allocators,
        &p_state.source_nat_rules,
        &forward_key_v4(12_345),
        outbound_nat,
        false,
        crate::afxdp::monotonic_nanos(),
    );
    let mut p_coord = Coordinator::new();
    p_coord.set_forwarding_for_test(p_state);
    let p_handle = WorkerHandle {
        stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
        heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
        commands: Arc::new(crate::afxdp::WorkerCommandQueue::new()),
        session_export_ack: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cos_status: std::sync::Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
        cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
    };
    p_coord
        .workers
        .register(0, WorkerRuntimeRecord::for_test(p_handle), None);
    let inbound_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: remote_ip,
        dst_ip: translated_ip,
        src_port: 443,
        dst_port: translated_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let inbound_entry = forward_synced_entry(
        inbound_key.clone(),
        NatDecision {
            rewrite_dst: Some(internal_ip),
            rewrite_dst_port: Some(12_345),
            ..NatDecision::default()
        },
        SessionOrigin::SyncImport,
        None,
        19_247_103,
    );
    assert_eq!(
        p_coord.upsert_synced_session(inbound_entry),
        SyncedImportOutcome::Applied
    );
    let stored_hold = {
        let sessions = (p_coord.sessions.synced).lock_recover_for_test();
        sessions
            .get(&inbound_key)
            .expect("coordinator stored DNAT-only persistent inbound session")
            .persistent_lease_hold
    };
    assert!(
        stored_hold.is_some(),
        "coordinator reserve_synced_translation must still record persistent inbound hold when rewrite_src is None"
    );
}

/// #19247 (Seat 2): 1,000 port-mapped static NAT rules on ONE external IP use
/// O(1) `StaticIpPorts::Many(FxHashSet<u16>)`, collapse to `StaticIpPorts::All`
/// whenever a whole-address rule coexists on that IP (in either order), and
/// perform zero heap allocations on query.
#[test]
fn port_mapped_static_nat_1000_rules_single_ip_and_wildcard_subsumption_19247() {
    let ext_ip: IpAddr = "203.0.113.50".parse().expect("ext ip");
    let port_rules: Vec<StaticNATRuleSnapshot> = (0..STATIC_RULE_COUNT)
        .map(|i| StaticNATRuleSnapshot {
            name: format!("pmap-{i}"),
            from_zone: "wan".into(),
            external_ip: "203.0.113.50".into(),
            internal_ip: "10.200.50.50".into(),
            match_destination_port: 10_000 + i as u16,
            mapped_port: 20_000 + i as u16,
            ..StaticNATRuleSnapshot::default()
        })
        .collect();
    let table_ports = crate::nat::StaticNatTable::from_snapshots(
        &port_rules,
        &crate::nat::NatCounterStore::default(),
    );
    let view_ports = table_ports
        .external_identities()
        .expect("populated port-mapped static view");
    assert_eq!(view_ports.entry_count(), STATIC_RULE_COUNT);

    let ((), query_allocs) = crate::test_alloc::count_allocs(|| {
        assert!(view_ports.covers_address(ext_ip));
        assert!(!view_ports.owns_all_ports(ext_ip));
        for i in 0..STATIC_RULE_COUNT {
            assert!(view_ports.owns(ext_ip, 10_000 + i as u16));
        }
        assert!(!view_ports.owns(ext_ip, 9_999));
        assert!(!view_ports.owns(ext_ip, 10_000 + STATIC_RULE_COUNT as u16));
    });
    assert_eq!(
        query_allocs, 0,
        "port-mapped StaticExternalIdentities queries must allocate zero bytes"
    );

    let whole_rule = StaticNATRuleSnapshot {
        name: "whole-addr".into(),
        from_zone: "wan".into(),
        external_ip: "203.0.113.50".into(),
        internal_ip: "10.200.50.99".into(),
        ..StaticNATRuleSnapshot::default()
    };

    // Order A: 1,000 port-mapped rules followed by whole-address rule (`Many -> All`).
    let mut rules_after = port_rules.clone();
    rules_after.push(whole_rule.clone());
    let table_after = crate::nat::StaticNatTable::from_snapshots(
        &rules_after,
        &crate::nat::NatCounterStore::default(),
    );
    let view_after = table_after
        .external_identities()
        .expect("whole-address subsumed view (after)");
    assert_eq!(view_after.entry_count(), STATIC_RULE_COUNT + 1);
    assert!(view_after.owns_all_ports(ext_ip));
    assert!(view_after.owns(ext_ip, 1));
    assert!(view_after.owns(ext_ip, 10_500));
    assert!(view_after.owns(ext_ip, 65_535));

    // Order B: whole-address rule first followed by 1,000 port-mapped rules (`All` stays `All`).
    let mut rules_before = Vec::with_capacity(STATIC_RULE_COUNT + 1);
    rules_before.push(whole_rule);
    rules_before.extend(port_rules);
    let table_before = crate::nat::StaticNatTable::from_snapshots(
        &rules_before,
        &crate::nat::NatCounterStore::default(),
    );
    let view_before = table_before
        .external_identities()
        .expect("whole-address subsumed view (before)");
    assert_eq!(view_before.entry_count(), STATIC_RULE_COUNT + 1);
    assert!(view_before.owns_all_ports(ext_ip));
    assert!(view_before.owns(ext_ip, 1));
    assert!(view_before.owns(ext_ip, 10_500));
    assert!(view_before.owns(ext_ip, 65_535));
}

/// #19247 (Seat 2): 1,000 IPv4 + 1,000 IPv6 static block rules indexed by
/// family and distinct active prefix mask preserve exact hit/miss/cross-family
/// semantics, share one `Arc` with `iface_static_externals` (no deep clone),
/// and allocate zero bytes on lookup.
#[test]
fn block_static_nat_1000_v4_and_v6_rules_indexed_lookup_parity_19247() {
    let mut snap = nat_snapshot();
    snap.source_nat_rules = vec![SourceNATRuleSnapshot {
        name: "iface-snat-19247".into(),
        from_zone: "lan".into(),
        to_zone: "wan".into(),
        source_addresses: vec!["0.0.0.0/0".into()],
        interface_mode: true,
        ..SourceNATRuleSnapshot::default()
    }];
    let mut rules = Vec::with_capacity(STATIC_RULE_COUNT * 2 + 2);
    // 500 IPv4 /24 blocks + 500 IPv4 /28 blocks.
    for i in 0..500usize {
        let b2 = (i / 256) as u8;
        let b3 = (i % 256) as u8;
        rules.push(StaticNATRuleSnapshot {
            name: format!("v4-24-{i}"),
            from_zone: "wan".into(),
            external_ip: format!("198.{}.{}.0/24", 18 + b2, b3),
            internal_ip: format!("10.{}.{}.0/24", 100 + b2, b3),
            ..StaticNATRuleSnapshot::default()
        });
    }
    for i in 0..500usize {
        let base_u32 = u32::from(Ipv4Addr::new(198, 24, 0, 0)) + ((i as u32) << 4);
        let ext = Ipv4Addr::from(base_u32);
        let int = Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 124, 0, 0)) + ((i as u32) << 4));
        rules.push(StaticNATRuleSnapshot {
            name: format!("v4-28-{i}"),
            from_zone: "wan".into(),
            external_ip: format!("{ext}/28"),
            internal_ip: format!("{int}/28"),
            ..StaticNATRuleSnapshot::default()
        });
    }
    // 500 IPv6 /48 blocks + 500 IPv6 /64 blocks.
    for i in 0..500usize {
        rules.push(StaticNATRuleSnapshot {
            name: format!("v6-48-{i}"),
            from_zone: "wan".into(),
            external_ip: format!("2001:db8:{i:x}::/48"),
            internal_ip: format!("fd00:48:{i:x}::/48"),
            ..StaticNATRuleSnapshot::default()
        });
    }
    for i in 0..500usize {
        rules.push(StaticNATRuleSnapshot {
            name: format!("v6-64-{i}"),
            from_zone: "wan".into(),
            external_ip: format!("2001:db9:1:{i:x}::/64"),
            internal_ip: format!("fd00:64:1:{i:x}::/64"),
            ..StaticNATRuleSnapshot::default()
        });
    }
    // /0 block must still be rejected fail-closed (#5658) without shift overflow.
    rules.push(StaticNATRuleSnapshot {
        name: "v4-zero-rejected".into(),
        from_zone: "wan".into(),
        external_ip: "0.0.0.0/0".into(),
        internal_ip: "0.0.0.0/0".into(),
        ..StaticNATRuleSnapshot::default()
    });
    rules.push(StaticNATRuleSnapshot {
        name: "v6-zero-rejected".into(),
        from_zone: "wan".into(),
        external_ip: "::/0".into(),
        internal_ip: "::/0".into(),
        ..StaticNATRuleSnapshot::default()
    });

    snap.static_nat_rules = rules;
    let state = build_forwarding_state(&snap);

    // Zero deep-clone invariant: `iface_static_externals` shares the exact same
    // `Arc<StaticExternalIdentities>` as `StaticNatTable`.
    let table_arc = state
        .static_nat
        .external_identities_arc()
        .expect("static externals arc");
    let iface_arc = state.source_nat_rules[0]
        .iface_static_externals
        .as_ref()
        .expect("iface static externals arc");
    assert!(
        Arc::ptr_eq(&table_arc, iface_arc),
        "iface_static_externals must share the single StaticNatTable Arc without deep-cloning"
    );
    assert_eq!(table_arc.entry_count(), STATIC_RULE_COUNT * 2);

    let v4_24_hit: IpAddr = "198.19.243.77".parse().expect("v4 /24 hit");
    let v4_24_miss: IpAddr = "198.19.244.1".parse().expect("v4 /24 miss");
    let v4_28_hit: IpAddr = "198.24.31.63".parse().expect("v4 /28 last block hit");
    let v4_28_miss: IpAddr = "198.24.31.64".parse().expect("v4 /28 just-outside miss");
    let v6_48_hit: IpAddr = "2001:db8:1f3:abcd::99".parse().expect("v6 /48 hit");
    let v6_48_miss: IpAddr = "2001:db8:1f4::1".parse().expect("v6 /48 miss");
    let v6_64_hit: IpAddr = "2001:db9:1:1f3::cafe".parse().expect("v6 /64 hit");
    let v6_64_miss: IpAddr = "2001:db9:1:1f4::1".parse().expect("v6 /64 miss");

    let ((), allocs) = crate::test_alloc::count_allocs(|| {
        for hit in [v4_24_hit, v4_28_hit, v6_48_hit, v6_64_hit] {
            assert!(table_arc.covers_address(hit), "expected hit for {hit}");
            assert!(
                table_arc.owns_all_ports(hit),
                "expected owns_all_ports for {hit}"
            );
            assert!(table_arc.owns(hit, 443), "expected owns for {hit}");
        }
        for miss in [v4_24_miss, v4_28_miss, v6_48_miss, v6_64_miss] {
            assert!(!table_arc.covers_address(miss), "expected miss for {miss}");
            assert!(
                !table_arc.owns_all_ports(miss),
                "expected !owns_all_ports for {miss}"
            );
            assert!(!table_arc.owns(miss, 443), "expected !owns for {miss}");
        }
    });
    assert_eq!(
        allocs, 0,
        "indexed block lookups must perform zero heap allocations"
    );

    // Cross-family isolation: v4-only block table misses v6; v6-only misses v4.
    let v4_only = crate::nat::StaticNatTable::from_snapshots(
        &[StaticNATRuleSnapshot {
            name: "v4-only".into(),
            from_zone: "wan".into(),
            external_ip: "198.51.100.0/24".into(),
            internal_ip: "10.0.0.0/24".into(),
            ..StaticNATRuleSnapshot::default()
        }],
        &crate::nat::NatCounterStore::default(),
    );
    let v4_only_view = v4_only.external_identities().expect("v4-only view");
    assert!(v4_only_view.covers_address("198.51.100.42".parse().expect("v4")));
    assert!(!v4_only_view.covers_address(v6_48_hit));

    let v6_only = crate::nat::StaticNatTable::from_snapshots(
        &[StaticNATRuleSnapshot {
            name: "v6-only".into(),
            from_zone: "wan".into(),
            external_ip: "2001:db8:abcd::/48".into(),
            internal_ip: "fd00:abcd::/48".into(),
            ..StaticNATRuleSnapshot::default()
        }],
        &crate::nat::NatCounterStore::default(),
    );
    let v6_only_view = v6_only.external_identities().expect("v6-only view");
    assert!(v6_only_view.covers_address("2001:db8:abcd::1".parse().expect("v6")));
    assert!(!v6_only_view.covers_address(v4_24_hit));
}
