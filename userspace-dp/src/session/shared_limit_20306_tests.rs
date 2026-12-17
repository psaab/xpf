//! #20306: failover-inherited idle sessions stored only in
//! `ShardedSharedSessions` must still count toward per-source and
//! per-destination session limits without double-counting on lazy
//! materialization.

use super::*;
use crate::afxdp::{
    ForwardingDisposition, ForwardingResolution, ShardedSharedSessions, SyncedSessionEntry,
};
use crate::nat::NatDecision;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

fn test_resolution_20306() -> ForwardingResolution {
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

fn test_metadata_20306(ingress_zone: u32, is_reverse: bool) -> SessionMetadata {
    SessionMetadata {
        ingress_zone,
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

fn make_synced_import_entry(
    src_port: u16,
    ingress_zone: u32,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    origin: SessionOrigin,
    is_reverse: bool,
) -> SyncedSessionEntry {
    let key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip,
        dst_ip,
        src_port,
        dst_port: 443,
        discriminator: TunnelDiscriminator::None,
        routing_domain: 0,
    };
    SyncedSessionEntry {
        key,
        decision: SessionDecision {
            resolution: test_resolution_20306(),
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: test_metadata_20306(ingress_zone, is_reverse),
        origin,
        protocol: crate::ip_proto::PROTO_TCP,
        tcp_flags: crate::tcp_flags::TCP_ACK,
        generation: 0,
        session_id: u64::from(src_port),
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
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
fn idle_inherited_shared_sessions_count_without_double_charging_20306() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let mut table = SessionTable::new();
    table.set_session_limit_active(true);
    table.set_shared_sync_import_limits(shared.sync_import_limits());

    let zone = 10u32;
    let src = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 50));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 0, 2, 80));
    let limit = 4u32;

    // Import `limit` idle forward SyncImport rows (+ reverse companions) ONLY
    // into ShardedSharedSessions — zero local worker rows materialized.
    for i in 0..limit {
        let port = 30_000 + i as u16;
        let fwd = make_synced_import_entry(port, zone, src, dst, SessionOrigin::SyncImport, false);
        let rev = make_synced_import_entry(port, zone, dst, src, SessionOrigin::SyncImport, true);
        shared.insert(fwd.key.clone(), fwd);
        shared.insert(rev.key.clone(), rev);
    }

    assert_eq!(table.len(), 0, "idle inherited sessions are unmaterialized");
    assert_eq!(
        table.session_limit_src_count(zone, src),
        limit,
        "idle inherited SyncImport rows must count toward per-source cap (#20306)"
    );
    assert_eq!(
        table.session_limit_dst_count(zone, dst),
        limit,
        "idle inherited SyncImport rows must count toward per-destination cap (#20306)"
    );
    // Other zone stays unaffected.
    assert_eq!(table.session_limit_src_count(zone + 1, src), 0);

    // Lazily materialize 2 of those 4 inherited sessions onto this worker as
    // SharedMaterialize: effective count must stay `limit` (ZERO double-count!).
    for i in 0..2u16 {
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_TCP,
            src_ip: src,
            dst_ip: dst,
            src_port: 30_000 + i,
            dst_port: 443,
            discriminator: TunnelDiscriminator::None,
            routing_domain: 0,
        };
        assert!(table.upsert_synced_with_origin(
            SessionInstall {
                key,
                decision: SessionDecision {
                    resolution: test_resolution_20306(),
                    nat: NatDecision::default(),
                    install_table_domain: 0,
                    install_table_check: 0,
                },
                metadata: test_metadata_20306(zone, false),
                source_nat_static: None,
                origin: SessionOrigin::SharedMaterialize,
                now_ns: 2_000,
                protocol: crate::ip_proto::PROTO_TCP,
                tcp_flags: crate::tcp_flags::TCP_ACK,
                generation: 0,
                session_id: u64::from(30_000 + i),
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 1,
            },
            true,
        ));
    }
    assert_eq!(
        table.session_limit_src_count(zone, src),
        limit,
        "materializing inherited rows must not double-charge the source (#20306)"
    );
    assert_eq!(table.session_limit_dst_count(zone, dst), limit);

    // Opening 1 brand-new local ForwardFlow adds +1 on top of the inherited cap.
    let fresh_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_TCP,
        src_ip: src,
        dst_ip: dst,
        src_port: 40_000,
        dst_port: 443,
        discriminator: TunnelDiscriminator::None,
        routing_domain: 0,
    };
    assert!(table.install_with_protocol(
        fresh_key,
        SessionDecision {
            resolution: test_resolution_20306(),
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        test_metadata_20306(zone, false),
        3_000,
        crate::ip_proto::PROTO_TCP,
        crate::tcp_flags::TCP_SYN,
    ));
    assert_eq!(table.session_limit_src_count(zone, src), limit + 1);

    // Removing all 4 inherited rows from shared + local drops count back to 1 (the local row).
    for i in 0..limit {
        let key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: crate::ip_proto::PROTO_TCP,
            src_ip: src,
            dst_ip: dst,
            src_port: 30_000 + i as u16,
            dst_port: 443,
            discriminator: TunnelDiscriminator::None,
            routing_domain: 0,
        };
        shared.remove(&key);
        table.delete(&key);
    }
    assert_eq!(table.session_limit_src_count(zone, src), 1);
    assert_eq!(shared.sync_import_limits().total_entries(), 0);
}

#[test]
fn multi_worker_shared_inherited_limit_partitions_once_per_node_20306() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let zone = 7u32;
    let src = IpAddr::V4(Ipv4Addr::new(10, 99, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 99, 1, 1));

    for i in 0..10u16 {
        let fwd =
            make_synced_import_entry(50_000 + i, zone, src, dst, SessionOrigin::SyncImport, false);
        shared.insert(fwd.key.clone(), fwd);
    }

    let mut sum = 0u32;
    for rank in 0..4u32 {
        let mut t = SessionTable::new();
        t.set_session_limit_shard(rank, 4);
        t.set_shared_sync_import_limits(shared.sync_import_limits());
        sum += t.session_limit_src_count(zone, src);
    }
    assert_eq!(
        sum, 10,
        "4 workers must collectively charge each inherited session exactly once (#18640/#20306)"
    );
}

#[test]
fn convert_cluster_synced_to_worker_local_import_balances_limits_and_dst_gate_20306() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let mut table = SessionTable::new();
    table.set_shared_sync_import_limits(shared.sync_import_limits());

    let zone = 12u32;
    let src = IpAddr::V4(Ipv4Addr::new(10, 44, 0, 10));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 44, 1, 20));
    let synced = make_synced_import_entry(51_000, zone, src, dst, SessionOrigin::SyncImport, false);
    let key = synced.key.clone();
    shared.insert(key.clone(), synced);

    // When `session_limit_active` is false, src count still includes idle
    // inherited rows, while dst count stays gated at 0 (#20306).
    assert_eq!(table.session_limit_src_count(zone, src), 1);
    assert_eq!(table.session_limit_dst_count(zone, dst), 0);

    table.set_session_limit_active(true);
    assert_eq!(table.session_limit_dst_count(zone, dst), 1);

    // Materialize as SharedMaterialize -> convert to WorkerLocalImport -> remove
    // from shared + delete from worker: counts must balance back to 0 with 0 underflows.
    assert!(table.upsert_synced_with_origin(
        SessionInstall {
            key: key.clone(),
            decision: SessionDecision {
                resolution: test_resolution_20306(),
                nat: NatDecision::default(),
                install_table_domain: 0,
                install_table_check: 0,
            },
            metadata: test_metadata_20306(zone, false),
            source_nat_static: None,
            origin: SessionOrigin::SharedMaterialize,
            now_ns: 2_000,
            protocol: crate::ip_proto::PROTO_TCP,
            tcp_flags: crate::tcp_flags::TCP_ACK,
            generation: 0,
            session_id: 51_000,
            tcp_close_class: 0,
            tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
            persistent_lease_hold: None,
            fwd_packets: 1,
            rev_packets: 1,
        },
        true,
    ));
    assert_eq!(table.session_limit_src_count(zone, src), 1);
    assert_eq!(table.session_limit_dst_count(zone, dst), 1);

    // Sibling promoted the row in shared -> local row converts to WorkerLocalImport.
    shared.with_entry_mut(&key, |entry| {
        if let Some(e) = entry {
            e.origin = SessionOrigin::SharedPromote;
        }
    });
    assert!(table.convert_cluster_synced_to_worker_local_import(&key));
    assert_eq!(table.session_limit_src_count(zone, src), 0);
    assert_eq!(table.session_limit_dst_count(zone, dst), 0);
    assert_eq!(table.session_limit_src_map_len(), 0);
    assert_eq!(table.session_limit_dec_underflows(), 0);

    // Deleting the converted WorkerLocalImport row must not underflow.
    table.delete(&key);
    assert_eq!(table.session_limit_src_count(zone, src), 0);
    assert_eq!(table.session_limit_src_map_len(), 0);
    assert_eq!(table.session_limit_dec_underflows(), 0);
}

#[test]
fn multi_worker_non_share_rank_materialization_does_not_double_charge_20642() {
    let shared = Arc::new(ShardedSharedSessions::new());
    let zone = 9u32;
    let src = IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1));
    let dst = IpAddr::V4(Ipv4Addr::new(10, 77, 1, 1));

    let synced = make_synced_import_entry(52_000, zone, src, dst, SessionOrigin::SyncImport, false);
    let key = synced.key.clone();
    shared.insert(key.clone(), synced);

    let mut rank0 = SessionTable::new();
    rank0.set_session_limit_active(true);
    rank0.set_session_limit_shard(0, 2);
    rank0.set_shared_sync_import_limits(shared.sync_import_limits());

    let mut rank1 = SessionTable::new();
    rank1.set_session_limit_active(true);
    rank1.set_session_limit_shard(1, 2);
    rank1.set_shared_sync_import_limits(shared.sync_import_limits());

    let sum_src = |r0: &SessionTable, r1: &SessionTable| {
        r0.session_limit_src_count(zone, src) + r1.session_limit_src_count(zone, src)
    };
    let sum_dst = |r0: &SessionTable, r1: &SessionTable| {
        r0.session_limit_dst_count(zone, dst) + r1.session_limit_dst_count(zone, dst)
    };

    // 1. Before materialization: partitioned shares are [1, 0] -> node sum = (1, 1).
    assert_eq!(rank0.session_limit_src_count(zone, src), 1);
    assert_eq!(rank1.session_limit_src_count(zone, src), 0);
    assert_eq!(sum_src(&rank0, &rank1), 1);
    assert_eq!(sum_dst(&rank0, &rank1), 1);

    let make_install = |origin: SessionOrigin| SessionInstall {
        key: key.clone(),
        decision: SessionDecision {
            resolution: test_resolution_20306(),
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: test_metadata_20306(zone, false),
        origin,
        now_ns: 2_000,
        protocol: crate::ip_proto::PROTO_TCP,
        tcp_flags: crate::tcp_flags::TCP_ACK,
        generation: 0,
        session_id: 52_000,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        persistent_lease_hold: None,
        source_nat_static: None,
        fwd_packets: 1,
        rev_packets: 1,
    };

    // 2. Materialize FIRST on non-share rank 1 -> node sum MUST stay (1, 1), never (2, 2).
    assert!(rank1.upsert_synced_with_origin(make_install(SessionOrigin::SharedMaterialize), true));
    assert_eq!(
        sum_src(&rank0, &rank1),
        1,
        "#20642: materializing inherited session on rank 1 must not double-charge source"
    );
    assert_eq!(
        sum_dst(&rank0, &rank1),
        1,
        "#20642: materializing inherited session on rank 1 must not double-charge destination"
    );

    // 3. Aligned control: materializing on rank 0 as well still keeps node sum at (1, 1).
    assert!(rank0.upsert_synced_with_origin(make_install(SessionOrigin::SharedMaterialize), true));
    assert_eq!(sum_src(&rank0, &rank1), 1);
    assert_eq!(sum_dst(&rank0, &rank1), 1);

    // 4. Promotion on rank 1 transfers the single charge cleanly: shared index
    //    retires SyncImport while rank 1 becomes counted SharedPromote.
    shared.with_entry_mut(&key, |entry| {
        if let Some(e) = entry {
            e.origin = SessionOrigin::SharedPromote;
        }
    });
    assert!(rank1.upsert_synced_with_origin(make_install(SessionOrigin::SharedPromote), true));
    assert!(rank0.convert_cluster_synced_to_worker_local_import(&key));
    assert_eq!(rank0.session_limit_src_count(zone, src), 0);
    assert_eq!(rank1.session_limit_src_count(zone, src), 1);
    assert_eq!(sum_src(&rank0, &rank1), 1);
    assert_eq!(sum_dst(&rank0, &rank1), 1);

    // 5. Removal across shared + workers drops totals back to (0, 0) with zero underflows.
    shared.remove(&key);
    rank1.delete(&key);
    rank0.delete(&key);
    assert_eq!(sum_src(&rank0, &rank1), 0);
    assert_eq!(sum_dst(&rank0, &rank1), 0);
    assert_eq!(rank0.session_limit_dec_underflows(), 0);
    assert_eq!(rank1.session_limit_dec_underflows(), 0);
}
