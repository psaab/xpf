//! Regression tests for #20173: HA replication of stateful LB DNAT bindings
//! over the async `SessionDelta` -> `SessionDomain::upsert_synced_session` path.
//!
//! Covers all three conditional failover disruption modes:
//! 1. Server-first reply arriving on standby right after active takeover.
//! 2. SNAT PAT source-port remap collision surviving failover in both directions.
//! 3. Backend weight change / graceful drain at failover keeping established
//!    flows pinned to their original backend (IPv4 + IPv6).
//! 4. Standby pollution guard (rejects unknown backend) and Close retraction.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use crate::afxdp::{Coordinator, SyncedSessionEntry};
use crate::session::{SessionDelta, SessionDeltaKind, SessionOrigin};

use super::flow_cache::WorkerLbFlowCache;
use super::ha_sync::{build_dnat_ha_delta_v4, build_dnat_ha_delta_v6};
use super::{
    LbBackendConfig, LbEngine, LbMode, LbProgram, LbVipConfig, MAGLEV_M, PROTO_TCP,
};

fn delta_to_synced_entry(delta: &SessionDelta) -> SyncedSessionEntry {
    SyncedSessionEntry {
        key: delta.key.clone(),
        decision: delta.decision,
        metadata: delta.metadata.clone(),
        source_nat_static: None,
        leak_incarnation: 0,
        origin: SessionOrigin::SyncImport,
        protocol: delta.key.protocol,
        tcp_flags: 0x10,
        generation: 1,
        session_id: delta.session_id,
        tcp_close_class: delta.tcp_close_class,
        tcp_handshake_state: delta.tcp_handshake_state,
        rev_packets: 0,
        fwd_packets: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
        created_ns: 0,
        last_activity_ns: 0,
        first_held_ns: 0,
        expires_after_ns: 0,
        seen_rg_epoch: 0,
        materialized_workers: 0,
    }
}

#[test]
fn dnat_ha_replication_survives_server_first_pat_remap_and_weight_change_v4_20173() {
    let vip = Ipv4Addr::new(198, 51, 100, 73);
    let snat = Ipv4Addr::new(10, 250, 73, 1);
    let be1 = Ipv4Addr::new(10, 0, 73, 1);
    let be2 = Ipv4Addr::new(10, 0, 73, 2);
    let client_a = Ipv4Addr::new(192, 0, 2, 101);
    let client_b = Ipv4Addr::new(192, 0, 2, 102);
    let t0 = 1_000_000_000u64;

    let prog_node1 = LbProgram {
        vips: vec![LbVipConfig {
            name: "ha-dnat-v4".into(),
            addr: IpAddr::V4(vip),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: Some(IpAddr::V4(snat)),
            redundancy_group: 1,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(be1),
                    weight: 100,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(be2),
                    weight: 100,
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    };

    let node1 = LbEngine::new();
    node1.update_program(prog_node1.clone());
    let mut fc1 = WorkerLbFlowCache::default();
    let g1 = node1.load_table();
    let t1 = g1.as_deref().unwrap();

    // Find a source port where client_a and client_b hash to the SAME backend so
    // client_b triggers a deterministic SNAT PAT source-port collision remap!
    let mut shared_sport = 40000u16;
    let chosen_be;
    loop {
        let p_a = node1
            .plan_forward_v4(t1, &fc1, 0, client_a, vip, shared_sport, 443, PROTO_TCP, 0x02, t0)
            .unwrap();
        let p_b = node1
            .plan_forward_v4(t1, &fc1, 0, client_b, vip, shared_sport, 443, PROTO_TCP, 0x02, t0)
            .unwrap();
        if p_a.backend_ip == p_b.backend_ip {
            chosen_be = p_a.backend_ip;
            break;
        }
        shared_sport += 1;
    }

    // Node 1 establishes BOTH client_a (unremapped) and client_b (PAT-remapped).
    let plan_a = node1
        .plan_forward_v4(t1, &fc1, 0, client_a, vip, shared_sport, 443, PROTO_TCP, 0x02, t0)
        .unwrap();
    let comm_a = node1
        .commit_forward_v4(t1, &mut fc1, &plan_a, 0, 0x02, 60, t0)
        .unwrap();
    assert_eq!(comm_a.translated_sport, None);
    let delta_a_open =
        build_dnat_ha_delta_v4(&plan_a, comm_a.dnat_record.unwrap(), comm_a.translated_sport, t0)
            .expect("Open delta for client_a");
    assert_eq!(delta_a_open.kind, SessionDeltaKind::Open);

    // Promote client_a to Established (SYN-ACK reverse -> ACK forward -> emits Update).
    let rev_a = node1
        .peek_reverse_dnat_v4(0, chosen_be, snat, 8443, shared_sport, PROTO_TCP, t0 + 1)
        .unwrap();
    assert!(node1.advance_reverse_dnat_v4(rev_a.receipt, 0x12, t0 + 1));
    let plan_a_ack = node1
        .plan_forward_v4(t1, &fc1, 0, client_a, vip, shared_sport, 443, PROTO_TCP, 0x10, t0 + 2)
        .unwrap();
    let comm_a_ack = node1
        .commit_forward_v4(t1, &mut fc1, &plan_a_ack, 0, 0x10, 60, t0 + 2)
        .unwrap();
    let delta_a_est = build_dnat_ha_delta_v4(
        &plan_a_ack,
        comm_a_ack.dnat_record.unwrap(),
        comm_a_ack.translated_sport,
        t0 + 2,
    )
    .expect("Update delta on Established promotion");
    assert_eq!(delta_a_est.kind, SessionDeltaKind::Update);

    // Steady-state Established data packet emits NO redundant HA delta.
    let comm_a_steady = node1
        .commit_forward_v4(t1, &mut fc1, &plan_a_ack, 0, 0x18, 1200, t0 + 3)
        .unwrap();
    assert!(
        build_dnat_ha_delta_v4(
            &plan_a_ack,
            comm_a_steady.dnat_record.unwrap(),
            comm_a_steady.translated_sport,
            t0 + 3
        )
        .is_none(),
        "steady-state Established packets must not emit HA deltas"
    );

    // Client B collides on `(chosen_be, snat, 8443, shared_sport)` -> PAT-remapped port!
    let plan_b = node1
        .plan_forward_v4(t1, &fc1, 0, client_b, vip, shared_sport, 443, PROTO_TCP, 0x02, t0 + 4)
        .unwrap();
    let comm_b = node1
        .commit_forward_v4(t1, &mut fc1, &plan_b, 0, 0x02, 60, t0 + 4)
        .unwrap();
    let pat_port = comm_b
        .translated_sport
        .expect("client_b must receive a PAT-remapped source port");
    assert_ne!(pat_port, shared_sport);
    let delta_b_open =
        build_dnat_ha_delta_v4(&plan_b, comm_b.dnat_record.unwrap(), comm_b.translated_sport, t0 + 4)
            .expect("Open delta for PAT-remapped client_b");

    // Node 2 (standby) has `chosen_be` DRAINED (weight = 0) so Maglev would pick the OTHER backend!
    let node2 = Arc::new(LbEngine::new());
    node2.update_program(LbProgram {
        vips: vec![LbVipConfig {
            name: "ha-dnat-v4".into(),
            addr: IpAddr::V4(vip),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: Some(IpAddr::V4(snat)),
            redundancy_group: 1,
            backends: vec![
                LbBackendConfig {
                    addr: IpAddr::V4(be1),
                    weight: if be1 == chosen_be { 0 } else { 100 },
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
                LbBackendConfig {
                    addr: IpAddr::V4(be2),
                    weight: if be2 == chosen_be { 0 } else { 100 },
                    target_port: 8443,
                    mac: None,
                    egress_ifindex: 0,
                },
            ],
        }],
        table_size: MAGLEV_M,
    });

    // Replicate deltas into Node 2 via the real `try_import_synced_dnat_session` path.
    assert_eq!(
        node2.try_import_synced_dnat_session(&delta_to_synced_entry(&delta_a_open), t0 + 10),
        Some(true)
    );
    assert_eq!(
        node2.try_import_synced_dnat_session(&delta_to_synced_entry(&delta_a_est), t0 + 11),
        Some(true)
    );
    assert_eq!(
        node2.try_import_synced_dnat_session(&delta_to_synced_entry(&delta_b_open), t0 + 12),
        Some(true)
    );

    // ── FAILOVER TO NODE 2 ──
    let mut fc2 = WorkerLbFlowCache::default();
    let g2 = node2.load_table();
    let t2 = g2.as_deref().unwrap();

    // 1. Server-first reply for client_a BEFORE client sends anything -> translates cleanly!
    let rev_a_after = node2
        .peek_reverse_dnat_v4(0, chosen_be, snat, 8443, shared_sport, PROTO_TCP, t0 + 20)
        .expect("server-first reply for client_a must hit replicated DNAT store");
    assert_eq!(rev_a_after.vip_ip, vip);
    assert_eq!(rev_a_after.vip_port, 443);
    assert_eq!(rev_a_after.orig_client_ip, Some(client_a));
    assert_eq!(rev_a_after.orig_client_port, None);

    // 2. Server-first reply for PAT-remapped client_b -> restores exact original client_b & port!
    let rev_b_after = node2
        .peek_reverse_dnat_v4(0, chosen_be, snat, 8443, pat_port, PROTO_TCP, t0 + 21)
        .expect("server-first reply for PAT-remapped client_b must hit replicated DNAT store");
    assert_eq!(rev_b_after.vip_ip, vip);
    assert_eq!(rev_b_after.orig_client_ip, Some(client_b));
    assert_eq!(rev_b_after.orig_client_port, Some(shared_sport));

    // 3. Client-first ACK after weight change/drain stays pinned to `chosen_be` AND keeps `pat_port`!
    let plan_b_post = node2
        .plan_forward_v4(t2, &fc2, 0, client_b, vip, shared_sport, 443, PROTO_TCP, 0x10, t0 + 22)
        .expect("client_b post-failover plan");
    assert_eq!(
        plan_b_post.backend_ip, chosen_be,
        "replicated DNAT binding must keep client_b pinned to drained chosen_be"
    );
    assert!(plan_b_post.from_cache);
    let comm_b_post = node2
        .commit_forward_v4(t2, &mut fc2, &plan_b_post, 0, 0x10, 60, t0 + 22)
        .expect("client_b post-failover commit");
    assert_eq!(
        comm_b_post.translated_sport,
        Some(pat_port),
        "post-failover commit must preserve the exact PAT source port"
    );

    // 4. Standby-state pollution guard: unknown backend IP MUST be refused (`Some(false)`).
    let mut bad_entry = delta_to_synced_entry(&delta_a_open);
    bad_entry.decision.nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(10, 99, 99, 99)));
    assert_eq!(
        node2.try_import_synced_dnat_session(&bad_entry, t0 + 25),
        Some(false),
        "unknown backend must be rejected to prevent standby pollution"
    );

    // 5. Close retraction removes replicated binding cleanly.
    assert!(node2.remove_synced_dnat_session(&delta_a_open.key));
    assert!(
        node2
            .peek_reverse_dnat_v4(0, chosen_be, snat, 8443, shared_sport, PROTO_TCP, t0 + 30)
            .is_none()
    );
}

#[test]
fn dnat_ha_replication_end_to_end_via_session_domain_and_ipv6_20173() {
    let vip6 = "2001:db8:73::1".parse::<Ipv6Addr>().unwrap();
    let be6 = "2001:db8:73:1::1".parse::<Ipv6Addr>().unwrap();
    let client6 = "2001:db8:73:c::10".parse::<Ipv6Addr>().unwrap();
    let t0 = 2_000_000_000u64;

    let node1 = LbEngine::new();
    let prog6 = LbProgram {
        vips: vec![LbVipConfig {
            name: "ha-dnat-v6".into(),
            addr: IpAddr::V6(vip6),
            proto: PROTO_TCP,
            port: 443,
            mode: LbMode::Dnat,
            encap_source: None,
            snat_source: None,
            redundancy_group: 1,
            backends: vec![LbBackendConfig {
                addr: IpAddr::V6(be6),
                weight: 100,
                target_port: 8443,
                mac: None,
                egress_ifindex: 0,
            }],
        }],
        table_size: MAGLEV_M,
    };
    node1.update_program(prog6.clone());

    let mut fc1 = WorkerLbFlowCache::default();
    let g1 = node1.load_table();
    let t1 = g1.as_deref().unwrap();
    let p6 = node1
        .plan_forward_v6(t1, &fc1, 0, client6, vip6, 54321, 443, PROTO_TCP, 0x02, t0)
        .unwrap();
    let c6 = node1
        .commit_forward_v6(t1, &mut fc1, &p6, 0, 0x02, 80, t0)
        .unwrap();
    let d6 = build_dnat_ha_delta_v6(&p6, c6.dnat_record.unwrap(), c6.translated_sport, t0)
        .expect("v6 Open delta");

    // Drive through a real standby `Coordinator::session_domain.upsert_synced_session`!
    let mut coord = Coordinator::new();
    coord.lb.update_program(prog6);
    coord.publish_runtime_view();
    let entry6 = delta_to_synced_entry(&d6);
    assert_eq!(
        coord.session_domain.upsert_synced_session(entry6.clone()),
        crate::afxdp::SyncedImportOutcome::Applied
    );

    // Server-first IPv6 reply after failover hits `coord.lb`'s replicated DNAT store!
    let rev6 = coord
        .lb
        .peek_reverse_dnat_v6(0, be6, client6, 8443, 54321, PROTO_TCP, crate::afxdp::monotonic_nanos())
        .expect("IPv6 server-first reply must hit Coordinator::lb after SessionDomain import");
    assert_eq!(rev6.vip_ip, vip6);
    assert_eq!(rev6.vip_port, 443);

    // SessionDomain delete retracts the replicated IPv6 DNAT binding cleanly.
    assert_eq!(
        coord.session_domain.delete_synced_session(entry6.key.clone(), false),
        crate::afxdp::SyncedDeleteOutcome::Applied
    );
    assert!(
        coord
            .lb
            .peek_reverse_dnat_v6(0, be6, client6, 8443, 54321, PROTO_TCP, crate::afxdp::monotonic_nanos())
            .is_none()
    );
}
