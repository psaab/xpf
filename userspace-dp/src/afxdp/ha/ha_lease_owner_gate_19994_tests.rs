//! Regression tests for `#19994` (session-socket HA lease refresh propagates
//! to live L2 runtime) and `#20091` (coordinator `#9678` local-ownership gate
//! re-resolves local owner RG cache-free like worker `#14669`).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use crate::afxdp::bpf_map::RECORDER_ONLY_MAP_FD;
use crate::afxdp::coordinator::{Coordinator, WorkerRuntimeRecord};
use crate::afxdp::ha::HaRefreshOutcome;
use crate::afxdp::shared_ops::publish_shared_session;
use crate::afxdp::testfx::{test_forwarding_state_split_rgs, test_key, test_metadata};
use crate::afxdp::types::ForwardingState;
use crate::afxdp::worker::SyncedSessionEntry;
use crate::afxdp::{
    ForwardingDisposition, PROTO_TCP, SyncedImportOutcome, WorkerCommand,
};
use crate::nat::{NatDecision, NatHolder, SourceNatFlowKey, TranslatedTuple};
use crate::protocol::HAGroupStatus;
use crate::session::{SessionOrigin, TcpHandshakeState};

fn test_worker_handle(
    commands: Arc<crate::afxdp::WorkerCommandQueue>,
) -> crate::afxdp::WorkerHandle {
    crate::afxdp::WorkerHandle {
        stop: Arc::new(crate::afxdp::CachePaddedAtomicBool::new(false)),
        heartbeat: Arc::new(crate::afxdp::CachePaddedAtomicU64::new(0)),
        commands,
        session_export_ack: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        cos_status: Arc::new(crate::afxdp::WorkerCoSStatusSlot::new()),
        runtime_atomics: Arc::new(crate::afxdp::worker_runtime::WorkerRuntimeAtomics::new()),
        cold_path_atomics: Arc::new(crate::afxdp::cold_path_hist::WorkerColdPathAtomics::new()),
    }
}

#[test]
fn session_socket_ha_lease_refresh_updates_live_l2_runtime_mirror_19994() {
    let mut coordinator = Coordinator::new();
    let forwarding = test_forwarding_state_split_rgs();
    coordinator.set_forwarding_for_test(forwarding);

    // 1. Initial locked HA publish activates RG1 with a bounded watchdog deadline.
    let now_secs = crate::afxdp::neighbor::monotonic_nanos() / 1_000_000_000;
    let initial_wd = now_secs;
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: true,
            watchdog_timestamp: initial_wd,
            ..HAGroupStatus::default()
        }])
        .expect("initial locked HA publish");

    let live_l2 = Arc::clone(&coordinator.session_domain().runtime_view().forwarding().l2_runtime);
    let initial_deadline = initial_wd + crate::afxdp::HA_WATCHDOG_STALE_AFTER_SECS;
    assert!(
        live_l2.is_rg_active_at(1, now_secs),
        "RG1 must be active in L2 runtime right after initial publish"
    );
    assert!(
        !live_l2.is_rg_active_at(1, initial_deadline + 5),
        "RG1 must expire past initial deadline without refresh"
    );

    // 2. Steady-state session-socket heartbeat refresh advances the watchdog
    //    deadline by +30 s via `try_refresh_ha_leases` (never touching locked path).
    let refreshed_wd = now_secs + 30;
    let outcome = coordinator.session_domain().try_refresh_ha_leases(&[HAGroupStatus {
        rg_id: 1,
        active: true,
        watchdog_timestamp: refreshed_wd,
        ..HAGroupStatus::default()
    }]);
    assert_eq!(outcome, HaRefreshOutcome::Served(1));

    // 3. Past the original deadline (initial_deadline + 5), L2 runtime MUST stay active!
    assert!(
        live_l2.is_rg_active_at(1, initial_deadline + 5),
        "#19994: session-socket HA lease refresh must extend live L2 runtime deadline"
    );
    assert!(
        live_l2.is_rg_active_at(1, refreshed_wd + crate::afxdp::HA_WATCHDOG_STALE_AFTER_SECS - 1),
        "#19994: L2 runtime must remain active through the refreshed deadline"
    );
    // And an actually expired deadline past the refreshed horizon still fails closed.
    assert!(
        !live_l2.is_rg_active_at(1, refreshed_wd + crate::afxdp::HA_WATCHDOG_STALE_AFTER_SECS + 1),
        "#19994: L2 runtime must still drop once the refreshed lease genuinely expires"
    );

    // 4. Transition (demote RG1 -> inactive) still goes through locked path and drops L2!
    coordinator
        .update_ha_state(&[HAGroupStatus {
            rg_id: 1,
            active: false,
            watchdog_timestamp: refreshed_wd + 1,
            ..HAGroupStatus::default()
        }])
        .expect("demote rg1");
    assert!(
        !live_l2.is_rg_active_at(1, now_secs),
        "#19994: demoted RG must be inactive in L2 runtime"
    );
}

fn split_rg_local_rg2_forwarding() -> ForwardingState {
    let mut forwarding = test_forwarding_state_split_rgs();
    // Make `test_key().dst_ip` resolve to egress ifindex 13, which belongs to RG2!
    let mut eg = forwarding
        .egress
        .values()
        .next()
        .expect("split-rg fixture has at least one egress")
        .clone();
    eg.bind_ifindex = 13;
    eg.redundancy_group = 2;
    eg.primary_v4 = Some(Ipv4Addr::new(198, 51, 100, 1));
    eg.src_mac = [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x22];
    forwarding.egress.insert(13, eg);
    forwarding
        .routes_v4
        .entry("inet.0".to_string())
        .or_default()
        .clear();
    forwarding
        .routes_v4
        .entry("inet.0".to_string())
        .or_default()
        .push(crate::afxdp::RouteEntryV4 {
            prefix: crate::afxdp::PrefixV4::from_net(
                ipnet::Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 0).unwrap(),
            ),
            next_hops: vec![crate::afxdp::RouteNextHopV4 {
                next_hop: Some(Ipv4Addr::new(198, 51, 100, 254)),
                ifindex: 13,
                logical_interface_id: 13,
                tunnel_endpoint_id: 0,
                link_down: false,
                weight: 1,
            }],
            discard: false,
            reject: false,
            flags: 0,
            next_table: String::new(),
            preference: 5,
            mtu: 0,
            rule_priority: 0,
        });
    forwarding.neighbors.insert(
        (13, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254))),
        crate::afxdp::NeighborEntry {
            mac: [0x00, 0x11, 0x22, 0x33, 0x44, 0x22],
        },
    );
    forwarding.source_nat_rules = crate::nat::parse_source_nat_rules(&[
        crate::SourceNATRuleSnapshot {
            name: "snat-20091".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "wan".to_string(),
            source_addresses: vec!["0.0.0.0/0".to_string()],
            pool_name: "pool-20091".to_string(),
            pool_addresses: vec!["203.0.113.10/32".to_string()],
            port_low: 20_000,
            port_high: 60_000,
            ..crate::SourceNATRuleSnapshot::default()
        },
    ]);
    forwarding
}

#[test]
fn coordinator_9678_gate_reresolves_local_owner_rg_before_allocator_mutation_20091() {
    let forwarding = split_rg_local_rg2_forwarding();
    let snat_alloc = forwarding.source_nat_rules[0].pool_allocator.clone();
    let mut coordinator = Coordinator::new();
    coordinator.set_forwarding_for_test(forwarding);
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            session_map_fd: Some(crate::afxdp::bpf_map::OwnedFd {
                fd: RECORDER_ONLY_MAP_FD,
            }),
            ..Default::default()
        }));
    let q0 = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    coordinator.workers.register(
        0,
        WorkerRuntimeRecord::for_test(test_worker_handle(Arc::clone(&q0))),
        None,
    );

    // Split-RG state: RG1 is INACTIVE on this node, RG2 is ACTIVE on this node.
    let now_secs = crate::afxdp::neighbor::monotonic_nanos() / 1_000_000_000;
    coordinator
        .update_ha_state(&[
            HAGroupStatus {
                rg_id: 1,
                active: false,
                watchdog_timestamp: now_secs,
                ..HAGroupStatus::default()
            },
            HAGroupStatus {
                rg_id: 2,
                active: true,
                watchdog_timestamp: now_secs + 3600,
                ..HAGroupStatus::default()
            },
        ])
        .expect("set split-RG state");

    // 1. Install a LIVE locally-owned SNAT session on RG2 holding port T1 (29_001).
    let mut key = test_key();
    key.protocol = PROTO_TCP;
    key.src_port = 47_001;
    key.dst_port = 443;
    let port_t1 = 29_001u16;
    let port_t2 = 29_002u16;
    let flow_key = SourceNatFlowKey {
        protocol: key.protocol,
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        src_port: key.src_port,
        dst_port: key.dst_port,
        routing_scope: 0,
    };
    let nat_t1 = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        rewrite_src_port: Some(port_t1),
        ..NatDecision::default()
    };
    let nat_t2 = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10))),
        rewrite_src_port: Some(port_t2),
        ..NatDecision::default()
    };
    assert!(snat_alloc.reserve_flow(
        flow_key,
        TranslatedTuple {
            ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            port: port_t1,
        },
        0,
        false,
        1_000,
        NatHolder::Worker(0),
    ));
    assert!(snat_alloc.debug_is_port_occupied(0, port_t1));

    let mut local_meta = test_metadata();
    local_meta.owner_rg_id = 2;
    let local_entry = SyncedSessionEntry {
        created_ns: 1_000,
        last_activity_ns: 1_000,
        first_held_ns: 0,
        expires_after_ns: 0,
        seen_rg_epoch: 1,
        materialized_workers: 1u128 << 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        key: key.clone(),
        decision: crate::afxdp::SessionDecision {
            resolution: crate::afxdp::ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 13,
                tx_ifindex: 13,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 254))),
                neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x22]),
                src_mac: Some([0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0x22]),
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 1500,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: nat_t1,
            install_table_domain: 0,
            install_table_check: 0,
        },
        metadata: local_meta,
        leak_incarnation: 0,
        origin: SessionOrigin::ForwardFlow,
        protocol: PROTO_TCP,
        tcp_flags: 0x10,
        generation: 1,
        session_id: 0x20091_01,
        tcp_close_class: 0,
        tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
        rev_packets: 1,
        fwd_packets: 1,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
        source_nat_static: Some(false),
    };
    publish_shared_session(
        &coordinator.sessions.synced,
        &coordinator.sessions.nat,
        &coordinator.sessions.forward_wire,
        &coordinator.sessions.owner_rg_indexes,
        &local_entry,
    );

    // 2. Peer imports the SAME 5-tuple stamped with INACTIVE RG1 and DIFFERENT SNAT port T2!
    let mut peer_entry = local_entry.clone();
    peer_entry.origin = SessionOrigin::SyncImport;
    peer_entry.metadata.owner_rg_id = 1; // peer's divergent inactive RG1 stamp!
    peer_entry.decision.nat = nat_t2;
    peer_entry.session_id = 0x20091_02;
    peer_entry.generation = 2;
    peer_entry.materialized_workers = 0;

    let outcome = coordinator.upsert_synced_session(peer_entry);
    assert_eq!(outcome, SyncedImportOutcome::Applied);

    // 3. Coordinator #9678 gate MUST have re-resolved local owner RG2 (active!)
    //    and refused BEFORE touching allocator, shared map, or worker fan-out!
    assert!(
        snat_alloc.debug_is_port_occupied(0, port_t1),
        "#20091: incumbent local SNAT port T1 must NOT be evicted by peer import stamped RG1"
    );
    assert!(
        !snat_alloc.debug_is_port_occupied(0, port_t2),
        "#20091: peer SNAT port T2 must NOT be reserved when local FIB owner RG2 is active"
    );
    let stored = coordinator.sessions.synced.get_cloned(&key).unwrap();
    assert_eq!(
        stored.decision.nat.rewrite_src_port,
        Some(port_t1),
        "#20091: shared map must keep incumbent local translation T1"
    );
    assert_eq!(stored.session_id, 0x20091_01);
    assert!(
        q0.lock()
            .unwrap()
            .iter()
            .all(|cmd| !matches!(cmd, WorkerCommand::UpsertSynced(_))),
        "#20091: no UpsertSynced fan-out may be queued when coordinator #9678 gate refuses"
    );
}

#[test]
fn post_failover_synced_pptp_teardown_reaches_inbox_drain_without_prior_teach_20076() {
    use crate::session::pptp::{ControlChannelId, PptpCall};
    use crate::session::pptp_control::{PPTP_CONTROL_PORT, PendingControlSegment, PptpControlInbox};

    let pac = IpAddr::V4(Ipv4Addr::new(10, 0, 20, 10));
    let pns = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 40));
    let other = IpAddr::V4(Ipv4Addr::new(10, 0, 20, 99));
    let ctrl = ControlChannelId::new(pac, 52_000, pns, PPTP_CONTROL_PORT);
    let unrelated_ctrl = ControlChannelId::new(other, 52_001, pns, PPTP_CONTROL_PORT);
    let call_cdn = PptpCall::new(pac, 301, pns, 401);
    let call_stop = PptpCall::new(pac, 302, pns, 402);
    let t0 = 50 * 1_000_000_000u64;

    let mut sessions = crate::session::SessionTable::new();
    let h_cdn = sessions
        .pptp_mut()
        .install_synced_association(call_cdn, t0)
        .expect("synced install 1");
    let h_stop = sessions
        .pptp_mut()
        .install_synced_association(call_stop, t0)
        .expect("synced install 2");

    // #20076: `has_control_channel` MUST return true for matching peer pair
    // (enabling CDN, StopControl, and TCP/1723 FIN/RST teardown after failover)
    // and false for unrelated peers.
    assert!(
        sessions.pptp().has_control_channel(ctrl),
        "#20076: has_control_channel must recognize control-less synced associations for same peers"
    );
    assert!(
        !sessions.pptp().has_control_channel(unrelated_ctrl),
        "#20076: unrelated peers must not match control-less synced associations"
    );

    // 1. Drain a Call-Disconnect-Notify (CDN) through `drain_pptp_control_inbox_for_worker`
    //    even though `inbox` NEVER taught `ctrl` on this new active node (`was_taught == false`).
    let inbox = PptpControlInbox::default();
    let mut cdn = vec![0u8; 148];
    cdn[0..2].copy_from_slice(&148u16.to_be_bytes());
    cdn[2..4].copy_from_slice(&1u16.to_be_bytes());
    cdn[4..8].copy_from_slice(&0x1a2b_3c4du32.to_be_bytes());
    cdn[8..10].copy_from_slice(&13u16.to_be_bytes()); // CTRL_CALL_DISCONNECT_NOTIFY
    cdn[12..14].copy_from_slice(&301u16.to_be_bytes());
    assert!(inbox.push(PendingControlSegment {
        src: pac,
        dst: pns,
        src_port: 52_000,
        dst_port: PPTP_CONTROL_PORT,
        captured_ns: t0 + 5_000_000_000,
        epoch: 0,
        payload: cdn,
    }));
    let _ = crate::afxdp::worker_queue::drain_pptp_control_inbox_for_worker(
        &inbox,
        &mut sessions,
        None,
        &[],
        t0 + 6_000_000_000,
    );
    assert!(
        !sessions.pptp().has_handle(h_cdn),
        "#20076: CDN drained on untaught post-failover node must retire synced association"
    );
    assert!(
        sessions.pptp().has_handle(h_stop),
        "other synced call must survive single-call CDN"
    );

    // 2. Drain a Stop-Control-Connection-Request through `drain_pptp_control_inbox_for_worker`
    //    to retire remaining control-less synced call on that peer pair.
    let mut stop = vec![0u8; 16];
    stop[0..2].copy_from_slice(&16u16.to_be_bytes());
    stop[2..4].copy_from_slice(&1u16.to_be_bytes());
    stop[4..8].copy_from_slice(&0x1a2b_3c4du32.to_be_bytes());
    stop[8..10].copy_from_slice(&3u16.to_be_bytes()); // CTRL_STOP_CONTROL_REQUEST
    assert!(inbox.push(PendingControlSegment {
        src: pac,
        dst: pns,
        src_port: 52_000,
        dst_port: PPTP_CONTROL_PORT,
        captured_ns: t0 + 10_000_000_000,
        epoch: 0,
        payload: stop,
    }));
    let _ = crate::afxdp::worker_queue::drain_pptp_control_inbox_for_worker(
        &inbox,
        &mut sessions,
        None,
        &[],
        t0 + 12_000_000_000,
    );
    assert!(
        !sessions.pptp().has_handle(h_stop),
        "#20076: StopControl drained on untaught post-failover node must retire synced calls"
    );
    assert!(
        !sessions.pptp().has_control_channel(ctrl),
        "#20076: has_control_channel must clear once last synced association retires"
    );
}
