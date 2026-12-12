// #19372: conntrack mirror `state` derivation, builder stamping, edge-triggered
// state restamping, and monotonic ct-slice refresh tests.

use super::{build_conntrack_value_v4, build_conntrack_value_v6};
use crate::afxdp::bpf_map::{
    CONNTRACK_TEST_MAP_FD, ConntrackPublishResult, SESS_STATE_CLOSE_WAIT, SESS_STATE_CLOSED,
    SESS_STATE_ESTABLISHED, SESS_STATE_FIN_WAIT, SESS_STATE_NEW, SESS_STATE_NONE,
    SESS_STATE_SYN_RECV, SESS_STATE_SYN_SENT, SESS_STATE_TIME_WAIT, advance_conntrack_state,
    clear_conntrack_rows_for_test, conntrack_row_for_test,
    conntrack_timeout_restamp_calls_for_test, publish_bpf_conntrack_entry,
    refresh_bpf_conntrack_last_seen, restamp_bpf_conntrack_state,
    restamp_bpf_conntrack_timeout_and_state, take_conntrack_publish_guard,
};
use crate::afxdp::worker::SyncedSessionEntry;
use crate::afxdp::{ForwardingDisposition, ForwardingResolution};
use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};
use crate::nat::NatDecision;
use crate::policy::PolicyState;
use crate::session::{
    SessionDecision, SessionInstall, SessionKey, SessionMetadata, SessionOrigin, SessionTable,
    TcpCloseClass, TcpHandshakeState, conntrack_state_from_wire, reverse_session_key,
};
use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn decision_19372() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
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

fn metadata_19372(is_reverse: bool, app_timeout_ns: Option<u64>) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: if is_reverse { 2 } else { 1 },
        egress_zone: if is_reverse { 1 } else { 2 },
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: if is_reverse { 0 } else { 24 },
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 1,
        inactivity_timeout_ns: app_timeout_ns,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    }
}

fn key_v4_19372(protocol: u8, src_port: u16, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn key_v6_19372(protocol: u8, src_port: u16, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol,
        src_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 0x102)),
        dst_ip: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 80, 0, 0, 0, 0x200)),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

/// #19372 RED-on-revert: `build_conntrack_value_v4` and `_v6` must stamp the
/// caller-supplied `SESS_STATE_*` byte rather than hardcoding
/// `SESS_STATE_ESTABLISHED`, while keeping `SESS_STATE_NONE` (no live entry)
/// mapped to the documented `SESS_STATE_ESTABLISHED` fallback.
#[test]
fn build_conntrack_value_v4_and_v6_stamp_true_session_states_19372() {
    let decision = decision_19372();
    let meta = metadata_19372(false, None);
    let cases = [
        (PROTO_UDP, SESS_STATE_NEW, SESS_STATE_NEW, "UDP New"),
        (
            PROTO_TCP,
            SESS_STATE_SYN_SENT,
            SESS_STATE_SYN_SENT,
            "TCP SYN_SENT",
        ),
        (
            PROTO_TCP,
            SESS_STATE_SYN_RECV,
            SESS_STATE_SYN_RECV,
            "TCP SYN_RECV",
        ),
        (
            PROTO_TCP,
            SESS_STATE_ESTABLISHED,
            SESS_STATE_ESTABLISHED,
            "TCP Established",
        ),
        (
            PROTO_TCP,
            SESS_STATE_FIN_WAIT,
            SESS_STATE_FIN_WAIT,
            "TCP FIN_WAIT",
        ),
        (
            PROTO_TCP,
            SESS_STATE_CLOSE_WAIT,
            SESS_STATE_CLOSE_WAIT,
            "TCP CLOSE_WAIT",
        ),
        (
            PROTO_TCP,
            SESS_STATE_TIME_WAIT,
            SESS_STATE_TIME_WAIT,
            "TCP TIME_WAIT",
        ),
        (
            PROTO_TCP,
            SESS_STATE_CLOSED,
            SESS_STATE_CLOSED,
            "TCP Closed (RST)",
        ),
        (
            PROTO_TCP,
            SESS_STATE_NONE,
            SESS_STATE_ESTABLISHED,
            "absent-entry fallback",
        ),
    ];

    for (proto, input_state, want_state, label) in cases {
        let v4 = build_conntrack_value_v4(
            &key_v4_19372(proto, 41937, 443),
            decision,
            &meta,
            0,
            1,
            2,
            100,
            0,
            0,
            19372,
            20,
            input_state,
        )
        .expect("v4 conntrack value");
        assert_eq!(
            v4.state, want_state,
            "#19372 v4 {label}: got state={}, want {want_state}",
            v4.state
        );

        let v6 = build_conntrack_value_v6(
            &key_v6_19372(proto, 41937, 443),
            decision,
            &meta,
            0,
            1,
            2,
            100,
            0,
            0,
            19372,
            20,
            input_state,
        )
        .expect("v6 conntrack value");
        assert_eq!(
            v6.state, want_state,
            "#19372 v6 {label}: got state={}, want {want_state}",
            v6.state
        );
    }
}

/// #19372: `SessionTable` lifecycle derivation covers TCP SYN -> SYN_RECV ->
/// ESTABLISHED -> FIN_WAIT / CLOSE_WAIT -> TIME_WAIT -> CLOSED, SYN-ACK-first
/// pickup, and non-TCP (UDP/ICMPv4/ICMPv6) unreplied NEW -> replied ESTABLISHED
/// with a strictly one-shot edge return from `account_packet_at`.
#[test]
fn session_table_derives_true_conntrack_state_across_tcp_and_nontcp_lifecycle_19372() {
    let decision = decision_19372();
    let fwd_meta = metadata_19372(false, None);
    let rev_meta = metadata_19372(true, None);

    // 1. TCP SYN-first lifecycle (client FIN first, then server FIN, then RST).
    for fwd in [
        key_v4_19372(PROTO_TCP, 45001, 443),
        key_v6_19372(PROTO_TCP, 45001, 443),
    ] {
        let rev = reverse_session_key(&fwd, decision.nat);
        let mut table = SessionTable::new();
        assert!(table.install_with_protocol_with_origin(
            fwd.clone(),
            decision,
            fwd_meta.clone(),
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            PROTO_TCP,
            TCP_SYN,
        ));
        assert!(table.install_with_protocol_with_origin(
            rev.clone(),
            decision,
            rev_meta.clone(),
            SessionOrigin::ReverseFlow,
            1_000_000_000,
            PROTO_TCP,
            TCP_SYN,
        ));
        assert_eq!(
            table
                .installed_session_info(&fwd)
                .expect("installed info")
                .conntrack_state,
            SESS_STATE_SYN_SENT,
            "bare SYN must install in SYN_SENT"
        );
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_SYN_SENT);

        // Reverse SYN-ACK -> SYN_RECV.
        let replay_sa = table.apply_deferred_owner_hit_with_ack(
            &rev,
            1_010_000_000,
            TCP_SYN | TCP_ACK,
            0,
            None,
        );
        assert_eq!(replay_sa.promoted_forward_key.as_ref(), Some(&fwd));
        assert!(replay_sa.completed_forward_key.is_none());
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_SYN_RECV);
        assert_eq!(table.conntrack_state_for(&rev), SESS_STATE_SYN_RECV);

        // Completing forward ACK -> ESTABLISHED.
        let replay_ack =
            table.apply_deferred_owner_hit_with_ack(&fwd, 1_020_000_000, TCP_ACK, 0, None);
        assert_eq!(replay_ack.completed_forward_key.as_ref(), Some(&fwd));
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_ESTABLISHED);
        assert_eq!(table.conntrack_state_for(&rev), SESS_STATE_ESTABLISHED);

        // Client FIN -> FIN_WAIT on both halves.
        let replay_cfin = table.apply_deferred_owner_hit_with_ack(
            &fwd,
            1_030_000_000,
            TCP_FIN | TCP_ACK,
            0,
            None,
        );
        assert_eq!(replay_cfin.closed_forward_key.as_ref(), Some(&fwd));
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_FIN_WAIT);
        assert_eq!(table.conntrack_state_for(&rev), SESS_STATE_FIN_WAIT);

        // Server FIN -> TIME_WAIT on both halves.
        let replay_sfin = table.apply_deferred_owner_hit_with_ack(
            &rev,
            1_040_000_000,
            TCP_FIN | TCP_ACK,
            0,
            None,
        );
        assert_eq!(replay_sfin.closed_forward_key.as_ref(), Some(&fwd));
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_TIME_WAIT);
        assert_eq!(table.conntrack_state_for(&rev), SESS_STATE_TIME_WAIT);

        // RST -> CLOSED (sticky).
        let replay_rst =
            table.apply_deferred_owner_hit_with_ack(&fwd, 1_050_000_000, TCP_RST, 0, None);
        assert_eq!(replay_rst.closed_forward_key.as_ref(), Some(&fwd));
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_CLOSED);
        assert_eq!(table.conntrack_state_for(&rev), SESS_STATE_CLOSED);
    }

    // 2. TCP server FIN first -> CLOSE_WAIT on both halves.
    {
        let fwd = key_v4_19372(PROTO_TCP, 45002, 443);
        let rev = reverse_session_key(&fwd, decision.nat);
        let mut table = SessionTable::new();
        assert!(table.install_with_protocol_with_origin(
            fwd.clone(),
            decision,
            fwd_meta.clone(),
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            PROTO_TCP,
            TCP_ACK,
        ));
        assert!(table.install_with_protocol_with_origin(
            rev.clone(),
            decision,
            rev_meta.clone(),
            SessionOrigin::ReverseFlow,
            1_000_000_000,
            PROTO_TCP,
            TCP_ACK,
        ));
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_ESTABLISHED);
        let replay = table.apply_deferred_owner_hit_with_ack(
            &rev,
            1_010_000_000,
            TCP_FIN | TCP_ACK,
            0,
            None,
        );
        assert_eq!(replay.closed_forward_key.as_ref(), Some(&fwd));
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_CLOSE_WAIT);
        assert_eq!(table.conntrack_state_for(&rev), SESS_STATE_CLOSE_WAIT);
    }

    // 3. TCP SYN-ACK-first pickup installs in SYN_RECV, completes on reverse ACK.
    {
        let fwd = key_v4_19372(PROTO_TCP, 45003, 443);
        let rev = reverse_session_key(&fwd, decision.nat);
        let mut table = SessionTable::new();
        assert!(table.install_with_protocol_with_origin(
            fwd.clone(),
            decision,
            fwd_meta.clone(),
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            PROTO_TCP,
            TCP_SYN | TCP_ACK,
        ));
        assert!(table.install_with_protocol_with_origin(
            rev.clone(),
            decision,
            rev_meta.clone(),
            SessionOrigin::ReverseFlow,
            1_000_000_000,
            PROTO_TCP,
            TCP_SYN | TCP_ACK,
        ));
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_SYN_RECV);
        let replay = table.apply_deferred_owner_hit_with_ack(&rev, 1_010_000_000, TCP_ACK, 0, None);
        assert_eq!(replay.completed_forward_key.as_ref(), Some(&fwd));
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_ESTABLISHED);
    }

    // 4. Non-TCP (UDP, UDP with app timeout, ICMPv4, ICMPv6): starts NEW,
    // stays NEW on forward packets, edge-triggers ESTABLISHED once on first reply.
    for (fwd, app_timeout) in [
        (key_v4_19372(PROTO_UDP, 53001, 53), None),
        (key_v4_19372(PROTO_UDP, 53002, 53), Some(120_000_000_000u64)),
        (key_v4_19372(PROTO_ICMP, 1234, 0), None),
        (key_v6_19372(PROTO_ICMPV6, 1234, 0), None),
    ] {
        let rev = reverse_session_key(&fwd, decision.nat);
        let mut table = SessionTable::new();
        assert!(table.install_with_protocol_with_origin(
            fwd.clone(),
            decision,
            metadata_19372(false, app_timeout),
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            fwd.protocol,
            0,
        ));
        assert!(table.install_with_protocol_with_origin(
            rev.clone(),
            decision,
            metadata_19372(true, app_timeout),
            SessionOrigin::ReverseFlow,
            1_000_000_000,
            fwd.protocol,
            0,
        ));
        assert_eq!(
            table
                .installed_session_info(&fwd)
                .expect("installed info")
                .conntrack_state,
            SESS_STATE_NEW,
            "unreplied proto={} must install as NEW",
            fwd.protocol
        );
        // Forward-only packet keeps NEW and returns None (no transition).
        assert_eq!(table.account_packet_at(&fwd, 64, 0, 0, 1_010_000_000), None);
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_NEW);

        // First reverse reply returns Some(fwd) and transitions to ESTABLISHED.
        assert_eq!(
            table.account_packet_at(&rev, 64, 0, 0, 1_020_000_000),
            Some(fwd.clone()),
            "first reply on proto={} must fire one-shot NEW -> ESTABLISHED edge",
            fwd.protocol
        );
        assert_eq!(table.conntrack_state_for(&fwd), SESS_STATE_ESTABLISHED);
        assert_eq!(table.conntrack_state_for(&rev), SESS_STATE_ESTABLISHED);

        // Second reverse reply returns None (zero steady-state BPF writes).
        assert_eq!(
            table.account_packet_at(&rev, 64, 0, 0, 1_030_000_000),
            None,
            "steady-state reply must not re-fire NEW -> ESTABLISHED edge"
        );
    }
}

/// #19372: wire-level state derivation matches HA sync semantics for both
/// `conntrack_state_from_wire` and `SyncedSessionEntry::conntrack_state`.
#[test]
fn conntrack_state_from_wire_matches_ha_sync_semantics_19372() {
    let cases = [
        (
            PROTO_TCP,
            0,
            TcpHandshakeState::Opening.to_wire(),
            0,
            SESS_STATE_SYN_SENT,
        ),
        (
            PROTO_TCP,
            0,
            TcpHandshakeState::HandshakePending.to_wire(),
            0,
            SESS_STATE_SYN_RECV,
        ),
        (
            PROTO_TCP,
            0,
            TcpHandshakeState::SynAckFirstPending.to_wire(),
            0,
            SESS_STATE_SYN_RECV,
        ),
        (
            PROTO_TCP,
            0,
            TcpHandshakeState::Established.to_wire(),
            0,
            SESS_STATE_ESTABLISHED,
        ),
        // Legacy peer omitting handshake & close keeps Established.
        (PROTO_TCP, 0, 0, 0, SESS_STATE_ESTABLISHED),
        // Close class takes precedence over handshake state.
        (
            PROTO_TCP,
            TcpCloseClass::Closing.to_wire(),
            TcpHandshakeState::Opening.to_wire(),
            0,
            SESS_STATE_FIN_WAIT,
        ),
        (
            PROTO_TCP,
            TcpCloseClass::TimeWait.to_wire(),
            TcpHandshakeState::Established.to_wire(),
            1,
            SESS_STATE_TIME_WAIT,
        ),
        (
            PROTO_TCP,
            TcpCloseClass::Reset.to_wire(),
            TcpHandshakeState::HandshakePending.to_wire(),
            0,
            SESS_STATE_CLOSED,
        ),
        (PROTO_UDP, 0, 0, 0, SESS_STATE_NEW),
        (PROTO_UDP, 0, 0, 1, SESS_STATE_ESTABLISHED),
        (PROTO_ICMP, 0, 0, 0, SESS_STATE_NEW),
        (PROTO_ICMP, 0, 0, 3, SESS_STATE_ESTABLISHED),
    ];

    for (proto, close_class, handshake, rev_packets, want) in cases {
        assert_eq!(
            conntrack_state_from_wire(proto, close_class, handshake, rev_packets),
            want,
            "proto={proto} close={close_class} hs={handshake} rev={rev_packets}"
        );
        let synced = SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
            key: key_v4_19372(proto, 50000, 443),
            decision: decision_19372(),
            metadata: metadata_19372(false, None),
            source_nat_static: None,
            leak_incarnation: 0,
            origin: SessionOrigin::SyncImport,
            protocol: proto,
            tcp_flags: 0,
            generation: 0,
            session_id: 19372,
            tcp_close_class: close_class,
            tcp_handshake_state: handshake,
            rev_packets,
            fwd_packets: 1,
            sibling_last_seen_ns: 0,
            last_served_ns: 0,
            pptp_call_ids: 0,
            persistent_lease_hold: None,
        };
        assert_eq!(synced.conntrack_state(), want);
    }
}

/// #19372: state restamping and `refresh_bpf_conntrack_last_seen` advance
/// v4 and v6 conntrack rows across every lifecycle stage without steady-state
/// timeout restamps or stale-replica state regression.
#[test]
fn conntrack_state_restamp_and_refresh_advance_monotonically_19372() {
    let _guard = take_conntrack_publish_guard();
    let decision = decision_19372();
    let meta = metadata_19372(false, None);
    let policy = PolicyState::default();

    for (key, v4_fd, v6_fd) in [
        (
            key_v4_19372(PROTO_TCP, 46001, 443),
            CONNTRACK_TEST_MAP_FD,
            -1,
        ),
        (
            key_v6_19372(PROTO_TCP, 46001, 443),
            -1,
            CONNTRACK_TEST_MAP_FD,
        ),
    ] {
        clear_conntrack_rows_for_test();
        assert_eq!(
            publish_bpf_conntrack_entry(
                v4_fd,
                v6_fd,
                &key,
                decision,
                &meta,
                0,
                0,
                193720,
                20,
                SessionOrigin::ForwardFlow,
                SESS_STATE_SYN_SENT,
            ),
            ConntrackPublishResult::Written
        );
        assert_eq!(
            conntrack_row_for_test(&key).expect("row").state,
            SESS_STATE_SYN_SENT
        );

        // SYN-ACK advances SYN_SENT -> SYN_RECV without bumping timeout restamp counter.
        assert!(restamp_bpf_conntrack_state(
            v4_fd,
            v6_fd,
            &key,
            SESS_STATE_SYN_RECV
        ));
        assert_eq!(conntrack_timeout_restamp_calls_for_test(), 0);
        let row = conntrack_row_for_test(&key).expect("row");
        assert_eq!(row.state, SESS_STATE_SYN_RECV);
        assert_eq!(row.timeout_secs, 20);

        // Completing ACK advances SYN_RECV -> ESTABLISHED and 20s -> 1800s in one RMW.
        assert!(restamp_bpf_conntrack_timeout_and_state(
            v4_fd,
            v6_fd,
            &key,
            1800,
            SESS_STATE_ESTABLISHED,
        ));
        assert_eq!(conntrack_timeout_restamp_calls_for_test(), 1);
        let row = conntrack_row_for_test(&key).expect("row");
        assert_eq!(row.state, SESS_STATE_ESTABLISHED);
        assert_eq!(row.timeout_secs, 1800);

        // A stale WorkerLocalImport replica still in Opening must NEVER regress
        // the live ESTABLISHED row back to SYN_SENT during ct-slice refresh.
        let mut stale_replica = SessionTable::new();
        assert!(stale_replica.upsert_synced_with_origin(
            SessionInstall {
                key: key.clone(),
                decision,
                metadata: meta.clone(),
                origin: SessionOrigin::WorkerLocalImport,
                now_ns: 1_000_000_000,
                protocol: PROTO_TCP,
                tcp_flags: TCP_SYN,
                generation: 0,
                session_id: 193720,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::Opening.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 1,
                source_nat_static: None,
            },
            true,
        ));
        let _ = refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &stale_replica,
            &policy,
            2_000_000_000,
            0,
            4096,
        );
        let row = conntrack_row_for_test(&key).expect("row");
        assert_eq!(
            row.state, SESS_STATE_ESTABLISHED,
            "stale Opening replica must not regress live ESTABLISHED state"
        );
        assert_eq!(row.timeout_secs, 1800);

        // FIN -> FIN_WAIT -> TIME_WAIT -> RST -> CLOSED.
        assert!(restamp_bpf_conntrack_timeout_and_state(
            v4_fd,
            v6_fd,
            &key,
            30,
            SESS_STATE_FIN_WAIT,
        ));
        assert_eq!(
            conntrack_row_for_test(&key).expect("row").state,
            SESS_STATE_FIN_WAIT
        );
        assert!(restamp_bpf_conntrack_timeout_and_state(
            v4_fd,
            v6_fd,
            &key,
            30,
            SESS_STATE_TIME_WAIT,
        ));
        assert_eq!(
            conntrack_row_for_test(&key).expect("row").state,
            SESS_STATE_TIME_WAIT
        );
        assert!(restamp_bpf_conntrack_timeout_and_state(
            v4_fd,
            v6_fd,
            &key,
            2,
            SESS_STATE_CLOSED,
        ));
        let row = conntrack_row_for_test(&key).expect("row");
        assert_eq!(row.state, SESS_STATE_CLOSED);
        assert_eq!(row.timeout_secs, 2);
    }

    // Periodic refresh converges a NEW UDP row to ESTABLISHED once replied.
    for (key, v4_fd, v6_fd) in [
        (
            key_v4_19372(PROTO_UDP, 46002, 53),
            CONNTRACK_TEST_MAP_FD,
            -1,
        ),
        (
            key_v6_19372(PROTO_UDP, 46002, 53),
            -1,
            CONNTRACK_TEST_MAP_FD,
        ),
    ] {
        clear_conntrack_rows_for_test();
        let mut table = SessionTable::new();
        let rev = reverse_session_key(&key, decision.nat);
        assert!(table.install_with_protocol_with_origin(
            key.clone(),
            decision,
            meta.clone(),
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            PROTO_UDP,
            0,
        ));
        assert!(table.install_with_protocol_with_origin(
            rev.clone(),
            decision,
            metadata_19372(true, None),
            SessionOrigin::ReverseFlow,
            1_000_000_000,
            PROTO_UDP,
            0,
        ));
        assert_eq!(
            publish_bpf_conntrack_entry(
                v4_fd,
                v6_fd,
                &key,
                decision,
                &meta,
                0,
                0,
                table.session_id_for(&key),
                60,
                SessionOrigin::ForwardFlow,
                SESS_STATE_NEW,
            ),
            ConntrackPublishResult::Written
        );
        let _ = table.account_packet_at(&rev, 64, 0, 0, 1_500_000_000);
        let _ =
            refresh_bpf_conntrack_last_seen(v4_fd, v6_fd, &table, &policy, 2_000_000_000, 0, 4096);
        assert_eq!(
            conntrack_row_for_test(&key).expect("row").state,
            SESS_STATE_ESTABLISHED,
            "ct-slice refresh must advance replied UDP row from NEW to ESTABLISHED"
        );
    }

    // Half-close FIN_WAIT <-> CLOSE_WAIT does not oscillate across workers.
    assert_eq!(
        advance_conntrack_state(SESS_STATE_FIN_WAIT, SESS_STATE_CLOSE_WAIT),
        SESS_STATE_FIN_WAIT
    );
    assert_eq!(
        advance_conntrack_state(SESS_STATE_CLOSE_WAIT, SESS_STATE_FIN_WAIT),
        SESS_STATE_CLOSE_WAIT
    );
    assert_eq!(
        advance_conntrack_state(SESS_STATE_CLOSE_WAIT, SESS_STATE_TIME_WAIT),
        SESS_STATE_TIME_WAIT
    );
}

/// #19372 R2 F1: once a BPF conntrack row has advanced to a later lifecycle
/// state (e.g. `CLOSED` with 2s RST close timeout), neither a superseded
/// `restamp_bpf_conntrack_timeout_and_state` (stale FIN_WAIT/30s or delayed
/// Completed/1800s relay) nor a sibling worker's periodic
/// `refresh_bpf_conntrack_last_seen` (stale FIN_WAIT/30s or ESTABLISHED/1800s)
/// may clobber the live close timeout back to an earlier stage's window.
#[test]
fn superseded_state_restamp_and_refresh_preserve_live_close_timeout_19372() {
    let _publish_guard = take_conntrack_publish_guard();
    let decision = decision_19372();
    let meta = metadata_19372(false, None);
    let policy = PolicyState::default();

    for (key, v4_fd, v6_fd) in [
        (
            key_v4_19372(PROTO_TCP, 46101, 443),
            CONNTRACK_TEST_MAP_FD,
            -1,
        ),
        (
            key_v6_19372(PROTO_TCP, 46101, 443),
            -1,
            CONNTRACK_TEST_MAP_FD,
        ),
    ] {
        clear_conntrack_rows_for_test();
        assert_eq!(
            publish_bpf_conntrack_entry(
                v4_fd,
                v6_fd,
                &key,
                decision,
                &meta,
                0,
                0,
                193722,
                1800,
                SessionOrigin::ForwardFlow,
                SESS_STATE_ESTABLISHED,
            ),
            ConntrackPublishResult::Written
        );

        // Normal forward close progression updates both state and timeout.
        assert!(restamp_bpf_conntrack_timeout_and_state(
            v4_fd,
            v6_fd,
            &key,
            2,
            SESS_STATE_CLOSED,
        ));
        let row = conntrack_row_for_test(&key).expect("row after RST");
        assert_eq!(row.state, SESS_STATE_CLOSED);
        assert_eq!(row.timeout_secs, 2);

        // Delayed HandshakeRelay::Closed (FIN_WAIT / 30s) must keep CLOSED / 2s.
        assert!(restamp_bpf_conntrack_timeout_and_state(
            v4_fd,
            v6_fd,
            &key,
            30,
            SESS_STATE_FIN_WAIT,
        ));
        let row = conntrack_row_for_test(&key).expect("row after stale FIN relay");
        assert_eq!(row.state, SESS_STATE_CLOSED);
        assert_eq!(
            row.timeout_secs, 2,
            "superseded FIN_WAIT restamp must not clobber CLOSED 2s timeout to 30s"
        );

        // Delayed HandshakeRelay::Completed (ESTABLISHED / 1800s) must keep CLOSED / 2s.
        assert!(restamp_bpf_conntrack_timeout_and_state(
            v4_fd,
            v6_fd,
            &key,
            1800,
            SESS_STATE_ESTABLISHED,
        ));
        let row = conntrack_row_for_test(&key).expect("row after delayed Completed relay");
        assert_eq!(row.state, SESS_STATE_CLOSED);
        assert_eq!(
            row.timeout_secs, 2,
            "superseded ESTABLISHED restamp must not clobber CLOSED 2s timeout to 1800s"
        );

        // Sibling worker ct-slice refresh holding stale FIN_WAIT (30s) on the
        // same incarnation (`session_id == 193722`) must keep CLOSED / 2s.
        let mut stale_fin_table = SessionTable::new();
        assert!(stale_fin_table.upsert_synced_with_origin(
            SessionInstall {
                key: key.clone(),
                decision,
                metadata: meta.clone(),
                origin: SessionOrigin::WorkerLocalImport,
                now_ns: 1_000_000_000,
                protocol: PROTO_TCP,
                tcp_flags: TCP_ACK,
                generation: 0,
                session_id: 193722,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 1,
                source_nat_static: None,
            },
            true,
        ));
        let _ = stale_fin_table.apply_deferred_owner_hit_with_ack(
            &key,
            1_500_000_000,
            TCP_FIN | TCP_ACK,
            0,
            None,
        );
        assert_eq!(
            stale_fin_table.conntrack_state_for(&key),
            SESS_STATE_FIN_WAIT
        );
        let _ = refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &stale_fin_table,
            &policy,
            2_000_000_000,
            0,
            4096,
        );
        let row = conntrack_row_for_test(&key).expect("row after stale FIN ct-slice");
        assert_eq!(row.state, SESS_STATE_CLOSED);
        assert_eq!(
            row.timeout_secs, 2,
            "ct-slice with superseded FIN_WAIT must not overwrite CLOSED 2s timeout"
        );

        // Sibling worker ct-slice refresh holding stale ESTABLISHED (1800s) on
        // the same incarnation (`session_id == 193722`) must keep CLOSED / 2s.
        let mut stale_est_table = SessionTable::new();
        assert!(stale_est_table.upsert_synced_with_origin(
            SessionInstall {
                key: key.clone(),
                decision,
                metadata: meta.clone(),
                origin: SessionOrigin::WorkerLocalImport,
                now_ns: 1_000_000_000,
                protocol: PROTO_TCP,
                tcp_flags: TCP_ACK,
                generation: 0,
                session_id: 193722,
                tcp_close_class: 0,
                tcp_handshake_state: TcpHandshakeState::Established.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 1,
                source_nat_static: None,
            },
            true,
        ));
        let _ = refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &stale_est_table,
            &policy,
            3_000_000_000,
            0,
            4096,
        );
        let row = conntrack_row_for_test(&key).expect("row after stale ESTABLISHED ct-slice");
        assert_eq!(row.state, SESS_STATE_CLOSED);
        assert_eq!(
            row.timeout_secs, 2,
            "ct-slice with superseded ESTABLISHED must not overwrite CLOSED 2s timeout"
        );
    }
}

/// #19372 R2 F3: under asymmetric RSS where only the reverse entry exists in a
/// worker's local `SessionTable`, `account_packet_at` must still return
/// `Some(fwd_key)` strictly once on the first non-TCP reply and `None` on
/// subsequent replies (and always `None` for TCP).
#[test]
fn account_packet_at_reverse_only_nontcp_emits_oneshot_reply_edge_19372() {
    let decision = decision_19372();
    let rev_meta = metadata_19372(true, None);

    for fwd in [
        key_v4_19372(PROTO_UDP, 54001, 53),
        key_v6_19372(PROTO_UDP, 54001, 53),
        key_v4_19372(PROTO_ICMP, 2345, 0),
        key_v6_19372(PROTO_ICMPV6, 2345, 0),
    ] {
        let rev = reverse_session_key(&fwd, decision.nat);
        let mut table = SessionTable::new();
        // Reverse-only table (forward key intentionally absent).
        assert!(table.install_with_protocol_with_origin(
            rev.clone(),
            decision,
            rev_meta.clone(),
            SessionOrigin::ReverseFlow,
            1_000_000_000,
            fwd.protocol,
            0,
        ));
        assert_eq!(
            table.account_packet_at(&rev, 64, 0, 0, 1_010_000_000),
            Some(fwd.clone()),
            "first reverse-only non-TCP reply (proto={}) must emit forward key",
            fwd.protocol
        );
        assert_eq!(
            table.account_packet_at(&rev, 64, 0, 0, 1_020_000_000),
            None,
            "second reverse-only non-TCP reply (proto={}) must not re-fire",
            fwd.protocol
        );
    }

    // Reverse-only TCP never triggers the non-TCP reply edge.
    let tcp_fwd = key_v4_19372(PROTO_TCP, 54002, 443);
    let tcp_rev = reverse_session_key(&tcp_fwd, decision.nat);
    let mut table = SessionTable::new();
    assert!(table.install_with_protocol_with_origin(
        tcp_rev.clone(),
        decision,
        rev_meta,
        SessionOrigin::ReverseFlow,
        1_000_000_000,
        PROTO_TCP,
        TCP_ACK,
    ));
    assert_eq!(
        table.account_packet_at(&tcp_rev, 64, 0, TCP_ACK, 1_010_000_000),
        None
    );
}
