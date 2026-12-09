//! #19211: TCP closing-segment sequence validation across flow-cache hits.
//!
//! Established TCP data segments (`ACK` / `PSH|ACK`, `tcp_flags::is_ack_only`)
//! are served by the flow cache (`FlowCacheOutcome::Consumed`) and skip the
//! slow-path `note_tcp_seq_scaled` call. Without updating per-direction TCP
//! sequence/ack/window state on flow-cache hits, `tcp_rcv_nxt` and
//! `tcp_peer_rcv_nxt` freeze at handshake values (`ISN + 1`), causing
//! legitimate `FIN` and `RST` segments to be silently dropped by
//! `tcp_closing_seq_verdict` once cached data or cached peer ACKs advance the
//! stream.
//!
//! These descriptor-level poll tests prove:
//! 1. Legitimate `FIN|ACK` after flow-cache-served `PSH|ACK` data (past the
//!    initial 64K window) is forwarded and stamps closing state, while
//!    off-window forged `FIN|ACK` segments are still rejected (#15753/#15947).
//! 2. Legitimate `RST|ACK` after flow-cache-served reverse `ACK`s is forwarded
//!    and stamps reset state, while stale/blind `RST` segments (including the
//!    pre-cache `ISN + 1` and off-by-one) are still rejected (#16040).
//! 3. Reverse-direction `FIN|ACK` and `RST|ACK` after forward cached `ACK`s
//!    and reverse cached data are forwarded (proving forward cache hits update
//!    client ACK high-water without any extra companion lookup, #18533).
//! 4. Half-close (`CLOSING`) data served from flow cache still advances seq so
//!    the peer's closing `FIN|ACK` transitions the session to `TIME_WAIT`.
//! 5. Bilateral RFC 7323 window scaling (`maximum-window > 64K`) is honoured
//!    on flow-cache hits for both in-window and out-of-window `FIN|ACK`.
//! 6. Split-worker RSS (Worker A forward, Worker B reverse) accepts in-sequence
//!    `FIN|ACK` on each worker after cached data and rejects off-window `FIN`.
//! 7. Steady-state established flow-cache hits add zero calls to
//!    `extract_tcp_seq_ack_window` (#17268 budget).

use super::test_fixtures::*;
use super::tests_support::*;
use super::*;
use crate::NeighborSnapshot;
use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN};
use std::net::{IpAddr, Ipv4Addr};

const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 102);
const SERVER_IP: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const LAN_IFINDEX: u32 = 24;
const WAN_PARENT_IFINDEX: u32 = 11;
const WAN_VLAN_ID: u16 = 80;
const WAN_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08];
const CLIENT_SRC_MAC: [u8; 6] = [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5];
const SERVER_SRC_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

fn forwarding_with_lan_neighbor(max_window: u32) -> ForwardingState {
    let mut snapshot = nat_snapshot();
    snapshot.flow.tcp_maximum_window = max_window;
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: LAN_IFINDEX as i32,
        family: "inet".to_string(),
        ip: CLIENT_IP.to_string(),
        mac: "ba:86:e9:f6:4b:d5".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    build_forwarding_state(&snapshot)
}

fn lan_binding() -> BindingWorker {
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, LAN_IFINDEX as i32, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    binding
}

fn wan_binding() -> BindingWorker {
    let mut binding = BindingWorker::new_for_mirror_test(1, 0, WAN_PARENT_IFINDEX as i32, 0);
    binding.interface = Arc::<str>::from("reth0");
    binding
}

/// Build an IPv4 TCP Ethernet frame with explicit seq, ack, window, flags,
/// optional VLAN tag, optional WSOPT (on SYN), and payload length.
#[expect(clippy::too_many_arguments)]
fn build_tcp_v4_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    window: u16,
    tcp_flags: u8,
    wsopt: Option<u8>,
    payload_len: usize,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: u16,
) -> (Vec<u8>, UserspaceDpMeta) {
    let mut frame = Vec::new();
    write_eth_header(&mut frame, dst_mac, src_mac, vlan_id, 0x0800);
    let l3_offset = frame.len();
    let tcp_hdr_len = if wsopt.is_some() { 24usize } else { 20usize };
    let ip_total_len = (20 + tcp_hdr_len + payload_len) as u16;
    let s = src_ip.octets();
    let d = dst_ip.octets();
    let mut ip_hdr = [
        0x45,
        0x00,
        (ip_total_len >> 8) as u8,
        ip_total_len as u8,
        0x00,
        0x01,
        0x00,
        0x00,
        64,
        PROTO_TCP,
        0x00,
        0x00,
        s[0],
        s[1],
        s[2],
        s[3],
        d[0],
        d[1],
        d[2],
        d[3],
    ];
    let ip_sum = checksum16(&ip_hdr);
    ip_hdr[10] = (ip_sum >> 8) as u8;
    ip_hdr[11] = ip_sum as u8;
    frame.extend_from_slice(&ip_hdr);

    let l4_offset = frame.len();
    let data_offset_byte = ((tcp_hdr_len / 4) as u8) << 4;
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&ack.to_be_bytes());
    frame.push(data_offset_byte);
    frame.push(tcp_flags);
    frame.extend_from_slice(&window.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // checksum + urgent
    if let Some(shift) = wsopt {
        // Kind=3 (WSOPT), Len=3, Shift=shift, NOP (Kind=1) to 4-byte align.
        frame.extend_from_slice(&[3, 3, shift, 1]);
    }
    let payload_offset = frame.len();
    frame.resize(payload_offset + payload_len, 0x41);

    let ingress_ifindex = if vlan_id != 0 {
        WAN_PARENT_IFINDEX
    } else {
        LAN_IFINDEX
    };
    let mut meta = txn_meta_v4(ingress_ifindex, tcp_flags, frame.len() as u16);
    meta.l3_offset = l3_offset as u16;
    meta.l4_offset = l4_offset as u16;
    meta.payload_offset = payload_offset as u16;
    meta.ingress_vlan_id = vlan_id;
    meta.ingress_vlan_present = u8::from(vlan_id != 0);
    (frame, meta)
}

fn forward_key(src_port: u16, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(CLIENT_IP),
        dst_ip: IpAddr::V4(SERVER_IP),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

/// Complete a 3-way handshake (SYN -> SYN|ACK -> 3rd ACK) through the real
/// descriptor poll path, returning `(fwd_key, rev_key, nat_ip, nat_port)` with
/// the forward flow cache already seeded by the 3rd handshake ACK.
#[expect(clippy::too_many_arguments)]
fn establish_tcp_flow(
    lan: &mut BindingWorker,
    wan: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    src_port: u16,
    dst_port: u16,
    client_isn: u32,
    server_isn: u32,
    window: u16,
    wsopt: Option<u8>,
) -> (SessionKey, SessionKey, Ipv4Addr, u16) {
    let fwd_key = forward_key(src_port, dst_port);

    // 1. Client SYN on LAN binding.
    let (syn_frame, syn_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        src_port,
        dst_port,
        client_isn,
        0,
        window,
        TCP_SYN,
        wsopt,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, syn_dbg) =
        txn_run_descriptor(lan, sessions, forwarding, ha_state, &syn_frame, syn_meta);
    assert_eq!(syn_dbg.tx, 1, "SYN must be forwarded");

    let synced = sessions
        .synced_entry_for(&fwd_key)
        .expect("SYN must install forward session");
    let nat_ip = match synced.decision.nat.rewrite_src {
        Some(IpAddr::V4(ip)) => ip,
        _ => CLIENT_IP,
    };
    let nat_port = synced.decision.nat.rewrite_src_port.unwrap_or(src_port);
    let rev_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(SERVER_IP),
        dst_ip: IpAddr::V4(nat_ip),
        src_port: dst_port,
        dst_port: nat_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    // 2. Server SYN|ACK on WAN binding.
    let (synack_frame, synack_meta) = build_tcp_v4_frame(
        SERVER_IP,
        nat_ip,
        dst_port,
        nat_port,
        server_isn,
        client_isn.wrapping_add(1),
        window,
        TCP_SYN | TCP_ACK,
        wsopt,
        0,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, synack_dbg) = txn_run_descriptor(
        wan,
        sessions,
        forwarding,
        ha_state,
        &synack_frame,
        synack_meta,
    );
    assert_eq!(synack_dbg.tx, 1, "SYN|ACK must be forwarded");

    // 3. Client completing ACK on LAN binding (misses empty flow cache -> slow
    //    path -> promotes to Established -> seeds forward flow cache).
    let lan_cache_before = txn_flow_cache_entries(lan);
    let (ack_frame, ack_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        src_port,
        dst_port,
        client_isn.wrapping_add(1),
        server_isn.wrapping_add(1),
        window,
        TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, ack_dbg) =
        txn_run_descriptor(lan, sessions, forwarding, ha_state, &ack_frame, ack_meta);
    assert_eq!(ack_dbg.tx, 1, "3rd handshake ACK must be forwarded");
    assert_eq!(
        sessions.handshake_state_wire_for(&fwd_key),
        crate::session::TcpHandshakeState::Established.to_wire(),
        "3-way handshake must leave flow Established"
    );
    assert_eq!(
        txn_flow_cache_entries(lan),
        lan_cache_before + 1,
        "3rd handshake ACK must seed the forward flow cache"
    );

    (fwd_key, rev_key, nat_ip, nat_port)
}

#[test]
fn txn_tcp_fin_after_flow_cache_data_accepted_and_off_window_rejected_19211() {
    let forwarding = forwarding_with_lan_neighbor(0);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    let client_isn = 10_000u32;
    let server_isn = 50_000u32;
    let (fwd_key, _rev_key, _nat_ip, _nat_port) = establish_tcp_flow(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        41_001,
        443,
        client_isn,
        server_isn,
        4096,
        None,
    );

    // Send 50 PSH|ACK data segments of 1400 bytes each (N = 70_000 > 65535),
    // verifying every segment hits the flow cache with ZERO L3/L4 frame parses.
    let seg_len = 1400usize;
    let seg_count = 50u32;
    let mut seq = client_isn.wrapping_add(1);
    let hits_before = lan.flow.flow_cache.hits;
    let parses_before = crate::afxdp::frame::tcp_seq_ack_window_derivations_for_test();
    for _ in 0..seg_count {
        let (frame, meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            41_001,
            443,
            seq,
            server_isn.wrapping_add(1),
            4096,
            TCP_PSH | TCP_ACK,
            None,
            seg_len,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let (_, dbg) = txn_run_descriptor(
            &mut lan,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
        );
        assert_eq!(dbg.tx, 1, "cached PSH|ACK segment must be forwarded");
        seq = seq.wrapping_add(seg_len as u32);
    }
    assert_eq!(
        lan.flow.flow_cache.hits - hits_before,
        u64::from(seg_count),
        "all {seg_count} PSH|ACK segments must be served via FlowCacheOutcome::Consumed"
    );
    assert_eq!(
        crate::afxdp::frame::tcp_seq_ack_window_derivations_for_test() - parses_before,
        0,
        "#17268: steady-state established flow-cache hits must not call extract_tcp_seq_ack_window"
    );

    // Forged/off-window FIN ahead of stream must still be rejected.
    let (bad_ahead_frame, bad_ahead_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        41_001,
        443,
        seq.wrapping_add(10_000),
        server_isn.wrapping_add(1),
        4096,
        TCP_FIN | TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, bad_ahead_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &bad_ahead_frame,
        bad_ahead_meta,
    );
    assert_eq!(
        bad_ahead_dbg.tx, 0,
        "forged ahead-of-stream FIN must be dropped"
    );
    assert_eq!(
        sessions
            .close_snapshot_for(&fwd_key)
            .unwrap()
            .tcp_close_class,
        0,
        "dropped forged FIN must not stamp closing"
    );

    // Forged/stale FIN at pre-cache ISN+1 (70_000 bytes behind > 4096 wnd) must be rejected.
    let (bad_stale_frame, bad_stale_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        41_001,
        443,
        client_isn.wrapping_add(1),
        server_isn.wrapping_add(1),
        4096,
        TCP_FIN | TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, bad_stale_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &bad_stale_frame,
        bad_stale_meta,
    );
    assert_eq!(
        bad_stale_dbg.tx, 0,
        "stale pre-cache FIN outside receiver window must be dropped"
    );
    assert_eq!(
        sessions
            .close_snapshot_for(&fwd_key)
            .unwrap()
            .tcp_close_class,
        0,
        "dropped stale FIN must not stamp closing"
    );

    // Legitimate in-sequence FIN|ACK at ISN + 1 + N must be accepted and stamp CLOSING.
    let (fin_frame, fin_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        41_001,
        443,
        seq,
        server_isn.wrapping_add(1),
        4096,
        TCP_FIN | TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, fin_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &fin_frame,
        fin_meta,
    );
    assert_eq!(
        fin_dbg.tx, 1,
        "#19211: legitimate FIN|ACK after flow-cache-served data must be forwarded"
    );
    assert_eq!(
        sessions
            .close_snapshot_for(&fwd_key)
            .unwrap()
            .tcp_close_class,
        1,
        "accepted FIN|ACK must stamp CLOSING (wire class 1)"
    );
}

#[test]
fn txn_tcp_rst_after_flow_cache_reverse_acks_accepted_and_blind_rst_rejected_19211() {
    let forwarding = forwarding_with_lan_neighbor(0);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    let client_isn = 20_000u32;
    let server_isn = 60_000u32;
    let (fwd_key, _rev_key, nat_ip, nat_port) = establish_tcp_flow(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        41_002,
        443,
        client_isn,
        server_isn,
        8192,
        None,
    );

    // Forward cached data: 2 segments of 1000 bytes each (total N = 2000).
    let mut seq = client_isn.wrapping_add(1);
    for _ in 0..2 {
        let (frame, meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            41_002,
            443,
            seq,
            server_isn.wrapping_add(1),
            8192,
            TCP_PSH | TCP_ACK,
            None,
            1000,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let (_, dbg) = txn_run_descriptor(
            &mut lan,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
        );
        assert_eq!(dbg.tx, 1);
        seq = seq.wrapping_add(1000);
    }

    // Reverse ACK #1 (acks first 1000 bytes): misses empty reverse cache -> seeds reverse cache.
    let (rev_ack1, rev_meta1) = build_tcp_v4_frame(
        SERVER_IP,
        nat_ip,
        443,
        nat_port,
        server_isn.wrapping_add(1),
        client_isn.wrapping_add(1001),
        8192,
        TCP_ACK,
        None,
        0,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, r1_dbg) = txn_run_descriptor(
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &rev_ack1,
        rev_meta1,
    );
    assert_eq!(r1_dbg.tx, 1);
    assert_eq!(
        txn_flow_cache_entries(&wan),
        1,
        "first reverse ACK must seed reverse cache"
    );

    // Reverse ACK #2 (acks full 2000 bytes): MUST hit reverse flow cache with 0 frame parses!
    let wan_hits_before = wan.flow.flow_cache.hits;
    let parses_before = crate::afxdp::frame::tcp_seq_ack_window_derivations_for_test();
    let (rev_ack2, rev_meta2) = build_tcp_v4_frame(
        SERVER_IP,
        nat_ip,
        443,
        nat_port,
        server_isn.wrapping_add(1),
        seq, // client_isn + 2001
        8192,
        TCP_ACK,
        None,
        0,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, r2_dbg) = txn_run_descriptor(
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &rev_ack2,
        rev_meta2,
    );
    assert_eq!(r2_dbg.tx, 1);
    assert_eq!(
        wan.flow.flow_cache.hits - wan_hits_before,
        1,
        "second reverse ACK must be served via reverse flow cache"
    );
    assert_eq!(
        crate::afxdp::frame::tcp_seq_ack_window_derivations_for_test() - parses_before,
        0,
        "#17268: established reverse flow-cache hit must not call extract_tcp_seq_ack_window"
    );

    // Blind/stale RST at old pre-cache seq (ISN+1) and off-by-one (seq-1) must be rejected (#16040).
    for bad_seq in [
        client_isn.wrapping_add(1),
        seq.wrapping_sub(1),
        seq.wrapping_add(1),
    ] {
        let (bad_rst, bad_meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            41_002,
            443,
            bad_seq,
            server_isn.wrapping_add(1),
            8192,
            TCP_RST | TCP_ACK,
            None,
            0,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let (_, bad_dbg) = txn_run_descriptor(
            &mut lan,
            &mut sessions,
            &forwarding,
            &ha_state,
            &bad_rst,
            bad_meta,
        );
        assert_eq!(
            bad_dbg.tx, 0,
            "#16040: non-exact RST seq={bad_seq} (expected {seq}) must be rejected"
        );
        assert_eq!(
            sessions
                .close_snapshot_for(&fwd_key)
                .unwrap()
                .tcp_close_class,
            0,
            "rejected RST must not stamp reset"
        );
    }

    // Legitimate RST|ACK at exact current endpoint rcv_nxt (seq = ISN + 2001) must be accepted.
    let (rst_frame, rst_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        41_002,
        443,
        seq,
        server_isn.wrapping_add(1),
        8192,
        TCP_RST | TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, rst_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &rst_frame,
        rst_meta,
    );
    assert_eq!(
        rst_dbg.tx, 1,
        "#19211: legitimate exact RST|ACK after cached reverse ACKs must be forwarded"
    );
    assert_eq!(
        sessions
            .close_snapshot_for(&fwd_key)
            .unwrap()
            .tcp_close_class,
        3,
        "accepted RST|ACK must stamp Reset (wire class 3)"
    );
}

#[test]
fn txn_tcp_reverse_rst_and_fin_after_forward_cached_acks_and_reverse_cached_data_19211() {
    let forwarding = forwarding_with_lan_neighbor(0);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    // Flow 1: verify server FIN|ACK after reverse cached data + forward cached ACKs.
    let c_isn = 30_000u32;
    let s_isn = 70_000u32;
    let (_fwd1, rev1, nat_ip1, nat_port1) = establish_tcp_flow(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        41_003,
        443,
        c_isn,
        s_isn,
        8192,
        None,
    );

    // Server sends 1st data segment (seeds reverse flow cache), then 4 more via reverse cache.
    let mut s_seq = s_isn.wrapping_add(1);
    for i in 0..5u32 {
        let hits_before = wan.flow.flow_cache.hits;
        let (frame, meta) = build_tcp_v4_frame(
            SERVER_IP,
            nat_ip1,
            443,
            nat_port1,
            s_seq,
            c_isn.wrapping_add(1),
            8192,
            TCP_PSH | TCP_ACK,
            None,
            1000,
            WAN_MAC,
            SERVER_SRC_MAC,
            WAN_VLAN_ID,
        );
        let (_, dbg) = txn_run_descriptor(
            &mut wan,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
        );
        assert_eq!(dbg.tx, 1);
        if i > 0 {
            assert_eq!(
                wan.flow.flow_cache.hits - hits_before,
                1,
                "reverse data #{i} must hit cache"
            );
        }
        s_seq = s_seq.wrapping_add(1000);
    }

    // Client ACKs all 5000 bytes via forward flow-cache hit (updates forward.tcp_ack_high with 0 companion lookup!).
    let lan_hits_before = lan.flow.flow_cache.hits;
    let (c_ack, c_ack_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        41_003,
        443,
        c_isn.wrapping_add(1),
        s_seq,
        8192,
        TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, c_ack_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &c_ack,
        c_ack_meta,
    );
    assert_eq!(c_ack_dbg.tx, 1);
    assert_eq!(
        lan.flow.flow_cache.hits - lan_hits_before,
        1,
        "client ACK must hit forward cache"
    );

    // Stale server RST at pre-cache s_isn+1 must be rejected (#16040).
    let (bad_s_rst, bad_s_rst_meta) = build_tcp_v4_frame(
        SERVER_IP,
        nat_ip1,
        443,
        nat_port1,
        s_isn.wrapping_add(1),
        c_isn.wrapping_add(1),
        8192,
        TCP_RST | TCP_ACK,
        None,
        0,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, bad_dbg) = txn_run_descriptor(
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &bad_s_rst,
        bad_s_rst_meta,
    );
    assert_eq!(
        bad_dbg.tx, 0,
        "stale server RST at pre-cache ISN+1 must be rejected"
    );

    // Exact server RST at s_seq (acknowledged ONLY via forward flow-cache hit) must be accepted!
    let (s_rst, s_rst_meta) = build_tcp_v4_frame(
        SERVER_IP,
        nat_ip1,
        443,
        nat_port1,
        s_seq,
        c_isn.wrapping_add(1),
        8192,
        TCP_RST | TCP_ACK,
        None,
        0,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, s_rst_dbg) = txn_run_descriptor(
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &s_rst,
        s_rst_meta,
    );
    assert_eq!(
        s_rst_dbg.tx, 1,
        "#19211: legitimate server RST after forward flow-cache-served client ACKs must be forwarded"
    );
    assert_eq!(
        sessions.close_snapshot_for(&rev1).unwrap().tcp_close_class,
        3,
        "accepted reverse RST must stamp Reset"
    );

    // Flow 2: verify half-close (client FIN -> reverse cached data -> server FIN -> TIME_WAIT).
    let (fwd2, _rev2, nat_ip2, nat_port2) = establish_tcp_flow(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        41_004,
        443,
        c_isn,
        s_isn,
        8192,
        None,
    );
    let (c_fin, c_fin_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        41_004,
        443,
        c_isn.wrapping_add(1),
        s_isn.wrapping_add(1),
        8192,
        TCP_FIN | TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, c_fin_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &c_fin,
        c_fin_meta,
    );
    assert_eq!(c_fin_dbg.tx, 1, "client half-close FIN must be forwarded");
    assert_eq!(
        sessions.close_snapshot_for(&fwd2).unwrap().tcp_close_class,
        1,
        "first FIN stamps CLOSING"
    );

    // Server sends 3 segments (1st seeds reverse cache, 2nd & 3rd hit reverse cache WHILE closing!).
    let mut s2_seq = s_isn.wrapping_add(1);
    for i in 0..3u32 {
        let hits_before = wan.flow.flow_cache.hits;
        let (frame, meta) = build_tcp_v4_frame(
            SERVER_IP,
            nat_ip2,
            443,
            nat_port2,
            s2_seq,
            c_isn.wrapping_add(2),
            8192,
            TCP_PSH | TCP_ACK,
            None,
            1400,
            WAN_MAC,
            SERVER_SRC_MAC,
            WAN_VLAN_ID,
        );
        let (_, dbg) = txn_run_descriptor(
            &mut wan,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
        );
        assert_eq!(dbg.tx, 1);
        if i > 0 {
            assert_eq!(
                wan.flow.flow_cache.hits - hits_before,
                1,
                "half-close reverse data #{i} hits cache"
            );
        }
        s2_seq = s2_seq.wrapping_add(1400);
    }

    // Server sends closing FIN|ACK at s2_seq -> must be accepted and transition to TIME_WAIT (2).
    let (s_fin, s_fin_meta) = build_tcp_v4_frame(
        SERVER_IP,
        nat_ip2,
        443,
        nat_port2,
        s2_seq,
        c_isn.wrapping_add(2),
        8192,
        TCP_FIN | TCP_ACK,
        None,
        0,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, s_fin_dbg) = txn_run_descriptor(
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &s_fin,
        s_fin_meta,
    );
    assert_eq!(
        s_fin_dbg.tx, 1,
        "#19211: server FIN|ACK after half-close cached data must be forwarded"
    );
    assert_eq!(
        sessions.close_snapshot_for(&fwd2).unwrap().tcp_close_class,
        2,
        "both FINs must transition session to TIME_WAIT (wire class 2)"
    );
}

#[test]
fn txn_tcp_window_scaled_fin_after_cached_data_19211() {
    let forwarding = forwarding_with_lan_neighbor(256 * 1024);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    let c_isn = 100_000u32;
    let s_isn = 200_000u32;
    let (fwd_key, _rev_key, nat_ip, nat_port) = establish_tcp_flow(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        41_005,
        443,
        c_isn,
        s_isn,
        2048,
        Some(7), // bilateral WSOPT scale=7 -> 2048 << 7 = 262_144 (256 KiB)
    );

    // Client sends 120 * 1400 = 168_000 bytes via forward flow cache.
    let mut seq = c_isn.wrapping_add(1);
    for _ in 0..120 {
        let (frame, meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            41_005,
            443,
            seq,
            s_isn.wrapping_add(1),
            2048,
            TCP_PSH | TCP_ACK,
            None,
            1400,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let (_, dbg) = txn_run_descriptor(
            &mut lan,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
        );
        assert_eq!(dbg.tx, 1);
        seq = seq.wrapping_add(1400);
    }

    // Server sends 2 ACKs (1st slow path seeds reverse cache with small raw window 100;
    // 2nd hits reverse flow cache and advertises raw window 2048 << 7 = 256 KiB).
    let (r1, m1) = build_tcp_v4_frame(
        SERVER_IP,
        nat_ip,
        443,
        nat_port,
        s_isn.wrapping_add(1),
        c_isn.wrapping_add(1401),
        100, // 100 << 7 = 12_800
        TCP_ACK,
        None,
        0,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, d1) = txn_run_descriptor(&mut wan, &mut sessions, &forwarding, &ha_state, &r1, m1);
    assert_eq!(d1.tx, 1);

    let wan_hits_before = wan.flow.flow_cache.hits;
    let (r2, m2) = build_tcp_v4_frame(
        SERVER_IP,
        nat_ip,
        443,
        nat_port,
        s_isn.wrapping_add(1),
        seq,
        2048, // 2048 << 7 = 262_144 via reverse cache hit
        TCP_ACK,
        None,
        0,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, d2) = txn_run_descriptor(&mut wan, &mut sessions, &forwarding, &ha_state, &r2, m2);
    assert_eq!(d2.tx, 1);
    assert_eq!(wan.flow.flow_cache.hits - wan_hits_before, 1);

    // Off-window FIN 300 KiB behind (> 256 KiB scaled window) must be rejected.
    let (far_fin, far_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        41_005,
        443,
        seq.wrapping_sub(300 * 1024),
        s_isn.wrapping_add(1),
        2048,
        TCP_FIN | TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, far_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &far_fin,
        far_meta,
    );
    assert_eq!(
        far_dbg.tx, 0,
        "FIN 300 KiB behind (> 256 KiB scaled wnd) must be rejected"
    );

    // In-window FIN 100 KiB behind (> 64 KiB unscaled, < 256 KiB scaled window
    // learned on the reverse flow-cache hit) must be accepted!
    let (in_wnd_fin, in_wnd_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        41_005,
        443,
        seq.wrapping_sub(100 * 1024),
        s_isn.wrapping_add(1),
        2048,
        TCP_FIN | TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, in_wnd_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &in_wnd_fin,
        in_wnd_meta,
    );
    assert_eq!(
        in_wnd_dbg.tx, 1,
        "#19211: FIN inside scaled receiver window updated on reverse cache hit must be accepted"
    );
    assert_eq!(
        sessions
            .close_snapshot_for(&fwd_key)
            .unwrap()
            .tcp_close_class,
        1
    );
}

#[test]
fn txn_tcp_blind_rst_without_cache_hits_still_rejected_16040_19211() {
    let forwarding = forwarding_with_lan_neighbor(0);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    let c_isn = 40_000u32;
    let s_isn = 80_000u32;
    let (fwd_key, _rev_key, _nat_ip, _nat_port) = establish_tcp_flow(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        41_006,
        443,
        c_isn,
        s_isn,
        4096,
        None,
    );
    assert_eq!(
        lan.flow.flow_cache.hits, 0,
        "premise: no flow-cache hits occurred"
    );

    // Blind RST off by 100 bytes must be rejected (#16040 preserved).
    let (blind_rst, blind_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        41_006,
        443,
        c_isn.wrapping_add(101),
        s_isn.wrapping_add(1),
        4096,
        TCP_RST | TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, blind_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &blind_rst,
        blind_meta,
    );
    assert_eq!(
        blind_dbg.tx, 0,
        "#16040: blind RST without cache hits must be rejected"
    );
    assert_eq!(
        sessions
            .close_snapshot_for(&fwd_key)
            .unwrap()
            .tcp_close_class,
        0
    );

    // Exact RST at c_isn+1 must succeed.
    let (exact_rst, exact_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        41_006,
        443,
        c_isn.wrapping_add(1),
        s_isn.wrapping_add(1),
        4096,
        TCP_RST | TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, exact_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &exact_rst,
        exact_meta,
    );
    assert_eq!(
        exact_dbg.tx, 1,
        "exact RST without cache hits must be forwarded"
    );
    assert_eq!(
        sessions
            .close_snapshot_for(&fwd_key)
            .unwrap()
            .tcp_close_class,
        3
    );
}

#[test]
fn extract_tcp_seq_ack_window_from_meta_v4_v6_and_fail_closed_19211() {
    use crate::afxdp::frame::extract_tcp_seq_ack_window_from_meta;

    // 1. Plain IPv4 TCP (IHL=20, DOFF=20)
    let (v4_frame, v4_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        12_345,
        443,
        0x1122_3344,
        0x5566_7788,
        0x1234,
        TCP_ACK,
        None,
        10,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&v4_frame, v4_meta),
        Some((0x1122_3344, 0x5566_7788, 0x1234))
    );

    // 2. IPv4 with TCP options (DOFF=24)
    let (v4_opt_frame, v4_opt_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        12_345,
        443,
        0x2233_4455,
        0x6677_8899,
        0x4321,
        TCP_SYN,
        Some(7),
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&v4_opt_frame, v4_opt_meta),
        Some((0x2233_4455, 0x6677_8899, 0x4321))
    );

    // 3. IPv4 with 4-byte IP options (IHL=24, l4_offset=38)
    let mut v4_ipopt = Vec::new();
    write_eth_header(&mut v4_ipopt, TEST_LAN_MAC, CLIENT_SRC_MAC, 0, 0x0800);
    let total_len: u16 = 24 + 20;
    v4_ipopt.extend_from_slice(&[
        0x46,
        0x00,
        (total_len >> 8) as u8,
        total_len as u8,
        0,
        1,
        0,
        0,
        64,
        PROTO_TCP,
        0,
        0,
        10,
        0,
        61,
        102,
        8,
        8,
        8,
        8,
        1,
        1,
        1,
        1, // 4-byte NOP IP options
    ]);
    v4_ipopt.extend_from_slice(&12_345u16.to_be_bytes());
    v4_ipopt.extend_from_slice(&443u16.to_be_bytes());
    v4_ipopt.extend_from_slice(&0xaaaa_bbbbu32.to_be_bytes());
    v4_ipopt.extend_from_slice(&0xcccc_ddddu32.to_be_bytes());
    v4_ipopt.extend_from_slice(&[0x50, TCP_ACK, 0x20, 0x00, 0, 0, 0, 0]);
    let mut v4_ipopt_meta = txn_meta_v4(LAN_IFINDEX, TCP_ACK, v4_ipopt.len() as u16);
    v4_ipopt_meta.l3_offset = 14;
    v4_ipopt_meta.l4_offset = 38;
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&v4_ipopt, v4_ipopt_meta),
        Some((0xaaaa_bbbb, 0xcccc_dddd, 0x2000))
    );

    // 4. Plain IPv6 TCP (l3=14, l4=54) and IPv6 + 8-byte Hop-by-Hop ext hdr (l4=62)
    let build_v6 = |with_ext: bool| -> (Vec<u8>, UserspaceDpMeta) {
        let mut frame = Vec::new();
        write_eth_header(&mut frame, TEST_LAN_MAC, CLIENT_SRC_MAC, 0, 0x86dd);
        let ext_len = if with_ext { 8u16 } else { 0u16 };
        let payload_len = ext_len + 20;
        let next_hdr = if with_ext { 0u8 } else { PROTO_TCP };
        frame.extend_from_slice(&[
            0x60,
            0x00,
            0x00,
            0x00,
            (payload_len >> 8) as u8,
            payload_len as u8,
            next_hdr,
            64,
        ]);
        frame.extend_from_slice(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame.extend_from_slice(&[0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        if with_ext {
            frame.extend_from_slice(&[PROTO_TCP, 0, 0, 0, 0, 0, 0, 0]);
        }
        let l4 = frame.len() as u16;
        frame.extend_from_slice(&44_000u16.to_be_bytes());
        frame.extend_from_slice(&443u16.to_be_bytes());
        frame.extend_from_slice(&0x0102_0304u32.to_be_bytes());
        frame.extend_from_slice(&0x0506_0708u32.to_be_bytes());
        frame.extend_from_slice(&[0x50, TCP_ACK, 0x33, 0x44, 0, 0, 0, 0]);
        let mut meta = txn_meta_v4(LAN_IFINDEX, TCP_ACK, frame.len() as u16);
        meta.addr_family = libc::AF_INET6 as u8;
        meta.l3_offset = 14;
        meta.l4_offset = l4;
        (frame, meta)
    };
    let (v6_plain, v6_plain_meta) = build_v6(false);
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&v6_plain, v6_plain_meta),
        Some((0x0102_0304, 0x0506_0708, 0x3344))
    );
    let (v6_ext, v6_ext_meta) = build_v6(true);
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&v6_ext, v6_ext_meta),
        Some((0x0102_0304, 0x0506_0708, 0x3344))
    );

    // 5. Fail-closed None cases:
    // Non-TCP meta protocol
    let mut udp_meta = v4_meta;
    udp_meta.protocol = PROTO_UDP;
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&v4_frame, udp_meta),
        None
    );

    // Unstamped l4_offset == 0
    let mut zero_l4 = v4_meta;
    zero_l4.l4_offset = 0;
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&v4_frame, zero_l4),
        None
    );

    // Wrong IPv4 protocol byte (UDP in header while meta claims TCP)
    let mut wrong_proto = v4_frame.clone();
    wrong_proto[14 + 9] = PROTO_UDP;
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&wrong_proto, v4_meta),
        None
    );

    // IPv4 short IHL (< 20)
    let mut short_ihl = v4_frame.clone();
    short_ihl[14] = 0x44;
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&short_ihl, v4_meta),
        None
    );

    // IPv4 mismatched l4_offset
    let mut bad_v4_l4 = v4_meta;
    bad_v4_l4.l4_offset = 38;
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&v4_frame, bad_v4_l4),
        None
    );

    // IPv6 mismatched l4_offset when next_hdr == PROTO_TCP
    let mut bad_v6_l4 = v6_plain_meta;
    bad_v6_l4.l4_offset = 62;
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&v6_plain, bad_v6_l4),
        None
    );

    // Truncated TCP header (< 20 bytes in IP-declared datagram: 16 bytes)
    let mut short_tcp = v4_frame.clone();
    short_tcp[14 + 2] = 0;
    short_tcp[14 + 3] = 20 + 16;
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&short_tcp, v4_meta),
        None
    );

    // Invalid TCP DOFF < 5 (doff = 4 -> 16 bytes)
    let mut bad_doff_small = v4_frame.clone();
    bad_doff_small[34 + 12] = 0x40;
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&bad_doff_small, v4_meta),
        None
    );

    // TCP DOFF extending past declared IP datagram end (doff = 15 -> 60 bytes > 30 bytes)
    let mut bad_doff_oob = v4_frame.clone();
    bad_doff_oob[34 + 12] = 0xf0;
    assert_eq!(
        extract_tcp_seq_ack_window_from_meta(&bad_doff_oob, v4_meta),
        None
    );
}

#[test]
fn txn_blind_offpath_syn_ack_fin_syn_cannot_evict_established_session_19325() {
    // #19325 end-to-end descriptor-level regression:
    // 1. Establish a live SNAT TCP session pair through the real poll path.
    // 2. Inject Owner-zone blind off-path forged SYN|ACK probes at
    //    `client_isn + 0x1000_0000` (and its `^ 0x8000_0000` half-space twin)
    //    with `window = 0` and `wsopt = Some(14)`. Because `SYN|ACK` is not
    //    `is_ack_only`, it always hits the slow path.
    // 3. Follow with forged `FIN|ACK` at `seq + 1` and a bare `SYN` (the
    //    `#10886` closing-session eviction trigger).
    // 4. Assert: `tcp_rcv_nxt` does NOT advance, the forged `FIN|ACK` is
    //    dropped (`SeqVerdict::Invalid`), `closing` stays false, and the
    //    original session ID survives the bare `SYN`.
    // 5. Assert: a genuine `FIN|ACK` at the real stream position stays Valid,
    //    stamps `CLOSING`, and only THEN does a bare `SYN` reuse the tuple
    //    (`#10886` preserved).
    let forwarding = forwarding_with_lan_neighbor(0);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    let src_port = 41_325u16;
    let dst_port = 443u16;
    let client_isn = 10_000u32;
    let server_isn = 50_000u32;
    let (fwd_key, _rev_key, _nat_ip, _nat_port) = establish_tcp_flow(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        src_port,
        dst_port,
        client_isn,
        server_isn,
        4096,
        None,
    );
    let orig_sid = sessions
        .synced_entry_for(&fwd_key)
        .expect("established session")
        .session_id;
    assert_ne!(orig_sid, 0);

    // Send 4 cached PSH|ACK segments (5600 bytes) so the live stream is active.
    let mut live_seq = client_isn.wrapping_add(1);
    for _ in 0..4 {
        let (frame, meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            src_port,
            dst_port,
            live_seq,
            server_isn.wrapping_add(1),
            4096,
            TCP_PSH | TCP_ACK,
            None,
            1400,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let (_, dbg) = txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &frame, meta);
        assert_eq!(dbg.tx, 1);
        live_seq = live_seq.wrapping_add(1400);
    }

    // Blind off-path attack chain from the Owner (LAN) ingress zone:
    // two half-space SYN|ACK + FIN|ACK pairs spanning the 32-bit ring.
    let forged_base = client_isn.wrapping_add(0x1000_0000);
    for forged_syn_seq in [forged_base, forged_base ^ 0x8000_0000] {
        let (synack_frame, synack_meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            src_port,
            dst_port,
            forged_syn_seq,
            server_isn.wrapping_add(0x1000_0000),
            0,
            TCP_SYN | TCP_ACK,
            Some(14),
            0,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let cache_hits_before = lan.flow.flow_cache.hits;
        let (_, synack_dbg) = txn_run_descriptor(
            &mut lan,
            &mut sessions,
            &forwarding,
            &ha_state,
            &synack_frame,
            synack_meta,
        );
        assert_eq!(synack_dbg.session_hit, 1, "#19325: forged SYN|ACK must reach slow-path session hit");
        assert_eq!(
            lan.flow.flow_cache.hits, cache_hits_before,
            "#19325: forged SYN|ACK must bypass flow cache onto slow path"
        );

        let forged_fin_seq = forged_syn_seq.wrapping_add(1);
        assert_eq!(
            sessions.tcp_closing_seq_verdict(&fwd_key, forged_fin_seq, TCP_FIN | TCP_ACK),
            crate::session::SeqVerdict::Invalid,
            "#19325: forged SYN|ACK must not re-anchor tcp_rcv_nxt to authorize forged FIN"
        );
        let (fin_frame, fin_meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            src_port,
            dst_port,
            forged_fin_seq,
            server_isn.wrapping_add(0x1000_0000),
            4096,
            TCP_FIN | TCP_ACK,
            None,
            0,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let (_, fin_dbg) = txn_run_descriptor(
            &mut lan,
            &mut sessions,
            &forwarding,
            &ha_state,
            &fin_frame,
            fin_meta,
        );
        assert_eq!(fin_dbg.tx, 0, "#19325: forged FIN|ACK must be dropped");
        assert_eq!(
            sessions.close_snapshot_for(&fwd_key).unwrap().tcp_close_class,
            0,
            "#19325: forged FIN|ACK must not stamp CLOSING on live session"
        );
    }

    // Follow with a bare SYN from the Owner zone (the #10886 eviction step).
    let (syn_frame, syn_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        src_port,
        dst_port,
        0x7777_0000,
        0,
        4096,
        TCP_SYN,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let syn_cache_hits_before = lan.flow.flow_cache.hits;
    let (_, syn_dbg) =
        txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &syn_frame, syn_meta);
    assert_eq!(syn_dbg.session_hit, 1, "#19325: forged bare SYN on live non-closing session must take session hit");
    assert_eq!(
        lan.flow.flow_cache.hits, syn_cache_hits_before,
        "#19325: forged bare SYN must bypass flow cache onto slow path"
    );
    assert_eq!(
        sessions
            .synced_entry_for(&fwd_key)
            .expect("live session must survive")
            .session_id,
        orig_sid,
        "#19325: bare SYN must not evict live non-closing session"
    );
    assert_eq!(
        sessions.close_snapshot_for(&fwd_key).unwrap().tcp_close_class,
        0
    );

    // Genuine FIN|ACK at the real stream position stays Valid and stamps CLOSING.
    assert_eq!(
        sessions.tcp_closing_seq_verdict(&fwd_key, live_seq, TCP_FIN | TCP_ACK),
        crate::session::SeqVerdict::Valid,
        "#19325: genuine FIN|ACK must remain Valid after rejected forged probes"
    );
    let (real_fin_frame, real_fin_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        src_port,
        dst_port,
        live_seq,
        server_isn.wrapping_add(1),
        4096,
        TCP_FIN | TCP_ACK,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, real_fin_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &real_fin_frame,
        real_fin_meta,
    );
    assert_eq!(real_fin_dbg.tx, 1, "genuine FIN|ACK must be forwarded");
    assert_ne!(
        sessions.close_snapshot_for(&fwd_key).unwrap().tcp_close_class,
        0,
        "genuine FIN|ACK must stamp CLOSING"
    );

    // #10886 preservation: once genuinely CLOSING, a bare SYN legitimately
    // evicts the closing pair and installs a fresh session ID.
    let (reuse_syn_frame, reuse_syn_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        src_port,
        dst_port,
        0x8888_0000,
        0,
        4096,
        TCP_SYN,
        None,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, reuse_dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &reuse_syn_frame,
        reuse_syn_meta,
    );
    assert_eq!(reuse_dbg.tx, 1, "#10886: bare SYN on genuinely closing tuple must forward");
    let new_sid = sessions
        .synced_entry_for(&fwd_key)
        .expect("reused session must be installed")
        .session_id;
    assert_ne!(new_sid, orig_sid, "#10886: bare SYN on genuinely closing tuple must replace session ID");
}

#[test]
fn txn_blind_offpath_slow_path_psh_ack_after_cache_flush_cannot_reanchor_session_19325() {
    // #19325: even when the flow cache is cold (flushed / evicted / NAT64 /
    // non-cacheable), an out-of-window Owner-zone slow-path PSH|ACK, URG|ACK,
    // or ECE|ACK MUST NOT re-anchor `tcp_rcv_nxt` or defeat the FIN gate.
    use crate::tcp_flags::{TCP_ECE, TCP_URG};

    let forwarding = forwarding_with_lan_neighbor(0);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    let src_port = 41_326u16;
    let dst_port = 443u16;
    let client_isn = 20_000u32;
    let server_isn = 60_000u32;
    let (fwd_key, _rev_key, _nat_ip, _nat_port) = establish_tcp_flow(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        src_port,
        dst_port,
        client_isn,
        server_isn,
        4096,
        None,
    );
    let orig_sid = sessions.synced_entry_for(&fwd_key).unwrap().session_id;
    let forged_seq = client_isn.wrapping_add(0x1000_0000);

    for (flags, bad_seq) in [
        (TCP_PSH | TCP_ACK, forged_seq),
        (TCP_URG | TCP_ACK, forged_seq ^ 0x8000_0000),
        (TCP_ECE | TCP_ACK, forged_seq),
    ] {
        // Force slow-path resolution by flushing the flow cache before each probe.
        lan.flow.flow_cache = FlowCache::new();
        let (probe_frame, probe_meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            src_port,
            dst_port,
            bad_seq,
            server_isn.wrapping_add(1),
            0,
            flags,
            None,
            100,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let probe_cache_hits_before = lan.flow.flow_cache.hits;
        let (_, probe_dbg) = txn_run_descriptor(
            &mut lan,
            &mut sessions,
            &forwarding,
            &ha_state,
            &probe_frame,
            probe_meta,
        );
        assert_eq!(
            probe_dbg.session_hit, 1,
            "#19325: slow-path probe (flags=0x{flags:02x}) must reach session hit"
        );
        assert_eq!(
            lan.flow.flow_cache.hits, probe_cache_hits_before,
            "#19325: flushed flow cache must send probe (flags=0x{flags:02x}) to slow path"
        );

        let forged_fin_seq = bad_seq.wrapping_add(100);
        let (fin_frame, fin_meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            src_port,
            dst_port,
            forged_fin_seq,
            server_isn.wrapping_add(1),
            4096,
            TCP_FIN | TCP_ACK,
            None,
            0,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let (_, fin_dbg) = txn_run_descriptor(
            &mut lan,
            &mut sessions,
            &forwarding,
            &ha_state,
            &fin_frame,
            fin_meta,
        );
        assert_eq!(fin_dbg.tx, 0, "#19325: forged FIN after slow-path probe (flags=0x{flags:02x}) must be dropped");
        assert_eq!(sessions.close_snapshot_for(&fwd_key).unwrap().tcp_close_class, 0);
    }

    assert_eq!(sessions.synced_entry_for(&fwd_key).unwrap().session_id, orig_sid);
    assert_eq!(
        sessions.tcp_closing_seq_verdict(&fwd_key, client_isn.wrapping_add(1), TCP_FIN | TCP_ACK),
        crate::session::SeqVerdict::Valid
    );
}
