//! #19298: `security flow tcp-session rst-sequence-check` beside
//! `no-sequence-check` must enforce exact RST sequence validation on the
//! descriptor poll path so a blind off-path RST cannot reap a live TCP session.
//!
//! Matrix covered through the real `poll_binding_process_descriptor` path:
//! 1. Default (`!tcp_no_sequence_check && !tcp_rst_sequence_check`):
//!    off-path RST is dropped and live session stays established; exact RST
//!    closes both halves.
//! 2. `no-sequence-check` alone (`tcp_no_sequence_check && !tcp_rst_sequence_check`):
//!    off-path regular segment, off-path FIN, and off-path RST are accepted.
//! 3. `no-sequence-check` + `rst-sequence-check`:
//!    - off-path regular ACK segment is forwarded without poisoning sequence state,
//!    - off-path FIN-only segment is accepted (`no-sequence-check` governs FIN),
//!    - blind/off-by-one/FIN|RST/SYN|RST off-path segments in BOTH forward and
//!      reverse directions are dropped, leaving both halves established (never
//!      stamped closing/reset onto the 2 s non-refreshable RST abort window),
//!    - exact in-sequence RST in both forward and reverse directions is forwarded
//!      and closes both halves.
//! 4. `no-sequence-check` + `rst-sequence-check` + `rst-invalidate-session`:
//!    blind off-path RST queues zero `scratch_rst_teardowns` and leaves the
//!    session intact; exact RST forwards, closes, and queues teardown.

use super::test_fixtures::*;
use super::tests_support::*;
use super::*;
use crate::NeighborSnapshot;
use crate::session::{TcpCloseClass, TcpHandshakeState};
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

fn forwarding_with_seq_knobs(
    no_sequence_check: bool,
    rst_sequence_check: bool,
    rst_invalidate_session: bool,
) -> ForwardingState {
    let mut snapshot = nat_snapshot();
    snapshot.flow.tcp_no_sequence_check = no_sequence_check;
    snapshot.flow.tcp_rst_sequence_check = rst_sequence_check;
    snapshot.flow.tcp_rst_invalidate_session = rst_invalidate_session;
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
    payload_len: usize,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: u16,
) -> (Vec<u8>, UserspaceDpMeta) {
    let mut frame = Vec::new();
    write_eth_header(&mut frame, dst_mac, src_mac, vlan_id, 0x0800);
    let l3_offset = frame.len();
    let ip_total_len = (20 + 20 + payload_len) as u16;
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
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&ack.to_be_bytes());
    frame.push(0x50); // 20-byte TCP header
    frame.push(tcp_flags);
    frame.extend_from_slice(&window.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    let payload_offset = frame.len();
    frame.resize(payload_offset + payload_len, 0x5a);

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

struct EstablishedFlow {
    fwd_key: SessionKey,
    rev_key: SessionKey,
    src_port: u16,
    dst_port: u16,
    nat_ip: Ipv4Addr,
    nat_port: u16,
    fwd_expected_rst_seq: u32,
    rev_expected_rst_seq: u32,
}

/// Complete a 3-way handshake and a bidirectional data+ACK exchange through
/// `txn_run_descriptor`, so both directions have tracked `tcp_rcv_nxt` and
/// endpoint-ACKed `peer_rcv_nxt` well past the initial ISNs.
#[expect(clippy::too_many_arguments)]
fn establish_and_exchange_data(
    lan: &mut BindingWorker,
    wan: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    src_port: u16,
    dst_port: u16,
    client_isn: u32,
    server_isn: u32,
) -> EstablishedFlow {
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(CLIENT_IP),
        dst_ip: IpAddr::V4(SERVER_IP),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    // 1. Client SYN.
    let (syn_frame, syn_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        src_port,
        dst_port,
        client_isn,
        0,
        8192,
        TCP_SYN,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) = txn_run_descriptor(lan, sessions, forwarding, ha_state, &syn_frame, syn_meta);
    assert_eq!(dbg.tx, 1, "SYN must be forwarded");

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

    // 2. Server SYN|ACK.
    let c_nxt = client_isn.wrapping_add(1);
    let (synack_frame, synack_meta) = build_tcp_v4_frame(
        SERVER_IP,
        nat_ip,
        dst_port,
        nat_port,
        server_isn,
        c_nxt,
        8192,
        TCP_SYN | TCP_ACK,
        0,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, dbg) =
        txn_run_descriptor(wan, sessions, forwarding, ha_state, &synack_frame, synack_meta);
    assert_eq!(dbg.tx, 1, "SYN|ACK must be forwarded");

    // 3. Client completing ACK.
    let s_nxt = server_isn.wrapping_add(1);
    let (ack_frame, ack_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        src_port,
        dst_port,
        c_nxt,
        s_nxt,
        8192,
        TCP_ACK,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) = txn_run_descriptor(lan, sessions, forwarding, ha_state, &ack_frame, ack_meta);
    assert_eq!(dbg.tx, 1, "completing ACK must be forwarded");

    // 4. Client sends 200 bytes of payload.
    let (c_data_frame, c_data_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        src_port,
        dst_port,
        c_nxt,
        s_nxt,
        8192,
        TCP_PSH | TCP_ACK,
        200,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) =
        txn_run_descriptor(lan, sessions, forwarding, ha_state, &c_data_frame, c_data_meta);
    assert_eq!(dbg.tx, 1, "client data must be forwarded");
    let c_nxt = c_nxt.wrapping_add(200);

    // 5. Server ACKs client's 200 bytes and sends 300 bytes of payload.
    let (s_data_frame, s_data_meta) = build_tcp_v4_frame(
        SERVER_IP,
        nat_ip,
        dst_port,
        nat_port,
        s_nxt,
        c_nxt,
        8192,
        TCP_PSH | TCP_ACK,
        300,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, dbg) =
        txn_run_descriptor(wan, sessions, forwarding, ha_state, &s_data_frame, s_data_meta);
    assert_eq!(dbg.tx, 1, "server data must be forwarded");
    let s_nxt = s_nxt.wrapping_add(300);

    // 6. Client ACKs server's 300 bytes.
    let (c_ack_frame, c_ack_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        src_port,
        dst_port,
        c_nxt,
        s_nxt,
        8192,
        TCP_ACK,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) =
        txn_run_descriptor(lan, sessions, forwarding, ha_state, &c_ack_frame, c_ack_meta);
    assert_eq!(dbg.tx, 1, "client ACK of server data must be forwarded");

    assert_established_not_closing(sessions, &fwd_key, &rev_key, "after handshake + data");

    EstablishedFlow {
        fwd_key,
        rev_key,
        src_port,
        dst_port,
        nat_ip,
        nat_port,
        fwd_expected_rst_seq: c_nxt,
        rev_expected_rst_seq: s_nxt,
    }
}

fn assert_established_not_closing(
    sessions: &SessionTable,
    fwd_key: &SessionKey,
    rev_key: &SessionKey,
    ctx: &str,
) {
    for (dir, key) in [("forward", fwd_key), ("reverse", rev_key)] {
        let snap = sessions
            .close_snapshot_for(key)
            .unwrap_or_else(|| panic!("{ctx}: {dir} session missing"));
        assert_eq!(
            snap.tcp_handshake_state,
            TcpHandshakeState::Established.to_wire(),
            "{ctx}: {dir} must remain Established"
        );
        assert_eq!(
            snap.tcp_close_class, 0,
            "{ctx}: {dir} must NOT be stamped closing or reset"
        );
    }
}

fn assert_both_reset(sessions: &SessionTable, fwd_key: &SessionKey, rev_key: &SessionKey, ctx: &str) {
    for (dir, key) in [("forward", fwd_key), ("reverse", rev_key)] {
        let snap = sessions
            .close_snapshot_for(key)
            .unwrap_or_else(|| panic!("{ctx}: {dir} session missing"));
        assert_eq!(
            snap.tcp_close_class,
            TcpCloseClass::Reset.to_wire(),
            "{ctx}: {dir} must be stamped Reset"
        );
    }
}

#[test]
fn default_mode_rejects_off_path_rst_and_accepts_exact_rst_19298() {
    let forwarding = forwarding_with_seq_knobs(false, false, false);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    let flow = establish_and_exchange_data(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        42_001,
        443,
        10_000,
        50_000,
    );

    // Off-path blind and off-by-one RSTs must be dropped.
    for bad_seq in [
        0u32,
        flow.fwd_expected_rst_seq.wrapping_sub(1),
        flow.fwd_expected_rst_seq.wrapping_add(1),
    ] {
        let (frame, meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            flow.src_port,
            flow.dst_port,
            bad_seq,
            flow.rev_expected_rst_seq,
            8192,
            TCP_RST | TCP_ACK,
            0,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let (_, dbg) =
            txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &frame, meta);
        assert_eq!(dbg.tx, 0, "default: off-path RST seq={bad_seq} must drop");
        assert_established_not_closing(&sessions, &flow.fwd_key, &flow.rev_key, "default off-path RST");
    }

    // Exact RST must forward and close both halves.
    let (frame, meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        flow.src_port,
        flow.dst_port,
        flow.fwd_expected_rst_seq,
        flow.rev_expected_rst_seq,
        8192,
        TCP_RST | TCP_ACK,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) = txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &frame, meta);
    assert_eq!(dbg.tx, 1, "default: exact RST must forward");
    assert_both_reset(&sessions, &flow.fwd_key, &flow.rev_key, "default exact RST");
}

#[test]
fn no_sequence_check_alone_accepts_off_path_regular_fin_and_rst_19298() {
    let forwarding = forwarding_with_seq_knobs(true, false, false);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    // Flow A: off-path regular segment + off-path FIN both accepted.
    let flow_a = establish_and_exchange_data(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        42_010,
        443,
        20_000,
        60_000,
    );
    let (reg_frame, reg_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        flow_a.src_port,
        flow_a.dst_port,
        0xdead_beef,
        0x1234_5678,
        8192,
        TCP_ACK,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) =
        txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &reg_frame, reg_meta);
    assert_eq!(dbg.tx, 1, "no-sequence-check: off-path regular ACK must forward");

    let (fin_frame, fin_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        flow_a.src_port,
        flow_a.dst_port,
        0xdead_beef,
        flow_a.rev_expected_rst_seq,
        8192,
        TCP_FIN | TCP_ACK,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) =
        txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &fin_frame, fin_meta);
    assert_eq!(dbg.tx, 1, "no-sequence-check alone: off-path FIN must forward");
    assert_eq!(
        sessions
            .close_snapshot_for(&flow_a.fwd_key)
            .expect("flow_a fwd")
            .tcp_close_class,
        TcpCloseClass::Closing.to_wire(),
        "no-sequence-check alone: off-path FIN stamps closing"
    );

    // Flow B: off-path blind RST accepted when rst-sequence-check is NOT set.
    let flow_b = establish_and_exchange_data(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        42_011,
        443,
        21_000,
        61_000,
    );
    let (rst_frame, rst_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        flow_b.src_port,
        flow_b.dst_port,
        0,
        0,
        8192,
        TCP_RST,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) =
        txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &rst_frame, rst_meta);
    assert_eq!(dbg.tx, 1, "no-sequence-check alone: off-path RST must forward");
    assert_both_reset(
        &sessions,
        &flow_b.fwd_key,
        &flow_b.rev_key,
        "no-sequence-check alone off-path RST",
    );
}

#[test]
fn combined_no_seq_and_rst_seq_rejects_off_path_rst_forward_and_reverse_19298() {
    let forwarding = forwarding_with_seq_knobs(true, true, false);
    assert!(forwarding.tcp_no_sequence_check);
    assert!(forwarding.tcp_rst_sequence_check);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    // Flow 1: test forward + reverse blind off-path RSTs (RST, RST|ACK, FIN|RST,
    // SYN|RST), off-path regular segment non-poisoning, then exact forward RST.
    let flow_fwd = establish_and_exchange_data(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        42_020,
        443,
        30_000,
        70_000,
    );

    // Off-path regular segment is forwarded (no-sequence-check) and must not
    // poison the tracked RST target.
    let (reg_frame, reg_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        flow_fwd.src_port,
        flow_fwd.dst_port,
        0xdead_beef,
        0x1234_5678,
        8192,
        TCP_ACK,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) =
        txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &reg_frame, reg_meta);
    assert_eq!(dbg.tx, 1, "combined: off-path regular ACK must forward");
    assert_established_not_closing(
        &sessions,
        &flow_fwd.fwd_key,
        &flow_fwd.rev_key,
        "combined off-path regular ACK",
    );

    // Forward direction off-path RST variants (blind seq=0, off-by-one,
    // FIN|RST, SYN|RST) MUST ALL BE DROPPED.
    let fwd_attacks = [
        ("fwd blind RST seq=0", 0u32, TCP_RST),
        (
            "fwd off-by-one behind RST|ACK",
            flow_fwd.fwd_expected_rst_seq.wrapping_sub(1),
            TCP_RST | TCP_ACK,
        ),
        (
            "fwd off-by-one ahead RST|ACK",
            flow_fwd.fwd_expected_rst_seq.wrapping_add(1),
            TCP_RST | TCP_ACK,
        ),
        (
            "fwd off-path FIN|RST",
            flow_fwd.fwd_expected_rst_seq.wrapping_sub(50),
            TCP_FIN | TCP_RST | TCP_ACK,
        ),
        ("fwd blind SYN|RST", 0x55aa_55aa, TCP_SYN | TCP_RST),
    ];
    for (label, bad_seq, flags) in fwd_attacks {
        let (frame, meta) = build_tcp_v4_frame(
            CLIENT_IP,
            SERVER_IP,
            flow_fwd.src_port,
            flow_fwd.dst_port,
            bad_seq,
            flow_fwd.rev_expected_rst_seq,
            8192,
            flags,
            0,
            TEST_LAN_MAC,
            CLIENT_SRC_MAC,
            0,
        );
        let (_, dbg) =
            txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &frame, meta);
        assert_eq!(dbg.tx, 0, "{label}: off-path RST must be dropped");
        assert_established_not_closing(&sessions, &flow_fwd.fwd_key, &flow_fwd.rev_key, label);
    }

    // Reverse direction (WAN -> LAN, NATed tuple) off-path RST variants MUST ALL BE DROPPED.
    let rev_attacks = [
        ("rev blind RST seq=0", 0u32, TCP_RST),
        (
            "rev off-by-one behind RST|ACK",
            flow_fwd.rev_expected_rst_seq.wrapping_sub(1),
            TCP_RST | TCP_ACK,
        ),
        (
            "rev off-by-one ahead RST|ACK",
            flow_fwd.rev_expected_rst_seq.wrapping_add(1),
            TCP_RST | TCP_ACK,
        ),
        (
            "rev off-path FIN|RST",
            flow_fwd.rev_expected_rst_seq.wrapping_sub(50),
            TCP_FIN | TCP_RST | TCP_ACK,
        ),
        ("rev blind SYN|RST", 0xaa55_aa55, TCP_SYN | TCP_RST),
    ];
    for (label, bad_seq, flags) in rev_attacks {
        let (frame, meta) = build_tcp_v4_frame(
            SERVER_IP,
            flow_fwd.nat_ip,
            flow_fwd.dst_port,
            flow_fwd.nat_port,
            bad_seq,
            flow_fwd.fwd_expected_rst_seq,
            8192,
            flags,
            0,
            WAN_MAC,
            SERVER_SRC_MAC,
            WAN_VLAN_ID,
        );
        let (_, dbg) =
            txn_run_descriptor(&mut wan, &mut sessions, &forwarding, &ha_state, &frame, meta);
        assert_eq!(dbg.tx, 0, "{label}: reverse off-path RST must be dropped");
        assert_established_not_closing(&sessions, &flow_fwd.fwd_key, &flow_fwd.rev_key, label);
    }

    // Exact forward RST MUST be forwarded and close both halves.
    let (ok_fwd_rst, ok_fwd_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        flow_fwd.src_port,
        flow_fwd.dst_port,
        flow_fwd.fwd_expected_rst_seq,
        flow_fwd.rev_expected_rst_seq,
        8192,
        TCP_RST | TCP_ACK,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ok_fwd_rst,
        ok_fwd_meta,
    );
    assert_eq!(dbg.tx, 1, "combined: exact forward RST must forward");
    assert_both_reset(
        &sessions,
        &flow_fwd.fwd_key,
        &flow_fwd.rev_key,
        "combined exact forward RST",
    );

    // Flow 2: exact reverse RST closes both halves under combined knobs.
    let flow_rev = establish_and_exchange_data(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        42_021,
        443,
        31_000,
        71_000,
    );
    let (ok_rev_rst, ok_rev_meta) = build_tcp_v4_frame(
        SERVER_IP,
        flow_rev.nat_ip,
        flow_rev.dst_port,
        flow_rev.nat_port,
        flow_rev.rev_expected_rst_seq,
        flow_rev.fwd_expected_rst_seq,
        8192,
        TCP_RST | TCP_ACK,
        0,
        WAN_MAC,
        SERVER_SRC_MAC,
        WAN_VLAN_ID,
    );
    let (_, dbg) = txn_run_descriptor(
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &ok_rev_rst,
        ok_rev_meta,
    );
    assert_eq!(dbg.tx, 1, "combined: exact reverse RST must forward");
    assert_both_reset(
        &sessions,
        &flow_rev.fwd_key,
        &flow_rev.rev_key,
        "combined exact reverse RST",
    );

    // Flow 3: off-path FIN-only (without RST) is NOT sequence-blocked when
    // no-sequence-check is set alongside rst-sequence-check.
    let flow_fin = establish_and_exchange_data(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        42_022,
        443,
        32_000,
        72_000,
    );
    let (off_fin, off_fin_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        flow_fin.src_port,
        flow_fin.dst_port,
        0xdead_beef,
        flow_fin.rev_expected_rst_seq,
        8192,
        TCP_FIN | TCP_ACK,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) = txn_run_descriptor(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &off_fin,
        off_fin_meta,
    );
    assert_eq!(
        dbg.tx, 1,
        "combined: FIN-only skips sequence check under no-sequence-check"
    );
    assert_eq!(
        sessions
            .close_snapshot_for(&flow_fin.fwd_key)
            .expect("flow_fin fwd")
            .tcp_close_class,
        TcpCloseClass::Closing.to_wire(),
        "combined: FIN-only closes normally"
    );
}

#[test]
fn combined_no_seq_and_rst_seq_blocks_rst_invalidate_teardown_19298() {
    let forwarding = forwarding_with_seq_knobs(true, true, true);
    assert!(forwarding.tcp_no_sequence_check);
    assert!(forwarding.tcp_rst_sequence_check);
    assert!(forwarding.tcp_rst_invalidate_session);
    let ha_state = txn_ha_state();
    let mut lan = lan_binding();
    let mut wan = wan_binding();
    let mut sessions = SessionTable::new();

    let flow = establish_and_exchange_data(
        &mut lan,
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        42_030,
        443,
        40_000,
        80_000,
    );

    // Blind off-path RST must drop before queueing any rst-invalidate teardown.
    let (bad_rst, bad_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        flow.src_port,
        flow.dst_port,
        0,
        0,
        8192,
        TCP_RST,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) =
        txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &bad_rst, bad_meta);
    assert_eq!(dbg.tx, 0, "blind RST with rst-invalidate must drop");
    assert!(
        lan.scratch.scratch_rst_teardowns.is_empty(),
        "blind RST must not queue rst-invalidate teardown"
    );
    assert_established_not_closing(
        &sessions,
        &flow.fwd_key,
        &flow.rev_key,
        "blind RST with rst-invalidate",
    );

    // Exact RST forwards, stamps Reset, and queues the immediate teardown.
    let (ok_rst, ok_meta) = build_tcp_v4_frame(
        CLIENT_IP,
        SERVER_IP,
        flow.src_port,
        flow.dst_port,
        flow.fwd_expected_rst_seq,
        flow.rev_expected_rst_seq,
        8192,
        TCP_RST | TCP_ACK,
        0,
        TEST_LAN_MAC,
        CLIENT_SRC_MAC,
        0,
    );
    let (_, dbg) =
        txn_run_descriptor(&mut lan, &mut sessions, &forwarding, &ha_state, &ok_rst, ok_meta);
    assert_eq!(dbg.tx, 1, "exact RST with rst-invalidate must forward");
    assert_eq!(
        lan.scratch.scratch_rst_teardowns.len(),
        1,
        "exact RST with rst-invalidate must queue teardown"
    );
    assert_both_reset(
        &sessions,
        &flow.fwd_key,
        &flow.rev_key,
        "exact RST with rst-invalidate",
    );
}
