// #19372: end-to-end `poll_binding_process_descriptor` tests proving that
// conntrack mirror rows publish and transition across real TCP and UDP
// lifecycle stages (`SYN_SENT -> SYN_RECV -> ESTABLISHED -> FIN_WAIT ->
// TIME_WAIT -> CLOSED` and `NEW -> ESTABLISHED`) with zero steady-state writes.

use super::bpf_map::{
    CONNTRACK_TEST_MAP_FD, OwnedFd, SESS_STATE_CLOSE_WAIT, SESS_STATE_CLOSED,
    SESS_STATE_ESTABLISHED, SESS_STATE_FIN_WAIT, SESS_STATE_NEW, SESS_STATE_SYN_RECV,
    SESS_STATE_SYN_SENT, SESS_STATE_TIME_WAIT, clear_conntrack_rows_for_test, conntrack_publishes,
    conntrack_row_for_test, conntrack_timeout_restamp_calls_for_test, take_conntrack_publish_guard,
};
use super::test_fixtures::*;
use super::tests_support::*;
use super::*;

const TEST_WAN_MAC_19372: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08];

fn nat_snapshot_19372() -> ConfigSnapshot {
    let mut snap = nat_snapshot();
    snap.neighbors.push(crate::NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: 24,
        family: "inet".to_string(),
        ip: "10.0.61.102".to_string(),
        mac: "ba:86:e9:f6:4b:d5".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    snap
}

#[expect(clippy::too_many_arguments, reason = "#19372 test frame builder")]
fn build_tcp_frame_v4_19372(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    tcp_flags: u8,
    dst_mac: [u8; 6],
    vlan_id: u16,
    payload_len: usize,
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        dst_mac,
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        vlan_id,
        0x0800,
    );
    let l3_off = frame.len();
    let total_len = (40 + payload_len) as u16;
    let total_len_be = total_len.to_be_bytes();
    let s = src.octets();
    let d = dst.octets();
    frame.extend_from_slice(&[
        0x45,
        0x00,
        total_len_be[0],
        total_len_be[1],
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
    ]);
    let ip_sum = checksum16(&frame[l3_off..l3_off + 20]);
    frame[l3_off + 10] = (ip_sum >> 8) as u8;
    frame[l3_off + 11] = ip_sum as u8;
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&ack.to_be_bytes());
    frame.extend_from_slice(&[0x50, tcp_flags, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00]);
    frame.resize(frame.len() + payload_len, 0x42);
    frame
}

fn build_udp_frame_v4_19372(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    dst_mac: [u8; 6],
    vlan_id: u16,
    payload_len: usize,
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        dst_mac,
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        vlan_id,
        0x0800,
    );
    let l3_off = frame.len();
    let udp_len = (8 + payload_len) as u16;
    let total_len = (20 + udp_len) as u16;
    let total_len_be = total_len.to_be_bytes();
    let s = src.octets();
    let d = dst.octets();
    frame.extend_from_slice(&[
        0x45,
        0x00,
        total_len_be[0],
        total_len_be[1],
        0x00,
        0x01,
        0x00,
        0x00,
        64,
        PROTO_UDP,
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
    ]);
    let ip_sum = checksum16(&frame[l3_off..l3_off + 20]);
    frame[l3_off + 10] = (ip_sum >> 8) as u8;
    frame[l3_off + 11] = ip_sum as u8;
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.resize(frame.len() + payload_len, 0x55);
    frame
}

#[expect(
    clippy::too_many_arguments,
    reason = "#19372 poll_descriptor test helper"
)]
fn run_one_poll_19372(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
) -> (BatchCounters, DebugPollCounters) {
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128;
    let meta_offset = frame_offset - meta_len;
    let meta_bytes = unsafe {
        std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
    };
    unsafe {
        binding
            .umem
            .area()
            .slice_mut_unchecked(meta_offset, meta_len)
            .expect("meta slice")
            .copy_from_slice(meta_bytes);
        binding
            .umem
            .area()
            .slice_mut_unchecked(frame_offset, frame.len())
            .expect("frame slice")
            .copy_from_slice(frame);
    }
    binding.xsk.rx.push_for_test(XdpDesc {
        addr: frame_offset as u64,
        len: frame.len() as u32,
        options: 0,
    });

    let ident = binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(binding));
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let empty_peers: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let worker_ctx = WorkerContext {
        pptp_control: &pptp_control,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &empty_peers,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut screen = ScreenState::new();
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area_handle = UmemAreaHandle::from_umem(&binding.umem);
    poll_binding_process_descriptor(
        binding,
        0,
        &area_handle,
        1,
        sessions,
        &mut screen,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        now_ns,
        now_ns / 1_000_000_000,
        0,
        0,
        CONNTRACK_TEST_MAP_FD,
        -1,
        &worker_ctx,
        &mut telemetry,
    );
    binding.tx_pipeline.pending_tx_prepared.clear();
    binding.scratch.scratch_forwards.clear();
    binding.scratch.scratch_recycle.clear();
    (batch, dbg)
}

#[test]
fn poll_descriptor_tcp_lifecycle_updates_conntrack_state_end_to_end_19372() {
    let _publish_guard = take_conntrack_publish_guard();
    clear_conntrack_rows_for_test();

    let mut forwarding = build_forwarding_state(&nat_snapshot_19372());
    forwarding.publish_epoch = 1;
    let ha_state = txn_ha_state();

    let mut lan = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    lan.interface = Arc::<str>::from("reth1.0");
    let mut wan = BindingWorker::new_for_mirror_test(1, 0, 11, 0);
    wan.interface = Arc::<str>::from("reth0.80");

    let mut sessions = SessionTable::new();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();

    let client = Ipv4Addr::new(10, 0, 61, 102);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let client_port = 49372u16;
    let server_port = 443u16;
    let client_isn = 0x1000_0000u32;
    let server_isn = 0x2000_0000u32;

    let forward = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        src_port: client_port,
        dst_port: server_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    // 1. Bare SYN -> SYN_SENT (2), 20s opening timeout.
    let syn = build_tcp_frame_v4_19372(
        client,
        server,
        client_port,
        server_port,
        client_isn,
        0,
        crate::tcp_flags::TCP_SYN,
        TEST_LAN_MAC,
        0,
        0,
    );
    let _ = run_one_poll_19372(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &syn,
        txn_meta_v4(24, crate::tcp_flags::TCP_SYN, syn.len() as u16),
        100_000_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("SYN publishes conntrack row");
    assert_eq!(row.state, SESS_STATE_SYN_SENT);
    assert_eq!(row.timeout_secs, 20);
    assert_eq!(conntrack_timeout_restamp_calls_for_test(), 0);
    let (nat_ip, nat_port) = match row.nat.rewrite_src {
        Some(IpAddr::V4(ip)) => (ip, row.nat.rewrite_src_port.unwrap_or(client_port)),
        other => panic!("expected IPv4 SNAT rewrite, got {other:?}"),
    };

    // 2. Reverse SYN-ACK -> SYN_RECV (3), timeout stays 20s, 0 timeout restamps.
    let synack = build_tcp_frame_v4_19372(
        server,
        nat_ip,
        server_port,
        nat_port,
        server_isn,
        client_isn + 1,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
        TEST_WAN_MAC_19372,
        80,
        0,
    );
    let mut wan_meta = txn_meta_v4(
        11,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
        synack.len() as u16,
    );
    wan_meta.ingress_vlan_id = 80;
    wan_meta.ingress_vlan_present = 1;
    wan_meta.l3_offset = 18;
    wan_meta.l4_offset = 38;
    wan_meta.payload_offset = 58;
    let _ = run_one_poll_19372(
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &synack,
        wan_meta,
        100_010_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("row after SYN-ACK");
    assert_eq!(row.state, SESS_STATE_SYN_RECV);
    assert_eq!(row.timeout_secs, 20);
    assert_eq!(conntrack_timeout_restamp_calls_for_test(), 0);

    // 3. Completing ACK -> ESTABLISHED (4), 1800s.
    let ack = build_tcp_frame_v4_19372(
        client,
        server,
        client_port,
        server_port,
        client_isn + 1,
        server_isn + 1,
        crate::tcp_flags::TCP_ACK,
        TEST_LAN_MAC,
        0,
        0,
    );
    let _ = run_one_poll_19372(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &ack,
        txn_meta_v4(24, crate::tcp_flags::TCP_ACK, ack.len() as u16),
        100_020_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("row after ACK");
    assert_eq!(row.state, SESS_STATE_ESTABLISHED);
    assert_eq!(row.timeout_secs, 1800);
    assert_eq!(conntrack_timeout_restamp_calls_for_test(), 1);
    let publishes_after_est = conntrack_publishes().len();

    // 4. Steady-state data packet -> ZERO extra restamps or republishes.
    let data = build_tcp_frame_v4_19372(
        client,
        server,
        client_port,
        server_port,
        client_isn + 1,
        server_isn + 1,
        crate::tcp_flags::TCP_ACK | crate::tcp_flags::TCP_PSH,
        TEST_LAN_MAC,
        0,
        64,
    );
    let _ = run_one_poll_19372(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &data,
        txn_meta_v4(
            24,
            crate::tcp_flags::TCP_ACK | crate::tcp_flags::TCP_PSH,
            data.len() as u16,
        ),
        100_030_000_000,
    );
    assert_eq!(conntrack_timeout_restamp_calls_for_test(), 1);
    assert_eq!(conntrack_publishes().len(), publishes_after_est);
    assert_eq!(
        conntrack_row_for_test(&forward).expect("row").state,
        SESS_STATE_ESTABLISHED
    );

    // 5. Client FIN -> FIN_WAIT (5), 30s.
    let cfin = build_tcp_frame_v4_19372(
        client,
        server,
        client_port,
        server_port,
        client_isn + 65,
        server_isn + 1,
        crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK,
        TEST_LAN_MAC,
        0,
        0,
    );
    let _ = run_one_poll_19372(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &cfin,
        txn_meta_v4(
            24,
            crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK,
            cfin.len() as u16,
        ),
        100_040_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("row after client FIN");
    assert_eq!(row.state, SESS_STATE_FIN_WAIT);
    assert_eq!(row.timeout_secs, 30);

    // 6. Server FIN -> TIME_WAIT (7), 30s.
    let sfin = build_tcp_frame_v4_19372(
        server,
        nat_ip,
        server_port,
        nat_port,
        server_isn + 1,
        client_isn + 66,
        crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK,
        TEST_WAN_MAC_19372,
        80,
        0,
    );
    let mut sfin_meta = txn_meta_v4(
        11,
        crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK,
        sfin.len() as u16,
    );
    sfin_meta.ingress_vlan_id = 80;
    sfin_meta.ingress_vlan_present = 1;
    sfin_meta.l3_offset = 18;
    sfin_meta.l4_offset = 38;
    sfin_meta.payload_offset = 58;
    let _ = run_one_poll_19372(
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &sfin,
        sfin_meta,
        100_050_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("row after server FIN");
    assert_eq!(row.state, SESS_STATE_TIME_WAIT);
    assert_eq!(row.timeout_secs, 30);

    // 7. RST -> CLOSED (8), 2s.
    let rst = build_tcp_frame_v4_19372(
        client,
        server,
        client_port,
        server_port,
        client_isn + 66,
        server_isn + 2,
        crate::tcp_flags::TCP_RST,
        TEST_LAN_MAC,
        0,
        0,
    );
    let _ = run_one_poll_19372(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &rst,
        txn_meta_v4(24, crate::tcp_flags::TCP_RST, rst.len() as u16),
        100_060_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("row after RST");
    assert_eq!(row.state, SESS_STATE_CLOSED);
    assert_eq!(row.timeout_secs, 2);
}

#[test]
fn poll_descriptor_udp_unreplied_to_replied_updates_conntrack_state_19372() {
    let _publish_guard = take_conntrack_publish_guard();
    clear_conntrack_rows_for_test();

    let mut forwarding = build_forwarding_state(&nat_snapshot_19372());
    forwarding.publish_epoch = 1;
    let ha_state = txn_ha_state();

    let mut lan = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    lan.interface = Arc::<str>::from("reth1.0");
    let mut wan = BindingWorker::new_for_mirror_test(1, 0, 11, 0);
    wan.interface = Arc::<str>::from("reth0.80");

    let mut sessions = SessionTable::new();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();

    let client = Ipv4Addr::new(10, 0, 61, 102);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let client_port = 53372u16;
    let server_port = 5201u16;
    let forward = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        src_port: client_port,
        dst_port: server_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    let udp_req = build_udp_frame_v4_19372(
        client,
        server,
        client_port,
        server_port,
        TEST_LAN_MAC,
        0,
        16,
    );
    let mut req_meta = txn_meta_v4(24, 0, udp_req.len() as u16);
    req_meta.protocol = PROTO_UDP;
    req_meta.payload_offset = 42;
    let _ = run_one_poll_19372(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &udp_req,
        req_meta,
        100_000_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("UDP request publishes conntrack row");
    assert_eq!(row.state, SESS_STATE_NEW, "unreplied UDP must start in NEW");
    let (nat_ip, nat_port) = match row.nat.rewrite_src {
        Some(IpAddr::V4(ip)) => (ip, row.nat.rewrite_src_port.unwrap_or(client_port)),
        other => panic!("expected IPv4 SNAT rewrite, got {other:?}"),
    };
    let publishes_after_req = conntrack_publishes().len();

    // Second unidirectional forward UDP datagram stays NEW.
    let _ = run_one_poll_19372(
        &mut lan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &udp_req,
        req_meta,
        100_010_000_000,
    );
    assert_eq!(
        conntrack_row_for_test(&forward).expect("row").state,
        SESS_STATE_NEW,
        "forward-only UDP traffic must remain NEW"
    );

    // First reverse UDP reply advances NEW -> ESTABLISHED immediately.
    let udp_reply = build_udp_frame_v4_19372(
        server,
        nat_ip,
        server_port,
        nat_port,
        TEST_WAN_MAC_19372,
        80,
        16,
    );
    let mut rep_meta = txn_meta_v4(11, 0, udp_reply.len() as u16);
    rep_meta.protocol = PROTO_UDP;
    rep_meta.ingress_vlan_id = 80;
    rep_meta.ingress_vlan_present = 1;
    rep_meta.l3_offset = 18;
    rep_meta.l4_offset = 38;
    rep_meta.payload_offset = 46;
    let _ = run_one_poll_19372(
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &udp_reply,
        rep_meta,
        100_020_000_000,
    );
    assert_eq!(
        conntrack_row_for_test(&forward).expect("row").state,
        SESS_STATE_ESTABLISHED,
        "first UDP reply must transition conntrack mirror state to ESTABLISHED"
    );
    assert_eq!(conntrack_publishes().len(), publishes_after_req);

    // Second reverse UDP reply stays ESTABLISHED with zero timeout restamps
    // and zero mirror republishes.
    let _ = run_one_poll_19372(
        &mut wan,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &udp_reply,
        rep_meta,
        100_030_000_000,
    );
    assert_eq!(
        conntrack_row_for_test(&forward).expect("row").state,
        SESS_STATE_ESTABLISHED,
        "steady-state UDP reply must remain ESTABLISHED"
    );
    assert_eq!(conntrack_timeout_restamp_calls_for_test(), 0);
    assert_eq!(conntrack_publishes().len(), publishes_after_req);
}

/// #19372 R2 F2 + F3: under asymmetric RSS where Worker B holds ONLY the
/// synthesized reverse entry (forward entry lives on Worker A's separate
/// `SessionTable`), reverse SYN-ACK, reverse FIN, reverse RST, and the first
/// reverse UDP reply on Worker B must all restamp the canonical forward BPF
/// conntrack row's state and timeout immediately.
#[test]
fn poll_descriptor_asymmetric_rss_reverse_only_restamps_forward_conntrack_19372() {
    let _publish_guard = take_conntrack_publish_guard();
    clear_conntrack_rows_for_test();

    let mut forwarding = build_forwarding_state(&nat_snapshot_19372());
    forwarding.publish_epoch = 1;
    let ha_state = txn_ha_state();

    let mut lan = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    lan.interface = Arc::<str>::from("reth1.0");
    let mut wan = BindingWorker::new_for_mirror_test(1, 0, 11, 0);
    wan.interface = Arc::<str>::from("reth0.80");

    // Distinct per-worker session tables simulating asymmetric RSS.
    let mut sessions_a = SessionTable::new();
    let mut sessions_b = SessionTable::new();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();

    let client = Ipv4Addr::new(10, 0, 61, 102);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let client_port = 51372u16;
    let server_port = 443u16;
    let client_isn = 0x3000_0000u32;
    let server_isn = 0x4000_0000u32;

    let forward = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        src_port: client_port,
        dst_port: server_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };

    // 1. Worker A sees bare SYN -> publishes forward row at SYN_SENT / 20s.
    let syn = build_tcp_frame_v4_19372(
        client,
        server,
        client_port,
        server_port,
        client_isn,
        0,
        crate::tcp_flags::TCP_SYN,
        TEST_LAN_MAC,
        0,
        0,
    );
    let _ = run_one_poll_19372(
        &mut lan,
        &mut sessions_a,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &syn,
        txn_meta_v4(24, crate::tcp_flags::TCP_SYN, syn.len() as u16),
        100_000_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("SYN publishes forward row");
    assert_eq!(row.state, SESS_STATE_SYN_SENT);
    assert_eq!(row.timeout_secs, 20);
    let (nat_ip, nat_port) = match row.nat.rewrite_src {
        Some(IpAddr::V4(ip)) => (ip, row.nat.rewrite_src_port.unwrap_or(client_port)),
        other => panic!("expected IPv4 SNAT rewrite, got {other:?}"),
    };

    // 2. Worker B (empty local table, no forward entry) receives reverse SYN-ACK.
    assert_eq!(sessions_b.conntrack_state_for(&forward), 0);
    let synack = build_tcp_frame_v4_19372(
        server,
        nat_ip,
        server_port,
        nat_port,
        server_isn,
        client_isn + 1,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
        TEST_WAN_MAC_19372,
        80,
        0,
    );
    let mut sa_meta = txn_meta_v4(
        11,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
        synack.len() as u16,
    );
    sa_meta.ingress_vlan_id = 80;
    sa_meta.ingress_vlan_present = 1;
    sa_meta.l3_offset = 18;
    sa_meta.l4_offset = 38;
    sa_meta.payload_offset = 58;
    let _ = run_one_poll_19372(
        &mut wan,
        &mut sessions_b,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &synack,
        sa_meta,
        100_010_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("forward row after reverse-only SYN-ACK");
    assert_eq!(
        row.state, SESS_STATE_SYN_RECV,
        "reverse-only SYN-ACK on Worker B must restamp canonical forward row to SYN_RECV"
    );
    assert_eq!(row.timeout_secs, 20);

    // 3. Reverse FIN on Worker B (forward still absent from sessions_b) -> CLOSE_WAIT / 30s.
    let sfin = build_tcp_frame_v4_19372(
        server,
        nat_ip,
        server_port,
        nat_port,
        server_isn + 1,
        client_isn + 1,
        crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK,
        TEST_WAN_MAC_19372,
        80,
        0,
    );
    let mut sfin_meta = txn_meta_v4(
        11,
        crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK,
        sfin.len() as u16,
    );
    sfin_meta.ingress_vlan_id = 80;
    sfin_meta.ingress_vlan_present = 1;
    sfin_meta.l3_offset = 18;
    sfin_meta.l4_offset = 38;
    sfin_meta.payload_offset = 58;
    let _ = run_one_poll_19372(
        &mut wan,
        &mut sessions_b,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &sfin,
        sfin_meta,
        100_020_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("forward row after reverse-only FIN");
    assert_eq!(
        row.state, SESS_STATE_CLOSE_WAIT,
        "reverse-only server FIN on Worker B must restamp canonical forward row to CLOSE_WAIT"
    );
    assert_eq!(row.timeout_secs, 30);

    // 4. Reverse RST on Worker B -> CLOSED / 2s.
    let srst = build_tcp_frame_v4_19372(
        server,
        nat_ip,
        server_port,
        nat_port,
        server_isn + 2,
        client_isn + 1,
        crate::tcp_flags::TCP_RST,
        TEST_WAN_MAC_19372,
        80,
        0,
    );
    let mut srst_meta = txn_meta_v4(11, crate::tcp_flags::TCP_RST, srst.len() as u16);
    srst_meta.ingress_vlan_id = 80;
    srst_meta.ingress_vlan_present = 1;
    srst_meta.l3_offset = 18;
    srst_meta.l4_offset = 38;
    srst_meta.payload_offset = 58;
    let _ = run_one_poll_19372(
        &mut wan,
        &mut sessions_b,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &srst,
        srst_meta,
        100_030_000_000,
    );
    let row = conntrack_row_for_test(&forward).expect("forward row after reverse-only RST");
    assert_eq!(
        row.state, SESS_STATE_CLOSED,
        "reverse-only RST on Worker B must restamp canonical forward row to CLOSED"
    );
    assert_eq!(row.timeout_secs, 2);

    // 5. Asymmetric-RSS UDP: Worker A installs NEW, Worker B receives first reply
    // with no local forward entry -> forward row must transition NEW -> ESTABLISHED.
    let udp_client_port = 54372u16;
    let udp_server_port = 5201u16;
    let udp_forward = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(client),
        dst_ip: IpAddr::V4(server),
        src_port: udp_client_port,
        dst_port: udp_server_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let udp_req = build_udp_frame_v4_19372(
        client,
        server,
        udp_client_port,
        udp_server_port,
        TEST_LAN_MAC,
        0,
        16,
    );
    let mut udp_req_meta = txn_meta_v4(24, 0, udp_req.len() as u16);
    udp_req_meta.protocol = PROTO_UDP;
    udp_req_meta.payload_offset = 42;
    let _ = run_one_poll_19372(
        &mut lan,
        &mut sessions_a,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &udp_req,
        udp_req_meta,
        100_040_000_000,
    );
    let udp_row = conntrack_row_for_test(&udp_forward).expect("UDP request publishes row");
    assert_eq!(udp_row.state, SESS_STATE_NEW);
    let (udp_nat_ip, udp_nat_port) = match udp_row.nat.rewrite_src {
        Some(IpAddr::V4(ip)) => (ip, udp_row.nat.rewrite_src_port.unwrap_or(udp_client_port)),
        other => panic!("expected IPv4 UDP SNAT rewrite, got {other:?}"),
    };
    assert_eq!(sessions_b.conntrack_state_for(&udp_forward), 0);

    let udp_reply = build_udp_frame_v4_19372(
        server,
        udp_nat_ip,
        udp_server_port,
        udp_nat_port,
        TEST_WAN_MAC_19372,
        80,
        16,
    );
    let mut udp_rep_meta = txn_meta_v4(11, 0, udp_reply.len() as u16);
    udp_rep_meta.protocol = PROTO_UDP;
    udp_rep_meta.ingress_vlan_id = 80;
    udp_rep_meta.ingress_vlan_present = 1;
    udp_rep_meta.l3_offset = 18;
    udp_rep_meta.l4_offset = 38;
    udp_rep_meta.payload_offset = 46;
    let _ = run_one_poll_19372(
        &mut wan,
        &mut sessions_b,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &udp_reply,
        udp_rep_meta,
        100_050_000_000,
    );
    assert_eq!(
        conntrack_row_for_test(&udp_forward)
            .expect("UDP row after reverse-only reply")
            .state,
        SESS_STATE_ESTABLISHED,
        "reverse-only UDP first reply on Worker B must restamp canonical forward row to ESTABLISHED"
    );
}

/// #19372 R2 F4: same-incarnation HA re-import / sweep / bulk resync must merge
/// monotonic lifecycle state BEFORE calling `publish_mirror_only*` (`BPF_ANY`)
/// so live standby mirror rows never regress (`CLOSED`/`FIN_WAIT -> ESTABLISHED`,
/// `ESTABLISHED -> SYN_SENT`, UDP `ESTABLISHED -> NEW`), while a new
/// incarnation (distinct nonzero `session_id`) cleanly resets state.
#[test]
fn ha_reimport_preserves_monotonic_state_and_resets_new_incarnation_19372() {
    let _publish_guard = take_conntrack_publish_guard();
    clear_conntrack_rows_for_test();

    let coordinator = Coordinator::new();
    coordinator
        .bpf_maps
        .store(Arc::new(crate::afxdp::coordinator::BpfMaps {
            conntrack_v4_fd: Some(OwnedFd {
                fd: CONNTRACK_TEST_MAP_FD,
            }),
            conntrack_v6_fd: Some(OwnedFd {
                fd: CONNTRACK_TEST_MAP_FD,
            }),
            ..Default::default()
        }));

    let base_decision = SessionDecision {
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
    };
    let base_meta = SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 24,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 1,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    };
    let make_entry =
        |key: SessionKey, session_id: u64, handshake: u8, close_class: u8, rev_packets: u64| {
            let protocol = key.protocol;
            SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
                key,
                decision: base_decision,
                metadata: base_meta.clone(),
                source_nat_static: None,
                leak_incarnation: 0,
                origin: SessionOrigin::SyncImport,
                protocol,
                tcp_flags: 0,
                generation: 1,
                session_id,
                tcp_close_class: close_class,
                tcp_handshake_state: handshake,
                rev_packets,
                fwd_packets: 1,
                sibling_last_seen_ns: 0,
                last_served_ns: 0,
                pptp_call_ids: 0,
                persistent_lease_hold: None,
            }
        };

    // 1. TCP ESTABLISHED must not regress to SYN_SENT on same-incarnation re-import.
    let tcp_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: 55001,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    assert_eq!(
        coordinator
            .session_domain
            .upsert_synced_session_mirror(make_entry(
                tcp_key.clone(),
                19372_01,
                crate::session::TcpHandshakeState::Established.to_wire(),
                0,
                1,
            )),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        conntrack_row_for_test(&tcp_key).expect("tcp est").state,
        SESS_STATE_ESTABLISHED
    );
    assert_eq!(
        coordinator
            .session_domain
            .upsert_synced_session_mirror(make_entry(
                tcp_key.clone(),
                19372_01,
                crate::session::TcpHandshakeState::Opening.to_wire(),
                0,
                0,
            )),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        conntrack_row_for_test(&tcp_key)
            .expect("tcp after stale SYN_SENT reimport")
            .state,
        SESS_STATE_ESTABLISHED,
        "same-incarnation re-import must not regress ESTABLISHED -> SYN_SENT"
    );

    // 2. TCP FIN_WAIT and CLOSED must not regress to ESTABLISHED on same-incarnation re-import.
    assert_eq!(
        coordinator
            .session_domain
            .upsert_synced_session_mirror(make_entry(
                tcp_key.clone(),
                19372_01,
                crate::session::TcpHandshakeState::Established.to_wire(),
                crate::session::TcpCloseClass::Closing.to_wire(),
                1,
            )),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        conntrack_row_for_test(&tcp_key)
            .expect("tcp fin_wait")
            .state,
        SESS_STATE_FIN_WAIT
    );
    assert_eq!(
        coordinator
            .session_domain
            .upsert_synced_session_mirror(make_entry(
                tcp_key.clone(),
                19372_01,
                crate::session::TcpHandshakeState::Established.to_wire(),
                0,
                1,
            )),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        conntrack_row_for_test(&tcp_key)
            .expect("tcp after stale open reimport")
            .state,
        SESS_STATE_FIN_WAIT,
        "same-incarnation re-import must not regress FIN_WAIT -> ESTABLISHED"
    );
    assert_eq!(
        coordinator
            .session_domain
            .upsert_synced_session_mirror(make_entry(
                tcp_key.clone(),
                19372_01,
                crate::session::TcpHandshakeState::Established.to_wire(),
                crate::session::TcpCloseClass::Reset.to_wire(),
                1,
            )),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        conntrack_row_for_test(&tcp_key).expect("tcp closed").state,
        SESS_STATE_CLOSED
    );
    assert_eq!(
        coordinator
            .session_domain
            .upsert_synced_session_mirror(make_entry(
                tcp_key.clone(),
                19372_01,
                crate::session::TcpHandshakeState::Established.to_wire(),
                0,
                1,
            )),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        conntrack_row_for_test(&tcp_key)
            .expect("tcp after stale open over CLOSED")
            .state,
        SESS_STATE_CLOSED,
        "same-incarnation re-import must not regress CLOSED -> ESTABLISHED"
    );

    // 3. New incarnation (distinct nonzero session_id) on same tuple cleanly resets to SYN_SENT.
    assert_eq!(
        coordinator
            .session_domain
            .upsert_synced_session_mirror(make_entry(
                tcp_key.clone(),
                19372_02,
                crate::session::TcpHandshakeState::Opening.to_wire(),
                0,
                0,
            )),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        conntrack_row_for_test(&tcp_key)
            .expect("tcp new incarnation")
            .state,
        SESS_STATE_SYN_SENT,
        "new incarnation (new session_id) must cleanly reset mirror state to SYN_SENT"
    );

    // 4. UDP ESTABLISHED must not regress to NEW on same-incarnation re-import,
    // and new incarnation resets back to NEW.
    let udp_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: 55002,
        dst_port: 53,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    assert_eq!(
        coordinator.upsert_synced_session(make_entry(udp_key.clone(), 19372_11, 0, 0, 2)),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        conntrack_row_for_test(&udp_key).expect("udp est").state,
        SESS_STATE_ESTABLISHED
    );
    assert_eq!(
        coordinator.upsert_synced_session(make_entry(udp_key.clone(), 19372_11, 0, 0, 0)),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        conntrack_row_for_test(&udp_key)
            .expect("udp after stale rev=0 reimport")
            .state,
        SESS_STATE_ESTABLISHED,
        "same-incarnation UDP re-import with rev_packets=0 must not regress ESTABLISHED -> NEW"
    );
    assert_eq!(
        coordinator.upsert_synced_session(make_entry(udp_key.clone(), 19372_12, 0, 0, 0)),
        SyncedImportOutcome::Applied
    );
    assert_eq!(
        conntrack_row_for_test(&udp_key)
            .expect("udp new incarnation")
            .state,
        SESS_STATE_NEW,
        "new UDP incarnation must cleanly reset mirror state to NEW"
    );
}
