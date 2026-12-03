// #18530: end-to-end slow-path TCP 3-way handshake conntrack mirror timeout
// regression test.
//
// Commit 592e85eff6 wired `restamp_bpf_conntrack_timeout` only into
// `stage_flow_cache_hit`, which never runs on Packet 3 (the completing ACK of a
// fresh TCP 3-way handshake) because SYN and SYN-ACK are flow-cache-ineligible.
// Packet 3 takes the slow path (`poll_descriptor/mod.rs` ->
// `apply_deferred_owner_hit_with_ack`), which must refresh the forward BPF
// conntrack row's timeout immediately on the one-shot Established transition
// without waiting for `ct_slice`.

use super::test_fixtures::*;
use super::tests_support::*;
use super::*;

const TEST_WAN_MAC_18530: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08];

fn build_tcp_frame_v4_18530(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    tcp_flags: u8,
    dst_mac: [u8; 6],
    vlan_id: u16,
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
    let s = src.octets();
    let d = dst.octets();
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 64, PROTO_TCP, 0x00, 0x00, s[0], s[1],
        s[2], s[3], d[0], d[1], d[2], d[3],
    ]);
    let ip_sum = checksum16(&frame[l3_off..l3_off + 20]);
    frame[l3_off + 10] = (ip_sum >> 8) as u8;
    frame[l3_off + 11] = ip_sum as u8;
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&ack.to_be_bytes());
    frame.extend_from_slice(&[0x50, tcp_flags, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00]);
    frame
}

fn run_one_poll_with_conntrack_18530(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    shared_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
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
    let peer_worker_commands = Vec::new();
    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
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
        peer_worker_commands: &peer_worker_commands,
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
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        -1,
        &worker_ctx,
        &mut telemetry,
    );
    binding.tx_pipeline.pending_tx_prepared.clear();
    binding.scratch.scratch_forwards.clear();
    binding.scratch.scratch_recycle.clear();
    (batch, dbg)
}

/// #18530: end-to-end 3-packet slow-path TCP handshake (`SYN -> SYN-ACK -> ACK`)
/// with zero manual `flow_cache` pre-seeding.
///
/// RED on revert: reverting the slow-path `restamp_bpf_conntrack_timeout` call
/// in `poll_descriptor/mod.rs` leaves the conntrack mirror row's `timeout_secs`
/// stuck at 20s (opening) after Packet 3 ACK completes the handshake on the
/// slow path.
#[test]
fn slow_path_tcp_three_way_handshake_refreshes_conntrack_timeout_18530() {
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();

    let mut forwarding = build_forwarding_state(&nat_snapshot());
    forwarding.publish_epoch = 1;
    let ha_state = txn_ha_state();

    let mut lan_binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    lan_binding.interface = Arc::<str>::from("reth1.0");
    let mut wan_binding = BindingWorker::new_for_mirror_test(1, 0, 11, 0);
    wan_binding.interface = Arc::<str>::from("reth0.80");

    let mut sessions = SessionTable::new();
    let shared_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();

    let opening_secs =
        (crate::session::SessionTimeouts::default().tcp_opening_ns / 1_000_000_000) as u32;
    let established_secs =
        (crate::session::SessionTimeouts::default().tcp_established_ns / 1_000_000_000) as u32;
    assert_eq!(opening_secs, 20, "premise: default TCP opening window is 20s");
    assert_eq!(
        established_secs, 1800,
        "premise: default TCP established window is 1800s"
    );

    let client = Ipv4Addr::new(10, 0, 61, 102);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let client_port = 41853;
    let server_port = 443;
    let client_isn = 1000u32;
    let server_isn = 5000u32;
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

    // Packet 1: SYN (client -> server on LAN). Installs session and publishes
    // the forward BPF conntrack mirror row with the opening timeout (20s).
    let syn = build_tcp_frame_v4_18530(
        client,
        server,
        client_port,
        server_port,
        client_isn,
        0,
        TCP_FLAG_SYN,
        TEST_LAN_MAC,
        0,
    );
    let (syn_batch, syn_dbg) = run_one_poll_with_conntrack_18530(
        &mut lan_binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &syn,
        txn_meta_v4(24, TCP_FLAG_SYN, syn.len() as u16),
        123_000_000_000,
    );
    assert_eq!(syn_dbg.rx, 1, "premise: SYN descriptor arrived");
    assert_eq!(
        syn_batch.session_creates, 2,
        "premise: SYN installed forward + reverse session pair"
    );
    assert_eq!(
        txn_flow_cache_entries(&lan_binding),
        0,
        "premise: SYN is flow-cache-ineligible"
    );
    let (installed, _) = sessions
        .probe_with_origin(&forward)
        .expect("premise: forward session exists after SYN");
    assert_eq!(
        sessions.timeout_secs_for(&forward),
        opening_secs,
        "premise: forward session starts on opening timeout"
    );
    let opening_row = crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
        .expect("premise: SYN published the forward conntrack mirror row");
    assert_eq!(
        opening_row.timeout_secs, opening_secs,
        "premise: conntrack mirror row starts at opening timeout (20s)"
    );

    // Packet 2: SYN-ACK (server -> SNAT IP:port on WAN VLAN 80). Advances the
    // pair to HandshakePending while keeping the 20s opening window.
    let nat_ip = match installed.decision.nat.rewrite_src {
        Some(IpAddr::V4(ip)) => ip,
        other => panic!("premise: nat_snapshot applies IPv4 SNAT, got {other:?}"),
    };
    let nat_port = installed.decision.nat.rewrite_src_port.unwrap_or(client_port);
    let syn_ack_flags = TCP_FLAG_SYN | crate::tcp_flags::TCP_ACK;
    let syn_ack = build_tcp_frame_v4_18530(
        server,
        nat_ip,
        server_port,
        nat_port,
        server_isn,
        client_isn + 1,
        syn_ack_flags,
        TEST_WAN_MAC_18530,
        80,
    );
    let mut syn_ack_meta = txn_meta_v4(11, syn_ack_flags, syn_ack.len() as u16);
    syn_ack_meta.ingress_vlan_id = 80;
    syn_ack_meta.ingress_vlan_present = 1;
    syn_ack_meta.l3_offset = 18;
    syn_ack_meta.l4_offset = 38;
    syn_ack_meta.payload_offset = 58;
    let (syn_ack_batch, syn_ack_dbg) = run_one_poll_with_conntrack_18530(
        &mut wan_binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &syn_ack,
        syn_ack_meta,
        123_010_000_000,
    );
    assert_eq!(syn_ack_dbg.rx, 1, "premise: SYN-ACK descriptor arrived");
    assert_eq!(
        syn_ack_batch.session_hits, 1,
        "premise: SYN-ACK hit the reverse companion"
    );
    assert_eq!(
        sessions.handshake_state_wire_for(&forward),
        crate::session::TcpHandshakeState::HandshakePending.to_wire(),
        "premise: SYN-ACK moved the pair to HandshakePending"
    );
    assert_eq!(
        sessions.timeout_secs_for(&forward),
        opening_secs,
        "premise: HandshakePending keeps the opening timeout until Packet 3 ACK"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
            .expect("conntrack row still exists after SYN-ACK")
            .timeout_secs,
        opening_secs,
        "premise: SYN-ACK must not prematurely promote conntrack mirror timeout"
    );
    assert_eq!(
        txn_flow_cache_entries(&lan_binding),
        0,
        "premise: LAN flow cache is still empty before Packet 3 ACK"
    );

    // Packet 3: completing ACK (client -> server on LAN). Because the flow
    // cache is empty, this MUST take the slow path (`poll_descriptor/mod.rs`
    // -> `apply_deferred_owner_hit_with_ack`) and immediately update the
    // forward conntrack mirror timeout from 20s to 1800s without ct_slice.
    let publishes_before = crate::afxdp::bpf_map::conntrack_publishes().len();
    let ack = build_tcp_frame_v4_18530(
        client,
        server,
        client_port,
        server_port,
        client_isn + 1,
        server_isn + 1,
        crate::tcp_flags::TCP_ACK,
        TEST_LAN_MAC,
        0,
    );
    let (ack_batch, ack_dbg) = run_one_poll_with_conntrack_18530(
        &mut lan_binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &ack,
        txn_meta_v4(24, crate::tcp_flags::TCP_ACK, ack.len() as u16),
        123_020_000_000,
    );
    assert_eq!(ack_dbg.rx, 1, "premise: Packet 3 ACK arrived");
    assert_eq!(
        lan_binding.flow.flow_cache.hits, 0,
        "premise: Packet 3 ACK must take the slow path, not stage_flow_cache_hit"
    );
    assert_eq!(
        ack_batch.session_hits, 1,
        "premise: Packet 3 ACK hit the forward session on the slow path"
    );
    assert_eq!(
        sessions.handshake_state_wire_for(&forward),
        crate::session::TcpHandshakeState::Established.to_wire(),
        "premise: Packet 3 ACK completed the handshake to Established"
    );
    assert_eq!(
        sessions.timeout_secs_for(&forward),
        established_secs,
        "premise: worker session table moved to established timeout (1800s)"
    );

    let refreshed_row = crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
        .expect("forward conntrack mirror row remains present after Packet 3 ACK");
    let mut expected_row = opening_row;
    expected_row.timeout_secs = established_secs;
    assert_eq!(
        refreshed_row, expected_row,
        "#18530: slow-path Packet 3 ACK must refresh only the forward conntrack mirror timeout to 1800s immediately (no ct_slice)"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_publishes().len(),
        publishes_before,
        "#18530: slow-path timeout refresh must use RMW, not republish/clobber live row fields"
    );
}
