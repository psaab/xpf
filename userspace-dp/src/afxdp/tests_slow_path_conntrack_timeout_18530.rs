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
use crate::test_zone_ids::{TEST_LAN_ZONE_ID, TEST_WAN_ZONE_ID};

const TEST_WAN_MAC_18530: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08];

fn build_tcp_payload_frame_v4_18530(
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
    build_tcp_payload_frame_v4_18530(
        src, dst, src_port, dst_port, seq, ack, tcp_flags, dst_mac, vlan_id, 0,
    )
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
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_timeout_restamp_calls_for_test(),
        1,
        "#18530: Packet 3 ACK fires exactly one one-shot conntrack timeout restamp"
    );

    // Packet 4 (steady-state ACK, both cached and slow-path miss after
    // clearing flow_cache) must NOT fire any additional conntrack timeout
    // restamps.
    let ack4 = build_tcp_payload_frame_v4_18530(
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
    let _ = run_one_poll_with_conntrack_18530(
        &mut lan_binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &ack4,
        txn_meta_v4(
            24,
            crate::tcp_flags::TCP_ACK | crate::tcp_flags::TCP_PSH,
            ack4.len() as u16,
        ),
        123_030_000_000,
    );
    lan_binding.flow.flow_cache = FlowCache::new();
    let _ = run_one_poll_with_conntrack_18530(
        &mut lan_binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &ack4,
        txn_meta_v4(
            24,
            crate::tcp_flags::TCP_ACK | crate::tcp_flags::TCP_PSH,
            ack4.len() as u16,
        ),
        123_040_000_000,
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_timeout_restamp_calls_for_test(),
        1,
        "#18530: steady-state Packet 4 (cache-hit and slow-path) must perform zero extra timeout restamps"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
            .expect("row remains present after Packet 4")
            .timeout_secs,
        established_secs
    );
}

/// #18530 (B1): multi-worker `ct_slice` (`refresh_bpf_conntrack_last_seen`)
/// must NOT let an unserved zero-counter `WorkerLocalImport` sibling holding
/// an `Opening (20s)` replica clobber an `Established (1800s)` BPF conntrack
/// row back to `20s` (both IPv4 and IPv6).
///
/// RED on revert: removing the idle-`WorkerLocalImport` guard in
/// `refresh_bpf_conntrack_last_seen` causes the idle sibling's 10s refresh to
/// overwrite `timeout_secs` from `1800` back to `20` on both v4 and v6.
#[test]
fn ct_slice_idle_worker_replica_does_not_clobber_established_timeout_18530() {
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();

    let opening_secs =
        (crate::session::SessionTimeouts::default().tcp_opening_ns / 1_000_000_000) as u32;
    let established_secs =
        (crate::session::SessionTimeouts::default().tcp_established_ns / 1_000_000_000) as u32;
    let closing_secs =
        (crate::session::SessionTimeouts::default().tcp_closing_ns / 1_000_000_000) as u32;
    assert_eq!(opening_secs, 20);
    assert_eq!(established_secs, 1800);

    let v4_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
        src_port: 41860,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let v6_key = SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6("2001:559:8585:ef00::102".parse().unwrap()),
        dst_ip: IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
        src_port: 41861,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let test_fd = crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD;
    let policy = crate::policy::PolicyState::default();
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some(TEST_WAN_MAC_18530),
            tx_vlan_id: 80,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
        },
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let metadata = SessionMetadata {
        forward_wire_alias_origin: false,
        ingress_zone: TEST_LAN_ZONE_ID,
        egress_zone: TEST_WAN_ZONE_ID,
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
    let mut zone_map = FastMap::default();
    zone_map.insert("lan".to_string(), TEST_LAN_ZONE_ID);
    zone_map.insert("wan".to_string(), TEST_WAN_ZONE_ID);

    for (label, key, v4_fd, v6_fd) in [
        ("v4", &v4_key, test_fd, -1),
        ("v6", &v6_key, -1, test_fd),
    ] {
        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
        let rev_key = crate::session::reverse_session_key(key, decision.nat);
        let mut rev_meta = metadata.clone();
        rev_meta.is_reverse = true;

        // Owning worker (Worker 0): SYN install + SYN-ACK + ACK -> Established (1800s).
        let mut owner = SessionTable::new();
        assert!(owner.install_with_protocol_with_origin(
            key.clone(),
            decision,
            metadata.clone(),
            SessionOrigin::ForwardFlow,
            1_000_000_000,
            PROTO_TCP,
            TCP_FLAG_SYN,
        ));
        assert!(owner.install_with_protocol_with_origin(
            rev_key.clone(),
            decision,
            rev_meta,
            SessionOrigin::ReverseFlow,
            1_000_000_000,
            PROTO_TCP,
            TCP_FLAG_SYN,
        ));
        owner.account_packet(key, 60, TCP_FLAG_SYN, 0);
        assert!(owner
            .lookup_with_origin(&rev_key, 1_010_000_000, TCP_FLAG_SYN | crate::tcp_flags::TCP_ACK)
            .is_some());
        owner.account_packet(&rev_key, 60, TCP_FLAG_SYN | crate::tcp_flags::TCP_ACK, 0);
        assert!(owner
            .lookup_with_origin(key, 1_020_000_000, crate::tcp_flags::TCP_ACK)
            .is_some());
        owner.account_packet(key, 60, crate::tcp_flags::TCP_ACK, 0);
        assert_eq!(owner.timeout_secs_for(key), established_secs);

        // Publish row at opening timeout, then restamp to 1800s on completion.
        assert_eq!(
            crate::afxdp::bpf_map::publish_bpf_conntrack_entry(
                v4_fd,
                v6_fd,
                key,
                decision,
                &metadata,
                &zone_map,
                0,
                1,
                owner.session_id_for(key),
                opening_secs,
                SessionOrigin::ForwardFlow,
            ),
            crate::afxdp::bpf_map::ConntrackPublishResult::Written
        );
        assert!(crate::afxdp::bpf_map::restamp_bpf_conntrack_timeout(
            v4_fd,
            v6_fd,
            key,
            established_secs,
        ));
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_row_for_test(key)
                .expect("premise: row exists")
                .timeout_secs,
            established_secs
        );

        // Idle sibling worker (Worker 1): holds the SYN-time Opening (20s)
        // WorkerLocalImport replica with zero counters.
        let mut idle_sibling = SessionTable::new();
        assert!(idle_sibling.upsert_synced_with_origin(
            crate::session::SessionInstall {
                key: key.clone(),
                decision,
                metadata: metadata.clone(),
                origin: SessionOrigin::WorkerLocalImport,
                now_ns: 1_000_000_000,
                protocol: PROTO_TCP,
                tcp_flags: TCP_FLAG_SYN,
                session_id: owner.session_id_for(key),
                tcp_close_class: 0,
                tcp_handshake_state: crate::session::TcpHandshakeState::Opening.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 0,
                rev_packets: 0,
                source_nat_static: None,
            },
            true,
        ));
        assert_eq!(
            idle_sibling.timeout_secs_for(key),
            opening_secs,
            "{label} premise: idle sibling replica holds 20s Opening timeout"
        );

        // At t = 12s (past CT_REFRESH_WINDOW_NS), idle sibling runs ct_slice refresh.
        let _ = crate::afxdp::bpf_map::refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &idle_sibling,
            &policy,
            12_000_000_000,
            0,
            4096,
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_refresh_writes_for_test(),
            0,
            "#18530 B1 ({label}): idle zero-counter WorkerLocalImport sibling must skip BPF refresh"
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_row_for_test(key)
                .expect("row remains present")
                .timeout_secs,
            established_secs,
            "#18530 B1 ({label}): idle WorkerLocalImport sibling must NOT clobber Established 1800s timeout back to 20s"
        );

        // Positive control 1: owning ForwardFlow worker DOES refresh.
        let _ = crate::afxdp::bpf_map::refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &owner,
            &policy,
            12_000_000_000,
            0,
            4096,
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_refresh_writes_for_test(),
            1,
            "control ({label}): authoritative ForwardFlow worker refreshes normally"
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_row_for_test(key)
                .expect("row remains present")
                .timeout_secs,
            established_secs
        );

        // Positive control 2: a SERVED WorkerLocalImport sibling (nonzero
        // counters) that sees a FIN DOES refresh and can shorten timeout to
        // closing_secs.
        idle_sibling.account_packet(key, 60, crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK, 0);
        assert!(idle_sibling
            .lookup_with_origin(
                key,
                13_000_000_000,
                crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK
            )
            .is_some());
        assert_eq!(idle_sibling.timeout_secs_for(key), closing_secs);
        let _ = crate::afxdp::bpf_map::refresh_bpf_conntrack_last_seen(
            v4_fd,
            v6_fd,
            &idle_sibling,
            &policy,
            13_000_000_000,
            0,
            4096,
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_refresh_writes_for_test(),
            2,
            "control ({label}): served WorkerLocalImport sibling refreshes normally"
        );
        assert_eq!(
            crate::afxdp::bpf_map::conntrack_row_for_test(key)
                .expect("row remains present")
                .timeout_secs,
            closing_secs,
            "control ({label}): served closing worker can shorten timeout to closing window"
        );
    }
}

/// #18530 (B2): a reverse-only SNAT `HandshakePending (20s)` entry with no
/// local forward companion hitting the `#16223` companion-progress arm must
/// clear `handshake_pending` on `actual_key` once, NEVER clobber the forward
/// BPF conntrack row from `1800s` back to `20s`, and NEVER loop BPF timeout
/// restamps on subsequent slow-path payload packets.
///
/// RED on revert: reverting the B2 fixes in `lookup.rs` and
/// `poll_descriptor/mod.rs` leaves the reverse SNAT entry stuck at
/// `HandshakePending (20s)`, clobbers `conntrack_row_for_test(&forward)` from
/// `1800` back to `20`, and fires `restamp_bpf_conntrack_timeout` again on
/// Payload Packet 2.
#[test]
fn reverse_only_snat_companion_progress_completes_once_without_clobber_18530() {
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
    assert_eq!(opening_secs, 20);
    assert_eq!(established_secs, 1800);

    let client = Ipv4Addr::new(10, 0, 61, 102);
    let server = Ipv4Addr::new(8, 8, 8, 8);
    let client_port = 41862;
    let server_port = 443;
    let client_isn = 2000u32;
    let server_isn = 7000u32;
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

    // Install SNAT pair via SYN + SYN-ACK -> HandshakePending (20s).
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
    let _ = run_one_poll_with_conntrack_18530(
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
    let (installed, _) = sessions
        .probe_with_origin(&forward)
        .expect("premise: forward SNAT session installed");
    let nat_ip = match installed.decision.nat.rewrite_src {
        Some(IpAddr::V4(ip)) => ip,
        other => panic!("premise: expected IPv4 SNAT, got {other:?}"),
    };
    let nat_port = installed.decision.nat.rewrite_src_port.unwrap_or(client_port);
    let reverse = crate::session::reverse_session_key(&forward, installed.decision.nat);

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
    let _ = run_one_poll_with_conntrack_18530(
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
    assert_eq!(
        sessions.handshake_state_wire_for(&reverse),
        crate::session::TcpHandshakeState::HandshakePending.to_wire(),
        "premise: reverse SNAT entry is HandshakePending"
    );

    // Simulate a separate reverse-only worker (Worker 1): it holds ONLY the
    // reverse SNAT WorkerLocalImport entry in HandshakePending (20s) with no
    // local forward companion, while Worker 0 has already completed the
    // handshake and restamped the forward BPF conntrack row to 1800s.
    let (rev_installed, _) = sessions
        .probe_with_origin(&reverse)
        .expect("premise: reverse SNAT entry exists on Worker 0");
    let mut worker1_sessions = SessionTable::new();
    assert!(
        worker1_sessions.upsert_synced_with_origin(
            crate::session::SessionInstall {
                key: reverse.clone(),
                decision: rev_installed.decision,
                metadata: rev_installed.metadata.clone(),
                origin: SessionOrigin::WorkerLocalImport,
                now_ns: 123_010_000_000,
                protocol: PROTO_TCP,
                tcp_flags: syn_ack_flags,
                session_id: rev_installed.aux.session_id,
                tcp_close_class: 0,
                tcp_handshake_state: crate::session::TcpHandshakeState::HandshakePending.to_wire(),
                persistent_lease_hold: None,
                fwd_packets: 1,
                rev_packets: 1,
                source_nat_static: rev_installed.aux.source_nat_static,
            },
            true,
        ),
        "premise: Worker 1 installed reverse-only SNAT HandshakePending replica"
    );
    assert!(
        worker1_sessions.probe_with_origin(&forward).is_none(),
        "premise: local forward companion is absent on Worker 1"
    );
    assert_eq!(
        worker1_sessions.handshake_state_wire_for(&reverse),
        crate::session::TcpHandshakeState::HandshakePending.to_wire(),
        "premise: Worker 1 reverse SNAT entry starts HandshakePending"
    );
    assert_eq!(
        worker1_sessions.timeout_secs_for(&reverse),
        opening_secs,
        "premise: Worker 1 reverse SNAT entry starts on 20s opening timeout"
    );
    assert!(crate::afxdp::bpf_map::restamp_bpf_conntrack_timeout(
        crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD,
        -1,
        &forward,
        established_secs,
    ));
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
            .expect("premise: forward BPF row exists")
            .timeout_secs,
        established_secs,
        "premise: forward BPF conntrack row is already Established (1800s)"
    );
    let calls_before = crate::afxdp::bpf_map::conntrack_timeout_restamp_calls_for_test();

    // Reverse slow-path payload packet 1 (100B TCP PSH|ACK) hits the #16223
    // companion-progress arm on Worker 1's reverse-only SNAT entry.
    let data_flags = crate::tcp_flags::TCP_ACK | crate::tcp_flags::TCP_PSH;
    let rev_payload1 = build_tcp_payload_frame_v4_18530(
        server,
        nat_ip,
        server_port,
        nat_port,
        server_isn + 1,
        client_isn + 1,
        data_flags,
        TEST_WAN_MAC_18530,
        80,
        100,
    );
    let mut rev_meta = txn_meta_v4(11, data_flags, rev_payload1.len() as u16);
    rev_meta.ingress_vlan_id = 80;
    rev_meta.ingress_vlan_present = 1;
    rev_meta.l3_offset = 18;
    rev_meta.l4_offset = 38;
    rev_meta.payload_offset = 58;
    wan_binding.flow.flow_cache = FlowCache::new();
    let (b1, d1) = run_one_poll_with_conntrack_18530(
        &mut wan_binding,
        &mut worker1_sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &rev_payload1,
        rev_meta,
        123_020_000_000,
    );
    assert_eq!(d1.rx, 1, "premise: reverse payload packet 1 arrived");
    assert_eq!(b1.session_hits, 1, "premise: hit reverse SNAT entry");
    assert_eq!(
        worker1_sessions.handshake_state_wire_for(&reverse),
        crate::session::TcpHandshakeState::Established.to_wire(),
        "#18530 B2: reverse-only SNAT entry must transition out of HandshakePending to Established"
    );
    assert_eq!(
        worker1_sessions.timeout_secs_for(&reverse),
        established_secs,
        "#18530 B2: reverse-only SNAT entry must advance to 1800s established timeout"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
            .expect("forward BPF row remains present")
            .timeout_secs,
        established_secs,
        "#18530 B2: reverse-only SNAT #16223 hit must NEVER clobber forward BPF timeout from 1800s back to 20s"
    );
    let calls_after_pkt1 = crate::afxdp::bpf_map::conntrack_timeout_restamp_calls_for_test();
    assert_eq!(
        calls_after_pkt1,
        calls_before + 1,
        "#18530 B2: one-shot Established transition fires at most one restamp call"
    );

    // Reverse slow-path payload packet 2 (flow_cache cleared again to force
    // slow path): must perform ZERO extra restamp calls and keep timeout=1800.
    let rev_payload2 = build_tcp_payload_frame_v4_18530(
        server,
        nat_ip,
        server_port,
        nat_port,
        server_isn + 101,
        client_isn + 1,
        data_flags,
        TEST_WAN_MAC_18530,
        80,
        100,
    );
    wan_binding.flow.flow_cache = FlowCache::new();
    let (b2, d2) = run_one_poll_with_conntrack_18530(
        &mut wan_binding,
        &mut worker1_sessions,
        &forwarding,
        &ha_state,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &rev_payload2,
        rev_meta,
        123_030_000_000,
    );
    assert_eq!(d2.rx, 1, "premise: reverse payload packet 2 arrived");
    assert_eq!(b2.session_hits, 1, "premise: hit reverse SNAT entry on packet 2");
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_timeout_restamp_calls_for_test(),
        calls_after_pkt1,
        "#18530 B2: subsequent slow-path reverse payload packets must NOT loop BPF timeout restamps"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&forward)
            .expect("forward BPF row remains present")
            .timeout_secs,
        established_secs
    );
}
