// #19226: Session-hit slow path must not apply the Owner replay (TCP close
// stamp, handshake completion, companion propagation, HA Update, shared close
// class publication, BPF conntrack timeout restamp) or TCP sequence note
// before per-packet drop gates (interface input filter, TTL expiry, egress
// output filter) admit the packet.

use super::test_fixtures::*;
use super::tests_support::*;
use super::*;
use crate::session::{HandshakeRelay, SessionDeltaKind, TcpCloseClass, TcpHandshakeState};
use crate::{
    FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceAddressSnapshot, NeighborSnapshot,
};
use std::collections::VecDeque;

const TCP_RST_TIMEOUT_NS_19226: u64 = 2_000_000_000;

const LAN_IFINDEX_19226: i32 = 24;
const WAN_PARENT_IFINDEX_19226: i32 = 11;
const WAN_LOGICAL_IFINDEX_19226: i32 = 12;
const WAN_VLAN_19226: u16 = 80;
const WAN_MAC_19226: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08];
const CLIENT_IP_19226: Ipv4Addr = Ipv4Addr::new(10, 0, 61, 102);
const SERVER_IP_19226: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const CLIENT_PORT_19226: u16 = 49226;
const SERVER_PORT_19226: u16 = 443;
const CLIENT_ISN_19226: u32 = 10_000;
const SERVER_ISN_19226: u32 = 50_000;

fn build_tcp_frame_v4_19226(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    tcp_flags: u8,
    dst_mac: [u8; 6],
    vlan_id: u16,
    ttl: u8,
    dscp: u8,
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
    let total_len: u16 = 40;
    let total_len_be = total_len.to_be_bytes();
    let s = src.octets();
    let d = dst.octets();
    frame.extend_from_slice(&[
        0x45,
        dscp << 2,
        total_len_be[0],
        total_len_be[1],
        0x00,
        0x01,
        0x00,
        0x00,
        ttl,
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
    frame
}

fn meta_v4_19226(
    ingress_ifindex: u32,
    vlan_id: u16,
    tcp_flags: u8,
    dscp: u8,
    frame_len: usize,
) -> UserspaceDpMeta {
    let mut meta = txn_meta_v4(ingress_ifindex, tcp_flags, frame_len as u16);
    meta.ingress_vlan_id = vlan_id;
    meta.dscp = dscp;
    if vlan_id != 0 {
        meta.ingress_vlan_present = 1;
        meta.l3_offset = 18;
        meta.l4_offset = 38;
        meta.payload_offset = 58;
    }
    meta
}

struct PollRun19226 {
    batch: BatchCounters,
    dbg: DebugPollCounters,
    recycled_addrs: Vec<u64>,
    forwards_len: usize,
    rst_teardowns_len: usize,
    deltas: Vec<crate::session::SessionDelta>,
    relays: Vec<HandshakeRelay>,
    peer_cmds: Vec<WorkerCommand>,
}

struct Harness19226 {
    forwarding: ForwardingState,
    ha_state: BTreeMap<i32, HAGroupRuntime>,
    lan_binding: BindingWorker,
    wan_binding: BindingWorker,
    sessions: SessionTable,
    shared_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: SharedSessionOwnerRgIndexes,
    peer_queue: Arc<Mutex<VecDeque<WorkerCommand>>>,
    forward_key: SessionKey,
    reverse_key: SessionKey,
    nat_ip: Ipv4Addr,
    nat_port: u16,
}

impl Harness19226 {
    fn new(snapshot: ConfigSnapshot) -> Self {
        let mut forwarding = build_forwarding_state(&snapshot);
        forwarding.publish_epoch = 1;
        let ha_state = txn_ha_state();

        let mut lan_binding = BindingWorker::new_for_mirror_test(0, 0, LAN_IFINDEX_19226, 0);
        lan_binding.interface = Arc::<str>::from("reth1.0");
        let mut wan_binding = BindingWorker::new_for_mirror_test(1, 0, WAN_PARENT_IFINDEX_19226, 0);
        wan_binding.interface = Arc::<str>::from("reth0.80");

        let sessions = SessionTable::new();
        let forward_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(CLIENT_IP_19226),
            dst_ip: IpAddr::V4(SERVER_IP_19226),
            src_port: CLIENT_PORT_19226,
            dst_port: SERVER_PORT_19226,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        Self {
            forwarding,
            ha_state,
            lan_binding,
            wan_binding,
            sessions,
            shared_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_nat_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_owner_rg_indexes: SharedSessionOwnerRgIndexes::default(),
            peer_queue: Arc::new(Mutex::new(VecDeque::new())),
            forward_key: forward_key.clone(),
            reverse_key: forward_key,
            nat_ip: CLIENT_IP_19226,
            nat_port: CLIENT_PORT_19226,
        }
    }

    fn set_forwarding(&mut self, snapshot: ConfigSnapshot) {
        let mut forwarding = build_forwarding_state(&snapshot);
        forwarding.publish_epoch = 1;
        self.forwarding = forwarding;
    }

    fn drive_descriptor(
        &mut self,
        on_wan: bool,
        frame: &[u8],
        meta: UserspaceDpMeta,
        now_ns: u64,
        conntrack_v4_fd: c_int,
    ) -> PollRun19226 {
        let binding = if on_wan {
            &mut self.wan_binding
        } else {
            &mut self.lan_binding
        };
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
        let peer_worker_commands = vec![Arc::clone(&self.peer_queue)];
        let worker_ctx = WorkerContext {
            pptp_control: &pptp_control,
            ident: &ident,
            binding_lookup: &binding_lookup,
            mirror_targets: &mirror_targets,
            forwarding: &self.forwarding,
            ha_state: &self.ha_state,
            forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
            dynamic_neighbors: &dynamic_neighbors,
            neighbor_resolver: None,
            shared_sessions: &self.shared_sessions,
            shared_nat_sessions: &self.shared_nat_sessions,
            shared_forward_wire_sessions: &self.shared_forward_wire_sessions,
            shared_owner_rg_indexes: &self.shared_owner_rg_indexes,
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
            &mut self.sessions,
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
            conntrack_v4_fd,
            -1,
            &worker_ctx,
            &mut telemetry,
        );
        let recycled_addrs = binding.scratch.scratch_recycle.clone();
        let forwards_len = binding.scratch.scratch_forwards.len();
        let rst_teardowns_len = binding.scratch.scratch_rst_teardowns.len();
        binding.tx_pipeline.pending_tx_prepared.clear();
        binding.scratch.scratch_forwards.clear();
        binding.scratch.scratch_recycle.clear();
        binding.scratch.scratch_rst_teardowns.clear();
        let deltas = self.sessions.drain_deltas(64);
        let mut relays = Vec::new();
        self.sessions.drain_handshake_relays_into(&mut relays);
        let peer_cmds = self
            .peer_queue
            .lock()
            .expect("peer queue")
            .drain(..)
            .collect();
        PollRun19226 {
            batch,
            dbg,
            recycled_addrs,
            forwards_len,
            rst_teardowns_len,
            deltas,
            relays,
            peer_cmds,
        }
    }

    /// Drive SYN on LAN, installing the opening pair and recording SNAT IP/port
    /// and canonical reverse key.
    fn send_syn(&mut self, now_ns: u64, conntrack_v4_fd: c_int) -> PollRun19226 {
        let syn = build_tcp_frame_v4_19226(
            CLIENT_IP_19226,
            SERVER_IP_19226,
            CLIENT_PORT_19226,
            SERVER_PORT_19226,
            CLIENT_ISN_19226,
            0,
            TCP_FLAG_SYN,
            TEST_LAN_MAC,
            0,
            64,
            0,
        );
        let meta = meta_v4_19226(LAN_IFINDEX_19226 as u32, 0, TCP_FLAG_SYN, 0, syn.len());
        let run = self.drive_descriptor(false, &syn, meta, now_ns, conntrack_v4_fd);
        assert_eq!(run.batch.session_creates, 2, "premise: SYN installs pair");
        let (installed, _) = self
            .sessions
            .probe_with_origin(&self.forward_key)
            .expect("premise: forward session installed");
        self.nat_ip = match installed.decision.nat.rewrite_src {
            Some(IpAddr::V4(ip)) => ip,
            other => panic!("premise: nat_snapshot applies IPv4 SNAT, got {other:?}"),
        };
        self.nat_port = installed
            .decision
            .nat
            .rewrite_src_port
            .unwrap_or(CLIENT_PORT_19226);
        self.reverse_key =
            crate::session::reverse_session_key(&self.forward_key, installed.decision.nat);
        run
    }

    fn send_syn_ack(&mut self, now_ns: u64, dscp: u8, conntrack_v4_fd: c_int) -> PollRun19226 {
        let flags = TCP_FLAG_SYN | crate::tcp_flags::TCP_ACK;
        let frame = build_tcp_frame_v4_19226(
            SERVER_IP_19226,
            self.nat_ip,
            SERVER_PORT_19226,
            self.nat_port,
            SERVER_ISN_19226,
            CLIENT_ISN_19226 + 1,
            flags,
            WAN_MAC_19226,
            WAN_VLAN_19226,
            64,
            dscp,
        );
        let meta = meta_v4_19226(
            WAN_PARENT_IFINDEX_19226 as u32,
            WAN_VLAN_19226,
            flags,
            dscp,
            frame.len(),
        );
        self.drive_descriptor(true, &frame, meta, now_ns, conntrack_v4_fd)
    }

    fn send_client_segment(
        &mut self,
        now_ns: u64,
        tcp_flags: u8,
        ttl: u8,
        dscp: u8,
        conntrack_v4_fd: c_int,
    ) -> PollRun19226 {
        let frame = build_tcp_frame_v4_19226(
            CLIENT_IP_19226,
            SERVER_IP_19226,
            CLIENT_PORT_19226,
            SERVER_PORT_19226,
            CLIENT_ISN_19226 + 1,
            SERVER_ISN_19226 + 1,
            tcp_flags,
            TEST_LAN_MAC,
            0,
            ttl,
            dscp,
        );
        let meta = meta_v4_19226(LAN_IFINDEX_19226 as u32, 0, tcp_flags, dscp, frame.len());
        self.drive_descriptor(false, &frame, meta, now_ns, conntrack_v4_fd)
    }

    fn establish_tcp_session(&mut self, base_ns: u64) {
        self.send_syn(base_ns, -1);
        let syn_ack = self.send_syn_ack(base_ns + 10_000_000, 0, -1);
        assert_eq!(syn_ack.dbg.tx, 1, "premise: SYN-ACK forwarded");
        let ack =
            self.send_client_segment(base_ns + 20_000_000, crate::tcp_flags::TCP_ACK, 64, 0, -1);
        assert_eq!(ack.dbg.tx, 1, "premise: completing ACK forwarded");
        assert_eq!(
            self.sessions.handshake_state_wire_for(&self.forward_key),
            TcpHandshakeState::Established.to_wire(),
            "premise: forward half is Established"
        );
        assert_eq!(
            self.sessions.handshake_state_wire_for(&self.reverse_key),
            TcpHandshakeState::Established.to_wire(),
            "premise: reverse half is Established"
        );
        // Clear flow caches so the test packet is guaranteed to traverse the
        // session-hit slow path (RST/FIN are also flow-cache-ineligible).
        self.lan_binding.flow.flow_cache.invalidate_all();
        self.wan_binding.flow.flow_cache.invalidate_all();
        // Verify shared copies exist and start open (tcp_close_class == 0).
        let (fwd_cls, rev_cls) = self.shared_close_classes();
        assert_eq!(
            (fwd_cls, rev_cls),
            (Some(0), Some(0)),
            "premise: both canonical shared copies exist and start open"
        );
        assert_eq!(
            self.sessions.tcp_closing_seq_verdict(
                &self.forward_key,
                CLIENT_ISN_19226 + 1,
                crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
            ),
            crate::session::SeqVerdict::Valid,
            "premise: RST at CLIENT_ISN+1 is in-sequence and passes the seq gate"
        );
    }

    fn shared_close_classes(&self) -> (Option<u8>, Option<u8>) {
        let shared = crate::afxdp::shared_ops::lock_shared_recover(&self.shared_sessions);
        (
            shared.get(&self.forward_key).map(|e| e.tcp_close_class),
            shared.get(&self.reverse_key).map(|e| e.tcp_close_class),
        )
    }
}

fn base_snapshot_19226() -> ConfigSnapshot {
    let mut snapshot = nat_snapshot();
    // Ensure the LAN client has a resolved neighbor so WAN->LAN replies
    // (SYN-ACK) take the ForwardCandidate path and forward cleanly.
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "ge-0-0-1".to_string(),
        ifindex: LAN_IFINDEX_19226,
        family: "inet".to_string(),
        ip: CLIENT_IP_19226.to_string(),
        mac: "ba:86:e9:f6:4b:d5".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,
        ..Default::default()
    });
    snapshot
}

fn snapshot_with_lan_input_filter(terms: Vec<FirewallTermSnapshot>) -> ConfigSnapshot {
    let mut snapshot = base_snapshot_19226();
    snapshot.filters.push(FirewallFilterSnapshot {
        name: "lan-in-19226".into(),
        family: "inet".into(),
        terms,
        ..Default::default()
    });
    for iface in &mut snapshot.interfaces {
        if iface.ifindex == LAN_IFINDEX_19226 {
            iface.filter_input_v4 = "lan-in-19226".into();
        }
    }
    snapshot
}

fn snapshot_with_wan_input_filter(terms: Vec<FirewallTermSnapshot>) -> ConfigSnapshot {
    let mut snapshot = base_snapshot_19226();
    snapshot.filters.push(FirewallFilterSnapshot {
        name: "wan-in-19226".into(),
        family: "inet".into(),
        terms,
        ..Default::default()
    });
    for iface in &mut snapshot.interfaces {
        if iface.ifindex == WAN_LOGICAL_IFINDEX_19226 {
            iface.filter_input_v4 = "wan-in-19226".into();
        }
    }
    snapshot
}

fn snapshot_with_wan_output_filter(terms: Vec<FirewallTermSnapshot>) -> ConfigSnapshot {
    let mut snapshot = base_snapshot_19226();
    snapshot.filters.push(FirewallFilterSnapshot {
        name: "wan-out-19226".into(),
        family: "inet".into(),
        terms,
        ..Default::default()
    });
    for iface in &mut snapshot.interfaces {
        if iface.ifindex == WAN_LOGICAL_IFINDEX_19226 {
            iface.filter_output_v4 = "wan-out-19226".into();
        }
    }
    snapshot
}

fn tcp_flags_term(name: &str, flags: u8, action: &str) -> FirewallTermSnapshot {
    FirewallTermSnapshot {
        name: name.into(),
        protocols: vec!["tcp".into()],
        tcp_flags: Some(flags),
        action: action.into(),
        ..Default::default()
    }
}

fn dscp_term(name: &str, dscp: u8, action: &str) -> FirewallTermSnapshot {
    FirewallTermSnapshot {
        name: name.into(),
        protocols: vec!["tcp".into()],
        dscp_values: vec![dscp],
        action: action.into(),
        ..Default::default()
    }
}

fn accept_all_term() -> FirewallTermSnapshot {
    FirewallTermSnapshot {
        name: "accept-rest".into(),
        action: "accept".into(),
        ..Default::default()
    }
}

/// #19226: an in-sequence RST dropped by a per-packet interface input filter
/// (`from tcp-flags rst; then discard`) must leave both session halves open
/// (`closing == false`, `reset == false`, established timeout unchanged,
/// `last_seen_ns` unchanged), emit no HA Update or close relay, and leave
/// shared close classes open.
#[test]
fn input_filter_discard_rst_leaves_established_session_open_19226() {
    let base_ns = 123_000_000_000u64;
    let mut fx = Harness19226::new(base_snapshot_19226());
    fx.establish_tcp_session(base_ns);

    fx.set_forwarding(snapshot_with_lan_input_filter(vec![
        tcp_flags_term("drop-rst", crate::tcp_flags::TCP_RST, "discard"),
        accept_all_term(),
    ]));
    assert!(
        crate::filter::interface_input_filter(
            &fx.forwarding.filter_state,
            LAN_IFINDEX_19226,
            false
        )
        .expect("premise: LAN input filter installed")
        .varies_per_packet_within_flow(),
        "premise: tcp-flags filter is per-packet"
    );

    let fwd_before = fx.sessions.close_state_for_test(&fx.forward_key);
    let rev_before = fx.sessions.close_state_for_test(&fx.reverse_key);
    let fwd_seen_before = fx.sessions.last_seen_ns(&fx.forward_key);
    let rev_seen_before = fx.sessions.last_seen_ns(&fx.reverse_key);

    let rst_run = fx.send_client_segment(
        base_ns + 5_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        64,
        0,
        -1,
    );

    assert_eq!(
        rst_run.dbg.session_hit, 1,
        "RST must take session-hit slow path"
    );
    assert_eq!(rst_run.dbg.tx, 0, "filter-discarded RST must not transmit");
    assert_eq!(rst_run.forwards_len, 0, "no forward request enqueued");
    assert_eq!(
        rst_run.recycled_addrs,
        vec![128],
        "discarded RST frame must be recycled"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.forward_key),
        fwd_before,
        "#19226: filter-discarded RST must leave forward closing/reset/expires_after_ns unchanged"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.reverse_key),
        rev_before,
        "#19226: filter-discarded RST must leave reverse closing/reset/expires_after_ns unchanged"
    );
    let (closing, reset, fin_own, fin_peer, expires_ns) = fwd_before.expect("forward present");
    assert!(!closing && !reset && !fin_own && !fin_peer);
    assert_eq!(expires_ns, 1800 * 1_000_000_000);
    assert_eq!(
        fx.sessions.last_seen_ns(&fx.forward_key),
        fwd_seen_before,
        "#19226: filter-discarded RST must not refresh forward last_seen_ns"
    );
    assert_eq!(
        fx.sessions.last_seen_ns(&fx.reverse_key),
        rev_seen_before,
        "#19226: filter-discarded RST must not refresh reverse last_seen_ns"
    );
    assert!(
        rst_run
            .deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update),
        "#19226: filter-discarded RST must emit no HA Update, got {:?}",
        rst_run.deltas
    );
    assert!(
        rst_run.relays.is_empty(),
        "#19226: filter-discarded RST must emit no close relay, got {:?}",
        rst_run.relays
    );
    assert_eq!(
        fx.shared_close_classes(),
        (Some(0), Some(0)),
        "#19226: filter-discarded RST must leave shared close classes open"
    );
}

/// #19226: an in-sequence FIN dropped by a per-packet interface input filter
/// (`from tcp-flags fin; then discard`) must leave both session halves open
/// with unchanged timeout, no HA Update, and open shared close classes.
#[test]
fn input_filter_discard_fin_leaves_established_session_open_19226() {
    let base_ns = 123_000_000_000u64;
    let mut fx = Harness19226::new(base_snapshot_19226());
    fx.establish_tcp_session(base_ns);

    fx.set_forwarding(snapshot_with_lan_input_filter(vec![
        tcp_flags_term("drop-fin", crate::tcp_flags::TCP_FIN, "discard"),
        accept_all_term(),
    ]));

    let fwd_before = fx.sessions.close_state_for_test(&fx.forward_key);
    let rev_before = fx.sessions.close_state_for_test(&fx.reverse_key);
    let fwd_seen_before = fx.sessions.last_seen_ns(&fx.forward_key);

    let fin_run = fx.send_client_segment(
        base_ns + 5_000_000_000,
        crate::tcp_flags::TCP_FIN | crate::tcp_flags::TCP_ACK,
        64,
        0,
        -1,
    );

    assert_eq!(
        fin_run.dbg.session_hit, 1,
        "FIN must take session-hit slow path"
    );
    assert_eq!(fin_run.dbg.tx, 0, "filter-discarded FIN must not transmit");
    assert_eq!(fin_run.recycled_addrs, vec![128], "discarded FIN recycled");
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.forward_key),
        fwd_before,
        "#19226: filter-discarded FIN must leave forward open with established timeout"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.reverse_key),
        rev_before,
        "#19226: filter-discarded FIN must leave reverse open with established timeout"
    );
    assert_eq!(
        fx.sessions.last_seen_ns(&fx.forward_key),
        fwd_seen_before,
        "#19226: filter-discarded FIN must not refresh last_seen_ns"
    );
    assert!(
        fin_run
            .deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update),
        "#19226: filter-discarded FIN must emit no HA Update"
    );
    assert!(
        fin_run.relays.is_empty(),
        "#19226: filter-discarded FIN must emit no close relay"
    );
    assert_eq!(
        fx.shared_close_classes(),
        (Some(0), Some(0)),
        "#19226: filter-discarded FIN must leave shared close classes open"
    );
}

/// #19226 positive control: when the per-packet interface input filter permits
/// the exact same in-sequence RST, `replay_owner_hit` runs after admission —
/// stamping `closing`/`reset` and the 2s RST timeout on both halves, emitting
/// the HA Update, and raising shared close classes to `Reset`.
#[test]
fn input_filter_permit_rst_replays_session_owner_close_positive_control_19226() {
    let base_ns = 123_000_000_000u64;
    let mut fx = Harness19226::new(base_snapshot_19226());
    fx.establish_tcp_session(base_ns);

    fx.set_forwarding(snapshot_with_lan_input_filter(vec![
        tcp_flags_term("permit-rst", crate::tcp_flags::TCP_RST, "accept"),
        accept_all_term(),
    ]));

    let rst_run = fx.send_client_segment(
        base_ns + 5_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        64,
        0,
        -1,
    );

    assert_eq!(rst_run.dbg.session_hit, 1, "permitted RST hits session");
    assert_eq!(rst_run.dbg.tx, 1, "permitted RST forwards");
    assert_eq!(rst_run.forwards_len, 1, "permitted RST enqueues forward");
    let (f_closing, f_reset, _, _, f_exp) = fx
        .sessions
        .close_state_for_test(&fx.forward_key)
        .expect("forward present");
    let (r_closing, r_reset, _, _, r_exp) = fx
        .sessions
        .close_state_for_test(&fx.reverse_key)
        .expect("reverse present");
    assert!(f_closing && f_reset, "permitted RST stamps forward reset");
    assert!(
        r_closing && r_reset,
        "permitted RST propagates reset to reverse"
    );
    assert_eq!(
        f_exp, TCP_RST_TIMEOUT_NS_19226,
        "permitted RST arms forward 2s RST window"
    );
    assert_eq!(
        r_exp, TCP_RST_TIMEOUT_NS_19226,
        "permitted RST arms reverse 2s RST window"
    );
    assert!(
        rst_run.deltas.iter().any(|d| {
            d.kind == SessionDeltaKind::Update
                && d.tcp_close_class == TcpCloseClass::Reset.to_wire()
        }),
        "permitted RST must emit HA Update with Reset class, got {:?}",
        rst_run.deltas
    );
    assert_eq!(
        fx.shared_close_classes(),
        (
            Some(TcpCloseClass::Reset.to_wire()),
            Some(TcpCloseClass::Reset.to_wire()),
        ),
        "permitted RST must publish Reset close class to shared maps"
    );
}

/// #19226: a SYN-ACK or completing ACK dropped by a per-packet input filter
/// must neither advance handshake state (`Opening` -> `HandshakePending` ->
/// `Established`), emit an HA Update, nor restamp the BPF conntrack mirror
/// timeout; once a matching segment is permitted, completion proceeds normally.
#[test]
fn input_filter_discard_handshake_completion_and_synack_keeps_session_unpromoted_19226() {
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();

    let base_ns = 123_000_000_000u64;
    let ct_fd = crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD;
    let mut fx = Harness19226::new(base_snapshot_19226());
    fx.send_syn(base_ns, ct_fd);

    assert_eq!(
        fx.sessions.handshake_state_wire_for(&fx.forward_key),
        TcpHandshakeState::Opening.to_wire(),
        "premise: forward starts Opening"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&fx.forward_key)
            .expect("premise: SYN published conntrack row")
            .timeout_secs,
        20,
        "premise: conntrack starts at 20s opening timeout"
    );

    // Part A: WAN per-packet input filter discards SYN-ACK carrying DSCP 46.
    fx.set_forwarding(snapshot_with_wan_input_filter(vec![
        dscp_term("drop-dscp-46", 46, "discard"),
        accept_all_term(),
    ]));
    let dropped_syn_ack = fx.send_syn_ack(base_ns + 10_000_000, 46, ct_fd);
    assert_eq!(dropped_syn_ack.dbg.session_hit, 1, "SYN-ACK hits reverse");
    assert_eq!(dropped_syn_ack.dbg.tx, 0, "discarded SYN-ACK does not TX");
    assert_eq!(
        fx.sessions.handshake_state_wire_for(&fx.forward_key),
        TcpHandshakeState::Opening.to_wire(),
        "#19226: filter-discarded SYN-ACK must not promote forward to HandshakePending"
    );
    assert_eq!(
        fx.sessions.handshake_state_wire_for(&fx.reverse_key),
        TcpHandshakeState::Opening.to_wire(),
        "#19226: filter-discarded SYN-ACK must not promote reverse to HandshakePending"
    );
    assert!(
        dropped_syn_ack
            .deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update),
        "#19226: filter-discarded SYN-ACK must emit no HA Update"
    );
    assert!(
        dropped_syn_ack.relays.is_empty(),
        "#19226: filter-discarded SYN-ACK must emit no promotion relay"
    );

    // Permit clean SYN-ACK (DSCP 0) -> advances pair to HandshakePending (20s).
    let permitted_syn_ack = fx.send_syn_ack(base_ns + 20_000_000, 0, ct_fd);
    assert_eq!(permitted_syn_ack.dbg.tx, 1, "permitted SYN-ACK forwards");
    assert_eq!(
        fx.sessions.handshake_state_wire_for(&fx.forward_key),
        TcpHandshakeState::HandshakePending.to_wire(),
        "premise: permitted SYN-ACK moves pair to HandshakePending"
    );

    // Part B: LAN per-packet input filter discards completing ACK with DSCP 46.
    fx.set_forwarding(snapshot_with_lan_input_filter(vec![
        dscp_term("drop-ack-dscp-46", 46, "discard"),
        accept_all_term(),
    ]));
    fx.lan_binding.flow.flow_cache.invalidate_all();
    let dropped_ack = fx.send_client_segment(
        base_ns + 30_000_000,
        crate::tcp_flags::TCP_ACK,
        64,
        46,
        ct_fd,
    );
    assert_eq!(
        dropped_ack.dbg.session_hit, 1,
        "completing ACK hits forward"
    );
    assert_eq!(
        dropped_ack.dbg.tx, 0,
        "discarded completing ACK does not TX"
    );
    assert_eq!(
        fx.sessions.handshake_state_wire_for(&fx.forward_key),
        TcpHandshakeState::HandshakePending.to_wire(),
        "#19226: filter-discarded completing ACK must not complete handshake"
    );
    assert_eq!(
        fx.sessions.timeout_secs_for(&fx.forward_key),
        20,
        "#19226: filter-discarded completing ACK must keep 20s opening timeout"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&fx.forward_key)
            .expect("conntrack row present")
            .timeout_secs,
        20,
        "#19226: filter-discarded completing ACK must not restamp conntrack timeout to 1800s"
    );
    assert!(
        dropped_ack
            .deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update),
        "#19226: filter-discarded completing ACK must emit no HA Update"
    );

    // Part C (positive control): permitted completing ACK (DSCP 0) completes
    // the handshake, emits HA Update, and restamps BPF conntrack to 1800s.
    let permitted_ack = fx.send_client_segment(
        base_ns + 40_000_000,
        crate::tcp_flags::TCP_ACK,
        64,
        0,
        ct_fd,
    );
    assert_eq!(permitted_ack.dbg.tx, 1, "permitted completing ACK forwards");
    assert_eq!(
        fx.sessions.handshake_state_wire_for(&fx.forward_key),
        TcpHandshakeState::Established.to_wire(),
        "control: permitted completing ACK completes handshake to Established"
    );
    assert_eq!(
        fx.sessions.timeout_secs_for(&fx.forward_key),
        1800,
        "control: permitted completing ACK moves session to 1800s timeout"
    );
    assert_eq!(
        crate::afxdp::bpf_map::conntrack_row_for_test(&fx.forward_key)
            .expect("conntrack row present")
            .timeout_secs,
        1800,
        "control: permitted completing ACK restamps BPF conntrack to 1800s"
    );
    assert!(
        permitted_ack
            .deltas
            .iter()
            .any(|d| d.kind == SessionDeltaKind::Update),
        "control: permitted completing ACK emits HA Update"
    );
}

/// #19226 (subsequent drop gate audit — TTL expiry): a TTL=1 in-sequence RST
/// that expires at the firewall (triggering ICMP Time Exceeded rather than
/// forwarding) must not close the session, emit HA Update, or restamp shared
/// close classes.
#[test]
fn ttl_expired_in_sequence_rst_leaves_established_session_open_19226() {
    let base_ns = 123_000_000_000u64;
    let mut fx = Harness19226::new(base_snapshot_19226());
    fx.establish_tcp_session(base_ns);

    let fwd_before = fx.sessions.close_state_for_test(&fx.forward_key);
    let rev_before = fx.sessions.close_state_for_test(&fx.reverse_key);
    let fwd_seen_before = fx.sessions.last_seen_ns(&fx.forward_key);

    let ttl1_rst = fx.send_client_segment(
        base_ns + 5_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        1,
        0,
        -1,
    );

    assert_eq!(
        ttl1_rst.dbg.session_hit, 1,
        "TTL=1 RST hits established session"
    );
    assert_eq!(ttl1_rst.dbg.tx, 0, "TTL=1 RST must not forward");
    assert_eq!(
        ttl1_rst.forwards_len, 1,
        "TTL=1 RST queues local ICMP Time Exceeded response"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.forward_key),
        fwd_before,
        "#19226: TTL-expired RST must leave forward open"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.reverse_key),
        rev_before,
        "#19226: TTL-expired RST must leave reverse open"
    );
    assert_eq!(
        fx.sessions.last_seen_ns(&fx.forward_key),
        fwd_seen_before,
        "#19226: TTL-expired RST must not refresh last_seen_ns"
    );
    assert!(
        ttl1_rst
            .deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update),
        "#19226: TTL-expired RST must emit no HA Update"
    );
    assert_eq!(
        fx.shared_close_classes(),
        (Some(0), Some(0)),
        "#19226: TTL-expired RST must leave shared close classes open"
    );
}

/// #19226 (subsequent drop gate audit — egress output filter): an in-sequence
/// RST discarded by an egress interface output filter (`from tcp-flags rst;
/// then discard`) must not close the session, emit HA Update, or restamp
/// shared close classes.
#[test]
fn output_filter_discard_rst_leaves_established_session_open_19226() {
    let base_ns = 123_000_000_000u64;
    let mut fx = Harness19226::new(base_snapshot_19226());
    fx.establish_tcp_session(base_ns);

    fx.set_forwarding(snapshot_with_wan_output_filter(vec![
        tcp_flags_term("egress-drop-rst", crate::tcp_flags::TCP_RST, "discard"),
        accept_all_term(),
    ]));

    let fwd_before = fx.sessions.close_state_for_test(&fx.forward_key);
    let rev_before = fx.sessions.close_state_for_test(&fx.reverse_key);
    let fwd_seen_before = fx.sessions.last_seen_ns(&fx.forward_key);

    let rst_run = fx.send_client_segment(
        base_ns + 5_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        64,
        0,
        -1,
    );

    assert_eq!(rst_run.dbg.session_hit, 1, "RST hits established session");
    assert_eq!(rst_run.dbg.tx, 0, "output-filter-discarded RST must not TX");
    assert_eq!(
        rst_run.dbg.build_fail, 1,
        "output-filter drop records build_fail"
    );
    assert_eq!(
        rst_run.batch.transit_output_filter_drops, 1,
        "output-filter drop records transit_output_filter_drops"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.forward_key),
        fwd_before,
        "#19226: output-filter-discarded RST must leave forward open"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.reverse_key),
        rev_before,
        "#19226: output-filter-discarded RST must leave reverse open"
    );
    assert_eq!(
        fx.sessions.last_seen_ns(&fx.forward_key),
        fwd_seen_before,
        "#19226: output-filter-discarded RST must not refresh last_seen_ns"
    );
    assert!(
        rst_run
            .deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update),
        "#19226: output-filter-discarded RST must emit no HA Update"
    );
    assert_eq!(
        fx.shared_close_classes(),
        (Some(0), Some(0)),
        "#19226: output-filter-discarded RST must leave shared close classes open"
    );
}

/// Install a `SyncImport` forward+reverse pair at `handshake_state` into
/// `sessions`, the three shared maps, and the test BPF conntrack mirror
/// (`cluster_synced = true`).
fn seed_sync_import_pair_19226(
    fx: &mut Harness19226,
    handshake_state: TcpHandshakeState,
    base_ns: u64,
    ct_fd: c_int,
) {
    let mut seed_fx = Harness19226::new(base_snapshot_19226());
    seed_fx.send_syn(base_ns, -1);
    let (fwd_probe, _) = seed_fx
        .sessions
        .probe_with_origin(&seed_fx.forward_key)
        .expect("seed forward");
    let (rev_probe, _) = seed_fx
        .sessions
        .probe_with_origin(&seed_fx.reverse_key)
        .expect("seed reverse");
    fx.nat_ip = seed_fx.nat_ip;
    fx.nat_port = seed_fx.nat_port;
    fx.reverse_key = seed_fx.reverse_key.clone();

    let session_id = 0x1922_6001u64;
    let wire_hs = handshake_state.to_wire();
    let timeout_secs = if handshake_state == TcpHandshakeState::Established {
        1800
    } else {
        20
    };
    for (key, probe) in [(&fx.forward_key, &fwd_probe), (&fx.reverse_key, &rev_probe)] {
        assert!(
            fx.sessions.upsert_synced_with_origin(
                crate::session::SessionInstall {
                    key: key.clone(),
                    decision: probe.decision,
                    metadata: probe.metadata.clone(),
                    source_nat_static: probe.aux.source_nat_static,
                    origin: SessionOrigin::SyncImport,
                    now_ns: base_ns,
                    protocol: PROTO_TCP,
                    tcp_flags: crate::tcp_flags::TCP_ACK,
                    generation: 1,
                    session_id,
                    tcp_close_class: 0,
                    tcp_handshake_state: wire_hs,
                    persistent_lease_hold: None,
                    fwd_packets: 1,
                    rev_packets: 1,
                },
                true,
            ),
            "fixture: SyncImport install must succeed"
        );
        let synced = fx
            .sessions
            .synced_entry_for(key)
            .expect("synced entry built");
        crate::afxdp::shared_ops::publish_shared_session(
            &fx.shared_sessions,
            &fx.shared_nat_sessions,
            &fx.shared_forward_wire_sessions,
            &fx.shared_owner_rg_indexes,
            &synced,
        );
    }
    crate::afxdp::bpf_map::publish_bpf_conntrack_entry_with_source_nat(
        ct_fd,
        -1,
        &fx.forward_key,
        fwd_probe.decision,
        &fwd_probe.metadata,
        0,
        0,
        session_id,
        timeout_secs,
        SessionOrigin::SyncImport,
        fwd_probe.aux.source_nat_static,
        fx.sessions.conntrack_state_for(&fx.forward_key),
    );
    let _ = fx.sessions.drain_deltas(64);
    fx.sessions.drain_handshake_relays_into(&mut Vec::new());
    fx.peer_queue.lock().expect("peer queue").clear();
}

/// #19226 (R1 Critical — deferred synced promotion): an HA failover
/// `SyncImport` session hit by a dropped `SYN-ACK`, completing `ACK`, or `RST`
/// (dropped by interface input filter, egress output filter, or TTL=1) must
/// NEVER promote `SyncImport -> SharedPromote`, advance handshake state,
/// refresh `last_seen_ns`, clear `cluster_synced`, restamp conntrack timeout,
/// emit HA `Open`/`Update`, publish to shared maps, or fan out `UpsertSynced`
/// to sibling workers. Positive control: an admitted completing `ACK` DOES
/// promote, complete to `Established`, clear `cluster_synced`, restamp
/// conntrack to 1800s, emit HA deltas, publish, and replicate.
#[test]
fn sync_import_dropped_ack_synack_rst_never_promotes_or_mutates_session_19226() {
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    let ct_fd = crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD;
    let base_ns = 10_000_000_000u64;

    // (a) Opening SyncImport hit by WAN input-filter-dropped SYN-ACK (DSCP 46).
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let mut fx_open = Harness19226::new(snapshot_with_wan_input_filter(vec![
        dscp_term("drop-dscp-46", 46, "discard"),
        accept_all_term(),
    ]));
    seed_sync_import_pair_19226(&mut fx_open, TcpHandshakeState::Opening, base_ns, ct_fd);
    let rev_seen_before = fx_open.sessions.last_seen_ns(&fx_open.reverse_key);
    let dropped_sa = fx_open.send_syn_ack(base_ns + 5_000_000_000, 46, ct_fd);
    assert_eq!(dropped_sa.dbg.session_hit, 1);
    assert_eq!(dropped_sa.dbg.tx, 0);
    assert_eq!(
        fx_open
            .sessions
            .entry_with_origin(&fx_open.reverse_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SyncImport),
        "#19226: dropped SYN-ACK must not promote SyncImport reverse row"
    );
    assert_eq!(
        fx_open
            .sessions
            .handshake_state_wire_for(&fx_open.forward_key),
        TcpHandshakeState::Opening.to_wire(),
        "#19226: dropped SYN-ACK must not advance SyncImport handshake"
    );
    assert_eq!(
        fx_open.sessions.last_seen_ns(&fx_open.reverse_key),
        rev_seen_before,
        "#19226: dropped SYN-ACK must not refresh SyncImport last_seen_ns"
    );
    assert!(
        dropped_sa.deltas.is_empty(),
        "#19226: dropped SYN-ACK must emit zero HA deltas, got {:?}",
        dropped_sa.deltas
    );
    assert!(
        dropped_sa.peer_cmds.is_empty(),
        "#19226: dropped SYN-ACK must not replicate UpsertSynced to siblings"
    );
    let ct_open = crate::afxdp::bpf_map::conntrack_row_for_test(&fx_open.forward_key)
        .expect("conntrack present");
    assert!(ct_open.cluster_synced && ct_open.timeout_secs == 20);

    // (b) HandshakePending SyncImport hit by completing ACK dropped by:
    //     (1) LAN input filter, (2) WAN output filter, (3) TTL=1.
    for case in ["input-filter", "output-filter", "ttl1"] {
        crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
        let snap = match case {
            "input-filter" => snapshot_with_lan_input_filter(vec![
                dscp_term("drop-ack-46", 46, "discard"),
                accept_all_term(),
            ]),
            "output-filter" => snapshot_with_wan_output_filter(vec![
                dscp_term("out-drop-ack-46", 46, "discard"),
                accept_all_term(),
            ]),
            _ => base_snapshot_19226(),
        };
        let mut fx = Harness19226::new(snap);
        seed_sync_import_pair_19226(&mut fx, TcpHandshakeState::HandshakePending, base_ns, ct_fd);
        let fwd_seen_before = fx.sessions.last_seen_ns(&fx.forward_key);
        let (ttl, dscp) = if case == "ttl1" { (1, 0) } else { (64, 46) };
        let run = fx.send_client_segment(
            base_ns + 5_000_000_000,
            crate::tcp_flags::TCP_ACK,
            ttl,
            dscp,
            ct_fd,
        );
        assert_eq!(run.dbg.session_hit, 1, "{case}: ACK hits SyncImport");
        assert_eq!(run.dbg.tx, 0, "{case}: dropped ACK must not transmit");
        assert_eq!(
            fx.sessions
                .entry_with_origin(&fx.forward_key)
                .map(|(_, _, o)| o),
            Some(SessionOrigin::SyncImport),
            "#19226 ({case}): dropped completing ACK must not promote SyncImport"
        );
        assert_eq!(
            fx.sessions.handshake_state_wire_for(&fx.forward_key),
            TcpHandshakeState::HandshakePending.to_wire(),
            "#19226 ({case}): dropped completing ACK must not complete SyncImport handshake"
        );
        assert_eq!(
            fx.sessions.timeout_secs_for(&fx.forward_key),
            20,
            "#19226 ({case}): dropped completing ACK must keep 20s opening timeout"
        );
        assert_eq!(
            fx.sessions.last_seen_ns(&fx.forward_key),
            fwd_seen_before,
            "#19226 ({case}): dropped completing ACK must not refresh last_seen_ns"
        );
        assert!(
            run.deltas.is_empty(),
            "#19226 ({case}): dropped completing ACK must emit no HA deltas, got {:?}",
            run.deltas
        );
        assert!(
            run.peer_cmds.is_empty(),
            "#19226 ({case}): dropped completing ACK must emit no sibling commands"
        );
        let ct = crate::afxdp::bpf_map::conntrack_row_for_test(&fx.forward_key)
            .expect("conntrack present");
        assert!(
            ct.cluster_synced && ct.timeout_secs == 20,
            "#19226 ({case}): conntrack must remain cluster_synced=true, timeout=20s"
        );
        let shared_origin = crate::afxdp::shared_ops::lock_shared_recover(&fx.shared_sessions)
            .get(&fx.forward_key)
            .map(|e| e.origin);
        assert_eq!(
            shared_origin,
            Some(SessionOrigin::SyncImport),
            "#19226 ({case}): shared map origin must remain SyncImport"
        );
    }

    // (c) Established SyncImport hit by input-filter-dropped RST.
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let mut fx_rst = Harness19226::new(snapshot_with_lan_input_filter(vec![
        tcp_flags_term("drop-rst", crate::tcp_flags::TCP_RST, "discard"),
        accept_all_term(),
    ]));
    seed_sync_import_pair_19226(&mut fx_rst, TcpHandshakeState::Established, base_ns, ct_fd);
    let dropped_rst = fx_rst.send_client_segment(
        base_ns + 5_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        64,
        0,
        ct_fd,
    );
    assert_eq!(dropped_rst.dbg.session_hit, 1);
    assert_eq!(dropped_rst.dbg.tx, 0);
    assert_eq!(
        fx_rst
            .sessions
            .entry_with_origin(&fx_rst.forward_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SyncImport),
        "#19226: dropped RST must not promote SyncImport"
    );
    assert_eq!(
        fx_rst.sessions.close_state_for_test(&fx_rst.forward_key),
        Some((false, false, false, false, 1800 * 1_000_000_000)),
        "#19226: dropped RST must leave SyncImport open"
    );
    assert!(dropped_rst.deltas.is_empty());
    assert!(dropped_rst.peer_cmds.is_empty());
    assert_eq!(fx_rst.shared_close_classes(), (Some(0), Some(0)));

    // (d) Positive control: admitted completing ACK on HandshakePending
    // SyncImport promotes to SharedPromote, completes to Established (1800s),
    // clears cluster_synced, restamps conntrack to 1800s, emits HA deltas,
    // publishes SharedPromote to shared maps, and fans out UpsertSynced.
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let mut fx_ok = Harness19226::new(base_snapshot_19226());
    seed_sync_import_pair_19226(
        &mut fx_ok,
        TcpHandshakeState::HandshakePending,
        base_ns,
        ct_fd,
    );
    let ok_ack = fx_ok.send_client_segment(
        base_ns + 5_000_000_000,
        crate::tcp_flags::TCP_ACK,
        64,
        0,
        ct_fd,
    );
    assert_eq!(ok_ack.dbg.session_hit, 1);
    assert_eq!(ok_ack.dbg.tx, 1);
    assert_eq!(
        fx_ok
            .sessions
            .entry_with_origin(&fx_ok.forward_key)
            .map(|(_, _, o)| o),
        Some(SessionOrigin::SharedPromote),
        "control: admitted completing ACK promotes SyncImport -> SharedPromote"
    );
    assert_eq!(
        fx_ok.sessions.handshake_state_wire_for(&fx_ok.forward_key),
        TcpHandshakeState::Established.to_wire(),
        "control: admitted completing ACK completes handshake to Established"
    );
    assert_eq!(fx_ok.sessions.timeout_secs_for(&fx_ok.forward_key), 1800);
    let ct_ok = crate::afxdp::bpf_map::conntrack_row_for_test(&fx_ok.forward_key)
        .expect("conntrack present");
    assert!(
        !ct_ok.cluster_synced && ct_ok.timeout_secs == 1800,
        "control: admitted completing ACK clears cluster_synced and restamps timeout=1800s"
    );
    assert!(
        !ok_ack.deltas.is_empty(),
        "control: admitted SyncImport promotion/completion emits HA deltas"
    );
    assert!(
        !ok_ack.peer_cmds.is_empty(),
        "control: admitted SyncImport promotion replicates UpsertSynced to siblings"
    );
    let shared_ok_origin = crate::afxdp::shared_ops::lock_shared_recover(&fx_ok.shared_sessions)
        .get(&fx_ok.forward_key)
        .map(|e| e.origin);
    assert_eq!(shared_ok_origin, Some(SessionOrigin::SharedPromote));
    assert!(
        !fx_ok
            .sessions
            .policy_revalidation_fenced(&fx_ok.forward_key),
        "#19226/#10507: deferred SyncImport -> SharedPromote must not clobber fresh LiveEgress into Unvalidated fence"
    );
    assert_eq!(
        fx_ok.sessions.policy_revalidation_kind(&fx_ok.forward_key),
        crate::session::PolicyRevalidationKind::LiveEgress,
        "#19226/#10507: admitted SyncImport promotion preserves earned LiveEgress policy provenance"
    );
}

/// #19226 (R1 Minor — FabricRedirect audit): on a `FabricRedirect` session hit
/// (RG1 WAN standby, RG2 LAN active), both `#18174` TTL=1 expiry and a fabric
/// egress output filter discarding `tcp-flags rst` must leave both session
/// halves open with no HA Update and open shared close classes; an admitted
/// `FabricRedirect` RST closes both halves normally.
#[test]
fn fabric_redirect_ttl1_and_output_filter_drop_leaves_session_open_19226() {
    let base_ns = 10_000_000_000u64;
    let fabric_snap = |with_rst_output_drop: bool| {
        let mut snap = nat_snapshot_with_fabric();
        snap.neighbors.push(NeighborSnapshot {
            interface: "ge-0-0-1".to_string(),
            ifindex: LAN_IFINDEX_19226,
            family: "inet".to_string(),
            ip: CLIENT_IP_19226.to_string(),
            mac: "ba:86:e9:f6:4b:d5".to_string(),
            state: "reachable".to_string(),
            router: false,
            link_local: false,
            ..Default::default()
        });
        if with_rst_output_drop {
            snap.filters.push(FirewallFilterSnapshot {
                name: "fab-out-19226".into(),
                family: "inet".into(),
                terms: vec![
                    tcp_flags_term("fab-drop-rst", crate::tcp_flags::TCP_RST, "discard"),
                    accept_all_term(),
                ],
                ..Default::default()
            });
            for iface in &mut snap.interfaces {
                if iface.ifindex == 21 {
                    iface.filter_output_v4 = "fab-out-19226".into();
                }
            }
        }
        snap
    };

    let mut fx = Harness19226::new(fabric_snap(false));
    fx.establish_tcp_session(base_ns);
    // Demote RG1 (WAN) so LAN->WAN session hits redirect over fab0 (FabricRedirect).
    fx.ha_state.get_mut(&1).expect("RG1").active = false;
    let fwd_before = fx.sessions.close_state_for_test(&fx.forward_key);
    let rev_before = fx.sessions.close_state_for_test(&fx.reverse_key);

    // (a) #18174 FabricRedirect TTL=1 expiry drops RST without closing session.
    let ttl1 = fx.send_client_segment(
        base_ns + 5_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        1,
        0,
        -1,
    );
    assert_eq!(ttl1.dbg.session_hit, 1);
    assert_eq!(ttl1.dbg.tx, 0, "FabricRedirect TTL=1 RST must not TX");
    assert_eq!(
        ttl1.forwards_len, 1,
        "#18174: FabricRedirect TTL=1 queues local ICMP Time Exceeded"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.forward_key),
        fwd_before
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.reverse_key),
        rev_before
    );
    assert!(
        ttl1.deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update)
    );
    assert_eq!(fx.shared_close_classes(), (Some(0), Some(0)));

    // (b) Egress output filter on fab0 discarding RST drops without closing.
    fx.set_forwarding(fabric_snap(true));
    let out_drop = fx.send_client_segment(
        base_ns + 6_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        64,
        0,
        -1,
    );
    assert_eq!(out_drop.dbg.session_hit, 1);
    assert_eq!(out_drop.dbg.tx, 0, "fab0 output-filter drop must not TX");
    assert_eq!(out_drop.dbg.build_fail, 1);
    assert_eq!(out_drop.batch.transit_output_filter_drops, 1);
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.forward_key),
        fwd_before
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.reverse_key),
        rev_before
    );
    assert!(
        out_drop
            .deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update)
    );
    assert_eq!(fx.shared_close_classes(), (Some(0), Some(0)));

    // (c) Positive control: admitted FabricRedirect RST closes both halves.
    fx.set_forwarding(fabric_snap(false));
    let admitted = fx.send_client_segment(
        base_ns + 7_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        64,
        0,
        -1,
    );
    assert_eq!(admitted.dbg.session_hit, 1);
    assert_eq!(
        admitted.dbg.tx, 1,
        "control: admitted FabricRedirect RST forwards"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.forward_key),
        Some((true, true, false, false, TCP_RST_TIMEOUT_NS_19226))
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.reverse_key),
        Some((true, true, false, false, TCP_RST_TIMEOUT_NS_19226))
    );
    assert_eq!(
        fx.shared_close_classes(),
        (
            Some(TcpCloseClass::Reset.to_wire()),
            Some(TcpCloseClass::Reset.to_wire()),
        )
    );
}

/// #19226 (R1 Minor — #19175 reverse-synthesis coupling): when a server RST
/// arrives on an established SNAT flow whose reverse row is absent (triggering
/// reverse synthesis with `resolved.created = true` and `authority_deferred =
/// true`), a WAN input filter discarding `tcp-flags rst` must leave both the
/// synthesized reverse row AND its BPF conntrack mirror open at 1800s; when
/// permitted, the Owner replay closes both halves and restamps the reverse BPF
/// conntrack row to 2s.
#[test]
fn reverse_synthesis_filter_drop_vs_admit_restamps_conntrack_session_19226() {
    let _publish_guard = crate::afxdp::bpf_map::take_conntrack_publish_guard();
    let ct_fd = crate::afxdp::bpf_map::CONNTRACK_TEST_MAP_FD;
    let base_ns = 10_000_000_000u64;

    let run_server_rst = |fx: &mut Harness19226, now_ns: u64| {
        let flags = crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK;
        let frame = build_tcp_frame_v4_19226(
            SERVER_IP_19226,
            fx.nat_ip,
            SERVER_PORT_19226,
            fx.nat_port,
            SERVER_ISN_19226 + 1,
            CLIENT_ISN_19226 + 1,
            flags,
            WAN_MAC_19226,
            WAN_VLAN_19226,
            64,
            0,
        );
        let meta = meta_v4_19226(
            WAN_PARENT_IFINDEX_19226 as u32,
            WAN_VLAN_19226,
            flags,
            0,
            frame.len(),
        );
        fx.drive_descriptor(true, &frame, meta, now_ns, ct_fd)
    };

    // (a) WAN input filter discards RST: reverse row synthesized OPEN,
    // conntrack published with 1800s, forward and reverse stay OPEN.
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let mut fx_drop = Harness19226::new(base_snapshot_19226());
    fx_drop.establish_tcp_session(base_ns);
    // Remove reverse row locally and in shared_sessions so server RST takes
    // reverse synthesis (`install_reverse_session_from_forward_match`).
    fx_drop.sessions.delete(&fx_drop.reverse_key);
    crate::afxdp::shared_ops::lock_shared_recover(&fx_drop.shared_sessions)
        .remove(&fx_drop.reverse_key);
    fx_drop.set_forwarding(snapshot_with_wan_input_filter(vec![
        tcp_flags_term("wan-drop-rst", crate::tcp_flags::TCP_RST, "discard"),
        accept_all_term(),
    ]));

    let drop_run = run_server_rst(&mut fx_drop, base_ns + 5_000_000_000);
    assert_eq!(drop_run.dbg.session_hit, 1);
    assert_eq!(
        drop_run.batch.session_creates, 1,
        "premise: reverse synthesized"
    );
    assert_eq!(
        drop_run.dbg.tx, 0,
        "filter-dropped reverse-synth RST must not TX"
    );
    assert_eq!(
        fx_drop.sessions.close_state_for_test(&fx_drop.forward_key),
        Some((false, false, false, false, 1800 * 1_000_000_000)),
        "#19226: dropped reverse-synth RST must leave forward open"
    );
    assert_eq!(
        fx_drop.sessions.close_state_for_test(&fx_drop.reverse_key),
        Some((false, false, false, false, 1800 * 1_000_000_000)),
        "#19226: dropped reverse-synth RST must leave synthesized reverse open"
    );
    let rev_ct_drop = crate::afxdp::bpf_map::conntrack_row_for_test(&fx_drop.reverse_key)
        .expect("synthesized reverse conntrack published");
    assert_eq!(
        rev_ct_drop.timeout_secs, 1800,
        "#19226: dropped reverse-synth RST must publish open 1800s conntrack timeout"
    );
    assert!(
        drop_run
            .deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update)
    );
    assert_eq!(fx_drop.shared_close_classes(), (Some(0), Some(0)));

    // (b) Positive control: WAN input filter permits RST -> reverse synthesis
    // commits Owner replay, closes both halves, and restamps reverse BPF
    // conntrack timeout from 1800s to 2s.
    crate::afxdp::bpf_map::clear_conntrack_rows_for_test();
    let mut fx_ok = Harness19226::new(base_snapshot_19226());
    fx_ok.establish_tcp_session(base_ns);
    fx_ok.sessions.delete(&fx_ok.reverse_key);
    crate::afxdp::shared_ops::lock_shared_recover(&fx_ok.shared_sessions)
        .remove(&fx_ok.reverse_key);
    fx_ok.set_forwarding(snapshot_with_wan_input_filter(vec![
        tcp_flags_term("wan-permit-rst", crate::tcp_flags::TCP_RST, "accept"),
        accept_all_term(),
    ]));

    let ok_run = run_server_rst(&mut fx_ok, base_ns + 5_000_000_000);
    assert_eq!(ok_run.dbg.session_hit, 1);
    assert_eq!(
        ok_run.batch.session_creates, 1,
        "premise: reverse synthesized"
    );
    assert_eq!(
        ok_run.dbg.tx, 1,
        "control: permitted reverse-synth RST forwards"
    );
    assert_eq!(
        fx_ok.sessions.close_state_for_test(&fx_ok.forward_key),
        Some((true, true, false, false, TCP_RST_TIMEOUT_NS_19226))
    );
    assert_eq!(
        fx_ok.sessions.close_state_for_test(&fx_ok.reverse_key),
        Some((true, true, false, false, TCP_RST_TIMEOUT_NS_19226))
    );
    let rev_ct_ok = crate::afxdp::bpf_map::conntrack_row_for_test(&fx_ok.reverse_key)
        .expect("synthesized reverse conntrack present");
    assert_eq!(
        rev_ct_ok.timeout_secs, 2,
        "control: admitted reverse-synth RST must restamp reverse BPF conntrack timeout to 2s"
    );
    assert!(ok_run.deltas.iter().any(|d| {
        d.kind == SessionDeltaKind::Update && d.tcp_close_class == TcpCloseClass::Reset.to_wire()
    }));
    assert_eq!(
        fx_ok.shared_close_classes(),
        (
            Some(TcpCloseClass::Reset.to_wire()),
            Some(TcpCloseClass::Reset.to_wire()),
        )
    );
}

/// #19226 (R1 Major — MissingNeighbor audit): an ordinary `MissingNeighbor`
/// session hit dropped by TTL=1 or by a `MissingNeighbor` drop gate
/// (`PendingNeighAdmission::DuplicateDrop`) must leave both session halves
/// open with no HA Update and open shared close classes; once admitted into
/// `PendingNeighAdmission::Buffer`, it commits normally.
#[test]
fn missing_neighbor_ttl1_and_drop_gate_leaves_session_unmutated_19226() {
    let base_ns = 10_000_000_000u64;
    let mut fx = Harness19226::new(base_snapshot_19226());
    fx.establish_tcp_session(base_ns);

    // Strip the WAN gateway neighbor so LAN->WAN resolves MissingNeighbor.
    let mut no_wan_neigh = base_snapshot_19226();
    no_wan_neigh.neighbors.retain(|n| n.ip != "172.16.80.1");
    fx.set_forwarding(no_wan_neigh);

    let fwd_before = fx.sessions.close_state_for_test(&fx.forward_key);
    let rev_before = fx.sessions.close_state_for_test(&fx.reverse_key);

    // (a) TTL=1 on ordinary MissingNeighbor session hit -> ICMP TE, zero mutation.
    let ttl1 = fx.send_client_segment(
        base_ns + 5_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        1,
        0,
        -1,
    );
    assert_eq!(ttl1.dbg.session_hit, 1);
    assert_eq!(ttl1.dbg.tx, 0);
    assert_eq!(
        ttl1.forwards_len, 1,
        "#19226: TTL=1 MissingNeighbor session hit queues ICMP Time Exceeded"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.forward_key),
        fwd_before
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.reverse_key),
        rev_before
    );
    assert!(
        ttl1.deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update)
    );
    assert_eq!(fx.shared_close_classes(), (Some(0), Some(0)));

    // (b) PendingNeighAdmission::DuplicateDrop -> dropped, zero mutation.
    let pending_key = (
        WAN_LOGICAL_IFINDEX_19226,
        IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1)),
    );
    fx.lan_binding.pending_neigh.insert(
        pending_key,
        PendingNeighPacket {
            addr: 0,
            desc: XdpDesc::default(),
            meta: UserspaceDpMeta::default(),
            fabric_ingress_zone: None,
            decision: SessionDecision {
                resolution: ForwardingResolution {
                    disposition: ForwardingDisposition::MissingNeighbor,
                    local_ifindex: 0,
                    egress_ifindex: WAN_LOGICAL_IFINDEX_19226,
                    tx_ifindex: 0,
                    tunnel_endpoint_id: 0,
                    next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 1))),
                    neighbor_mac: None,
                    src_mac: None,
                    tx_vlan_id: 0,
                    source_ifindex: 0,
                    route_mtu: 0,
                    transport_route_mtu: 0,
                    outer_egress_ifindex: 0,
                },
                nat: NatDecision::default(),
                install_table_domain: 0,
                install_table_check: 0,
            },
            flow_key: None,
            queued_ns: base_ns,
            probe_attempts: 0,
        },
    );
    let dup = fx.send_client_segment(
        base_ns + 6_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        64,
        0,
        -1,
    );
    assert_eq!(dup.dbg.session_hit, 1);
    assert_eq!(dup.dbg.missing_neigh, 1);
    assert_eq!(dup.dbg.tx, 0);
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.forward_key),
        fwd_before
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.reverse_key),
        rev_before
    );
    assert!(
        dup.deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update)
    );
    assert_eq!(fx.shared_close_classes(), (Some(0), Some(0)));

    // (c) Positive control: clear pending_neigh -> PendingNeighAdmission::Buffer
    // admits the packet, commits Owner replay, and closes both halves.
    fx.lan_binding.pending_neigh.clear();
    let buffered = fx.send_client_segment(
        base_ns + 7_000_000_000,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        64,
        0,
        -1,
    );
    assert_eq!(buffered.dbg.session_hit, 1);
    assert_eq!(buffered.dbg.missing_neigh, 1);
    assert!(
        fx.lan_binding.pending_neigh.contains_key(&pending_key),
        "control: admitted MissingNeighbor RST is buffered in pending_neigh"
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.forward_key),
        Some((true, true, false, false, TCP_RST_TIMEOUT_NS_19226))
    );
    assert_eq!(
        fx.sessions.close_state_for_test(&fx.reverse_key),
        Some((true, true, false, false, TCP_RST_TIMEOUT_NS_19226))
    );
    assert_eq!(
        fx.shared_close_classes(),
        (
            Some(TcpCloseClass::Reset.to_wire()),
            Some(TcpCloseClass::Reset.to_wire()),
        )
    );
}

/// #19226 (R1 Minor — LocalDelivery host-inbound/lo0/junos-host & lladdrless
/// output-filter drop gates):
/// - A `LocalDelivery` RST denied by `lo0` or `junos-host` or host-inbound must
///   neither emit a pre-teardown HA `Update` (Reset), restamp shared close
///   classes to `Reset`, nor push `scratch_rst_teardowns`.
/// - An `lladdrless` (`ARPHRD_NONE` xfrmi) `MissingNeighbor` session hit RST
///   discarded by the egress output filter must leave both session halves open,
///   emit no HA Update, keep shared close classes open, and push zero
///   `scratch_rst_teardowns`.
#[test]
fn local_delivery_and_lladdrless_drop_gates_leave_session_open_19226() {
    let base_ns = 10_000_000_000u64;
    let host_ip = Ipv4Addr::new(10, 0, 61, 1);
    let host_port = 22u16;

    // Part A: LocalDelivery denied by lo0 / junos-host / host-inbound.
    for gate in ["lo0", "junos-host", "host-inbound"] {
        let mut snap = base_snapshot_19226();
        snap.flow.tcp_rst_invalidate_session = true;
        match gate {
            "lo0" => {
                snap.filters.push(FirewallFilterSnapshot {
                    name: "lo0-drop-rst".into(),
                    family: "inet".into(),
                    terms: vec![
                        tcp_flags_term("lo0-rst", crate::tcp_flags::TCP_RST, "discard"),
                        accept_all_term(),
                    ],
                    ..Default::default()
                });
                snap.flow.lo0_filter_input_v4 = "lo0-drop-rst".into();
            }
            "junos-host" => {
                snap.policies.push(crate::PolicyRuleSnapshot {
                    name: "deny-ssh-host".into(),
                    from_zone: "lan".into(),
                    to_zone: "junos-host".into(),
                    source_addresses: vec!["any".into()],
                    destination_addresses: vec!["any".into()],
                    applications: vec!["any".into()],
                    action: "deny".into(),
                    ..Default::default()
                });
            }
            _ => {
                for z in &mut snap.zones {
                    if z.name == "lan" {
                        z.host_inbound_system_services.clear();
                    }
                }
            }
        }
        let mut fx = Harness19226::new(snap);
        let fwd_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(CLIENT_IP_19226),
            dst_ip: IpAddr::V4(host_ip),
            src_port: CLIENT_PORT_19226,
            dst_port: host_port,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let decision = SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::LocalDelivery,
                local_ifindex: LAN_IFINDEX_19226,
                egress_ifindex: 0,
                tx_ifindex: 0,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: None,
                src_mac: None,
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
        let metadata = SessionMetadata {
            ingress_zone: crate::test_zone_ids::TEST_LAN_ZONE_ID,
            egress_zone: crate::test_zone_ids::TEST_LAN_ZONE_ID,
            owner_rg_id: 2,
            is_reverse: false,
            ..icmp_err_metadata()
        };
        assert!(
            fx.sessions
                .install_with_protocol_with_origin_and_source_nat(
                    fwd_key.clone(),
                    decision,
                    metadata,
                    SessionOrigin::ForwardFlow,
                    base_ns,
                    PROTO_TCP,
                    crate::tcp_flags::TCP_ACK,
                    None,
                )
        );
        let synced = fx.sessions.synced_entry_for(&fwd_key).expect("synced");
        crate::afxdp::shared_ops::publish_shared_session(
            &fx.shared_sessions,
            &fx.shared_nat_sessions,
            &fx.shared_forward_wire_sessions,
            &fx.shared_owner_rg_indexes,
            &synced,
        );
        let _ = fx.sessions.drain_deltas(64);
        let frame = build_tcp_frame_v4_19226(
            CLIENT_IP_19226,
            host_ip,
            CLIENT_PORT_19226,
            host_port,
            CLIENT_ISN_19226 + 1,
            SERVER_ISN_19226 + 1,
            crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
            TEST_LAN_MAC,
            0,
            64,
            0,
        );
        let meta = meta_v4_19226(
            LAN_IFINDEX_19226 as u32,
            0,
            crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
            0,
            frame.len(),
        );
        let run = fx.drive_descriptor(false, &frame, meta, base_ns + 5_000_000_000, -1);
        assert_eq!(run.dbg.session_hit, 1, "{gate}: hits LocalDelivery session");
        assert_eq!(
            run.dbg.tx, 0,
            "{gate}: denied LocalDelivery RST must not TX"
        );
        assert_eq!(
            run.rst_teardowns_len, 0,
            "#19226 ({gate}): denied LocalDelivery RST must not push scratch_rst_teardowns"
        );
        assert!(
            run.deltas
                .iter()
                .all(|d| d.kind != SessionDeltaKind::Update),
            "#19226 ({gate}): denied LocalDelivery RST must not emit pre-teardown HA Update, got {:?}",
            run.deltas
        );
    }

    // Part B: lladdrless (ARPHRD_NONE xfrmi) MissingNeighbor session hit
    // dropped by egress output filter (`from tcp-flags rst; then discard`).
    const XFRMI_IFINDEX: i32 = 42;
    let xfrmi_dst = Ipv4Addr::new(192, 168, 99, 10);
    let mut snap = base_snapshot_19226();
    snap.source_nat_rules.clear();
    snap.flow.tcp_rst_invalidate_session = true;
    snap.filters.push(FirewallFilterSnapshot {
        name: "xfrmi-out-drop-rst".into(),
        family: "inet".into(),
        terms: vec![
            tcp_flags_term("xfrmi-rst", crate::tcp_flags::TCP_RST, "discard"),
            accept_all_term(),
        ],
        ..Default::default()
    });
    snap.interfaces.push(InterfaceSnapshot {
        name: "st0.0".into(),
        zone: "wan".into(),
        egress_zone: "wan".into(),
        linux_name: "xfrm0".into(),
        ifindex: XFRMI_IFINDEX,
        redundancy_group: 1,
        mtu: 1400,
        tunnel: true,
        secure_tunnel: true,
        filter_output_v4: "xfrmi-out-drop-rst".into(),
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".into(),
            address: "10.5.5.1/30".into(),
            scope: 0,
            ..Default::default()
        }],
        ..Default::default()
    });
    snap.routes.push(crate::RouteSnapshot {
        table: "inet.0".into(),
        family: "inet".into(),
        destination: "192.168.99.0/24".into(),
        next_hops: vec!["10.5.5.2".into()],
        preference: 5,
        ..Default::default()
    });
    let mut snap_permit = snap.clone();
    for iface in &mut snap_permit.interfaces {
        if iface.ifindex == XFRMI_IFINDEX {
            iface.filter_output_v4.clear();
        }
    }
    let mut fx_ll = Harness19226::new(snap);
    assert!(
        fx_ll.forwarding.lladdrless_egress.contains(&XFRMI_IFINDEX),
        "premise: st0.0 is recorded in lladdrless_egress"
    );
    assert!(
        crate::afxdp::forwarding::direct_main_table_resolves_lladdrless_egress(
            &fx_ll.forwarding,
            IpAddr::V4(xfrmi_dst),
            XFRMI_IFINDEX,
        ),
        "premise: MAIN table resolves xfrmi_dst directly to st0.0"
    );
    let ll_fwd = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(CLIENT_IP_19226),
        dst_ip: IpAddr::V4(xfrmi_dst),
        src_port: CLIENT_PORT_19226,
        dst_port: SERVER_PORT_19226,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    // Drive a real SYN first so the production lladdrless MissingNeighbor path
    // installs the real forward session and publishes it to shared_sessions.
    let ll_syn = build_tcp_frame_v4_19226(
        CLIENT_IP_19226,
        xfrmi_dst,
        CLIENT_PORT_19226,
        SERVER_PORT_19226,
        CLIENT_ISN_19226,
        0,
        TCP_FLAG_SYN,
        TEST_LAN_MAC,
        0,
        64,
        0,
    );
    let ll_syn_meta = meta_v4_19226(LAN_IFINDEX_19226 as u32, 0, TCP_FLAG_SYN, 0, ll_syn.len());
    let ll_syn_run = fx_ll.drive_descriptor(false, &ll_syn, ll_syn_meta, base_ns, -1);
    assert_eq!(
        ll_syn_run.dbg.missing_neigh, 1,
        "premise: lladdrless SYN installs session via MissingNeighbor"
    );
    assert!(
        fx_ll.sessions.probe_with_origin(&ll_fwd).is_some(),
        "premise: lladdrless forward session installed"
    );
    let _ = fx_ll.sessions.drain_deltas(64);
    let ll_before = fx_ll.sessions.close_state_for_test(&ll_fwd);
    let ll_frame = build_tcp_frame_v4_19226(
        CLIENT_IP_19226,
        xfrmi_dst,
        CLIENT_PORT_19226,
        SERVER_PORT_19226,
        CLIENT_ISN_19226 + 1,
        SERVER_ISN_19226 + 1,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        TEST_LAN_MAC,
        0,
        64,
        0,
    );
    let ll_pkt_meta = meta_v4_19226(
        LAN_IFINDEX_19226 as u32,
        0,
        crate::tcp_flags::TCP_RST | crate::tcp_flags::TCP_ACK,
        0,
        ll_frame.len(),
    );
    let ll_run = fx_ll.drive_descriptor(false, &ll_frame, ll_pkt_meta, base_ns + 5_000_000_000, -1);
    assert_eq!(ll_run.dbg.session_hit, 1);
    assert_eq!(
        ll_run.dbg.missing_neigh,
        1,
        "lladdrless hit must reach MissingNeighbor (tx={} fwd={} policy_deny={} ha_inactive={} no_route={} local={} foreign={} other={} out_drop={})",
        ll_run.dbg.tx,
        ll_run.dbg.forward,
        ll_run.dbg.policy_deny,
        ll_run.dbg.ha_inactive,
        ll_run.dbg.no_route,
        ll_run.dbg.local,
        ll_run.dbg.foreign_authority_drops,
        ll_run.dbg.disposition_other,
        ll_run.batch.transit_output_filter_drops
    );
    assert_eq!(ll_run.dbg.tx, 0);
    assert_eq!(ll_run.batch.transit_output_filter_drops, 1);
    assert_eq!(
        ll_run.recycled_addrs.len(),
        1,
        "output-filter-dropped lladdrless RST is recycled"
    );
    assert_eq!(
        ll_run.rst_teardowns_len, 0,
        "#19226: output-filter-dropped lladdrless RST must not push scratch_rst_teardowns"
    );
    assert_eq!(
        fx_ll.sessions.close_state_for_test(&ll_fwd),
        ll_before,
        "#19226: output-filter-dropped lladdrless RST must leave session open"
    );
    assert!(
        ll_run
            .deltas
            .iter()
            .all(|d| d.kind != SessionDeltaKind::Update)
    );
    let shared_ll_cls = crate::afxdp::shared_ops::lock_shared_recover(&fx_ll.shared_sessions)
        .get(&ll_fwd)
        .map(|e| e.tcp_close_class);
    assert_eq!(shared_ll_cls, Some(0));

    // Positive control: clear st0.0 output filter -> admitted lladdrless RST
    // commits Owner replay, closes session to Reset, and queues RST teardown.
    fx_ll.set_forwarding(snap_permit);
    let ll_ok = fx_ll.drive_descriptor(false, &ll_frame, ll_pkt_meta, base_ns + 6_000_000_000, -1);
    assert_eq!(ll_ok.dbg.session_hit, 1);
    assert_eq!(ll_ok.dbg.missing_neigh, 1);
    assert_eq!(
        ll_ok.rst_teardowns_len, 1,
        "control: admitted lladdrless RST pushes scratch_rst_teardowns"
    );
    assert_eq!(
        fx_ll.sessions.close_state_for_test(&ll_fwd),
        Some((true, true, false, false, TCP_RST_TIMEOUT_NS_19226)),
        "control: admitted lladdrless RST closes session to Reset"
    );
    let shared_ll_ok_cls = crate::afxdp::shared_ops::lock_shared_recover(&fx_ll.shared_sessions)
        .get(&ll_fwd)
        .map(|e| e.tcp_close_class);
    assert_eq!(shared_ll_ok_cls, Some(TcpCloseClass::Reset.to_wire()));
}
