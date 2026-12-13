//! #19319: RT_FLOW SESSION_CREATE / SESSION_CLOSE ingress ifindex must come
//! from the session's own resolved ingress identity (`delta.metadata`), never
//! from `bindings.first()` (`ident.ifindex`).

use super::*;
use std::net::{IpAddr, Ipv4Addr};

fn unlimited_event_stream() -> (
    crate::event_stream::EventStreamWorkerHandle,
    std::sync::mpsc::Receiver<crate::event_stream::EventFrame>,
) {
    crate::event_stream::test_worker_handle(
        128,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    )
}

fn flow_key(src_port: u16, dst_port: u16) -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        src_port,
        dst_port,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

fn base_decision() -> SessionDecision {
    SessionDecision {
        resolution: crate::afxdp::testfx::test_resolution(),
        nat: crate::nat::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn base_metadata(
    ingress_ifindex: u32,
    ingress_vlan_id: u16,
    fabric_ingress: bool,
) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex,
        ingress_vlan_id,
        forward_ingress_vlan_id: None,
        nat_scope_ifindex: None,
        owner_rg_id: 1,
        fabric_ingress,
        is_reverse: false,
        forward_wire_alias_origin: false,
        nat64_reverse: None,
        log_session_init: true,
        log_session_close: true,
        policy_id: 7,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
    }
}

fn make_delta(
    kind: SessionDeltaKind,
    key: SessionKey,
    metadata: SessionMetadata,
    session_id: u64,
) -> SessionDelta {
    SessionDelta {
        app_id: 0,
        provenance: crate::session::ExportProvenance::Incremental,
        kind,
        key,
        decision: base_decision(),
        metadata,
        policy_generation: 1,
        origin: SessionOrigin::ForwardFlow,
        fabric_redirect_sync: false,
        created_ns: 1_000_000_000,
        last_seen_ns: 2_000_000_000,
        counters: crate::session::SessionCounters::default(),
        observed_tos: 0,
        observed_tcp_flags: 0x02,
        session_id,
        bulk_resync: false,
        is_admission: kind == SessionDeltaKind::Open,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        pptp_call_ids: 0,
        purge_retirement: false,
        source_nat_static: None,
    }
}

/// Extract `(event_type, session_id, ingress_ifindex, close_reason)` from every
/// RT_FLOW dataplane-event frame emitted on `rx`.
fn collect_rt_flow_ingress(
    rx: &std::sync::mpsc::Receiver<crate::event_stream::EventFrame>,
) -> Vec<(u8, u64, u32, u8)> {
    std::iter::from_fn(|| rx.try_recv().ok())
        .filter_map(|frame| {
            let payload = frame.dataplane_event_payload()?;
            let event_type = payload[52];
            let ingress_ifindex = u32::from_le_bytes(payload[128..132].try_into().unwrap());
            let close_reason = payload[134];
            let session_id = u64::from_le_bytes(payload[152..160].try_into().unwrap());
            Some((event_type, session_id, ingress_ifindex, close_reason))
        })
        .collect()
}

fn run_flush_with_invalidations(
    ident: &BindingIdentity,
    forwarding: &ForwardingState,
    deltas: &[SessionDelta],
) -> Vec<(u8, u64, u32, u8)> {
    let (handle, rx) = unlimited_event_stream();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let recent_session_deltas = Arc::new(Mutex::new(VecDeque::new()));
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let runtime_channel = crate::afxdp::types::RuntimeViewChannel::default();
    let runtime_reader = runtime_channel.reader();
    let mut worker_lossless_wedged = false;
    let mut bulk_lossless_wedged = false;
    let mut lossless_wait_deadline = None;
    let mut deleted_local_keys = Vec::new();
    flush_session_deltas_with_local_invalidations(
        ident,
        None,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        deltas,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &recent_session_deltas,
        &peer_worker_commands,
        crate::afxdp::empty_worker_commands_by_id(),
        &Some(handle),
        forwarding,
        &runtime_reader,
        &mut worker_lossless_wedged,
        &mut bulk_lossless_wedged,
        &mut lossless_wait_deadline,
        None,
        None,
        &mut deleted_local_keys,
    );
    collect_rt_flow_ingress(&rx)
}

fn run_flush(
    ident: &BindingIdentity,
    forwarding: &ForwardingState,
    deltas: &[SessionDelta],
) -> Vec<(u8, u64, u32, u8)> {
    let (handle, rx) = unlimited_event_stream();
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let recent_session_deltas = Arc::new(Mutex::new(VecDeque::new()));
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let runtime_channel = crate::afxdp::types::RuntimeViewChannel::default();
    let runtime_reader = runtime_channel.reader();
    let mut worker_lossless_wedged = false;
    let mut bulk_lossless_wedged = false;
    flush_session_deltas(
        ident,
        None,
        SteeringMap::unshared_for_test(-1),
        -1,
        -1,
        deltas,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &recent_session_deltas,
        &peer_worker_commands,
        crate::afxdp::empty_worker_commands_by_id(),
        &Some(handle),
        forwarding,
        &runtime_reader,
        &mut worker_lossless_wedged,
        &mut bulk_lossless_wedged,
        None,
    );
    collect_rt_flow_ingress(&rx)
}

/// #19319 fail-on-revert: on a multi-binding worker (`bindings.first()` is LAN
/// `ifindex=5`, binding 1 is WAN `ifindex=9`), a session admitted on WAN must
/// stamp `9` — NOT `5` — on BOTH RT_FLOW SESSION_CREATE and SESSION_CLOSE,
/// while a session admitted on LAN stamps `5`.
#[test]
fn flush_session_deltas_rt_flow_uses_session_ingress_ifindex_not_binding_first_19319() {
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: 5,
    };
    let forwarding = ForwardingState::default();
    let wan_open = make_delta(
        SessionDeltaKind::Open,
        flow_key(40001, 443),
        base_metadata(9, 0, false),
        1001,
    );
    let wan_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(40001, 443),
        base_metadata(9, 0, false),
        1001,
    );
    let lan_open = make_delta(
        SessionDeltaKind::Open,
        flow_key(40002, 80),
        base_metadata(5, 0, false),
        1002,
    );
    let lan_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(40002, 80),
        base_metadata(5, 0, false),
        1002,
    );

    let got_flush = run_flush(
        &ident,
        &forwarding,
        &[
            wan_open.clone(),
            wan_close.clone(),
            lan_open.clone(),
            lan_close.clone(),
        ],
    );
    let expected = vec![
        (1, 1001, 9, 0),
        (2, 1001, 9, crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TIMEOUT),
        (1, 1002, 5, 0),
        (2, 1002, 5, crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TIMEOUT),
    ];
    assert_eq!(
        got_flush, expected,
        "flush_session_deltas must stamp session ingress_ifindex (9 for WAN, 5 for LAN), not ident.ifindex (5)"
    );

    let got_inv = run_flush_with_invalidations(
        &ident,
        &forwarding,
        &[wan_open, wan_close, lan_open, lan_close],
    );
    assert_eq!(
        got_inv, expected,
        "flush_session_deltas_with_local_invalidations must stamp session ingress_ifindex, not ident.ifindex"
    );
}

/// #19319 fail-on-revert: when a worker drains deltas with no live bindings
/// (`flush_session_deltas_loop` synthesizes `ident.ifindex = -1`), RT_FLOW
/// CREATE/CLOSE must NEVER cast `-1` to `u32::MAX` (`0xFFFF_FFFF`). Sessions
/// with a real `ingress_ifindex` emit that value; unstamped sessions emit `0`.
#[test]
fn flush_session_deltas_rt_flow_empty_bindings_never_emits_u32_max_19319() {
    let empty_ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 2,
        interface: Arc::<str>::from(""),
        ifindex: -1,
    };
    let forwarding = ForwardingState::default();
    let known_open = make_delta(
        SessionDeltaKind::Open,
        flow_key(41001, 443),
        base_metadata(9, 0, false),
        2001,
    );
    let known_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(41001, 443),
        base_metadata(9, 0, false),
        2001,
    );
    let unknown_open = make_delta(
        SessionDeltaKind::Open,
        flow_key(41002, 53),
        base_metadata(0, 0, false),
        2002,
    );
    let unknown_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(41002, 53),
        base_metadata(0, 0, false),
        2002,
    );
    // Out-of-range ifindex (> i32::MAX, e.g. wrapped u32::MAX) must fail closed
    // to 0 rather than pass through.
    let overflow_open = make_delta(
        SessionDeltaKind::Open,
        flow_key(41003, 443),
        base_metadata(u32::MAX, 0, false),
        2003,
    );
    let overflow_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(41003, 443),
        base_metadata(u32::MAX, 0, false),
        2003,
    );

    let got = run_flush_with_invalidations(
        &empty_ident,
        &forwarding,
        &[
            known_open,
            known_close,
            unknown_open,
            unknown_close,
            overflow_open,
            overflow_close,
        ],
    );
    assert_eq!(
        got,
        vec![
            (1, 2001, 9, 0),
            (2, 2001, 9, crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TIMEOUT),
            (1, 2002, 0, 0),
            (2, 2002, 0, crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TIMEOUT),
            (1, 2003, 0, 0),
            (2, 2003, 0, crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TIMEOUT),
        ],
        "empty-bindings ident.ifindex=-1 and out-of-range >i32::MAX ifindex must never emit 0xFFFF_FFFF in RT_FLOW [128:132]"
    );
}

/// #19319 fail-on-revert: fabric-ingress sessions carry the #7096 `(0, 0)`
/// unknown sentinel (even if `nat_scope_ifindex` is populated for NAT
/// revalidation, or if a caller defensively passed a nonzero local fabric
/// member ifindex). RT_FLOW CREATE and CLOSE must emit `0`, never `ident.ifindex`.
#[test]
fn flush_session_deltas_rt_flow_fabric_ingress_emits_zero_not_binding_19319() {
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: 5,
    };
    let forwarding = ForwardingState::default();

    let (stamped_if, stamped_vlan) = crate::session::stamped_ingress_identity(12, 50, true);
    assert_eq!((stamped_if, stamped_vlan), (0, 0));

    let mut fabric_meta = base_metadata(stamped_if, stamped_vlan, true);
    fabric_meta.nat_scope_ifindex = Some(24);
    let open = make_delta(
        SessionDeltaKind::Open,
        flow_key(42001, 443),
        fabric_meta.clone(),
        3001,
    );
    let close = make_delta(
        SessionDeltaKind::Close,
        flow_key(42001, 443),
        fabric_meta,
        3001,
    );
    // Defensive check: even if fabric_ingress is true alongside a nonzero raw
    // ingress_ifindex, never leak a local fabric member ifindex onto RT_FLOW.
    let raw_fabric_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(42002, 443),
        base_metadata(12, 50, true),
        3002,
    );

    let got = run_flush(&ident, &forwarding, &[open, close, raw_fabric_close]);
    assert_eq!(
        got,
        vec![
            (1, 3001, 0, 0),
            (2, 3001, 0, crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TIMEOUT),
            (2, 3002, 0, crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TIMEOUT),
        ],
        "fabric-ingress sessions must emit 0 at RT_FLOW [128:132], never ident.ifindex or local fabric ifindex"
    );
}

/// #19319 fail-on-revert: tagged VLAN subinterfaces, native-VLAN units, RETH
/// members, HA-synced promoted sessions, tunnel-ingressed sessions, and
/// generic-XDP VLAN child netdevs must emit their resolved logical ifindex,
/// while a deleted tagged VLAN unit on ANY trunk shape (tagged-only,
/// native-VLAN, or hybrid unit-0 parent) emits `0` via `unknown_ingress_vlan`
/// instead of leaking the parent ifindex (which Go `SessionIfNamesByIfindex`
/// could alias to a sole surviving sibling unit).
#[test]
fn flush_session_deltas_rt_flow_resolves_vlan_reth_ha_and_tunnel_ifindex_19319() {
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-0"),
        ifindex: 5,
    };
    let mut forwarding = ForwardingState::default();
    // Trunk parent 6 carrying tagged units .50 (20050) and .80 (20080) — e.g. reth0.50 / reth0.80.
    forwarding.ingress_logical_ifindex.insert((6, 50), 20050);
    forwarding.ingress_logical_ifindex.insert((6, 80), 20080);
    forwarding.tagged_only_ingress_ifindexes.insert(6);
    // Generic-XDP VLAN child netdev row for child 20050 (bind_ifindex=6, vlan_id=50).
    forwarding.egress.insert(
        20050,
        EgressInterface {
            bind_ifindex: 6,
            vlan_id: 50,
            mtu: 1500,
            src_mac: [0; 6],
            zone_id: 1,
            redundancy_group: 1,
            primary_v4: None,
            primary_v6: None,
        },
    );
    // Native VLAN unit on trunk parent 7 -> logical child 20010 (parent 7 is NOT in
    // tagged_only_ingress_ifindexes because native-vlan removes it).
    forwarding.ingress_logical_ifindex.insert((7, 0), 20010);
    // Hybrid unit-0 / untagged RETH member on parent 8 -> 8 (parent 8 is NOT in
    // tagged_only_ingress_ifindexes because unit 0 removes it).
    forwarding.ingress_logical_ifindex.insert((8, 0), 8);

    // Tagged VLAN / RETH unit .50 (Open + Close).
    let vlan50_open = make_delta(
        SessionDeltaKind::Open,
        flow_key(43001, 443),
        base_metadata(6, 50, false),
        4001,
    );
    let vlan50_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(43001, 443),
        base_metadata(6, 50, false),
        4001,
    );
    // HA-promoted session whose locally-resolved #7095 identity is (parent=6, vid=80) closing after failover.
    let mut ha_promoted_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(43002, 443),
        base_metadata(6, 80, false),
        4002,
    );
    ha_promoted_close.origin = SessionOrigin::SharedPromote;
    // Native VLAN untagged arrival on parent 7 -> resolves to 20010.
    let native_open = make_delta(
        SessionDeltaKind::Open,
        flow_key(43003, 80),
        base_metadata(7, 0, false),
        4003,
    );
    // Untagged RETH member on parent 8 -> resolves to 8.
    let reth_open = make_delta(
        SessionDeltaKind::Open,
        flow_key(43004, 22),
        base_metadata(8, 0, false),
        4004,
    );
    // Tunnel-ingressed session (logical ifindex 300 already stamped by WG/GRE decap).
    let tunnel_open = make_delta(
        SessionDeltaKind::Open,
        flow_key(43005, 53),
        base_metadata(300, 0, false),
        4005,
    );
    let tunnel_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(43005, 53),
        base_metadata(300, 0, false),
        4005,
    );
    // Deleted VLAN unit (parent=6, vid=99) on tagged-only parent 6 -> 0.
    let deleted_vlan_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(43006, 443),
        base_metadata(6, 99, false),
        4006,
    );
    // Deleted tagged VLAN unit (parent=7, vid=99) on native-VLAN parent 7
    // (absent from tagged_only_ingress_ifindexes) -> 0 via unknown_ingress_vlan.
    let deleted_native_parent_vlan_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(43007, 443),
        base_metadata(7, 99, false),
        4007,
    );
    // Deleted tagged VLAN unit (parent=8, vid=99) on hybrid unit-0 parent 8
    // (absent from tagged_only_ingress_ifindexes) -> 0 via unknown_ingress_vlan.
    let deleted_hybrid_parent_vlan_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(43008, 443),
        base_metadata(8, 99, false),
        4008,
    );
    // Generic-XDP VLAN child netdev delivery: (20050, 50) is not keyed in
    // parent-indexed ingress_logical_ifindex, but egress[20050] has
    // bind_ifindex=6 != 20050 && vlan_id=50 -> admitted as 20050.
    let generic_xdp_child_open = make_delta(
        SessionDeltaKind::Open,
        flow_key(43009, 443),
        base_metadata(20050, 50, false),
        4009,
    );
    let generic_xdp_child_close = make_delta(
        SessionDeltaKind::Close,
        flow_key(43009, 443),
        base_metadata(20050, 50, false),
        4009,
    );

    let got = run_flush(
        &ident,
        &forwarding,
        &[
            vlan50_open,
            vlan50_close,
            ha_promoted_close,
            native_open,
            reth_open,
            tunnel_open,
            tunnel_close,
            deleted_vlan_close,
            deleted_native_parent_vlan_close,
            deleted_hybrid_parent_vlan_close,
            generic_xdp_child_open,
            generic_xdp_child_close,
        ],
    );
    let timeout = crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TIMEOUT;
    assert_eq!(
        got,
        vec![
            (1, 4001, 20050, 0),
            (2, 4001, 20050, timeout),
            (2, 4002, 20080, timeout),
            (1, 4003, 20010, 0),
            (1, 4004, 8, 0),
            (1, 4005, 300, 0),
            (2, 4005, 300, timeout),
            (2, 4006, 0, timeout),
            (2, 4007, 0, timeout),
            (2, 4008, 0, timeout),
            (1, 4009, 20050, 0),
            (2, 4009, 20050, timeout),
        ],
        "RT_FLOW [128:132] must carry each session's resolved logical ingress ifindex"
    );
}

/// #19319 fail-on-revert: end-to-end SessionTable lifecycle — install, GC
/// expiry, explicit clear, and policy-delete closes all preserve the session's
/// ingress metadata and emit the resolved logical ifindex through
/// `flush_session_deltas_with_local_invalidations` when `ident.ifindex` belongs
/// to another binding.
#[test]
fn flush_session_deltas_rt_flow_session_table_close_paths_preserve_ingress_19319() {
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-0"),
        ifindex: 5,
    };
    let mut forwarding = ForwardingState::default();
    forwarding.ingress_logical_ifindex.insert((6, 80), 20080);
    forwarding.tagged_only_ingress_ifindexes.insert(6);

    let mut sessions = SessionTable::new();
    let mut k_gc = flow_key(44001, 443);
    k_gc.protocol = PROTO_UDP;
    let k_clear = flow_key(44002, 443);
    let k_policy = flow_key(44003, 443);
    let k_rst = flow_key(44004, 443);
    let install_ns = 1_000_000_000u64;
    let meta = base_metadata(6, 80, false);

    assert!(sessions.install_with_protocol(
        k_gc.clone(),
        base_decision(),
        meta.clone(),
        install_ns,
        PROTO_UDP,
        0,
    ));
    assert!(sessions.install_with_protocol(
        k_clear.clone(),
        base_decision(),
        meta.clone(),
        install_ns,
        PROTO_TCP,
        0x02,
    ));
    assert!(sessions.install_with_protocol(
        k_policy.clone(),
        base_decision(),
        meta.clone(),
        install_ns,
        PROTO_TCP,
        0x02,
    ));
    assert!(sessions.install_with_protocol(
        k_rst.clone(),
        base_decision(),
        meta,
        install_ns,
        PROTO_TCP,
        0x04, // RST -> TcpCloseClass::Reset -> RT_FLOW_CLOSE_REASON_TCP_RST
    ));

    let open_deltas = sessions.drain_deltas(64);
    assert_eq!(open_deltas.len(), 4);
    let open_events = run_flush_with_invalidations(&ident, &forwarding, &open_deltas);
    assert_eq!(open_events.len(), 4);
    for &(ev_type, _, ifidx, _) in &open_events {
        assert_eq!(ev_type, 1, "expected SESSION_CREATE");
        assert_eq!(
            ifidx, 20080,
            "SESSION_CREATE must carry resolved logical VLAN ifindex 20080, not ident.ifindex 5"
        );
    }

    // 1. Explicit clear (close class 7 -> RT_FLOW_CLOSE_REASON_CLEAR).
    sessions.delete_with_control_close(&k_clear, 7);
    // 2. Policy delete (close class 8 -> RT_FLOW_CLOSE_REASON_POLICY_DELETE).
    sessions.delete_with_control_close(&k_policy, 8);
    // 3. GC timeout expiry on the UDP session (60s idle) + TCP RST expiry.
    let expired = sessions.expire_stale_entries(install_ns + 65_000_000_000);
    assert_eq!(expired.len(), 2);

    let close_deltas = sessions.drain_deltas(64);
    assert_eq!(close_deltas.len(), 4);
    let close_events = run_flush_with_invalidations(&ident, &forwarding, &close_deltas);
    assert_eq!(close_events.len(), 4);
    let mut reasons: Vec<u8> = close_events.iter().map(|&(_, _, _, r)| r).collect();
    reasons.sort_unstable();
    let mut expected_reasons = vec![
        crate::event_stream::codec::RT_FLOW_CLOSE_REASON_CLEAR,
        crate::event_stream::codec::RT_FLOW_CLOSE_REASON_POLICY_DELETE,
        crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TIMEOUT,
        crate::event_stream::codec::RT_FLOW_CLOSE_REASON_TCP_RST,
    ];
    expected_reasons.sort_unstable();
    assert_eq!(reasons, expected_reasons);
    for &(ev_type, _, ifidx, _) in &close_events {
        assert_eq!(ev_type, 2, "expected SESSION_CLOSE");
        assert_eq!(
            ifidx, 20080,
            "every SESSION_CLOSE path (clear/policy-delete/GC/TCP-RST) must carry 20080, not ident.ifindex 5"
        );
    }
}
