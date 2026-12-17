//! Campaign 2 Wave 3 regression tests for QinQ, IPv6 extension headers,
//! Stage-11 IKE/DNAT, fragment overlap domain, screen SYN-cookie, GRE counters,
//! slow-path trace deferral, cold-neighbor seed DPI, and PPTP authority
//! (#20002, #20006, #20007, #20049, #20085, #20086, #20298, #20301, #20302, #20314).

use super::dpi_stage::{DpiFwdGroupStageOutcome, run_missing_neighbor_seed_dpi};
use super::filter::{
    evaluate_non_pbr_input_filter_with_logical, input_filter_would_deny_before_screen_with_logical,
    stage11_input_filter_terminal_with_logical,
};
use super::hit_policy::meter_miss_local_input_policers_with_logical;
use super::observability::PollBatchObs;
use super::session_hit_authority::{
    HitAuthority, apply_adopted_hit_authority_with_logical, session_hit_authority_with_logical,
};
use super::vxlan_stage::build_vxlan_bvi_inner_meta;
use super::*;
use crate::afxdp::loopback_pair::refresh_loopback_peer_meta;
use crate::afxdp::mpls_stage::build_disposed_ip_meta;
use crate::afxdp::poll_stages::{
    GreDecapStage, IpsecPassthroughOutcome, SynCookieAckOutcome,
    ike_host_inbound_gate_context_with_ambiguous_and_logical,
    stage_ipsec_passthrough_check_with_scope_and_logical, stage_native_gre_decap,
    stage_screen_syn_cookie_ack_on_session_miss_with_logical,
};
use crate::afxdp::trace::{
    PacketTraceBuilder, TraceDropReason, TraceSessionConfig, TraceStageKind, TraceVerdict,
};
use crate::dpi::DpiCatalog;
use crate::filter::{FilterAction, parse_filter_state};
use crate::ip_proto::{PROTO_GRE, PROTO_TCP, PROTO_UDP};
use crate::policy::parse_policy_state;
use crate::protocol::{
    DpiConfigSnapshot, FirewallFilterSnapshot, FirewallTermSnapshot, InterfaceSnapshot,
    PolicyRuleSnapshot, PolicerSnapshot,
};
use crate::session::{SessionOrigin, SessionTable};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

fn blank_resolution(disposition: ForwardingDisposition, egress_ifindex: i32) -> ForwardingResolution {
    ForwardingResolution {
        disposition,
        local_ifindex: 0,
        egress_ifindex,
        tx_ifindex: egress_ifindex,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

fn blank_decision(disposition: ForwardingDisposition, egress_ifindex: i32) -> SessionDecision {
    SessionDecision {
        resolution: blank_resolution(disposition, egress_ifindex),
        nat: NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn blank_metadata(
    ingress_zone: u32,
    egress_zone: u32,
    ingress_ifindex: u32,
    nat_scope_ifindex: Option<i32>,
) -> SessionMetadata {
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone,
        egress_zone,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 0,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex,
    }
}

struct TestWorkerFixture {
    ident: BindingIdentity,
    binding_lookup: WorkerBindingLookup,
    mirror_targets: MirrorTargetMap,
    ha_state: BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: Arc<ShardedNeighborMap>,
    shared_sessions: Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: SharedSessionOwnerRgIndexes,
    ike_exchanges: Arc<crate::afxdp::forwarding::IkeExchangeTable>,
    local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    recent_exceptions: Arc<Mutex<ExceptionEventRing>>,
    last_resolution: Arc<Mutex<Option<ResolutionEvent>>>,
    peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>>,
    rg_epochs: [AtomicU32; crate::afxdp::flow_cache::MAX_RG_EPOCHS],
    pptp_control: Arc<crate::session::pptp_control::PptpControlInbox>,
}

impl TestWorkerFixture {
    fn new(ifindex: i32) -> Self {
        Self {
            ident: BindingIdentity {
                slot: 0,
                queue_id: 0,
                worker_id: 0,
                interface: Arc::<str>::from("ge-0-0-1"),
                ifindex,
            },
            binding_lookup: WorkerBindingLookup::default(),
            mirror_targets: MirrorTargetMap::default(),
            ha_state: BTreeMap::new(),
            dynamic_neighbors: Arc::new(ShardedNeighborMap::default()),
            shared_sessions: Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            shared_nat_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_owner_rg_indexes: SharedSessionOwnerRgIndexes::default(),
            ike_exchanges: Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new()),
            local_tunnel_deliveries: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            recent_exceptions: Arc::new(Mutex::new(ExceptionEventRing::new())),
            last_resolution: Arc::new(Mutex::new(None)),
            peer_worker_commands: Vec::new(),
            rg_epochs: std::array::from_fn(|_| AtomicU32::new(0)),
            pptp_control: Arc::new(crate::session::pptp_control::PptpControlInbox::default()),
        }
    }

    fn ctx<'a>(&'a self, forwarding: &'a ForwardingState) -> WorkerContext<'a> {
        WorkerContext {
            pptp_control: &self.pptp_control,
            ident: &self.ident,
            binding_lookup: &self.binding_lookup,
            mirror_targets: &self.mirror_targets,
            forwarding,
            ha_state: &self.ha_state,
            forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
            dynamic_neighbors: &self.dynamic_neighbors,
            neighbor_resolver: None,
            shared_sessions: &self.shared_sessions,
            shared_nat_sessions: &self.shared_nat_sessions,
            shared_forward_wire_sessions: &self.shared_forward_wire_sessions,
            shared_owner_rg_indexes: &self.shared_owner_rg_indexes,
            ike_exchanges: &self.ike_exchanges,
            slow_path: None,
            event_stream: None,
            local_tunnel_deliveries: &self.local_tunnel_deliveries,
            recent_exceptions: &self.recent_exceptions,
            last_resolution: &self.last_resolution,
            peer_worker_commands: &self.peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            rg_epochs: &self.rg_epochs,
            cold_path_sample_mask: 0xff,
        }
    }
}

fn build_ipv6_ext_l4_eth(
    ext_proto: u8,
    l4_proto: u8,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    truncated_ext: bool,
) -> Vec<u8> {
    let ext_len = if truncated_ext { 4 } else { 8 };
    let l4_len = if truncated_ext {
        0
    } else if l4_proto == PROTO_TCP {
        20
    } else {
        8
    };
    let payload_len = (ext_len + l4_len) as u16;
    let mut frame = vec![0u8; 14 + 40 + payload_len as usize];
    frame[12..14].copy_from_slice(&0x86DDu16.to_be_bytes());
    let l3 = 14;
    frame[l3] = 0x60;
    frame[l3 + 4..l3 + 6].copy_from_slice(&payload_len.to_be_bytes());
    frame[l3 + 6] = ext_proto;
    frame[l3 + 7] = 64;
    let src = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
    let dst = Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2);
    frame[l3 + 8..l3 + 24].copy_from_slice(&src.octets());
    frame[l3 + 24..l3 + 40].copy_from_slice(&dst.octets());
    let ext = l3 + 40;
    frame[ext] = l4_proto;
    frame[ext + 1] = 0; // hdr_ext_len = 0 => 8 bytes
    if !truncated_ext {
        let l4 = ext + 8;
        frame[l4..l4 + 2].copy_from_slice(&src_port.to_be_bytes());
        frame[l4 + 2..l4 + 4].copy_from_slice(&dst_port.to_be_bytes());
        if l4_proto == PROTO_TCP {
            frame[l4 + 12] = 5 << 4;
            frame[l4 + 13] = tcp_flags;
        } else {
            frame[l4 + 4..l4 + 6].copy_from_slice(&8u16.to_be_bytes());
        }
    }
    frame
}

/// #20002: VXLAN-to-IRB, MPLS-pop, and `lt-*` peer metadata builders must walk
/// IPv6 extension headers so TCP/UDP ports & protocol remain visible, and must
/// fail closed (`None`) on truncated/unresolved extension chains.
#[test]
fn ipv6_ext_header_reveals_l4_across_vxlan_mpls_and_loopback_20002() {
    let tcp_hbh = build_ipv6_ext_l4_eth(0, PROTO_TCP, 44321, 443, 0x02, false);
    let udp_dest = build_ipv6_ext_l4_eth(60, PROTO_UDP, 51820, 53, 0, false);
    let tcp_routing = build_ipv6_ext_l4_eth(43, PROTO_TCP, 50000, 80, 0x10, false);
    let truncated = build_ipv6_ext_l4_eth(0, PROTO_TCP, 44321, 443, 0x02, true);

    let base = UserspaceDpMeta {
        addr_family: libc::AF_INET6 as u8,
        ..UserspaceDpMeta::default()
    };

    // 1. VXLAN-to-IRB (`build_vxlan_bvi_inner_meta`)
    let vxlan_ok = build_vxlan_bvi_inner_meta(base, &tcp_hbh, 77)
        .expect("VXLAN-BVI must walk Hop-by-Hop to reveal TCP (#20002)");
    assert_eq!(vxlan_ok.protocol, PROTO_TCP);
    assert_eq!(vxlan_ok.l3_offset, 14);
    assert_eq!(vxlan_ok.l4_offset, 14 + 40 + 8);
    assert_eq!(vxlan_ok.payload_offset, 14 + 40 + 8 + 20);
    assert_eq!(vxlan_ok.flow_src_port, 44321);
    assert_eq!(vxlan_ok.flow_dst_port, 443);
    assert_eq!(vxlan_ok.tcp_flags, 0x02);
    assert!(
        build_vxlan_bvi_inner_meta(base, &truncated, 77).is_none(),
        "VXLAN-BVI must fail closed on truncated IPv6 ext chain"
    );

    // 2. MPLS-pop (`build_disposed_ip_meta`)
    let mpls_ok = build_disposed_ip_meta(base, &udp_dest, 14, true)
        .expect("MPLS-pop must walk DestOpts to reveal UDP (#20002)");
    assert_eq!(mpls_ok.protocol, PROTO_UDP);
    assert_eq!(mpls_ok.l4_offset, 14 + 40 + 8);
    assert_eq!(mpls_ok.payload_offset, 14 + 40 + 8 + 8);
    assert_eq!(mpls_ok.flow_src_port, 51820);
    assert_eq!(mpls_ok.flow_dst_port, 53);
    assert!(
        build_disposed_ip_meta(base, &truncated, 14, true).is_none(),
        "MPLS-pop must fail closed on truncated IPv6 ext chain"
    );

    // 3. `lt-*` peer (`refresh_loopback_peer_meta`)
    let fw = ForwardingState::default();
    let peer = LoopbackPeerEndpoint {
        peer_ifindex: 88,
        local_mac: [0x02, 0, 0, 0, 0, 1],
        peer_mac: [0x02, 0, 0, 0, 0, 2],
        admin_disabled: false,
        peer_admin_disabled: false,
        mtu: 1500,
        redundancy_group: 0,
        peer_redundancy_group: 0,
    };
    let lt_ok = refresh_loopback_peer_meta(&fw, base, &tcp_routing, peer, 1)
        .expect("lt-* peer must walk Routing(seg=0) to reveal TCP (#20002)");
    assert_eq!(lt_ok.protocol, PROTO_TCP);
    assert_eq!(lt_ok.l4_offset, 14 + 40 + 8);
    assert_eq!(lt_ok.payload_offset, 14 + 40 + 8 + 20);
    assert_eq!(lt_ok.flow_src_port, 50000);
    assert_eq!(lt_ok.flow_dst_port, 80);
    assert_eq!(lt_ok.tcp_flags, 0x10);
    assert!(
        refresh_loopback_peer_meta(&fw, base, &truncated, peer, 1).is_none(),
        "lt-* peer must fail closed on truncated IPv6 ext chain"
    );
}

fn build_qinq_ipv4_tcp(
    outer_vid: u16,
    inner_vid: u16,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    tcp_flags: u8,
) -> (Vec<u8>, UserspaceDpMeta, SessionFlow) {
    let mut frame = vec![0u8; 22 + 40];
    frame[12..14].copy_from_slice(&0x88A8u16.to_be_bytes());
    frame[14..16].copy_from_slice(&outer_vid.to_be_bytes());
    frame[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
    frame[18..20].copy_from_slice(&inner_vid.to_be_bytes());
    frame[20..22].copy_from_slice(&0x0800u16.to_be_bytes());
    let l3 = 22;
    frame[l3] = 0x45;
    frame[l3 + 2..l3 + 4].copy_from_slice(&40u16.to_be_bytes());
    frame[l3 + 8] = 64;
    frame[l3 + 9] = PROTO_TCP;
    frame[l3 + 12..l3 + 16].copy_from_slice(&src.octets());
    frame[l3 + 16..l3 + 20].copy_from_slice(&dst.octets());
    let l4 = l3 + 20;
    frame[l4..l4 + 2].copy_from_slice(&sport.to_be_bytes());
    frame[l4 + 2..l4 + 4].copy_from_slice(&dport.to_be_bytes());
    frame[l4 + 12] = 5 << 4;
    frame[l4 + 13] = tcp_flags;

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: outer_vid,
        ingress_vlan_present: 1,
        l3_offset: 22,
        l4_offset: 42,
        payload_offset: 62,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags,
        flow_src_port: sport,
        flow_dst_port: dport,
        ..UserspaceDpMeta::default()
    };
    let flow = SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(src),
            dst_ip: IpAddr::V4(dst),
            src_port: sport,
            dst_port: dport,
            routing_domain: 0,
            discriminator: Default::default(),
        },
    };
    (frame, meta, flow)
}

/// #20006: Stacked QinQ unit input filter must fire across pre-screen deny,
/// miss non-PBR evaluation, Stage-11 evaluation, and miss local policers even
/// when the physical parent has no filter attached.
#[test]
fn qinq_unit_input_filter_evaluated_on_all_paths_20006() {
    let mut fw = ForwardingState::default();
    fw.ifindex_to_zone_id.insert(10200, 1);
    fw.ifindex_to_zone_id.insert(10300, 1);
    fw.zone_id_to_name.insert(1, "trust".into());

    let filters = vec![
        FirewallFilterSnapshot {
            name: "deny-qinq".into(),
            family: "inet".into(),
            origin_family: String::new(),
            terms: vec![FirewallTermSnapshot {
                name: "t1".into(),
                action: "discard".into(),
                ..Default::default()
            }],
        },
        FirewallFilterSnapshot {
            name: "police-qinq".into(),
            family: "inet".into(),
            origin_family: String::new(),
            terms: vec![FirewallTermSnapshot {
                name: "t1".into(),
                action: "accept".into(),
                policer: "tiny".into(),
                ..Default::default()
            }],
        },
    ];
    let policers = vec![PolicerSnapshot {
        name: "tiny".into(),
        bandwidth_bps: 8,
        burst_bytes: 1,
        discard_excess: true,
        then_action: "discard".into(),
        pps_limit: 0,
        burst_packets: 0,
    }];
    let ifaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/1.200".into(),
            ifindex: 10200,
            parent_ifindex: 10,
            vlan_id: 200,
            filter_input_v4: "deny-qinq".into(),
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "ge-0/0/1.300".into(),
            ifindex: 10300,
            parent_ifindex: 10,
            vlan_id: 300,
            filter_input_v4: "police-qinq".into(),
            ..Default::default()
        },
    ];
    fw.filter_state = parse_filter_state(&filters, &policers, &ifaces, "", "")
        .expect("valid test filter state");

    let (frame, meta, flow) = build_qinq_ipv4_tcp(
        100,
        200,
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        40000,
        443,
        0x02,
    );
    let extra = crate::afxdp::frame::term_match_extra_from_frame(&frame, meta);

    // Negative control: without QinQ logical override, physical parent has no filter.
    assert!(!input_filter_would_deny_before_screen_with_logical(
        &fw,
        &frame,
        Some(&flow),
        meta,
        None,
    ));
    // Positive: with QinQ logical unit 10200, pre-screen, miss, and Stage-11 ALL discard.
    assert!(input_filter_would_deny_before_screen_with_logical(
        &fw,
        &frame,
        Some(&flow),
        meta,
        Some(10200),
    ));
    let eval = evaluate_non_pbr_input_filter_with_logical(
        &fw,
        extra,
        Some(&flow),
        meta,
        Some(10200),
        None,
        false,
        crate::filter::InputPolicerMeter::Inline,
        1_000,
    );
    assert_eq!(eval.action, FilterAction::Discard);
    let stage11 = stage11_input_filter_terminal_with_logical(
        &fw,
        extra,
        Some(&flow),
        meta,
        Some(10200),
        None,
        1_000,
    );
    assert!(matches!(stage11, Some((FilterAction::Discard, _))));

    // Policer on unit 10300 must meter & drop when logical override is 10300.
    let (verdict, policers_hit) =
        meter_miss_local_input_policers_with_logical(&fw, &frame, &flow, meta, Some(10300), 1_000);
    assert!(!policers_hit.is_empty());
    assert_eq!(verdict, super::MissLocalPolicerVerdict::Drop);

    // Flowless local-delivery verdict on QinQ unit 10300 enforces unit 10300's policer.
    let mut fl_counters = BatchCounters::default();
    let fl_verdict = super::flowless_verdict::flowless_local_delivery_verdict(
        &fw,
        None,
        extra,
        &flow,
        &flow,
        NatDecision::default(),
        meta,
        10300,
        1,
        None,
        frame.len() as u64,
        2_000,
        &mut fl_counters,
    );
    assert_eq!(
        fl_verdict,
        super::flowless_verdict::FlowlessLocalVerdict::Filtered,
        "flowless local delivery on QinQ unit 10300 must drop via unit policer (#20006)"
    );

    // Load-balancer input filter resolves stacked QinQ unit 10200 from the frame and discards.
    fw.parity.qinq_to_logical.insert((10, 100, 200), 10200);
    let fixture = TestWorkerFixture::new(10);
    let worker_ctx = fixture.ctx(&fw);
    let mut lb_tx = super::worker::WorkerTxPipeline::empty_for_test();
    let mut lb_counters = BatchCounters::default();
    assert!(
        !super::lb_stage::enforce_lb_input_filter(
            &worker_ctx,
            &mut lb_tx,
            &mut lb_counters,
            &frame,
            meta,
            &flow,
            None,
            false,
            3_000,
        ),
        "LB input filter must resolve stacked QinQ logical unit 10200 and discard (#20006)"
    );
}

/// #20007: On a QinQ trunk whose units are in different zones (contested parent),
/// session hits must be judged by the QinQ unit's zone and sibling units must
/// never spoof the admitting interface.
#[test]
fn qinq_contested_parent_zone_session_hit_authority_20007() {
    let mut fw = ForwardingState::default();
    // Parent 10 is contested (NOT in ifindex_unambiguous_zone_id).
    fw.ifindex_to_zone_id.insert(10200, 1);
    fw.ifindex_to_zone_id.insert(10300, 2);
    fw.zone_id_to_name.insert(1, "trust-a".into());
    fw.zone_id_to_name.insert(2, "trust-b".into());

    let (_frame, meta, _flow) = build_qinq_ipv4_tcp(
        100,
        200,
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        40000,
        443,
        0x10,
    );
    // Live forward_session_metadata MUST stamp nat_scope_ifindex = Some(10200)
    // when handed logical_ingress_ifindex = Some(10200) (NOT physical parent 10!).
    let md = crate::afxdp::session_glue::forward_session_metadata(
        crate::afxdp::session_glue::ForwardMetaInput {
            forwarding: &fw,
            ingress_zone: 1,
            egress_zone: 3,
            ingress_ifindex: 10,
            ingress_vlan_id: 100,
            ingress_nat_scope_ifindex: None,
            logical_ingress_ifindex: Some(10200),
            fabric_ingress: false,
            decision: blank_decision(ForwardingDisposition::ForwardCandidate, 20),
            policy_result: None,
            nat64_reverse: None,
            owner_rg_id: Some(0),
        },
    );
    assert_eq!(
        md.nat_scope_ifindex,
        Some(10200),
        "live QinQ forward_session_metadata must stamp logical unit 10200 in nat_scope_ifindex (#20007)"
    );

    // Single-tag arrival on parent 10 / outer VID 100 (logical = None, resolved to 10)
    // against a QinQ session admitted on 10200 MUST NOT wildcard on_admitting_interface!
    assert_eq!(
        session_hit_authority_with_logical(&fw, &md, SessionOrigin::ForwardFlow, meta, None, false, None),
        HitAuthority::Foreign {
            arrival_zone: 0,
            on_admitting_interface: false,
        }
    );
    // Arrival on owning unit 10200 => Owner.
    assert_eq!(
        session_hit_authority_with_logical(
            &fw,
            &md,
            SessionOrigin::ForwardFlow,
            meta,
            Some(10200),
            false,
            None,
        ),
        HitAuthority::Owner
    );
    // Arrival on sibling unit 10300 (same physical parent 10 & outer VID 100,
    // different inner unit) => Foreign with `on_admitting_interface == false`!
    assert_eq!(
        session_hit_authority_with_logical(
            &fw,
            &md,
            SessionOrigin::ForwardFlow,
            meta,
            Some(10300),
            false,
            None,
        ),
        HitAuthority::Foreign {
            arrival_zone: 2,
            on_admitting_interface: false,
        }
    );
    // If unit 10200 itself is re-zoned to zone 2, arriving on 10200 sets
    // `on_admitting_interface == true` so #9384 re-zone revocation still works.
    fw.ifindex_to_zone_id.insert(10200, 2);
    assert_eq!(
        session_hit_authority_with_logical(
            &fw,
            &md,
            SessionOrigin::ForwardFlow,
            meta,
            Some(10200),
            false,
            None,
        ),
        HitAuthority::Foreign {
            arrival_zone: 2,
            on_admitting_interface: true,
        }
    );
    // Keep reference to `apply_adopted_hit_authority_with_logical` pinned in scope.
    let _ = apply_adopted_hit_authority_with_logical;
}

/// #20085: Stage 11 IKE admission and scoped DNAT must resolve the QinQ logical
/// unit rather than the physical parent interface.
#[test]
fn stage11_ike_and_scoped_dnat_use_qinq_logical_unit_20085() {
    let mut fw = ForwardingState::default();
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(10200, 2);
    fw.ifindex_to_config_name.insert(10, "ge-0/0/1".into());
    fw.ifindex_to_config_name
        .insert(10200, "ge-0/0/1.200".into());
    fw.zone_id_to_name.insert(1, "untrust".into());
    fw.zone_id_to_name.insert(2, "vpn-qinq".into());
    let ext_v4 = Ipv4Addr::new(198, 51, 100, 77);
    fw.configured_iface_v4.insert(ext_v4);
    fw.local_v4.insert(ext_v4);
    fw.local_tables_v4
        .entry(ext_v4)
        .or_default()
        .insert("inet.0".into());
    let nat_counters = crate::nat::NatCounterStore::default();
    fw.dnat_table = crate::nat::DnatTable::from_snapshots(
        &[crate::protocol::DestinationNATRuleSnapshot {
            name: "ike-dnat-qinq".into(),
            from_zone: "vpn-qinq".into(),
            destination_address: "198.51.100.77".into(),
            destination_port: 500,
            protocol: "udp".into(),
            pool_address: "10.99.99.99".into(),
            pool_port: 500,
            ..Default::default()
        }],
        &nat_counters,
    );

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 100,
        ingress_vlan_present: 1,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        flow_src_port: 500,
        flow_dst_port: 500,
        ..UserspaceDpMeta::default()
    };
    let flow = SessionFlow {
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77)),
            src_port: 500,
            dst_port: 500,
            routing_domain: 0,
            discriminator: Default::default(),
        },
    };
    let fixture = TestWorkerFixture::new(10);
    let worker_ctx = fixture.ctx(&fw);

    // IKE host-inbound gate context resolves unit 10200 (zone 2) when given Some(10200),
    // vs parent 10 (zone 1) when None.
    let (ifx_qinq, zone_qinq, _) = ike_host_inbound_gate_context_with_ambiguous_and_logical(
        &flow,
        meta,
        Some(10200),
        None,
        None,
        1,
        &worker_ctx,
    );
    assert_eq!((ifx_qinq, zone_qinq), (10200, 2));

    let (ifx_parent, zone_parent, _) = ike_host_inbound_gate_context_with_ambiguous_and_logical(
        &flow,
        meta,
        None,
        None,
        None,
        1,
        &worker_ctx,
    );
    assert_eq!((ifx_parent, zone_parent), (10, 1));

    // Stage 11 IPsec passthrough evaluates zone-scoped transit DNAT on unit 10200
    // (`vpn-qinq`): with Some(10200) the transit DNAT matches -> NotClaimed (forwarded
    // to 10.99.99.99 instead of hijacked locally), while None misses DNAT and claims locally!
    let dummy_live = BindingLiveState::new();
    let frame = vec![0u8; 64];
    let stage_qinq = stage_ipsec_passthrough_check_with_scope_and_logical(
        Some(&flow),
        &frame,
        meta,
        Some(10200),
        None,
        None,
        None,
        None,
        &dummy_live,
        &worker_ctx,
        1_000,
        1,
    );
    assert!(
        matches!(stage_qinq, IpsecPassthroughOutcome::NotClaimed),
        "Stage 11 must honor QinQ-scoped transit DNAT instead of claiming locally (#20085)"
    );
    let stage_parent = stage_ipsec_passthrough_check_with_scope_and_logical(
        Some(&flow),
        &frame,
        meta,
        None,
        None,
        None,
        None,
        None,
        &dummy_live,
        &worker_ctx,
        1_000,
        1,
    );
    assert!(
        !matches!(stage_parent, IpsecPassthroughOutcome::NotClaimed),
        "Negative control: parent interface zone misses QinQ-scoped transit DNAT and claims locally"
    );
}

/// #20086: Fragment overlap-tracker domain must use the QinQ logical unit's VRF
/// and ambiguous fabric zone override so non-first fragments match first fragments.
#[test]
fn qinq_vrf_and_ambiguous_fabric_frag_domain_20086() {
    let mut fw = ForwardingState::default();
    let (vrf_domain, _) = crate::session::install_table_identity("vrf-red.inet.0");
    assert_ne!(vrf_domain, 0);
    fw.has_routing_domains = true;
    fw.ifindex_to_routing_domain.insert(10, 0);
    fw.ifindex_to_routing_domain.insert(10200, vrf_domain);
    fw.zone_routing_domain.insert(5, vrf_domain);

    // QinQ unit 10200 in VRF resolves to vrf_domain (not parent 10's 0).
    assert_eq!(
        crate::afxdp::forwarding::ingress_routing_domain_with_logical(&fw, 10200, None),
        vrf_domain
    );
    assert_eq!(
        crate::afxdp::forwarding::ingress_routing_domain_with_logical(&fw, 10, None),
        0
    );
    // Ambiguous fabric arrival with fabric_zone = Some(5) resolves to zone 5's domain.
    assert_eq!(
        crate::afxdp::forwarding::ingress_routing_domain_with_logical(&fw, 10, Some(5)),
        vrf_domain
    );
}

/// #20302: QinQ SYN-cookie ACK validation on session miss must resolve the
/// QinQ logical unit's screen zone rather than the physical parent.
#[test]
fn qinq_syn_cookie_ack_uses_logical_screen_zone_20302() {
    let mut fw = ForwardingState::default();
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(10200, 2);
    fw.zone_id_to_name.insert(1, "parent-zone".into());
    fw.zone_id_to_name.insert(2, "qinq-screen-zone".into());

    let mut profiles = rustc_hash::FxHashMap::default();
    profiles.insert(
        "qinq-screen-zone".to_string(),
        crate::screen::ScreenProfile {
            syn_flood_threshold: 1,
            syn_cookie: true,
            ..crate::screen::ScreenProfile::default()
        },
    );
    let mut screen_state = crate::screen::ScreenState::new();
    screen_state.update_profiles(profiles);
    screen_state.update_syn_cookie_master_key(Some([0x42; 16]));

    let (syn_frame, syn_meta, syn_flow) = build_qinq_ipv4_tcp(
        100,
        200,
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        40000,
        443,
        crate::tcp_flags::TCP_SYN,
    );
    let syn_info = crate::screen::extract_screen_info(
        &syn_frame,
        syn_meta.addr_family,
        syn_meta.protocol,
        syn_meta.tcp_flags,
        syn_meta.pkt_len,
        syn_flow.src_ip,
        syn_flow.dst_ip,
        syn_flow.forward_key.src_port,
        syn_flow.forward_key.dst_port,
        syn_meta.l3_offset as usize,
    )
    .expect("valid QinQ SYN frame");
    // Prime SYN flood past threshold=1 to engage SYN-cookie challenge on qinq-screen-zone.
    let _ = screen_state.check_packet_with_zone_id("qinq-screen-zone", 2, &syn_info, 1);
    assert!(matches!(
        screen_state.check_packet_with_zone_id("qinq-screen-zone", 2, &syn_info, 1),
        crate::screen::ScreenVerdict::SynCookieChallenge(_)
    ));

    let (mut ack_frame, ack_meta, ack_flow) = build_qinq_ipv4_tcp(
        100,
        200,
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        40000,
        443,
        crate::tcp_flags::TCP_ACK,
    );
    // Bogus ACK cookie (0xdead_beef) at TCP ack_num offset (l4_offset + 8..12).
    ack_frame[50..54].copy_from_slice(&0xdead_beefu32.to_be_bytes());
    let fixture = TestWorkerFixture::new(10);
    let worker_ctx = fixture.ctx(&fw);

    // On parent interface 10 (`parent-zone`, no screen profile): passes!
    let mut parent_counters = BatchCounters::default();
    let parent_verdict = stage_screen_syn_cookie_ack_on_session_miss_with_logical(
        Some(&ack_flow),
        &ack_frame,
        ack_meta,
        10,
        None,
        None,
        1_000_000_000,
        1,
        &mut screen_state,
        &mut parent_counters,
        &worker_ctx,
    );
    assert!(matches!(
        parent_verdict,
        crate::afxdp::poll_stages::StageOutcome::Continue(SynCookieAckOutcome::Pass)
    ));
    assert_eq!(parent_counters.screen_drops, 0);

    // On QinQ logical unit 10200 (`qinq-screen-zone`): MUST validate and DROP invalid ACK!
    let mut qinq_counters = BatchCounters::default();
    let qinq_verdict = stage_screen_syn_cookie_ack_on_session_miss_with_logical(
        Some(&ack_flow),
        &ack_frame,
        ack_meta,
        10200,
        None,
        None,
        1_000_000_000,
        1,
        &mut screen_state,
        &mut qinq_counters,
        &worker_ctx,
    );
    assert!(
        matches!(
            qinq_verdict,
            crate::afxdp::poll_stages::StageOutcome::RecycleAndContinue
        ),
        "invalid SYN-cookie ACK on QinQ unit 10200 must be dropped by qinq-screen-zone (#20302)"
    );
    assert_eq!(qinq_counters.screen_drops, 1);
}

/// #20314: `gre_reassembled_decap_refusals_total` must only count completed
/// reassembled datagram decap refusals — NOT pre-reassembly QinQ refusals or
/// sequence-rejected completed GRE frames.
#[test]
fn gre_reassembled_decap_refusals_excludes_qinq_and_seq_drops_20314() {
    let mut fw = ForwardingState::default();
    fw.gre_decap_index.insert(
        (
            libc::AF_INET,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
        ),
        vec![0],
    );

    // Build an IPv4 GRE fragment with unrecognized QinQ (outer 100 / inner 999).
    let mut qinq_frag = vec![0u8; 22 + 28];
    qinq_frag[12..14].copy_from_slice(&0x88A8u16.to_be_bytes());
    qinq_frag[14..16].copy_from_slice(&100u16.to_be_bytes());
    qinq_frag[16..18].copy_from_slice(&0x8100u16.to_be_bytes());
    qinq_frag[18..20].copy_from_slice(&999u16.to_be_bytes());
    qinq_frag[20..22].copy_from_slice(&0x0800u16.to_be_bytes());
    qinq_frag[22] = 0x45;
    qinq_frag[24..26].copy_from_slice(&28u16.to_be_bytes());
    qinq_frag[26..28].copy_from_slice(&0x1234u16.to_be_bytes());
    qinq_frag[28..30].copy_from_slice(&0x2000u16.to_be_bytes()); // MF=1, off=0
    qinq_frag[30] = 64;
    qinq_frag[31] = PROTO_GRE;
    qinq_frag[34..38].copy_from_slice(&[198, 51, 100, 1]);
    qinq_frag[38..42].copy_from_slice(&[192, 0, 2, 1]);

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        ingress_vlan_id: 100,
        ingress_vlan_present: 1,
        l3_offset: 22,
        l4_offset: 42,
        pkt_len: qinq_frag.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_GRE,
        ..UserspaceDpMeta::default()
    };

    let mut reasm = crate::afxdp::gre_reassembly::GreReassembler::new();
    let stage = stage_native_gre_decap(
        &qinq_frag,
        meta,
        &fw,
        &mut reasm,
        1_000_000_000,
        &mut |_, _| true,
    );
    assert!(matches!(stage, GreDecapStage::Buffered));
    assert_eq!(fw.gre_decap_counters.pre_reassembly_qinq_refusals(), 1);
    assert_eq!(
        fw.gre_decap_counters.reassembled_decap_refusals(),
        0,
        "QinQ fragment refusal must NOT bump reassembled_decap_refusals (#20314)"
    );
}

/// #20049: Packet trace must defer terminal verdicts until actual slow-path
/// drop/buffer/forward outcomes and record OutputFilter stage, SlowPath verdict,
/// and real CoS queue.
#[test]
fn trace_decision_defers_drop_cos_and_slow_path_20049() {
    let obs = ObservabilityHub::new();
    obs.arm_trace(TraceSessionConfig::default(), 1_000_000_000);
    let fw = ForwardingState::default();
    let sessions = SessionTable::new();
    let (_frame, meta, flow) = build_qinq_ipv4_tcp(
        100,
        200,
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        40000,
        443,
        0x02,
    );
    let decision = blank_decision(ForwardingDisposition::ForwardCandidate, 20);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let batch = PollBatchObs::begin(Some(&obs), &mut binding, 0, 1_000_000_050);

    // 1. OutputFilterDiscard -> Drop verdict with OutputFilter stage.
    let mut b1 = PacketTraceBuilder::start_from_flow(
        &obs,
        1_000_000_010,
        0,
        10,
        10,
        0,
        meta,
        &fw,
        None,
        Some(&flow),
        false,
    )
    .map(Box::new);
    batch.trace_decision_drop(
        &mut b1,
        &decision,
        Some(&flow),
        &sessions,
        false,
        None,
        TraceDropReason::OutputFilterDiscard,
    );

    // 2. Pending-neighbor buffered -> SlowPath verdict.
    let mut b2 = PacketTraceBuilder::start_from_flow(
        &obs,
        1_000_000_020,
        0,
        10,
        10,
        0,
        meta,
        &fw,
        None,
        Some(&flow),
        false,
    )
    .map(Box::new);
    batch.trace_decision_slow_path_buffered(
        &mut b2,
        &decision,
        Some(&flow),
        &sessions,
        false,
        None,
    );

    // 3. Forward with real CoS queue = 3.
    let mut b3 = PacketTraceBuilder::start_from_flow(
        &obs,
        1_000_000_030,
        0,
        10,
        10,
        0,
        meta,
        &fw,
        None,
        Some(&flow),
        false,
    )
    .map(Box::new);
    batch.trace_decision_with_cos(
        &mut b3,
        &decision,
        Some(&flow),
        &sessions,
        false,
        None,
        3,
    );
    batch.finish();

    let snap = obs.trace_snapshot(1_000_000_100);
    assert_eq!(snap.records.len(), 3);
    assert_eq!(snap.records[0].verdict, TraceVerdict::Drop);
    assert_eq!(
        snap.records[0].drop_reason,
        TraceDropReason::OutputFilterDiscard
    );
    assert!(snap.records[0].stages[..snap.records[0].stage_count as usize]
        .iter()
        .any(|s| s.stage == TraceStageKind::OutputFilter));

    assert_eq!(snap.records[1].verdict, TraceVerdict::SlowPath);

    assert_eq!(snap.records[2].verdict, TraceVerdict::Forward);
    assert_eq!(snap.records[2].egress_cos_queue, 3);
}

/// #20301: Cold-neighbor `MissingNeighborSeed` must mark `dpi_pending_appid`
/// when policy is pending AppID and enforce packet-1 DPI deny before buffering.
#[test]
fn missing_neighbor_seed_dpi_marks_pending_and_enforces_deny_20301() {
    let mut fw = ForwardingState::default();
    fw.has_dpi = true;
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "untrust".into());
    let policy_snap = vec![PolicyRuleSnapshot {
        name: "deny-pending".into(),
        from_zone: "trust".into(),
        to_zone: "untrust".into(),
        source_addresses: vec!["any".into()],
        destination_addresses: vec!["any".into()],
        applications: vec!["any".into()],
        dynamic_applications: vec!["tls".into()],
        action: "permit".into(),
        ..Default::default()
    }];
    let dpi_cfg = DpiConfigSnapshot {
        enabled: true,
        pending_action: "deny".into(),
        ..Default::default()
    };
    fw.dpi_catalog = Arc::new(DpiCatalog::from_snapshot(&dpi_cfg));
    let mut zone_map = rustc_hash::FxHashMap::default();
    zone_map.insert("trust".to_string(), 1u32);
    zone_map.insert("untrust".to_string(), 2u32);
    fw.policy = parse_policy_state("deny", &policy_snap, &zone_map);

    let (frame, meta, flow) = build_qinq_ipv4_tcp(
        100,
        200,
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        40000,
        443,
        0x02,
    );

    let mut sessions = SessionTable::new();
    let decision = blank_decision(ForwardingDisposition::MissingNeighbor, 20);
    let md = blank_metadata(1, 2, 10, None);
    assert!(sessions.install_with_protocol_with_origin(
        flow.forward_key.clone(),
        decision,
        md,
        SessionOrigin::MissingNeighborSeed,
        1_000,
        PROTO_TCP,
        0x02,
    ));
    let seed_sid = sessions.session_id_for(&flow.forward_key);

    let fixture = TestWorkerFixture::new(10);
    let worker_ctx = fixture.ctx(&fw);
    let mut dbg = DebugPollCounters::default();
    let mut batch_counters = BatchCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch_counters,
    };
    let mut tx_pipeline = super::worker::WorkerTxPipeline::empty_for_test();
    let mut revoked = Vec::new();
    let mut app_id = 0u16;

    // Packet 1 (SYN with no L7 payload): unresolved AppID under pending_appid=true
    // MUST stamp `is_dpi_pending_appid` on the seeded session so subsequent packets
    // enforce `pending-action deny`.
    let out = run_missing_neighbor_seed_dpi(
        &mut sessions,
        &mut tx_pipeline,
        &mut revoked,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        10,
        &worker_ctx,
        &mut telemetry,
        -1,
        -1,
        0,
        1,
        2,
        0,
        seed_sid,
        true,
        &flow,
        decision,
        &frame,
        meta,
        1_000,
        1,
        &mut app_id,
    );
    assert!(matches!(out, DpiFwdGroupStageOutcome::Continue));
    let (_app, _finalized, pending) = sessions.dpi_state_for(&flow.forward_key);
    assert!(
        pending,
        "cold-neighbor seed MUST carry dpi_pending_appid mark (#20301)"
    );

    // Packet 1 WITH L7 payload (HTTP GET on port 80 while policy only permits
    // dynamic_applications=["tls"] with default deny): MUST return DropPacket
    // AND tear down the seeded session before buffering into pending_neigh!
    let http_payload = b"GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n";
    let (mut http_frame, mut http_meta, http_flow) = build_qinq_ipv4_tcp(
        100,
        200,
        Ipv4Addr::new(10, 0, 1, 11),
        Ipv4Addr::new(198, 51, 100, 20),
        40001,
        80,
        crate::tcp_flags::TCP_PSH | crate::tcp_flags::TCP_ACK,
    );
    http_frame.extend_from_slice(http_payload);
    let new_ip_len = (40 + http_payload.len()) as u16;
    http_frame[24..26].copy_from_slice(&new_ip_len.to_be_bytes());
    http_meta.pkt_len = http_frame.len() as u16;
    assert!(sessions.install_with_protocol_with_origin(
        http_flow.forward_key.clone(),
        decision,
        blank_metadata(1, 2, 10, None),
        SessionOrigin::MissingNeighborSeed,
        2_000,
        PROTO_TCP,
        crate::tcp_flags::TCP_PSH | crate::tcp_flags::TCP_ACK,
    ));
    let http_sid = sessions.session_id_for(&http_flow.forward_key);
    let mut http_app = 0u16;
    let out_drop = run_missing_neighbor_seed_dpi(
        &mut sessions,
        &mut tx_pipeline,
        &mut revoked,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        10,
        &worker_ctx,
        &mut telemetry,
        -1,
        -1,
        0,
        1,
        2,
        0,
        http_sid,
        true,
        &http_flow,
        decision,
        &http_frame,
        http_meta,
        2_000,
        2,
        &mut http_app,
    );
    assert_eq!(
        out_drop,
        DpiFwdGroupStageOutcome::DropPacket,
        "packet-1 HTTP payload denied by TLS-only dynamic policy must DropPacket before pending_neigh (#20301)"
    );
    assert!(
        sessions.entry_with_origin(&http_flow.forward_key).is_none(),
        "denied packet-1 MissingNeighborSeed must be torn down from sessions (#20301)"
    );
}

/// #20298: Foreign-zone TCP/1723 arrival resolves `HitAuthority::Foreign` with
/// `on_admitting_interface: false` (runtime teardown/capture gating is pinned in
/// `c2_w3_review_regressions_tests::live_poll_descriptor_foreign_zone_pptp_cannot_teardown_or_teach_20298`).
#[test]
fn pptp_control_path_gates_on_session_hit_authority_20298() {
    let mut fw = ForwardingState::default();
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(20, 2);
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "rogue".into());

    let meta_foreign = UserspaceDpMeta {
        ingress_ifindex: 20,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        flow_dst_port: 1723,
        ..UserspaceDpMeta::default()
    };
    let md = blank_metadata(1, 3, 10, None);
    let auth = session_hit_authority_with_logical(
        &fw,
        &md,
        SessionOrigin::ForwardFlow,
        meta_foreign,
        None,
        false,
        None,
    );
    assert!(matches!(
        auth,
        HitAuthority::Foreign {
            arrival_zone: 2,
            on_admitting_interface: false,
        }
    ));
}
