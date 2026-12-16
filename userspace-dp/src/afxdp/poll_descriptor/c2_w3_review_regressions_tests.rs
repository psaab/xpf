//! Hostile-review regression tests for Campaign 2 Wave 3
//! (#20049, #20070, #20072, #20088, #20089, #20221, #20298, #20302, #20314).

use super::frag_assoc::flowbacked_no_route_requires_nat_translation;
use super::policy_revalidation::{
    destination_nat_translation_still_valid_with_hairpin,
    revalidate_zone_policy_on_session_hit_with_demotion_window,
};
use super::*;
use crate::afxdp::forwarding_build::TunnelKind;
use crate::afxdp::gre::{GRE_FLAG_KEY, GRE_FLAG_SEQUENCE};
use crate::afxdp::poll_stages::{GreDecapStage, stage_native_gre_decap};
use crate::afxdp::session_glue::teardown_tcp_rst_flow;
use crate::afxdp::trace::{TraceDropReason, TraceSessionConfig, TraceVerdict};
use crate::afxdp::types::{NeighborEntry, TunnelEndpoint};
use crate::ip_proto::{PROTO_GRE, PROTO_TCP};
use crate::nat::{NatDecision, SourceNatFlowKey, match_source_nat_for_single_rule};
use crate::policy::parse_policy_state;
use crate::protocol::{PolicyRuleSnapshot, SourceNATRuleSnapshot};
use crate::screen::{ScreenProfile, ScreenState};
use crate::session::pptp::{ControlChannelId, PptpCall};
use crate::session::{SessionDeltaKind, SessionOrigin, SessionTable};
use crate::tcp_flags::{TCP_ACK, TCP_FIN, TCP_PSH, TCP_SYN};
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};

fn tcp_flow_v4(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, domain: u32) -> SessionFlow {
    SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(src),
            dst_ip: IpAddr::V4(dst),
            src_port: sport,
            dst_port: dport,
            routing_domain: domain,
            discriminator: Default::default(),
        },
    }
}

fn egress_if(
    bind_ifindex: i32,
    vlan_id: u16,
    src_mac: [u8; 6],
    zone_id: u32,
    primary_v4: Ipv4Addr,
) -> EgressInterface {
    EgressInterface {
        bind_ifindex,
        vlan_id,
        mtu: 1500,
        src_mac,
        zone_id,
        redundancy_group: 0,
        primary_v4: Some(primary_v4),
        primary_v6: None,
    }
}

fn route_v4(prefix: &str, next_hop: Ipv4Addr, ifindex: i32) -> RouteEntryV4 {
    RouteEntryV4 {
        prefix: PrefixV4::from_net(prefix.parse().expect("valid prefix")),
        next_hops: vec![RouteNextHopV4 {
            next_hop: Some(next_hop),
            ifindex,
            logical_interface_id: 0,
            tunnel_endpoint_id: 0,
            link_down: false,
            weight: 1,
        }],
        discard: false,
        reject: false,
        flags: 0,
        next_table: String::new(),
        preference: 0,
        mtu: 0,
        rule_priority: 0,
    }
}

fn blank_decision(
    disposition: ForwardingDisposition,
    egress_ifindex: i32,
    nat: NatDecision,
) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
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
        },
        nat,
        install_table_domain: 0,
        install_table_check: 0,
    }
}

fn blank_metadata(
    ingress_zone: u32,
    egress_zone: u32,
    ingress_ifindex: u32,
    is_reverse: bool,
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
        is_reverse,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None,
    }
}

fn blank_synced_entry(
    key: SessionKey,
    decision: SessionDecision,
    metadata: SessionMetadata,
    origin: SessionOrigin,
    session_id: u64,
) -> SyncedSessionEntry {
    SyncedSessionEntry {
        key,
        decision,
        metadata,
        source_nat_static: None,
        leak_incarnation: 0,
        origin,
        protocol: PROTO_TCP,
        tcp_flags: TCP_SYN,
        generation: 0,
        session_id,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 0,
        fwd_packets: 0,
        sibling_last_seen_ns: 0,
        last_served_ns: 1,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
        created_ns: 1,
        last_activity_ns: 1,
        first_held_ns: 0,
        expires_after_ns: 0,
        seen_rg_epoch: 0,
        materialized_workers: 0,
    }
}

fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in hdr.chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_eth_ipv4_tcp(
    vlan_id: u16,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    tcp_flags: u8,
    ip_options: &[u8],
    payload: &[u8],
) -> (Vec<u8>, UserspaceDpMeta) {
    let l2_len = if vlan_id != 0 { 18 } else { 14 };
    let ip_hdr_len = 20 + ip_options.len();
    assert_eq!(ip_hdr_len % 4, 0);
    let tcp_len = 20 + payload.len();
    let total_ip_len = ip_hdr_len + tcp_len;
    let mut frame = vec![0u8; l2_len + total_ip_len];
    frame[0..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    frame[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    if vlan_id != 0 {
        frame[12..14].copy_from_slice(&0x8100u16.to_be_bytes());
        frame[14..16].copy_from_slice(&vlan_id.to_be_bytes());
        frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    } else {
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    }
    let l3 = l2_len;
    frame[l3] = 0x40 | ((ip_hdr_len / 4) as u8);
    frame[l3 + 2..l3 + 4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
    frame[l3 + 8] = 64;
    frame[l3 + 9] = PROTO_TCP;
    frame[l3 + 12..l3 + 16].copy_from_slice(&src.octets());
    frame[l3 + 16..l3 + 20].copy_from_slice(&dst.octets());
    if !ip_options.is_empty() {
        frame[l3 + 20..l3 + ip_hdr_len].copy_from_slice(ip_options);
    }
    let csum = ipv4_header_checksum(&frame[l3..l3 + ip_hdr_len]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&csum.to_be_bytes());
    let l4 = l3 + ip_hdr_len;
    frame[l4..l4 + 2].copy_from_slice(&sport.to_be_bytes());
    frame[l4 + 2..l4 + 4].copy_from_slice(&dport.to_be_bytes());
    frame[l4 + 4..l4 + 8].copy_from_slice(&1000u32.to_be_bytes());
    frame[l4 + 8..l4 + 12].copy_from_slice(&2000u32.to_be_bytes());
    frame[l4 + 12] = 5 << 4;
    frame[l4 + 13] = tcp_flags;
    frame[l4 + 14..l4 + 16].copy_from_slice(&65535u16.to_be_bytes());
    if !payload.is_empty() {
        frame[l4 + 20..l4 + 20 + payload.len()].copy_from_slice(payload);
    }
    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: l3 as u16,
        l4_offset: l4 as u16,
        payload_offset: (l4 + 20) as u16,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags,
        ingress_vlan_id: vlan_id,
        ingress_vlan_present: u8::from(vlan_id != 0),
        flow_src_port: sport,
        flow_dst_port: dport,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr[..4].copy_from_slice(&src.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&dst.octets());
    (frame, meta)
}

#[allow(clippy::too_many_arguments)]
fn run_live_descriptor(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    screen: &mut ScreenState,
    pptp: &Arc<crate::session::pptp_control::PptpControlInbox>,
    observability: Option<&ObservabilityHub>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
) -> BatchCounters {
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128usize;
    let meta_bytes = unsafe {
        std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
    };
    unsafe {
        binding
            .umem
            .area()
            .slice_mut_unchecked(frame_offset - meta_len, meta_len)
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
    let shared_sessions = Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_fwd_wire = Arc::new(Mutex::new(FastMap::default()));
    let owner_rg = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let worker_ctx = WorkerContext {
        pptp_control: pptp,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state: &ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat,
        shared_forward_wire_sessions: &shared_fwd_wire,
        shared_owner_rg_indexes: &owner_rg,
        ike_exchanges: &ike_exchanges,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area = UmemAreaHandle::from_umem(&binding.umem);
    poll_binding_process_descriptor_in_view(
        binding,
        0,
        &mut [],
        &mut [],
        &area,
        1,
        None,
        sessions,
        screen,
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
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
        PassView::current(),
        None,
        observability,
    );
    assert_eq!(
        dbg.rx, 1,
        "anti-vacuity: descriptor must reach poll body (rx={})",
        dbg.rx
    );
    assert_eq!(
        batch.metadata_packets, 1,
        "anti-vacuity: metadata must parse"
    );
    assert_eq!(
        batch.validated_packets, 1,
        "anti-vacuity: packet must pass validation"
    );
    assert_eq!(
        batch.cold().dst_mac_dropped,
        0,
        "anti-vacuity: packet must pass L2 dst MAC check"
    );
    assert_eq!(
        batch.cold().unknown_vlan_dropped,
        0,
        "anti-vacuity: packet must pass VLAN admission check"
    );
    batch
}

/// #20221: Flow-backed NoRoute NAT fence MUST detect 1:1 whole-address and
/// prefix-block static SNAT rules (not just port-mapped static SNAT).
#[test]
fn flowbacked_noroute_nat_fence_catches_whole_and_block_static_snat_20221() {
    let mut fw = ForwardingState::default();
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "untrust".into());
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(20, 2);
    fw.ifindex_unambiguous_zone_id.insert(10, 1);
    fw.ifindex_unambiguous_zone_id.insert(20, 2);
    fw.ifindex_to_config_name.insert(10, "ge-0/0/1.0".into());
    fw.ifindex_to_config_name.insert(20, "ge-0/0/2.0".into());
    fw.egress.insert(
        20,
        egress_if(20, 0, [0x02, 0, 0, 0, 0, 20], 2, Ipv4Addr::new(198, 51, 100, 1)),
    );
    let nat_counters = crate::nat::NatCounterStore::default();
    fw.static_nat = crate::nat::StaticNatTable::from_snapshots(
        &[
            crate::protocol::StaticNATRuleSnapshot {
                name: "static-1to1".into(),
                from_zone: "untrust".into(),
                external_ip: "203.0.113.50".into(),
                internal_ip: "10.0.1.10".into(),
                ..Default::default()
            },
            crate::protocol::StaticNATRuleSnapshot {
                name: "static-block".into(),
                from_zone: "untrust".into(),
                external_ip: "203.0.114.0/24".into(),
                internal_ip: "10.99.0.0/24".into(),
                ..Default::default()
            },
        ],
        &nat_counters,
    );

    let meta = UserspaceDpMeta {
        ingress_ifindex: 10,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        ..UserspaceDpMeta::default()
    };

    let whole_flow = tcp_flow_v4(
        Ipv4Addr::new(10, 0, 1, 10),
        Ipv4Addr::new(8, 8, 8, 8),
        40000,
        443,
        0,
    );
    assert!(
        flowbacked_no_route_requires_nat_translation(
            &fw,
            &whole_flow,
            meta,
            None,
            None,
            None,
            1,
            NatDecision::default(),
        ),
        "1:1 whole-address static SNAT must trigger NoRoute NAT fence (#20221)"
    );

    let block_flow = tcp_flow_v4(
        Ipv4Addr::new(10, 99, 0, 42),
        Ipv4Addr::new(8, 8, 8, 8),
        40000,
        443,
        0,
    );
    assert!(
        flowbacked_no_route_requires_nat_translation(
            &fw,
            &block_flow,
            meta,
            None,
            None,
            None,
            1,
            NatDecision::default(),
        ),
        "prefix-block static SNAT must trigger NoRoute NAT fence (#20221)"
    );

    let unrelated = tcp_flow_v4(
        Ipv4Addr::new(10, 88, 0, 42),
        Ipv4Addr::new(8, 8, 8, 8),
        40000,
        443,
        0,
    );
    assert!(!flowbacked_no_route_requires_nat_translation(
        &fw,
        &unrelated,
        meta,
        None,
        None,
        None,
        1,
        NatDecision::default(),
    ));
}

/// #20089: Split-RSS SNAT-translated reverse-only worker must match its shared
/// forward companion via `reverse_session_key`, re-resolve the live forward
/// route on simultaneous routing+policy commits, and revoke with the real
/// forward `session_id` (never `0`).
#[test]
fn split_rss_nat_reverse_policy_reval_carries_shared_sid_and_live_route_20089() {
    let mut fw = ForwardingState::default();
    fw.config_generation = 2;
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "untrust-old".into());
    fw.zone_id_to_name.insert(3, "untrust-new".into());
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(20, 2);
    fw.ifindex_to_zone_id.insert(30, 3);
    fw.ifindex_unambiguous_zone_id.insert(10, 1);
    fw.ifindex_unambiguous_zone_id.insert(20, 2);
    fw.ifindex_unambiguous_zone_id.insert(30, 3);
    fw.egress.insert(
        10,
        EgressInterface {
            bind_ifindex: 10,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0, 0, 0, 0, 1],
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 1, 1)),
            primary_v6: None,
        },
    );
    fw.egress.insert(
        20,
        EgressInterface {
            bind_ifindex: 20,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0, 0, 0, 0, 1],
            zone_id: 2,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 2, 1)),
            primary_v6: None,
        },
    );
    fw.egress.insert(
        30,
        egress_if(30, 0, [0x02, 0, 0, 0, 0, 30], 3, Ipv4Addr::new(198, 51, 100, 1)),
    );
    fw.routes_v4.insert(
        "inet.0".into(),
        vec![route_v4("198.51.100.0/24", Ipv4Addr::new(198, 51, 100, 20), 30)],
    );
    fw.neighbors.insert(
        (30, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20))),
        NeighborEntry {
            mac: [0x02, 0xaa, 0, 0, 0, 20],
        },
    );
    let mut zone_map = FxHashMap::default();
    zone_map.insert("trust".to_string(), 1u32);
    zone_map.insert("untrust-old".to_string(), 2u32);
    zone_map.insert("untrust-new".to_string(), 3u32);
    fw.policy = parse_policy_state(
        "deny",
        &[
            PolicyRuleSnapshot {
                name: "permit-old".into(),
                from_zone: "trust".into(),
                to_zone: "untrust-old".into(),
                source_addresses: vec!["any".into()],
                destination_addresses: vec!["any".into()],
                applications: vec!["any".into()],
                action: "permit".into(),
                ..Default::default()
            },
            PolicyRuleSnapshot {
                name: "deny-new".into(),
                from_zone: "trust".into(),
                to_zone: "untrust-new".into(),
                source_addresses: vec!["any".into()],
                destination_addresses: vec!["any".into()],
                applications: vec!["any".into()],
                action: "deny".into(),
                ..Default::default()
            },
        ],
        &zone_map,
    );

    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        src_port: 40000,
        dst_port: 443,
        routing_domain: 0,
        discriminator: Default::default(),
    };
    let snat = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 55))),
        rewrite_src_port: Some(22222),
        ..NatDecision::default()
    };
    let rev_key = crate::session::reverse_session_key(&fwd_key, snat);
    let rev_nat = snat.reverse(fwd_key.src_ip, fwd_key.dst_ip, fwd_key.src_port, fwd_key.dst_port);
    let rev_flow = tcp_flow_v4(
        Ipv4Addr::new(198, 51, 100, 20),
        Ipv4Addr::new(203, 0, 113, 55),
        443,
        22222,
        0,
    );
    let fwd_dec = blank_decision(ForwardingDisposition::ForwardCandidate, 20, snat);
    let rev_dec = blank_decision(ForwardingDisposition::ForwardCandidate, 10, rev_nat);
    let fwd_md = blank_metadata(1, 2, 10, false);
    let rev_md = blank_metadata(2, 1, 20, true);

    let mut sessions = SessionTable::new();
    sessions.set_policy_revalidation_gen(1);
    assert!(sessions.install_with_protocol_with_origin(
        rev_key.clone(),
        rev_dec,
        rev_md.clone(),
        SessionOrigin::SharedPromote,
        1,
        PROTO_TCP,
        TCP_ACK,
    ));
    let rev_sid = sessions.session_id_for(&rev_key);
    assert_ne!(rev_sid, 0);
    sessions.set_policy_revalidation_gen(2);
    let _ = sessions.drain_deltas(16);

    let shared_sessions = Arc::new(crate::afxdp::ShardedSharedSessions::new());
    shared_sessions.insert(
        fwd_key.clone(),
        blank_synced_entry(
            fwd_key.clone(),
            fwd_dec,
            fwd_md,
            SessionOrigin::LocalMiss,
            rev_sid,
        ),
    );
    let meta = UserspaceDpMeta {
        ingress_ifindex: 20,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        ..UserspaceDpMeta::default()
    };
    let ha_state = BTreeMap::new();
    let dyn_neigh = Arc::new(crate::afxdp::ShardedNeighborMap::default());

    let revocation = revalidate_zone_policy_on_session_hit_with_demotion_window(
        &fw,
        -1,
        -1,
        &mut sessions,
        &rev_key,
        &rev_md,
        rev_dec,
        Some(&rev_flow),
        meta,
        false,
        false,
        &ha_state,
        &dyn_neigh,
        20_000,
        2,
        20,
        0,
        SessionOrigin::SharedPromote,
        None,
        false,
        Some(&shared_sessions),
    )
    .expect("SNAT split-RSS reverse-only hit MUST re-resolve live route and revoke (#20089)");
    assert_eq!(revocation.canonical_key.as_ref(), Some(&fwd_key));
    assert_eq!(revocation.shared_session_id, rev_sid);

    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_fwd_wire = Arc::new(Mutex::new(FastMap::default()));
    let owner_rg = SharedSessionOwnerRgIndexes::default();
    let sibling_q = Arc::new(crate::afxdp::WorkerCommandQueue::new());
    let peer_cmds = vec![sibling_q.clone()];
    let mut cmds_map = BTreeMap::new();
    cmds_map.insert(1u32, sibling_q.clone());
    let cmds_by_id = crate::afxdp::WorkerCommandQueues::new(cmds_map);
    crate::afxdp::session_glue::delete_terminal_filtered_session_with_options_and_id(
        &mut sessions,
        crate::afxdp::bpf_map::SteeringMap::unshared_for_test(-1),
        crate::afxdp::session_glue::SharedSessionRefs {
            sessions: &shared_sessions,
            nat_sessions: &shared_nat,
            forward_wire_sessions: &shared_fwd_wire,
            owner_rg_indexes: &owner_rg,
            peer_worker_commands: &peer_cmds,
            worker_commands_by_id: &cmds_by_id,
            conntrack: crate::afxdp::session_glue::ConntrackFds { v4: -1, v6: -1 },
            tick: crate::afxdp::session_glue::Tick::from_ns(20_000),
        },
        &fw,
        &fwd_key,
        revocation.decision,
        &revocation.metadata,
        revocation.origin,
        0,
        revocation.allocation_conflict,
        revocation.shared_session_id,
    );
    assert!(shared_sessions.get_cloned(&fwd_key).is_none());
    let closes: Vec<_> = sessions
        .drain_deltas(16)
        .into_iter()
        .filter(|d| d.kind == SessionDeltaKind::Close)
        .collect();
    assert_eq!(closes.len(), 1);
    assert_eq!(
        closes[0].session_id, rev_sid,
        "Close delta must carry shared forward session_id, never 0 (#20089)"
    );
    assert!(!sibling_q.is_empty_fast());
}

/// #20070: MPLS VRF fallback consumes `mpls_vrf_disposition`, so `mpls_vrf_applied`
/// captured beforehand must preserve MPLS VRF > pool `routing-instance` precedence.
#[test]
fn mpls_vrf_fallback_beats_pool_routing_instance_20070() {
    let fw = ForwardingState::default();
    let (mpls_domain, _) = crate::session::install_table_identity("vrf-mpls");
    let mut mpls_vrf_disposition = Some(("vrf-mpls.inet.0".to_string(), mpls_domain));
    let route_override = crate::afxdp::forwarding::RouteOverride::None;
    let pbr_matched = false;
    let mpls_vrf_applied = !pbr_matched
        && !matches!(route_override, crate::afxdp::forwarding::RouteOverride::Drop)
        && mpls_vrf_disposition.is_some();
    let out = crate::afxdp::mpls_stage::apply_mpls_vrf_fallback(
        route_override,
        pbr_matched,
        &mut mpls_vrf_disposition,
        &fw,
    );
    assert!(mpls_vrf_disposition.is_none());
    assert!(mpls_vrf_applied);
    assert!(matches!(
        out,
        crate::afxdp::forwarding::RouteOverride::Table { ref table, .. } if table == "vrf-mpls.inet.0"
    ));
}

/// #20088: Reply-direction RST must NOT promote `second_hit` when the forward
/// slot at `reverse_session_key` belongs to an unrelated newer Flow B incarnation.
#[test]
fn reply_rst_does_not_promote_unrelated_flow_b_on_tuple_reuse_20088() {
    let fw = ForwardingState::default();
    let rev_a_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10)),
        src_port: 443,
        dst_port: 40000,
        routing_domain: 0,
        discriminator: Default::default(),
    };
    let fwd_b_key = crate::session::reverse_session_key(&rev_a_key, NatDecision::default());
    let nat_b = NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99))),
        rewrite_src_port: Some(55555),
        ..NatDecision::default()
    };
    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin(
        rev_a_key.clone(),
        blank_decision(ForwardingDisposition::ForwardCandidate, 10, NatDecision::default()),
        blank_metadata(2, 1, 20, true),
        SessionOrigin::SharedPromote,
        1,
        PROTO_TCP,
        TCP_ACK,
    ));
    assert!(sessions.install_with_protocol_with_origin(
        fwd_b_key.clone(),
        blank_decision(ForwardingDisposition::ForwardCandidate, 20, nat_b),
        blank_metadata(1, 2, 10, false),
        SessionOrigin::LocalMiss,
        2,
        PROTO_TCP,
        TCP_SYN,
    ));
    assert_ne!(
        sessions.session_id_for(&rev_a_key),
        sessions.session_id_for(&fwd_b_key)
    );

    let shared_sessions = Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_fwd_wire = Arc::new(Mutex::new(FastMap::default()));
    let owner_rg = SharedSessionOwnerRgIndexes::default();
    let peer_cmds: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
    let cmds_by_id = crate::afxdp::empty_worker_commands_by_id();
    let mut left = Vec::new();
    let mut current = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    let mut right = Vec::new();
    let mut pending = Vec::new();
    let mut recycles = Vec::new();

    teardown_tcp_rst_flow(
        &mut left,
        &mut current,
        &mut right,
        &mut sessions,
        &shared_sessions,
        &shared_nat,
        &shared_fwd_wire,
        &owner_rg,
        &peer_cmds,
        &rev_a_key,
        NatDecision::default(),
        &mut pending,
        &mut recycles,
        &[],
        &fw,
        &cmds_by_id,
        0,
        3,
    );
    assert!(sessions.entry_with_origin(&rev_a_key).is_none());
    assert!(
        sessions.entry_with_origin(&fwd_b_key).is_some(),
        "Unrelated newer Flow B forward entry MUST NOT be promoted or torn down (#20088)"
    );
}

/// #20072: Persistent-NAT `Denied` must fail closed without falling through to
/// `lookup_automatic_hairpin`.
#[test]
fn persistent_nat_denied_does_not_fallthrough_to_hairpin_reval_20072() {
    let mut fw = ForwardingState::default();
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "untrust".into());
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(20, 2);
    fw.ifindex_unambiguous_zone_id.insert(10, 1);
    fw.ifindex_unambiguous_zone_id.insert(20, 2);
    fw.ifindex_to_config_name.insert(10, "ge-0/0/1.0".into());
    fw.ifindex_to_config_name.insert(20, "ge-0/0/2.0".into());
    fw.source_nat_rules = crate::nat::parse_source_nat_rules(&[SourceNATRuleSnapshot {
        name: "pnat-strict".into(),
        from_zone: "trust".into(),
        to_zone: "untrust".into(),
        source_addresses: vec!["100.64.0.0/16".into()],
        pool_name: "p-strict".into(),
        pool_addresses: vec!["203.0.113.10/32".into()],
        port_low: 21000,
        port_high: 21063,
        persistent_nat: true,
        persistent_nat_permit: "target-host-port".into(),
        ..Default::default()
    }]);
    let mut counter = None;
    let sub_b_nat = match_source_nat_for_single_rule(
        &fw.iface_nat_allocators,
        &fw.source_nat_rules[0],
        SourceNatFlowKey {
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 20)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port: 8080,
            dst_port: 443,
            routing_scope: 0,
        },
        1_000,
        0,
        &mut counter,
    )
    .expect("pnat alloc");
    let mapped_port = sub_b_nat.rewrite_src_port.expect("mapped port");

    // Inbound from untrust (ifindex 20) from a NON-permitted remote 198.51.100.55:50000
    // against strict target-host-port persistent NAT (which permits ONLY 8.8.8.8:443):
    // MUST return Denied and MUST NOT fall through to dnat_table or lookup_automatic_hairpin!
    let denied_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 55)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
        src_port: 50000,
        dst_port: mapped_port,
        routing_domain: 0,
        discriminator: Default::default(),
    };
    assert_eq!(
        super::cgnat::persistent_nat_destination_for_revalidation(
            &fw,
            &denied_key,
            2_000,
            "untrust",
            "ge-0/0/2.0",
            "",
            "trust",
            false,
        ),
        super::cgnat::PersistentNatRevalOutcome::Denied
    );
    let dnat_dec = blank_decision(
        ForwardingDisposition::ForwardCandidate,
        10,
        NatDecision {
            rewrite_dst: Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 20))),
            rewrite_dst_port: Some(8080),
            ..NatDecision::default()
        },
    );
    let md = blank_metadata(2, 1, 20, false);
    assert_eq!(
        destination_nat_translation_still_valid_with_hairpin(
            &fw,
            &dnat_dec,
            &md,
            &denied_key,
            2_000,
            None,
            false,
        ),
        (false, None),
        "Persistent-NAT Denied must fail closed without falling through to automatic hairpin (#20072)"
    );
}

/// #20314: RFC 2890 sequence-window drops on completed reassembled GRE frames
/// return `GreDecapStage::SeqDropped` with `reassembled_decap_refusals() == 0`,
/// whereas a genuine completed-datagram decap refusal (e.g. corrupt inner IP)
/// bumps `reassembled_decap_refusals() == 1`.
#[test]
fn gre_reassembled_seq_drop_and_genuine_decap_refusal_counters_20314() {
    let outer_src = Ipv4Addr::new(198, 51, 100, 2);
    let outer_dst = Ipv4Addr::new(198, 51, 100, 1);
    let mut fw = ForwardingState::default();
    fw.tunnel_endpoints.insert(
        1,
        TunnelEndpoint {
            id: 1,
            logical_ifindex: 500,
            mtu: 1476,
            interface_label: "gr-0/0/0.0".into(),
            interface: "gr-0/0/0.0".into(),
            redundancy_group: 0,
            mode: "gre".into(),
            kind: TunnelKind::Gre,
            outer_family: libc::AF_INET,
            source: IpAddr::V4(outer_dst),
            destination: IpAddr::V4(outer_src),
            key: 0x1234_5678,
            ttl: 64,
            clear_dont_fragment_bit: false,
            transport_table: "inet.0".into(),
            wg_listen_port: 0,
            wg_local_privkey: Default::default(),
            wg_peers: Vec::new(),
        },
    );
    fw.tunnel_endpoint_by_ifindex.insert(500, 1);
    fw.gre_decap_index
        .insert((libc::AF_INET, IpAddr::V4(outer_dst), IpAddr::V4(outer_src)), vec![1]);
    fw.parity
        .gre_seq_states
        .insert(1, Arc::new(GreSequenceState::new()));
    fw.ifindex_to_zone_id.insert(10, 2);
    fw.ifindex_unambiguous_zone_id.insert(10, 2);
    fw.ifindex_to_zone_id.insert(500, 1);
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "untrust".into());
    fw.local_v4.insert(outer_dst);
    fw.egress
        .insert(10, egress_if(10, 0, [0x02, 0, 0, 0, 0, 10], 2, outer_dst));
    fw.routes_v4
        .insert("inet.0".into(), vec![route_v4("198.51.100.0/24", outer_src, 10)]);
    fw.neighbors.insert(
        (10, IpAddr::V4(outer_src)),
        NeighborEntry {
            mac: [0x02, 0xaa, 0, 0, 0, 2],
        },
    );

    let make_gre_frags = |ip_id: u16, gre_seq: u32, inner_version_ihl: u8| -> (Vec<u8>, Vec<u8>) {
        // GRE header: flags (K | S) + proto 0x0800 + 4-byte key + 4-byte seq = 12 bytes
        // Inner IPv4 payload: 28 bytes (20 IPv4 + 8 UDP) => total GRE payload = 40 bytes.
        let mut gre_payload = vec![0u8; 40];
        let flags = GRE_FLAG_KEY | GRE_FLAG_SEQUENCE;
        gre_payload[0..2].copy_from_slice(&flags.to_be_bytes());
        gre_payload[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
        gre_payload[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        gre_payload[8..12].copy_from_slice(&gre_seq.to_be_bytes());
        // Inner IPv4 packet at offset 12
        gre_payload[12] = inner_version_ihl;
        gre_payload[14..16].copy_from_slice(&28u16.to_be_bytes());
        gre_payload[20] = 64;
        gre_payload[21] = 17;
        gre_payload[24..28].copy_from_slice(&[10, 0, 1, 1]);
        gre_payload[28..32].copy_from_slice(&[10, 0, 2, 1]);
        let csum = ipv4_header_checksum(&gre_payload[12..32]);
        gre_payload[22..24].copy_from_slice(&csum.to_be_bytes());
        gre_payload[32..34].copy_from_slice(&40000u16.to_be_bytes());
        gre_payload[34..36].copy_from_slice(&53u16.to_be_bytes());
        gre_payload[36..38].copy_from_slice(&8u16.to_be_bytes());

        let build_frag = |chunk: &[u8], frag_off_field: u16| -> Vec<u8> {
            let mut f = vec![0u8; 14 + 20 + chunk.len()];
            f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
            f[14] = 0x45;
            f[16..18].copy_from_slice(&((20 + chunk.len()) as u16).to_be_bytes());
            f[18..20].copy_from_slice(&ip_id.to_be_bytes());
            f[20..22].copy_from_slice(&frag_off_field.to_be_bytes());
            f[22] = 64;
            f[23] = PROTO_GRE;
            f[26..30].copy_from_slice(&outer_src.octets());
            f[30..34].copy_from_slice(&outer_dst.octets());
            let ocsum = ipv4_header_checksum(&f[14..34]);
            f[24..26].copy_from_slice(&ocsum.to_be_bytes());
            f[34..].copy_from_slice(chunk);
            f
        };
        // Frag 1: 16 bytes (MF=1, off=0); Frag 2: 24 bytes (MF=0, off=2 => 16 bytes)
        (build_frag(&gre_payload[..16], 0x2000), build_frag(&gre_payload[16..], 2))
    };
    let meta_for = |f: &[u8]| UserspaceDpMeta {
        ingress_ifindex: 10,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: f.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_GRE,
        ..UserspaceDpMeta::default()
    };

    let mut reasm = crate::afxdp::gre_reassembly::GreReassembler::new();
    // 1. First valid reassembled GRE packet (seq=1) -> Decapped.
    let (f1a, f1b) = make_gre_frags(0x1001, 1, 0x45);
    assert!(matches!(
        stage_native_gre_decap(&f1a, meta_for(&f1a), &fw, &mut reasm, 100, &mut |_, _| true),
        GreDecapStage::Buffered
    ));
    assert!(matches!(
        stage_native_gre_decap(&f1b, meta_for(&f1b), &fw, &mut reasm, 101, &mut |_, _| true),
        GreDecapStage::Decapped(_, _)
    ));
    assert_eq!(fw.gre_decap_counters.reassembled_decap_refusals(), 0);

    // 2. Duplicate reassembled GRE packet (seq=1 again) -> SeqDropped, NOT refusal!
    let (f2a, f2b) = make_gre_frags(0x1002, 1, 0x45);
    assert!(matches!(
        stage_native_gre_decap(&f2a, meta_for(&f2a), &fw, &mut reasm, 200, &mut |_, _| true),
        GreDecapStage::Buffered
    ));
    assert!(
        matches!(
            stage_native_gre_decap(&f2b, meta_for(&f2b), &fw, &mut reasm, 201, &mut |_, _| true),
            GreDecapStage::SeqDropped
        ),
        "duplicate RFC 2890 sequence on reassembled GRE must return SeqDropped (#20314)"
    );
    assert_eq!(
        fw.gre_decap_counters.reassembled_decap_refusals(),
        0,
        "sequence drop must NOT increment gre_reassembled_decap_refusals_total (#20314)"
    );

    // 3. Valid new seq=2 but malformed inner IPv4 (version=0x35) -> genuine decap refusal!
    let (f3a, f3b) = make_gre_frags(0x1003, 2, 0x35);
    assert!(matches!(
        stage_native_gre_decap(&f3a, meta_for(&f3a), &fw, &mut reasm, 300, &mut |_, _| true),
        GreDecapStage::Buffered
    ));
    assert!(matches!(
        stage_native_gre_decap(&f3b, meta_for(&f3b), &fw, &mut reasm, 301, &mut |_, _| true),
        GreDecapStage::Buffered
    ));
    assert_eq!(
        fw.gre_decap_counters.reassembled_decap_refusals(),
        1,
        "genuine completed-datagram decap refusal must bump reassembled_decap_refusals (#20314)"
    );
}

/// #20302: Live descriptor-level regression test driving `poll_binding_process_descriptor_in_view`.
/// Physical parent (ifindex 10, zone `wan`) has NO screen profile, while VLAN 50
/// logical unit (ifindex 1050, zone `lan`) has `source_route: true`.
/// Mutating `poll_descriptor/mod.rs:2296` back to `meta.ingress_ifindex as i32`
/// causes this test to FAIL immediately (`screen_drops == 0`).
#[test]
fn live_poll_descriptor_vlan_unit_uses_logical_screen_zone_20302() {
    let mut fw = ForwardingState::default();
    fw.zone_id_to_name.insert(1, "wan".into());
    fw.zone_id_to_name.insert(2, "lan".into());
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(1050, 2);
    fw.ifindex_unambiguous_zone_id.insert(1050, 2);
    fw.ingress_logical_ifindex.insert((10, 50), 1050);
    fw.egress.insert(
        1050,
        egress_if(10, 50, [0x02, 0, 0, 0, 0, 1], 2, Ipv4Addr::new(10, 0, 50, 1)),
    );

    let mut profiles = FxHashMap::default();
    profiles.insert(
        "lan".to_string(),
        ScreenProfile {
            source_route: true,
            ..ScreenProfile::default()
        },
    );
    let mut screen = ScreenState::new();
    screen.update_profiles(profiles);

    // IPv4 LSRR option (type 0x83, len 7, ptr 4, hop 10.0.0.1, + 1 NOP pad = 8 bytes).
    let lsrr_opt = [0x83u8, 7, 4, 10, 0, 0, 1, 0x01];
    let (frame, mut meta) = build_eth_ipv4_tcp(
        50,
        Ipv4Addr::new(10, 0, 50, 10),
        Ipv4Addr::new(198, 51, 100, 20),
        40000,
        443,
        TCP_SYN,
        &lsrr_opt,
        &[],
    );
    meta.ingress_ifindex = 10;
    meta.ingress_zone = 1; // physical parent zone (NO screen)

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let mut sessions = SessionTable::new();
    let pptp = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let counters = run_live_descriptor(
        &mut binding,
        &mut sessions,
        &fw,
        &mut screen,
        &pptp,
        None,
        &frame,
        meta,
        1_000_000_000,
    );
    assert_eq!(
        counters.screen_drops, 1,
        "live poll loop must evaluate VLAN-50 logical unit's screen zone (`lan`), not parent (`wan`) (#20302)"
    );
}

/// #20298: Live descriptor-level regression test verifying that a foreign-zone
/// TCP/1723 FIN or control payload on a live PPTP tuple neither tears down the
/// owner zone's PPTP call associations nor enqueues into `pptp_control`.
#[test]
fn live_poll_descriptor_foreign_zone_pptp_cannot_teardown_or_teach_20298() {
    let src = Ipv4Addr::new(10, 0, 1, 10);
    let dst = Ipv4Addr::new(198, 51, 100, 20);
    let mut fw = ForwardingState::default();
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "rogue".into());
    fw.zone_id_to_name.insert(3, "untrust".into());
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(20, 2);
    fw.ifindex_to_zone_id.insert(30, 3);
    fw.ifindex_unambiguous_zone_id.insert(10, 1);
    fw.ifindex_unambiguous_zone_id.insert(20, 2);
    fw.ifindex_unambiguous_zone_id.insert(30, 3);
    fw.egress.insert(
        10,
        egress_if(10, 0, [0x02, 0, 0, 0, 0, 1], 1, Ipv4Addr::new(10, 0, 1, 1)),
    );
    fw.egress.insert(
        20,
        egress_if(20, 0, [0x02, 0, 0, 0, 0, 1], 2, Ipv4Addr::new(10, 0, 2, 1)),
    );
    fw.egress.insert(
        30,
        egress_if(30, 0, [0x02, 0, 0, 0, 0, 30], 3, Ipv4Addr::new(198, 51, 100, 1)),
    );
    fw.routes_v4
        .insert("inet.0".into(), vec![route_v4("198.51.100.0/24", dst, 30)]);
    fw.neighbors.insert(
        (30, IpAddr::V4(dst)),
        NeighborEntry {
            mac: [0x02, 0xbb, 0, 0, 0, 20],
        },
    );
    let mut zone_map = FxHashMap::default();
    zone_map.insert("trust".to_string(), 1u32);
    zone_map.insert("rogue".to_string(), 2u32);
    zone_map.insert("untrust".to_string(), 3u32);
    fw.policy = parse_policy_state(
        "permit",
        &[PolicyRuleSnapshot {
            name: "permit-all".into(),
            from_zone: "rogue".into(),
            to_zone: "untrust".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            action: "permit".into(),
            ..Default::default()
        }],
        &zone_map,
    );
    fw.tcp_no_sequence_check = true;
    fw.alg_disable_flags = 0;
    fw.pptp_epoch = 1;

    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        src_port: 49152,
        dst_port: 1723,
        routing_domain: 0,
        discriminator: Default::default(),
    };
    let mut fwd_dec = blank_decision(ForwardingDisposition::ForwardCandidate, 30, NatDecision::default());
    fwd_dec.resolution.next_hop = Some(IpAddr::V4(dst));
    fwd_dec.resolution.neighbor_mac = Some([0x02, 0xbb, 0, 0, 0, 20]);
    fwd_dec.resolution.src_mac = Some([0x02, 0, 0, 0, 0, 30]);
    fwd_dec.resolution.route_mtu = 1500;
    let owner_md = blank_metadata(1, 3, 10, false);

    let mut sessions = SessionTable::new();
    assert!(sessions.install_with_protocol_with_origin(
        fwd_key.clone(),
        fwd_dec,
        owner_md,
        SessionOrigin::ForwardFlow,
        1,
        PROTO_TCP,
        TCP_ACK,
    ));
    let channel = ControlChannelId::new(IpAddr::V4(src), 49152, IpAddr::V4(dst), 1723);
    sessions
        .pptp_mut()
        .install(
            PptpCall::new(IpAddr::V4(src), 0x1111, IpAddr::V4(dst), 0x2222),
            channel,
            1,
        )
        .expect("install owner PPTP call");

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 20, 0);
    let mut screen = ScreenState::new();
    let pptp = Arc::new(crate::session::pptp_control::PptpControlInbox::default());

    // 1. Foreign-zone (ifindex 20 / zone `rogue`) TCP/1723 FIN must NOT tear down owner call!
    let (fin_frame, mut fin_meta) =
        build_eth_ipv4_tcp(0, src, dst, 49152, 1723, TCP_FIN | TCP_ACK, &[], &[]);
    fin_meta.ingress_ifindex = 20;
    fin_meta.ingress_zone = 2;
    let _ = run_live_descriptor(
        &mut binding,
        &mut sessions,
        &fw,
        &mut screen,
        &pptp,
        None,
        &fin_frame,
        fin_meta,
        2_000_000_000,
    );
    assert!(
        sessions.pptp().resolve(IpAddr::V4(src), 0x1111).is_some(),
        "foreign-zone TCP/1723 FIN MUST NOT tear down owner zone's PPTP call (#20298)"
    );

    // 2. Foreign-zone TCP/1723 Outgoing-Call-Reply payload must NOT enqueue into pptp_control!
    let ctrl_payload =
        crate::session::pptp_control::fixtures_7699::outgoing_call_reply(0x9999, 0x8888, 1);
    let (data_frame, mut data_meta) =
        build_eth_ipv4_tcp(0, src, dst, 49152, 1723, TCP_PSH | TCP_ACK, &[], &ctrl_payload);
    data_meta.ingress_ifindex = 20;
    data_meta.ingress_zone = 2;
    let data_counters = run_live_descriptor(
        &mut binding,
        &mut sessions,
        &fw,
        &mut screen,
        &pptp,
        None,
        &data_frame,
        data_meta,
        3_000_000_000,
    );
    assert_eq!(
        data_counters.session_hits, 1,
        "foreign-zone PPTP packet must actually reach session-hit path (#20298)"
    );
    assert!(
        !pptp.has_any_channel_state(),
        "foreign-zone TCP/1723 control payload MUST NOT teach calls into pptp_control (#20298)"
    );

    // 3. Positive control: OWNER-zone (ifindex 10 / zone `trust`) TCP/1723 control payload
    // DOES enqueue into pptp_control, and OWNER-zone FIN DOES tear down the PPTP call!
    let mut owner_binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let mut owner_data_meta = data_meta;
    owner_data_meta.ingress_ifindex = 10;
    owner_data_meta.ingress_zone = 1;
    let _ = run_live_descriptor(
        &mut owner_binding,
        &mut sessions,
        &fw,
        &mut screen,
        &pptp,
        None,
        &data_frame,
        owner_data_meta,
        4_000_000_000,
    );
    assert!(
        pptp.has_any_channel_state(),
        "positive control: owner-zone TCP/1723 control payload MUST enqueue into pptp_control"
    );
    let mut owner_fin_meta = fin_meta;
    owner_fin_meta.ingress_ifindex = 10;
    owner_fin_meta.ingress_zone = 1;
    let _ = run_live_descriptor(
        &mut owner_binding,
        &mut sessions,
        &fw,
        &mut screen,
        &pptp,
        None,
        &fin_frame,
        owner_fin_meta,
        5_000_000_000,
    );
    assert!(
        sessions.pptp().resolve(IpAddr::V4(src), 0x1111).is_none(),
        "positive control: owner-zone TCP/1723 FIN MUST tear down owner PPTP call"
    );
}

/// #20049: Live descriptor-level regression test verifying that a policy-denied
/// packet entering `'missing_neighbor` commits `TraceDropReason::PolicyDeny`
/// (and NOT `TraceDropReason::MissingNeighbor`).
#[test]
fn live_poll_descriptor_missing_neighbor_policy_deny_records_policy_deny_trace_20049() {
    let src = Ipv4Addr::new(10, 0, 1, 10);
    let dst = Ipv4Addr::new(198, 51, 100, 99);
    let mut fw = ForwardingState::default();
    fw.zone_id_to_name.insert(1, "trust".into());
    fw.zone_id_to_name.insert(2, "untrust".into());
    fw.ifindex_to_zone_id.insert(10, 1);
    fw.ifindex_to_zone_id.insert(20, 2);
    fw.ifindex_unambiguous_zone_id.insert(10, 1);
    fw.ifindex_unambiguous_zone_id.insert(20, 2);
    fw.egress.insert(
        10,
        egress_if(10, 0, [0x02, 0, 0, 0, 0, 1], 1, Ipv4Addr::new(10, 0, 1, 1)),
    );
    fw.egress.insert(
        20,
        egress_if(20, 0, [0x02, 0, 0, 0, 0, 20], 2, Ipv4Addr::new(198, 51, 100, 1)),
    );
    // Route points to 198.51.100.99 with NO neighbor entry -> ForwardingDisposition::MissingNeighbor.
    fw.routes_v4
        .insert("inet.0".into(), vec![route_v4("198.51.100.0/24", dst, 20)]);
    let mut zone_map = FxHashMap::default();
    zone_map.insert("trust".to_string(), 1u32);
    zone_map.insert("untrust".to_string(), 2u32);
    fw.policy = parse_policy_state(
        "deny",
        &[PolicyRuleSnapshot {
            name: "deny-all".into(),
            from_zone: "trust".into(),
            to_zone: "untrust".into(),
            source_addresses: vec!["any".into()],
            destination_addresses: vec!["any".into()],
            applications: vec!["any".into()],
            action: "deny".into(),
            ..Default::default()
        }],
        &zone_map,
    );

    let obs = ObservabilityHub::new();
    obs.arm_trace(TraceSessionConfig::default(), 1_000_000_000);
    let (frame, mut meta) = build_eth_ipv4_tcp(0, src, dst, 40000, 443, TCP_SYN, &[], &[]);
    meta.ingress_ifindex = 10;
    meta.ingress_zone = 1;

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 10, 0);
    let mut sessions = SessionTable::new();
    let mut screen = ScreenState::new();
    let pptp = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let _ = run_live_descriptor(
        &mut binding,
        &mut sessions,
        &fw,
        &mut screen,
        &pptp,
        Some(&obs),
        &frame,
        meta,
        1_000_000_050,
    );

    let snap = obs.trace_snapshot(1_000_000_100);
    assert_eq!(snap.records.len(), 1, "expected 1 packet trace record (#20049)");
    assert_eq!(snap.records[0].verdict, TraceVerdict::Drop);
    assert_eq!(
        snap.records[0].drop_reason,
        TraceDropReason::PolicyDeny,
        "policy-denied packet inside 'missing_neighbor must record PolicyDeny, not MissingNeighbor (#20049)"
    );
}
