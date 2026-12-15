//! #19812 fail-on-revert tests for zero-overhead armed-only BVI/IRB capture taps.

use super::*;
use crate::afxdp::stage_profile::{OBS_BIT_CAPTURE, ObservabilityHub};
use crate::l2::{
    L2IngressAction, L3ToBviAction, SharedL2Runtime, build::build_l2_state, evaluate_l2_ingress,
    evaluate_l3_to_bvi_egress,
};
use crate::protocol::{
    BridgeDomainSnapshot, BridgeMemberSnapshot, ConfigSnapshot, InterfaceSnapshot,
};

fn build_eth_ipv4_udp(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: Option<u16>,
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(18 + 20 + 8 + payload.len());
    pkt.extend_from_slice(&dst_mac);
    pkt.extend_from_slice(&src_mac);
    if let Some(vid) = vlan_id {
        pkt.extend_from_slice(&0x8100u16.to_be_bytes());
        pkt.extend_from_slice(&(vid & 0x0fff).to_be_bytes());
    }
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    let total_len = (20 + 8 + payload.len()) as u16;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17; // UDP
    ip[12..16].copy_from_slice(&src_ip);
    ip[16..20].copy_from_slice(&dst_ip);
    pkt.extend_from_slice(&ip);
    let udp_len = (8 + payload.len()) as u16;
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(payload);
    pkt
}

#[test]
fn bvi_capture_taps_record_ingress_and_egress_with_vlan_strip_19812() {
    let obs = ObservabilityHub::new();
    assert_eq!(obs.any_armed_mask() & OBS_BIT_CAPTURE, 0);

    let bvi_mac = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x00];
    let host_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let irb100 = 60100;
    let irb200 = 60200;

    let tagged_in = build_eth_ipv4_udp(
        bvi_mac,
        host_mac,
        Some(100),
        [10, 100, 0, 10],
        [198, 51, 100, 5],
        40000,
        5353,
        b"irb-in-19812",
    );
    let routed_out = build_eth_ipv4_udp(
        host_mac,
        bvi_mac,
        None,
        [198, 51, 100, 5],
        [10, 100, 0, 10],
        5353,
        40000,
        b"irb-out-19812",
    );

    // Disarmed fast path must record zero packets.
    capture_bvi_in(Some(&obs), 0, 0, irb100, &tagged_in, 1_000_000_000);
    capture_bvi_out(Some(&obs), 0, 0, irb100, &routed_out, 1_000_001_000);
    assert_eq!(obs.any_armed_mask() & OBS_BIT_CAPTURE, 0);

    // Arm capture scoped strictly to irb.100 (ifindex 60100), both directions.
    let mut filter = CaptureFilter::default();
    filter.direction_mask = CAP_DIR_BOTH;
    filter.ifindexes[0] = irb100;
    filter.ifindex_count = 1;
    let cfg = CaptureSessionConfig {
        filter,
        snaplen: 256,
        max_packets: 16,
        timeout_secs: 30,
        ring_capacity: 32,
        lease_timeout_ns: DEFAULT_CAPTURE_LEASE_TIMEOUT_NS,
    };
    let sid = obs
        .arm_capture(cfg, 2, 2_000_000_000)
        .expect("arm irb.100 capture");
    assert_ne!(obs.any_armed_mask() & OBS_BIT_CAPTURE, 0);

    // Trigger matching irb.100 ingress (tagged) + egress (untagged), plus unrelated irb.200 & phys port.
    capture_bvi_in(Some(&obs), 0, 1, irb100, &tagged_in, 2_000_100_000);
    capture_bvi_in(Some(&obs), 0, 1, irb200, &tagged_in, 2_000_200_000);
    capture_bvi_out(Some(&obs), 1, 2, irb100, &routed_out, 2_000_300_000);
    capture_bvi_out(Some(&obs), 1, 2, 10, &routed_out, 2_000_400_000);

    let drained = obs
        .drain_capture(Some(sid), 16, 2_001_000_000)
        .expect("drain");
    assert_eq!(
        drained.packets.len(),
        2,
        "capture scoped to irb.100 must capture exactly irb.100 ingress + egress"
    );

    let rx_pkt = drained
        .packets
        .iter()
        .find(|p| p.direction == CAP_DIR_RX)
        .expect("missing irb.100 ingress packet");
    assert_eq!(rx_pkt.ifindex, irb100);
    assert_eq!(rx_pkt.link_type, LINKTYPE_ETHERNET);
    assert_eq!(
        u16::from_be_bytes([rx_pkt.data[12], rx_pkt.data[13]]),
        0x0800,
        "BVI ingress capture must normalize outer 802.1Q tag to untagged Ethernet"
    );
    assert_eq!(&rx_pkt.data[0..6], &bvi_mac);
    assert_eq!(&rx_pkt.data[6..12], &host_mac);

    let tx_pkt = drained
        .packets
        .iter()
        .find(|p| p.direction == CAP_DIR_TX)
        .expect("missing irb.100 egress packet");
    assert_eq!(tx_pkt.ifindex, irb100);
    assert_eq!(tx_pkt.link_type, LINKTYPE_ETHERNET);
    assert_eq!(tx_pkt.data, routed_out);

    assert!(obs.disarm_capture(Some(sid)));
    assert_eq!(obs.any_armed_mask() & OBS_BIT_CAPTURE, 0);
}

#[test]
fn bvi_capture_filter_enforces_direction_proto_ip_and_port_19812() {
    let obs = ObservabilityHub::new();
    let bvi_mac = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x00];
    let host_mac = [0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
    let irb100 = 60100;

    let mut filter = CaptureFilter::default();
    filter.direction_mask = CAP_DIR_TX;
    filter.ifindexes[0] = irb100;
    filter.ifindex_count = 1;
    filter.proto = 17; // UDP
    filter.dst_port = 9999;
    filter.host = CapturePrefixFilter::parse("10.100.0.0/24").expect("parse prefix");

    let cfg = CaptureSessionConfig {
        filter,
        snaplen: 256,
        max_packets: 16,
        timeout_secs: 30,
        ring_capacity: 16,
        lease_timeout_ns: DEFAULT_CAPTURE_LEASE_TIMEOUT_NS,
    };
    let sid = obs
        .arm_capture(cfg, 1, 5_000_000_000)
        .expect("arm filtered capture");

    let matching_tx = build_eth_ipv4_udp(
        host_mac,
        bvi_mac,
        None,
        [198, 51, 100, 5],
        [10, 100, 0, 22],
        41234,
        9999,
        b"match",
    );
    let wrong_port_tx = build_eth_ipv4_udp(
        host_mac,
        bvi_mac,
        None,
        [198, 51, 100, 5],
        [10, 100, 0, 22],
        41234,
        8888,
        b"wrong-port",
    );
    let wrong_ip_tx = build_eth_ipv4_udp(
        host_mac,
        bvi_mac,
        None,
        [198, 51, 100, 5],
        [10, 200, 0, 22],
        41234,
        9999,
        b"wrong-ip",
    );

    // Direction mismatch (RX when only TX armed).
    capture_bvi_in(Some(&obs), 0, 0, irb100, &matching_tx, 5_000_100_000);
    // Port mismatch.
    capture_bvi_out(Some(&obs), 0, 0, irb100, &wrong_port_tx, 5_000_200_000);
    // Prefix mismatch.
    capture_bvi_out(Some(&obs), 0, 0, irb100, &wrong_ip_tx, 5_000_300_000);
    // Exact match.
    capture_bvi_out(Some(&obs), 0, 0, irb100, &matching_tx, 5_000_400_000);

    let drained = obs
        .drain_capture(Some(sid), 16, 5_001_000_000)
        .expect("drain");
    assert_eq!(drained.packets.len(), 1);
    assert_eq!(drained.packets[0].direction, CAP_DIR_TX);
    assert_eq!(drained.packets[0].data, matching_tx);
}

#[test]
fn bvi_l2_ingress_and_l3_egress_flow_captures_both_directions_19812() {
    let bvi_mac = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x00];
    let host_mac = [0x00, 0x16, 0x3e, 0x11, 0x22, 0x33];
    let irb_ifindex = 60100;

    let ifaces = vec![
        InterfaceSnapshot {
            name: "ge-0/0/1.0".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 10,
            parent_ifindex: 10,
            mtu: 1500,
            link_up: Some(true),
            ..Default::default()
        },
        InterfaceSnapshot {
            name: "irb.100".into(),
            linux_name: "irb.100".into(),
            ifindex: irb_ifindex,
            mtu: 1500,
            link_up: Some(true),
            ..Default::default()
        },
    ];
    let bds = vec![BridgeDomainSnapshot {
        name: "bd100".into(),
        vlan_ids: vec![100],
        routing_interface: "irb.100".into(),
        irb_ifindex,
        bvi_mac: "02:bf:bd:00:01:00".into(),
        members: vec![BridgeMemberSnapshot {
            name: "ge-0/0/1.0".into(),
            linux_name: "ge-0-0-1".into(),
            ifindex: 10,
            bind_ifindex: 10,
            vlan_id: 0,
            mtu: 1500,
            link_up: Some(true),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let snap = ConfigSnapshot {
        interfaces: ifaces,
        bridge_domains: bds,
        ..Default::default()
    };
    let l2_rt = SharedL2Runtime::new();
    let l2_state = build_l2_state(&snap, &l2_rt);
    l2_rt.reconcile_state(&l2_state, 1_000_000_000);

    let obs = ObservabilityHub::new();
    let mut filter = CaptureFilter::default();
    filter.direction_mask = CAP_DIR_BOTH;
    filter.ifindexes[0] = irb_ifindex;
    filter.ifindex_count = 1;
    let sid = obs
        .arm_capture(
            CaptureSessionConfig {
                filter,
                ..Default::default()
            },
            1,
            2_000_000_000,
        )
        .expect("arm");

    // 1. L2 -> L3 ingress into IRB (learns host_mac in BD and terminates onto irb_ifindex).
    let in_eth = build_eth_ipv4_udp(
        bvi_mac,
        host_mac,
        None,
        [10, 100, 0, 50],
        [203, 0, 113, 9],
        50000,
        443,
        b"l2-to-l3",
    );
    match evaluate_l2_ingress(&l2_state, &l2_rt, 10, 0, &in_eth, 2_000_100_000, |_| true) {
        L2IngressAction::BviTerminate {
            irb_ifindex: got_ifx,
            untagged_frame,
            ..
        } => {
            assert_eq!(got_ifx, irb_ifindex);
            let slice = untagged_frame.as_deref().unwrap_or(&in_eth);
            capture_bvi_in(Some(&obs), 0, 0, got_ifx, slice, 2_000_100_000);
        }
        other => panic!("expected BviTerminate, got {other:?}"),
    }

    // 2. L3 -> L2 egress from IRB back to learned host_mac.
    let out_eth = build_eth_ipv4_udp(
        host_mac,
        bvi_mac,
        None,
        [203, 0, 113, 9],
        [10, 100, 0, 50],
        443,
        50000,
        b"l3-to-l2",
    );
    match evaluate_l3_to_bvi_egress(
        &l2_state,
        &l2_rt,
        irb_ifindex,
        &out_eth,
        2_000_200_000,
        |_| true,
    ) {
        L3ToBviAction::UnicastTx(_) => {
            capture_bvi_out(Some(&obs), 0, 0, irb_ifindex, &out_eth, 2_000_200_000);
        }
        other => panic!("expected UnicastTx from BVI egress, got {other:?}"),
    }

    let drained = obs
        .drain_capture(Some(sid), 16, 2_001_000_000)
        .expect("drain");
    assert_eq!(drained.packets.len(), 2);
    assert_eq!(drained.packets[0].direction, CAP_DIR_RX);
    assert_eq!(drained.packets[0].ifindex, irb_ifindex);
    assert_eq!(drained.packets[0].data, in_eth);
    assert_eq!(drained.packets[1].direction, CAP_DIR_TX);
    assert_eq!(drained.packets[1].ifindex, irb_ifindex);
    assert_eq!(drained.packets[1].data, out_eth);
}

fn build_eth_arp_request(
    dst_mac: [u8; 6],
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_ip: [u8; 4],
) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(42);
    pkt.extend_from_slice(&dst_mac);
    pkt.extend_from_slice(&sender_mac);
    pkt.extend_from_slice(&0x0806u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // Ethernet
    pkt.extend_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    pkt.push(6);
    pkt.push(4);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ARP Request
    pkt.extend_from_slice(&sender_mac);
    pkt.extend_from_slice(&sender_ip);
    pkt.extend_from_slice(&[0u8; 6]);
    pkt.extend_from_slice(&target_ip);
    pkt
}

fn build_vxlan_ipv4_pkt(
    outer_src_ip: [u8; 4],
    outer_dst_ip: [u8; 4],
    vni: u32,
    inner_eth: &[u8],
) -> Vec<u8> {
    let mut vx = Vec::with_capacity(8 + inner_eth.len());
    vx.extend_from_slice(&[
        0x08,
        0,
        0,
        0,
        ((vni >> 16) & 0xff) as u8,
        ((vni >> 8) & 0xff) as u8,
        (vni & 0xff) as u8,
        0,
    ]);
    vx.extend_from_slice(inner_eth);
    build_eth_ipv4_udp(
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x20],
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x21],
        None,
        outer_src_ip,
        outer_dst_ip,
        55123,
        4789,
        &vx,
    )
}

fn make_bvi_test_worker_ctx<'a>(
    ident: &'a crate::afxdp::BindingIdentity,
    binding_lookup: &'a crate::afxdp::WorkerBindingLookup,
    mirror_targets: &'a crate::afxdp::MirrorTargetMap,
    forwarding: &'a crate::afxdp::ForwardingState,
    ha_state: &'a std::collections::BTreeMap<i32, crate::afxdp::HAGroupRuntime>,
    dynamic_neighbors: &'a std::sync::Arc<crate::afxdp::ShardedNeighborMap>,
    pptp_control: &'a std::sync::Arc<crate::session::pptp_control::PptpControlInbox>,
    shared_sessions: &'a std::sync::Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &'a std::sync::Arc<
        std::sync::Mutex<
            crate::afxdp::FastMap<crate::session::SessionKey, crate::afxdp::SyncedSessionEntry>,
        >,
    >,
    shared_forward_wire_sessions: &'a std::sync::Arc<
        std::sync::Mutex<
            crate::afxdp::FastMap<crate::session::SessionKey, crate::afxdp::SyncedSessionEntry>,
        >,
    >,
    shared_owner_rg_indexes: &'a crate::afxdp::SharedSessionOwnerRgIndexes,
    ike_exchanges: &'a crate::afxdp::forwarding::SharedIkeExchangeTable,
    local_tunnel_deliveries: &'a std::sync::Arc<
        arc_swap::ArcSwap<std::collections::BTreeMap<i32, crate::afxdp::LocalTunnelDelivery>>,
    >,
    recent_exceptions: &'a std::sync::Arc<
        std::sync::Mutex<crate::afxdp::disposition::ExceptionEventRing>,
    >,
    last_resolution: &'a std::sync::Arc<std::sync::Mutex<Option<crate::afxdp::ResolutionEvent>>>,
    peer_worker_commands: &'a [std::sync::Arc<crate::afxdp::WorkerCommandQueue>],
    rg_epochs: &'a std::sync::Arc<[std::sync::atomic::AtomicU32; crate::afxdp::MAX_RG_EPOCHS]>,
) -> crate::afxdp::WorkerContext<'a> {
    crate::afxdp::WorkerContext {
        pptp_control,
        ident,
        binding_lookup,
        mirror_targets,
        forwarding,
        ha_state,
        forwarding_active_rgs: &crate::afxdp::types::EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        ike_exchanges,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries,
        recent_exceptions,
        last_resolution,
        peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs,
        cold_path_sample_mask: 0xff,
    }
}

#[test]
fn bvi_pipeline_l2_ingress_and_l3_egress_capture_live_19812() {
    use crate::afxdp::cos::redirect_pool::PooledBuffer;
    use crate::afxdp::poll_descriptor::BatchHaTable;
    use crate::afxdp::poll_descriptor::l2_bridge::{
        L2PollOutcome, dispatch_l3_to_bvi_forward, try_handle_l2_ingress,
    };
    use crate::afxdp::poll_descriptor::observability::PollBatchObs;
    use crate::afxdp::{
        BindingWorker, ForwardingDisposition, ForwardingResolution, PendingForwardFrame,
        PendingForwardRequest, UserspaceDpMeta, XdpDesc,
    };
    use crate::protocol::InterfaceAddressSnapshot;
    use std::sync::{Arc, Mutex};

    let bvi_mac = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x00];
    let host_mac = [0x00, 0x16, 0x3e, 0x55, 0x66, 0x77];
    let irb_ifindex = 60100;
    let member_ifindex = 10;

    let snap = ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/1.0".into(),
                linux_name: "ge-0-0-1".into(),
                ifindex: member_ifindex,
                parent_ifindex: member_ifindex,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "irb.100".into(),
                linux_name: "irb.100".into(),
                ifindex: irb_ifindex,
                mtu: 1500,
                link_up: Some(true),
                hardware_addr: "02:bf:bd:00:01:00".into(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.100.0.1/24".into(),
                    scope: 0,
                    primary: true,
                }],
                ..Default::default()
            },
        ],
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            routing_interface: "irb.100".into(),
            irb_ifindex,
            bvi_mac: "02:bf:bd:00:01:00".into(),
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/1.0".into(),
                linux_name: "ge-0-0-1".into(),
                ifindex: member_ifindex,
                bind_ifindex: member_ifindex,
                vlan_id: 0,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    };
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);

    let obs = Arc::new(ObservabilityHub::new());
    let mut filter = CaptureFilter::default();
    filter.direction_mask = CAP_DIR_BOTH;
    filter.ifindexes[0] = irb_ifindex;
    filter.ifindex_count = 1;
    let sid = obs
        .arm_capture(
            CaptureSessionConfig {
                filter,
                max_packets: 16,
                ..Default::default()
            },
            2,
            2_000_000_000,
        )
        .expect("arm irb.100 capture");

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, member_ifindex, 0);
    binding.telemetry.observability = Some(Arc::clone(&obs));
    let ident = binding.identity();
    let binding_lookup = crate::afxdp::WorkerBindingLookup::default();
    let mirror_targets = crate::afxdp::MirrorTargetMap::default();
    let ha_state = std::collections::BTreeMap::new();
    let batch_ha = BatchHaTable::from_map(&ha_state);
    let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::default());
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let shared_sessions = Arc::new(crate::afxdp::shared_ops::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(crate::afxdp::FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(crate::afxdp::FastMap::default()));
    let shared_owner_rg_indexes = crate::afxdp::SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(arc_swap::ArcSwap::from_pointee(
        std::collections::BTreeMap::new(),
    ));
    let recent_exceptions = Arc::new(Mutex::new(
        crate::afxdp::disposition::ExceptionEventRing::default(),
    ));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let rg_epochs = Arc::new(std::array::from_fn(|_| {
        std::sync::atomic::AtomicU32::new(1)
    }));
    let worker_ctx = make_bvi_test_worker_ctx(
        &ident,
        &binding_lookup,
        &mirror_targets,
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        &pptp_control,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &ike_exchanges,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &last_resolution,
        &peer_worker_commands,
        &rg_epochs,
    );

    let obs_batch = PollBatchObs::begin(Some(obs.as_ref()), &mut binding, 0, 2_000_100_000);
    let mut meta = UserspaceDpMeta::default();
    meta.ingress_ifindex = member_ifindex as u32;

    // 1. Live `try_handle_l2_ingress` BviTerminate (learns host_mac + taps capture_bvi_in).
    let in_eth = build_eth_ipv4_udp(
        bvi_mac,
        host_mac,
        None,
        [10, 100, 0, 50],
        [203, 0, 113, 9],
        50000,
        443,
        b"live-l2-in",
    );
    let mut empty_left: Vec<BindingWorker> = Vec::new();
    let mut empty_right: Vec<BindingWorker> = Vec::new();
    let out1 = try_handle_l2_ingress(
        &mut empty_left,
        member_ifindex,
        0,
        &mut binding.tx_pipeline,
        binding.live.as_ref(),
        &mut empty_right,
        &in_eth,
        meta,
        2_000_100_000,
        2,
        &batch_ha,
        &obs_batch,
        &worker_ctx,
    );
    assert!(matches!(
        out1,
        L2PollOutcome::BviTerminate {
            irb_ifindex: got, ..
        } if got == irb_ifindex
    ));

    // 2. Live `try_handle_l2_ingress` ARP request for BVI IP -> captures BOTH RX request and TX reply.
    let arp_req = build_eth_arp_request([0xff; 6], host_mac, [10, 100, 0, 50], [10, 100, 0, 1]);
    let out2 = try_handle_l2_ingress(
        &mut empty_left,
        member_ifindex,
        0,
        &mut binding.tx_pipeline,
        binding.live.as_ref(),
        &mut empty_right,
        &arp_req,
        meta,
        2_000_200_000,
        2,
        &batch_ha,
        &obs_batch,
        &worker_ctx,
    );
    assert!(matches!(out2, L2PollOutcome::Consumed));

    // 3. Live `dispatch_l3_to_bvi_forward` UnicastTx -> taps capture_bvi_out.
    let out_eth = build_eth_ipv4_udp(
        host_mac,
        bvi_mac,
        None,
        [203, 0, 113, 9],
        [10, 100, 0, 50],
        443,
        50000,
        b"live-l3-out",
    );
    let mut req = PendingForwardRequest {
        target_ifindex: irb_ifindex,
        target_binding_index: None,
        ingress_queue_id: 0,
        desc: XdpDesc {
            addr: 0,
            len: out_eth.len() as u32,
            options: 0,
        },
        meta: meta.into(),
        decision: crate::session::SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: irb_ifindex,
                tx_ifindex: irb_ifindex,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: Some(host_mac),
                src_mac: Some(bvi_mac),
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 1500,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        nat64_reverse: None,
        apply_nat_on_fabric: false,
        expected_ports: None,
        flow_key: None,
        cos_queue_id: None,
        cos_tx_selection_resolved: false,
        dscp_rewrite: None,
        frame: PendingForwardFrame::Prebuilt(PooledBuffer::from(out_eth.clone())),
        overlap_admissions: None,
    };
    let ingress_area = crate::afxdp::UmemAreaHandle::from_umem(&binding.umem);
    dispatch_l3_to_bvi_forward(
        &mut empty_left,
        &mut binding,
        &mut empty_right,
        &ingress_area,
        &mut req,
        0,
        2_000_300_000,
        &forwarding,
        &ident,
        &recent_exceptions,
        Some(&dynamic_neighbors),
    );

    let drained = obs
        .drain_capture(Some(sid), 16, 2_001_000_000)
        .expect("drain");
    assert_eq!(
        drained.packets.len(),
        4,
        "expected BviTerminate RX, ARP RX, ARP TX reply, and L3->BVI TX"
    );
    assert_eq!(drained.packets[0].direction, CAP_DIR_RX);
    assert_eq!(drained.packets[0].data, in_eth);
    assert_eq!(drained.packets[1].direction, CAP_DIR_RX);
    assert_eq!(drained.packets[1].data, arp_req);
    assert_eq!(drained.packets[2].direction, CAP_DIR_TX);
    assert_eq!(
        u16::from_be_bytes([drained.packets[2].data[12], drained.packets[2].data[13]]),
        0x0806
    );
    assert_eq!(drained.packets[3].direction, CAP_DIR_TX);
    assert_eq!(drained.packets[3].data, out_eth);
}

#[test]
fn bvi_pipeline_vxlan_ingress_captures_bvi_and_overlay_reply_19812() {
    use crate::afxdp::poll_descriptor::BatchHaTable;
    use crate::afxdp::poll_descriptor::l2_bridge::L2PollOutcome;
    use crate::afxdp::poll_descriptor::observability::PollBatchObs;
    use crate::afxdp::poll_descriptor::vxlan_stage::try_handle_vxlan_ingress;
    use crate::afxdp::{BindingWorker, UserspaceDpMeta};
    use crate::protocol::{BridgeVxlanSnapshot, InterfaceAddressSnapshot, NeighborSnapshot};
    use std::sync::{Arc, Mutex};

    let bvi_mac = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x00];
    let remote_host_mac = [0x00, 0x16, 0x3e, 0xaa, 0xbb, 0xcc];
    let irb_ifindex = 60100;
    let underlay_ifindex = 20;

    let snap = ConfigSnapshot {
        interfaces: vec![
            InterfaceSnapshot {
                name: "ge-0/0/2.0".into(),
                linux_name: "ge-0-0-2".into(),
                ifindex: underlay_ifindex,
                parent_ifindex: underlay_ifindex,
                mtu: 1600,
                link_up: Some(true),
                hardware_addr: "02:00:00:00:00:20".into(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.255.0.1/24".into(),
                    scope: 0,
                    primary: true,
                }],
                ..Default::default()
            },
            InterfaceSnapshot {
                name: "irb.100".into(),
                linux_name: "irb.100".into(),
                ifindex: irb_ifindex,
                mtu: 1500,
                link_up: Some(true),
                hardware_addr: "02:bf:bd:00:01:00".into(),
                addresses: vec![InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.100.0.1/24".into(),
                    scope: 0,
                    primary: true,
                }],
                ..Default::default()
            },
        ],
        neighbors: vec![NeighborSnapshot {
            ifindex: underlay_ifindex,
            family: "inet".into(),
            ip: "10.255.0.2".into(),
            mac: "02:00:00:00:00:21".into(),
            state: "reachable".into(),
            ..Default::default()
        }],
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            routing_interface: "irb.100".into(),
            irb_ifindex,
            bvi_mac: "02:bf:bd:00:01:00".into(),
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10100,
                local_vtep: "10.255.0.1".into(),
                dst_port: 4789,
                static_remote_vteps: vec!["10.255.0.2".into()],
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let forwarding = crate::afxdp::forwarding_build::build_forwarding_state(&snap);

    let obs = Arc::new(ObservabilityHub::new());
    let mut filter = CaptureFilter::default();
    filter.direction_mask = CAP_DIR_BOTH;
    filter.ifindexes[0] = irb_ifindex;
    filter.ifindex_count = 1;
    let sid = obs
        .arm_capture(
            CaptureSessionConfig {
                filter,
                max_packets: 16,
                ..Default::default()
            },
            2,
            3_000_000_000,
        )
        .expect("arm vxlan irb.100 capture");

    let mut binding = BindingWorker::new_for_mirror_test(0, 0, underlay_ifindex, 0);
    binding.telemetry.observability = Some(Arc::clone(&obs));
    let ident = binding.identity();
    let binding_lookup = crate::afxdp::WorkerBindingLookup::default();
    let mirror_targets = crate::afxdp::MirrorTargetMap::default();
    let ha_state = std::collections::BTreeMap::new();
    let batch_ha = BatchHaTable::from_map(&ha_state);
    let dynamic_neighbors = Arc::new(crate::afxdp::ShardedNeighborMap::default());
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let shared_sessions = Arc::new(crate::afxdp::shared_ops::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(crate::afxdp::FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(crate::afxdp::FastMap::default()));
    let shared_owner_rg_indexes = crate::afxdp::SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(arc_swap::ArcSwap::from_pointee(
        std::collections::BTreeMap::new(),
    ));
    let recent_exceptions = Arc::new(Mutex::new(
        crate::afxdp::disposition::ExceptionEventRing::default(),
    ));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let rg_epochs = Arc::new(std::array::from_fn(|_| {
        std::sync::atomic::AtomicU32::new(1)
    }));
    let worker_ctx = make_bvi_test_worker_ctx(
        &ident,
        &binding_lookup,
        &mirror_targets,
        &forwarding,
        &ha_state,
        &dynamic_neighbors,
        &pptp_control,
        &shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        &ike_exchanges,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &last_resolution,
        &peer_worker_commands,
        &rg_epochs,
    );

    let obs_batch = PollBatchObs::begin(Some(obs.as_ref()), &mut binding, 0, 3_000_100_000);
    let mut meta = UserspaceDpMeta::default();
    meta.ingress_ifindex = underlay_ifindex as u32;
    meta.payload_offset = 42;
    let mut empty_left: Vec<BindingWorker> = Vec::new();
    let mut empty_right: Vec<BindingWorker> = Vec::new();

    // 1. VXLAN-encapsulated unicast IPv4 to BVI MAC -> BviTerminate + capture_bvi_in.
    let inner_ip = build_eth_ipv4_udp(
        bvi_mac,
        remote_host_mac,
        None,
        [10, 100, 0, 99],
        [198, 51, 100, 4],
        44444,
        443,
        b"vxlan-bvi-in",
    );
    let vx_ip = build_vxlan_ipv4_pkt([10, 255, 0, 2], [10, 255, 0, 1], 10100, &inner_ip);
    let out1 = try_handle_vxlan_ingress(
        &mut empty_left,
        underlay_ifindex,
        0,
        &mut binding.tx_pipeline,
        binding.live.as_ref(),
        &mut empty_right,
        &vx_ip,
        meta,
        underlay_ifindex,
        3_000_100_000,
        3,
        &batch_ha,
        &obs_batch,
        &worker_ctx,
    );
    assert!(matches!(
        out1,
        L2PollOutcome::BviTerminate {
            irb_ifindex: got, ..
        } if got == irb_ifindex
    ));

    // 2. VXLAN-encapsulated unicast ARP request to BVI MAC -> BviOverlayReply captures BOTH in & out.
    let inner_arp =
        build_eth_arp_request(bvi_mac, remote_host_mac, [10, 100, 0, 99], [10, 100, 0, 1]);
    let vx_arp = build_vxlan_ipv4_pkt([10, 255, 0, 2], [10, 255, 0, 1], 10100, &inner_arp);
    let out2 = try_handle_vxlan_ingress(
        &mut empty_left,
        underlay_ifindex,
        0,
        &mut binding.tx_pipeline,
        binding.live.as_ref(),
        &mut empty_right,
        &vx_arp,
        meta,
        underlay_ifindex,
        3_000_200_000,
        3,
        &batch_ha,
        &obs_batch,
        &worker_ctx,
    );
    assert!(matches!(out2, L2PollOutcome::Consumed));

    // 3. VXLAN-encapsulated broadcast ARP request -> FloodLocalTx bvi_overlay_reply captures BOTH in & out.
    let bcast_arp = build_eth_arp_request(
        [0xff; 6],
        remote_host_mac,
        [10, 100, 0, 99],
        [10, 100, 0, 1],
    );
    let vx_bcast = build_vxlan_ipv4_pkt([10, 255, 0, 2], [10, 255, 0, 1], 10100, &bcast_arp);
    let out3 = try_handle_vxlan_ingress(
        &mut empty_left,
        underlay_ifindex,
        0,
        &mut binding.tx_pipeline,
        binding.live.as_ref(),
        &mut empty_right,
        &vx_bcast,
        meta,
        underlay_ifindex,
        3_000_300_000,
        3,
        &batch_ha,
        &obs_batch,
        &worker_ctx,
    );
    assert!(matches!(out3, L2PollOutcome::Consumed));

    let drained = obs
        .drain_capture(Some(sid), 16, 3_001_000_000)
        .expect("drain vxlan bvi capture");
    assert_eq!(
        drained.packets.len(),
        5,
        "expected BviTerminate RX + unicast overlay ARP RX/TX + broadcast overlay ARP RX/TX"
    );
    assert_eq!(drained.packets[0].direction, CAP_DIR_RX);
    assert_eq!(drained.packets[0].data, inner_ip);
    assert_eq!(drained.packets[1].direction, CAP_DIR_RX);
    assert_eq!(drained.packets[1].data, inner_arp);
    assert_eq!(drained.packets[2].direction, CAP_DIR_TX);
    assert_eq!(
        u16::from_be_bytes([drained.packets[2].data[12], drained.packets[2].data[13]]),
        0x0806
    );
    assert_eq!(drained.packets[3].direction, CAP_DIR_RX);
    assert_eq!(drained.packets[3].data, bcast_arp);
    assert_eq!(drained.packets[4].direction, CAP_DIR_TX);
    assert_eq!(
        u16::from_be_bytes([drained.packets[4].data[12], drained.packets[4].data[13]]),
        0x0806
    );

    // 4. L3 -> BVI UnicastVxlan drop (MTU exceeded against 1600B underlay) must NOT fire capture_bvi_out.
    use crate::afxdp::cos::redirect_pool::PooledBuffer;
    use crate::afxdp::poll_descriptor::l2_bridge::dispatch_l3_to_bvi_forward;
    use crate::afxdp::{
        ForwardingDisposition, ForwardingResolution, PendingForwardFrame, PendingForwardRequest,
        XdpDesc,
    };
    let jumbo_out = build_eth_ipv4_udp(
        remote_host_mac,
        bvi_mac,
        None,
        [198, 51, 100, 4],
        [10, 100, 0, 99],
        443,
        44444,
        &[0x42; 1550],
    );
    let mut jumbo_req = PendingForwardRequest {
        target_ifindex: irb_ifindex,
        target_binding_index: None,
        ingress_queue_id: 0,
        desc: XdpDesc {
            addr: 0,
            len: jumbo_out.len() as u32,
            options: 0,
        },
        meta: meta.into(),
        decision: crate::session::SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: irb_ifindex,
                tx_ifindex: irb_ifindex,
                tunnel_endpoint_id: 0,
                next_hop: None,
                neighbor_mac: Some(remote_host_mac),
                src_mac: Some(bvi_mac),
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 2000,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: crate::nat::NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        },
        nat64_reverse: None,
        apply_nat_on_fabric: false,
        expected_ports: None,
        flow_key: None,
        cos_queue_id: None,
        cos_tx_selection_resolved: false,
        dscp_rewrite: None,
        frame: PendingForwardFrame::Prebuilt(PooledBuffer::from(jumbo_out)),
        overlap_admissions: None,
    };
    let ingress_area = crate::afxdp::UmemAreaHandle::from_umem(&binding.umem);
    dispatch_l3_to_bvi_forward(
        &mut empty_left,
        &mut binding,
        &mut empty_right,
        &ingress_area,
        &mut jumbo_req,
        0,
        3_001_100_000,
        &forwarding,
        &ident,
        &recent_exceptions,
        Some(&dynamic_neighbors),
    );
    let drained_after_drop = obs
        .drain_capture(Some(sid), 16, 3_001_200_000)
        .expect("drain after mtu drop");
    assert!(
        drained_after_drop.packets.is_empty(),
        "dropped UnicastVxlan L3->BVI packet must not emit capture_bvi_out"
    );
}
