//! #19467: regression tests verifying `security flow tcp-mss all-tcp` clamping
//! (and valid RFC 1071 TCP checksums) on both slow-path transit routes:
//!   1. Same-family transit reinjections in
//!      `maybe_reinject_slow_path_from_frame_with_outlet` (`NoRoute`,
//!      `ForwardCandidate` build-failure fallback, and `MissingNeighbor`
//!      `xfrmi`), while keeping `LocalDelivery` host-inbound unclamped.
//!   2. Inbound decrypted route-based IPsec transit adjudicated via `#9506`
//!      S9.5 (`adjudicate_descriptor` + `forward_ipsec_inner_permit_descriptor`),
//!      for both IPv4 and IPv6.

use super::ipsec_inner::{
    IpsecInnerAdvisory, IpsecInnerInput, adjudicate_descriptor,
    forward_ipsec_inner_permit_descriptor,
};
use super::ipsec_inner_queue::IpsecInnerDoubleBatch;
use super::tx::dispatch::{SlowPathOutlet, maybe_reinject_slow_path_from_frame_with_outlet};
use super::types::{
    ForwardingState, IpsecTunnelRow, IpsecTunnelRows, PMechInventory, RouteEntryV4, RouteEntryV6,
    RouteIdentity, RuntimeView, ValidationState,
};
use super::*;
use crate::ip_proto::PROTO_TCP;
use crate::prefix::{PrefixV4, PrefixV6};
use crate::protocol::{
    IpsecMainRouteNextHopSnapshot, IpsecMainRouteSnapshot, IpsecPMechInventorySnapshot,
    IpsecPMechTunnelRowSnapshot, IpsecTrafficSelectorSnapshot,
};
use crate::slowpath::SlowPathReinjector;
use crate::slowpath_reinject_9506::{
    CaptureOrigin, PMECH_DEADLINE_CLOCK_MONOTONIC, ReinjectCore, ReinjectLease,
    SUBMIT_FLAG_FORWARD, SubmitFrame,
};

fn build_l3_tcp_v4(src: Ipv4Addr, dst: Ipv4Addr, flags: u8, mss: Option<u16>) -> Vec<u8> {
    let tcp_len = if mss.is_some() { 24 } else { 20 };
    let total_len = 20 + tcp_len;
    let mut pkt = Vec::with_capacity(total_len);
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let ip_csum = crate::afxdp::frame::checksum16(&ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt.extend_from_slice(&ip);

    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&45_001u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = ((tcp_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&0xfaf0u16.to_be_bytes());
    if let Some(m) = mss {
        tcp[20..24].copy_from_slice(&[2, 4, (m >> 8) as u8, (m & 0xff) as u8]);
    }
    let tcp_csum = crate::afxdp::frame::checksum16_ipv4(src, dst, PROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt.extend_from_slice(&tcp);
    pkt
}

fn build_l3_tcp_v6(src: Ipv6Addr, dst: Ipv6Addr, flags: u8, mss: Option<u16>) -> Vec<u8> {
    let tcp_len = if mss.is_some() { 24 } else { 20 };
    let mut pkt = Vec::with_capacity(40 + tcp_len);
    let mut ip = [0u8; 40];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    ip[6] = PROTO_TCP;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&src.octets());
    ip[24..40].copy_from_slice(&dst.octets());
    pkt.extend_from_slice(&ip);

    let mut tcp = vec![0u8; tcp_len];
    tcp[0..2].copy_from_slice(&45_002u16.to_be_bytes());
    tcp[2..4].copy_from_slice(&443u16.to_be_bytes());
    tcp[12] = ((tcp_len / 4) as u8) << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&0xfaf0u16.to_be_bytes());
    if let Some(m) = mss {
        tcp[20..24].copy_from_slice(&[2, 4, (m >> 8) as u8, (m & 0xff) as u8]);
    }
    let tcp_csum = crate::afxdp::frame::checksum16_ipv6(src, dst, PROTO_TCP, &tcp);
    tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt.extend_from_slice(&tcp);
    pkt
}

fn wrap_eth(ethertype: u16, l3: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + l3.len());
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(l3);
    frame
}

fn assert_v4_tcp_valid_and_mss(l3: &[u8], expected_mss: Option<u16>, ctx: &str) {
    assert_eq!(l3[0] >> 4, 4, "{ctx}: expected IPv4 packet");
    let ihl = ((l3[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([l3[2], l3[3]]) as usize;
    assert_eq!(l3.len(), total_len, "{ctx}: IPv4 total_len mismatch");
    let src = Ipv4Addr::new(l3[12], l3[13], l3[14], l3[15]);
    let dst = Ipv4Addr::new(l3[16], l3[17], l3[18], l3[19]);
    let tcp = &l3[ihl..total_len];
    if let Some(want_mss) = expected_mss {
        assert!(tcp.len() >= 24, "{ctx}: missing MSS option bytes");
        assert_eq!(&tcp[20..22], &[2, 4], "{ctx}: MSS option kind/len");
        assert_eq!(
            u16::from_be_bytes([tcp[22], tcp[23]]),
            want_mss,
            "{ctx}: IPv4 TCP MSS mismatch"
        );
    }
    let stored = u16::from_be_bytes([tcp[16], tcp[17]]);
    let mut zeroed = tcp.to_vec();
    zeroed[16..18].fill(0);
    let recomputed = crate::afxdp::frame::checksum16_ipv4(src, dst, PROTO_TCP, &zeroed);
    assert_eq!(
        stored, recomputed,
        "{ctx}: IPv4 TCP checksum invalid after MSS handling (stored={stored:#06x}, recomputed={recomputed:#06x})"
    );
}

fn assert_v6_tcp_valid_and_mss(l3: &[u8], expected_mss: Option<u16>, ctx: &str) {
    assert_eq!(l3[0] >> 4, 6, "{ctx}: expected IPv6 packet");
    let payload_len = u16::from_be_bytes([l3[4], l3[5]]) as usize;
    assert_eq!(
        l3.len(),
        40 + payload_len,
        "{ctx}: IPv6 payload_len mismatch"
    );
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&l3[8..24]).unwrap());
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&l3[24..40]).unwrap());
    let tcp = &l3[40..40 + payload_len];
    if let Some(want_mss) = expected_mss {
        assert!(tcp.len() >= 24, "{ctx}: missing MSS option bytes");
        assert_eq!(&tcp[20..22], &[2, 4], "{ctx}: MSS option kind/len");
        assert_eq!(
            u16::from_be_bytes([tcp[22], tcp[23]]),
            want_mss,
            "{ctx}: IPv6 TCP MSS mismatch"
        );
    }
    let stored = u16::from_be_bytes([tcp[16], tcp[17]]);
    let mut zeroed = tcp.to_vec();
    zeroed[16..18].fill(0);
    let recomputed = crate::afxdp::frame::checksum16_ipv6(src, dst, PROTO_TCP, &zeroed);
    assert_eq!(
        stored, recomputed,
        "{ctx}: IPv6 TCP checksum invalid after MSS handling (stored={stored:#06x}, recomputed={recomputed:#06x})"
    );
}

fn meta_for_frame(addr_family: i32, l4_offset: u16, flags: u8, pkt_len: usize) -> UserspaceDpMeta {
    UserspaceDpMeta {
        addr_family: addr_family as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset,
        payload_offset: pkt_len as u16,
        pkt_len: pkt_len as u16,
        tcp_flags: flags,
        ingress_ifindex: 24,
        ..Default::default()
    }
}

fn run_slow_path_reinject(
    frame: &[u8],
    meta: UserspaceDpMeta,
    decision: SessionDecision,
    outlet: SlowPathOutlet,
    forwarding: &ForwardingState,
) -> (bool, Vec<(bool, Vec<u8>)>) {
    let binding = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: 24,
    };
    let live = BindingLiveState::new();
    let reinjector = Arc::new(SlowPathReinjector::new_without_worker(1500));
    reinjector.enable_test_packet_capture();
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let accepted = maybe_reinject_slow_path_from_frame_with_outlet(
        &binding,
        &live,
        Some(&reinjector),
        &local_tunnel_deliveries,
        frame,
        meta,
        decision,
        outlet,
        None,
        &exceptions,
        "test_19467",
        forwarding,
    );
    (accepted, reinjector.test_enqueued_packets())
}

fn decision_with_disposition(disposition: ForwardingDisposition) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition,
            local_ifindex: 0,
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
    }
}

#[test]
fn slow_path_noroute_clamps_v4_and_v6_tcp_syn_mss_19467() {
    let v4_src = Ipv4Addr::new(10, 0, 61, 10);
    let v4_dst = Ipv4Addr::new(198, 51, 100, 20);
    let v6_src: Ipv6Addr = "2001:db8:61::10".parse().unwrap();
    let v6_dst: Ipv6Addr = "2001:db8:100::20".parse().unwrap();
    let decision = decision_with_disposition(ForwardingDisposition::NoRoute);

    // 1. Clamped IPv4 SYN & SYN+ACK when tcp_mss_all_tcp = 1360 < 1460.
    let mut fwd = ForwardingState::default();
    fwd.tcp_mss_all_tcp = 1360;
    for flags in [
        crate::tcp_flags::TCP_SYN,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
    ] {
        let frame = wrap_eth(0x0800, &build_l3_tcp_v4(v4_src, v4_dst, flags, Some(1460)));
        let meta = meta_for_frame(libc::AF_INET, 34, flags, frame.len());
        let (ok, cap) = run_slow_path_reinject(
            &frame,
            meta,
            decision.clone(),
            SlowPathOutlet::Delegated,
            &fwd,
        );
        assert!(ok, "NoRoute IPv4 flags={flags:#x} must enqueue");
        assert_eq!(cap.len(), 1);
        assert!(cap[0].0, "Delegated outlet expected");
        assert_v4_tcp_valid_and_mss(&cap[0].1, Some(1360), "NoRoute IPv4 clamp");
    }

    // 2. Clamped IPv6 SYN & SYN+ACK when tcp_mss_all_tcp = 1340 < 1440.
    fwd.tcp_mss_all_tcp = 1340;
    for flags in [
        crate::tcp_flags::TCP_SYN,
        crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK,
    ] {
        let frame = wrap_eth(0x86dd, &build_l3_tcp_v6(v6_src, v6_dst, flags, Some(1440)));
        let meta = meta_for_frame(libc::AF_INET6, 54, flags, frame.len());
        let (ok, cap) = run_slow_path_reinject(
            &frame,
            meta,
            decision.clone(),
            SlowPathOutlet::Delegated,
            &fwd,
        );
        assert!(ok, "NoRoute IPv6 flags={flags:#x} must enqueue");
        assert_eq!(cap.len(), 1);
        assert_v6_tcp_valid_and_mss(&cap[0].1, Some(1340), "NoRoute IPv6 clamp");
    }

    // 3. Unclamped when existing MSS <= tcp_mss_all_tcp.
    let small_v4 = wrap_eth(
        0x0800,
        &build_l3_tcp_v4(v4_src, v4_dst, crate::tcp_flags::TCP_SYN, Some(1200)),
    );
    let meta = meta_for_frame(libc::AF_INET, 34, crate::tcp_flags::TCP_SYN, small_v4.len());
    let (ok, cap) = run_slow_path_reinject(
        &small_v4,
        meta,
        decision.clone(),
        SlowPathOutlet::Delegated,
        &fwd,
    );
    assert!(ok);
    assert_v4_tcp_valid_and_mss(&cap[0].1, Some(1200), "NoRoute IPv4 smaller MSS untouched");

    // 4. Unclamped when tcp_mss_all_tcp == 0.
    fwd.tcp_mss_all_tcp = 0;
    let raw_v4 = wrap_eth(
        0x0800,
        &build_l3_tcp_v4(v4_src, v4_dst, crate::tcp_flags::TCP_SYN, Some(1460)),
    );
    let meta = meta_for_frame(libc::AF_INET, 34, crate::tcp_flags::TCP_SYN, raw_v4.len());
    let (ok, cap) = run_slow_path_reinject(
        &raw_v4,
        meta,
        decision.clone(),
        SlowPathOutlet::Delegated,
        &fwd,
    );
    assert!(ok);
    assert_v4_tcp_valid_and_mss(&cap[0].1, Some(1460), "NoRoute IPv4 clamp disabled");

    // 5. Unclamped for non-SYN ACK even when tcp_mss_all_tcp > 0.
    fwd.tcp_mss_all_tcp = 1360;
    let ack_v6 = wrap_eth(
        0x86dd,
        &build_l3_tcp_v6(v6_src, v6_dst, crate::tcp_flags::TCP_ACK, None),
    );
    let meta = meta_for_frame(libc::AF_INET6, 54, crate::tcp_flags::TCP_ACK, ack_v6.len());
    let (ok, cap) =
        run_slow_path_reinject(&ack_v6, meta, decision, SlowPathOutlet::Delegated, &fwd);
    assert!(ok);
    assert_v6_tcp_valid_and_mss(&cap[0].1, None, "NoRoute IPv6 non-SYN untouched");
    assert_eq!(
        &cap[0].1[..],
        &ack_v6[14..],
        "non-SYN ACK bytes must be byte-exact"
    );
}

#[test]
fn slow_path_forward_candidate_fallback_clamps_v4_and_v6_tcp_syn_mss_19467() {
    let mut fwd = ForwardingState::default();
    fwd.tcp_mss_all_tcp = 1350;
    let decision = decision_with_disposition(ForwardingDisposition::ForwardCandidate);

    let v4_frame = wrap_eth(
        0x0800,
        &build_l3_tcp_v4(
            Ipv4Addr::new(10, 0, 61, 11),
            Ipv4Addr::new(198, 51, 100, 21),
            crate::tcp_flags::TCP_SYN,
            Some(1460),
        ),
    );
    let v4_meta = meta_for_frame(libc::AF_INET, 34, crate::tcp_flags::TCP_SYN, v4_frame.len());
    let (ok, cap) = run_slow_path_reinject(
        &v4_frame,
        v4_meta,
        decision.clone(),
        SlowPathOutlet::Delegated,
        &fwd,
    );
    assert!(
        ok,
        "ForwardCandidate build-failure fallback IPv4 must enqueue"
    );
    assert_eq!(cap.len(), 1);
    assert_v4_tcp_valid_and_mss(&cap[0].1, Some(1350), "ForwardCandidate IPv4 clamp");

    let v6_frame = wrap_eth(
        0x86dd,
        &build_l3_tcp_v6(
            "2001:db8:61::11".parse().unwrap(),
            "2001:db8:100::21".parse().unwrap(),
            crate::tcp_flags::TCP_SYN,
            Some(1440),
        ),
    );
    let v6_meta = meta_for_frame(
        libc::AF_INET6,
        54,
        crate::tcp_flags::TCP_SYN,
        v6_frame.len(),
    );
    let (ok, cap) = run_slow_path_reinject(
        &v6_frame,
        v6_meta,
        decision,
        SlowPathOutlet::Delegated,
        &fwd,
    );
    assert!(
        ok,
        "ForwardCandidate build-failure fallback IPv6 must enqueue"
    );
    assert_eq!(cap.len(), 1);
    assert_v6_tcp_valid_and_mss(&cap[0].1, Some(1350), "ForwardCandidate IPv6 clamp");
}

#[test]
fn slow_path_local_delivery_never_clamps_v4_and_v6_tcp_syn_mss_19467() {
    let mut fwd = ForwardingState::default();
    fwd.tcp_mss_all_tcp = 1280;
    let decision = decision_with_disposition(ForwardingDisposition::LocalDelivery);

    let v4_frame = wrap_eth(
        0x0800,
        &build_l3_tcp_v4(
            Ipv4Addr::new(10, 0, 61, 12),
            Ipv4Addr::new(10, 0, 61, 1),
            crate::tcp_flags::TCP_SYN,
            Some(1460),
        ),
    );
    let v4_meta = meta_for_frame(libc::AF_INET, 34, crate::tcp_flags::TCP_SYN, v4_frame.len());
    let (ok, cap) = run_slow_path_reinject(
        &v4_frame,
        v4_meta,
        decision.clone(),
        SlowPathOutlet::Trusted,
        &fwd,
    );
    assert!(ok, "LocalDelivery IPv4 must enqueue");
    assert_eq!(cap.len(), 1);
    assert_v4_tcp_valid_and_mss(&cap[0].1, Some(1460), "LocalDelivery IPv4 must NOT clamp");
    assert_eq!(&cap[0].1[..], &v4_frame[14..]);

    let v6_frame = wrap_eth(
        0x86dd,
        &build_l3_tcp_v6(
            "2001:db8:61::12".parse().unwrap(),
            "2001:db8:61::1".parse().unwrap(),
            crate::tcp_flags::TCP_SYN,
            Some(1440),
        ),
    );
    let v6_meta = meta_for_frame(
        libc::AF_INET6,
        54,
        crate::tcp_flags::TCP_SYN,
        v6_frame.len(),
    );
    let (ok, cap) =
        run_slow_path_reinject(&v6_frame, v6_meta, decision, SlowPathOutlet::Trusted, &fwd);
    assert!(ok, "LocalDelivery IPv6 must enqueue");
    assert_eq!(cap.len(), 1);
    assert_v6_tcp_valid_and_mss(&cap[0].1, Some(1440), "LocalDelivery IPv6 must NOT clamp");
    assert_eq!(&cap[0].1[..], &v6_frame[14..]);
}

#[test]
fn slow_path_missing_neighbor_xfrmi_clamps_v4_and_v6_tcp_syn_mss_19467() {
    let mut fwd = ForwardingState::default();
    fwd.tcp_mss_all_tcp = 1360;
    fwd.lladdrless_egress.insert(30);
    fwd.routes_v4.insert(
        "inet.0".into(),
        vec![RouteEntryV4::single(
            PrefixV4::from_net("192.168.99.0/24".parse().unwrap()),
            30,
            0,
            None,
            false,
            String::new(),
            0,
        )],
    );
    fwd.routes_v6.insert(
        "inet6.0".into(),
        vec![RouteEntryV6::single(
            PrefixV6::from_net("2001:db8:99::/48".parse().unwrap()),
            30,
            0,
            None,
            false,
            String::new(),
            0,
        )],
    );

    let mut decision = decision_with_disposition(ForwardingDisposition::MissingNeighbor);
    decision.resolution.egress_ifindex = 30;
    decision.resolution.tx_ifindex = 30;

    // IPv4 with SNAT + MSS clamp: verify both rewritten IP and valid checksum.
    let mut snat_decision = decision.clone();
    snat_decision.nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 61, 1)));
    let v4_frame = wrap_eth(
        0x0800,
        &build_l3_tcp_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(192, 168, 99, 10),
            crate::tcp_flags::TCP_SYN,
            Some(1460),
        ),
    );
    let v4_meta = meta_for_frame(libc::AF_INET, 34, crate::tcp_flags::TCP_SYN, v4_frame.len());
    let (ok, cap) = run_slow_path_reinject(
        &v4_frame,
        v4_meta,
        snat_decision,
        SlowPathOutlet::Adjudicated,
        &fwd,
    );
    assert!(ok, "lladdrless xfrmi IPv4 must enqueue");
    assert_eq!(cap.len(), 1);
    assert!(!cap[0].0, "Adjudicated q0 expected");
    assert_eq!(
        &cap[0].1[12..16],
        &[10, 0, 61, 1],
        "SNAT src must apply before clamp"
    );
    assert_v4_tcp_valid_and_mss(&cap[0].1, Some(1360), "xfrmi IPv4 SNAT + clamp");

    // IPv6 outbound xfrmi SYN clamp.
    let v6_frame = wrap_eth(
        0x86dd,
        &build_l3_tcp_v6(
            "2001:db8:61::102".parse().unwrap(),
            "2001:db8:99::10".parse().unwrap(),
            crate::tcp_flags::TCP_SYN,
            Some(1440),
        ),
    );
    let v6_meta = meta_for_frame(
        libc::AF_INET6,
        54,
        crate::tcp_flags::TCP_SYN,
        v6_frame.len(),
    );
    let (ok, cap) = run_slow_path_reinject(
        &v6_frame,
        v6_meta,
        decision,
        SlowPathOutlet::Adjudicated,
        &fwd,
    );
    assert!(ok, "lladdrless xfrmi IPv6 must enqueue");
    assert_eq!(cap.len(), 1);
    assert!(!cap[0].0, "Adjudicated q0 expected");
    assert_v6_tcp_valid_and_mss(&cap[0].1, Some(1360), "xfrmi IPv6 clamp");
}

fn build_ipsec_inner_dual_stack_view(tcp_mss_all_tcp: u16) -> RuntimeView {
    let mut forwarding = ForwardingState::default();
    forwarding.tcp_mss_all_tcp = tcp_mss_all_tcp;
    forwarding.ifindex_to_zone_id.insert(10, 1);
    forwarding.ifindex_to_zone_id.insert(20, 2);
    forwarding.ifindex_unambiguous_zone_id.insert(20, 2);
    forwarding.zone_id_to_name.insert(1, "vpn".into());
    forwarding.zone_id_to_name.insert(2, "lan".into());
    forwarding.route_table_identities.insert(
        "inet.0".into(),
        RouteIdentity {
            domain: 0,
            table: 254,
        },
    );
    forwarding.route_table_identities.insert(
        "inet6.0".into(),
        RouteIdentity {
            domain: 0,
            table: 254,
        },
    );
    forwarding.route_table_identity_map_complete = true;

    let nh_v4: Ipv4Addr = "192.0.2.1".parse().unwrap();
    forwarding.routes_v4.insert(
        "inet.0".into(),
        vec![RouteEntryV4::single(
            PrefixV4::from_net("192.0.2.0/24".parse().unwrap()),
            20,
            0,
            Some(nh_v4),
            false,
            String::new(),
            0,
        )],
    );
    forwarding.neighbors.insert(
        (20, IpAddr::V4(nh_v4)),
        NeighborEntry {
            mac: [0x02, 0, 0, 0, 0, 20],
        },
    );

    let nh_v6: Ipv6Addr = "2001:db8:2::1".parse().unwrap();
    forwarding.routes_v6.insert(
        "inet6.0".into(),
        vec![RouteEntryV6::single(
            PrefixV6::from_net("2001:db8:2::/48".parse().unwrap()),
            20,
            0,
            Some(nh_v6),
            false,
            String::new(),
            0,
        )],
    );
    forwarding.neighbors.insert(
        (20, IpAddr::V6(nh_v6)),
        NeighborEntry {
            mac: [0x02, 0, 0, 0, 0, 20],
        },
    );

    let mut zones: rustc_hash::FxHashMap<String, u32> = Default::default();
    zones.insert("vpn".into(), 1);
    zones.insert("lan".into(), 2);
    forwarding.policy = crate::policy::parse_policy_state("permit", &[], &zones);

    let rows = IpsecTunnelRows::new([IpsecTunnelRow {
        stn: "st0".into(),
        if_id: 1,
        logical_ifindex: 10,
    }]);

    let inv_snapshot = IpsecPMechInventorySnapshot {
        policy_identity: "01".repeat(32),
        generation: 77,
        fib_generation: 1,
        complete: true,
        main_routes: vec![
            IpsecMainRouteSnapshot {
                domain: 0,
                table: 254,
                family: "inet".into(),
                destination: "192.0.2.0/24".into(),
                disposition: 1,
                next_hops: vec![IpsecMainRouteNextHopSnapshot {
                    ifindex: 20,
                    weight: 1,
                }],
                ..Default::default()
            },
            IpsecMainRouteSnapshot {
                domain: 0,
                table: 254,
                family: "inet".into(),
                destination: "10.0.0.0/24".into(),
                disposition: 1,
                next_hops: vec![IpsecMainRouteNextHopSnapshot {
                    ifindex: 10,
                    weight: 1,
                }],
                ..Default::default()
            },
            IpsecMainRouteSnapshot {
                domain: 0,
                table: 254,
                family: "inet6".into(),
                destination: "2001:db8:2::/48".into(),
                disposition: 1,
                next_hops: vec![IpsecMainRouteNextHopSnapshot {
                    ifindex: 20,
                    weight: 1,
                }],
                ..Default::default()
            },
            IpsecMainRouteSnapshot {
                domain: 0,
                table: 254,
                family: "inet6".into(),
                destination: "2001:db8:1::/48".into(),
                disposition: 1,
                next_hops: vec![IpsecMainRouteNextHopSnapshot {
                    ifindex: 10,
                    weight: 1,
                }],
                ..Default::default()
            },
        ],
        tunnel_rows: vec![IpsecPMechTunnelRowSnapshot {
            stn: "st0".into(),
            if_id: 1,
            logical_ifindex: 10,
            explicit_selectors: vec![
                IpsecTrafficSelectorSnapshot {
                    name: "v4".into(),
                    local_ts: "192.0.2.0/24".into(),
                    remote_ts: "10.0.0.0/24".into(),
                    source: "named".into(),
                },
                IpsecTrafficSelectorSnapshot {
                    name: "v6".into(),
                    local_ts: "2001:db8:2::/48".into(),
                    remote_ts: "2001:db8:1::/48".into(),
                    source: "named".into(),
                },
            ],
            effective_prefixes: vec!["10.0.0.0/24".into(), "2001:db8:1::/48".into()],
            ingress_prefixes: vec!["10.0.0.0/24".into(), "2001:db8:1::/48".into()],
            destination_prefixes: vec!["192.0.2.0/24".into(), "2001:db8:2::/48".into()],
            inventory_generation: 77,
            fib_generation: 1,
            source_kind: "xfrmi".into(),
            selector_provenance: "named".into(),
            inventory_complete: true,
            inventory_valid: true,
            inventory_reason: String::new(),
        }],
    };
    let inventory = Arc::new(PMechInventory::from_snapshot(Some(&inv_snapshot)));
    RuntimeView::new_with_ipsec_authority(
        // runtime-view-canary: test-local
        ValidationState {
            snapshot_installed: true,
            config_generation: 1,
            fib_generation: 1,
            neighbor_generation: 0,
        },
        Arc::new(forwarding),
        Arc::new(rows),
        1,
        inventory,
        1,
    )
}

fn run_ipsec_inner_permit_case(view: &RuntimeView, request_id: u64, l3_bytes: Vec<u8>) -> Vec<u8> {
    let core = ReinjectCore::new_shared();
    core.publish_epochs(7, &[(1, 11)]);
    let reinjector = SlowPathReinjector::new_without_worker_with_core(1500, core);
    reinjector.enable_test_packet_capture();
    let transport = reinjector.ipsec_inner_transport();
    transport.publish_workers([0]);

    let submit = SubmitFrame {
        lease: ReinjectLease {
            permit_epoch: 7,
            queue_epoch: 11,
            queue_number: 1,
            request_id,
        },
        flow_tag: request_id,
        flags: SUBMIT_FLAG_FORWARD,
        origin: CaptureOrigin::inet_forward(10, "st0", "st0"),
        bytes: l3_bytes,
        snapshot_generation: 1,
        config_generation: 1,
        fib_generation: 1,
        zone_id: 1,
        if_id: 1,
        pmech_inventory_generation: 77,
        pmech_inventory_fib_generation: 1,
        pmech_policy_identity: [1; 32],
        deadline_mono_ns: monotonic_nanos() + 500_000_000,
        deadline_clock_id: PMECH_DEADLINE_CLOCK_MONOTONIC,
    };
    let admit = reinjector.submit_adjudicated_frame(submit);
    assert!(
        admit.admitted,
        "submit_adjudicated_frame refused: {admit:?}"
    );

    let mut batch = IpsecInnerDoubleBatch::new();
    let taken = transport.drain_worker(0, &mut batch);
    assert_eq!(taken, 1, "expected 1 drained IPsec-inner descriptor");
    let descriptor = &batch.current()[0];
    let stn_len = usize::from(descriptor.stn_len).min(descriptor.stn.len());
    let stn = std::str::from_utf8(&descriptor.stn[..stn_len]).unwrap_or("");
    let input = IpsecInnerInput {
        slab_id: descriptor.slab_id,
        inner_packet: &[],
        stn,
        inner_family: descriptor.inner_family,
        inner_eth_proto: descriptor.inner_eth_proto,
        protocol: descriptor.protocol,
        rel_l4_offset: descriptor.rel_l4_offset,
        payload_offset: descriptor.payload_offset,
        logical_ifindex: i32::try_from(descriptor.stn_ifindex).unwrap_or(0),
        rx_queue_index: descriptor.rx_queue_index,
        advisory: IpsecInnerAdvisory {
            snapshot_generation: descriptor.snapshot_generation,
            config_generation: descriptor.config_generation,
            fib_generation: descriptor.fib_generation,
            zone_id: descriptor.advisory_zone_id,
            if_id: descriptor.advisory_if_id,
            pmech_inventory_generation: descriptor.pmech_inventory_generation,
            pmech_inventory_fib_generation: descriptor.pmech_inventory_fib_generation,
            pmech_policy_identity: descriptor.pmech_policy_identity,
            expected_routing_domain: descriptor.expected_routing_domain,
            expected_fib_table: descriptor.expected_fib_table,
        },
        descriptor: Some(descriptor),
    };
    let decision = adjudicate_descriptor(view, transport.pool().as_ref(), descriptor, input);
    assert!(
        decision.is_would_permit(),
        "expected WouldPermit, got {decision:?}"
    );
    let forwarded = forward_ipsec_inner_permit_descriptor(
        view,
        transport.pool().as_ref(),
        descriptor,
        &reinjector,
    );
    transport.pool().force_release(descriptor.slab_id);
    assert!(
        forwarded,
        "forward_ipsec_inner_permit_descriptor must arm and enqueue"
    );

    let captured = reinjector.test_enqueued_packets();
    assert_eq!(captured.len(), 1, "expected 1 Adjudicated q0 packet");
    assert!(
        !captured[0].0,
        "IPsec-inner permit must use Adjudicated q0 (delegated=false)"
    );
    captured[0].1.clone()
}

#[test]
fn ipsec_inner_permit_clamps_v4_tcp_syn_mss_19467() {
    let src = Ipv4Addr::new(10, 0, 0, 5);
    let dst = Ipv4Addr::new(192, 0, 2, 10);

    // 1. Clamped when tcp_mss_all_tcp = 1360 < 1460 (SYN and SYN+ACK).
    let view_clamp = build_ipsec_inner_dual_stack_view(1360);
    for (req_id, flags) in [
        (101, crate::tcp_flags::TCP_SYN),
        (102, crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK),
    ] {
        let syn = build_l3_tcp_v4(src, dst, flags, Some(1460));
        let out = run_ipsec_inner_permit_case(&view_clamp, req_id, syn);
        assert_v4_tcp_valid_and_mss(&out, Some(1360), "IPsec-inner v4 clamp");
    }

    // 2. Unclamped when existing MSS <= tcp_mss_all_tcp (only #19440 TTL+checksum restored).
    let small_syn = build_l3_tcp_v4(src, dst, crate::tcp_flags::TCP_SYN, Some(1200));
    let out_small = run_ipsec_inner_permit_case(&view_clamp, 103, small_syn.clone());
    assert_v4_tcp_valid_and_mss(&out_small, Some(1200), "IPsec-inner v4 smaller MSS");
    assert_eq!(out_small[8], 65);
    assert_eq!(crate::afxdp::frame::checksum16(&out_small[..20]), 0);
    assert_eq!(&out_small[20..], &small_syn[20..]);

    // 3. Unclamped for non-SYN ACK even when tcp_mss_all_tcp > 0 (only #19440 TTL+checksum restored).
    let ack = build_l3_tcp_v4(src, dst, crate::tcp_flags::TCP_ACK, None);
    let out_ack = run_ipsec_inner_permit_case(&view_clamp, 104, ack.clone());
    assert_v4_tcp_valid_and_mss(&out_ack, None, "IPsec-inner v4 non-SYN");
    assert_eq!(out_ack[8], 65);
    assert_eq!(crate::afxdp::frame::checksum16(&out_ack[..20]), 0);
    assert_eq!(&out_ack[20..], &ack[20..]);

    // 4. Unclamped when tcp_mss_all_tcp == 0 (only #19440 TTL+checksum restored).
    let view_zero = build_ipsec_inner_dual_stack_view(0);
    let syn_zero = build_l3_tcp_v4(src, dst, crate::tcp_flags::TCP_SYN, Some(1460));
    let out_zero = run_ipsec_inner_permit_case(&view_zero, 105, syn_zero.clone());
    assert_v4_tcp_valid_and_mss(&out_zero, Some(1460), "IPsec-inner v4 clamp disabled");
    assert_eq!(out_zero[8], 65);
    assert_eq!(crate::afxdp::frame::checksum16(&out_zero[..20]), 0);
    assert_eq!(&out_zero[20..], &syn_zero[20..]);
}

#[test]
fn ipsec_inner_permit_clamps_v6_tcp_syn_mss_19467() {
    let src: Ipv6Addr = "2001:db8:1::5".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8:2::10".parse().unwrap();

    // 1. Clamped when tcp_mss_all_tcp = 1320 < 1440 (SYN and SYN+ACK).
    let view_clamp = build_ipsec_inner_dual_stack_view(1320);
    for (req_id, flags) in [
        (201, crate::tcp_flags::TCP_SYN),
        (202, crate::tcp_flags::TCP_SYN | crate::tcp_flags::TCP_ACK),
    ] {
        let syn = build_l3_tcp_v6(src, dst, flags, Some(1440));
        let out = run_ipsec_inner_permit_case(&view_clamp, req_id, syn);
        assert_v6_tcp_valid_and_mss(&out, Some(1320), "IPsec-inner v6 clamp");
        assert_eq!(out[7], 65);
    }

    // 2. Unclamped when existing MSS <= tcp_mss_all_tcp (only #19440 hop-limit restored).
    let small_syn = build_l3_tcp_v6(src, dst, crate::tcp_flags::TCP_SYN, Some(1220));
    let out_small = run_ipsec_inner_permit_case(&view_clamp, 203, small_syn.clone());
    assert_v6_tcp_valid_and_mss(&out_small, Some(1220), "IPsec-inner v6 smaller MSS");
    assert_eq!(out_small[7], 65);
    assert_eq!(&out_small[..7], &small_syn[..7]);
    assert_eq!(&out_small[8..], &small_syn[8..]);

    // 3. Unclamped for non-SYN ACK even when tcp_mss_all_tcp > 0 (only #19440 hop-limit restored).
    let ack = build_l3_tcp_v6(src, dst, crate::tcp_flags::TCP_ACK, None);
    let out_ack = run_ipsec_inner_permit_case(&view_clamp, 204, ack.clone());
    assert_v6_tcp_valid_and_mss(&out_ack, None, "IPsec-inner v6 non-SYN");
    assert_eq!(out_ack[7], 65);
    assert_eq!(&out_ack[..7], &ack[..7]);
    assert_eq!(&out_ack[8..], &ack[8..]);

    // 4. Unclamped when tcp_mss_all_tcp == 0 (only #19440 hop-limit restored).
    let view_zero = build_ipsec_inner_dual_stack_view(0);
    let syn_zero = build_l3_tcp_v6(src, dst, crate::tcp_flags::TCP_SYN, Some(1440));
    let out_zero = run_ipsec_inner_permit_case(&view_zero, 205, syn_zero.clone());
    assert_v6_tcp_valid_and_mss(&out_zero, Some(1440), "IPsec-inner v6 clamp disabled");
    assert_eq!(out_zero[7], 65);
    assert_eq!(&out_zero[..7], &syn_zero[..7]);
    assert_eq!(&out_zero[8..], &syn_zero[8..]);
}
