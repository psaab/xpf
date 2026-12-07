//! #19440: regression tests verifying +1 IPv4 TTL (with RFC 1624 incremental
//! header checksum update) and +1 IPv6 Hop Limit restoration on the
//! `SUBMIT_FLAG_FORWARD` inbound IPsec-inner permit path (`xpf-usp1` q0).
//!
//! Because Linux `ip_forward()` / `ip6_forward()` decrements TTL / hop_limit
//! BEFORE `NF_INET_FORWARD` (`xpf_ipsec_divert`) captures the frame into
//! NFQUEUE, writing the captured frame unmodified to `xpf-usp1` causes the
//! kernel's second `ip_forward()` / `ip6_forward()` pass to drop original
//! TTL=2 packets (captured as TTL=1) and decrement all higher-TTL packets
//! twice (`n -> n - 2`).

use super::ipsec_inner::{
    IpsecInnerAdvisory, IpsecInnerInput, adjudicate_descriptor,
    forward_ipsec_inner_permit_descriptor, restore_ipsec_inner_forward_ttl,
};
use super::ipsec_inner_queue::{IpsecInnerDoubleBatch, reason as ipsec_reason};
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

fn build_l3_tcp_v4_with_ttl(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ttl: u8,
    flags: u8,
    mss: Option<u16>,
    extra_ip_options: &[u8],
) -> Vec<u8> {
    assert_eq!(
        extra_ip_options.len() % 4,
        0,
        "IPv4 options must be 32-bit aligned"
    );
    let ihl = 20 + extra_ip_options.len();
    assert!(ihl <= 60, "IPv4 header exceeds 60 bytes");
    let tcp_len = if mss.is_some() { 24 } else { 20 };
    let total_len = ihl + tcp_len;

    let mut pkt = Vec::with_capacity(total_len);
    let mut ip = vec![0u8; ihl];
    ip[0] = 0x40 | ((ihl / 4) as u8);
    ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip[8] = ttl;
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    ip[20..ihl].copy_from_slice(extra_ip_options);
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

fn build_l3_tcp_v6_with_hop_limit(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    hop_limit: u8,
    flags: u8,
    mss: Option<u16>,
) -> Vec<u8> {
    let tcp_len = if mss.is_some() { 24 } else { 20 };
    let mut pkt = Vec::with_capacity(40 + tcp_len);
    let mut ip = [0u8; 40];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    ip[6] = PROTO_TCP;
    ip[7] = hop_limit;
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

fn assert_ipv4_header_checksum_valid(l3: &[u8], ctx: &str) {
    assert!(l3.len() >= 20, "{ctx}: short IPv4 packet");
    let ihl = ((l3[0] & 0x0f) as usize) * 4;
    assert!(ihl >= 20 && l3.len() >= ihl, "{ctx}: invalid IHL {ihl}");
    let stored = u16::from_be_bytes([l3[10], l3[11]]);
    assert_ne!(
        stored, 0xffff,
        "{ctx}: RFC 1624 incremental checksum must never emit -0 (0xffff)"
    );
    let mut zeroed = l3[..ihl].to_vec();
    zeroed[10..12].fill(0);
    let recomputed = crate::afxdp::frame::checksum16(&zeroed);
    assert_eq!(
        stored, recomputed,
        "{ctx}: IPv4 header checksum mismatch (stored={stored:#06x}, recomputed={recomputed:#06x})"
    );
    assert_eq!(
        crate::afxdp::frame::checksum16(&l3[..ihl]),
        0,
        "{ctx}: IPv4 header one's-complement verification failed"
    );
}

fn assert_v4_tcp_checksum_and_mss(l3: &[u8], expected_mss: Option<u16>, ctx: &str) {
    let ihl = ((l3[0] & 0x0f) as usize) * 4;
    let total_len = u16::from_be_bytes([l3[2], l3[3]]) as usize;
    let src = Ipv4Addr::new(l3[12], l3[13], l3[14], l3[15]);
    let dst = Ipv4Addr::new(l3[16], l3[17], l3[18], l3[19]);
    let tcp = &l3[ihl..total_len];
    if let Some(want_mss) = expected_mss {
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
        "{ctx}: IPv4 TCP checksum mismatch (stored={stored:#06x}, recomputed={recomputed:#06x})"
    );
}

fn assert_v6_tcp_checksum_and_mss(l3: &[u8], expected_mss: Option<u16>, ctx: &str) {
    let payload_len = u16::from_be_bytes([l3[4], l3[5]]) as usize;
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&l3[8..24]).unwrap());
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&l3[24..40]).unwrap());
    let tcp = &l3[40..40 + payload_len];
    if let Some(want_mss) = expected_mss {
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
        "{ctx}: IPv6 TCP checksum mismatch (stored={stored:#06x}, recomputed={recomputed:#06x})"
    );
}

fn build_ipsec_inner_view(
    tcp_mss_all_tcp: u16,
    local_delivery_dst_v4: Option<Ipv4Addr>,
) -> RuntimeView {
    let mut forwarding = ForwardingState::default();
    forwarding.tcp_mss_all_tcp = tcp_mss_all_tcp;
    forwarding.ifindex_to_zone_id.insert(10, 1);
    forwarding.ifindex_to_zone_id.insert(20, 2);
    forwarding.ifindex_unambiguous_zone_id.insert(10, 1);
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

    let v4_routes = vec![
        RouteEntryV4::single(
            PrefixV4::from_net("192.0.2.0/24".parse().unwrap()),
            20,
            0,
            Some("192.0.2.1".parse().unwrap()),
            false,
            String::new(),
            0,
        ),
        RouteEntryV4::single(
            PrefixV4::from_net("10.0.0.0/24".parse().unwrap()),
            10,
            0,
            Some("10.0.0.2".parse().unwrap()),
            false,
            String::new(),
            0,
        ),
    ];
    if let Some(local_ip) = local_delivery_dst_v4 {
        forwarding.local_v4.insert(local_ip);
        forwarding
            .local_tables_v4
            .entry(local_ip)
            .or_default()
            .insert("inet.0".into());
    }
    forwarding.routes_v4.insert("inet.0".into(), v4_routes);
    forwarding.neighbors.insert(
        (20, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
        NeighborEntry {
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x20],
        },
    );

    let v6_nh: Ipv6Addr = "2001:db8:2::1".parse().unwrap();
    forwarding.routes_v6.insert(
        "inet6.0".into(),
        vec![
            RouteEntryV6::single(
                PrefixV6::from_net("2001:db8:2::/48".parse().unwrap()),
                20,
                0,
                Some(v6_nh),
                false,
                String::new(),
                0,
            ),
            RouteEntryV6::single(
                PrefixV6::from_net("2001:db8:1::/48".parse().unwrap()),
                10,
                0,
                Some("2001:db8:1::2".parse().unwrap()),
                false,
                String::new(),
                0,
            ),
        ],
    );
    forwarding.neighbors.insert(
        (20, IpAddr::V6(v6_nh)),
        NeighborEntry {
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x20],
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

fn run_ipsec_inner_permit_with_flags(
    view: &RuntimeView,
    request_id: u64,
    submit_flags: u8,
    l3_bytes: Vec<u8>,
) -> (
    super::ipsec_inner::IpsecInnerDecision,
    bool,
    Vec<Vec<u8>>,
    Vec<u8>,
) {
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
        flags: submit_flags,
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
    let forwarded = if decision.is_would_permit() {
        forward_ipsec_inner_permit_descriptor(
            view,
            transport.pool().as_ref(),
            descriptor,
            &reinjector,
        )
    } else {
        false
    };
    let slab_after = transport
        .pool()
        .buffer(descriptor.slab_id)
        .map(|b| b[..descriptor.len as usize].to_vec())
        .unwrap_or_default();
    transport.pool().force_release(descriptor.slab_id);

    let captured = reinjector
        .test_enqueued_packets()
        .into_iter()
        .map(|(delegated, bytes)| {
            assert!(
                !delegated,
                "IPsec-inner permit must use Adjudicated q0 (delegated=false)"
            );
            bytes
        })
        .collect();
    (decision, forwarded, captured, slab_after)
}

#[test]
fn ipsec_inner_permit_restores_v4_ttl_1_to_2_with_valid_checksum_19440() {
    let view = build_ipsec_inner_view(0, None);
    let src = Ipv4Addr::new(10, 0, 0, 5);
    let dst = Ipv4Addr::new(192, 0, 2, 10);

    // 1. Captured TTL=1 (original TTL=2 decremented by first ip_forward()):
    //    must be restored to TTL=2 so second ip_forward() after xpf-usp1
    //    delivers TTL=1 instead of dropping with ICMP Time Exceeded.
    let pkt_ttl1 = build_l3_tcp_v4_with_ttl(src, dst, 1, crate::tcp_flags::TCP_ACK, None, &[]);
    let (decision, forwarded, captured, _slab) =
        run_ipsec_inner_permit_with_flags(&view, 1001, SUBMIT_FLAG_FORWARD, pkt_ttl1.clone());
    assert!(
        decision.is_would_permit(),
        "expected WouldPermit: {decision:?}"
    );
    assert!(forwarded, "expected SUBMIT_FLAG_FORWARD permit to enqueue");
    assert_eq!(captured.len(), 1);
    let out = &captured[0];
    assert_eq!(out[8], 2, "captured TTL=1 must be restored to TTL=2");
    assert_ipv4_header_checksum_valid(out, "IPsec-inner v4 TTL 1->2");
    assert_v4_tcp_checksum_and_mss(out, None, "IPsec-inner v4 TTL 1->2");
    assert_eq!(&out[20..], &pkt_ttl1[20..], "L4 bytes must stay untouched");

    // 2. IPv4 header with options (IHL=6, 24 bytes): TTL 1->2 with valid 24-byte checksum.
    let nop_opts = [1u8, 1, 1, 0];
    let pkt_opts =
        build_l3_tcp_v4_with_ttl(src, dst, 1, crate::tcp_flags::TCP_ACK, None, &nop_opts);
    let (decision_opt, forwarded_opt, cap_opt, _) =
        run_ipsec_inner_permit_with_flags(&view, 1002, SUBMIT_FLAG_FORWARD, pkt_opts.clone());
    assert!(decision_opt.is_would_permit(), "{decision_opt:?}");
    assert!(forwarded_opt);
    let out_opt = &cap_opt[0];
    assert_eq!(out_opt[0], 0x46);
    assert_eq!(out_opt[8], 2, "IPv4 with options TTL=1 must restore to 2");
    assert_ipv4_header_checksum_valid(out_opt, "IPsec-inner v4 IHL=6 TTL 1->2");
    assert_eq!(&out_opt[20..], &pkt_opts[20..]);

    // 3. RFC 1624 incremental checksum wraparound boundary sweep:
    //    tune IPv4 identification field so pre-restore checksum hits 0x0000,
    //    0x00ff, 0x0100, and 0xfffe, verifying exact match against full recompute
    //    and zero negative-zero (0xffff) output.
    for target_old_csum in [0x0000u16, 0x00ff, 0x0100, 0xfffe] {
        let mut hdr = build_l3_tcp_v4_with_ttl(src, dst, 1, crate::tcp_flags::TCP_ACK, None, &[]);
        // Compute current sum with id=0 and csum=0, then pick id so csum == target_old_csum.
        hdr[4..6].fill(0);
        hdr[10..12].fill(0);
        let base_csum = crate::afxdp::frame::checksum16(&hdr[..20]);
        // We want ~(base_sum + id) == target_old_csum  =>  id == (~target) - (~base_csum) (1's comp).
        let base_sum = (!base_csum) as u32;
        let want_sum = (!target_old_csum) as u32;
        let id = ((want_sum + 0xffff - base_sum) % 0xffff) as u16;
        hdr[4..6].copy_from_slice(&id.to_be_bytes());
        let computed = crate::afxdp::frame::checksum16(&hdr[..20]);
        hdr[10..12].copy_from_slice(&computed.to_be_bytes());
        assert_eq!(
            computed, target_old_csum,
            "failed to synthesize target checksum {target_old_csum:#06x}"
        );

        assert!(restore_ipsec_inner_forward_ttl(&mut hdr));
        assert_eq!(hdr[8], 2);
        assert_ipv4_header_checksum_valid(
            &hdr,
            &format!("RFC 1624 boundary old_csum={target_old_csum:#06x}"),
        );
    }
}

#[test]
fn ipsec_inner_permit_restores_v4_ttl_63_to_64_and_clamps_mss_19440() {
    let view = build_ipsec_inner_view(1360, None);
    let src = Ipv4Addr::new(10, 0, 0, 5);
    let dst = Ipv4Addr::new(192, 0, 2, 10);

    // Captured TTL=63 (original 64) + TCP SYN MSS=1460 with tcp-mss all-tcp=1360:
    // both IPv4 TTL/checksum restoration (#19440) and TCP MSS clamp (#19467)
    // must compose with valid IPv4 header and TCP checksums.
    let syn = build_l3_tcp_v4_with_ttl(src, dst, 63, crate::tcp_flags::TCP_SYN, Some(1460), &[]);
    let (decision, forwarded, captured, _) =
        run_ipsec_inner_permit_with_flags(&view, 2001, SUBMIT_FLAG_FORWARD, syn);
    assert!(decision.is_would_permit(), "{decision:?}");
    assert!(forwarded);
    let out = &captured[0];
    assert_eq!(out[8], 64, "captured TTL=63 must be restored to TTL=64");
    assert_ipv4_header_checksum_valid(out, "IPsec-inner v4 TTL 63->64 + MSS clamp");
    assert_v4_tcp_checksum_and_mss(out, Some(1360), "IPsec-inner v4 TTL 63->64 + MSS clamp");

    // Captured TTL=254 (original 255) -> restored to TTL=255.
    let max_valid = build_l3_tcp_v4_with_ttl(src, dst, 254, crate::tcp_flags::TCP_ACK, None, &[]);
    let (dec_max, fwd_max, cap_max, _) =
        run_ipsec_inner_permit_with_flags(&view, 2002, SUBMIT_FLAG_FORWARD, max_valid);
    assert!(dec_max.is_would_permit(), "{dec_max:?}");
    assert!(fwd_max);
    assert_eq!(cap_max[0][8], 255, "captured TTL=254 must restore to 255");
    assert_ipv4_header_checksum_valid(&cap_max[0], "IPsec-inner v4 TTL 254->255");
}

#[test]
fn ipsec_inner_permit_restores_v6_hop_limit_1_and_63_with_mss_clamp_19440() {
    let view = build_ipsec_inner_view(1320, None);
    let src: Ipv6Addr = "2001:db8:1::5".parse().unwrap();
    let dst: Ipv6Addr = "2001:db8:2::10".parse().unwrap();

    // 1. Captured hop_limit=1 (original 2) -> restored to 2.
    let ack_hl1 = build_l3_tcp_v6_with_hop_limit(src, dst, 1, crate::tcp_flags::TCP_ACK, None);
    let (d1, f1, cap1, _) =
        run_ipsec_inner_permit_with_flags(&view, 3001, SUBMIT_FLAG_FORWARD, ack_hl1.clone());
    assert!(d1.is_would_permit(), "{d1:?}");
    assert!(f1);
    assert_eq!(cap1[0][7], 2, "captured hop_limit=1 must be restored to 2");
    assert_eq!(&cap1[0][..7], &ack_hl1[..7]);
    assert_eq!(&cap1[0][8..], &ack_hl1[8..]);
    assert_v6_tcp_checksum_and_mss(&cap1[0], None, "IPsec-inner v6 hop_limit 1->2");

    // 2. Captured hop_limit=63 (original 64) + TCP SYN MSS=1440 -> hop_limit=64 + MSS=1320.
    let syn_hl63 =
        build_l3_tcp_v6_with_hop_limit(src, dst, 63, crate::tcp_flags::TCP_SYN, Some(1440));
    let (d2, f2, cap2, _) =
        run_ipsec_inner_permit_with_flags(&view, 3002, SUBMIT_FLAG_FORWARD, syn_hl63);
    assert!(d2.is_would_permit(), "{d2:?}");
    assert!(f2);
    assert_eq!(
        cap2[0][7], 64,
        "captured hop_limit=63 must be restored to 64"
    );
    assert_v6_tcp_checksum_and_mss(
        &cap2[0],
        Some(1320),
        "IPsec-inner v6 hop_limit 63->64 + MSS clamp",
    );

    // 3. Captured hop_limit=254 (original 255) -> restored to 255.
    let ack_hl254 = build_l3_tcp_v6_with_hop_limit(src, dst, 254, crate::tcp_flags::TCP_ACK, None);
    let (d3, f3, cap3, _) =
        run_ipsec_inner_permit_with_flags(&view, 3003, SUBMIT_FLAG_FORWARD, ack_hl254);
    assert!(d3.is_would_permit(), "{d3:?}");
    assert!(f3);
    assert_eq!(
        cap3[0][7], 255,
        "captured hop_limit=254 must restore to 255"
    );
}

#[test]
fn ipsec_inner_forward_ttl_restore_boundary_and_malformed_guards_19440() {
    let v4_src = Ipv4Addr::new(10, 0, 0, 5);
    let v4_dst = Ipv4Addr::new(192, 0, 2, 10);
    let v6_src: Ipv6Addr = "2001:db8:1::5".parse().unwrap();
    let v6_dst: Ipv6Addr = "2001:db8:2::10".parse().unwrap();

    // 1. TTL=255 / hop_limit=255 must NOT wrap around to 0.
    let mut v4_255 =
        build_l3_tcp_v4_with_ttl(v4_src, v4_dst, 255, crate::tcp_flags::TCP_ACK, None, &[]);
    let orig_v4_255 = v4_255.clone();
    assert!(!restore_ipsec_inner_forward_ttl(&mut v4_255));
    assert_eq!(v4_255, orig_v4_255, "IPv4 TTL=255 must remain untouched");

    let mut v6_255 =
        build_l3_tcp_v6_with_hop_limit(v6_src, v6_dst, 255, crate::tcp_flags::TCP_ACK, None);
    let orig_v6_255 = v6_255.clone();
    assert!(!restore_ipsec_inner_forward_ttl(&mut v6_255));
    assert_eq!(
        v6_255, orig_v6_255,
        "IPv6 hop_limit=255 must remain untouched"
    );

    // 2. TTL=0 / hop_limit=0 must NOT be incremented.
    let mut v4_0 =
        build_l3_tcp_v4_with_ttl(v4_src, v4_dst, 0, crate::tcp_flags::TCP_ACK, None, &[]);
    let orig_v4_0 = v4_0.clone();
    assert!(!restore_ipsec_inner_forward_ttl(&mut v4_0));
    assert_eq!(v4_0, orig_v4_0, "IPv4 TTL=0 must remain untouched");

    let mut v6_0 =
        build_l3_tcp_v6_with_hop_limit(v6_src, v6_dst, 0, crate::tcp_flags::TCP_ACK, None);
    let orig_v6_0 = v6_0.clone();
    assert!(!restore_ipsec_inner_forward_ttl(&mut v6_0));
    assert_eq!(v6_0, orig_v6_0, "IPv6 hop_limit=0 must remain untouched");

    // 3. Malformed / truncated headers must return false and stay byte-identical.
    let mut malformed_cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("unknown version 5", vec![0x55; 40]),
        ("v4 short 19 bytes", vec![0x45; 19]),
        ("v4 IHL < 5", {
            let mut b = vec![0u8; 20];
            b[0] = 0x44;
            b[2..4].copy_from_slice(&20u16.to_be_bytes());
            b[8] = 63;
            b
        }),
        ("v4 IHL=6 > len=20", {
            let mut b = vec![0u8; 20];
            b[0] = 0x46;
            b[2..4].copy_from_slice(&24u16.to_be_bytes());
            b[8] = 63;
            b
        }),
        ("v4 total_len < ihl", {
            let mut b = vec![0u8; 20];
            b[0] = 0x45;
            b[2..4].copy_from_slice(&16u16.to_be_bytes());
            b[8] = 63;
            b
        }),
        ("v4 truncated len < total_len", {
            let mut b = vec![0u8; 20];
            b[0] = 0x45;
            b[2..4].copy_from_slice(&40u16.to_be_bytes());
            b[8] = 63;
            b
        }),
        ("v6 short 39 bytes", {
            let mut b = vec![0u8; 39];
            b[0] = 0x60;
            b[7] = 63;
            b
        }),
        ("v6 truncated len < 40 + payload_len", {
            let mut b = vec![0u8; 40];
            b[0] = 0x60;
            b[4..6].copy_from_slice(&20u16.to_be_bytes());
            b[7] = 63;
            b
        }),
    ];
    for (label, mut pkt) in malformed_cases.drain(..) {
        let orig = pkt.clone();
        assert!(
            !restore_ipsec_inner_forward_ttl(&mut pkt),
            "{label}: malformed packet must not be modified"
        );
        assert_eq!(pkt, orig, "{label}: bytes changed on malformed rejection");
    }
}

#[test]
fn ipsec_inner_non_forward_and_local_delivery_do_not_restore_ttl_19440() {
    let v4_src = Ipv4Addr::new(10, 0, 0, 5);
    let v4_dst = Ipv4Addr::new(192, 0, 2, 10);
    let v6_src: Ipv6Addr = "2001:db8:1::5".parse().unwrap();
    let v6_dst: Ipv6Addr = "2001:db8:2::10".parse().unwrap();

    // 1. Negative control: SUBMIT_FLAG_FORWARD unset (D11 witness path, flags=0).
    //    `forward_ipsec_inner_permit_descriptor` must refuse to forward and must
    //    not modify the slab or enqueue a TTL-incremented packet.
    let view = build_ipsec_inner_view(0, None);
    let v4_witness =
        build_l3_tcp_v4_with_ttl(v4_src, v4_dst, 63, crate::tcp_flags::TCP_ACK, None, &[]);
    let (d_v4, fwd_v4, cap_v4, slab_v4) =
        run_ipsec_inner_permit_with_flags(&view, 4001, 0, v4_witness.clone());
    assert!(d_v4.is_would_permit(), "{d_v4:?}");
    assert!(!fwd_v4, "non-FORWARD descriptor must not forward to TUN");
    assert!(cap_v4.is_empty(), "non-FORWARD descriptor must not enqueue");
    assert_eq!(slab_v4, v4_witness, "slab must retain original TTL=63");

    let v6_witness =
        build_l3_tcp_v6_with_hop_limit(v6_src, v6_dst, 63, crate::tcp_flags::TCP_ACK, None);
    let (d_v6, fwd_v6, cap_v6, slab_v6) =
        run_ipsec_inner_permit_with_flags(&view, 4002, 0, v6_witness.clone());
    assert!(d_v6.is_would_permit(), "{d_v6:?}");
    assert!(!fwd_v6, "non-FORWARD v6 descriptor must not forward to TUN");
    assert!(cap_v6.is_empty());
    assert_eq!(
        slab_v6, v6_witness,
        "slab must retain original hop_limit=63"
    );

    // 2. Negative control: IPsec-inner destination resolving to LocalDelivery is
    //    denied by d14_zone_gate and never reaches TTL restoration or TUN write.
    let local_ip = Ipv4Addr::new(192, 0, 2, 99);
    let local_view = build_ipsec_inner_view(0, Some(local_ip));
    let v4_local =
        build_l3_tcp_v4_with_ttl(v4_src, local_ip, 63, crate::tcp_flags::TCP_ACK, None, &[]);
    let (d_loc, fwd_loc, cap_loc, slab_loc) =
        run_ipsec_inner_permit_with_flags(&local_view, 4003, SUBMIT_FLAG_FORWARD, v4_local.clone());
    assert_eq!(
        d_loc.reason(),
        Some(ipsec_reason::NO_ROUTE),
        "LocalDelivery IPsec-inner must deny fail-closed: {d_loc:?}"
    );
    assert!(!fwd_loc);
    assert!(cap_loc.is_empty());
    assert_eq!(slab_loc, v4_local);

    // 3. Negative control: AF_XDP host-inbound LocalDelivery slow-path reinjection
    //    (xpf-usp0) never ran ip_forward()/ip6_forward() and must NOT increment TTL.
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
    let fwd_state = ForwardingState::default();
    let local_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::LocalDelivery,
            local_ifindex: 24,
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

    let wrap_eth = |ethertype: u16, l3: &[u8]| -> Vec<u8> {
        let mut frame = Vec::with_capacity(14 + l3.len());
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
        frame.extend_from_slice(&ethertype.to_be_bytes());
        frame.extend_from_slice(l3);
        frame
    };

    let v4_eth = wrap_eth(0x0800, &v4_witness);
    let v4_meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: v4_eth.len() as u16,
        pkt_len: v4_eth.len() as u16,
        tcp_flags: crate::tcp_flags::TCP_ACK,
        ingress_ifindex: 24,
        ..Default::default()
    };
    assert!(maybe_reinject_slow_path_from_frame_with_outlet(
        &binding,
        &live,
        Some(&reinjector),
        &local_tunnel_deliveries,
        &v4_eth,
        v4_meta,
        local_decision.clone(),
        SlowPathOutlet::Trusted,
        None,
        &exceptions,
        "test_19440_v4",
        &fwd_state,
    ));
    let v6_eth = wrap_eth(0x86dd, &v6_witness);
    let v6_meta = UserspaceDpMeta {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: v6_eth.len() as u16,
        pkt_len: v6_eth.len() as u16,
        tcp_flags: crate::tcp_flags::TCP_ACK,
        ingress_ifindex: 24,
        ..Default::default()
    };
    assert!(maybe_reinject_slow_path_from_frame_with_outlet(
        &binding,
        &live,
        Some(&reinjector),
        &local_tunnel_deliveries,
        &v6_eth,
        v6_meta,
        local_decision,
        SlowPathOutlet::Trusted,
        None,
        &exceptions,
        "test_19440_v6",
        &fwd_state,
    ));
    let cap_local = reinjector.test_enqueued_packets();
    assert_eq!(cap_local.len(), 2);
    assert_eq!(
        cap_local[0].1, v4_witness,
        "AF_XDP LocalDelivery IPv4 must NOT increment TTL"
    );
    assert_eq!(
        cap_local[1].1, v6_witness,
        "AF_XDP LocalDelivery IPv6 must NOT increment hop_limit"
    );
}
