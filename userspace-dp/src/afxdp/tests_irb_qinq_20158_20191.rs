//! Regression tests for #20158 (IRB-terminated Time Exceeded, PTB v4/v6,
//! ICMP reject, and TCP RST replies source from IRB and carry tagged member
//! VLAN) and #20191 (NAT64 and local ICMP errors emit stacked 22-byte QinQ
//! headers).

use super::*;
use crate::afxdp::icmp_ptb::{build_frag_needed_v4, build_packet_too_big_v6};
use crate::afxdp::tests_support::{build_txn_tcp_syn_frame_v4, TEST_LAN_MAC};
use crate::afxdp::types::QinqEgressTag;
use crate::ip_proto::PROTO_UDP;
use crate::l2::{
    BridgeDomainRuntime, L2BviRuntime, L2MemberRuntime, L2VlanRewriteAction,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

fn build_irb_forwarding_20158(
    phys_ifindex: i32,
    irb_ifindex: i32,
    member_vlan: u16,
    irb_v4: Ipv4Addr,
    irb_v6: Ipv6Addr,
    client_mac: [u8; 6],
) -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    let irb_mac = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x01];
    let member = L2MemberRuntime {
        name: format!("ge-0/0/0.{member_vlan}"),
        ifindex: 500,
        bind_ifindex: phys_ifindex,
        vlan_id: member_vlan,
        native_vlan_id: 0,
        mtu: 1500,
        redundancy_group: 0,
        split_horizon_group: 0,
        egress_vlan_rewrite: L2VlanRewriteAction::Push(member_vlan),
        filter_input: None,
        filter_output: None,
        link_up: true,
        remote_vtep: None,
    };
    let bd = BridgeDomainRuntime {
        bd_id: 1,
        name: "bd-test".to_string(),
        vlan_ids: vec![member_vlan],
        mac_aging_ns: 300_000_000_000,
        mac_table_size: 1024,
        members: vec![member.clone()],
        bvi: Some(L2BviRuntime {
            irb_name: "irb.10".to_string(),
            irb_ifindex,
            bd_id: 1,
            mac: irb_mac,
            ipv4_addrs: vec![irb_v4],
            ipv6_addrs: vec![irb_v6],
            redundancy_group: 0,
        }),
        static_macs: Vec::new(),
        filter_input: None,
        filter_output: None,
        vxlan: None,
    };
    forwarding.l2.has_bridge_domains = true;
    forwarding.l2.domains.push(bd);
    forwarding.l2.bvi_by_ifindex.insert(irb_ifindex, 0);
    forwarding.l2.bridge_bind_ifindexes.insert(phys_ifindex);
    // Physical member port has NO L3 address; only the IRB unit is addressed.
    forwarding.egress.insert(
        irb_ifindex,
        EgressInterface {
            bind_ifindex: irb_ifindex,
            vlan_id: 0,
            mtu: 1500,
            src_mac: irb_mac,
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(irb_v4),
            primary_v6: Some(irb_v6),
        },
    );
    forwarding.ifindex_to_zone_id.insert(irb_ifindex, 1);
    forwarding
        .l2_runtime
        .fib
        .learn(1, client_mac, member.to_endpoint(), 1_000);
    forwarding
}

fn build_untagged_v4_udp_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ttl: u8,
) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 20 + 8 + 16];
    f[0..6].copy_from_slice(&dst_mac);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut f[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&44u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF=1
    ip[8] = ttl;
    ip[9] = PROTO_UDP;
    ip[12..16].copy_from_slice(&src_ip.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let sum = checksum16(&ip[..20]);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    ip[20..22].copy_from_slice(&50000u16.to_be_bytes());
    ip[22..24].copy_from_slice(&53u16.to_be_bytes());
    ip[24..26].copy_from_slice(&24u16.to_be_bytes());
    f
}

fn build_untagged_v6_udp_frame(
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    hop_limit: u8,
) -> Vec<u8> {
    let mut f = vec![0u8; 14 + 40 + 8 + 16];
    f[0..6].copy_from_slice(&dst_mac);
    f[6..12].copy_from_slice(&src_mac);
    f[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let ip = &mut f[14..];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&24u16.to_be_bytes());
    ip[6] = PROTO_UDP;
    ip[7] = hop_limit;
    ip[8..24].copy_from_slice(&src_ip.octets());
    ip[24..40].copy_from_slice(&dst_ip.octets());
    ip[40..42].copy_from_slice(&50000u16.to_be_bytes());
    ip[42..44].copy_from_slice(&53u16.to_be_bytes());
    ip[44..46].copy_from_slice(&24u16.to_be_bytes());
    f
}

#[test]
fn irb_generated_replies_source_from_irb_and_preserve_member_vlan_20158() {
    let phys_ifx = 7;
    let irb_ifx = 9001;
    let member_vlan = 110u16;
    let irb_v4 = Ipv4Addr::new(10, 110, 0, 1);
    let irb_v6: Ipv6Addr = "2001:db8:110::1".parse().unwrap();
    let client_v4 = Ipv4Addr::new(10, 110, 0, 42);
    let client_v6: Ipv6Addr = "2001:db8:110::42".parse().unwrap();
    let remote_v4 = Ipv4Addr::new(198, 51, 100, 10);
    let remote_v6: Ipv6Addr = "2001:db8:200::10".parse().unwrap();
    let client_mac = TEST_LAN_MAC;
    let irb_mac = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x01];

    let forwarding =
        build_irb_forwarding_20158(phys_ifx, irb_ifx, member_vlan, irb_v4, irb_v6, client_mac);

    // 1. Time Exceeded (IPv4) through `build_local_time_exceeded_request`
    //    (post-BviTerminate state: frame untagged, meta.ingress_ifindex = irb_ifx,
    //    meta.ingress_vlan_id = 0, ingress_ident.ifindex = phys_ifx).
    let v4_frame = build_untagged_v4_udp_frame(irb_mac, client_mac, client_v4, remote_v4, 1);
    let v4_meta = UserspaceDpMeta {
        ingress_ifindex: irb_ifx as u32,
        ingress_vlan_id: 0,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: v4_frame.len() as u16,
        ..Default::default()
    };
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0/0/0"),
        ifindex: phys_ifx,
    };
    let flow_v4 = SessionFlow {
        src_ip: IpAddr::V4(client_v4),
        dst_ip: IpAddr::V4(remote_v4),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            src_ip: IpAddr::V4(client_v4),
            dst_ip: IpAddr::V4(remote_v4),
            src_port: 50000,
            dst_port: 53,
            routing_domain: 0,
            discriminator: crate::session::TunnelDiscriminator::None,
        },
    };
    let mut counters = BatchCounters::default();
    let dyn_neigh = Arc::new(ShardedNeighborMap::new());
    let ha_state = BTreeMap::new();
    let te_req = build_local_time_exceeded_request(
        &v4_frame,
        XdpDesc {
            addr: 0,
            len: v4_frame.len() as u32,
            options: 0,
        },
        v4_meta,
        &ident,
        &flow_v4,
        &forwarding,
        None,
        &dyn_neigh,
        &ha_state,
        10,
        &mut counters,
    )
    .expect("IRB IPv4 Time Exceeded must build (#20158)");
    assert_eq!(te_req.target_ifindex, phys_ifx, "TX must go out physical member port");
    assert_eq!(te_req.decision.resolution.egress_ifindex, irb_ifx);
    let PendingForwardFrame::Prebuilt(te_bytes) = te_req.frame else {
        panic!("expected prebuilt TE frame");
    };
    assert_eq!(&te_bytes[12..18], &[0x81, 0x00, 0x00, 110, 0x08, 0x00]);
    assert_eq!(&te_bytes[18 + 12..18 + 16], &irb_v4.octets());

    // 2. IPv4 DF PTB (`build_frag_needed_v4`, even when caller passes physical ifindex).
    let ptb4 = build_frag_needed_v4(&v4_frame, v4_meta, phys_ifx, &forwarding, 1400)
        .expect("IRB IPv4 PTB must build (#20158)");
    assert_eq!(&ptb4[12..18], &[0x81, 0x00, 0x00, 110, 0x08, 0x00]);
    assert_eq!(&ptb4[18 + 12..18 + 16], &irb_v4.octets());

    // 3. IPv6 PTB (`build_packet_too_big_v6`, caller passes physical ifindex).
    let v6_frame = build_untagged_v6_udp_frame(irb_mac, client_mac, client_v6, remote_v6, 64);
    let v6_meta = UserspaceDpMeta {
        ingress_ifindex: irb_ifx as u32,
        ingress_vlan_id: 0,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 54,
        pkt_len: v6_frame.len() as u16,
        ..Default::default()
    };
    let ptb6 = build_packet_too_big_v6(&v6_frame, v6_meta, phys_ifx, &forwarding, 1280)
        .expect("IRB IPv6 PTB must build (#20158)");
    assert_eq!(&ptb6[12..18], &[0x81, 0x00, 0x00, 110, 0x86, 0xdd]);
    assert_eq!(&ptb6[18 + 8..18 + 24], &irb_v6.octets());

    // 4. ICMP Reject (`build_reject_icmp_unreachable_with_phys`) + TCP Reject RST.
    let rej_icmp = build_reject_icmp_unreachable_with_phys(
        &v4_frame,
        v4_meta,
        irb_ifx,
        phys_ifx,
        &forwarding,
        crate::filter::RejectMessage::ADMIN_PROHIBITED,
    )
    .expect("IRB ICMP reject must build (#20158)");
    assert_eq!(&rej_icmp[12..18], &[0x81, 0x00, 0x00, 110, 0x08, 0x00]);
    assert_eq!(&rej_icmp[18 + 12..18 + 16], &irb_v4.octets());

    let mut tcp_syn = build_txn_tcp_syn_frame_v4(client_v4, remote_v4, 44444, 443, 0x02, client_mac);
    tcp_syn[0..6].copy_from_slice(&irb_mac);
    let (_, resolved_vid) =
        resolve_bvi_reply_member_for_frame(&forwarding, irb_ifx, phys_ifx, &tcp_syn)
            .expect("BVI reply member must resolve");
    assert_eq!(resolved_vid, member_vlan);
    let rst = crate::afxdp::frame::build_reject_rst_frame_with_vlan(&tcp_syn, resolved_vid)
        .expect("IRB TCP reject RST must build with member VLAN (#20158)");
    assert_eq!(&rst[12..18], &[0x81, 0x00, 0x00, 110, 0x08, 0x00]);
}

#[test]
fn qinq_local_icmp_te_ptb_and_nat64_emit_stacked_22b_header_20191() {
    let phys_ifx = 9;
    let qinq_ifx = 4100;
    let qinq_tag = QinqEgressTag {
        outer_tpid: 0x88a8,
        outer_vlan_id: 100,
        inner_vlan_id: 200,
    };
    let unit_v4 = Ipv4Addr::new(10, 100, 200, 1);
    let client_v4 = Ipv4Addr::new(10, 100, 200, 50);
    let remote_v4 = Ipv4Addr::new(198, 51, 100, 99);
    let unit_mac = [0x02, 0xbf, 0x72, 0x00, 0x10, 0x01];

    let mut forwarding = ForwardingState::default();
    forwarding
        .parity
        .qinq_to_logical
        .insert((phys_ifx, 100, 200), qinq_ifx);
    forwarding.parity.qinq_egress.insert(qinq_ifx, qinq_tag);
    forwarding.egress.insert(
        qinq_ifx,
        EgressInterface {
            bind_ifindex: phys_ifx,
            vlan_id: 100,
            mtu: 1500,
            src_mac: unit_mac,
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(unit_v4),
            primary_v6: Some("2001:db8:100::1".parse().unwrap()),
        },
    );

    // Double-tagged QinQ IPv4 trigger (TTL=1, DF=1).
    let base = build_untagged_v4_udp_frame(unit_mac, TEST_LAN_MAC, client_v4, remote_v4, 1);
    let mut qinq_frame = Vec::with_capacity(base.len() + 8);
    qinq_frame.extend_from_slice(&base[0..12]);
    qinq_frame.extend_from_slice(&[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]);
    qinq_frame.extend_from_slice(&base[14..]);
    let meta = UserspaceDpMeta {
        ingress_ifindex: phys_ifx as u32,
        ingress_vlan_id: 100,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 22,
        l4_offset: 42,
        pkt_len: qinq_frame.len() as u16,
        ..Default::default()
    };

    // Time Exceeded resolves synthetic QinQ logical unit and preserves S-TAG + C-TAG.
    let ident = BindingIdentity {
        slot: 0,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0/0/0"),
        ifindex: phys_ifx,
    };
    let flow = SessionFlow {
        src_ip: IpAddr::V4(client_v4),
        dst_ip: IpAddr::V4(remote_v4),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            src_ip: IpAddr::V4(client_v4),
            dst_ip: IpAddr::V4(remote_v4),
            src_port: 50000,
            dst_port: 53,
            routing_domain: 0,
            discriminator: crate::session::TunnelDiscriminator::None,
        },
    };
    let mut counters = BatchCounters::default();
    let dyn_neigh = Arc::new(ShardedNeighborMap::new());
    let ha_state = BTreeMap::new();
    let te_req = build_local_time_exceeded_request(
        &qinq_frame,
        XdpDesc {
            addr: 0,
            len: qinq_frame.len() as u32,
            options: 0,
        },
        meta,
        &ident,
        &flow,
        &forwarding,
        None,
        &dyn_neigh,
        &ha_state,
        10,
        &mut counters,
    )
    .expect("QinQ IPv4 Time Exceeded must build (#20191)");
    let PendingForwardFrame::Prebuilt(te_bytes) = te_req.frame else {
        panic!("expected prebuilt QinQ TE frame");
    };
    assert_eq!(
        &te_bytes[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]
    );
    assert_eq!(&te_bytes[22 + 12..22 + 16], &unit_v4.octets());

    // PTB on QinQ unit also preserves S-TAG + C-TAG.
    let ptb = build_frag_needed_v4(&qinq_frame, meta, phys_ifx, &forwarding, 1400)
        .expect("QinQ IPv4 PTB must build (#20191)");
    assert_eq!(
        &ptb[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]
    );

    // NAT64 forwarded builder emits stacked 22-byte QinQ header.
    let v6_base = build_untagged_v6_udp_frame(
        unit_mac,
        TEST_LAN_MAC,
        "2001:db8:1::10".parse().unwrap(),
        "64:ff9b::c633:6463".parse().unwrap(),
        64,
    );
    let nat64_meta = UserspaceDpMeta {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 54,
        pkt_len: v6_base.len() as u16,
        ..Default::default()
    };
    let nat64_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: qinq_ifx,
            tx_ifindex: phys_ifx,
            tunnel_endpoint_id: 0,
            next_hop: None,
            neighbor_mac: Some(TEST_LAN_MAC),
            src_mac: Some(unit_mac),
            tx_vlan_id: 100,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(unit_v4)),
            rewrite_dst: Some(IpAddr::V4(remote_v4)),
            rewrite_src_port: Some(41234),
            ..Default::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let nat64_out = crate::afxdp::frame::build_nat64_forwarded_frame(
        &v6_base,
        nat64_meta,
        &nat64_decision,
        None,
        false,
        &forwarding,
        None,
    )
    .expect("NAT64 to QinQ egress must build (#20191)");
    assert_eq!(
        &nat64_out.buf[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]
    );
}
