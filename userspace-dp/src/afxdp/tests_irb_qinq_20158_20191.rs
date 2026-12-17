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
            vrrp_groups: Vec::new(),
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
    let mut te_req = build_local_time_exceeded_request(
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
    assert_eq!(
        te_req.decision.resolution.tx_vlan_id, 0,
        "IRB TE prebuilt must stay untagged before dispatch_l3_to_bvi_forward (#20158)"
    );
    {
        let PendingForwardFrame::Prebuilt(ref te_bytes) = te_req.frame else {
            panic!("expected prebuilt TE frame");
        };
        assert_eq!(
            &te_bytes[12..14],
            &[0x08, 0x00],
            "IRB TE prebuilt frame must be untagged so Push(110) in dispatch_l3_to_bvi_forward does not double-tag"
        );
        assert_eq!(&te_bytes[14 + 12..14 + 16], &irb_v4.octets());
    }
    // End-to-end L3->BVI dispatch with L2VlanRewriteAction::Push(110): must emit
    // EXACTLY ONE 0x8100 VID 110 tag (no double-tagging!).
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, phys_ifx, 0);
    let ingress_area = crate::afxdp::umem::UmemAreaHandle::from_umem(&binding.umem);
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let mut empty_left: Vec<BindingWorker> = Vec::new();
    let mut empty_right: Vec<BindingWorker> = Vec::new();
    crate::afxdp::poll_descriptor::l2_bridge::dispatch_l3_to_bvi_forward(
        &mut empty_left,
        &mut binding,
        &mut empty_right,
        &ingress_area,
        &mut te_req,
        0,
        2_000_000_000,
        &forwarding,
        &ident,
        &recent_exceptions,
        Some(&dyn_neigh),
    );
    let tx_te = binding
        .tx_pipeline
        .pending_tx_local
        .pop_front()
        .expect("dispatch_l3_to_bvi_forward must enqueue IRB Time Exceeded onto physical member");
    assert_eq!(
        &tx_te.bytes.buf[12..18],
        &[0x81, 0x00, 0x00, 110, 0x08, 0x00],
        "IRB TE after Push(110) must carry exactly ONE 0x8100 VID 110 tag (no double-tag; #20158)"
    );
    assert_eq!(&tx_te.bytes.buf[18 + 12..18 + 16], &irb_v4.octets());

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
    let PendingForwardFrame::Prebuilt(ref te_bytes) = te_req.frame else {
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

#[test]
fn resolve_bvi_reply_member_honors_rewrite_actions_and_trunk_20158() {
    let phys_ifx = 7;
    let irb_ifx = 9001;
    let client_mac = TEST_LAN_MAC;
    let irb_v4 = Ipv4Addr::new(10, 110, 0, 1);
    let irb_v6: Ipv6Addr = "2001:db8:110::1".parse().unwrap();

    // Test Pop, Push(220), Swap(330), Preserve, MatchMemberVlan (tagged + native),
    // and trunk member (member.vlan_id == 0) with FDB-learned VID and bd.vlan_ids fallback.
    let cases = [
        ("Pop", 110u16, 0u16, L2VlanRewriteAction::Pop, 110u16, 0u16),
        ("Push", 110, 0, L2VlanRewriteAction::Push(220), 110, 220),
        ("Swap", 110, 0, L2VlanRewriteAction::Swap(330), 110, 330),
        ("Preserve", 110, 0, L2VlanRewriteAction::Preserve, 110, 0),
        ("MatchMemberVlan_tagged", 110, 0, L2VlanRewriteAction::MatchMemberVlan, 110, 110),
        ("MatchMemberVlan_native", 110, 110, L2VlanRewriteAction::MatchMemberVlan, 110, 0),
        ("Trunk_vlan0_fib_vid", 0, 0, L2VlanRewriteAction::MatchMemberVlan, 110, 110),
        ("Trunk_vlan0_bd_fallback", 0, 0, L2VlanRewriteAction::MatchMemberVlan, 0, 110),
        ("Trunk_vlan0_native_match", 0, 110, L2VlanRewriteAction::MatchMemberVlan, 110, 0),
    ];

    for (name, member_vlan, native_vlan, action, fib_vid, want_wire_vid) in cases {
        let mut fwd = build_irb_forwarding_20158(phys_ifx, irb_ifx, 110, irb_v4, irb_v6, client_mac);
        {
            let m = &mut fwd.l2.domains[0].members[0];
            m.vlan_id = member_vlan;
            m.native_vlan_id = native_vlan;
            m.egress_vlan_rewrite = action;
        }
        fwd.l2_runtime.fib.learn(
            1,
            client_mac,
            crate::l2::L2Endpoint::LocalPort {
                ifindex: 500,
                bind_ifindex: phys_ifx,
                vlan_id: fib_vid,
                redundancy_group: 0,
                split_horizon_group: 0,
            },
            2_000,
        );
        let resolved = resolve_bvi_reply_member(&fwd, irb_ifx, phys_ifx, client_mac)
            .expect("BVI member must resolve");
        assert_eq!(
            resolved,
            (phys_ifx, want_wire_vid),
            "case {name}: expected wire VID {want_wire_vid}, got {resolved:?} (#20158)"
        );
    }
}

#[test]
fn try_reverse_embedded_icmp_error_drops_corrupted_checksum_not_leaked_20316() {
    use crate::afxdp::poll_descriptor::{
        EmbeddedIcmpArrival, EmbeddedIcmpReversal, try_reverse_embedded_icmp_error,
    };
    use crate::afxdp::types::WorkerContext;
    use std::sync::atomic::AtomicU32;

    let client4 = Ipv4Addr::new(10, 0, 61, 102);
    let snat4 = Ipv4Addr::new(203, 0, 113, 10);
    let router4 = Ipv4Addr::new(198, 51, 100, 1);
    let server4 = Ipv4Addr::new(198, 51, 100, 99);

    let mut forwarding = ForwardingState::default();
    let mut sessions = SessionTable::new();
    let now_ns = 5_000_000_000u64;
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(client4),
        dst_ip: IpAddr::V4(server4),
        src_port: 40001,
        dst_port: 53,
        routing_domain: 0,
        discriminator: crate::session::TunnelDiscriminator::None,
    };
    let fwd_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 12,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(router4)),
            neighbor_mac: Some([0xaa; 6]),
            src_mac: Some([0xbb; 6]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V4(snat4)),
            rewrite_src_port: Some(50001),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let rev_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(server4),
        dst_ip: IpAddr::V4(snat4),
        src_port: 53,
        dst_port: 50001,
        routing_domain: 0,
        discriminator: crate::session::TunnelDiscriminator::None,
    };
    let rev_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 11,
            tx_ifindex: 11,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(client4)),
            neighbor_mac: Some(TEST_LAN_MAC),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x10, 0x01]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        nat: NatDecision {
            rewrite_dst: Some(IpAddr::V4(client4)),
            rewrite_dst_port: Some(40001),
            ..NatDecision::default()
        },
        install_table_domain: 0,
        install_table_check: 0,
    };
    let base_meta = crate::session::SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 11,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 0,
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
    assert!(sessions.install_with_protocol(fwd_key, fwd_decision, base_meta.clone(), now_ns, PROTO_UDP, 0));
    let mut rev_meta = base_meta;
    rev_meta.ingress_zone = 2;
    rev_meta.egress_zone = 1;
    rev_meta.is_reverse = true;
    assert!(sessions.install_with_protocol(rev_key, rev_decision, rev_meta, now_ns, PROTO_UDP, 0));

    // Build a valid ICMPv4 Dest Unreachable / Frag Needed error quoting SNATed UDP flow.
    let mut quoted = vec![0u8; 28];
    quoted[0] = 0x45;
    quoted[2..4].copy_from_slice(&28u16.to_be_bytes());
    quoted[8] = 64;
    quoted[9] = PROTO_UDP;
    quoted[12..16].copy_from_slice(&snat4.octets());
    quoted[16..20].copy_from_slice(&server4.octets());
    let qsum = checksum16(&quoted[..20]);
    quoted[10..12].copy_from_slice(&qsum.to_be_bytes());
    quoted[20..22].copy_from_slice(&50001u16.to_be_bytes());
    quoted[22..24].copy_from_slice(&53u16.to_be_bytes());
    quoted[24..26].copy_from_slice(&8u16.to_be_bytes());

    let total_len = 20 + 8 + quoted.len();
    let mut ok_frame = vec![0u8; 14 + total_len];
    ok_frame[0..6].copy_from_slice(&[0xbb; 6]);
    ok_frame[6..12].copy_from_slice(&[0xaa; 6]);
    ok_frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut ok_frame[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = crate::ip_proto::PROTO_ICMP;
    ip[12..16].copy_from_slice(&router4.octets());
    ip[16..20].copy_from_slice(&snat4.octets());
    let ip_sum = checksum16(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    ip[20] = 3;
    ip[21] = 4;
    ip[26..28].copy_from_slice(&1400u16.to_be_bytes());
    ip[28..].copy_from_slice(&quoted);
    let icmp_sum = checksum16(&ip[20..]);
    ip[22..24].copy_from_slice(&icmp_sum.to_be_bytes());

    forwarding.routes_v4.insert(
        "inet.0".to_string(),
        vec![RouteEntryV4::single(
            crate::prefix::PrefixV4::from_net("10.0.61.0/24".parse().unwrap()),
            11,
            0,
            Some(client4),
            false,
            String::new(),
            0,
        )],
    );
    forwarding.egress.insert(
        11,
        EgressInterface {
            bind_ifindex: 11,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x10, 0x01],
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(10, 0, 61, 1)),
            primary_v6: None,
        },
    );
    let bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 12, 0),
        BindingWorker::new_for_mirror_test(1, 0, 11, 0),
    ];
    let ident = bindings[0].identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    dynamic_neighbors.insert(
        (11, IpAddr::V4(client4)),
        NeighborEntry { mac: TEST_LAN_MAC },
    );
    let shared_sessions = Arc::new(ShardedSharedSessions::new());
    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_fwd_wire = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rgs = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(arc_swap::ArcSwap::from_pointee(BTreeMap::new()));
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();
    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let ha_state = BTreeMap::new();
    let worker_ctx = WorkerContext {
        pptp_control: &pptp_control,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding: &forwarding,
        ha_state: &ha_state,
        forwarding_active_rgs: &*crate::afxdp::EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat,
        shared_forward_wire_sessions: &shared_fwd_wire,
        shared_owner_rg_indexes: &shared_owner_rgs,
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

    let meta = UserspaceDpMeta {
        ingress_ifindex: 12,
        addr_family: libc::AF_INET as u8,
        protocol: crate::ip_proto::PROTO_ICMP,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: ok_frame.len() as u16,
        ..Default::default()
    };
    let desc = XdpDesc {
        addr: 0,
        len: ok_frame.len() as u32,
        options: 0,
    };

    // Control: valid checksum queues the reversed ICMP error.
    let mut scratch = Vec::new();
    let ok_outcome = try_reverse_embedded_icmp_error(
        desc,
        &ok_frame,
        meta,
        0,
        &mut sessions,
        &worker_ctx,
        &mut scratch,
        now_ns + 1,
        5,
        None,
        None,
        EmbeddedIcmpArrival::default(),
    );
    assert!(
        matches!(ok_outcome, EmbeddedIcmpReversal::Queued { .. }),
        "valid checksum control must queue (#20316)"
    );
    assert_eq!(scratch.len(), 1);

    // Corrupted outer ICMP checksum MUST return Dropped (NOT NotHandled!) and queue nothing.
    let mut bad_icmp = ok_frame.clone();
    bad_icmp[14 + 27] ^= 0x04;
    scratch.clear();
    let bad_icmp_out = try_reverse_embedded_icmp_error(
        desc,
        &bad_icmp,
        meta,
        0,
        &mut sessions,
        &worker_ctx,
        &mut scratch,
        now_ns + 2,
        5,
        None,
        None,
        EmbeddedIcmpArrival::default(),
    );
    assert!(
        matches!(bad_icmp_out, EmbeddedIcmpReversal::Dropped),
        "corrupted outer ICMP checksum must return Dropped, not NotHandled (#20316)"
    );
    assert!(scratch.is_empty());

    // Corrupted outer IPv4 checksum MUST return Dropped.
    let mut bad_ip = ok_frame.clone();
    bad_ip[14 + 10] ^= 0xff;
    let bad_ip_out = try_reverse_embedded_icmp_error(
        desc,
        &bad_ip,
        meta,
        0,
        &mut sessions,
        &worker_ctx,
        &mut scratch,
        now_ns + 3,
        5,
        None,
        None,
        EmbeddedIcmpArrival::default(),
    );
    assert!(matches!(bad_ip_out, EmbeddedIcmpReversal::Dropped));
    assert!(scratch.is_empty());
}

#[test]
fn irb_multi_vid_trunk_generated_ptb_preserves_learned_vid_and_native_20635() {
    use crate::afxdp::icmp_ptb::build_frag_needed_v4_with_phys;
    use crate::l2::{
        BridgeDomainRuntime, L2BviRuntime, L2IngressAction, L2IngressBinding, L2IngressKey,
        L2MemberRuntime, L2State, L2VlanRewriteAction, evaluate_l2_ingress,
    };

    let phys_ifx = 7;
    let irb_ifx = 9001;
    let irb_mac = [0x02, 0xbf, 0xbd, 0x00, 0x01, 0x01];
    let irb_v4 = Ipv4Addr::new(10, 110, 0, 1);
    let remote_v4 = Ipv4Addr::new(198, 51, 100, 10);
    let mac_110 = [0x02, 0xaa, 0x11, 0x00, 0x01, 0x10];
    let mac_120 = [0x02, 0xaa, 0x11, 0x00, 0x01, 0x20];

    let build_trunk_fwd = |native_vlan_110: u16| -> ForwardingState {
        let mut fwd = ForwardingState::default();
        fwd.egress.insert(
            irb_ifx,
            EgressInterface {
                bind_ifindex: irb_ifx,
                vlan_id: 0,
                mtu: 1500,
                src_mac: irb_mac,
                zone_id: 1,
                redundancy_group: 0,
                primary_v4: Some(irb_v4),
                primary_v6: None,
            },
        );
        fwd.ifindex_to_zone_id.insert(irb_ifx, 1);
        fwd.zone_id_to_name.insert(1, "trust".to_string());
        fwd.ifindex_to_config_name
            .insert(irb_ifx, "irb.1".to_string());
        fwd.ingress_logical_ifindex.insert((irb_ifx, 0), irb_ifx);
        let bd = BridgeDomainRuntime {
            bd_id: 1,
            name: "bd-trunk".to_string(),
            vlan_ids: vec![110, 120],
            mac_aging_ns: 300_000_000_000,
            mac_table_size: 4096,
            static_macs: Vec::new(),
            filter_input: None,
            filter_output: None,
            vxlan: None,
            bvi: Some(L2BviRuntime {
                irb_name: "irb.1".to_string(),
                irb_ifindex: irb_ifx,
                bd_id: 1,
                mac: irb_mac,
                redundancy_group: 0,
                ipv4_addrs: vec![irb_v4],
                ipv6_addrs: Vec::new(),
                vrrp_groups: Vec::new(),
            }),
            members: vec![
                L2MemberRuntime {
                    name: "ge-0/0/0.110".to_string(),
                    ifindex: 501,
                    bind_ifindex: phys_ifx,
                    vlan_id: 110,
                    native_vlan_id: native_vlan_110,
                    mtu: 1500,
                    egress_vlan_rewrite: L2VlanRewriteAction::MatchMemberVlan,
                    redundancy_group: 0,
                    split_horizon_group: 0,
                    filter_input: None,
                    filter_output: None,
                    link_up: true,
                    remote_vtep: None,
                },
                L2MemberRuntime {
                    name: "ge-0/0/0.120".to_string(),
                    ifindex: 502,
                    bind_ifindex: phys_ifx,
                    vlan_id: 120,
                    native_vlan_id: native_vlan_110,
                    mtu: 1500,
                    egress_vlan_rewrite: L2VlanRewriteAction::MatchMemberVlan,
                    redundancy_group: 0,
                    split_horizon_group: 0,
                    filter_input: None,
                    filter_output: None,
                    link_up: true,
                    remote_vtep: None,
                },
            ],
        };
        let mut l2 = L2State::default();
        l2.has_bridge_domains = true;
        l2.domains.push(bd);
        l2.bvi_by_ifindex.insert(irb_ifx, 0);
        l2.bridge_bind_ifindexes.insert(phys_ifx);
        l2.ingress_map.insert(
            L2IngressKey {
                bind_ifindex: phys_ifx,
                vlan_id: 110,
            },
            L2IngressBinding {
                bd_idx: 0,
                member_idx: 0,
            },
        );
        if native_vlan_110 == 110 {
            l2.ingress_map.insert(
                L2IngressKey {
                    bind_ifindex: phys_ifx,
                    vlan_id: 0,
                },
                L2IngressBinding {
                    bd_idx: 0,
                    member_idx: 0,
                },
            );
        }
        l2.ingress_map.insert(
            L2IngressKey {
                bind_ifindex: phys_ifx,
                vlan_id: 120,
            },
            L2IngressBinding {
                bd_idx: 0,
                member_idx: 1,
            },
        );
        fwd.l2 = l2;
        fwd
    };

    let build_tagged_v4 = |src_mac: [u8; 6], src_ip: Ipv4Addr, vid: u16| -> Vec<u8> {
        let untagged = build_untagged_v4_udp_frame(irb_mac, src_mac, src_ip, remote_v4, 64);
        let mut tagged = Vec::with_capacity(untagged.len() + 4);
        tagged.extend_from_slice(&untagged[..12]);
        tagged.extend_from_slice(&0x8100u16.to_be_bytes());
        tagged.extend_from_slice(&vid.to_be_bytes());
        tagged.extend_from_slice(&untagged[12..]);
        tagged
    };

    // Case 1: Tagged trunk with VIDs 110 and 120 (both tagged).
    let fwd_tagged = build_trunk_fwd(0);
    for (mac, client_ip, vid) in [
        (mac_110, Ipv4Addr::new(10, 110, 0, 11), 110u16),
        (mac_120, Ipv4Addr::new(10, 110, 0, 12), 120u16),
    ] {
        let raw = build_tagged_v4(mac, client_ip, vid);
        let action = evaluate_l2_ingress(
            &fwd_tagged.l2,
            &fwd_tagged.l2_runtime,
            phys_ifx,
            vid,
            &raw,
            10_000,
            |_| true,
        );
        let L2IngressAction::BviTerminate {
            irb_ifindex,
            untagged_frame: Some(stripped),
            ..
        } = action
        else {
            panic!("expected BviTerminate for VID {vid}");
        };
        assert_eq!(irb_ifindex, irb_ifx);
        let effective_vid = fwd_tagged
            .l2
            .lookup_ingress(phys_ifx, vid)
            .map(|(_, m)| m.effective_vlan_id(vid))
            .unwrap_or(0);
        let meta = UserspaceDpMeta {
            ingress_ifindex: irb_ifx as u32,
            ingress_vlan_id: effective_vid,
            ingress_vlan_present: 0,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            l3_offset: 14,
            l4_offset: 34,
            pkt_len: stripped.len() as u16,
            ..Default::default()
        };
        let ptb = build_frag_needed_v4_with_phys(&stripped, meta, irb_ifx, phys_ifx, &fwd_tagged, 1400)
            .expect("PTB must build");
        assert_eq!(
            u16::from_be_bytes([ptb[12], ptb[13]]),
            0x8100,
            "#20635: VID {vid} trunk reply must be tagged"
        );
        assert_eq!(
            u16::from_be_bytes([ptb[14], ptb[15]]) & 0x0fff,
            vid,
            "#20635: VID {vid} trunk reply must carry VID {vid} (not first member 110)"
        );
    }

    // Case 2: Trunk with native VID 110 + tagged VID 120 -> only 110 is untagged.
    let fwd_native = build_trunk_fwd(110);
    let raw_native_110 =
        build_untagged_v4_udp_frame(irb_mac, mac_110, Ipv4Addr::new(10, 110, 0, 21), remote_v4, 64);
    let act_110 = evaluate_l2_ingress(
        &fwd_native.l2,
        &fwd_native.l2_runtime,
        phys_ifx,
        0,
        &raw_native_110,
        20_000,
        |_| true,
    );
    assert!(matches!(act_110, L2IngressAction::BviTerminate { .. }));
    let eff_110 = fwd_native
        .l2
        .lookup_ingress(phys_ifx, 0)
        .map(|(_, m)| m.effective_vlan_id(0))
        .unwrap_or(0);
    assert_eq!(eff_110, 110);
    let meta_110 = UserspaceDpMeta {
        ingress_ifindex: irb_ifx as u32,
        ingress_vlan_id: eff_110,
        ingress_vlan_present: 0,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: raw_native_110.len() as u16,
        ..Default::default()
    };
    let ptb_110 =
        build_frag_needed_v4_with_phys(&raw_native_110, meta_110, irb_ifx, phys_ifx, &fwd_native, 1400)
            .expect("native 110 PTB");
    assert_eq!(
        u16::from_be_bytes([ptb_110[12], ptb_110[13]]),
        0x0800,
        "#20635: native VID 110 reply must leave untagged"
    );

    let raw_tagged_120 = build_tagged_v4(mac_120, Ipv4Addr::new(10, 110, 0, 22), 120);
    let L2IngressAction::BviTerminate {
        untagged_frame: Some(stripped_120),
        ..
    } = evaluate_l2_ingress(
        &fwd_native.l2,
        &fwd_native.l2_runtime,
        phys_ifx,
        120,
        &raw_tagged_120,
        20_001,
        |_| true,
    )
    else {
        panic!("expected BviTerminate for VID 120");
    };
    let eff_120 = fwd_native
        .l2
        .lookup_ingress(phys_ifx, 120)
        .map(|(_, m)| m.effective_vlan_id(120))
        .unwrap_or(0);
    let meta_120 = UserspaceDpMeta {
        ingress_ifindex: irb_ifx as u32,
        ingress_vlan_id: eff_120,
        ingress_vlan_present: 0,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: stripped_120.len() as u16,
        ..Default::default()
    };
    let ptb_120 =
        build_frag_needed_v4_with_phys(&stripped_120, meta_120, irb_ifx, phys_ifx, &fwd_native, 1400)
            .expect("tagged 120 PTB");
    assert_eq!(u16::from_be_bytes([ptb_120[12], ptb_120[13]]), 0x8100);
    assert_eq!(u16::from_be_bytes([ptb_120[14], ptb_120[15]]) & 0x0fff, 120);

    // Case 3 (#20635 review P0): post-BviTerminate tagged IRB frames MUST NOT be
    // rejected by `unknown_ingress_vlan`, preserving `prerouting_ingress_scope`
    // zone/ifname while rejecting bogus unconfigured VIDs.
    assert!(
        !crate::afxdp::forwarding::unknown_ingress_vlan(&fwd_tagged, irb_ifx, 110),
        "#20635: configured BD member VID 110 on IRB must not be treated as unknown_ingress_vlan"
    );
    assert!(
        !crate::afxdp::forwarding::unknown_ingress_vlan(&fwd_tagged, irb_ifx, 120),
        "#20635: configured BD member VID 120 on IRB must not be treated as unknown_ingress_vlan"
    );
    assert!(
        crate::afxdp::forwarding::unknown_ingress_vlan(&fwd_tagged, irb_ifx, 999),
        "#20635: unconfigured VID 999 on IRB must still be rejected by unknown_ingress_vlan"
    );
    let scope = crate::afxdp::poll_descriptor::prerouting_ingress_scope_for_poll_stages(
        &fwd_tagged,
        irb_ifx,
        110,
        None,
        None,
    );
    assert_eq!(scope.logical_ifindex, irb_ifx);
    assert_eq!(
        scope.zone_name, "trust",
        "#20635: post-BviTerminate tagged IRB frame must preserve pre-routing zone_name"
    );
    assert_eq!(scope.ifname, "irb.1");

    // Case 4 (#20635 review P1): tagged member VID 100 (with shared trunk
    // `native_vlan_id: 110`) precedes native member VID 110 (`vlan_id: 110,
    // native_vlan_id: 110`). Both FDB-hit and empty-FDB replies for native VID 110
    // MUST leave untagged (never mis-tagged with VID 100), while VID 100 stays tagged.
    let mut fwd_ordered = ForwardingState::default();
    fwd_ordered.egress.insert(
        irb_ifx,
        EgressInterface {
            bind_ifindex: irb_ifx,
            vlan_id: 0,
            mtu: 1500,
            src_mac: irb_mac,
            zone_id: 1,
            redundancy_group: 0,
            primary_v4: Some(irb_v4),
            primary_v6: None,
        },
    );
    fwd_ordered.ifindex_to_zone_id.insert(irb_ifx, 1);
    fwd_ordered.ingress_logical_ifindex.insert((irb_ifx, 0), irb_ifx);
    let bd_ordered = BridgeDomainRuntime {
        bd_id: 2,
        name: "bd-ordered".to_string(),
        vlan_ids: vec![100, 110],
        mac_aging_ns: 300_000_000_000,
        mac_table_size: 4096,
        static_macs: Vec::new(),
        filter_input: None,
        filter_output: None,
        vxlan: None,
        bvi: Some(L2BviRuntime {
            irb_name: "irb.2".to_string(),
            irb_ifindex: irb_ifx,
            bd_id: 2,
            mac: irb_mac,
            redundancy_group: 0,
            ipv4_addrs: vec![irb_v4],
            ipv6_addrs: Vec::new(),
            vrrp_groups: Vec::new(),
        }),
        members: vec![
            // Tagged member 100 intentionally listed BEFORE native member 110.
            L2MemberRuntime {
                name: "ge-0/0/0.100".to_string(),
                ifindex: 601,
                bind_ifindex: phys_ifx,
                vlan_id: 100,
                native_vlan_id: 110,
                mtu: 1500,
                egress_vlan_rewrite: L2VlanRewriteAction::MatchMemberVlan,
                redundancy_group: 0,
                split_horizon_group: 0,
                filter_input: None,
                filter_output: None,
                link_up: true,
                remote_vtep: None,
            },
            L2MemberRuntime {
                name: "ge-0/0/0.110".to_string(),
                ifindex: 602,
                bind_ifindex: phys_ifx,
                vlan_id: 110,
                native_vlan_id: 110,
                mtu: 1500,
                egress_vlan_rewrite: L2VlanRewriteAction::MatchMemberVlan,
                redundancy_group: 0,
                split_horizon_group: 0,
                filter_input: None,
                filter_output: None,
                link_up: true,
                remote_vtep: None,
            },
        ],
    };
    let mut l2_ordered = L2State::default();
    l2_ordered.has_bridge_domains = true;
    l2_ordered.domains.push(bd_ordered);
    l2_ordered.bvi_by_ifindex.insert(irb_ifx, 0);
    l2_ordered.bridge_bind_ifindexes.insert(phys_ifx);
    l2_ordered.ingress_map.insert(
        L2IngressKey {
            bind_ifindex: phys_ifx,
            vlan_id: 100,
        },
        L2IngressBinding {
            bd_idx: 0,
            member_idx: 0,
        },
    );
    l2_ordered.ingress_map.insert(
        L2IngressKey {
            bind_ifindex: phys_ifx,
            vlan_id: 0,
        },
        L2IngressBinding {
            bd_idx: 0,
            member_idx: 1,
        },
    );
    fwd_ordered.l2 = l2_ordered;

    let mac_100 = [0x02, 0xaa, 0x11, 0x00, 0x01, 0x00];
    let raw_native_empty =
        build_untagged_v4_udp_frame(irb_mac, mac_110, Ipv4Addr::new(10, 110, 0, 31), remote_v4, 64);
    let meta_native_110 = UserspaceDpMeta {
        ingress_ifindex: irb_ifx as u32,
        ingress_vlan_id: 110,
        ingress_vlan_present: 0,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: raw_native_empty.len() as u16,
        ..Default::default()
    };
    let ptb_empty_native = build_frag_needed_v4_with_phys(
        &raw_native_empty,
        meta_native_110,
        irb_ifx,
        phys_ifx,
        &fwd_ordered,
        1400,
    )
    .expect("empty-FDB native 110 PTB");
    assert_eq!(
        u16::from_be_bytes([ptb_empty_native[12], ptb_empty_native[13]]),
        0x0800,
        "#20635: empty-FDB native VID 110 reply must leave untagged even when tagged VID 100 precedes it"
    );
    // Empty-FDB with ingress_vlan_id == 0 must also select native member 110 (untagged).
    let mut meta_native_zero = meta_native_110;
    meta_native_zero.ingress_vlan_id = 0;
    let ptb_empty_zero = build_frag_needed_v4_with_phys(
        &raw_native_empty,
        meta_native_zero,
        irb_ifx,
        phys_ifx,
        &fwd_ordered,
        1400,
    )
    .expect("empty-FDB vid=0 native PTB");
    assert_eq!(
        u16::from_be_bytes([ptb_empty_zero[12], ptb_empty_zero[13]]),
        0x0800,
        "#20635: empty-FDB vid=0 reply must pick native member 110, not preceding tagged member 100"
    );
    // Now learn BOTH mac_110 (native VID 110) and mac_100 (tagged VID 100) via L2 ingress.
    let _ = evaluate_l2_ingress(
        &fwd_ordered.l2,
        &fwd_ordered.l2_runtime,
        phys_ifx,
        0,
        &raw_native_empty,
        30_000,
        |_| true,
    );
    let ptb_hit_native = build_frag_needed_v4_with_phys(
        &raw_native_empty,
        meta_native_110,
        irb_ifx,
        phys_ifx,
        &fwd_ordered,
        1400,
    )
    .expect("FDB-hit native 110 PTB");
    assert_eq!(
        u16::from_be_bytes([ptb_hit_native[12], ptb_hit_native[13]]),
        0x0800,
        "#20635: FDB-hit native VID 110 reply must leave untagged even when tagged VID 100 precedes it"
    );
    let raw_tagged_100 = build_tagged_v4(mac_100, Ipv4Addr::new(10, 110, 0, 32), 100);
    let L2IngressAction::BviTerminate {
        untagged_frame: Some(stripped_100),
        ..
    } = evaluate_l2_ingress(
        &fwd_ordered.l2,
        &fwd_ordered.l2_runtime,
        phys_ifx,
        100,
        &raw_tagged_100,
        30_001,
        |_| true,
    )
    else {
        panic!("expected BviTerminate for VID 100");
    };
    let meta_tagged_100 = UserspaceDpMeta {
        ingress_ifindex: irb_ifx as u32,
        ingress_vlan_id: 100,
        ingress_vlan_present: 0,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: stripped_100.len() as u16,
        ..Default::default()
    };
    let ptb_hit_100 = build_frag_needed_v4_with_phys(
        &stripped_100,
        meta_tagged_100,
        irb_ifx,
        phys_ifx,
        &fwd_ordered,
        1400,
    )
    .expect("FDB-hit tagged 100 PTB");
    assert_eq!(u16::from_be_bytes([ptb_hit_100[12], ptb_hit_100[13]]), 0x8100);
    assert_eq!(u16::from_be_bytes([ptb_hit_100[14], ptb_hit_100[15]]) & 0x0fff, 100);
}
