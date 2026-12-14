//! Unit tests for RFC 7348 VXLAN overlay encap/decap, EVPN FDB sync, and VXLAN PMTU (#19576).
//!
//! Test names deliberately avoid family substrings (`frame`/`nat`/`session`/`checksum`)
//! so `debug-leg-census.py` stays clean without unrelated debug-leg entries.

use super::build::build_l2_state;
use super::fib::L2Endpoint;
use super::forward::{
    L2DropReason, L2IngressAction, L3ToBviAction, evaluate_l2_ingress, evaluate_l3_to_bvi_egress,
};
use super::vxlan::{
    VXLAN_DEFAULT_PORT, VXLAN_FLAG_I, VXLAN_IPV4_OVERHEAD, VXLAN_IPV6_OVERHEAD,
    VXLAN_SPLIT_HORIZON_GROUP, VxlanAtomicStats, VxlanDecapAction, VxlanDropReason,
    VxlanEncapError, VxlanUnderlayTarget, encap_vxlan_into_pooled, evaluate_vxlan_decap,
    fold_ones_complement, ipv4_header_checksum, ones_complement_add_bytes, udpv6_checksum,
    vxlan_entropy_src_port,
};
use super::vxlan_pmtu::{
    VxlanPmtuReplyParams, build_vxlan_pmtu_icmp_reply, effective_vxlan_inner_mtu,
};
use super::{L2State, SharedL2Runtime};
use crate::protocol::{
    BridgeDomainSnapshot, BridgeMemberSnapshot, BridgeStaticMacSnapshot, BridgeVxlanSnapshot,
    ConfigSnapshot, EvpnDomainSyncSnapshot, EvpnRemoteMacSnapshot, InterfaceAddressSnapshot,
    InterfaceSnapshot, L2FilterSnapshot, L2FilterTermSnapshot,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn build_eth_pkt(
    dst: [u8; 6],
    src: [u8; 6],
    outer_vlan: Option<u16>,
    inner_vlan: Option<u16>,
    ethertype: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(14 + 8 + payload.len());
    out.extend_from_slice(&dst);
    out.extend_from_slice(&src);
    if let Some(ov) = outer_vlan {
        if inner_vlan.is_some() {
            out.extend_from_slice(&0x88A8u16.to_be_bytes());
        } else {
            out.extend_from_slice(&0x8100u16.to_be_bytes());
        }
        out.extend_from_slice(&(ov & 0x0FFF).to_be_bytes());
    }
    if let Some(iv) = inner_vlan {
        out.extend_from_slice(&0x8100u16.to_be_bytes());
        out.extend_from_slice(&(iv & 0x0FFF).to_be_bytes());
    }
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(payload);
    out
}

fn build_ipv4_udp_payload(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
    df: bool,
    frag_off: u16,
    body: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + body.len()) as u16;
    let total_len = (20 + udp_len as usize) as u16;
    let mut ip = vec![0u8; total_len as usize];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_len.to_be_bytes());
    let mut flags_frag = frag_off & 0x1fff;
    if df {
        flags_frag |= 0x4000;
    }
    ip[6..8].copy_from_slice(&flags_frag.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let csum = ipv4_header_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());
    ip[20..22].copy_from_slice(&sport.to_be_bytes());
    ip[22..24].copy_from_slice(&dport.to_be_bytes());
    ip[24..26].copy_from_slice(&udp_len.to_be_bytes());
    ip[28..].copy_from_slice(body);
    ip
}

fn build_ipv6_udp_payload(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    body: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + body.len()) as u16;
    let mut ip6 = vec![0u8; 40 + udp_len as usize];
    ip6[0] = 0x60;
    ip6[4..6].copy_from_slice(&udp_len.to_be_bytes());
    ip6[6] = 17;
    ip6[7] = 64;
    ip6[8..24].copy_from_slice(&src.octets());
    ip6[24..40].copy_from_slice(&dst.octets());
    ip6[40..42].copy_from_slice(&sport.to_be_bytes());
    ip6[42..44].copy_from_slice(&dport.to_be_bytes());
    ip6[44..46].copy_from_slice(&udp_len.to_be_bytes());
    ip6[48..].copy_from_slice(body);
    let csum = udpv6_checksum(src, dst, &ip6[40..]);
    ip6[46..48].copy_from_slice(&csum.to_be_bytes());
    ip6
}

fn build_vxlan_wire_v4(
    outer_src: Ipv4Addr,
    outer_dst: Ipv4Addr,
    dport: u16,
    flags: u8,
    rsvd1: [u8; 3],
    vni: u32,
    rsvd2: u8,
    inner: &[u8],
) -> Vec<u8> {
    let mut vx = Vec::with_capacity(8 + inner.len());
    vx.push(flags);
    vx.extend_from_slice(&rsvd1);
    vx.push(((vni >> 16) & 0xff) as u8);
    vx.push(((vni >> 8) & 0xff) as u8);
    vx.push((vni & 0xff) as u8);
    vx.push(rsvd2);
    vx.extend_from_slice(inner);
    let ip = build_ipv4_udp_payload(outer_src, outer_dst, 55000, dport, false, 0, &vx);
    build_eth_pkt([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2], None, None, 0x0800, &ip)
}

fn sample_vxlan_state(underlay_domain: u32, underlay_rg: i32) -> (L2State, SharedL2Runtime) {
    let runtime = SharedL2Runtime::new();
    let snap = ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "irb.100".into(),
            ifindex: 60100,
            hardware_addr: "02:bf:bd:00:01:00".into(),
            addresses: vec![
                InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.100.0.1/24".into(),
                    scope: 0,
                    primary: true,
                },
                InterfaceAddressSnapshot {
                    family: "inet6".into(),
                    address: "2001:db8:100::1/64".into(),
                    scope: 0,
                    primary: true,
                },
            ],
            ..Default::default()
        }],
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            routing_interface: "irb.100".into(),
            irb_ifindex: 60100,
            bvi_mac: "02:bf:bd:00:01:00".into(),
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                bind_ifindex: 10,
                vlan_id: 0,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            }],
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10100,
                local_vtep: "10.255.0.1".into(),
                dst_port: VXLAN_DEFAULT_PORT,
                underlay_routing_instance: if underlay_domain == 0 {
                    String::new()
                } else {
                    "underlay".into()
                },
                underlay_routing_domain: underlay_domain,
                underlay_rg,
                ingress_node_replication: true,
                evpn_enabled: true,
                static_remote_vteps: vec!["10.255.0.2".into(), "10.255.0.3".into()],
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_l2_state(&snap, &runtime);
    runtime.reconcile_state(&state, 1_000_000_000);
    (state, runtime)
}

#[test]
fn vxlan_stats_cache_line_alignment_invariant() {
    assert!(std::mem::align_of::<VxlanAtomicStats>() >= 64);
}

#[test]
fn vxlan_entropy_port_covers_qinq_fragments_and_arp() {
    let ip_a = build_ipv4_udp_payload(
        Ipv4Addr::new(10, 1, 0, 1),
        Ipv4Addr::new(10, 1, 0, 2),
        12345,
        80,
        true,
        0,
        &[1, 2, 3, 4],
    );
    let ip_b = build_ipv4_udp_payload(
        Ipv4Addr::new(10, 1, 0, 1),
        Ipv4Addr::new(10, 1, 0, 2),
        12346,
        80,
        true,
        0,
        &[1, 2, 3, 4],
    );
    let untagged = build_eth_pkt([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2], None, None, 0x0800, &ip_a);
    let dot1q = build_eth_pkt([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2], Some(100), None, 0x0800, &ip_a);
    let qinq = build_eth_pkt([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2], Some(200), Some(100), 0x0800, &ip_a);
    let diff_flow = build_eth_pkt([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2], None, None, 0x0800, &ip_b);

    let p0 = vxlan_entropy_src_port(&untagged);
    let p1 = vxlan_entropy_src_port(&dot1q);
    let p2 = vxlan_entropy_src_port(&qinq);
    let p3 = vxlan_entropy_src_port(&diff_flow);
    assert!(p0 >= 49152 && p1 >= 49152 && p2 >= 49152 && p3 >= 49152);
    assert_eq!(p0, p1, "802.1Q tag must yield identical inner flow port");
    assert_eq!(p0, p2, "QinQ 802.1ad tags must yield identical inner flow port");
    assert_ne!(p0, p3, "distinct inner 5-tuples must spread entropy");

    // Fragment-safe: first fragment (MF=1) and trailing fragment (offset>0) must pin to same port!
    let mut frag0 = build_ipv4_udp_payload(
        Ipv4Addr::new(10, 1, 0, 1),
        Ipv4Addr::new(10, 1, 0, 2),
        12345,
        80,
        false,
        0,
        &[0xaa; 16],
    );
    frag0[6] |= 0x20; // MF=1
    let frag1 = build_ipv4_udp_payload(
        Ipv4Addr::new(10, 1, 0, 1),
        Ipv4Addr::new(10, 1, 0, 2),
        9999,
        9999,
        false,
        8, // non-zero fragment offset
        &[0xbb; 16],
    );
    let pf0 = vxlan_entropy_src_port(&build_eth_pkt([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2], None, None, 0x0800, &frag0));
    let pf1 = vxlan_entropy_src_port(&build_eth_pkt([0x02, 0, 0, 0, 0, 1], [0x02, 0, 0, 0, 0, 2], None, None, 0x0800, &frag1));
    assert_eq!(pf0, pf1, "all fragments of a datagram must hash to one outer UDP source port");

    // Non-IP ARP: deterministic MAC hash in ephemeral range.
    let arp = build_eth_pkt([0xff; 6], [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01], None, None, 0x0806, &[0u8; 28]);
    let pa = vxlan_entropy_src_port(&arp);
    assert!(pa >= 49152);
}

#[test]
fn vxlan_transit_udp_4789_never_hijacked() {
    let (state, runtime) = sample_vxlan_state(0, 0);
    let inner = build_eth_pkt([0x02, 0, 0, 0, 0, 0xaa], [0x02, 0, 0, 0, 0, 0xbb], None, None, 0x0800, &[0x45; 20]);

    // 1. Transit destination IP not owned by router -> NotVxlan, zero drop counters.
    let transit_pkt = build_vxlan_wire_v4(
        Ipv4Addr::new(198, 51, 100, 1),
        Ipv4Addr::new(203, 0, 113, 99),
        VXLAN_DEFAULT_PORT,
        VXLAN_FLAG_I,
        [0; 3],
        10100,
        0,
        &inner,
    );
    let act = evaluate_vxlan_decap(
        &state,
        &runtime,
        0,
        0,
        &transit_pkt,
        2_000_000_000,
        |ip, table| ip == IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)) && table == "inet.0",
        |_| true,
    );
    assert_eq!(act, VxlanDecapAction::NotVxlan);
    let st = runtime.vxlan_stats.snapshot();
    assert_eq!(st.invalid_header_dropped, 0);
    assert_eq!(st.unknown_vni_dropped, 0);

    // 2. Wrong underlay routing domain -> NotVxlan (VRF isolation).
    let local_pkt = build_vxlan_wire_v4(
        Ipv4Addr::new(10, 255, 0, 2),
        Ipv4Addr::new(10, 255, 0, 1),
        VXLAN_DEFAULT_PORT,
        VXLAN_FLAG_I,
        [0; 3],
        10100,
        0,
        &inner,
    );
    let act_vrf = evaluate_vxlan_decap(
        &state,
        &runtime,
        42, // foreign routing domain
        0,
        &local_pkt,
        2_000_000_000,
        |_, _| true,
        |_| true,
    );
    assert_eq!(act_vrf, VxlanDecapAction::NotVxlan);
}

#[test]
fn vxlan_decap_strict_validation_and_split_horizon() {
    let (state, runtime) = sample_vxlan_state(0, 1);
    let local_ip = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1));
    let owns = |ip: IpAddr, table: &str| ip == local_ip && table == "inet.0";

    let inner_mac_remote_a = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
    let inner_mac_remote_b = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];
    let inner_mac_local = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];

    // Pre-learn local host behind local port ge-0/0/0.0 (bind_ifindex=10).
    let local_pkt = build_eth_pkt([0xff; 6], inner_mac_local, None, None, 0x0800, &[0x45; 20]);
    match evaluate_l2_ingress(&state, &runtime, 10, 0, &local_pkt, 2_000_000_000, |_| true) {
        L2IngressAction::FloodTx { vxlan_targets, .. } => {
            assert_eq!(vxlan_targets.len(), 2, "local BUM must replicate to both remote VTEPs");
        }
        other => panic!("expected FloodTx with VXLAN replication, got {other:?}"),
    }

    // 1. Bad I-flag (0x00) -> fail-closed InvalidHeader drop.
    let inner = build_eth_pkt(inner_mac_local, inner_mac_remote_a, None, None, 0x0800, &[0x45; 20]);
    let bad_flag = build_vxlan_wire_v4(
        Ipv4Addr::new(10, 255, 0, 2),
        Ipv4Addr::new(10, 255, 0, 1),
        VXLAN_DEFAULT_PORT,
        0x00,
        [0; 3],
        10100,
        0,
        &inner,
    );
    assert_eq!(
        evaluate_vxlan_decap(&state, &runtime, 0, 1, &bad_flag, 3_000_000_000, owns, |_| true),
        VxlanDecapAction::Drop(VxlanDropReason::InvalidHeader)
    );

    // 2. Non-zero reserved byte -> fail-closed InvalidHeader drop.
    let bad_rsvd = build_vxlan_wire_v4(
        Ipv4Addr::new(10, 255, 0, 2),
        Ipv4Addr::new(10, 255, 0, 1),
        VXLAN_DEFAULT_PORT,
        VXLAN_FLAG_I,
        [0, 1, 0],
        10100,
        0,
        &inner,
    );
    assert_eq!(
        evaluate_vxlan_decap(&state, &runtime, 0, 1, &bad_rsvd, 3_000_000_000, owns, |_| true),
        VxlanDecapAction::Drop(VxlanDropReason::InvalidHeader)
    );

    // 3. Unknown VNI -> UnknownVni drop.
    let bad_vni = build_vxlan_wire_v4(
        Ipv4Addr::new(10, 255, 0, 2),
        Ipv4Addr::new(10, 255, 0, 1),
        VXLAN_DEFAULT_PORT,
        VXLAN_FLAG_I,
        [0; 3],
        99999,
        0,
        &inner,
    );
    assert_eq!(
        evaluate_vxlan_decap(&state, &runtime, 0, 1, &bad_vni, 3_000_000_000, owns, |_| true),
        VxlanDecapAction::Drop(VxlanDropReason::UnknownVni)
    );

    // 4. Standby HA RG -> HaInactive drop (no MAC learned!).
    let valid_vxlan = build_vxlan_wire_v4(
        Ipv4Addr::new(10, 255, 0, 2),
        Ipv4Addr::new(10, 255, 0, 1),
        VXLAN_DEFAULT_PORT,
        VXLAN_FLAG_I,
        [0; 3],
        10100,
        0,
        &inner,
    );
    assert_eq!(
        evaluate_vxlan_decap(&state, &runtime, 0, 1, &valid_vxlan, 3_000_000_000, owns, |_| false),
        VxlanDecapAction::Drop(VxlanDropReason::HaInactive)
    );
    assert!(runtime.fib.lookup(1, inner_mac_remote_a).is_none());

    // 5. Active HA RG -> decap succeeds, learns remote MAC as overlay-tagged RemoteVtep, forwards to local port 10!
    match evaluate_vxlan_decap(&state, &runtime, 0, 1, &valid_vxlan, 4_000_000_000, owns, |_| true) {
        VxlanDecapAction::UnicastLocalTx(target) => {
            assert_eq!(target.bind_ifindex, 10);
        }
        other => panic!("expected UnicastLocalTx to local port 10, got {other:?}"),
    }
    let (ep, is_static) = runtime.fib.lookup(1, inner_mac_remote_a).expect("overlay MAC learned");
    assert!(!is_static);
    assert_eq!(
        ep,
        L2Endpoint::RemoteVtep {
            vni: 10100,
            vtep_ip: IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
            split_horizon_group: VXLAN_SPLIT_HORIZON_GROUP,
            redundancy_group: 1,
        }
    );

    // 6. Overlay-to-overlay split-horizon: remote VTEP 10.255.0.3 sends frame destined to
    //    inner_mac_remote_a (behind 10.255.0.2) -> MUST DROP with SplitHorizon!
    let overlay_to_overlay = build_eth_pkt(inner_mac_remote_a, inner_mac_remote_b, None, None, 0x0800, &[0x45; 20]);
    let vxlan_from_vtep3 = build_vxlan_wire_v4(
        Ipv4Addr::new(10, 255, 0, 3),
        Ipv4Addr::new(10, 255, 0, 1),
        VXLAN_DEFAULT_PORT,
        VXLAN_FLAG_I,
        [0; 3],
        10100,
        0,
        &overlay_to_overlay,
    );
    assert_eq!(
        evaluate_vxlan_decap(&state, &runtime, 0, 1, &vxlan_from_vtep3, 5_000_000_000, owns, |_| true),
        VxlanDecapAction::Drop(VxlanDropReason::SplitHorizon)
    );
    assert_eq!(runtime.vxlan_stats.snapshot().split_horizon_dropped, 1);

    // 7. Local host replying to inner_mac_remote_a resolves to UnicastVxlan -> 10.255.0.2!
    let local_reply = build_eth_pkt(inner_mac_remote_a, inner_mac_local, None, None, 0x0800, &[0x45; 20]);
    match evaluate_l2_ingress(&state, &runtime, 10, 0, &local_reply, 6_000_000_000, |_| true) {
        L2IngressAction::UnicastVxlan { vni, remote_vtep, .. } => {
            assert_eq!(vni, 10100);
            assert_eq!(remote_vtep, IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)));
        }
        other => panic!("expected UnicastVxlan, got {other:?}"),
    }
}

#[test]
fn vxlan_encap_v4_and_v6_rfc8200_nonzero_udpv6_csum() {
    let inner = build_eth_pkt(
        [0x02, 0x11, 0, 0, 0, 1],
        [0x02, 0x22, 0, 0, 0, 2],
        Some(100),
        None,
        0x0800,
        &build_ipv4_udp_payload(
            Ipv4Addr::new(10, 1, 0, 10),
            Ipv4Addr::new(10, 1, 0, 20),
            5000,
            80,
            true,
            0,
            b"hello-vxlan",
        ),
    );
    let underlay = VxlanUnderlayTarget {
        egress_ifindex: 20,
        tx_ifindex: 20,
        tx_vlan_id: 200,
        src_mac: [0x02, 0xaa, 0, 0, 0, 1],
        dst_mac: [0x02, 0xbb, 0, 0, 0, 2],
        mtu: 1500,
        redundancy_group: 0,
    };

    // IPv4 underlay encap with outer VLAN 200.
    let tx4 = encap_vxlan_into_pooled(
        IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        10100,
        VXLAN_DEFAULT_PORT,
        underlay,
        &inner,
        &|_| true,
    )
    .expect("IPv4 VXLAN encap succeeds");
    let b4 = tx4.frame_bytes.as_slice();
    assert_eq!(u16::from_be_bytes([b4[12], b4[13]]), 0x8100);
    assert_eq!(u16::from_be_bytes([b4[14], b4[15]]), 200);
    assert_eq!(u16::from_be_bytes([b4[16], b4[17]]), 0x0800);
    // Verify IPv4 header csum folds to 0 (valid).
    assert_eq!(fold_ones_complement(ones_complement_add_bytes(0, &b4[18..38])), 0);
    // Verify VXLAN header at offset 18 + 20 + 8 = 46.
    assert_eq!(b4[46], VXLAN_FLAG_I);
    assert_eq!([b4[50], b4[51], b4[52]], [0x00, 0x27, 0x74]); // 10100 = 0x002774
    // Inner 802.1Q tag preserved verbatim at offset 54!
    assert_eq!(&b4[54..], inner.as_slice());

    // IPv6 underlay encap: RFC 8200 §8.1 mandates non-zero UDPv6 csum!
    let src6 = Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, 1);
    let dst6 = Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, 2);
    let underlay_no_vlan = VxlanUnderlayTarget { tx_vlan_id: 0, ..underlay };
    let tx6 = encap_vxlan_into_pooled(
        IpAddr::V6(src6),
        IpAddr::V6(dst6),
        10100,
        VXLAN_DEFAULT_PORT,
        underlay_no_vlan,
        &inner,
        &|_| true,
    )
    .expect("IPv6 VXLAN encap succeeds");
    let b6 = tx6.frame_bytes.as_slice();
    assert_eq!(u16::from_be_bytes([b6[12], b6[13]]), 0x86DD);
    let udp6_csum = u16::from_be_bytes([b6[14 + 40 + 6], b6[14 + 40 + 7]]);
    assert_ne!(udp6_csum, 0, "RFC 8200 §8.1 forbids zero UDPv6 csum");
    // Recomputing UDPv6 csum with the stored csum in place must fold to 0 (or 0xFFFF).
    let mut verify = b6[14 + 40..].to_vec();
    verify[6] = 0;
    verify[7] = 0;
    assert_eq!(udpv6_checksum(src6, dst6, &verify), udp6_csum);
}

#[test]
fn vxlan_pmtu_overhead_and_icmp_v4_v6_generation() {
    assert_eq!(VXLAN_IPV4_OVERHEAD, 50);
    assert_eq!(VXLAN_IPV6_OVERHEAD, 70);
    assert_eq!(effective_vxlan_inner_mtu(1500, false, false, 0), 1450);
    assert_eq!(effective_vxlan_inner_mtu(1500, false, true, 0), 1446);
    assert_eq!(effective_vxlan_inner_mtu(1500, true, false, 0), 1430);
    assert_eq!(effective_vxlan_inner_mtu(1500, true, true, 0), 1426);

    // Oversized IPv4 inner packet with underlay MTU 1500 -> MtuExceeded { effective_inner_mtu: 1450 }.
    let big_ip4 = build_ipv4_udp_payload(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(10, 100, 0, 50),
        40000,
        443,
        true,
        0,
        &vec![0xab; 1460],
    );
    let big_eth4 = build_eth_pkt([0x02, 0xbf, 0xbd, 0, 1, 0], [0x02, 0, 0, 0, 0, 9], None, None, 0x0800, &big_ip4);
    let underlay = VxlanUnderlayTarget {
        egress_ifindex: 20,
        tx_ifindex: 20,
        tx_vlan_id: 0,
        src_mac: [0x02, 0xaa, 0, 0, 0, 1],
        dst_mac: [0x02, 0xbb, 0, 0, 0, 2],
        mtu: 1500,
        redundancy_group: 0,
    };
    let err = encap_vxlan_into_pooled(
        IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        10100,
        VXLAN_DEFAULT_PORT,
        underlay,
        &big_eth4,
        &|_| true,
    )
    .expect_err("oversized packet must trigger MtuExceeded");
    let inner_mtu = match err {
        VxlanEncapError::MtuExceeded { effective_inner_mtu, .. } => {
            assert_eq!(effective_inner_mtu, 1450);
            effective_inner_mtu
        }
        other => panic!("expected MtuExceeded, got {other:?}"),
    };

    let params = VxlanPmtuReplyParams {
        reply_src_mac: [0x02, 0xbf, 0xbd, 0, 1, 0],
        reply_dst_mac: [0x02, 0, 0, 0, 0, 9],
        reply_vlan_id: 0,
        router_local_v4: Some(Ipv4Addr::new(192, 0, 2, 1)),
        router_local_v6: Some(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1)),
        effective_inner_mtu: inner_mtu as u32,
    };

    // IPv4 DF=1 -> ICMPv4 Type 3 Code 4 with Next-Hop MTU 1450.
    let icmp4 = build_vxlan_pmtu_icmp_reply(&big_eth4, params, |_| true).expect("ICMPv4 Frag Needed");
    let b = icmp4.as_slice();
    assert_eq!(u16::from_be_bytes([b[12], b[13]]), 0x0800);
    assert_eq!(b[14 + 9], 1); // ICMP
    assert_eq!(b[14 + 20], 3); // Type 3
    assert_eq!(b[14 + 21], 4); // Code 4
    assert_eq!(u16::from_be_bytes([b[14 + 26], b[14 + 27]]), 1450);
    assert_eq!(fold_ones_complement(ones_complement_add_bytes(0, &b[14 + 20..])), 0);

    // Rate-limit denied -> suppressed.
    assert!(build_vxlan_pmtu_icmp_reply(&big_eth4, params, |_| false).is_none());

    // DF=0 -> suppressed.
    let nodf_ip4 = build_ipv4_udp_payload(
        Ipv4Addr::new(192, 0, 2, 10),
        Ipv4Addr::new(10, 100, 0, 50),
        40000,
        443,
        false,
        0,
        &vec![0xab; 1460],
    );
    let nodf_eth4 = build_eth_pkt([0x02, 0xbf, 0xbd, 0, 1, 0], [0x02, 0, 0, 0, 0, 9], None, None, 0x0800, &nodf_ip4);
    assert!(build_vxlan_pmtu_icmp_reply(&nodf_eth4, params, |_| true).is_none());

    // IPv6 -> ICMPv6 Type 2 Code 0 with 32-bit MTU 1430 and <= 1280B IPv6 packet size.
    let big_ip6 = build_ipv6_udp_payload(
        Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 10),
        Ipv6Addr::new(0x2001, 0xdb8, 0x100, 0, 0, 0, 0, 50),
        40000,
        443,
        &vec![0xcd; 1450],
    );
    let big_eth6 = build_eth_pkt([0x02, 0xbf, 0xbd, 0, 1, 0], [0x02, 0, 0, 0, 0, 9], None, None, 0x86DD, &big_ip6);
    let params6 = VxlanPmtuReplyParams { effective_inner_mtu: 1430, ..params };
    let icmp6 = build_vxlan_pmtu_icmp_reply(&big_eth6, params6, |_| true).expect("ICMPv6 PTB");
    let b6 = icmp6.as_slice();
    assert_eq!(u16::from_be_bytes([b6[12], b6[13]]), 0x86DD);
    assert!(b6.len() - 14 <= 1280, "ICMPv6 PTB must not exceed 1280B IPv6 min MTU");
    assert_eq!(b6[14 + 6], 58); // ICMPv6
    assert_eq!(b6[14 + 40], 2); // Type 2 (Packet Too Big)
    assert_eq!(b6[14 + 41], 0); // Code 0
    assert_eq!(u32::from_be_bytes([b6[14 + 44], b6[14 + 45], b6[14 + 46], b6[14 + 47]]), 1430);
}

#[test]
fn vxlan_live_evpn_sync_and_withdrawal() {
    let (state, runtime) = sample_vxlan_state(0, 0);
    let evpn_mac = [0x02, 0xee, 0x00, 0x00, 0x00, 0x01];

    runtime.sync_evpn_domains(
        &state,
        &[EvpnDomainSyncSnapshot {
            bridge_domain: "bd100".into(),
            vni: 10100,
            remote_vteps: vec!["10.255.0.4".into()],
            remote_macs: vec![EvpnRemoteMacSnapshot {
                mac: "02:ee:00:00:00:01".into(),
                remote_vtep: "10.255.0.4".into(),
                vni: 10100,
            }],
        }],
        10_000_000_000,
    );

    // L3 -> BVI egress for EVPN Type-2 MAC resolves straight to UnicastVxlan -> 10.255.0.4!
    let routed = build_eth_pkt(evpn_mac, [0x02, 0xbf, 0xbd, 0, 1, 0], None, None, 0x0800, &[0x45; 20]);
    match evaluate_l3_to_bvi_egress(&state, &runtime, 60100, &routed, 11_000_000_000, |_| true) {
        L3ToBviAction::UnicastVxlan { vni, remote_vtep, .. } => {
            assert_eq!(vni, 10100);
            assert_eq!(remote_vtep, IpAddr::V4(Ipv4Addr::new(10, 255, 0, 4)));
        }
        other => panic!("expected UnicastVxlan via EVPN Type-2 MAC, got {other:?}"),
    }

    // Withdraw EVPN update: Type-2 MAC disappears cleanly while static VTEPs survive.
    runtime.sync_evpn_domains(&state, &[], 12_000_000_000);
    assert!(runtime.fib.lookup(1, evpn_mac).is_none());
    let bd = &state.domains[0];
    let remotes = bd.vxlan.as_ref().unwrap().effective_remote_vteps(bd.bd_id, &runtime);
    assert_eq!(remotes.len(), 2, "static remote VTEPs survive EVPN withdrawal");
}

#[test]
fn vxlan_output_acl_enforced_on_bum_and_l3_bvi_egress() {
    let runtime = SharedL2Runtime::new();
    let snap = ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "irb.100".into(),
            ifindex: 60100,
            hardware_addr: "02:bf:bd:00:01:00".into(),
            addresses: vec![InterfaceAddressSnapshot {
                family: "inet".into(),
                address: "10.100.0.1/24".into(),
                scope: 0,
                primary: true,
            }],
            ..Default::default()
        }],
        l2_filters: vec![L2FilterSnapshot {
            name: "deny-out".into(),
            terms: vec![L2FilterTermSnapshot {
                name: "drop-all".into(),
                action: "discard".into(),
                ..Default::default()
            }],
        }],
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            routing_interface: "irb.100".into(),
            irb_ifindex: 60100,
            bvi_mac: "02:bf:bd:00:01:00".into(),
            filter_output: "deny-out".into(),
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                bind_ifindex: 10,
                vlan_id: 0,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            }],
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10100,
                local_vtep: "10.255.0.1".into(),
                dst_port: VXLAN_DEFAULT_PORT,
                static_remote_vteps: vec!["10.255.0.2".into()],
                evpn_enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_l2_state(&snap, &runtime);
    runtime.reconcile_state(&state, 1_000_000_000);

    // 1. BUM flood from local port: output ACL must block VXLAN replication too.
    let bum = build_eth_pkt([0xff; 6], [0x02, 0, 0, 0, 0, 1], None, None, 0x0800, &[0x45; 20]);
    match evaluate_l2_ingress(&state, &runtime, 10, 0, &bum, 2_000_000_000, |_| true) {
        L2IngressAction::FloodTx { vxlan_targets, .. } => {
            assert!(vxlan_targets.is_empty(), "output ACL discard must block VXLAN BUM targets");
        }
        L2IngressAction::Drop(_) => {}
        other => panic!("unexpected BUM action under output ACL discard: {other:?}"),
    }

    // 2. L3 -> BVI -> VXLAN unicast (learned EVPN MAC) must be dropped by output ACL.
    let remote_mac = [0x02, 0xee, 0, 0, 0, 9];
    runtime.sync_evpn_domains(
        &state,
        &[EvpnDomainSyncSnapshot {
            bridge_domain: "bd100".into(),
            vni: 10100,
            remote_vteps: vec!["10.255.0.2".into()],
            remote_macs: vec![EvpnRemoteMacSnapshot {
                mac: "02:ee:00:00:00:09".into(),
                remote_vtep: "10.255.0.2".into(),
                vni: 10100,
            }],
        }],
        3_000_000_000,
    );
    let routed = build_eth_pkt(remote_mac, [0x02, 0xbf, 0xbd, 0, 1, 0], None, None, 0x0800, &[0x45; 20]);
    assert_eq!(
        evaluate_l3_to_bvi_egress(&state, &runtime, 60100, &routed, 4_000_000_000, |_| true),
        L3ToBviAction::Drop(L2DropReason::AclDiscard)
    );

    // 3. L3 -> BVI -> VXLAN unknown-unicast flood must also produce zero VXLAN targets.
    let unknown = build_eth_pkt([0x02, 0xdd, 0, 0, 0, 1], [0x02, 0xbf, 0xbd, 0, 1, 0], None, None, 0x0800, &[0x45; 20]);
    assert_eq!(
        evaluate_l3_to_bvi_egress(&state, &runtime, 60100, &unknown, 5_000_000_000, |_| true),
        L3ToBviAction::Drop(L2DropReason::NoMembers)
    );
}

#[test]
fn vxlan_trunk_ingress_vlan_tag_stripped_before_encap() {
    let runtime = SharedL2Runtime::new();
    let snap = ConfigSnapshot {
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/0.100".into(),
                ifindex: 10,
                bind_ifindex: 10,
                vlan_id: 100,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            }],
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10100,
                local_vtep: "10.255.0.1".into(),
                dst_port: VXLAN_DEFAULT_PORT,
                static_remote_vteps: vec!["10.255.0.2".into()],
                evpn_enabled: true,
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_l2_state(&snap, &runtime);
    runtime.reconcile_state(&state, 1_000_000_000);
    let remote_mac = [0x02, 0xaa, 0, 0, 0, 2];
    runtime.sync_evpn_domains(
        &state,
        &[EvpnDomainSyncSnapshot {
            bridge_domain: "bd100".into(),
            vni: 10100,
            remote_vteps: vec!["10.255.0.2".into()],
            remote_macs: vec![EvpnRemoteMacSnapshot {
                mac: "02:aa:00:00:00:02".into(),
                remote_vtep: "10.255.0.2".into(),
                vni: 10100,
            }],
        }],
        2_000_000_000,
    );

    let tagged = build_eth_pkt(remote_mac, [0x02, 0x11, 0, 0, 0, 1], Some(100), None, 0x0800, &[0x45; 20]);
    match evaluate_l2_ingress(&state, &runtime, 10, 100, &tagged, 3_000_000_000, |_| true) {
        L2IngressAction::UnicastVxlan { inner_frame, .. } => {
            let b = inner_frame.as_slice();
            assert_eq!(b.len(), tagged.len() - 4, "local 802.1Q tag must be stripped before VXLAN encap");
            assert_eq!(u16::from_be_bytes([b[12], b[13]]), 0x0800);
        }
        other => panic!("expected UnicastVxlan, got {other:?}"),
    }

    let stripped = crate::l2::forward::strip_local_vlan_for_vxlan_pooled(&tagged);
    assert_eq!(stripped.as_slice().len(), tagged.len() - 4);
    assert_eq!(u16::from_be_bytes([stripped.as_slice()[12], stripped.as_slice()[13]]), 0x0800);
}

#[test]
fn vxlan_remote_overlay_ndp_na_learning_and_rfc6864_df_and_precedence() {
    let runtime = SharedL2Runtime::new();
    let static_mac_local = [0x02, 0x55, 0, 0, 0, 1];
    let snap_evpn_mac = [0x02, 0x66, 0, 0, 0, 1];
    let bvi_mac = [0x02, 0xbf, 0xbd, 0, 1, 0];
    let snap = ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "irb.100".into(),
            ifindex: 60100,
            hardware_addr: "02:bf:bd:00:01:00".into(),
            addresses: vec![
                InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.100.0.1/24".into(),
                    scope: 0,
                    primary: true,
                },
                InterfaceAddressSnapshot {
                    family: "inet6".into(),
                    address: "2001:db8:100::1/64".into(),
                    scope: 0,
                    primary: true,
                },
            ],
            ..Default::default()
        }],
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            routing_interface: "irb.100".into(),
            irb_ifindex: 60100,
            bvi_mac: "02:bf:bd:00:01:00".into(),
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                bind_ifindex: 10,
                vlan_id: 0,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            }],
            static_macs: vec![BridgeStaticMacSnapshot {
                mac: "02:55:00:00:00:01".into(),
                interface: "ge-0/0/0.0".into(),
                ..Default::default()
            }],
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10100,
                local_vtep: "10.255.0.1".into(),
                dst_port: VXLAN_DEFAULT_PORT,
                underlay_rg: 2,
                static_remote_vteps: vec!["10.255.0.2".into()],
                evpn_enabled: true,
                evpn_remote_macs: vec![
                    // Attempt to hijack static_mac_local and bvi_mac via EVPN — must NEVER win!
                    EvpnRemoteMacSnapshot {
                        mac: "02:55:00:00:00:01".into(),
                        remote_vtep: "10.255.0.2".into(),
                        vni: 10100,
                    },
                    EvpnRemoteMacSnapshot {
                        mac: "02:bf:bd:00:01:00".into(),
                        remote_vtep: "10.255.0.2".into(),
                        vni: 10100,
                    },
                    EvpnRemoteMacSnapshot {
                        mac: "02:66:00:00:00:01".into(),
                        remote_vtep: "10.255.0.2".into(),
                        vni: 10100,
                    },
                ],
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state = build_l2_state(&snap, &runtime);
    runtime.reconcile_state(&state, 1_000_000_000);

    // 1. Precedence: BVI > static MAC > EVPN Type-2.
    assert!(matches!(runtime.fib.lookup(1, bvi_mac), Some((L2Endpoint::Bvi { .. }, true))));
    assert!(matches!(runtime.fib.lookup(1, static_mac_local), Some((L2Endpoint::LocalPort { .. }, true))));
    assert!(matches!(runtime.fib.lookup(1, snap_evpn_mac), Some((L2Endpoint::RemoteVtep { .. }, true))));

    // 2. Live sync_evpn_domains cleanly withdraws snapshot-seeded EVPN MAC while preserving static + BVI!
    runtime.sync_evpn_domains(
        &state,
        &[EvpnDomainSyncSnapshot {
            bridge_domain: "bd100".into(),
            vni: 10100,
            remote_vteps: vec![],
            remote_macs: vec![],
        }],
        2_000_000_000,
    );
    assert!(runtime.fib.lookup(1, snap_evpn_mac).is_none(), "snapshot EVPN MAC must withdraw");
    assert!(matches!(runtime.fib.lookup(1, static_mac_local), Some((L2Endpoint::LocalPort { .. }, true))));

    // 3. Remote overlay unsolicited NDP NA (multicast ff02::1) teaches BVI neighbor hint!
    let na_target_ip = Ipv6Addr::new(0x2001, 0xdb8, 0x100, 0, 0, 0, 0, 0x42);
    let na_target_mac = [0x02, 0x77, 0, 0, 0, 0x42];
    let mut icmp6_na = vec![0u8; 32];
    icmp6_na[0] = 136; // Neighbor Advertisement
    icmp6_na[8..24].copy_from_slice(&na_target_ip.octets());
    icmp6_na[24] = 2; // Target Link-Layer Address option
    icmp6_na[25] = 1; // 8 bytes
    icmp6_na[26..32].copy_from_slice(&na_target_mac);
    let mut ip6 = vec![0u8; 40 + icmp6_na.len()];
    ip6[0] = 0x60;
    ip6[4..6].copy_from_slice(&(icmp6_na.len() as u16).to_be_bytes());
    ip6[6] = 58; // ICMPv6
    ip6[7] = 255; // Hop limit
    ip6[8..24].copy_from_slice(&na_target_ip.octets());
    ip6[24..40].copy_from_slice(&Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1).octets());
    ip6[40..].copy_from_slice(&icmp6_na);
    let inner_na = build_eth_pkt([0x33, 0x33, 0, 0, 0, 1], na_target_mac, None, None, 0x86DD, &ip6);
    let vxlan_na = build_vxlan_wire_v4(
        Ipv4Addr::new(10, 255, 0, 2),
        Ipv4Addr::new(10, 255, 0, 1),
        VXLAN_DEFAULT_PORT,
        VXLAN_FLAG_I,
        [0; 3],
        10100,
        0,
        &inner_na,
    );
    match evaluate_vxlan_decap(
        &state,
        &runtime,
        0,
        2,
        &vxlan_na,
        3_000_000_000,
        |ip, tbl| ip == IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)) && tbl == "inet.0",
        |_| true,
    ) {
        VxlanDecapAction::FloodLocalTx { bvi_punt: Some(punt), .. } => {
            let hint = punt.learned_neighbor.expect("overlay NDP NA must populate BVI neighbor hint");
            assert_eq!(hint.irb_ifindex, 60100);
            assert_eq!(hint.ip, IpAddr::V6(na_target_ip));
            assert_eq!(hint.mac, na_target_mac);
        }
        other => panic!("expected FloodLocalTx with NDP NA hint, got {other:?}"),
    }

    // 4. HA demotion `purge_rg(2)` clears dynamic overlay-learned MAC carrying underlay_rg=2!
    assert!(runtime.fib.lookup(1, na_target_mac).is_some());
    assert_eq!(runtime.purge_rg(2), 1);
    assert!(runtime.fib.lookup(1, na_target_mac).is_none());

    // 5. Outer IPv4 VXLAN encap sets DF=1 (0x4000) per RFC 6864.
    let underlay = VxlanUnderlayTarget {
        egress_ifindex: 20,
        tx_ifindex: 20,
        tx_vlan_id: 0,
        src_mac: [0x02, 0xaa, 0, 0, 0, 1],
        dst_mac: [0x02, 0xbb, 0, 0, 0, 2],
        mtu: 1500,
        redundancy_group: 0,
    };
    let enc = encap_vxlan_into_pooled(
        IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2)),
        10100,
        VXLAN_DEFAULT_PORT,
        underlay,
        &inner_na,
        &|_| true,
    )
    .expect("encap v4");
    let df_field = u16::from_be_bytes([enc.frame_bytes.as_slice()[14 + 6], enc.frame_bytes.as_slice()[14 + 7]]);
    assert_eq!(df_field & 0x4000, 0x4000, "outer IPv4 VXLAN must set DF=1");

    // 6. RFC 8200 §8.1: outer UDPv6 with zero checksum is rejected by parse_outer_udp.
    let enc6 = encap_vxlan_into_pooled(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
        10100,
        VXLAN_DEFAULT_PORT,
        underlay,
        &inner_na,
        &|_| true,
    )
    .expect("encap v6");
    let mut bad_v6 = enc6.frame_bytes.as_slice().to_vec();
    assert!(crate::l2::vxlan::parse_outer_udp(&bad_v6).is_some());
    bad_v6[14 + 40 + 6] = 0;
    bad_v6[14 + 40 + 7] = 0;
    assert!(crate::l2::vxlan::parse_outer_udp(&bad_v6).is_none(), "zero UDPv6 csum must be rejected");
}

#[test]
fn vxlan_vni_change_does_not_reuse_old_evpn_entries_19662() {
    let (state_old, runtime) = sample_vxlan_state(0, 0);
    let old_mac = [0x02, 0xee, 0x00, 0x00, 0x10, 0x10];
    let old_vtep = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 9));

    // Populate live EVPN state on VNI 10100.
    runtime.sync_evpn_domains(
        &state_old,
        &[EvpnDomainSyncSnapshot {
            bridge_domain: "bd100".into(),
            vni: 10100,
            remote_vteps: vec!["10.255.0.9".into()],
            remote_macs: vec![EvpnRemoteMacSnapshot {
                mac: "02:ee:00:00:10:10".into(),
                remote_vtep: "10.255.0.9".into(),
                vni: 10100,
            }],
        }],
        2_000_000_000,
    );
    assert!(runtime.fib.lookup(1, old_mac).is_some());

    // Change bd100's VNI from 10100 to 10200 (keeping BD name & bd_id) without a mirror refresh.
    // Even if snapshot still carries a stale VNI-10100 MAC row, Rust must reject it.
    let snap_new = ConfigSnapshot {
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                bind_ifindex: 10,
                vlan_id: 0,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            }],
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10200,
                local_vtep: "10.255.0.1".into(),
                dst_port: VXLAN_DEFAULT_PORT,
                ingress_node_replication: true,
                evpn_enabled: true,
                static_remote_vteps: vec!["10.255.0.2".into()],
                evpn_remote_macs: vec![EvpnRemoteMacSnapshot {
                    mac: "02:ee:00:00:10:11".into(),
                    remote_vtep: "10.255.0.9".into(),
                    vni: 10100,
                }],
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state_new = build_l2_state(&snap_new, &runtime);
    runtime.reconcile_state(&state_new, 3_000_000_000);

    let bd = &state_new.domains[0];
    let vx = bd.vxlan.as_ref().unwrap();
    assert_eq!(bd.bd_id, 1, "same BD name retains stable bd_id");
    assert!(
        runtime.fib.lookup(bd.bd_id, old_mac).is_none(),
        "old VNI 10100 EVPN MAC must be swept on VNI change"
    );
    assert!(
        runtime
            .fib
            .lookup(bd.bd_id, [0x02, 0xee, 0x00, 0x00, 0x10, 0x11])
            .is_none(),
        "mismatched-VNI snapshot EVPN MAC must not be installed"
    );
    let eff = vx.effective_remote_vteps(bd.bd_id, &runtime);
    assert!(
        !eff.contains(&old_vtep),
        "old VNI 10100 EVPN VTEP must not appear on VNI 10200: {eff:?}"
    );

    // Delayed replay of an old VNI-10100 live sync update must also be rejected.
    runtime.sync_evpn_domains(
        &state_new,
        &[EvpnDomainSyncSnapshot {
            bridge_domain: "bd100".into(),
            vni: 10100,
            remote_vteps: vec!["10.255.0.9".into()],
            remote_macs: vec![EvpnRemoteMacSnapshot {
                mac: "02:ee:00:00:10:10".into(),
                remote_vtep: "10.255.0.9".into(),
                vni: 10100,
            }],
        }],
        4_000_000_000,
    );
    assert!(runtime.fib.lookup(bd.bd_id, old_mac).is_none());
    assert!(
        !vx.effective_remote_vteps(bd.bd_id, &runtime)
            .contains(&old_vtep)
    );
}

#[test]
fn vxlan_removing_remote_vtep_prunes_dynamic_learned_unicast_19663() {
    let (state_ab, runtime) = sample_vxlan_state(0, 0);
    let mac_a = [0x02, 0xaa, 0x10, 0x00, 0x00, 0x01];
    let mac_b = [0x02, 0xbb, 0x10, 0x00, 0x00, 0x02];
    let local_host = [0x02, 0xcc, 0x10, 0x00, 0x00, 0x03];
    let vtep_a = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 2));
    let vtep_b = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 3));

    // Data-plane learn mac_a behind VTEP A and mac_b behind VTEP B via VXLAN decap.
    let inner_a = build_eth_pkt(local_host, mac_a, None, None, 0x0800, &[0x45; 20]);
    let pkt_a = build_vxlan_wire_v4(
        Ipv4Addr::new(10, 255, 0, 2),
        Ipv4Addr::new(10, 255, 0, 1),
        VXLAN_DEFAULT_PORT,
        VXLAN_FLAG_I,
        [0, 0, 0],
        10100,
        0,
        &inner_a,
    );
    let _ = evaluate_vxlan_decap(
        &state_ab,
        &runtime,
        0,
        0,
        &pkt_a,
        2_000_000_000,
        |ip, tbl| ip == IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)) && tbl == "inet.0",
        |_| true,
    );
    let inner_b = build_eth_pkt(local_host, mac_b, None, None, 0x0800, &[0x45; 20]);
    let pkt_b = build_vxlan_wire_v4(
        Ipv4Addr::new(10, 255, 0, 3),
        Ipv4Addr::new(10, 255, 0, 1),
        VXLAN_DEFAULT_PORT,
        VXLAN_FLAG_I,
        [0, 0, 0],
        10100,
        0,
        &inner_b,
    );
    let _ = evaluate_vxlan_decap(
        &state_ab,
        &runtime,
        0,
        0,
        &pkt_b,
        2_000_000_000,
        |ip, tbl| ip == IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)) && tbl == "inet.0",
        |_| true,
    );
    assert!(runtime.fib.lookup(1, mac_a).is_some());
    assert!(runtime.fib.lookup(1, mac_b).is_some());

    // Remove static VTEP A (10.255.0.2), keeping ONLY static VTEP B (10.255.0.3) on the same BD/VNI.
    let snap_only_b = ConfigSnapshot {
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                bind_ifindex: 10,
                vlan_id: 0,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            }],
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10100,
                local_vtep: "10.255.0.1".into(),
                dst_port: VXLAN_DEFAULT_PORT,
                ingress_node_replication: true,
                evpn_enabled: false,
                static_remote_vteps: vec!["10.255.0.3".into()],
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state_b = build_l2_state(&snap_only_b, &runtime);
    runtime.reconcile_state(&state_b, 3_000_000_000);

    // mac_a (learned behind removed VTEP A) must be pruned; mac_b (behind VTEP B) survives.
    assert!(
        runtime.fib.lookup(1, mac_a).is_none(),
        "dynamic MAC learned behind removed VTEP A must be pruned"
    );
    assert!(
        runtime.fib.lookup(1, mac_b).is_some(),
        "dynamic MAC learned behind retained VTEP B must remain"
    );

    // Local ingress destined for mac_a must flood through VTEP B, NOT unicast to removed VTEP A.
    let to_a = build_eth_pkt(mac_a, local_host, None, None, 0x0800, &[0x45; 20]);
    match evaluate_l2_ingress(&state_b, &runtime, 10, 0, &to_a, 4_000_000_000, |_| true) {
        L2IngressAction::FloodTx { vxlan_targets, .. } => {
            assert_eq!(vxlan_targets.as_slice(), &[(1, 10100, vtep_b)]);
            assert!(
                !vxlan_targets.iter().any(|(_, _, ip)| *ip == vtep_a),
                "removed VTEP A must not receive flooded traffic"
            );
        }
        other => panic!("expected FloodTx to remaining VTEP B, got {other:?}"),
    }

    // Local ingress destined for mac_b still unicasts straight to VTEP B.
    let to_b = build_eth_pkt(mac_b, local_host, None, None, 0x0800, &[0x45; 20]);
    match evaluate_l2_ingress(&state_b, &runtime, 10, 0, &to_b, 4_000_000_000, |_| true) {
        L2IngressAction::UnicastVxlan { remote_vtep, .. } => {
            assert_eq!(remote_vtep, vtep_b);
        }
        other => panic!("expected UnicastVxlan to retained VTEP B, got {other:?}"),
    }

    // Remove the LAST static VTEP ([B] -> []): mac_b must also be pruned (never fail open!).
    let snap_empty_static = ConfigSnapshot {
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                bind_ifindex: 10,
                vlan_id: 0,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            }],
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10100,
                local_vtep: "10.255.0.1".into(),
                dst_port: VXLAN_DEFAULT_PORT,
                ingress_node_replication: true,
                evpn_enabled: false,
                static_remote_vteps: vec![],
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state_empty = build_l2_state(&snap_empty_static, &runtime);
    runtime.reconcile_state(&state_empty, 5_000_000_000);
    assert!(
        runtime.fib.lookup(1, mac_b).is_none(),
        "removing the last static VTEP ([B] -> []) must prune dynamic mac_b"
    );
    match evaluate_l2_ingress(&state_empty, &runtime, 10, 0, &to_b, 6_000_000_000, |_| {
        true
    }) {
        L2IngressAction::UnicastVxlan { .. } => {
            panic!("empty static VTEP list must never unicast VXLAN to removed VTEP B")
        }
        _ => {}
    }

    // EVPN last-peer withdrawal: learn dynamic MAC behind EVPN-only VTEP C, then withdraw C.
    let vtep_c = IpAddr::V4(Ipv4Addr::new(10, 255, 0, 9));
    let mac_c = [0x02, 0xdd, 0x10, 0x00, 0x00, 0x09];
    let snap_evpn_only = ConfigSnapshot {
        bridge_domains: vec![BridgeDomainSnapshot {
            name: "bd100".into(),
            vlan_ids: vec![100],
            members: vec![BridgeMemberSnapshot {
                name: "ge-0/0/0.0".into(),
                ifindex: 10,
                bind_ifindex: 10,
                vlan_id: 0,
                mtu: 1500,
                link_up: Some(true),
                ..Default::default()
            }],
            vxlan: Some(BridgeVxlanSnapshot {
                vni: 10100,
                local_vtep: "10.255.0.1".into(),
                dst_port: VXLAN_DEFAULT_PORT,
                ingress_node_replication: true,
                evpn_enabled: true,
                static_remote_vteps: vec![],
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let state_evpn = build_l2_state(&snap_evpn_only, &runtime);
    runtime.reconcile_state(&state_evpn, 7_000_000_000);
    runtime.sync_evpn_domains(
        &state_evpn,
        &[EvpnDomainSyncSnapshot {
            bridge_domain: "bd100".into(),
            vni: 10100,
            remote_vteps: vec!["10.255.0.9".into()],
            remote_macs: vec![],
        }],
        7_500_000_000,
    );
    let inner_c = build_eth_pkt(local_host, mac_c, None, None, 0x0800, &[0x45; 20]);
    let pkt_c = build_vxlan_wire_v4(
        Ipv4Addr::new(10, 255, 0, 9),
        Ipv4Addr::new(10, 255, 0, 1),
        VXLAN_DEFAULT_PORT,
        VXLAN_FLAG_I,
        [0, 0, 0],
        10100,
        0,
        &inner_c,
    );
    let _ = evaluate_vxlan_decap(
        &state_evpn,
        &runtime,
        0,
        0,
        &pkt_c,
        8_000_000_000,
        |ip, tbl| ip == IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)) && tbl == "inet.0",
        |_| true,
    );
    assert!(runtime.fib.lookup(1, mac_c).is_some());
    assert!(
        state_evpn.domains[0]
            .vxlan
            .as_ref()
            .unwrap()
            .has_effective_remote_vtep(1, &runtime, vtep_c)
    );

    // Withdraw the last EVPN peer: dynamic mac_c must be pruned AND decap from VTEP C denied!
    runtime.sync_evpn_domains(
        &state_evpn,
        &[EvpnDomainSyncSnapshot {
            bridge_domain: "bd100".into(),
            vni: 10100,
            remote_vteps: vec![],
            remote_macs: vec![],
        }],
        9_000_000_000,
    );
    assert!(
        runtime.fib.lookup(1, mac_c).is_none(),
        "withdrawing the last EVPN peer must prune dynamic mac_c"
    );
    match evaluate_vxlan_decap(
        &state_evpn,
        &runtime,
        0,
        0,
        &pkt_c,
        9_500_000_000,
        |ip, tbl| ip == IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1)) && tbl == "inet.0",
        |_| true,
    ) {
        VxlanDecapAction::Drop(VxlanDropReason::UnauthorizedSource) => {}
        other => panic!("EVPN empty effective VTEP set must fail closed on decap, got {other:?}"),
    }
}
