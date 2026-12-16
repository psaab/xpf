//! Regression tests for #20198 (companion-absent embedded-ICMP return
//! resolution ignores directional PBR stamp), #20316 (same-family embedded-ICMP
//! builders reject corrupted outer/embedded checksums), and #20191 (QinQ
//! 22-byte header emission across all four embedded-ICMP builders).

use super::*;
use crate::afxdp::types::QinqEgressTag;
use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_UDP};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn valid_v4_icmp_error_frame(
    outer_src: Ipv4Addr,
    outer_dst: Ipv4Addr,
    emb_src: Ipv4Addr,
    emb_dst: Ipv4Addr,
) -> (Vec<u8>, UserspaceDpMeta) {
    let mut quoted = vec![0u8; 28];
    quoted[0] = 0x45;
    quoted[2..4].copy_from_slice(&28u16.to_be_bytes());
    quoted[8] = 64;
    quoted[9] = PROTO_UDP;
    quoted[12..16].copy_from_slice(&emb_src.octets());
    quoted[16..20].copy_from_slice(&emb_dst.octets());
    let emb_sum = checksum16(&quoted[..20]);
    quoted[10..12].copy_from_slice(&emb_sum.to_be_bytes());
    quoted[20..22].copy_from_slice(&40001u16.to_be_bytes());
    quoted[22..24].copy_from_slice(&53u16.to_be_bytes());
    quoted[24..26].copy_from_slice(&8u16.to_be_bytes());

    let total_len = 20 + 8 + quoted.len();
    let mut frame = vec![0u8; 14 + total_len];
    frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let ip = &mut frame[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_ICMP;
    ip[12..16].copy_from_slice(&outer_src.octets());
    ip[16..20].copy_from_slice(&outer_dst.octets());
    let ip_sum = checksum16(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    ip[20] = 3; // Dest Unreachable
    ip[21] = 4; // Frag Needed
    ip[26..28].copy_from_slice(&1400u16.to_be_bytes());
    ip[28..].copy_from_slice(&quoted);
    let icmp_sum = checksum16(&ip[20..]);
    ip[22..24].copy_from_slice(&icmp_sum.to_be_bytes());

    let meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        l3_offset: 14,
        l4_offset: 34,
        pkt_len: frame.len() as u16,
        ..Default::default()
    };
    (frame, meta)
}

fn valid_v6_icmp_error_frame(
    outer_src: Ipv6Addr,
    outer_dst: Ipv6Addr,
    emb_src: Ipv6Addr,
    emb_dst: Ipv6Addr,
) -> (Vec<u8>, UserspaceDpMeta) {
    let mut quoted = vec![0u8; 48];
    quoted[0] = 0x60;
    quoted[4..6].copy_from_slice(&8u16.to_be_bytes());
    quoted[6] = PROTO_UDP;
    quoted[7] = 64;
    quoted[8..24].copy_from_slice(&emb_src.octets());
    quoted[24..40].copy_from_slice(&emb_dst.octets());
    quoted[40..42].copy_from_slice(&40001u16.to_be_bytes());
    quoted[42..44].copy_from_slice(&53u16.to_be_bytes());
    quoted[44..46].copy_from_slice(&8u16.to_be_bytes());

    let icmp_len = 8 + quoted.len();
    let mut frame = vec![0u8; 14 + 40 + icmp_len];
    frame[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let ip = &mut frame[14..];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    ip[6] = PROTO_ICMPV6;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&outer_src.octets());
    ip[24..40].copy_from_slice(&outer_dst.octets());
    ip[40] = 2; // PTB
    ip[41] = 0;
    ip[44..48].copy_from_slice(&1280u32.to_be_bytes());
    ip[48..].copy_from_slice(&quoted);
    let mut csum = checksum16_ipv6(outer_src, outer_dst, PROTO_ICMPV6, &ip[40..]);
    if csum == 0 {
        csum = 0xffff;
    }
    ip[42..44].copy_from_slice(&csum.to_be_bytes());

    let meta = UserspaceDpMeta {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        l3_offset: 14,
        l4_offset: 54,
        pkt_len: frame.len() as u16,
        ..Default::default()
    };
    (frame, meta)
}

fn sample_match(
    orig_src: IpAddr,
    orig_dst: IpAddr,
    rewrite_src: Option<IpAddr>,
    outbound_snat: bool,
) -> EmbeddedIcmpMatch {
    EmbeddedIcmpMatch {
        nat: NatDecision {
            rewrite_src,
            rewrite_src_port: Some(50001),
            ..Default::default()
        },
        original_src: orig_src,
        original_src_port: 12345,
        original_dst: orig_dst,
        original_dst_port: 53,
        embedded_proto: PROTO_UDP,
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 4100,
            tx_ifindex: 11,
            tunnel_endpoint_id: 0,
            next_hop: None,
            neighbor_mac: Some([0xaa; 6]),
            src_mac: Some([0xbb; 6]),
            tx_vlan_id: 100,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        metadata: SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 0,
            egress_zone: 0,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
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
            nat_scope_ifindex: None,
        },
        outbound_snat,
        quoted_is_reply: false,
        related_expected_zone: 0,
        budget_key: SessionKey {
            addr_family: match orig_src {
                IpAddr::V4(_) => libc::AF_INET as u8,
                IpAddr::V6(_) => libc::AF_INET6 as u8,
            },
            protocol: PROTO_UDP,
            src_ip: orig_src,
            dst_ip: orig_dst,
            src_port: 12345,
            dst_port: 53,
            routing_domain: 0,
            discriminator: crate::session::TunnelDiscriminator::None,
        },
        reply_reverse: None,
    }
}

#[test]
fn corrupted_same_family_icmp_errors_rejected_all_four_builders_20316() {
    let router4 = Ipv4Addr::new(198, 51, 100, 1);
    let snat4 = Ipv4Addr::new(203, 0, 113, 10);
    let client4 = Ipv4Addr::new(10, 0, 1, 50);
    let server4 = Ipv4Addr::new(198, 51, 100, 99);

    let (v4_ok, m4) = valid_v4_icmp_error_frame(router4, snat4, snat4, server4);
    let match4_rev = sample_match(IpAddr::V4(client4), IpAddr::V4(server4), Some(IpAddr::V4(snat4)), false);
    let match4_out = sample_match(IpAddr::V4(client4), IpAddr::V4(server4), Some(IpAddr::V4(snat4)), true);

    assert!(build_nat_reversed_icmp_error_v4(&v4_ok, m4, &match4_rev).is_some());
    assert!(build_snat_outbound_icmp_error_v4(&v4_ok, m4, &match4_out).is_some());

    // Corrupt outer ICMP checksum (damage MTU byte).
    let mut bad_outer_icmp = v4_ok.clone();
    bad_outer_icmp[14 + 27] ^= 0x04;
    assert!(build_nat_reversed_icmp_error_v4(&bad_outer_icmp, m4, &match4_rev).is_none());
    assert!(build_snat_outbound_icmp_error_v4(&bad_outer_icmp, m4, &match4_out).is_none());

    // Corrupt outer IPv4 header checksum.
    let mut bad_outer_ip = v4_ok.clone();
    bad_outer_ip[14 + 10] ^= 0xff;
    assert!(build_nat_reversed_icmp_error_v4(&bad_outer_ip, m4, &match4_rev).is_none());
    assert!(build_snat_outbound_icmp_error_v4(&bad_outer_ip, m4, &match4_out).is_none());

    // Corrupt embedded IPv4 header checksum (while keeping outer ICMP checksum valid).
    let mut bad_emb_ip = v4_ok.clone();
    bad_emb_ip[14 + 28 + 10] ^= 0x55;
    bad_emb_ip[14 + 22..14 + 24].copy_from_slice(&[0, 0]);
    let recomputed = checksum16(&bad_emb_ip[14 + 20..]);
    bad_emb_ip[14 + 22..14 + 24].copy_from_slice(&recomputed.to_be_bytes());
    assert!(build_nat_reversed_icmp_error_v4(&bad_emb_ip, m4, &match4_rev).is_none());
    assert!(build_snat_outbound_icmp_error_v4(&bad_emb_ip, m4, &match4_out).is_none());

    // IPv6: valid succeeds, corrupted outer ICMPv6 checksum fails both builders.
    let router6: Ipv6Addr = "2001:db8:2::1".parse().unwrap();
    let snat6: Ipv6Addr = "2001:db8:9::10".parse().unwrap();
    let client6: Ipv6Addr = "2001:db8:1::50".parse().unwrap();
    let server6: Ipv6Addr = "2001:db8:2::99".parse().unwrap();
    let (v6_ok, m6) = valid_v6_icmp_error_frame(router6, snat6, snat6, server6);
    let match6_rev = sample_match(IpAddr::V6(client6), IpAddr::V6(server6), Some(IpAddr::V6(snat6)), false);
    let match6_out = sample_match(IpAddr::V6(client6), IpAddr::V6(server6), Some(IpAddr::V6(snat6)), true);

    assert!(build_nat_reversed_icmp_error_v6(&v6_ok, m6, &match6_rev).is_some());
    assert!(build_snat_outbound_icmp_error_v6(&v6_ok, m6, &match6_out).is_some());

    let mut bad_v6 = v6_ok.clone();
    bad_v6[14 + 47] ^= 0x08; // corrupt PTB MTU without updating ICMPv6 checksum
    assert!(build_nat_reversed_icmp_error_v6(&bad_v6, m6, &match6_rev).is_none());
    assert!(build_snat_outbound_icmp_error_v6(&bad_v6, m6, &match6_out).is_none());

    // #20191: QinQ 22-byte header emitted across all four same-family builders.
    let qinq = Some(QinqEgressTag {
        outer_tpid: 0x88a8,
        outer_vlan_id: 100,
        inner_vlan_id: 200,
    });
    let q4_rev = build_nat_reversed_icmp_error_v4_with_qinq(&v4_ok, m4, &match4_rev, qinq).unwrap();
    let q4_out = build_snat_outbound_icmp_error_v4_with_qinq(&v4_ok, m4, &match4_out, qinq).unwrap();
    let q6_rev = build_nat_reversed_icmp_error_v6_with_qinq(&v6_ok, m6, &match6_rev, qinq).unwrap();
    let q6_out = build_snat_outbound_icmp_error_v6_with_qinq(&v6_ok, m6, &match6_out, qinq).unwrap();
    assert_eq!(&q4_rev[12..22], &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]);
    assert_eq!(&q4_out[12..22], &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x08, 0x00]);
    assert_eq!(&q6_rev[12..22], &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x86, 0xdd]);
    assert_eq!(&q6_out[12..22], &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x86, 0xdd]);
}

#[test]
fn embedded_icmp_return_resolution_with_ingress_uses_ingress_domain_20198() {
    use crate::afxdp::icmp_embed::return_resolution::embedded_icmp_return_resolution_with_ingress;
    use crate::prefix::PrefixV4;

    let (lan_domain, lan_check) = crate::session::install_table_identity("lan-vrf");
    let (pbr_domain, pbr_check) = crate::session::install_table_identity("isp2-pbr");
    let client_v4 = Ipv4Addr::new(10, 77, 1, 50);
    let server_v4 = Ipv4Addr::new(198, 51, 100, 20);
    let lan_egress = 11;
    let pbr_wan_egress = 22;
    let default_egress = 99;
    let phys_ingress = 7;
    let vlan_id = 80u16;
    let logical_ingress = 7080;

    let mut forwarding = ForwardingState::default();
    forwarding.has_routing_domains = true;
    forwarding
        .ingress_logical_ifindex
        .insert((phys_ingress, vlan_id), logical_ingress);
    forwarding
        .ifindex_to_routing_domain
        .insert(logical_ingress, lan_domain);
    forwarding.install_tables.insert(
        lan_domain,
        InstallTables {
            v4: Some("lan-vrf.inet.0".to_string()),
            v6: None,
            h2: lan_check,
        },
    );
    forwarding.install_tables.insert(
        pbr_domain,
        InstallTables {
            v4: Some("isp2-pbr.inet.0".to_string()),
            v6: None,
            h2: pbr_check,
        },
    );
    for (ifx, mac_last) in [(lan_egress, 11u8), (pbr_wan_egress, 22u8), (default_egress, 99u8)] {
        forwarding.egress.insert(
            ifx,
            EgressInterface {
                bind_ifindex: 0,
                vlan_id: 0,
                mtu: 1500,
                src_mac: [0x02, 0xaa, 0, 0, 0, mac_last],
                zone_id: 0,
                redundancy_group: 0,
                primary_v4: None,
                primary_v6: None,
            },
        );
    }
    forwarding.routes_v4.insert(
        "lan-vrf.inet.0".to_string(),
        vec![RouteEntryV4::single(
            PrefixV4::from_net("10.77.1.0/24".parse().unwrap()),
            lan_egress,
            0,
            Some(client_v4),
            false,
            String::new(),
            0,
        )],
    );
    forwarding.routes_v4.insert(
        "isp2-pbr.inet.0".to_string(),
        vec![RouteEntryV4::single(
            PrefixV4::from_net("0.0.0.0/0".parse().unwrap()),
            pbr_wan_egress,
            0,
            Some(client_v4),
            false,
            String::new(),
            0,
        )],
    );
    forwarding.routes_v4.insert(
        "inet.0".to_string(),
        vec![RouteEntryV4::single(
            PrefixV4::from_net("10.77.1.0/24".parse().unwrap()),
            default_egress,
            0,
            Some(client_v4),
            false,
            String::new(),
            0,
        )],
    );

    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    for (ifx, mac_last) in [(lan_egress, 11u8), (pbr_wan_egress, 22u8), (default_egress, 99u8)] {
        dynamic_neighbors.insert(
            (ifx, IpAddr::V4(client_v4)),
            NeighborEntry {
                mac: [0x02, 0, 0, 0, 0, mac_last],
            },
        );
    }
    let mut sessions = SessionTable::new();
    let shared_sessions = Arc::new(ShardedSharedSessions::new());
    let shared_nat = Arc::new(Mutex::new(FastMap::default()));
    let shared_fwd_wire = Arc::new(Mutex::new(FastMap::default()));
    let owner_rgs = SharedSessionOwnerRgIndexes::default();
    let mut ctx = NatMatchCtx {
        sessions: &mut sessions,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat,
        shared_forward_wire_sessions: &shared_fwd_wire,
        shared_owner_rg_indexes: Some(&owner_rgs),
        forwarding: &forwarding,
        dynamic_neighbors: &dynamic_neighbors,
        ingress_zone_override: None,
    };

    // Forward key carries routing_domain = 0; forward decision carries the
    // directional PBR WAN table stamp. Passing non-zero (phys_ingress, vlan_id)
    // must resolve the client in `lan-vrf.inet.0` (egress 11), NOT `isp2-pbr`
    // (egress 22) and NOT `inet.0` (egress 99).
    let fwd_key = SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        src_ip: IpAddr::V4(client_v4),
        dst_ip: IpAddr::V4(server_v4),
        src_port: 40001,
        dst_port: 53,
        routing_domain: 0,
        discriminator: crate::session::TunnelDiscriminator::None,
    };
    let fwd_decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: pbr_wan_egress,
            tx_ifindex: pbr_wan_egress,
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
        install_table_domain: pbr_domain,
        install_table_check: pbr_check,
    };
    let (res, reply_rev) = embedded_icmp_return_resolution_with_ingress(
        &mut ctx,
        &fwd_key,
        fwd_decision,
        phys_ingress,
        vlan_id,
        IpAddr::V4(client_v4),
        1_000,
    );
    assert!(reply_rev.is_none());
    assert_eq!(
        res.egress_ifindex, lan_egress,
        "non-zero (ingress_ifindex, ingress_vlan_id) must resolve client in its native ingress VRF (#20198)"
    );
    assert_eq!(res.neighbor_mac, Some([0x02, 0, 0, 0, 0, 11]));
}
