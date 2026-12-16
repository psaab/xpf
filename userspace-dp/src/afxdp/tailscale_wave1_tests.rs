//! Wave 1 Tailscale regression tests (#19966, #19968, #20021, #20022, #20023,
//! #20163, #20261). Kept in a dedicated module to avoid growing the legacy
//! `tailscale_tests.rs` file past the `[REFACTOR]` 100-LOC delta budget.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::afxdp::poll_stages::{WgDecapStage, stage_wg_decap};
use crate::afxdp::wg::WgWorkerScratch;
use crate::afxdp::wg::engine::WgEngine;
use crate::afxdp::wg::session::REKEY_TIMEOUT_NS;
use crate::afxdp::wg_uncovered_forward::{
    TAILSCALE_DERP_INGRESS_FLAG, WG_UNCOVERED_NONLOCAL_TOTAL, WgUncoveredIngressQueue,
    build_injected_packet,
};
use crate::afxdp::{
    ForwardPacketMeta, ForwardingDisposition, ForwardingResolution, ForwardingState,
    SessionDecision, UserspaceDpMeta, ValidationState,
};
use crate::ip_proto::{PROTO_ICMP, PROTO_TCP, PROTO_UDP};
use crate::policy::{PolicyAction, PolicyCounterStore, evaluate_policy};
use crate::protocol::{
    ConfigSnapshot, PolicyRuleSnapshot, TailscaleClaimRequest, TailscaleDerpInjectRequest,
    TailscaleFilterRuleWire, TailscaleNetPortRangeWire, TailscalePeerSyncRequest,
    TailscalePeerWire, ZoneSnapshot,
};

use super::handshake::{
    bind_tailscale_control_udp, drive_handshake_tick_with_derp,
};
use super::punt::{DISCO_MAGIC, STUN_MAGIC_COOKIE, TailscaleDatagramClass};
use super::{TailscaleRuntime, encode_hex};

fn key_hex(seed: u8) -> String {
    let mut k = [seed; 32];
    k[0] &= 248;
    k[31] &= 127;
    k[31] |= 64;
    encode_hex(&k)
}

fn ipv4_tcp_packet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    let total_len = pkt.len() as u16;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    // IPv4 header checksum
    let mut sum: u32 = 0;
    for chunk in pkt[..20].chunks_exact(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    pkt[10..12].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[32] = 0x50; // 20-byte TCP header
    pkt[33] = 0x02; // SYN
    pkt
}

fn wrap_outer_udp_v4(
    src_ip: Ipv4Addr,
    sport: u16,
    dst_ip: Ipv4Addr,
    dport: u16,
    payload: &[u8],
) -> (Vec<u8>, UserspaceDpMeta) {
    let total_ip = (20 + 8 + payload.len()) as u16;
    let udp_len = (8 + payload.len()) as u16;
    let mut frame = vec![0u8; 14 + 20 + 8 + payload.len()];
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[14] = 0x45;
    frame[16..18].copy_from_slice(&total_ip.to_be_bytes());
    frame[22] = 64;
    frame[23] = PROTO_UDP;
    frame[26..30].copy_from_slice(&src_ip.octets());
    frame[30..34].copy_from_slice(&dst_ip.octets());
    frame[34..36].copy_from_slice(&sport.to_be_bytes());
    frame[36..38].copy_from_slice(&dport.to_be_bytes());
    frame[38..40].copy_from_slice(&udp_len.to_be_bytes());
    frame[42..].copy_from_slice(payload);
    let meta = UserspaceDpMeta {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: frame.len() as u16,
        ..UserspaceDpMeta::default()
    };
    (frame, meta)
}

#[test]
fn tailnet_packet_filter_enforces_tcp_port_and_empty_deny_all_19966() {
    let rt = Arc::new(TailscaleRuntime::default());
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        transport_addr: "192.0.2.1".into(),
        zone: "tailscale".into(),
        ha_active: true,
        logical_ifindex: 77,
        tailscale_local_privkey_hex: key_hex(0x21).into(),
        ..Default::default()
    })
    .expect("claim");

    let peer_pk = [0x33u8; 32];
    let send_k = [0x44u8; 32];
    let recv_k = [0x55u8; 32];

    // Install peer with TCP/443-only PacketFilter.
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&peer_pk),
            endpoint: "198.51.100.2:41641".into(),
            allowed_ips: vec!["100.64.0.2/32".into()],
            local_index: 5001,
            peer_index: 6001,
            tailscale_send_key_hex: encode_hex(&send_k).into(),
            tailscale_recv_key_hex: encode_hex(&recv_k).into(),
            initiator: false,
            ..Default::default()
        }],
        packet_filter_enforced: true,
        packet_filter: vec![TailscaleFilterRuleWire {
            src_ips: vec!["100.64.0.2/32".into()],
            dst_ports: vec![TailscaleNetPortRangeWire {
                ip: "10.0.0.0/8".into(),
                port_first: 443,
                port_last: 443,
            }],
            ip_proto: vec![PROTO_TCP],
        }],
    })
    .expect("sync peers with ACL");

    // Encrypt inner packets using a matching peer WgEngine (send_k == rt's recv_k).
    let mut peer_priv = [0x66u8; 32];
    peer_priv[0] &= 248;
    peer_priv[31] &= 127;
    peer_priv[31] |= 64;
    let peer_eng = WgEngine::new(crate::afxdp::wg::engine::WgEngineConfig {
        local_private_key: zeroize::Zeroizing::new(peer_priv),
        listen_port: 41641,
        peers: vec![crate::afxdp::wg::engine::WgPeerConfig {
            pubkey: [0x99u8; 32],
            endpoint: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 41641)),
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            preshared_key: zeroize::Zeroizing::new([0u8; 32]),
        }],
    });
    peer_eng
        .install_confirmed_raw_session(
            &[0x99u8; 32],
            &recv_k,
            &send_k,
            6001,
            5001,
            crate::afxdp::wg::session::SessionRole::Initiator,
        )
        .expect("peer session");

    let mut fwd = ForwardingState::default();
    fwd.tailscale = Arc::clone(&rt);
    fwd.ifindex_to_name.insert(77, "ts0".into());
    fwd.ifindex_to_zone_id.insert(77, 4);
    let scratch = WgWorkerScratch::new(4096);
    let mut reasm = crate::afxdp::gre_reassembly::GreReassembler::new();
    let mut allow = |_: &[u8], _: UserspaceDpMeta| true;

    // 1. Inner TCP/22 MUST be denied by Tailnet PacketFilter even though outer filter allows!
    let ssh_inner = ipv4_tcp_packet([100, 64, 0, 2], [10, 1, 2, 3], 40000, 22);
    let mut wg_ssh = [0u8; 256];
    let o_ssh = peer_eng
        .try_encap_capped(&[0x99u8; 32], &ssh_inner, &mut wg_ssh, 1420)
        .unwrap();
    let (frame_ssh, meta_ssh) = wrap_outer_udp_v4(
        Ipv4Addr::new(198, 51, 100, 2),
        41641,
        Ipv4Addr::new(192, 0, 2, 1),
        41641,
        &wg_ssh[..o_ssh.len],
    );
    assert!(
        matches!(
            stage_wg_decap(&frame_ssh, meta_ssh, &fwd, &scratch, &mut reasm, 0, &mut allow),
            WgDecapStage::Buffered
        ),
        "TCP/22 must be dropped by tcp/443-only Tailnet PacketFilter (#19966)"
    );
    assert_eq!(rt.status().wg_fastpath_drops, 1);

    // 2. Inner TCP/443 MUST pass Tailnet PacketFilter!
    let https_inner = ipv4_tcp_packet([100, 64, 0, 2], [10, 1, 2, 3], 40001, 443);
    let mut wg_https = [0u8; 256];
    let o_https = peer_eng
        .try_encap_capped(&[0x99u8; 32], &https_inner, &mut wg_https, 1420)
        .unwrap();
    let (frame_https, meta_https) = wrap_outer_udp_v4(
        Ipv4Addr::new(198, 51, 100, 2),
        41641,
        Ipv4Addr::new(192, 0, 2, 1),
        41641,
        &wg_https[..o_https.len],
    );
    assert!(
        matches!(
            stage_wg_decap(&frame_https, meta_https, &fwd, &scratch, &mut reasm, 0, &mut allow),
            WgDecapStage::Decapped(_, _)
        ),
        "TCP/443 must pass tcp/443 Tailnet PacketFilter"
    );

    // 3. Explicit empty PacketFilter (`packet_filter_enforced: true, packet_filter: []`) MUST deny all!
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&peer_pk),
            endpoint: "198.51.100.2:41641".into(),
            allowed_ips: vec!["100.64.0.2/32".into()],
            local_index: 5001,
            peer_index: 6001,
            tailscale_send_key_hex: encode_hex(&send_k).into(),
            tailscale_recv_key_hex: encode_hex(&recv_k).into(),
            initiator: false,
            ..Default::default()
        }],
        packet_filter_enforced: true,
        packet_filter: vec![],
    })
    .expect("empty filter sync");
    let mut wg_https2 = [0u8; 256];
    let o_https2 = peer_eng
        .try_encap_capped(&[0x99u8; 32], &https_inner, &mut wg_https2, 1420)
        .unwrap();
    let (frame_https2, meta_https2) = wrap_outer_udp_v4(
        Ipv4Addr::new(198, 51, 100, 2),
        41641,
        Ipv4Addr::new(192, 0, 2, 1),
        41641,
        &wg_https2[..o_https2.len],
    );
    assert!(
        matches!(
            stage_wg_decap(&frame_https2, meta_https2, &fwd, &scratch, &mut reasm, 0, &mut allow),
            WgDecapStage::Buffered
        ),
        "empty enforced PacketFilter must fail closed and deny TCP/443 (#19966)"
    );

    // 4. Portless ICMPv4 MUST NOT bypass partial port ranges (0..=443 or 1024..=65535)
    //    and non-first fragment sentinel 255 (`SHIM_PROTO_FRAGMENT_NO_L4`) MUST fail closed (#19966).
    let partial_pf = super::acl::CompiledPacketFilter::from_wire(
        true,
        &[
            TailscaleFilterRuleWire {
                src_ips: vec!["100.64.0.2/32".into()],
                dst_ports: vec![
                    TailscaleNetPortRangeWire {
                        ip: "10.0.0.0/8".into(),
                        port_first: 0,
                        port_last: 443,
                    },
                    TailscaleNetPortRangeWire {
                        ip: "10.0.0.0/8".into(),
                        port_first: 1024,
                        port_last: 65535,
                    },
                ],
                ip_proto: vec![], // default TCP/UDP/ICMPv4/ICMPv6
            },
            TailscaleFilterRuleWire {
                src_ips: vec!["*".into()],
                dst_ports: vec![TailscaleNetPortRangeWire {
                    ip: "*".into(),
                    port_first: 0,
                    port_last: 65535,
                }],
                ip_proto: vec![crate::session::SHIM_PROTO_FRAGMENT_NO_L4],
            },
        ],
    );
    let mut icmp_pkt = vec![0u8; 28];
    icmp_pkt[0] = 0x45;
    icmp_pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
    icmp_pkt[8] = 64;
    icmp_pkt[9] = PROTO_ICMP;
    icmp_pkt[12..16].copy_from_slice(&[100, 64, 0, 2]);
    icmp_pkt[16..20].copy_from_slice(&[10, 1, 2, 3]);
    assert!(
        !partial_pf.allows(&icmp_pkt, libc::AF_INET as u8, PROTO_ICMP, 20),
        "ICMPv4 must NOT bypass partial port ranges 0..=443 or 1024..=65535 (#19966)"
    );
    assert!(
        !partial_pf.allows(
            &icmp_pkt,
            libc::AF_INET as u8,
            crate::session::SHIM_PROTO_FRAGMENT_NO_L4,
            20
        ),
        "SHIM_PROTO_FRAGMENT_NO_L4 (255) must fail closed even if ip_proto:[255] exists (#19966)"
    );
    let explicit_icmp_pf = super::acl::CompiledPacketFilter::from_wire(
        true,
        &[TailscaleFilterRuleWire {
            src_ips: vec!["100.64.0.2/32".into()],
            dst_ports: vec![TailscaleNetPortRangeWire {
                ip: "10.0.0.0/8".into(),
                port_first: 0,
                port_last: 0,
            }],
            ip_proto: vec![PROTO_ICMP],
        }],
    );
    assert!(
        explicit_icmp_pf.allows(&icmp_pkt, libc::AF_INET as u8, PROTO_ICMP, 20),
        "explicit ip_proto:[1] with 0..=0 must permit ICMPv4 (#19966)"
    );
}

#[test]
fn unreachable_direct_endpoint_falls_back_to_derp_and_resumes_on_direct_rx_19968() {
    let rt = Arc::new(TailscaleRuntime::default());
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        transport_addr: "192.0.2.1".into(),
        ha_active: true,
        logical_ifindex: 77,
        tailscale_local_privkey_hex: key_hex(0x31).into(),
        ..Default::default()
    })
    .expect("claim");

    let peer_pk = [0x71u8; 32];
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&peer_pk),
            // Unreachable advertised endpoint + valid DERP region:
            endpoint: "198.51.100.250:41641".into(),
            allowed_ips: vec!["100.64.0.71/32".into()],
            derp_region: 900,
            ..Default::default()
        }],
        ..Default::default()
    })
    .expect("sync");

    let eng = rt.wg_engine.load_full().unwrap();
    let peers = rt.peers.load();
    let t0 = 1_000_000_000u64;
    assert!(eng.request_handshake(&peer_pk, t0));

    // Tick 0: first attempt goes direct.
    let out0 = drive_handshake_tick_with_derp(&eng, &rt.handshake_shared, Some(peers.as_ref()), Some(&rt.punt_queue), None, t0);
    assert_eq!(out0.len(), 1, "first initiation should try direct");
    assert_eq!(rt.drain_punted(8).len(), 0);

    // Tick 1 (+5s): 1st retry goes direct.
    let out1 = drive_handshake_tick_with_derp(&eng, &rt.handshake_shared, Some(peers.as_ref()), Some(&rt.punt_queue), None, t0 + REKEY_TIMEOUT_NS);
    assert_eq!(out1.len(), 1, "first retry should try direct");

    // Tick 2 (+10s): reaches DIRECT_HANDSHAKE_FALLBACK_RETRIES -> latches direct_failed and emits DERP initiation!
    let out2 = drive_handshake_tick_with_derp(&eng, &rt.handshake_shared, Some(peers.as_ref()), Some(&rt.punt_queue), None, t0 + 2 * REKEY_TIMEOUT_NS);
    assert_eq!(out2.len(), 0, "after direct failure threshold, initiation must switch to DERP");
    let derp_punts = rt.drain_punted(8);
    assert_eq!(derp_punts.len(), 1);
    assert_eq!(derp_punts[0].kind, "derp_egress");

    // Verify TX egress now treats this peer as DERP-fallback (egress_physical_ifindex=None,
    // is_relay_only_egress_candidate=true, encap_egress_frame emits onto derp_egress).
    eng.install_confirmed_raw_session(
        &peer_pk,
        &[0xaa; 32],
        &[0xbb; 32],
        9001,
        9002,
        crate::afxdp::wg::session::SessionRole::Initiator,
    )
    .expect("install session");
    let mut fwd = ForwardingState::default();
    fwd.tailscale = Arc::clone(&rt);
    fwd.ifindex_to_name.insert(77, "ts0".into());
    fwd.egress.insert(
        5,
        crate::afxdp::EgressInterface {
            bind_ifindex: 5,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            zone_id: 2,
            redundancy_group: 0,
            primary_v4: Some(Ipv4Addr::new(198, 51, 100, 1)),
            primary_v6: None,
        },
    );
    fwd.routes_v4.insert(
        "inet.0".into(),
        vec![crate::afxdp::types::RouteEntryV4::single(
            crate::prefix::PrefixV4::from_net("198.51.100.0/24".parse().expect("prefix")),
            5,
            0,
            None,
            false,
            String::new(),
            1,
        )],
    );
    fwd.neighbors.insert(
        (5, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 250))),
        crate::afxdp::NeighborEntry {
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        },
    );
    let inner_ip = ipv4_tcp_packet([100, 64, 0, 1], [100, 64, 0, 71], 12345, 443);
    let mut inner_eth = vec![0u8; 14 + inner_ip.len()];
    inner_eth[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    inner_eth[14..].copy_from_slice(&inner_ip);
    let decision = SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 77,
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
        nat: crate::afxdp::NatDecision::default(),
        install_table_domain: 0,
        install_table_check: 0,
    };
    assert!(
        rt.egress_physical_ifindex(&decision, &fwd, &inner_eth, libc::AF_INET as u8, 14, None)
            .is_none(),
        "direct_failed peer must yield None physical ifindex so TX enters DERP fallback"
    );
    assert!(
        rt.is_relay_only_egress_candidate(&decision, &fwd, &inner_eth, libc::AF_INET as u8, 14),
        "direct_failed peer must be selected as DERP egress candidate (#19968)"
    );
    let in_meta = ForwardPacketMeta {
        addr_family: libc::AF_INET as u8,
        l3_offset: 14,
        ..Default::default()
    };
    assert!(rt.encap_egress_frame(&inner_eth, in_meta, &decision, &fwd, None).is_none());
    let data_punts = rt.drain_punted(8);
    assert_eq!(data_punts.len(), 1);
    assert_eq!(data_punts[0].kind, "derp_egress");

    // Re-syncing the exact same dead endpoint preserves direct_failed; direct RX clears it!
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&peer_pk),
            endpoint: "198.51.100.250:41641".into(),
            allowed_ips: vec!["100.64.0.71/32".into()],
            derp_region: 900,
            ..Default::default()
        }],
        ..Default::default()
    })
    .expect("resync same endpoint");
    assert!(
        rt.peers.load().get(&peer_pk).unwrap().direct_failed.load(Ordering::Relaxed),
        "periodic resync of same unreachable endpoint must not clear direct_failed"
    );
    rt.clear_peer_direct_failed(&peer_pk);
    assert!(
        !rt.is_relay_only_egress_candidate(&decision, &fwd, &inner_eth, libc::AF_INET as u8, 14),
        "clearing direct_failed after direct authentication must resume direct path when underlay is routable"
    );
    assert_eq!(
        rt.egress_physical_ifindex(&decision, &fwd, &inner_eth, libc::AF_INET as u8, 14, None),
        Some(5),
        "direct path must resolve physical underlay NIC 5 after recovery"
    );

    // Unroutable direct endpoint (no underlay route) with direct_failed==false MUST still
    // select DERP relay fallback instead of dropping at missing_egress_binding (#19968).
    let mut fwd_unroutable = ForwardingState::default();
    fwd_unroutable.tailscale = Arc::clone(&rt);
    fwd_unroutable.ifindex_to_name.insert(77, "ts0".into());
    assert!(
        rt.is_relay_only_egress_candidate(
            &decision,
            &fwd_unroutable,
            &inner_eth,
            libc::AF_INET as u8,
            14
        ),
        "unroutable advertised endpoint with DERP region must be relay-eligible (#19968)"
    );
    assert!(
        rt.encap_egress_frame(&inner_eth, in_meta, &decision, &fwd_unroutable, None)
            .is_none()
    );
    let fallback_punts = rt.drain_punted(8);
    assert_eq!(fallback_punts.len(), 1);
    assert_eq!(fallback_punts[0].kind, "derp_egress");
}

#[test]
fn derp_injected_data_fails_closed_without_worker_queue_and_delivers_with_queue_20021() {
    let rt = Arc::new(TailscaleRuntime::default());
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        zone: "tailscale".into(),
        ha_active: true,
        logical_ifindex: 88,
        tailscale_local_privkey_hex: key_hex(0x41).into(),
        ..Default::default()
    })
    .expect("claim");

    let peer_pk = [0x81u8; 32];
    let k_send = [0x12u8; 32];
    let k_recv = [0x34u8; 32];
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&peer_pk),
            allowed_ips: vec!["100.64.0.81/32".into()],
            derp_region: 900,
            local_index: 3001,
            peer_index: 4001,
            tailscale_send_key_hex: encode_hex(&k_send).into(),
            tailscale_recv_key_hex: encode_hex(&k_recv).into(),
            ..Default::default()
        }],
        ..Default::default()
    })
    .expect("sync");

    let peer_eng = WgEngine::new(crate::afxdp::wg::engine::WgEngineConfig {
        local_private_key: zeroize::Zeroizing::new([0x50u8; 32]),
        listen_port: 41641,
        peers: vec![crate::afxdp::wg::engine::WgPeerConfig {
            pubkey: [0x99u8; 32],
            endpoint: None,
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            preshared_key: zeroize::Zeroizing::new([0u8; 32]),
        }],
    });
    peer_eng
        .install_confirmed_raw_session(
            &[0x99u8; 32],
            &k_recv,
            &k_send,
            4001,
            3001,
            crate::afxdp::wg::session::SessionRole::Initiator,
        )
        .expect("peer session");

    let inner = ipv4_tcp_packet([100, 64, 0, 81], [10, 5, 5, 5], 50000, 443);

    // 1. With NO worker queue attached: MUST fail closed (0 rx_packets, 1 drop).
    let mut wg1 = [0u8; 256];
    let o1 = peer_eng.try_encap_capped(&[0x99u8; 32], &inner, &mut wg1, 1420).unwrap();
    rt.inject_derp_payload(&TailscaleDerpInjectRequest {
        from_pub_hex: encode_hex(&peer_pk),
        payload_hex: encode_hex(&wg1[..o1.len]),
    })
    .expect("inject without queue");
    assert_eq!(rt.status().wg_fastpath_rx_packets, 0, "must not count dropped DERP data as RX success");
    assert_eq!(rt.status().wg_fastpath_drops, 1);

    // 2. Attach live worker queue -> decrypted plaintext delivered with logical ifindex & zone!
    let wq = Arc::new(WgUncoveredIngressQueue::new());
    let mut map = BTreeMap::new();
    map.insert(0u32, Arc::clone(&wq));
    rt.wg_uncovered_queues.store(Arc::new(map));

    let mut wg2 = [0u8; 256];
    let o2 = peer_eng.try_encap_capped(&[0x99u8; 32], &inner, &mut wg2, 1420).unwrap();
    rt.inject_derp_payload(&TailscaleDerpInjectRequest {
        from_pub_hex: encode_hex(&peer_pk),
        payload_hex: encode_hex(&wg2[..o2.len]),
    })
    .expect("inject with queue");
    assert_eq!(
        rt.status().wg_fastpath_rx_packets,
        0,
        "rx_packets must not increment before worker delivery succeeds (#20021)"
    );

    let mut drained = Vec::new();
    assert_eq!(wq.drain_tailscale_derp_into(&mut drained, 4), 1);

    // 2a. Unzoned ts0 (absent from ifindex_to_zone_id) MUST fail closed without incrementing rx_packets (#20021).
    let mut unzoned_fwd = ForwardingState::default();
    unzoned_fwd.tailscale = Arc::clone(&rt);
    unzoned_fwd.ifindex_to_name.insert(88, "ts0".into());
    unzoned_fwd.zone_name_to_id.insert("tailscale".into(), 9);
    assert!(
        build_injected_packet(
            &drained[0],
            &unzoned_fwd,
            ValidationState {
                snapshot_installed: true,
                config_generation: 7,
                fib_generation: 9,
                neighbor_generation: 0,
            },
            0,
        )
        .is_none(),
        "ts0 absent from ifindex_to_zone_id must fail closed (#20021)"
    );
    assert_eq!(rt.status().wg_fastpath_rx_packets, 0);

    // 2b. Zoned ts0 (present in snap.interfaces / ifindex_to_zone_id) delivers frame
    //     with TAILSCALE_DERP_INGRESS_FLAG and forwards transit out trust NIC 6 (#20021)!
    let snap = ConfigSnapshot {
        default_policy: "permit".into(),
        zones: vec![
            ZoneSnapshot {
                name: "tailscale".into(),
                id: 9,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "trust".into(),
                id: 2,
                ..Default::default()
            },
        ],
        interfaces: vec![
            crate::protocol::InterfaceSnapshot {
                name: "ts0.0".into(),
                linux_name: "ts0".into(),
                zone: "tailscale".into(),
                egress_zone: "tailscale".into(),
                ifindex: 88,
                mtu: 1280,
                tunnel: true,
                addresses: vec![crate::protocol::InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "100.64.0.1/32".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            crate::protocol::InterfaceSnapshot {
                name: "ge-0/0/1.0".into(),
                linux_name: "ge-0-0-1".into(),
                zone: "trust".into(),
                egress_zone: "trust".into(),
                ifindex: 6,
                mtu: 1500,
                hardware_addr: "02:00:00:00:00:06".into(),
                addresses: vec![crate::protocol::InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "10.5.5.1/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let mut fwd = crate::afxdp::forwarding_build::build_forwarding_state(&snap);
    fwd.tailscale = Arc::clone(&rt);
    fwd.neighbors.insert(
        (6, IpAddr::V4(Ipv4Addr::new(10, 5, 5, 5))),
        crate::afxdp::NeighborEntry {
            mac: [0x02, 0x00, 0x00, 0x00, 0x00, 0x55],
        },
    );
    let (eth, meta) = build_injected_packet(
        &drained[0],
        &fwd,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        0,
    )
    .expect("build_injected_packet");
    assert_eq!(meta.ingress_ifindex, 88);
    assert_eq!(meta.ingress_zone, 9, "zoned ts0 ingress zone must be 9 (#20021)");
    assert_ne!(
        meta.meta_flags & TAILSCALE_DERP_INGRESS_FLAG,
        0,
        "DERP-injected packet must carry TAILSCALE_DERP_INGRESS_FLAG so transit is not WG-local-only (#20021)"
    );
    assert_eq!(&eth[14..], inner.as_slice());
    assert_eq!(rt.status().wg_fastpath_rx_packets, 1);

    // 3. Drive the DERP-decapped TRANSIT packet (100.64.0.81 -> 10.5.5.5) through the
    //    real worker poll_descriptor path and prove positive transit forwarding (#20021)!
    //    Standalone node (empty ha_state) matches redundancy_group: 0 on ts0.0 and ge-0/0/1.0.
    let nonlocal_before = WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed);
    let ha_state = BTreeMap::new();
    let mut binding = crate::afxdp::worker::BindingWorker::new_for_mirror_test(0, 0, 6, 0);
    let mut sessions = crate::session::SessionTable::new();
    let deliveries = Arc::new(arc_swap::ArcSwap::from_pointee(BTreeMap::new()));
    let (_batch, dbg) = crate::afxdp::tests_support::txn_run_descriptor_with_injected(
        &mut binding,
        &mut sessions,
        &fwd,
        &ha_state,
        (eth, meta),
        &deliveries,
    );
    let diag = format!(
        "rx={} tx={} forward={} local={} no_route={} missing_neigh={} policy_deny={} ha_inactive={} other={} session_create={} sessions={}",
        dbg.rx,
        dbg.tx,
        dbg.forward,
        dbg.local,
        dbg.no_route,
        dbg.missing_neigh,
        dbg.policy_deny,
        dbg.ha_inactive,
        dbg.disposition_other,
        dbg.session_create,
        sessions.len()
    );
    assert_eq!(
        WG_UNCOVERED_NONLOCAL_TOTAL.load(Ordering::Relaxed) - nonlocal_before,
        0,
        "DERP-decapped Tailscale transit packet MUST NOT be dropped as WG_UNCOVERED_NONLOCAL_TOTAL (#20021); {diag}"
    );
    assert_eq!(dbg.ha_inactive, 0, "standalone trust egress must not be HAInactive (#20021); {diag}");
    assert_eq!(dbg.policy_deny, 0, "permitted DERP transit packet must not be policy-denied (#20021); {diag}");
    assert_eq!(dbg.forward, 1, "permitted DERP transit packet must forward out trust egress NIC 6 (#20021); {diag}");
    assert_eq!(dbg.tx, 1, "permitted DERP transit packet must queue TX out trust egress NIC 6 (#20021); {diag}");
    assert_eq!(sessions.len(), 2, "permitted DERP transit flow must install forward + reverse sessions (#20021); {diag}");
}

#[test]
fn unauthenticated_disco_flood_cannot_starve_derp_egress_or_stun_20022() {
    let rt = TailscaleRuntime::default();
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        derp_bulk_shed: true,
        punt_queue_capacity: 32,
        tailscale_local_privkey_hex: key_hex(0x52).into(),
        ..Default::default()
    })
    .expect("claim");

    let dst = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let peer_pk = [0xaa; 32];

    // Enqueue protected DerpEgress and STUN.
    assert!(rt.punt_queue.enqueue_derp_egress_fallback(&peer_pk, b"wg-init").is_ok());
    let mut stun = vec![0u8; 20];
    stun[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    assert!(
        rt.punt_queue
            .enqueue_slice(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                3478,
                dst,
                41641,
                TailscaleDatagramClass::Stun,
                &stun,
            )
            .is_ok()
    );

    // Flood 200 forged DISCO packets from a single attacker IP -> per-source bucket caps burst!
    let attacker = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 99));
    let mut disco = Vec::from(DISCO_MAGIC);
    disco.extend_from_slice(&[0xde; 64]);
    let mut admitted_single = 0usize;
    for p in 0..200u16 {
        if rt
            .punt_queue
            .enqueue_slice(attacker, 10000 + p, dst, 41641, TailscaleDatagramClass::Disco, &disco)
            .is_ok()
        {
            admitted_single += 1;
        }
    }
    assert!(
        admitted_single <= 8,
        "single-source forged DISCO burst must be rate-limited (got {admitted_single})"
    );

    // Also flood from 40 distinct spoofed IPs -> DISCO cap (cap/2 = 16) prevents evicting DerpEgress!
    for i in 1..=40u8 {
        let spoof = IpAddr::V4(Ipv4Addr::new(198, 18, 0, i));
        let _ = rt.punt_queue.enqueue_slice(
            spoof,
            40000 + i as u16,
            dst,
            41641,
            TailscaleDatagramClass::Disco,
            &disco,
        );
    }

    // Drain a small batch (8 items): BOTH derp_egress AND stun MUST make progress!
    let batch = rt.drain_punted(8);
    let has_derp = batch.iter().any(|p| p.kind == "derp_egress");
    let has_stun = batch.iter().any(|p| p.kind == "stun");
    assert!(has_derp, "forged DISCO flood starved DerpEgress: {:?}", batch.iter().map(|p| &p.kind).collect::<Vec<_>>());
    assert!(has_stun, "forged DISCO flood starved STUN: {:?}", batch.iter().map(|p| &p.kind).collect::<Vec<_>>());
}

#[test]
fn single_family_transport_address_binds_other_family_wildcard_20023() {
    // Pick an ephemeral unused port by binding/dropping a loopback socket.
    let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("probe");
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    // Pinning ONLY IPv4 transport_addr MUST still bind IPv6 wildcard (when kernel supports IPv6).
    let ipv6_supported = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok();
    let s_v4_only = bind_tailscale_control_udp(port, Some(Ipv4Addr::LOCALHOST), None, "");
    assert!(s_v4_only.sock4.is_some(), "expected IPv4 socket bound");
    if ipv6_supported {
        assert!(
            s_v4_only.sock6.is_some(),
            "setting only IPv4 transport_addr must NOT disable IPv6 control socket (#20023)"
        );
    }
    drop(s_v4_only);

    // Reverse: pinning ONLY IPv6 transport_addr6 MUST still bind IPv4 wildcard!
    if ipv6_supported {
        let s_v6_only = bind_tailscale_control_udp(port, None, Some(Ipv6Addr::LOCALHOST), "");
        assert!(
            s_v6_only.sock4.is_some(),
            "setting only IPv6 transport_addr6 must NOT disable IPv4 control socket (#20023)"
        );
        assert!(s_v6_only.sock6.is_some(), "expected IPv6 socket bound");
    }
}

#[test]
fn sync_peers_evicts_revoked_peer_despite_oversized_peer_20163() {
    let rt = TailscaleRuntime::default();
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        ha_active: true,
        tailscale_local_privkey_hex: key_hex(0x61).into(),
        ..Default::default()
    })
    .expect("claim");

    let pk_a = [0x11u8; 32];
    let pk_b = [0x22u8; 32];
    let pk_c = [0x33u8; 32];
    let pk_d = [0x44u8; 32];

    // Install A + B.
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![
            TailscalePeerWire {
                public_key_hex: encode_hex(&pk_a),
                endpoint: "198.51.100.1:41641".into(),
                allowed_ips: vec!["100.64.0.1/32".into()],
                ..Default::default()
            },
            TailscalePeerWire {
                public_key_hex: encode_hex(&pk_b),
                endpoint: "198.51.100.2:41641".into(),
                allowed_ips: vec!["100.64.0.2/32".into()],
                ..Default::default()
            },
        ],
        ..Default::default()
    })
    .expect("initial A+B");

    // Full snapshot: A updated, B revoked, C has 257 AllowedIPs, D has unspecified endpoint.
    let too_many: Vec<String> = (0..257)
        .map(|i| format!("10.{}.{}.1/32", (i >> 8) & 0xff, i & 0xff))
        .collect();
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![
            TailscalePeerWire {
                public_key_hex: encode_hex(&pk_a),
                endpoint: "198.51.100.10:41641".into(),
                allowed_ips: vec!["100.64.0.1/32".into()],
                ..Default::default()
            },
            TailscalePeerWire {
                public_key_hex: encode_hex(&pk_c),
                endpoint: "198.51.100.3:41641".into(),
                allowed_ips: too_many,
                ..Default::default()
            },
            TailscalePeerWire {
                public_key_hex: encode_hex(&pk_d),
                endpoint: "0.0.0.0:41641".into(),
                allowed_ips: vec!["100.64.0.4/32".into()],
                derp_region: 900,
                ..Default::default()
            },
        ],
        ..Default::default()
    })
    .expect("full snapshot must succeed despite one oversized peer (#20163)");

    let st = rt.status();
    assert_eq!(st.peer_count, 2, "expected A + D only");
    assert!(
        !st.peers.iter().any(|p| p.public_key_hex == encode_hex(&pk_b)),
        "revoked peer B must be evicted"
    );
    let peer_d = st
        .peers
        .iter()
        .find(|p| p.public_key_hex == encode_hex(&pk_d))
        .expect("peer D installed");
    assert_eq!(peer_d.endpoint, "", "unspecified endpoint must degrade to DERP-only");
}

#[test]
fn decapped_ts0_packet_denied_by_global_security_policy_20261() {
    let rt = Arc::new(TailscaleRuntime::default());
    rt.apply_claim(&TailscaleClaimRequest {
        interface: "ts0".into(),
        listen_port: 41641,
        transport_addr: "192.0.2.1".into(),
        zone: "tailscale".into(),
        ha_active: true,
        logical_ifindex: 77,
        tailscale_local_privkey_hex: key_hex(0x72).into(),
        ..Default::default()
    })
    .expect("claim");

    let peer_pk = [0x88u8; 32];
    let send_k = [0x91u8; 32];
    let recv_k = [0x92u8; 32];
    rt.sync_peers(&TailscalePeerSyncRequest {
        interface: "ts0".into(),
        peers: vec![TailscalePeerWire {
            public_key_hex: encode_hex(&peer_pk),
            endpoint: "198.51.100.2:41641".into(),
            allowed_ips: vec!["100.64.0.2/32".into()],
            local_index: 8101,
            peer_index: 8201,
            tailscale_send_key_hex: encode_hex(&send_k).into(),
            tailscale_recv_key_hex: encode_hex(&recv_k).into(),
            ..Default::default()
        }],
        ..Default::default()
    })
    .expect("sync");

    let peer_eng = WgEngine::new(crate::afxdp::wg::engine::WgEngineConfig {
        local_private_key: zeroize::Zeroizing::new([0x40u8; 32]),
        listen_port: 41641,
        peers: vec![crate::afxdp::wg::engine::WgPeerConfig {
            pubkey: [0x99u8; 32],
            endpoint: None,
            endpoint_host: None,
            persistent_keepalive: 0,
            allowed_ips: vec!["0.0.0.0/0".parse().unwrap()],
            preshared_key: zeroize::Zeroizing::new([0u8; 32]),
        }],
    });
    peer_eng
        .install_confirmed_raw_session(
            &[0x99u8; 32],
            &recv_k,
            &send_k,
            8201,
            8101,
            crate::afxdp::wg::session::SessionRole::Initiator,
        )
        .expect("peer session");

    // Build a real ForwardingState with default-policy Permit BUT a global policy
    // explicitly denying traffic from tailscale (100.64.0.0/10) -> trust (10.20.0.0/16)
    // — the exact case the deleted dead Go AllowZoneTransit policy engine missed (#20261).
    let snap = ConfigSnapshot {
        default_policy: "permit".into(),
        zones: vec![
            ZoneSnapshot {
                name: "tailscale".into(),
                id: 1,
                ..Default::default()
            },
            ZoneSnapshot {
                name: "trust".into(),
                id: 2,
                ..Default::default()
            },
        ],
        policies: vec![PolicyRuleSnapshot {
            name: "global-deny-ts".into(),
            from_zone: "junos-global".into(),
            to_zone: "junos-global".into(),
            match_from_zone: "tailscale".into(),
            match_to_zone: "trust".into(),
            source_addresses: vec!["100.64.0.0/10".into()],
            destination_addresses: vec!["10.20.0.0/16".into()],
            applications: vec!["any".into()],
            action: "deny".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let mut fwd = crate::afxdp::forwarding_build::build_forwarding_state_with_policy_counters(
        &snap,
        &PolicyCounterStore::default(),
    );
    fwd.tailscale = Arc::clone(&rt);
    fwd.ifindex_to_name.insert(77, "ts0".into());
    fwd.ifindex_to_zone_id.insert(77, 1);

    let inner = ipv4_tcp_packet([100, 64, 0, 2], [10, 20, 5, 5], 45000, 443);
    let mut wg_pkt = [0u8; 256];
    let out = peer_eng
        .try_encap_capped(&[0x99u8; 32], &inner, &mut wg_pkt, 1420)
        .unwrap();
    let (wire, meta) = wrap_outer_udp_v4(
        Ipv4Addr::new(198, 51, 100, 2),
        41641,
        Ipv4Addr::new(192, 0, 2, 1),
        41641,
        &wg_pkt[..out.len],
    );
    let scratch = WgWorkerScratch::new(4096);
    let mut reasm = crate::afxdp::gre_reassembly::GreReassembler::new();
    let mut allow = |_: &[u8], _: UserspaceDpMeta| true;

    let WgDecapStage::Decapped(inner_meta, _synthetic) =
        stage_wg_decap(&wire, meta, &fwd, &scratch, &mut reasm, 0, &mut allow)
    else {
        panic!("expected decapped inner frame on ts0");
    };
    assert_eq!(inner_meta.ingress_ifindex, 77);
    assert_eq!(inner_meta.ingress_zone, 1);

    let action = evaluate_policy(
        &fwd.policy,
        inner_meta.ingress_zone,
        2,
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
        IpAddr::V4(Ipv4Addr::new(10, 20, 5, 5)),
        PROTO_TCP,
        45000,
        443,
    );
    assert_eq!(
        action,
        PolicyAction::Deny,
        "global policy deny MUST deny decapsulated ts0 packet in real Rust pipeline (#20261)"
    );
}

#[test]
fn tailscale_vrf_bind_device_unconditional_prefix_and_fail_closed_20093() {
    use super::handshake::tailscale_vrf_bind_device;

    assert_eq!(tailscale_vrf_bind_device(""), None);
    assert_eq!(tailscale_vrf_bind_device("main"), None);
    assert_eq!(tailscale_vrf_bind_device("default"), None);
    assert_eq!(
        tailscale_vrf_bind_device("blue").as_deref(),
        Some("vrf-blue")
    );
    // Canonical unconditional prefix matching pkg/routing/vrf.go:VRFDeviceName (#16664/#20093).
    assert_eq!(
        tailscale_vrf_bind_device("vrf-cust").as_deref(),
        Some("vrf-vrf-cust")
    );

    // Missing VRF netdev must fail closed (never bind unbound default-VRF sockets).
    let missing = bind_tailscale_control_udp(0, None, None, "20093-missing-vrf");
    assert!(
        missing.sock4.is_none() && missing.sock6.is_none(),
        "missing VRF device must leave both Tailscale control sockets unbound (#20093)"
    );
    let prefixed = bind_tailscale_control_udp(0, None, None, "vrf-cust");
    assert!(
        prefixed.sock4.is_none() && prefixed.sock6.is_none(),
        "instance named vrf-cust must require vrf-vrf-cust and fail closed when absent (#20093)"
    );
}
