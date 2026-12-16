//! #19441: poll-descriptor regression tests for `try_translate_nat64_icmp_error`
//! when an arriving ICMPv4 error quotes an IPv4 first fragment (`MF=1, offset=0`).
//!
//! Pre-fix, `nat64_icmp_error.rs` checked out `packet_frame.len() + 44` bytes
//! and called `build_nat64_v4_to_v6_icmp_error_frame_into` (capped at +40 L3),
//! which returned `None` on every `MF=1, offset=0` quote (+48 L3 / +52 with
//! untagged->VLAN), causing `try_translate_nat64_icmp_error` to refund the
//! budget and return `EmbeddedIcmpReversal::NotHandled` (dropping the error).

use super::super::super::tests_support::*;
use super::super::*;
use crate::test_zone_ids::{TEST_LAN_ZONE_ID, TEST_WAN_ZONE_ID};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

const CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0x0559, 0x8585, 0x00ef, 0, 0, 0, 0x102);
const PREF64_SERVER_V6: Ipv6Addr = Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0x0808, 0x0808);
const POOL_V4: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 200);
const SERVER_V4: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);
const ROUTER_V4: Ipv4Addr = Ipv4Addr::new(172, 16, 80, 1);
const ROUTER_V6: Ipv6Addr = Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0xac10, 0x5001);

const CLIENT_PORT: u16 = 54321;
const XLATED_PORT: u16 = 40001;
const SERVER_PORT: u16 = 443;
const FRAG_IDENT: u16 = 0x5678;

const CLIENT_MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02];
const LAN_SRC_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x61, 0x01];
const WAN_GW_MAC: [u8; 6] = [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5];
const WAN_SRC_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08];

fn install_nat64_session_pair(
    sessions: &mut SessionTable,
    proto: u8,
    client_tx_vlan_id: u16,
    now_ns: u64,
) {
    let fwd_nat = NatDecision {
        rewrite_src: Some(IpAddr::V4(POOL_V4)),
        rewrite_dst: Some(IpAddr::V4(SERVER_V4)),
        rewrite_src_port: Some(XLATED_PORT),
        rewrite_dst_port: None,
        source_nat_icmp: None,
        nat64: true,
        nptv6: false,
    };
    let reverse_info = Nat64ReverseInfo {
        orig_src_v6: CLIENT_V6,
        orig_dst_v6: PREF64_SERVER_V6,
    };
    assert!(sessions.install_with_protocol(
        SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: proto,
            src_ip: IpAddr::V6(CLIENT_V6),
            dst_ip: IpAddr::V6(PREF64_SERVER_V6),
            src_port: CLIENT_PORT,
            dst_port: SERVER_PORT,
            discriminator: Default::default(),
            routing_domain: 0,
        },
        SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(ROUTER_V4)),
                neighbor_mac: Some(WAN_GW_MAC),
                src_mac: Some(WAN_SRC_MAC),
                tx_vlan_id: 80,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: fwd_nat,
            install_table_domain: 0,
            install_table_check: 0,
        },
        SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: TEST_LAN_ZONE_ID,
            egress_zone: TEST_WAN_ZONE_ID,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 0,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: Some(reverse_info),
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        now_ns,
        proto,
        if proto == PROTO_TCP { 0x18 } else { 0 },
    ));
    assert!(sessions.install_with_protocol(
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: proto,
            src_ip: IpAddr::V4(SERVER_V4),
            dst_ip: IpAddr::V4(POOL_V4),
            src_port: SERVER_PORT,
            dst_port: XLATED_PORT,
            discriminator: Default::default(),
            routing_domain: 0,
        },
        SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 24,
                tx_ifindex: 24,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V6(CLIENT_V6)),
                neighbor_mac: Some(CLIENT_MAC),
                src_mac: Some(LAN_SRC_MAC),
                tx_vlan_id: client_tx_vlan_id,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: fwd_nat.reverse(
                IpAddr::V6(CLIENT_V6),
                IpAddr::V6(PREF64_SERVER_V6),
                CLIENT_PORT,
                SERVER_PORT,
            ),
            install_table_domain: 0,
            install_table_check: 0,
        },
        SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: TEST_WAN_ZONE_ID,
            egress_zone: TEST_LAN_ZONE_ID,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 0,
            fabric_ingress: false,
            is_reverse: true,
            nat64_reverse: Some(reverse_info),
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        },
        now_ns,
        proto,
        if proto == PROTO_TCP { 0x18 } else { 0 },
    ));
}

fn build_icmpv4_error_frame(
    quoted_proto: u8,
    quoted_more_frags: bool,
    extra_l4_payload: usize,
) -> Vec<u8> {
    let quoted_l4_len = 8 + extra_l4_payload;
    let quoted_len = 20 + quoted_l4_len;
    let mut quoted = vec![0u8; quoted_len];
    quoted[0] = 0x45;
    quoted[2..4].copy_from_slice(&(quoted_len as u16).to_be_bytes());
    quoted[4..6].copy_from_slice(&FRAG_IDENT.to_be_bytes());
    let frag_word: u16 = if quoted_more_frags { 0x2000 } else { 0x4000 };
    quoted[6..8].copy_from_slice(&frag_word.to_be_bytes());
    quoted[8] = 64;
    quoted[9] = quoted_proto;
    quoted[12..16].copy_from_slice(&POOL_V4.octets());
    quoted[16..20].copy_from_slice(&SERVER_V4.octets());
    let q_sum = checksum16(&quoted[..20]);
    quoted[10..12].copy_from_slice(&q_sum.to_be_bytes());
    quoted[20..22].copy_from_slice(&XLATED_PORT.to_be_bytes());
    quoted[22..24].copy_from_slice(&SERVER_PORT.to_be_bytes());
    if quoted_proto == PROTO_UDP {
        quoted[24..26].copy_from_slice(&(quoted_l4_len as u16).to_be_bytes());
        quoted[26..28].copy_from_slice(&0x1234u16.to_be_bytes());
    } else {
        quoted[24..28].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    }
    for (idx, b) in quoted[28..].iter_mut().enumerate() {
        *b = (idx & 0xff) as u8;
    }

    let outer_l3_len = 20 + 8 + quoted.len();
    let mut frame = vec![0u8; 14 + outer_l3_len];
    frame[0..6].copy_from_slice(&TEST_WAN_MAC);
    frame[6..12].copy_from_slice(&WAN_GW_MAC);
    frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());

    let ip = &mut frame[14..];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(outer_l3_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0x0009u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = PROTO_ICMP;
    ip[12..16].copy_from_slice(&ROUTER_V4.octets());
    ip[16..20].copy_from_slice(&POOL_V4.octets());
    let outer_ip_sum = checksum16(&ip[..20]);
    ip[10..12].copy_from_slice(&outer_ip_sum.to_be_bytes());

    ip[20] = 11; // ICMPv4 Time Exceeded
    ip[21] = 0;
    ip[28..].copy_from_slice(&quoted);
    let icmp_sum = checksum16(&ip[20..]);
    ip[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    frame
}

fn run_nat64_icmp_error_direct(
    frame: &[u8],
    proto: u8,
    client_tx_vlan_id: u16,
) -> (EmbeddedIcmpReversal, Vec<PendingForwardRequest>) {
    let mut snapshot = nat64_snapshot(lan_to_wan_permit("8.8.8.8/32", "permit-nat64-v4"));
    snapshot.policies.clear();
    let forwarding = build_forwarding_state(&snapshot);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("reth0.80");

    let mut sessions = SessionTable::new();
    let now_ns = crate::afxdp::neighbor::monotonic_nanos();
    install_nat64_session_pair(&mut sessions, proto, client_tx_vlan_id, now_ns.saturating_sub(1));

    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 12,
        ingress_vlan_id: 0,
        ingress_vlan_present: 0,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        tcp_flags: 0,
        dscp: 0,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };

    let ident = binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(&binding));
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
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
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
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

    let mut scratch_forwards = Vec::new();
    let outcome = super::try_translate_nat64_icmp_error(
        XdpDesc {
            addr: 128,
            len: frame.len() as u32,
            options: 0,
        },
        frame,
        meta,
        0,
        &mut sessions,
        &worker_ctx,
        &mut scratch_forwards,
        now_ns,
        now_ns / 1_000_000_000,
        None,
        None,
    );
    (outcome, scratch_forwards)
}

#[test]
fn poll_nat64_icmp_error_quoted_first_frag_v4_to_v6_untagged_and_vlan_19441() {
    for (proto, proto_name) in [(PROTO_UDP, "udp"), (PROTO_TCP, "tcp")] {
        for (client_tx_vlan_id, eth_len) in [(0u16, 14usize), (80u16, 18usize)] {
            // 1. MF=1, offset=0 first-fragment quote (untagged ingress -> untagged or VLAN egress).
            let frame = build_icmpv4_error_frame(proto, true, 0);
            let (outcome, forwards) = run_nat64_icmp_error_direct(&frame, proto, client_tx_vlan_id);
            assert!(
                matches!(
                    outcome,
                    EmbeddedIcmpReversal::Queued {
                        related_admit: true,
                        ..
                    }
                ),
                "#19441 ({proto_name}, tx_vlan={client_tx_vlan_id}): MF=1 first-frag quote must queue, not drop"
            );
            assert_eq!(forwards.len(), 1);
            let out = match &forwards[0].frame {
                PendingForwardFrame::PrebuiltTransit { frame, .. } => frame.as_slice(),
                _ => panic!("NAT64 ICMP error must queue PrebuiltTransit"),
            };
            // Input L3 = 20 outer IPv4 + 8 ICMPv4 + 20 quoted IPv4 + 8 quoted L4 = 56B.
            // Output L3 = 40 outer IPv6 + 8 ICMPv6 + 40 embedded IPv6 + 8 FragHdr + 8 quoted L4 = 104B (+48).
            assert_eq!(out.len(), eth_len + (frame.len() - 14) + 48);
            if client_tx_vlan_id > 0 {
                assert_eq!(&out[12..14], &0x8100u16.to_be_bytes());
                assert_eq!(&out[14..16], &client_tx_vlan_id.to_be_bytes());
                assert_eq!(&out[16..18], &0x86ddu16.to_be_bytes());
            } else {
                assert_eq!(&out[12..14], &0x86ddu16.to_be_bytes());
            }

            let v6 = &out[eth_len..];
            assert_eq!(v6[0] >> 4, 6);
            assert_eq!(
                u16::from_be_bytes([v6[4], v6[5]]) as usize,
                v6.len() - 40,
                "#19441 ({proto_name}, tx_vlan={client_tx_vlan_id}): outer IPv6 payload_len"
            );
            assert_eq!(v6[6], PROTO_ICMPV6);
            assert_eq!(v6[7], 63, "outer Hop Limit decremented");
            assert_eq!(&v6[8..24], &ROUTER_V6.octets());
            assert_eq!(&v6[24..40], &CLIENT_V6.octets());
            assert_eq!(v6[40], 3, "outer ICMPv6 type must be Time Exceeded (3)");
            assert_eq!(v6[41], 0, "outer ICMPv6 code must be 0");
            assert_eq!(
                checksum16_ipv6(ROUTER_V6, CLIENT_V6, PROTO_ICMPV6, &v6[40..]),
                0,
                "#19441 ({proto_name}, tx_vlan={client_tx_vlan_id}): outer ICMPv6 checksum must verify"
            );
            let emb = &v6[48..];
            assert_eq!(
                u16::from_be_bytes([emb[4], emb[5]]) as usize,
                16,
                "embedded IPv6 payload_len must be 8B FragHdr + 8B quoted L4"
            );
            assert_eq!(&emb[8..24], &CLIENT_V6.octets());
            assert_eq!(&emb[24..40], &PREF64_SERVER_V6.octets());
            assert_eq!(emb[6], 44, "embedded IPv6 must chain Fragment Header (44)");
            assert_eq!(emb[40], proto, "embedded Fragment Header must carry quoted protocol");
            assert_eq!(emb[41], 0, "embedded Fragment Header reserved byte must be 0");
            let frag_word = u16::from_be_bytes([emb[42], emb[43]]);
            assert_eq!(
                frag_word, 0x0001,
                "embedded Fragment Header offset=0, Res=0, M=1 (exact 0x0001)"
            );
            assert_eq!(
                u32::from_be_bytes([emb[44], emb[45], emb[46], emb[47]]),
                u32::from(FRAG_IDENT),
                "embedded Fragment Header ID must preserve IPv4 ID"
            );
            assert_eq!(
                u16::from_be_bytes([emb[48], emb[49]]),
                CLIENT_PORT,
                "quoted L4 source port must be restored to original client port"
            );
            assert_eq!(
                u16::from_be_bytes([emb[50], emb[51]]),
                SERVER_PORT,
                "quoted L4 destination port must stay intact"
            );
            assert_eq!(
                &emb[52..56],
                &frame[14 + 20 + 8 + 20 + 4..14 + 20 + 8 + 20 + 8],
                "RFC 792 bytes 4..8 of quoted L4 header must stay intact"
            );

            // 2. MF=0 control: no Fragment Header, exact +40 L3 growth.
            let ctrl_frame = build_icmpv4_error_frame(proto, false, 0);
            let (ctrl_outcome, ctrl_forwards) =
                run_nat64_icmp_error_direct(&ctrl_frame, proto, client_tx_vlan_id);
            assert!(matches!(
                ctrl_outcome,
                EmbeddedIcmpReversal::Queued {
                    related_admit: true,
                    ..
                }
            ));
            let ctrl_out = match &ctrl_forwards[0].frame {
                PendingForwardFrame::PrebuiltTransit { frame, .. } => frame.as_slice(),
                _ => panic!("NAT64 ICMP error must queue PrebuiltTransit"),
            };
            assert_eq!(ctrl_out.len(), eth_len + (ctrl_frame.len() - 14) + 40);
            let ctrl_v6 = &ctrl_out[eth_len..];
            assert_eq!(ctrl_v6[48 + 6], proto, "MF=0 control must not emit Fragment Header");
            assert_eq!(
                u16::from_be_bytes([ctrl_v6[48 + 40], ctrl_v6[48 + 41]]),
                CLIENT_PORT
            );
        }
    }
}

#[test]
fn poll_nat64_icmp_error_quoted_first_frag_v4_to_v6_oversized_1280_19441() {
    // Oversized MF=1, offset=0 UDP quote (1200B L4) through the poll-descriptor
    // arm with untagged->VLAN egress: must truncate cleanly to 1280B IPv6 MTU.
    let frame = build_icmpv4_error_frame(PROTO_UDP, true, 1192);
    let (outcome, forwards) = run_nat64_icmp_error_direct(&frame, PROTO_UDP, 80);
    assert!(
        matches!(
            outcome,
            EmbeddedIcmpReversal::Queued {
                related_admit: true,
                ..
            }
        ),
        "#19441: oversized MF=1 first-frag quote must queue truncated to 1280B"
    );
    let out = match &forwards[0].frame {
        PendingForwardFrame::PrebuiltTransit { frame, .. } => frame.as_slice(),
        _ => panic!("NAT64 ICMP error must queue PrebuiltTransit"),
    };
    let v6 = &out[18..];
    assert_eq!(v6.len(), 1280, "outer IPv6 must clamp to 1280B IPv6 minimum MTU");
    assert_eq!(
        u16::from_be_bytes([v6[4], v6[5]]) as usize,
        1240,
        "outer IPv6 payload_len must match 1280 - 40"
    );
    assert_eq!(v6[40], 3, "outer ICMPv6 type must be Time Exceeded (3)");
    assert_eq!(v6[41], 0, "outer ICMPv6 code must be 0");
    assert_eq!(
        checksum16_ipv6(ROUTER_V6, CLIENT_V6, PROTO_ICMPV6, &v6[40..]),
        0,
        "truncated outer ICMPv6 checksum must verify"
    );
    let emb = &v6[48..];
    assert_eq!(
        u16::from_be_bytes([emb[4], emb[5]]) as usize,
        1200 + 8,
        "embedded IPv6 payload_len must preserve original 1200B L4 + 8B FragHdr"
    );
    assert_eq!(emb[6], 44, "embedded IPv6 must carry Fragment Header");
    assert_eq!(emb[40], PROTO_UDP);
    assert_eq!(emb[41], 0);
    assert_eq!(u16::from_be_bytes([emb[42], emb[43]]), 0x0001);
    assert_eq!(
        u32::from_be_bytes([emb[44], emb[45], emb[46], emb[47]]),
        u32::from(FRAG_IDENT)
    );
    assert_eq!(u16::from_be_bytes([emb[48], emb[49]]), CLIENT_PORT);
    assert_eq!(u16::from_be_bytes([emb[50], emb[51]]), SERVER_PORT);
}

#[test]
fn poll_nat64_icmp_error_drops_corrupted_checksum_and_emits_qinq_20290_20191() {
    // 1. Corrupted inbound ICMPv4 error quoting a live NAT64 session MUST return
    //    `EmbeddedIcmpReversal::Dropped` (never `NotHandled` which would fall
    //    through to flowless L3 forwarding) and enqueue zero frames (#20290).
    let mut bad_v4 = build_icmpv4_error_frame(PROTO_UDP, false, 0);
    bad_v4[14 + 27] ^= 0x04;
    let (outcome, forwards) = run_nat64_icmp_error_direct(&bad_v4, PROTO_UDP, 0);
    assert!(
        matches!(outcome, EmbeddedIcmpReversal::Dropped),
        "corrupted NAT64 ICMPv4 error must return Dropped, not NotHandled (#20290)"
    );
    assert!(forwards.is_empty());

    // 2. Valid NAT64 ICMPv4 error with QinQ egress on client interface (ifindex 24)
    //    emits a 22-byte stacked S-TAG (0x88a8/100) + C-TAG (0x8100/200) header (#20191).
    let ok_v4 = build_icmpv4_error_frame(PROTO_UDP, false, 0);
    let mut snapshot = nat64_snapshot(lan_to_wan_permit("8.8.8.8/32", "permit-nat64-v4"));
    snapshot.policies.clear();
    let mut forwarding = build_forwarding_state(&snapshot);
    forwarding.parity.qinq_egress.insert(
        24,
        crate::afxdp::types::QinqEgressTag {
            outer_tpid: 0x88a8,
            outer_vlan_id: 100,
            inner_vlan_id: 200,
        },
    );
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 12, 0);
    binding.interface = Arc::<str>::from("reth0.80");
    let mut sessions = SessionTable::new();
    let now_ns = crate::afxdp::neighbor::monotonic_nanos();
    install_nat64_session_pair(&mut sessions, PROTO_UDP, 100, now_ns.saturating_sub(1));
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 12,
        ingress_vlan_id: 0,
        ingress_vlan_present: 0,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 42,
        pkt_len: ok_v4.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    let ident = binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(&binding));
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let shared_sessions = Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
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
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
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
    let mut scratch_forwards = Vec::new();
    let q_outcome = super::try_translate_nat64_icmp_error(
        XdpDesc {
            addr: 128,
            len: ok_v4.len() as u32,
            options: 0,
        },
        &ok_v4,
        meta,
        0,
        &mut sessions,
        &worker_ctx,
        &mut scratch_forwards,
        now_ns,
        now_ns / 1_000_000_000,
        None,
        None,
    );
    assert!(matches!(q_outcome, EmbeddedIcmpReversal::Queued { .. }));
    let PendingForwardFrame::PrebuiltTransit { frame: ref wire, .. } = scratch_forwards[0].frame
    else {
        panic!("expected PrebuiltTransit QinQ NAT64 ICMPv6 error");
    };
    assert_eq!(
        &wire[12..22],
        &[0x88, 0xa8, 0x00, 0x64, 0x81, 0x00, 0x00, 0xc8, 0x86, 0xdd],
        "NAT64 ICMP error on QinQ egress must carry 22-byte S-TAG + C-TAG (#20191)"
    );

    // 3. Corrupted inbound ICMPv6 error (V6ToV4 arm) quoting the live NAT64
    //    translated reply MUST also return `Dropped` (never `NotHandled`) (#20290).
    let mut bad_v6 = vec![0u8; 14 + 40 + 8 + 40 + 8];
    bad_v6[0..6].copy_from_slice(&LAN_SRC_MAC);
    bad_v6[6..12].copy_from_slice(&CLIENT_MAC);
    bad_v6[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
    let o6 = &mut bad_v6[14..54];
    o6[0] = 0x60;
    o6[4..6].copy_from_slice(&(8u16 + 40 + 8).to_be_bytes());
    o6[6] = PROTO_ICMPV6;
    o6[7] = 64;
    o6[8..24].copy_from_slice(&CLIENT_V6.octets());
    o6[24..40].copy_from_slice(&PREF64_SERVER_V6.octets());
    bad_v6[54] = 3; // ICMPv6 Time Exceeded
    bad_v6[55] = 0;
    let e6 = &mut bad_v6[62..102];
    e6[0] = 0x60;
    e6[4..6].copy_from_slice(&8u16.to_be_bytes());
    e6[6] = PROTO_UDP;
    e6[7] = 64;
    e6[8..24].copy_from_slice(&PREF64_SERVER_V6.octets());
    e6[24..40].copy_from_slice(&CLIENT_V6.octets());
    bad_v6[102..104].copy_from_slice(&SERVER_PORT.to_be_bytes());
    bad_v6[104..106].copy_from_slice(&CLIENT_PORT.to_be_bytes());
    bad_v6[106..108].copy_from_slice(&8u16.to_be_bytes());
    let v6_sum = checksum16_ipv6(CLIENT_V6, PREF64_SERVER_V6, PROTO_ICMPV6, &bad_v6[54..]);
    bad_v6[56..58].copy_from_slice(&v6_sum.to_be_bytes());
    bad_v6[56] ^= 0xff; // corrupt outer ICMPv6 checksum
    let v6_meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        ingress_vlan_id: 0,
        ingress_vlan_present: 0,
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: 62,
        pkt_len: bad_v6.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    let mut v6_forwards = Vec::new();
    let v6_outcome = super::try_translate_nat64_icmp_error(
        XdpDesc {
            addr: 128,
            len: bad_v6.len() as u32,
            options: 0,
        },
        &bad_v6,
        v6_meta,
        0,
        &mut sessions,
        &worker_ctx,
        &mut v6_forwards,
        now_ns,
        now_ns / 1_000_000_000,
        None,
        None,
    );
    assert!(
        matches!(v6_outcome, EmbeddedIcmpReversal::Dropped),
        "corrupted NAT64 ICMPv6 (V6ToV4) error must return Dropped, not NotHandled (#20290)"
    );
    assert!(v6_forwards.is_empty());
}
