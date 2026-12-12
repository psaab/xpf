// #19316: ICMP errors quoting the REPLY of a DNAT, inbound Static-NAT, or
// combined SNAT+DNAT session (e.g. client-side Frag-Needed / Packet-Too-Big
// addressed to the VIP) must be un-DNAT'd toward the real server (outer dst +
// quoted src:port -> S:sp, outer src preserved for pure DNAT/static NAT or
// SNAT'd for combined SNAT+DNAT) on BOTH owner and non-owner workers, for BOTH
// IPv4 and IPv6, while preserving RELATED PMTUD-only and zone-scoped admission
// boundaries.
#![allow(unused_imports)]

use super::test_fixtures::*;
use super::tests_support::*;
use super::*;
use crate::test_zone_ids::*;

const CLIENT_IF: i32 = 12; // WAN / client-side (reth0.80, VLAN 80)
const SERVER_IF: i32 = 24; // LAN / server-side (reth1.0, untagged)
const CLIENT_VID: u16 = 80;
const CLIENT_GW_MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
const SERVER_MAC: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];

#[derive(Clone, Copy)]
enum WorkerMode {
    /// Local forward + reverse halves installed (production owner worker).
    Owner,
    /// Local table empty; shared_sessions holds forward + canonical reverse
    /// rows (no local reverse translated alias).
    NonOwner,
}

fn dnat_policy_deny_forwarding() -> ForwardingState {
    let mut snapshot = nat_snapshot();
    snapshot.default_policy = "deny".to_string();
    snapshot.policies.clear();
    build_forwarding_state(&snapshot)
}

fn ha_all_active() -> BTreeMap<i32, HAGroupRuntime> {
    let active = HAGroupRuntime {
        active: true,
        watchdog_timestamp: 123,
        lease: HAGroupRuntime::active_lease_until(123, 123),
    };
    BTreeMap::from([(0, active.clone()), (1, active.clone()), (2, active)])
}

fn binding_for(ifindex: i32) -> BindingWorker {
    let mut b = BindingWorker::new_for_mirror_test(0, 0, ifindex, 0);
    b.interface = Arc::<str>::from(match ifindex {
        CLIENT_IF => "reth0.80",
        SERVER_IF => "reth1.0",
        _ => "unknown",
    });
    b
}

fn server_resolution(server_ip: IpAddr) -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: SERVER_IF,
        tx_ifindex: SERVER_IF,
        tunnel_endpoint_id: 0,
        next_hop: Some(server_ip),
        neighbor_mac: Some(SERVER_MAC),
        src_mac: Some(TEST_LAN_MAC),
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

fn client_resolution(client_ip: IpAddr) -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: CLIENT_IF,
        tx_ifindex: CLIENT_IF,
        tunnel_endpoint_id: 0,
        next_hop: Some(client_ip),
        neighbor_mac: Some(CLIENT_GW_MAC),
        src_mac: Some(TEST_WAN_MAC),
        tx_vlan_id: CLIENT_VID,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

fn session_meta(is_reverse: bool) -> SessionMetadata {
    let (ingress_zone, egress_zone) = if is_reverse {
        (TEST_LAN_ZONE_ID, TEST_WAN_ZONE_ID)
    } else {
        (TEST_WAN_ZONE_ID, TEST_LAN_ZONE_ID)
    };
    SessionMetadata {
        peer_egress_ifindex: None,
        forward_wire_alias_origin: false,
        ingress_zone,
        egress_zone,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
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

fn make_synced_entry(
    key: SessionKey,
    decision: SessionDecision,
    metadata: SessionMetadata,
    protocol: u8,
) -> SyncedSessionEntry {
    SyncedSessionEntry { created_ns: 0, last_activity_ns: 0, first_held_ns: 0, expires_after_ns: 0, seen_rg_epoch: 0, materialized_workers: 0,
        key,
        decision,
        metadata,
        source_nat_static: None,
        leak_incarnation: 0,
        origin: SessionOrigin::ForwardFlow,
        protocol,
        tcp_flags: if protocol == PROTO_TCP { 0x18 } else { 0 },
        generation: 0,
        session_id: 19316,
        tcp_close_class: 0,
        tcp_handshake_state: 0,
        rev_packets: 1,
        fwd_packets: 1,
        sibling_last_seen_ns: 0,
        last_served_ns: 0,
        pptp_call_ids: 0,
        persistent_lease_hold: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn install_dnat_pair(
    mode: WorkerMode,
    sessions: &mut SessionTable,
    shared_sessions: &std::sync::Arc<crate::afxdp::ShardedSharedSessions>,
    addr_family: u8,
    protocol: u8,
    client_ip: IpAddr,
    vip_ip: IpAddr,
    client_port: u16,
    vip_port: u16,
    forward_nat: NatDecision,
    server_ip: IpAddr,
) {
    let forward_key = SessionKey {
        addr_family,
        protocol,
        src_ip: client_ip,
        dst_ip: vip_ip,
        src_port: client_port,
        dst_port: vip_port,
        discriminator: Default::default(),
        routing_domain: 0,
    };
    let forward_decision = SessionDecision {
        resolution: server_resolution(server_ip),
        nat: forward_nat,
        install_table_domain: 0,
        install_table_check: 0,
    };
    let forward_meta = session_meta(false);

    let reverse_key = crate::session::reverse_session_key(&forward_key, forward_nat);
    let reverse_decision = SessionDecision {
        resolution: client_resolution(client_ip),
        nat: forward_nat.reverse(client_ip, vip_ip, client_port, vip_port),
        install_table_domain: 0,
        install_table_check: 0,
    };
    let reverse_meta = session_meta(true);

    let tcp_flags = if protocol == PROTO_TCP { 0x18 } else { 0 };
    match mode {
        WorkerMode::Owner => {
            assert!(sessions.install_with_protocol(
                forward_key,
                forward_decision,
                forward_meta,
                123_000_000_000,
                protocol,
                tcp_flags,
            ));
            assert!(sessions.install_with_protocol_with_origin(
                reverse_key,
                reverse_decision,
                reverse_meta,
                SessionOrigin::ReverseFlow,
                123_000_000_000,
                protocol,
                tcp_flags,
            ));
        }
        WorkerMode::NonOwner => {
            let mut map = shared_sessions.lock().expect("shared_sessions lock");
            map.insert(
                forward_key.clone(),
                make_synced_entry(forward_key, forward_decision, forward_meta, protocol),
            );
            map.insert(
                reverse_key.clone(),
                make_synced_entry(reverse_key, reverse_decision, reverse_meta, protocol),
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_v4_icmp_error_reply_quote(
    ingress_ifindex: i32,
    vlan_id: Option<u16>,
    icmp_type: u8,
    icmp_code: u8,
    mtu: u16,
    router_ip: Ipv4Addr,
    quoted_src: Ipv4Addr,
    quoted_dst: Ipv4Addr,
    quoted_proto: u8,
    quoted_sport: u16,
    quoted_dport: u16,
) -> (Vec<u8>, UserspaceDpMeta) {
    let mut emb_l4 = vec![0u8; 8];
    match quoted_proto {
        PROTO_TCP | PROTO_UDP => {
            emb_l4[0..2].copy_from_slice(&quoted_sport.to_be_bytes());
            emb_l4[2..4].copy_from_slice(&quoted_dport.to_be_bytes());
            emb_l4[4..8].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        }
        PROTO_ICMP => {
            emb_l4[0] = 0; // Echo Reply
            emb_l4[4..6].copy_from_slice(&quoted_sport.to_be_bytes());
            emb_l4[6..8].copy_from_slice(&1u16.to_be_bytes());
            let c = checksum16(&emb_l4);
            emb_l4[2..4].copy_from_slice(&c.to_be_bytes());
        }
        _ => panic!("unsupported proto"),
    }

    let mut emb_ip = vec![0u8; 20];
    emb_ip[0] = 0x45;
    let emb_total = (20 + emb_l4.len()) as u16;
    emb_ip[2..4].copy_from_slice(&emb_total.to_be_bytes());
    emb_ip[8] = 64;
    emb_ip[9] = quoted_proto;
    emb_ip[12..16].copy_from_slice(&quoted_src.octets());
    emb_ip[16..20].copy_from_slice(&quoted_dst.octets());
    let emb_csum = checksum16(&emb_ip);
    emb_ip[10..12].copy_from_slice(&emb_csum.to_be_bytes());

    let mut icmp = vec![icmp_type, icmp_code, 0, 0, 0, 0, 0, 0];
    if icmp_type == 3 && icmp_code == 4 {
        icmp[6..8].copy_from_slice(&mtu.to_be_bytes());
    }
    icmp.extend_from_slice(&emb_ip);
    icmp.extend_from_slice(&emb_l4);
    let icmp_csum = checksum16(&icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());

    let mut outer_ip = vec![0u8; 20];
    outer_ip[0] = 0x45;
    let outer_total = (20 + icmp.len()) as u16;
    outer_ip[2..4].copy_from_slice(&outer_total.to_be_bytes());
    outer_ip[8] = 64;
    outer_ip[9] = PROTO_ICMP;
    outer_ip[12..16].copy_from_slice(&router_ip.octets());
    outer_ip[16..20].copy_from_slice(&quoted_src.octets());
    let outer_csum = checksum16(&outer_ip);
    outer_ip[10..12].copy_from_slice(&outer_csum.to_be_bytes());

    let mut frame = Vec::new();
    frame.extend_from_slice(&TEST_WAN_MAC);
    frame.extend_from_slice(&CLIENT_GW_MAC);
    if let Some(vid) = vlan_id {
        frame.extend_from_slice(&[0x81, 0x00]);
        frame.extend_from_slice(&vid.to_be_bytes());
    }
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let l3 = frame.len();
    frame.extend_from_slice(&outer_ip);
    let l4 = frame.len();
    frame.extend_from_slice(&icmp);

    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: ingress_ifindex as u32,
        ingress_vlan_id: vlan_id.unwrap_or(0),
        ingress_vlan_present: u8::from(vlan_id.is_some()),
        l3_offset: l3 as u16,
        l4_offset: l4 as u16,
        payload_offset: (l4 + 8) as u16,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr[..4].copy_from_slice(&router_ip.octets());
    meta.flow_dst_addr[..4].copy_from_slice(&quoted_src.octets());
    (frame, meta)
}

#[allow(clippy::too_many_arguments)]
fn build_v6_icmp_error_reply_quote(
    ingress_ifindex: i32,
    vlan_id: Option<u16>,
    icmp_type: u8,
    icmp_code: u8,
    mtu: u32,
    router_ip: Ipv6Addr,
    quoted_src: Ipv6Addr,
    quoted_dst: Ipv6Addr,
    quoted_proto: u8,
    quoted_sport: u16,
    quoted_dport: u16,
) -> (Vec<u8>, UserspaceDpMeta) {
    let mut emb_l4 = vec![0u8; 8];
    match quoted_proto {
        PROTO_TCP | PROTO_UDP => {
            emb_l4[0..2].copy_from_slice(&quoted_sport.to_be_bytes());
            emb_l4[2..4].copy_from_slice(&quoted_dport.to_be_bytes());
            emb_l4[4..8].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        }
        PROTO_ICMPV6 => {
            emb_l4[0] = 129; // Echo Reply
            emb_l4[4..6].copy_from_slice(&quoted_sport.to_be_bytes());
            emb_l4[6..8].copy_from_slice(&1u16.to_be_bytes());
            let mut c = checksum16_ipv6(quoted_src, quoted_dst, PROTO_ICMPV6, &emb_l4);
            if c == 0 {
                c = 0xffff;
            }
            emb_l4[2..4].copy_from_slice(&c.to_be_bytes());
        }
        _ => panic!("unsupported proto"),
    }

    let mut emb_ip = vec![0u8; 40];
    emb_ip[0] = 0x60;
    emb_ip[4..6].copy_from_slice(&(emb_l4.len() as u16).to_be_bytes());
    emb_ip[6] = quoted_proto;
    emb_ip[7] = 64;
    emb_ip[8..24].copy_from_slice(&quoted_src.octets());
    emb_ip[24..40].copy_from_slice(&quoted_dst.octets());

    let mut icmp6 = vec![icmp_type, icmp_code, 0, 0, 0, 0, 0, 0];
    if icmp_type == 2 && icmp_code == 0 {
        icmp6[4..8].copy_from_slice(&mtu.to_be_bytes());
    }
    icmp6.extend_from_slice(&emb_ip);
    icmp6.extend_from_slice(&emb_l4);
    let mut icmp6_csum = checksum16_ipv6(router_ip, quoted_src, PROTO_ICMPV6, &icmp6);
    if icmp6_csum == 0 {
        icmp6_csum = 0xffff;
    }
    icmp6[2..4].copy_from_slice(&icmp6_csum.to_be_bytes());

    let mut outer_ip = vec![0u8; 40];
    outer_ip[0] = 0x60;
    outer_ip[4..6].copy_from_slice(&(icmp6.len() as u16).to_be_bytes());
    outer_ip[6] = PROTO_ICMPV6;
    outer_ip[7] = 64;
    outer_ip[8..24].copy_from_slice(&router_ip.octets());
    outer_ip[24..40].copy_from_slice(&quoted_src.octets());

    let mut frame = Vec::new();
    frame.extend_from_slice(&TEST_WAN_MAC);
    frame.extend_from_slice(&CLIENT_GW_MAC);
    if let Some(vid) = vlan_id {
        frame.extend_from_slice(&[0x81, 0x00]);
        frame.extend_from_slice(&vid.to_be_bytes());
    }
    frame.extend_from_slice(&0x86ddu16.to_be_bytes());
    let l3 = frame.len();
    frame.extend_from_slice(&outer_ip);
    let l4 = frame.len();
    frame.extend_from_slice(&icmp6);

    let mut meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: ingress_ifindex as u32,
        ingress_vlan_id: vlan_id.unwrap_or(0),
        ingress_vlan_present: u8::from(vlan_id.is_some()),
        l3_offset: l3 as u16,
        l4_offset: l4 as u16,
        payload_offset: (l4 + 8) as u16,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    meta.flow_src_addr.copy_from_slice(&router_ip.octets());
    meta.flow_dst_addr.copy_from_slice(&quoted_src.octets());
    (frame, meta)
}

#[allow(clippy::too_many_arguments)]
fn assert_v4_delivered_to_server(
    fwd: &PendingForwardRequest,
    expected_outer_src: Ipv4Addr,
    expected_outer_dst: Ipv4Addr,
    expected_emb_src: Ipv4Addr,
    expected_emb_dst: Ipv4Addr,
    expected_emb_sport: u16,
    expected_emb_dport: u16,
    expected_mtu: u16,
    label: &str,
) {
    assert_eq!(fwd.target_ifindex, SERVER_IF, "{label}: must route to real server");
    assert!(fwd.flow_key.is_none(), "{label}: embedded error never seeds a session");
    let out = match &fwd.frame {
        PendingForwardFrame::PrebuiltTransit { frame, .. } => frame,
        other => panic!("{label}: expected PrebuiltTransit, got {:?}", std::mem::discriminant(other)),
    };
    assert_eq!(&out[0..6], &SERVER_MAC, "{label}: L2 dst must be real server MAC");
    assert_eq!(&out[12..14], &0x0800u16.to_be_bytes(), "{label}: untagged IPv4 egress");
    let ip = &out[14..];
    assert_eq!(checksum16(&ip[..20]), 0, "{label}: outer IPv4 header checksum valid");
    assert_eq!(
        Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]),
        expected_outer_src,
        "{label}: outer src"
    );
    assert_eq!(
        Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]),
        expected_outer_dst,
        "{label}: outer dst must be un-DNAT'd to real server"
    );
    let icmp = &ip[20..];
    assert_eq!((icmp[0], icmp[1]), (3, 4), "{label}: ICMP Frag-Needed type/code preserved");
    assert_eq!(
        u16::from_be_bytes([icmp[6], icmp[7]]),
        expected_mtu,
        "{label}: next-hop MTU preserved"
    );
    assert_eq!(checksum16(icmp), 0, "{label}: outer ICMP checksum valid");
    let emb = &icmp[8..];
    assert_eq!(checksum16(&emb[..20]), 0, "{label}: embedded IPv4 header checksum valid");
    assert_eq!(
        Ipv4Addr::new(emb[12], emb[13], emb[14], emb[15]),
        expected_emb_src,
        "{label}: embedded src must be un-DNAT'd to real server"
    );
    assert_eq!(
        Ipv4Addr::new(emb[16], emb[17], emb[18], emb[19]),
        expected_emb_dst,
        "{label}: embedded dst"
    );
    assert_eq!(
        u16::from_be_bytes([emb[20], emb[21]]),
        expected_emb_sport,
        "{label}: embedded src port must be un-DNAT'd to real server port"
    );
    assert_eq!(
        u16::from_be_bytes([emb[22], emb[23]]),
        expected_emb_dport,
        "{label}: embedded dst port"
    );
}

#[allow(clippy::too_many_arguments)]
fn assert_v6_delivered_to_server(
    fwd: &PendingForwardRequest,
    expected_outer_src: Ipv6Addr,
    expected_outer_dst: Ipv6Addr,
    expected_emb_src: Ipv6Addr,
    expected_emb_dst: Ipv6Addr,
    expected_emb_proto: u8,
    expected_emb_sport: u16,
    expected_emb_dport: u16,
    expected_mtu: u32,
    label: &str,
) {
    assert_eq!(fwd.target_ifindex, SERVER_IF, "{label}: must route to real server");
    assert!(fwd.flow_key.is_none(), "{label}: embedded error never seeds a session");
    let out = match &fwd.frame {
        PendingForwardFrame::PrebuiltTransit { frame, .. } => frame,
        other => panic!("{label}: expected PrebuiltTransit, got {:?}", std::mem::discriminant(other)),
    };
    assert_eq!(&out[0..6], &SERVER_MAC, "{label}: L2 dst must be real server MAC");
    assert_eq!(&out[12..14], &0x86ddu16.to_be_bytes(), "{label}: untagged IPv6 egress");
    let ip = &out[14..];
    let outer_src = Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).unwrap());
    let outer_dst = Ipv6Addr::from(<[u8; 16]>::try_from(&ip[24..40]).unwrap());
    assert_eq!(outer_src, expected_outer_src, "{label}: outer src");
    assert_eq!(
        outer_dst, expected_outer_dst,
        "{label}: outer dst must be un-DNAT'd to real server"
    );
    let icmp6 = &ip[40..];
    assert_eq!((icmp6[0], icmp6[1]), (2, 0), "{label}: ICMPv6 PTB type/code preserved");
    assert_eq!(
        u32::from_be_bytes([icmp6[4], icmp6[5], icmp6[6], icmp6[7]]),
        expected_mtu,
        "{label}: PTB MTU preserved"
    );
    assert_eq!(
        checksum16_ipv6(outer_src, outer_dst, PROTO_ICMPV6, icmp6),
        0,
        "{label}: outer ICMPv6 checksum valid"
    );
    let emb = &icmp6[8..];
    let emb_src = Ipv6Addr::from(<[u8; 16]>::try_from(&emb[8..24]).unwrap());
    let emb_dst = Ipv6Addr::from(<[u8; 16]>::try_from(&emb[24..40]).unwrap());
    assert_eq!(
        emb_src, expected_emb_src,
        "{label}: embedded src must be un-DNAT'd to real server"
    );
    assert_eq!(emb_dst, expected_emb_dst, "{label}: embedded dst");
    let emb_l4 = &emb[40..];
    match expected_emb_proto {
        PROTO_TCP | PROTO_UDP => {
            assert_eq!(
                u16::from_be_bytes([emb_l4[0], emb_l4[1]]),
                expected_emb_sport,
                "{label}: embedded src port must be un-DNAT'd to real server port"
            );
            assert_eq!(
                u16::from_be_bytes([emb_l4[2], emb_l4[3]]),
                expected_emb_dport,
                "{label}: embedded dst port"
            );
        }
        PROTO_ICMPV6 => {
            assert_eq!(
                u16::from_be_bytes([emb_l4[4], emb_l4[5]]),
                expected_emb_sport,
                "{label}: embedded echo id preserved"
            );
            assert_eq!(
                checksum16_ipv6(emb_src, emb_dst, PROTO_ICMPV6, emb_l4),
                0,
                "{label}: embedded ICMPv6 checksum repaired for VIP->server pseudo-header delta"
            );
        }
        _ => panic!("unsupported proto"),
    }
}

/// #19316 RED/GREEN (IPv4 DNAT + port translation, owner & non-owner workers):
/// Client-side router R sends Frag-Needed (3/4, MTU 1400) R -> VIP quoting
/// reply VIP:443 -> C:51234. Both owner worker (reverse alias hit) and
/// non-owner worker (shared forward-row reply-key hit) must RELATED-admit,
/// route to real server S, preserve outer src R, and un-DNAT outer dst +
/// embedded src:port to S:8443.
#[test]
fn dnat_v4_reply_frag_needed_owner_and_non_owner_19316() {
    let client_ip = Ipv4Addr::new(198, 51, 100, 20);
    let router_ip = Ipv4Addr::new(198, 51, 100, 1);
    let vip_ip = Ipv4Addr::new(172, 16, 80, 200);
    let server_ip = Ipv4Addr::new(10, 0, 61, 50);
    let forwarding = dnat_policy_deny_forwarding();
    let ha = ha_all_active();

    for (mode, label) in [
        (WorkerMode::Owner, "v4 DNAT owner worker"),
        (WorkerMode::NonOwner, "v4 DNAT non-owner worker"),
    ] {
        let mut sessions = SessionTable::new();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        install_dnat_pair(
            mode,
            &mut sessions,
            &shared,
            libc::AF_INET as u8,
            PROTO_TCP,
            IpAddr::V4(client_ip),
            IpAddr::V4(vip_ip),
            51234,
            443,
            NatDecision {
                rewrite_src: None,
                rewrite_dst: Some(IpAddr::V4(server_ip)),
                rewrite_src_port: None,
                rewrite_dst_port: Some(8443),
                source_nat_icmp: None,
                nat64: false,
                nptv6: false,
            },
            IpAddr::V4(server_ip),
        );
        let (frame, meta) = build_v4_icmp_error_reply_quote(
            CLIENT_IF,
            Some(CLIENT_VID),
            3,
            4,
            1400,
            router_ip,
            vip_ip,
            client_ip,
            PROTO_TCP,
            443,
            51234,
        );
        let mut binding = binding_for(CLIENT_IF);
        txn_run_descriptor_with_shared_sessions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha,
            &frame,
            meta,
            &shared,
        );
        assert_eq!(
            binding.scratch.scratch_forwards.len(),
            1,
            "{label}: Frag-Needed must be RELATED-admitted and queued"
        );
        assert_v4_delivered_to_server(
            &binding.scratch.scratch_forwards[0],
            router_ip,
            server_ip,
            server_ip,
            client_ip,
            8443,
            51234,
            1400,
            label,
        );
    }
}

/// #19316 RED/GREEN (IPv4 Inbound 1:1 Static NAT, owner & non-owner workers):
/// rewrite_dst=Some(S), rewrite_dst_port=None. Outer src R and port 80 stay
/// intact while outer dst and embedded src are un-DNAT'd from VIP to S.
#[test]
fn static_nat_v4_reply_frag_needed_owner_and_non_owner_19316() {
    let client_ip = Ipv4Addr::new(198, 51, 100, 21);
    let router_ip = Ipv4Addr::new(198, 51, 100, 1);
    let vip_ip = Ipv4Addr::new(172, 16, 80, 201);
    let server_ip = Ipv4Addr::new(10, 0, 61, 51);
    let forwarding = dnat_policy_deny_forwarding();
    let ha = ha_all_active();

    for (mode, label) in [
        (WorkerMode::Owner, "v4 static NAT owner worker"),
        (WorkerMode::NonOwner, "v4 static NAT non-owner worker"),
    ] {
        let mut sessions = SessionTable::new();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        install_dnat_pair(
            mode,
            &mut sessions,
            &shared,
            libc::AF_INET as u8,
            PROTO_TCP,
            IpAddr::V4(client_ip),
            IpAddr::V4(vip_ip),
            51235,
            80,
            NatDecision {
                rewrite_src: None,
                rewrite_dst: Some(IpAddr::V4(server_ip)),
                rewrite_src_port: None,
                rewrite_dst_port: None,
                source_nat_icmp: None,
                nat64: false,
                nptv6: false,
            },
            IpAddr::V4(server_ip),
        );
        let (frame, meta) = build_v4_icmp_error_reply_quote(
            CLIENT_IF,
            Some(CLIENT_VID),
            3,
            4,
            1380,
            router_ip,
            vip_ip,
            client_ip,
            PROTO_TCP,
            80,
            51235,
        );
        let mut binding = binding_for(CLIENT_IF);
        txn_run_descriptor_with_shared_sessions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha,
            &frame,
            meta,
            &shared,
        );
        assert_eq!(
            binding.scratch.scratch_forwards.len(),
            1,
            "{label}: Frag-Needed must be RELATED-admitted and queued"
        );
        assert_v4_delivered_to_server(
            &binding.scratch.scratch_forwards[0],
            router_ip,
            server_ip,
            server_ip,
            client_ip,
            80,
            51235,
            1380,
            label,
        );
    }
}

/// #19316 RED/GREEN (IPv6 DNAT + port translation, owner & non-owner workers):
/// Client-side router R6 sends ICMPv6 PTB (2/0, MTU 1380) R6 -> VIP6 quoting
/// reply VIP6:443 -> C6:51234. Both workers must RELATED-admit, route to S6,
/// preserve outer src R6, un-DNAT outer dst + embedded src:port to S6:8443,
/// and recompute a valid ICMPv6 checksum.
#[test]
fn dnat_v6_reply_ptb_owner_and_non_owner_19316() {
    let client_v6: Ipv6Addr = "2001:db8:c11e::20".parse().unwrap();
    let router_v6: Ipv6Addr = "2001:db8:c11e::1".parse().unwrap();
    let vip_v6: Ipv6Addr = "2001:559:8585:80::200".parse().unwrap();
    let server_v6: Ipv6Addr = "2001:559:8585:ef00::50".parse().unwrap();
    let forwarding = dnat_policy_deny_forwarding();
    let ha = ha_all_active();

    for (mode, label) in [
        (WorkerMode::Owner, "v6 DNAT owner worker"),
        (WorkerMode::NonOwner, "v6 DNAT non-owner worker"),
    ] {
        let mut sessions = SessionTable::new();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        install_dnat_pair(
            mode,
            &mut sessions,
            &shared,
            libc::AF_INET6 as u8,
            PROTO_TCP,
            IpAddr::V6(client_v6),
            IpAddr::V6(vip_v6),
            51234,
            443,
            NatDecision {
                rewrite_src: None,
                rewrite_dst: Some(IpAddr::V6(server_v6)),
                rewrite_src_port: None,
                rewrite_dst_port: Some(8443),
                source_nat_icmp: None,
                nat64: false,
                nptv6: false,
            },
            IpAddr::V6(server_v6),
        );
        let (frame, meta) = build_v6_icmp_error_reply_quote(
            CLIENT_IF,
            Some(CLIENT_VID),
            2,
            0,
            1380,
            router_v6,
            vip_v6,
            client_v6,
            PROTO_TCP,
            443,
            51234,
        );
        let mut binding = binding_for(CLIENT_IF);
        txn_run_descriptor_with_shared_sessions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha,
            &frame,
            meta,
            &shared,
        );
        assert_eq!(
            binding.scratch.scratch_forwards.len(),
            1,
            "{label}: PTB must be RELATED-admitted and queued"
        );
        assert_v6_delivered_to_server(
            &binding.scratch.scratch_forwards[0],
            router_v6,
            server_v6,
            server_v6,
            client_v6,
            PROTO_TCP,
            8443,
            51234,
            1380,
            label,
        );
    }
}

/// #19316 RED/GREEN (IPv6 Inbound 1:1 Static NAT, TCP + ICMPv6 Echo Reply):
/// Verifies both TCP port-preserving un-DNAT and quoted ICMPv6 Echo Reply
/// checksum repair (#13650 incremental VIP6 -> S6 pseudo-header delta) on
/// owner and non-owner workers.
#[test]
fn static_nat_v6_reply_ptb_and_quoted_icmpv6_checksum_19316() {
    let client_v6: Ipv6Addr = "2001:db8:c11e::21".parse().unwrap();
    let router_v6: Ipv6Addr = "2001:db8:c11e::1".parse().unwrap();
    let vip_v6: Ipv6Addr = "2001:559:8585:80::201".parse().unwrap();
    let server_v6: Ipv6Addr = "2001:559:8585:ef00::51".parse().unwrap();
    let forwarding = dnat_policy_deny_forwarding();
    let ha = ha_all_active();

    for (mode, mode_name) in [
        (WorkerMode::Owner, "owner"),
        (WorkerMode::NonOwner, "non-owner"),
    ] {
        for (proto, sport, dport, p_name) in [
            (PROTO_TCP, 443u16, 51236u16, "TCP"),
            (PROTO_ICMPV6, 0xbeefu16, 0u16, "ICMPv6-echo"),
        ] {
            let label = format!("v6 static NAT {p_name} {mode_name}");
            let mut sessions = SessionTable::new();
            let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
            let (fwd_sport, fwd_dport) = if proto == PROTO_ICMPV6 {
                (sport, 0)
            } else {
                (dport, sport)
            };
            install_dnat_pair(
                mode,
                &mut sessions,
                &shared,
                libc::AF_INET6 as u8,
                proto,
                IpAddr::V6(client_v6),
                IpAddr::V6(vip_v6),
                fwd_sport,
                fwd_dport,
                NatDecision {
                    rewrite_src: None,
                    rewrite_dst: Some(IpAddr::V6(server_v6)),
                    rewrite_src_port: None,
                    rewrite_dst_port: None,
                    source_nat_icmp: None,
                    nat64: false,
                    nptv6: false,
                },
                IpAddr::V6(server_v6),
            );
            let (frame, meta) = build_v6_icmp_error_reply_quote(
                CLIENT_IF,
                Some(CLIENT_VID),
                2,
                0,
                1320,
                router_v6,
                vip_v6,
                client_v6,
                proto,
                sport,
                dport,
            );
            let mut binding = binding_for(CLIENT_IF);
            txn_run_descriptor_with_shared_sessions(
                &mut binding,
                &mut sessions,
                &forwarding,
                &ha,
                &frame,
                meta,
                &shared,
            );
            assert_eq!(
                binding.scratch.scratch_forwards.len(),
                1,
                "{label}: PTB must be RELATED-admitted and queued"
            );
            assert_v6_delivered_to_server(
                &binding.scratch.scratch_forwards[0],
                router_v6,
                server_v6,
                server_v6,
                client_v6,
                proto,
                sport,
                dport,
                1320,
                &label,
            );
        }
    }
}

/// #19316 RED/GREEN (Combined SNAT+DNAT, IPv4, port-translated & portless,
/// owner & non-owner workers):
/// Forward session C:51234 -> VIP:443 translated to P:40000 -> S:8443 (or
/// portless P:51234 -> S:443). Client-side Frag-Needed R -> VIP quoting
/// VIP:443 -> C:51234 must leave toward S with outer P -> S and embedded
/// S:8443 -> P:40000 (or S:443 -> P:51234) — matching what S actually sent.
#[test]
fn composed_snat_dnat_v4_reply_frag_needed_owner_and_non_owner_19316() {
    let client_ip = Ipv4Addr::new(198, 51, 100, 30);
    let router_ip = Ipv4Addr::new(198, 51, 100, 1);
    let vip_ip = Ipv4Addr::new(172, 16, 80, 210);
    let snat_ip = Ipv4Addr::new(10, 0, 61, 1);
    let server_ip = Ipv4Addr::new(10, 0, 61, 60);
    let forwarding = dnat_policy_deny_forwarding();
    let ha = ha_all_active();

    for (mode, mode_name) in [
        (WorkerMode::Owner, "owner"),
        (WorkerMode::NonOwner, "non-owner"),
    ] {
        for (snat_port, dnat_port, shape) in [
            (Some(40000u16), Some(8443u16), "port-translated"),
            (None, None, "portless"),
        ] {
            let label = format!("v4 composed SNAT+DNAT {shape} {mode_name}");
            let mut sessions = SessionTable::new();
            let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
            install_dnat_pair(
                mode,
                &mut sessions,
                &shared,
                libc::AF_INET as u8,
                PROTO_TCP,
                IpAddr::V4(client_ip),
                IpAddr::V4(vip_ip),
                51234,
                443,
                NatDecision {
                    rewrite_src: Some(IpAddr::V4(snat_ip)),
                    rewrite_dst: Some(IpAddr::V4(server_ip)),
                    rewrite_src_port: snat_port,
                    rewrite_dst_port: dnat_port,
                    source_nat_icmp: None,
                    nat64: false,
                    nptv6: false,
                },
                IpAddr::V4(server_ip),
            );
            let (frame, meta) = build_v4_icmp_error_reply_quote(
                CLIENT_IF,
                Some(CLIENT_VID),
                3,
                4,
                1420,
                router_ip,
                vip_ip,
                client_ip,
                PROTO_TCP,
                443,
                51234,
            );
            let mut binding = binding_for(CLIENT_IF);
            txn_run_descriptor_with_shared_sessions(
                &mut binding,
                &mut sessions,
                &forwarding,
                &ha,
                &frame,
                meta,
                &shared,
            );
            assert_eq!(
                binding.scratch.scratch_forwards.len(),
                1,
                "{label}: Frag-Needed must be RELATED-admitted and queued"
            );
            assert_v4_delivered_to_server(
                &binding.scratch.scratch_forwards[0],
                snat_ip,
                server_ip,
                server_ip,
                snat_ip,
                dnat_port.unwrap_or(443),
                snat_port.unwrap_or(51234),
                1420,
                &label,
            );
        }
    }
}

/// #19316 RED/GREEN (Combined SNAT66+DNAT66, IPv6, port-translated & portless,
/// owner & non-owner workers): IPv6 twin of the v4 composed test.
#[test]
fn composed_snat_dnat_v6_reply_ptb_owner_and_non_owner_19316() {
    let client_v6: Ipv6Addr = "2001:db8:c11e::30".parse().unwrap();
    let router_v6: Ipv6Addr = "2001:db8:c11e::1".parse().unwrap();
    let vip_v6: Ipv6Addr = "2001:559:8585:80::210".parse().unwrap();
    let snat_v6: Ipv6Addr = "2001:559:8585:ef00::1".parse().unwrap();
    let server_v6: Ipv6Addr = "2001:559:8585:ef00::60".parse().unwrap();
    let forwarding = dnat_policy_deny_forwarding();
    let ha = ha_all_active();

    for (mode, mode_name) in [
        (WorkerMode::Owner, "owner"),
        (WorkerMode::NonOwner, "non-owner"),
    ] {
        for (snat_port, dnat_port, shape) in [
            (Some(40000u16), Some(8443u16), "port-translated"),
            (None, None, "portless"),
        ] {
            let label = format!("v6 composed SNAT+DNAT {shape} {mode_name}");
            let mut sessions = SessionTable::new();
            let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
            install_dnat_pair(
                mode,
                &mut sessions,
                &shared,
                libc::AF_INET6 as u8,
                PROTO_TCP,
                IpAddr::V6(client_v6),
                IpAddr::V6(vip_v6),
                51234,
                443,
                NatDecision {
                    rewrite_src: Some(IpAddr::V6(snat_v6)),
                    rewrite_dst: Some(IpAddr::V6(server_v6)),
                    rewrite_src_port: snat_port,
                    rewrite_dst_port: dnat_port,
                    source_nat_icmp: None,
                    nat64: false,
                    nptv6: false,
                },
                IpAddr::V6(server_v6),
            );
            let (frame, meta) = build_v6_icmp_error_reply_quote(
                CLIENT_IF,
                Some(CLIENT_VID),
                2,
                0,
                1360,
                router_v6,
                vip_v6,
                client_v6,
                PROTO_TCP,
                443,
                51234,
            );
            let mut binding = binding_for(CLIENT_IF);
            txn_run_descriptor_with_shared_sessions(
                &mut binding,
                &mut sessions,
                &forwarding,
                &ha,
                &frame,
                meta,
                &shared,
            );
            assert_eq!(
                binding.scratch.scratch_forwards.len(),
                1,
                "{label}: PTB must be RELATED-admitted and queued"
            );
            assert_v6_delivered_to_server(
                &binding.scratch.scratch_forwards[0],
                snat_v6,
                server_v6,
                server_v6,
                snat_v6,
                PROTO_TCP,
                dnat_port.unwrap_or(443),
                snat_port.unwrap_or(51234),
                1360,
                &label,
            );
        }
    }
}

/// #19316 security-boundary pin:
/// (a) Non-PMTUD ICMP errors (e.g. Time-Exceeded) quoting the reply of a DNAT
///     session stay policy-gated under default-deny (NAT'd reply-quote RELATED
///     admission remains PMTUD-only, #10666/#18174).
/// (b) PMTUD Frag-Needed/PTB arriving from the WRONG zone (server side instead
///     of client side) is NOT RELATED-admitted under default-deny (#10671).
#[test]
fn dnat_reply_security_boundaries_non_pmtud_and_wrong_zone_19316() {
    let client_ip = Ipv4Addr::new(198, 51, 100, 40);
    let router_ip = Ipv4Addr::new(198, 51, 100, 1);
    let vip_ip = Ipv4Addr::new(172, 16, 80, 220);
    let server_ip = Ipv4Addr::new(10, 0, 61, 70);
    let forwarding = dnat_policy_deny_forwarding();
    let ha = ha_all_active();

    let dnat = NatDecision {
        rewrite_src: None,
        rewrite_dst: Some(IpAddr::V4(server_ip)),
        rewrite_src_port: None,
        rewrite_dst_port: Some(8443),
        source_nat_icmp: None,
        nat64: false,
        nptv6: false,
    };

    // (a) Non-PMTUD Time-Exceeded (11/0) from client zone must be policy-denied.
    for mode in [WorkerMode::Owner, WorkerMode::NonOwner] {
        let mut sessions = SessionTable::new();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        install_dnat_pair(
            mode,
            &mut sessions,
            &shared,
            libc::AF_INET as u8,
            PROTO_TCP,
            IpAddr::V4(client_ip),
            IpAddr::V4(vip_ip),
            51234,
            443,
            dnat,
            IpAddr::V4(server_ip),
        );
        let (frame, meta) = build_v4_icmp_error_reply_quote(
            CLIENT_IF,
            Some(CLIENT_VID),
            11,
            0,
            0,
            router_ip,
            vip_ip,
            client_ip,
            PROTO_TCP,
            443,
            51234,
        );
        let mut binding = binding_for(CLIENT_IF);
        txn_run_descriptor_with_shared_sessions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha,
            &frame,
            meta,
            &shared,
        );
        assert!(
            binding.scratch.scratch_forwards.is_empty(),
            "non-PMTUD DNAT reply-quote error must remain policy-gated under default-deny"
        );
    }

    // (b) Forged PMTUD Frag-Needed arriving from SERVER_IF (wrong zone!) must
    //     NOT bypass policy via RELATED.
    for mode in [WorkerMode::Owner, WorkerMode::NonOwner] {
        let mut sessions = SessionTable::new();
        let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        install_dnat_pair(
            mode,
            &mut sessions,
            &shared,
            libc::AF_INET as u8,
            PROTO_TCP,
            IpAddr::V4(client_ip),
            IpAddr::V4(vip_ip),
            51234,
            443,
            dnat,
            IpAddr::V4(server_ip),
        );
        let (frame, meta) = build_v4_icmp_error_reply_quote(
            SERVER_IF,
            None,
            3,
            4,
            1400,
            router_ip,
            vip_ip,
            client_ip,
            PROTO_TCP,
            443,
            51234,
        );
        let mut binding = binding_for(SERVER_IF);
        txn_run_descriptor_with_shared_sessions(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha,
            &frame,
            meta,
            &shared,
        );
        assert!(
            binding.scratch.scratch_forwards.is_empty(),
            "wrong-zone DNAT reply-quote PMTUD must NOT ride RELATED bypass"
        );
    }
}

/// #19316 Fold Cycle 1 (Inbound NPTv6 reply-quote PTB, owner & non-owner):
/// Inbound NPTv6 installs forward `{ rewrite_src: None, rewrite_dst: Some(INT),
/// nptv6: true }` and reverse `{ rewrite_src: Some(EXT), rewrite_dst: None,
/// nptv6: true }`. Both owner and non-owner workers — with or without the
/// NPTv6 rule active in `forwarding.nptv6` (exercising both the
/// `ResolvedSessionKey::Canonical` shared reverse path and the `via_reply_key`
/// shared forward path) — must classify this as `reply_dnat_only` (NOT
/// `outbound_snat`), RELATED-admit PTB, route to the internal server, preserve
/// outer src R6, and un-DNAT outer dst + embedded src to `INT`.
#[test]
fn inbound_nptv6_reply_ptb_owner_and_non_owner_19316() {
    let client_v6: Ipv6Addr = "2001:db8:c11e::40".parse().unwrap();
    let router_v6: Ipv6Addr = "2001:db8:c11e::1".parse().unwrap();
    let ext_s6: Ipv6Addr = "2001:db8:e000::50".parse().unwrap();
    let ha = ha_all_active();

    let mut snap_with_npt = nat_snapshot();
    snap_with_npt.default_policy = "deny".to_string();
    snap_with_npt.policies.clear();
    snap_with_npt.nptv6_rules.push(crate::Nptv6RuleSnapshot {
        name: "inbound-nptv6-19316".to_string(),
        from_zone: "wan".to_string(),
        internal_prefix: "fd00:1::/64".to_string(),
        external_prefix: "2001:db8:e000::/64".to_string(),
    });
    let fw_with_npt = build_forwarding_state(&snap_with_npt);
    let mut derived_int_s6 = ext_s6;
    assert!(
        matches!(
            fw_with_npt
                .nptv6
                .translate_inbound_result(&mut derived_int_s6, "wan"),
            crate::nptv6::Nptv6Translation::Translated
        ),
        "fixture: inbound NPTv6 rule must translate external VIP to internal server"
    );
    let fw_without_npt = dnat_policy_deny_forwarding();

    for (fw, npt_cfg_label) in [
        (&fw_with_npt, "nptv6-active"),
        (&fw_without_npt, "nptv6-session-only"),
    ] {
        for (mode, mode_name) in [
            (WorkerMode::Owner, "owner"),
            (WorkerMode::NonOwner, "non-owner"),
        ] {
            let label = format!("inbound NPTv6 ({npt_cfg_label}) {mode_name}");
            let mut sessions = SessionTable::new();
            let shared = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
            install_dnat_pair(
                mode,
                &mut sessions,
                &shared,
                libc::AF_INET6 as u8,
                PROTO_TCP,
                IpAddr::V6(client_v6),
                IpAddr::V6(ext_s6),
                51234,
                443,
                NatDecision {
                    rewrite_src: None,
                    rewrite_dst: Some(IpAddr::V6(derived_int_s6)),
                    rewrite_src_port: None,
                    rewrite_dst_port: None,
                    source_nat_icmp: None,
                    nat64: false,
                    nptv6: true,
                },
                IpAddr::V6(derived_int_s6),
            );
            let (frame, meta) = build_v6_icmp_error_reply_quote(
                CLIENT_IF,
                Some(CLIENT_VID),
                2,
                0,
                1340,
                router_v6,
                ext_s6,
                client_v6,
                PROTO_TCP,
                443,
                51234,
            );
            let mut binding = binding_for(CLIENT_IF);
            txn_run_descriptor_with_shared_sessions(
                &mut binding,
                &mut sessions,
                fw,
                &ha,
                &frame,
                meta,
                &shared,
            );
            assert_eq!(
                binding.scratch.scratch_forwards.len(),
                1,
                "{label}: inbound NPTv6 PTB must be RELATED-admitted and queued"
            );
            assert_v6_delivered_to_server(
                &binding.scratch.scratch_forwards[0],
                router_v6,
                derived_int_s6,
                derived_int_s6,
                client_v6,
                PROTO_TCP,
                443,
                51234,
                1340,
                &label,
            );
        }
    }
}

/// #19316 Fold Cycle 1 (Split-RG HA two-pass fabric redirect / fabric ingress,
/// owner & non-owner peer):
/// - Pass 1 (Node A, WAN RG1 active / LAN RG2 inactive): client-side Frag-Needed
///   `R -> VIP` quoting `VIP:443 -> C:51234` is un-DNAT'd to `R -> S` quoting
///   `S:8443 -> C:51234` (TTL 64 -> 63) and queued as `FabricRedirect` out `fab0`.
/// - Pass 2 (Node B, WAN RG1 inactive / LAN RG2 active, both Owner and NonOwner):
///   receives the exact already-un-DNAT'd fabric frame on `fab0` (ifindex 21),
///   recovers the forward companion (via `ResolvedSessionKey::Canonical` on
///   NonOwner), RELATED-admits PMTUD under default-deny using the fabric-stamped
///   WAN zone, and delivers `R -> S` quoting `S:8443 -> C:51234` (TTL still 63,
///   idempotent un-DNAT, valid checksums) out `SERVER_IF`.
#[test]
fn dnat_v4_split_rg_fabric_redirect_two_pass_owner_and_non_owner_19316() {
    let client_ip = Ipv4Addr::new(198, 51, 100, 55);
    let router_ip = Ipv4Addr::new(198, 51, 100, 1);
    let vip_ip = Ipv4Addr::new(172, 16, 80, 225);
    let server_ip = Ipv4Addr::new(10, 0, 61, 80);

    let mut snap_a = nat_snapshot_with_fabric();
    snap_a.default_policy = "deny".to_string();
    snap_a.policies.clear();
    snap_a.interfaces.iter_mut().for_each(|iface| {
        if iface.name == "reth0.80" {
            iface.redundancy_group = 1;
        } else if iface.name == "reth1.0" {
            iface.redundancy_group = 2;
        }
    });
    let fw_a = build_forwarding_state(&snap_a);

    let rg = |active: bool| HAGroupRuntime {
        active,
        watchdog_timestamp: 123,
        lease: if active {
            HAGroupRuntime::active_lease_until(123, 123)
        } else {
            HAForwardingLease::Inactive
        },
    };
    let ha_node_a = BTreeMap::from([(0, rg(true)), (1, rg(true)), (2, rg(false))]);
    let ha_node_b = BTreeMap::from([(0, rg(true)), (1, rg(false)), (2, rg(true))]);

    let dnat = NatDecision {
        rewrite_src: None,
        rewrite_dst: Some(IpAddr::V4(server_ip)),
        rewrite_src_port: None,
        rewrite_dst_port: Some(8443),
        source_nat_icmp: None,
        nat64: false,
        nptv6: false,
    };

    // Pass 1: Node A owns WAN (RG1), peer Node B owns LAN/server (RG2).
    let mut sessions_a = SessionTable::new();
    let shared_a = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    install_dnat_pair(
        WorkerMode::Owner,
        &mut sessions_a,
        &shared_a,
        libc::AF_INET as u8,
        PROTO_TCP,
        IpAddr::V4(client_ip),
        IpAddr::V4(vip_ip),
        51234,
        443,
        dnat,
        IpAddr::V4(server_ip),
    );
    let (frame_a, meta_a) = build_v4_icmp_error_reply_quote(
        CLIENT_IF,
        Some(CLIENT_VID),
        3,
        4,
        1400,
        router_ip,
        vip_ip,
        client_ip,
        PROTO_TCP,
        443,
        51234,
    );
    let mut binding_a = binding_for(CLIENT_IF);
    txn_run_descriptor_with_shared_sessions(
        &mut binding_a,
        &mut sessions_a,
        &fw_a,
        &ha_node_a,
        &frame_a,
        meta_a,
        &shared_a,
    );
    assert_eq!(
        binding_a.scratch.scratch_forwards.len(),
        1,
        "Node A must queue FabricRedirect for server-side RG2"
    );
    let fwd_a = &binding_a.scratch.scratch_forwards[0];
    assert_eq!(
        fwd_a.decision.resolution.disposition,
        ForwardingDisposition::FabricRedirect,
        "Node A must redirect over fabric when server RG2 is inactive"
    );
    let fabric_frame = match &fwd_a.frame {
        PendingForwardFrame::PrebuiltTransit { frame, .. } => frame.buf.clone(),
        other => panic!("expected PrebuiltTransit, got {:?}", std::mem::discriminant(other)),
    };
    let wire_l3 = if fabric_frame[12..14] == [0x08, 0x00] {
        14
    } else {
        18
    };
    assert_eq!(
        Ipv4Addr::new(
            fabric_frame[wire_l3 + 12],
            fabric_frame[wire_l3 + 13],
            fabric_frame[wire_l3 + 14],
            fabric_frame[wire_l3 + 15],
        ),
        router_ip,
        "Node A fabric handoff preserves outer src R"
    );
    assert_eq!(
        Ipv4Addr::new(
            fabric_frame[wire_l3 + 16],
            fabric_frame[wire_l3 + 17],
            fabric_frame[wire_l3 + 18],
            fabric_frame[wire_l3 + 19],
        ),
        server_ip,
        "Node A fabric handoff already un-DNAT'd outer dst to real server S"
    );
    assert_eq!(fabric_frame[wire_l3 + 8], 63, "Node A decremented TTL 64 -> 63");

    // Pass 2: Node B owns LAN/server (RG2); reverse fabric MACs and verify BOTH
    // owner and non-owner workers on Node B deliver cleanly to SERVER_IF.
    let mut snap_b = snap_a.clone();
    snap_b.fabrics[0].local_mac = "00:aa:bb:cc:dd:ee".to_string();
    snap_b.fabrics[0].peer_mac = "02:bf:72:ff:00:01".to_string();
    snap_b.interfaces.iter_mut().for_each(|iface| {
        if iface.ifindex == 21 {
            iface.hardware_addr = "00:aa:bb:cc:dd:ee".to_string();
        }
    });
    let fw_b = build_forwarding_state(&snap_b);

    for (mode, mode_name) in [
        (WorkerMode::Owner, "peer owner"),
        (WorkerMode::NonOwner, "peer non-owner"),
    ] {
        let label = format!("split-RG DNAT fabric-ingress {mode_name}");
        let mut sessions_b = SessionTable::new();
        let shared_b = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
        install_dnat_pair(
            mode,
            &mut sessions_b,
            &shared_b,
            libc::AF_INET as u8,
            PROTO_TCP,
            IpAddr::V4(client_ip),
            IpAddr::V4(vip_ip),
            51234,
            443,
            dnat,
            IpAddr::V4(server_ip),
        );
        let mut binding_b = BindingWorker::new_for_mirror_test(0, 0, 21, 0);
        binding_b.interface = Arc::<str>::from("fab0");
        let mut meta_b = UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            ingress_ifindex: 21,
            ingress_vlan_id: 0,
            ingress_vlan_present: 0,
            l3_offset: wire_l3 as u16,
            l4_offset: (wire_l3 + 20) as u16,
            payload_offset: (wire_l3 + 28) as u16,
            pkt_len: fabric_frame.len() as u16,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_ICMP,
            config_generation: 7,
            fib_generation: 9,
            ..UserspaceDpMeta::default()
        };
        meta_b.flow_src_addr[..4].copy_from_slice(&router_ip.octets());
        meta_b.flow_dst_addr[..4].copy_from_slice(&server_ip.octets());
        txn_run_descriptor_with_shared_sessions(
            &mut binding_b,
            &mut sessions_b,
            &fw_b,
            &ha_node_b,
            &fabric_frame,
            meta_b,
            &shared_b,
        );
        assert_eq!(
            binding_b.scratch.scratch_forwards.len(),
            1,
            "{label}: Node B must RELATED-admit fabric-redirected DNAT PMTUD"
        );
        let fwd_b = &binding_b.scratch.scratch_forwards[0];
        assert_v4_delivered_to_server(
            fwd_b,
            router_ip,
            server_ip,
            server_ip,
            client_ip,
            8443,
            51234,
            1400,
            &label,
        );
        let out_b = match &fwd_b.frame {
            PendingForwardFrame::PrebuiltTransit { frame, .. } => frame,
            _ => unreachable!(),
        };
        assert_eq!(
            out_b[14 + 8],
            63,
            "{label}: fabric ingress must NOT double-decrement TTL"
        );
    }
}
