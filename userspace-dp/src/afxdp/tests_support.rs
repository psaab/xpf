// Shared test-support helpers for the afxdp forwarding tests.
//
// Split out of afxdp/tests.rs (#4840) as a sibling `#[path]` test module
// loaded from afxdp/mod.rs. Pure code motion: every non-#[test] helper
// fn is moved verbatim (visibility widened to `pub(super)` so the
// per-subsystem test modules can call them via `use super::tests_support::*`).
#![allow(unused_imports)]
#![expect(dead_code, reason = "#17195: dead in every build checked (release and --tests stripped probes in docs/log/17195.md); retained deliberately, so expect fires if a caller appears and the item should then lose this attribute instead of regaining allow(dead_code)")]

use super::test_fixtures::*;
use super::worker::WorkerTxPipeline;
use super::*;
use crate::test_zone_ids::*;
use crate::xsk_ffi::IfInfo;
use crate::{
    ClassOfServiceSnapshot, CoSDSCPClassifierEntrySnapshot, CoSDSCPClassifierSnapshot,
    CoSForwardingClassSnapshot, CoSIEEE8021ClassifierEntrySnapshot, CoSIEEE8021ClassifierSnapshot,
    CoSSchedulerMapEntrySnapshot, CoSSchedulerMapSnapshot, CoSSchedulerSnapshot,
    DestinationNATRuleSnapshot, FirewallFilterSnapshot, FirewallTermSnapshot,
    InterfaceAddressSnapshot, NeighborSnapshot, PolicyRuleSnapshot, RouteSnapshot,
    SourceNATRuleSnapshot, StaticNATRuleSnapshot, ThreeColorPolicerSnapshot, ZoneSnapshot,
};

pub(super) const TEST_LAN_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x01, 0x00, 0x01];
pub(super) const TEST_WAN_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08];
// Synthetic CoS MAC for pure ICMP-TE frame generation; it is not a
// descriptor DMZ interface.
pub(super) const TEST_COS_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x61, 0x01];
pub(super) const TEST_FABRIC_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0xff, 0x00, 0x01];
pub(super) const TEST_VLAN50_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x50, 0x08];
pub(super) const TEST_VLAN70_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x00, 0x70, 0x07];
pub(super) const TEST_RETH1_PARENT_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x01, 0x00, 0x00];
pub(super) const TEST_RETH1_SECOND_MAC: [u8; 6] = [0x02, 0xbf, 0x72, 0x01, 0x00, 0x02];

/// Build a forward-wire alias through the same SessionSyncRequest importer
/// used by peer imports, so alias-origin metadata is stamped from its wire
/// marker instead of being hand-set by a test.
pub(super) fn imported_forward_wire_alias(entry: &SyncedSessionEntry) -> SyncedSessionEntry {
    let alias_key = crate::session::forward_wire_key(&entry.key, entry.decision.nat);
    assert_ne!(
        alias_key, entry.key,
        "canonical rows do not carry the extra-row alias marker"
    );
    imported_forward_session_entry(entry, alias_key, true)
}

/// Build a canonical forward row through the production session-sync importer
/// with the alias marker absent, including identity NAT fixed points.
pub(super) fn imported_forward_canonical(entry: &SyncedSessionEntry) -> SyncedSessionEntry {
    imported_forward_session_entry(entry, entry.key.clone(), false)
}

fn imported_forward_session_entry(
    entry: &SyncedSessionEntry,
    import_key: crate::session::SessionKey,
    alias_origin: bool,
) -> SyncedSessionEntry {
    assert!(!entry.metadata.is_reverse);
    let nat = entry.decision.nat;
    let request = crate::protocol::SessionSyncRequest {
        operation: "upsert".to_string(),
        addr_family: import_key.addr_family,
        protocol: entry.protocol,
        src_ip: import_key.src_ip.to_string(),
        dst_ip: import_key.dst_ip.to_string(),
        src_port: import_key.src_port,
        dst_port: import_key.dst_port,
        ingress_zone_id: entry.metadata.ingress_zone,
        egress_zone_id: entry.metadata.egress_zone,
        ingress_ifindex: entry.metadata.ingress_ifindex as i32,
        ingress_vlan_id: entry.metadata.ingress_vlan_id,
        owner_rg_id: entry.metadata.owner_rg_id,
        egress_ifindex: entry.decision.resolution.egress_ifindex,
        tx_ifindex: entry.decision.resolution.tx_ifindex,
        tx_vlan_id: entry.decision.resolution.tx_vlan_id,
        nat_src_ip: nat.rewrite_src.map_or_else(String::new, |ip| ip.to_string()),
        nat_dst_ip: nat.rewrite_dst.map_or_else(String::new, |ip| ip.to_string()),
        nat_src_port: nat.rewrite_src_port.unwrap_or_default(),
        nat_dst_port: nat.rewrite_dst_port.unwrap_or_default(),
        source_nat_provenance: match entry.source_nat_static {
            Some(false) => 1,
            Some(true) => 2,
            None => 0,
        },
        source_nat_icmp_valid: nat.source_nat_icmp.is_some(),
        source_nat_icmp_type: nat.source_nat_icmp.map_or(0, |(typ, _)| typ),
        source_nat_icmp_code: nat.source_nat_icmp.map_or(0, |(_, code)| code),
        fabric_ingress: entry.metadata.fabric_ingress,
        forward_wire_alias_origin: alias_origin,
        nat_scope_ifindex: entry.metadata.nat_scope_ifindex.unwrap_or_default(),
        session_id: entry.session_id,
        generation: entry.generation,
        fwd_packets: entry.fwd_packets,
        rev_packets: entry.rev_packets,
        tcp_close_class: entry.tcp_close_class,
        tcp_handshake_state: entry.tcp_handshake_state,
        pptp_call_ids: entry.pptp_call_ids,
        policy_id: entry.metadata.policy_id,
        policy_counter_idx: entry.metadata.policy_counter_idx,
        ..crate::protocol::SessionSyncRequest::default()
    };
    let imported = crate::server::helpers::build_synced_session_entry(
        &request,
        &rustc_hash::FxHashMap::default(),
        import_key.routing_domain,
    )
    .expect("the production session-sync importer must accept the fixture");
    assert_eq!(imported.key, import_key);
    assert_eq!(imported.metadata.forward_wire_alias_origin, alias_origin);
    let mut row = entry.clone();
    row.key = imported.key;
    row.metadata = imported.metadata;
    row
}




pub(super) fn build_icmp_echo_frame_v4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ttl: u8,
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        dst_mac,
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x0800,
    );
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, ttl, PROTO_ICMP, 0x00, 0x00,
    ]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    let ip_csum = checksum16(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_csum.to_be_bytes());
    let icmp_start = frame.len();
    frame.extend_from_slice(&[8, 0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01]);
    let icmp_csum = checksum16(&frame[icmp_start..]);
    frame[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    frame
}

pub(super) fn build_icmp_echo_frame_v6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    hop_limit: u8,
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        dst_mac,
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x86dd,
    );
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00, 0x00, 0x08, PROTO_ICMPV6, hop_limit]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    let icmp_start = frame.len();
    frame.extend_from_slice(&[128, 0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x01]);
    let icmp_csum = checksum16_ipv6(src, dst, PROTO_ICMPV6, &frame[icmp_start..]);
    frame[icmp_start + 2..icmp_start + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    frame
}

/// Build a `ForwardingState.filter_state` with a single egress (output) v4
/// firewall filter on ifindex 5 carrying one term (#2238 test helper).
pub(super) fn build_output_filter_state(
    filter_name: &str,
    term: FirewallTermSnapshot,
) -> crate::filter::FilterState {
    crate::filter::parse_filter_state(
        &[FirewallFilterSnapshot {
            name: filter_name.into(),
            family: "inet".into(),
            terms: vec![term],
            ..Default::default()
        }],
        &[],
        &[crate::InterfaceSnapshot {
            name: "ge-0/0/1.0".into(),
            ifindex: 5,
            filter_output_v4: filter_name.into(),
            ..Default::default()
        }],
        "",
        "",
    )
    .expect("filter state compiles")
}

/// Install a minimal shaped CoS interface for generated-reply queue tests.
pub(super) fn test_reply_cos_interface(default_queue: u8) -> CoSInterfaceConfig {
    CoSInterfaceConfig {
        queue_id_bitmap: [0; 4],
        shaping_rate_bytes: 1_000_000,
        burst_bytes: 64 * 1024,
        default_queue,
        dscp_classifier: String::new(),
        ieee8021_classifier: String::new(),
        inet_precedence_classifier: String::new(),
        dscp_queue_by_dscp: [u8::MAX; 64],
        ieee8021_queue_by_pcp: [u8::MAX; 8],
        inet_precedence_queue_by_prec: [u8::MAX; 8],
        queue_by_forwarding_class: FastMap::default(),
        queues: vec![CoSQueueConfig {
            queue_id: default_queue,
            forwarding_class: "best-effort".into(),
            priority: 5,
            transmit_rate_bytes: 1_000_000,
            guarantee_enabled: true,
            exact: false,
            surplus_sharing: false,
            equal_flow_enforcement: false,
            equal_flow_target_policy: EqualFlowTargetPolicy::default(),
            surplus_weight: 0,
            buffer_bytes: 64 * 1024,
            codel_target_ns: 0,
        }],
        oversubscription_policy: CoSOversubscriptionPolicy::default(),
        oversubscription_guarantee_fraction: 0.0,
        priority_low_min_share_bytes: 0,
    }
}

/// Shared egress fixture for the suppression tests: ifindex 5 with a
/// primary v4 and v6 so the emission cases can actually build a reply.
pub(super) fn icmp_suppress_forwarding() -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        5,
        EgressInterface {
            bind_ifindex: 5,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x61, 0x01],
            zone_id: TEST_LAN_ZONE_ID,
            redundancy_group: 1,
            primary_v4: Some(Ipv4Addr::new(10, 0, 61, 1)),
            primary_v6: Some("2001:559:8585:ef00::1".parse().unwrap()),
        },
    );
    forwarding
}

pub(super) fn ttl_meta_v4() -> UserspaceDpMeta {
    UserspaceDpMeta {
        l3_offset: 14,
        l4_offset: 34,
        ingress_ifindex: 5,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_UDP,
        ..UserspaceDpMeta::default()
    }
}

pub(super) fn icmp_suppress_ident() -> BindingIdentity {
    BindingIdentity {
        slot: 0,
        queue_id: 7,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: 5,
    }
}

pub(super) fn icmp_suppress_flow_v4(src: Ipv4Addr, dst: Ipv4Addr) -> SessionFlow {
    SessionFlow {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        forward_key: SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_UDP,
            src_ip: IpAddr::V4(src),
            dst_ip: IpAddr::V4(dst),
            src_port: 0xc000,
            dst_port: 53,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    }
}

/// Drive `build_local_time_exceeded_request` end-to-end and return
/// whether it produced a request. Used by the suppression tests so each
/// case pins the CALL-SITE wiring, not just the gate predicate: removing
/// the gate from `build_local_time_exceeded_request` makes these return
/// `true` and the assertions fail.
pub(super) fn te_request_built(frame: &[u8], meta: UserspaceDpMeta) -> bool {
    let fwd = icmp_suppress_forwarding();
    let (src, dst) = match meta.addr_family as i32 {
        libc::AF_INET6 => (
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(
                    &frame[meta.l3_offset as usize + 8..meta.l3_offset as usize + 24],
                )
                .unwrap(),
            )),
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(
                    &frame[meta.l3_offset as usize + 24..meta.l3_offset as usize + 40],
                )
                .unwrap(),
            )),
        ),
        _ => {
            let l3 = meta.l3_offset as usize;
            (
                IpAddr::V4(Ipv4Addr::new(
                    frame[l3 + 12],
                    frame[l3 + 13],
                    frame[l3 + 14],
                    frame[l3 + 15],
                )),
                IpAddr::V4(Ipv4Addr::new(
                    frame[l3 + 16],
                    frame[l3 + 17],
                    frame[l3 + 18],
                    frame[l3 + 19],
                )),
            )
        }
    };
    let flow = SessionFlow {
        src_ip: src,
        dst_ip: dst,
        forward_key: SessionKey {
            addr_family: meta.addr_family,
            protocol: meta.protocol,
            src_ip: src,
            dst_ip: dst,
            src_port: 0xc000,
            dst_port: 53,
            discriminator: Default::default(),
            routing_domain: 0,
        },
    };
    let desc = XdpDesc {
        addr: 4096,
        len: frame.len() as u32,
        options: 0,
    };
    build_local_time_exceeded_request(
        frame,
        desc,
        meta,
        &icmp_suppress_ident(),
        &flow,
        &fwd,
        None,
        &Arc::new(ShardedNeighborMap::new()),
        &BTreeMap::new(),
        0,
        &mut BatchCounters::default(),
    )
    .is_some()
}

/// Build an IPv4 UDP frame with a configurable TTL and dst MAC so the
/// suppression tests can drive the multicast/broadcast-L2 case.
pub(super) fn build_udp_frame_v4_full(
    dst_mac: [u8; 6],
    src: Ipv4Addr,
    dst: Ipv4Addr,
    ttl: u8,
) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&[0x02, 0x11, 0x22, 0x33, 0x44, 0x55]); // src mac
    frame.extend_from_slice(&[0x08, 0x00]);
    let l3 = frame.len();
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x40, 0x00, ttl, PROTO_UDP, 0, 0,
    ]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    let ip_csum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10..l3 + 12].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&[0xc0, 0x00, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00]); // UDP
    frame
}

pub(super) fn reject_egress_forwarding(
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
) -> ForwardingState {
    let mut forwarding = ForwardingState::default();
    forwarding.egress.insert(
        5,
        EgressInterface {
            bind_ifindex: 5,
            vlan_id: 0,
            mtu: 1500,
            src_mac: [0x02, 0xbf, 0x72, 0x00, 0x61, 0x01],
            zone_id: TEST_LAN_ZONE_ID,
            redundancy_group: 1,
            primary_v4: v4,
            primary_v6: v6,
        },
    );
    forwarding
}

/// Build an IPv4 UDP frame: [Eth][IP src=client dst=server proto=UDP][UDP].
pub(super) fn build_udp_frame_v4(src: Ipv4Addr, dst: Ipv4Addr) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[
        0x00, 0x25, 0x90, 0x12, 0x34, 0x56, // dst mac (firewall)
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55, // src mac (client)
        0x08, 0x00,
    ]);
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x40, 0x00, 64, PROTO_UDP, 0, 0,
    ]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    frame.extend_from_slice(&[0xc0, 0x00, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00]); // UDP hdr
    frame
}

pub(super) fn build_icmp_te_frame_v4(
    router_ip: Ipv4Addr,
    snat_ip: Ipv4Addr,
    server_ip: Ipv4Addr,
    snat_port: u16,
    server_port: u16,
    embedded_proto: u8,
) -> Vec<u8> {
    build_icmp_te_frame_v4_with_mac(
        router_ip,
        snat_ip,
        server_ip,
        snat_port,
        server_port,
        embedded_proto,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
    )
}

/// Build an IPv4 ICMP Time Exceeded frame with an embedded TCP packet.
/// outer: [Eth][IP: src=router_ip, dst=snat_ip][ICMP type=11 code=0]
///        [Embedded: IP src=snat_ip, dst=server_ip, proto=TCP][TCP src=snat_port, dst=server_port]
pub(super) fn build_icmp_te_frame_v4_with_mac(
    router_ip: Ipv4Addr,
    snat_ip: Ipv4Addr,
    server_ip: Ipv4Addr,
    snat_port: u16,
    server_port: u16,
    embedded_proto: u8,
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let mut frame = Vec::new();
    // Ethernet header
    write_eth_header(
        &mut frame,
        dst_mac,                              // dst MAC
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56], // src MAC
        0,
        0x0800,
    );
    let ip_start = frame.len(); // 14

    // Build embedded IP+L4 first to know sizes
    let mut embedded = Vec::new();
    // Embedded IPv4 header (20 bytes, IHL=5)
    embedded.extend_from_slice(&[
        0x45,
        0x00,
        0x00,
        0x00, // version/IHL, DSCP, total length (fill later)
        0x00,
        0x01,
        0x00,
        0x00, // ID, flags, fragment offset
        64,
        embedded_proto,
        0x00,
        0x00, // TTL, protocol, checksum (fill later)
    ]);
    embedded.extend_from_slice(&snat_ip.octets()); // src
    embedded.extend_from_slice(&server_ip.octets()); // dst
    // Embedded L4: first 8 bytes
    if matches!(embedded_proto, PROTO_TCP | PROTO_UDP) {
        embedded.extend_from_slice(&snat_port.to_be_bytes());
        embedded.extend_from_slice(&server_port.to_be_bytes());
        embedded.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // seq/other
    } else if embedded_proto == PROTO_GRE {
        // #9031: a real quoted GRE header, so the embedded parser has a
        // discriminator to read. `snat_port` is reused as the RFC 2890 Key —
        // GRE has no ports, so that argument slot is free and this keeps the
        // builder's signature unchanged for every existing caller.
        //
        // K bit set (0x2000), version 0, protocol type 0x0800 (IPv4 payload),
        // then the 4-byte Key, then payload to reach the 28-byte RFC 792
        // minimum quote the embedded parser requires.
        embedded.extend_from_slice(&[0x20, 0x00, 0x08, 0x00]);
        embedded.extend_from_slice(&(snat_port as u32).to_be_bytes());
    } else if embedded_proto == PROTO_ICMP {
        embedded.extend_from_slice(&[8, 0, 0x00, 0x00]); // echo request, checksum
        embedded.extend_from_slice(&snat_port.to_be_bytes()); // echo ID
        embedded.extend_from_slice(&[0x00, 0x01]); // seq
    }
    // Fill embedded IP total length
    let emb_total = embedded.len() as u16;
    embedded[2..4].copy_from_slice(&emb_total.to_be_bytes());
    // Compute embedded IP checksum
    embedded[10..12].copy_from_slice(&[0, 0]);
    let emb_ip_csum = checksum16(&embedded[..20]);
    embedded[10..12].copy_from_slice(&emb_ip_csum.to_be_bytes());

    // Outer ICMP header: type=11 (Time Exceeded), code=0, checksum, unused
    let mut icmp = Vec::new();
    icmp.extend_from_slice(&[11, 0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // type, code, csum, unused
    icmp.extend_from_slice(&embedded);
    // Compute ICMP checksum
    icmp[2..4].copy_from_slice(&[0, 0]);
    let icmp_csum = checksum16(&icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());

    // Outer IPv4 header
    let outer_total_len = (20 + icmp.len()) as u16;
    frame.extend_from_slice(&[
        0x45, 0x00, // version/IHL, DSCP
    ]);
    frame.extend_from_slice(&outer_total_len.to_be_bytes()); // total length
    frame.extend_from_slice(&[
        0x00, 0x02, 0x00, 0x00, // ID, flags
        64, PROTO_ICMP, 0x00, 0x00, // TTL, protocol, checksum
    ]);
    frame.extend_from_slice(&router_ip.octets()); // src
    frame.extend_from_slice(&snat_ip.octets()); // dst

    // Compute outer IP checksum
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&[0, 0]);
    let ip_csum = checksum16(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_csum.to_be_bytes());

    // Append ICMP payload
    frame.extend_from_slice(&icmp);

    frame
}

/// Shared meta for the IPv4 embedded-ICMP builder tests.
pub(super) fn icmp_err_meta_v4() -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    }
}

/// Resolution + metadata block shared by the v4 #3112 fixtures.
pub(super) fn icmp_err_resolution_v4(next_hop: Ipv4Addr) -> ForwardingResolution {
    ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 5,
        tx_ifindex: 5,
        tunnel_endpoint_id: 0,
        next_hop: Some(IpAddr::V4(next_hop)),
        neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
        src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]),
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    }
}

pub(super) fn icmp_err_metadata() -> SessionMetadata {
    SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_UNTRUST_ZONE_ID,
    egress_zone: TEST_TRUST_ZONE_ID,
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
    nat_scope_ifindex: None, }
}

pub(super) fn build_icmpv6_te_frame(
    router_ip: Ipv6Addr,
    snat_ip: Ipv6Addr,
    server_ip: Ipv6Addr,
    snat_port: u16,
    server_port: u16,
    embedded_proto: u8,
) -> Vec<u8> {
    build_icmpv6_te_frame_with_mac(
        router_ip,
        snat_ip,
        server_ip,
        snat_port,
        server_port,
        embedded_proto,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
    )
}

/// Build an IPv6 ICMPv6 Time Exceeded frame with an embedded TCP packet.
pub(super) fn build_icmpv6_te_frame_with_mac(
    router_ip: Ipv6Addr,
    snat_ip: Ipv6Addr,
    server_ip: Ipv6Addr,
    snat_port: u16,
    server_port: u16,
    embedded_proto: u8,
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        dst_mac,
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x86dd,
    );

    // Build embedded IPv6+L4
    let mut embedded = Vec::new();
    // IPv6 header (40 bytes)
    embedded.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // version, traffic class, flow label
    let emb_payload_len = 8u16; // 8 bytes of L4
    embedded.extend_from_slice(&emb_payload_len.to_be_bytes());
    embedded.push(embedded_proto); // next header
    embedded.push(64); // hop limit
    embedded.extend_from_slice(&snat_ip.octets()); // src
    embedded.extend_from_slice(&server_ip.octets()); // dst
    // Embedded L4: first 8 bytes
    if matches!(embedded_proto, PROTO_TCP | PROTO_UDP) {
        embedded.extend_from_slice(&snat_port.to_be_bytes());
        embedded.extend_from_slice(&server_port.to_be_bytes());
        embedded.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    } else if embedded_proto == PROTO_ICMPV6 {
        embedded.extend_from_slice(&[128, 0, 0x00, 0x00]); // echo request, checksum
        embedded.extend_from_slice(&snat_port.to_be_bytes()); // echo ID
        embedded.extend_from_slice(&[0x00, 0x01]); // seq
    }

    // ICMPv6 header: type=3 (Time Exceeded), code=0, checksum, unused
    let mut icmp6 = Vec::new();
    icmp6.extend_from_slice(&[3, 0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    icmp6.extend_from_slice(&embedded);

    // Outer IPv6 header
    let payload_len = icmp6.len() as u16;
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.push(PROTO_ICMPV6); // next header
    frame.push(64); // hop limit
    frame.extend_from_slice(&router_ip.octets()); // src
    frame.extend_from_slice(&snat_ip.octets()); // dst

    // Compute ICMPv6 checksum (covers pseudo-header)
    icmp6[2..4].copy_from_slice(&[0, 0]);
    let csum = checksum16_ipv6(router_ip, snat_ip, PROTO_ICMPV6, &icmp6);
    icmp6[2..4].copy_from_slice(&csum.to_be_bytes());

    frame.extend_from_slice(&icmp6);
    frame
}

/// Flexible ICMPv6 Time Exceeded fixture for the #1838 §5.7 builder
/// tests: optional outer hop-by-hop ext header (8 bytes between the
/// outer IPv6 header and the ICMPv6 header), optional fragment header
/// in the EMBEDDED quoted packet (with caller-controlled raw
/// offset/flags bytes), and optional trailing bytes inside the ICMPv6
/// checksum coverage (used to force a computed-zero checksum).
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn build_icmpv6_te_frame_ext(
    router_ip: Ipv6Addr,
    snat_ip: Ipv6Addr,
    server_ip: Ipv6Addr,
    snat_port: u16,
    server_port: u16,
    outer_hbh: bool,
    embedded_frag_off_flags: Option<u16>,
    trailing: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x86dd,
    );

    // Embedded IPv6 (+ optional fragment header) + 8 bytes of TCP.
    let mut embedded = Vec::new();
    embedded.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    let frag_len = if embedded_frag_off_flags.is_some() {
        8
    } else {
        0
    };
    let emb_payload_len = (frag_len + 8) as u16;
    embedded.extend_from_slice(&emb_payload_len.to_be_bytes());
    embedded.push(if embedded_frag_off_flags.is_some() {
        44 // fragment header
    } else {
        PROTO_TCP
    });
    embedded.push(64);
    embedded.extend_from_slice(&snat_ip.octets());
    embedded.extend_from_slice(&server_ip.octets());
    if let Some(off_flags) = embedded_frag_off_flags {
        embedded.push(PROTO_TCP); // next header after the fragment hdr
        embedded.push(0); // reserved
        embedded.extend_from_slice(&off_flags.to_be_bytes());
        embedded.extend_from_slice(&[0, 0, 0, 1]); // identification
    }
    embedded.extend_from_slice(&snat_port.to_be_bytes());
    embedded.extend_from_slice(&server_port.to_be_bytes());
    embedded.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

    // ICMPv6 Time Exceeded + embedded + trailing.
    let mut icmp6 = Vec::new();
    icmp6.extend_from_slice(&[3, 0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    icmp6.extend_from_slice(&embedded);
    icmp6.extend_from_slice(trailing);

    // Outer IPv6 header (+ optional hop-by-hop).
    let hbh_len = if outer_hbh { 8usize } else { 0 };
    let payload_len = (hbh_len + icmp6.len()) as u16;
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.push(if outer_hbh { 0 } else { PROTO_ICMPV6 });
    frame.push(64);
    frame.extend_from_slice(&router_ip.octets());
    frame.extend_from_slice(&snat_ip.octets());
    if outer_hbh {
        // Hop-by-hop: next = ICMPv6, hdr-ext-len 0 → 8 bytes total.
        frame.extend_from_slice(&[PROTO_ICMPV6, 0, 1, 4, 0, 0, 0, 0]);
    }

    icmp6[2..4].copy_from_slice(&[0, 0]);
    let csum = checksum16_ipv6(router_ip, snat_ip, PROTO_ICMPV6, &icmp6);
    let csum = if csum == 0 { 0xffff } else { csum };
    icmp6[2..4].copy_from_slice(&csum.to_be_bytes());

    frame.extend_from_slice(&icmp6);
    frame
}

pub(super) fn icmpv6_te_match_fixture(
    snat_ip: Ipv6Addr,
    client_ip: Ipv6Addr,
    snat_port: u16,
    client_port: u16,
) -> EmbeddedIcmpMatch {
    EmbeddedIcmpMatch {
        reply_reverse: None,
        nat: NatDecision {
            rewrite_src: Some(IpAddr::V6(snat_ip)),
            rewrite_src_port: Some(snat_port),
            ..NatDecision::default()
        },
        original_src: IpAddr::V6(client_ip),
        original_src_port: client_port,
        original_dst: IpAddr::V6(client_ip),
        original_dst_port: client_port,
        embedded_proto: PROTO_TCP,
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 5,
            tx_ifindex: 5,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V6(client_ip)),
            neighbor_mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x50, 0x08]),
            tx_vlan_id: 0,
            source_ifindex: 0,
            route_mtu: 0,
            transport_route_mtu: 0,
            outer_egress_ifindex: 0,
        },
        metadata: SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: TEST_UNTRUST_ZONE_ID,
        egress_zone: TEST_TRUST_ZONE_ID,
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
        nat_scope_ifindex: None, },
        related_expected_zone: 0,
        outbound_snat: false,
        quoted_is_reply: false,
        budget_key: icmp_budget_test_key(),
    }
}

pub(super) fn icmp_budget_test_key() -> crate::session::SessionKey {
    crate::session::SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        dst_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        src_port: 0,
        dst_port: 0,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

pub(super) fn icmpv6_te_meta(l4_offset: u16) -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_ICMPV6,
        ..UserspaceDpMeta::default()
    }
}

/// Rewrite the outer ICMPv4 type byte (frame[l4_offset]) to `new_type`
/// and recompute the outer ICMP checksum, leaving the 8-byte ICMP header
/// length unchanged. ICMPv4 Redirect (5) and Source Quench (4) share the
/// 3/11/12 header layout — the type-specific word (Redirect's gateway
/// address) occupies bytes 4..8 where Time Exceeded carries its unused
/// word — so an existing type-11 frame becomes a valid type-5/4 frame by
/// flipping the type byte and refreshing the checksum.
pub(super) fn rewrite_outer_icmpv4_type(frame: &mut [u8], l4_offset: usize, new_type: u8) {
    frame[l4_offset] = new_type;
    frame[l4_offset + 2] = 0;
    frame[l4_offset + 3] = 0;
    let csum = checksum16(&frame[l4_offset..]);
    frame[l4_offset + 2..l4_offset + 4].copy_from_slice(&csum.to_be_bytes());
}

pub(super) fn build_policy_deny_tcp_syn_frame(dst_mac: [u8; 6]) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        dst_mac,
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        0,
        0x0800,
    );
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 64, PROTO_TCP, 0x00, 0x00, 10, 0, 61, 102,
        172, 16, 80, 200,
    ]);
    let ip_sum = checksum16(&frame[14..34]);
    frame[24] = (ip_sum >> 8) as u8;
    frame[25] = ip_sum as u8;
    frame.extend_from_slice(&12345u16.to_be_bytes());
    frame.extend_from_slice(&5201u16.to_be_bytes());
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.extend_from_slice(&[0x50, TCP_FLAG_SYN, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00]);
    frame
}

pub(super) fn set_ipv4_dst(frame: &mut [u8], dst: Ipv4Addr) {
    frame[24] = 0;
    frame[25] = 0;
    frame[30..34].copy_from_slice(&dst.octets());
    let ip_sum = checksum16(&frame[14..34]);
    frame[24] = (ip_sum >> 8) as u8;
    frame[25] = ip_sum as u8;
}

/// #2617 harness: drive a single LAN→WAN TCP-SYN session-miss packet through
/// `poll_binding_process_descriptor` with an interface input filter whose term
/// is `then { log; accept; }` matching dport 5201. Returns the worker event
/// handle (for `filter_log.sent` stats) plus the decoded receiver so callers
/// can assert the emitted RT_FLOW event.
///
/// `max_sessions` caps the worker session table BEFORE the poll: `Some(0)`
/// forces the ForwardCandidate install to be REFUSED (admission cap), which
/// exercises the cache-declined / short-lived permitted-flow path the #2617
/// fix repairs — the accepted `then log` must still emit on the miss packet
/// even though no session is installed.
pub(super) fn run_input_filter_accept_log_poll(
    max_sessions: Option<usize>,
) -> (
    crate::event_stream::EventStreamWorkerHandle,
    std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
) {
    let mut snapshot = policy_deny_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.zones = vec![
        ZoneSnapshot {
            name: "lan".to_string(),
            id: TEST_LAN_ZONE_ID,
            ..Default::default()
        },
        ZoneSnapshot {
            name: "wan".to_string(),
            id: TEST_WAN_ZONE_ID,
            ..Default::default()
        },
    ];
    snapshot.interfaces[0].filter_input_v4 = "log-input".to_string();
    snapshot.neighbors = vec![NeighborSnapshot {
        interface: "reth0.80".to_string(),
        ifindex: 12,
        family: "inet".to_string(),
        ip: "172.16.80.200".to_string(),
        mac: "00:aa:bb:cc:dd:ee".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,

        ..Default::default()
    }];
    snapshot.routes = vec![RouteSnapshot {
        reject: false,
            cluster_terminal: false,
        table: "inet.0".to_string(),
        family: "inet".to_string(),
        destination: "0.0.0.0/0".to_string(),
        next_hops: vec!["172.16.80.200@reth0.80".to_string()],
        next_hop_weights: vec![],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    }];
    snapshot.filters = vec![FirewallFilterSnapshot {
        name: "log-input".to_string(),
        family: "inet".to_string(),
        terms: vec![FirewallTermSnapshot {
            name: "log-web".to_string(),
            action: "accept".to_string(),
            destination_ports: vec!["5201".to_string()],
            log: true,
            ..Default::default()
        }],
        ..Default::default()
    }];

    let forwarding = build_forwarding_state(&snapshot);
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let frame = build_policy_deny_tcp_syn_frame(crate::afxdp::tests_support::TEST_LAN_MAC);
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128;
    let meta_offset = frame_offset - meta_len;
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: meta_len as u16,
        ingress_ifindex: 24,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 54,
        pkt_len: frame.len() as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags: TCP_FLAG_SYN,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    };
    let meta_bytes = unsafe {
        std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
    };
    unsafe {
        binding
            .umem
            .area()
            .slice_mut_unchecked(meta_offset, meta_len)
            .expect("meta slice")
            .copy_from_slice(meta_bytes);
        binding
            .umem
            .area()
            .slice_mut_unchecked(frame_offset, frame.len())
            .expect("frame slice")
            .copy_from_slice(&frame);
    }
    binding.xsk.rx.push_for_test(XdpDesc {
        addr: frame_offset as u64,
        len: frame.len() as u32,
        options: 0,
    });

    let ident = binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(&binding));
    let mirror_targets = MirrorTargetMap::default();
    let ha_state = BTreeMap::new();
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
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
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
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut sessions = SessionTable::new();
    if let Some(cap) = max_sessions {
        sessions.set_max_sessions_for_test(cap);
    }
    let mut screen = ScreenState::new();
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area_handle = UmemAreaHandle::from_umem(&binding.umem);

    poll_binding_process_descriptor(
        &mut binding,
        0,
        &area_handle,
        1,
        &mut sessions,
        &mut screen,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        123_000_000_000,
        123,
        0,
        0,
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
    );

    (event_handle, event_rx)
}

/// Assert the common shape of the emitted accepted input-filter `then log`
/// RT_FLOW event (shared by the install-success and install-refused #2617
/// tests).
pub(super) fn assert_input_filter_accept_log_event(
    event_handle: &crate::event_stream::EventStreamWorkerHandle,
    event_rx: &std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
) {
    let event = event_rx
        .try_recv()
        .expect("input filter-log event from poll descriptor")
        .decode_dataplane_event()
        .expect("filter-log payload");
    assert_eq!(
        event.kind,
        crate::event_stream::codec::DataplaneEventKind::FilterLog
    );
    assert_eq!(event.reason, FilterLogSource::Input.wire_reason());
    assert_eq!(event.src_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 61, 102)));
    assert_eq!(event.dst_ip, IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)));
    assert_eq!(event.dst_port, 5201);
    assert_eq!(event.ingress_zone_id, TEST_LAN_ZONE_ID as u16);
    assert_eq!(event.egress_zone_id, 0);
    assert_eq!(event_handle.dataplane_event_stats().filter_log.sent, 1);
}

// #4743: a NoRoute drop whose destination is a martian address bumps BOTH
// route_miss_packets AND the martian_dropped sub-breakout. RED-on-revert:
// removing the `counters.bump_martian()` call in the NoRoute arm makes this fail
// (martian_dropped stays 0). A non-martian NoRoute leaves martian_dropped 0.
pub(super) fn record_noroute_with_dst(counters: &mut BatchCounters, dst: std::net::IpAddr) {
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let binding = BindingIdentity {
        slot: 1,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-0"),
        ifindex: 3,
    };
    let dbg = crate::afxdp::ResolutionDebug {
        ingress_ifindex: 3,
        src_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 5))),
        dst_ip: Some(dst),
        src_port: 1000,
        dst_port: 2000,
        from_zone: None,
        to_zone: None,
        routing_domain: 0,
    };
    record_forwarding_disposition(
        &binding,
        DispositionCounters::Hot(counters),
        ForwardingResolution {
            disposition: ForwardingDisposition::NoRoute,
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
        64,
        None,
        Some(&dbg),
        &recent_exceptions,
        &Arc::new(Mutex::new(None)),
        &ForwardingState::default(),
    );
}

pub(super) fn txn_ha_state() -> BTreeMap<i32, HAGroupRuntime> {
    let mut ha = BTreeMap::new();
    for rg in [1, 2] {
        ha.insert(
            rg,
            HAGroupRuntime {
                active: true,
                watchdog_timestamp: 123,
                lease: HAGroupRuntime::active_lease_until(123, 123),
            },
        );
    }
    ha
}

/// #18826 (#17069): re-stamp the legacy `txn_ha_state` leases onto the
/// second derived from a run's `now_ns`. Only groups forwarding-active at
/// the legacy frozen second (`123`) are carried forward; inactive or
/// deliberately-expired fixtures keep their original stamps so the
/// HA-expiry gate still denies them.
pub(super) fn restamped_ha_state(
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_ns: u64,
) -> BTreeMap<i32, HAGroupRuntime> {
    let secs = now_ns / 1_000_000_000;
    ha_state
        .iter()
        .map(|(rg, group)| {
            let mut group = *group;
            // Only groups forwarding-active at the legacy frozen second are
            // carried forward; inactive/deliberately-expired fixtures stay.
            if group.is_forwarding_active(123) {
                group.watchdog_timestamp = secs;
                group.lease = HAGroupRuntime::active_lease_until(secs, secs);
            }
            (*rg, group)
        })
        .collect()
}

pub(super) fn build_txn_tcp_syn_frame_v4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        dst_mac,
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        0,
        0x0800,
    );
    let s = src.octets();
    let d = dst.octets();
    frame.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 64, PROTO_TCP, 0x00, 0x00, s[0], s[1],
        s[2], s[3], d[0], d[1], d[2], d[3],
    ]);
    let ip_sum = checksum16(&frame[14..34]);
    frame[24] = (ip_sum >> 8) as u8;
    frame[25] = ip_sum as u8;
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.extend_from_slice(&[0x50, tcp_flags, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00]);
    frame
}

pub(super) fn txn_meta_v4(ingress_ifindex: u32, tcp_flags: u8, pkt_len: u16) -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex,
        l3_offset: 14,
        l4_offset: 34,
        payload_offset: 54,
        pkt_len,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        tcp_flags,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

/// Push one frame through `poll_binding_process_descriptor` against the
/// given table/forwarding state. Owns the per-call shared-map and
/// telemetry scaffolding; the caller keeps `binding` + `sessions` across
/// calls so multi-phase pins can observe accumulated state.
pub(super) fn txn_run_descriptor(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (BatchCounters, DebugPollCounters) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    txn_run_descriptor_with_deliveries(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
    )
}
#[cfg(test)]
pub(super) fn txn_run_descriptor_checked(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    expect_mac_acceptance: bool,
) -> (BatchCounters, DebugPollCounters) {
    let mac_accepted = crate::afxdp::forwarding::ingress_destination_mac_accepted(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        frame,
    );
    assert_eq!(
        mac_accepted, expect_mac_acceptance,
        "fixture MAC expectation mismatch: ingress_ifindex={} vlan={} accepted={} expected={}",
        meta.ingress_ifindex, meta.ingress_vlan_id, mac_accepted, expect_mac_acceptance,
    );
    txn_run_descriptor(binding, sessions, forwarding, ha_state, frame, meta)
}

/// #10646: anti-vacuity precondition for the shared poll-driver family.
/// Every `txn_run_descriptor*` entry pushes exactly one descriptor and runs one
/// poll pass; a fixture that never arrives (bad magic/version, generation
/// mismatch — the N1 non-arrival mutant) still recycles via the `recycle_now`
/// fallthrough with `sessions == 0`, so a deny cell asserting only those two
/// outcomes passes vacuously. Asserting arrival here (rather than in each cell)
/// makes every current and future deny cell fail RED on non-arrival instead of
/// passing on nothing.
#[cfg(test)]
fn assert_descriptor_arrived_10646(batch: &BatchCounters, dbg: &DebugPollCounters) {
    assert_eq!(
        dbg.rx, 1,
        "#10646 anti-vacuity: the descriptor never reached the poll body (rx={}), \
         so sessions==0 + recycle==1 would pass vacuously",
        dbg.rx,
    );
    assert_packet_validated_10646(batch);
}

/// #10646 for the injected leg: an injected record has no RX descriptor
/// (`record_rx_descriptor_telemetry` is skipped by design), so only the
/// metadata/validation half applies — but it still applies, since an
/// invalid injected meta would otherwise let deny cells pass on nothing.
#[cfg(test)]
fn assert_packet_validated_10646(batch: &BatchCounters) {
    assert_eq!(
        batch.metadata_packets, 1,
        "#10646 anti-vacuity: metadata failed to parse (metadata_packets={}), \
         so the packet never reached validation",
        batch.metadata_packets,
    );
    assert_eq!(
        batch.validated_packets, 1,
        "#10646 anti-vacuity: the packet was never validated (validated_packets={}); \
         a deny verdict on a non-arrival is vacuous",
        batch.validated_packets,
    );
}

/// `txn_run_descriptor` with a CALLER-PROVIDED `dynamic_neighbors` map, so a
/// test can seed the shard MAC-change epochs BEFORE the poll takes its
/// pre-resolve snapshot (`snapshot_shard_epochs`). Used by the #6075 poll
/// epoch-snapshot pin: the flow-cache `neighbor_mac_epoch` a tunnel forward
/// stamps must be read from the OUTER transport neighbor's shard, so the test
/// pre-bumps that specific shard and asserts the stamp reflects it. The stock
/// `txn_run_descriptor*` helpers own an internal fresh (all-zero) map, which
/// cannot exercise a non-zero snapshot. Returns the batch + debug counters.
///
/// These specialized wrappers intentionally omit the expected-MAC assertion:
/// caller-owned maps/receivers change their return shape, while every variant
/// still enters `poll_binding_process_descriptor`; canonical checked cells pin
/// the gate and each variant asserts its own observable outcome.
pub(super) fn txn_run_descriptor_with_neighbors(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
) -> (BatchCounters, DebugPollCounters) {
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128;
    let meta_offset = frame_offset - meta_len;
    let meta_bytes = unsafe {
        std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
    };
    unsafe {
        binding
            .umem
            .area()
            .slice_mut_unchecked(meta_offset, meta_len)
            .expect("meta slice")
            .copy_from_slice(meta_bytes);
        binding
            .umem
            .area()
            .slice_mut_unchecked(frame_offset, frame.len())
            .expect("frame slice")
            .copy_from_slice(frame);
    }
    binding.xsk.rx.push_for_test(XdpDesc {
        addr: frame_offset as u64,
        len: frame.len() as u32,
        options: 0,
    });

    let ident = binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(binding));
    let mirror_targets = MirrorTargetMap::default();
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
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors,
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
    let mut screen = ScreenState::new();
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area_handle = UmemAreaHandle::from_umem(&binding.umem);
    poll_binding_process_descriptor(
        binding,
        0,
        &area_handle,
        1,
        sessions,
        &mut screen,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        123_000_000_000,
        123,
        0,
        0,
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
    );
    assert_descriptor_arrived_10646(&batch, &dbg);
    (batch, dbg)
}

/// `txn_run_descriptor` with a caller-provided `local_tunnel_deliveries`
/// map, so the GRE local-origin INBOUND delivery pins (#1885) can
/// observe exactly the bytes that would be written to the gr- TUN.
pub(super) fn txn_run_descriptor_with_deliveries(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
) -> (BatchCounters, DebugPollCounters) {
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_descriptor_inner(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        local_tunnel_deliveries,
        &shared_sessions,
        None,
    )
}
/// Test-only descriptor driver with a caller-seeded shared-session map. This
/// keeps the real poll body in the loop while allowing transient-hit cells to
/// observe handler drop/no-seed behavior after shared materialization.
pub(super) fn txn_run_descriptor_with_shared_sessions(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
) -> (BatchCounters, DebugPollCounters) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    txn_run_descriptor_inner(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        shared_sessions,
        None,
    )
}

/// #10597 driver: run one control-thread WG plaintext record end-to-end
/// through `poll_binding_process_descriptor_with_injection` with a
/// caller-provided `local_tunnel_deliveries` map, so the traversal cells
/// observe exactly the bytes that would be written to the wgN TUN.
/// `injected` is the `build_injected_packet` output (synthetic Ethernet
/// frame + logical-ingress meta); no native RX descriptor is pushed, so
/// the pass adjudicates exactly one packet. WorkerContext mirrors
/// `txn_run_descriptor_inner_with_slow_path_impl` (same generations,
/// timestamps, and maps) apart from the injection itself.
pub(super) fn txn_run_descriptor_with_injected(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    injected: (Vec<u8>, UserspaceDpMeta),
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
) -> (BatchCounters, DebugPollCounters) {
    txn_run_pass_19132(
        binding,
        sessions,
        forwarding,
        ha_state,
        Some(injected),
        &[],
        local_tunnel_deliveries,
    )
}

/// One descriptor pass: an optional injected packet (served first), then the
/// given RX descriptors in order. #19132 uses the RX list to put a valid
/// packet AFTER one whose handling must not end the pass. With RX frames the
/// caller asserts what was processed; the single-packet anti-vacuity check
/// applies only to the injected-only shape.
pub(super) fn txn_run_pass_19132(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    injected: Option<(Vec<u8>, UserspaceDpMeta)>,
    rx: &[(&[u8], UserspaceDpMeta)],
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
) -> (BatchCounters, DebugPollCounters) {
    let mut available = 0u32;
    for &(frame, meta) in rx {
        // The mirror-test binding marks every UMEM frame free for TX, and an
        // injected packet takes the FRONT one; each RX descriptor reserves one
        // from the BACK, so no copy can overwrite another.
        let rx_frame = binding
            .tx_pipeline
            .free_tx_frames
            .pop_back()
            .expect("fixture: a free UMEM frame for the RX descriptor");
        let meta_len = std::mem::size_of::<UserspaceDpMeta>();
        let frame_offset = rx_frame as usize + 128;
        let meta_offset = frame_offset - meta_len;
        let meta_bytes = unsafe {
            std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
        };
        unsafe {
            binding
                .umem
                .area()
                .slice_mut_unchecked(meta_offset, meta_len)
                .expect("meta slice")
                .copy_from_slice(meta_bytes);
            binding
                .umem
                .area()
                .slice_mut_unchecked(frame_offset, frame.len())
                .expect("frame slice")
                .copy_from_slice(frame);
        }
        binding.xsk.rx.push_for_test(XdpDesc {
            addr: frame_offset as u64,
            len: frame.len() as u32,
            options: 0,
        });
        available += 1;
    }
    let expected_live_replays = binding
        .pending_pmech_reverse
        .iter()
        .filter(|held| {
            matches!(
                crate::session::PMechSessionDirectory::global().probe_token(held.token),
                crate::session::PMechTokenProbe::Live {
                    owner_generation,
                    ..
                } if owner_generation == held.owner_generation
            )
        })
        .count();
    let ident = binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(binding));
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let default_ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let ike_exchanges = &default_ike_exchanges;
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state,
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
        local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut screen = ScreenState::new();
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area_handle = UmemAreaHandle::from_umem(&binding.umem);
    super::poll_descriptor::poll_binding_process_descriptor_with_injection(
        binding,
        0,
        &mut [],
        &mut [],
        &area_handle,
        available,
        injected,
        sessions,
        &mut screen,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        123_000_000_000,
        123,
        0,
        0,
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
    );
    if available > 0 {
        // The caller asserts what this two-packet pass processed.
    } else if expected_live_replays == 0 {
        assert_packet_validated_10646(&batch);
    } else {
        let expected_packets = expected_live_replays + 1;
        assert_eq!(batch.metadata_packets as usize, expected_packets);
        assert_eq!(batch.validated_packets as usize, expected_packets);
    }
    (batch, dbg)
}

/// Descriptor driver variant that overrides the frame length while leaving
/// metadata and frame bytes in a valid UMEM location.
pub(super) fn txn_run_descriptor_with_desc_len(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    desc_len: u32,
) -> (BatchCounters, DebugPollCounters) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_descriptor_inner(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        Some(desc_len),
    )
}

/// `txn_run_descriptor`, also returning every entry the run published into the
/// shared session map (#9582).
pub(super) fn txn_run_descriptor_capturing_shared(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (BatchCounters, DebugPollCounters, Vec<SyncedSessionEntry>) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let (batch, dbg) = txn_run_descriptor_inner(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
    );
    let published = shared_sessions
        .lock()
        .expect("shared sessions")
        .values()
        .cloned()
        .collect();
    (batch, dbg, published)
}

/// Descriptor driver variant with a worker-less slow-path reinjector wired in,
/// so tests can observe which outlet the real poll chokepoint selected.
pub(super) fn txn_run_descriptor_with_reinjector(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    slow_path: &Arc<crate::slowpath::SlowPathReinjector>,
) -> (BatchCounters, DebugPollCounters) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_descriptor_inner_with_slow_path(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(slow_path),
    )
}

/// Descriptor driver variant with both a worker-less slow-path reinjector and
/// a caller-owned exception ring, so tests can assert exact exception reasons
/// (e.g. `slow_path_ingress_identity_lost`) alongside outlet selection.
pub(super) fn txn_run_descriptor_with_reinjector_and_exceptions(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    slow_path: &Arc<crate::slowpath::SlowPathReinjector>,
    exceptions_out: &Arc<Mutex<ExceptionEventRing>>,
) -> (BatchCounters, DebugPollCounters) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        Some(slow_path),
        None,
        None,
        None,
        123_000_000_000,
        123,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        None,
        None,
        -1,
        -1,
        Some(exceptions_out),
    )
}

/// The descriptor driver itself. The shared session map is a PARAMETER so a pin can
/// read what a local install published into it (#9582: the replicated id).
pub(super) fn txn_run_descriptor_inner(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    desc_len: Option<u32>,
) -> (BatchCounters, DebugPollCounters) {
    txn_run_descriptor_inner_with_slow_path(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        local_tunnel_deliveries,
        shared_sessions,
        desc_len,
        None,
    )
}

/// Descriptor driver variant that wires a queue-only slow-path reinjector
/// into the production `WorkerContext`, allowing poll-loop tests to observe
/// the selected outlet without a TUN or worker thread.
pub(super) fn txn_run_descriptor_inner_with_slow_path(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    desc_len: Option<u32>,
    slow_path: Option<&Arc<crate::slowpath::SlowPathReinjector>>,
) -> (BatchCounters, DebugPollCounters) {
    txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        local_tunnel_deliveries,
        shared_sessions,
        desc_len,
        slow_path,
        None,
        None,
        None,
        123_000_000_000,
        123,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        None,
        None,
        -1,
        -1,
    None,
    )
}

/// Descriptor driver with a caller-provided event stream, for poll-loop
/// regressions that pin one emission of an input-filter `then log`.
pub(super) fn txn_run_descriptor_with_event_stream(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    event_stream: &crate::event_stream::EventStreamWorkerHandle,
) -> (BatchCounters, DebugPollCounters) {
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        local_tunnel_deliveries,
        &shared_sessions,
        None,
        None,
        None,
        None,
        None,
        123_000_000_000,
        123,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        None,
        Some(event_stream),
        -1,
        -1,
    None,
    )
}

/// #15941: descriptor driver that returns the exception-ring reasons
/// recorded during the poll, so a cell can assert ring attribution at
/// the production poll call site (the stock drivers own and drop the ring).
pub(super) fn txn_run_descriptor_capturing_exceptions(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (BatchCounters, DebugPollCounters, Vec<String>) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let ring = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let (batch, dbg) = txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        None,
        None,
        None,
        None,
        123_000_000_000,
        123,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        None,
        None,
        -1,
        -1,
        Some(&ring),
    );
    let reasons = ring
        .lock()
        .expect("exceptions")
        .iter()
        .map(|event| event.reason().to_string())
        .collect();
    (batch, dbg, reasons)
}

pub(super) fn txn_run_descriptor_with_shared_nat(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
) -> (BatchCounters, DebugPollCounters) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        shared_sessions,
        None,
        None,
        None,
        Some(shared_nat_sessions),
        Some(shared_owner_rg_indexes),
        123_000_000_000,
        123,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        None,
        None,
        -1,
        -1,
    None,
    )
}

/// #10591: `now_ns`-parameterized descriptor driver. HA lease timestamps are
/// re-stamped from the same nanosecond clock used by the descriptor, preserving
/// intentionally inactive or expired HA fixtures.
/// Production derives both clocks from one monotonic reading
/// (`worker/loop_body/mod.rs:715`).
pub(super) fn txn_run_descriptor_at(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    now_ns: u64,
) -> (BatchCounters, DebugPollCounters) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        &restamped_ha_state(ha_state, now_ns),
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        None,
        None,
        None,
        None,
        now_ns,
        now_ns / 1_000_000_000,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        None,
        None,
        -1,
        -1,
    None,
    )
}

/// Drive one real poll-descriptor packet using the supplied snapshot validation
/// pair. Most packet fixtures use the canonical 7/9 pair; generation-transition
/// cells use this seam to advance validation together with packet metadata.
pub(super) fn txn_run_descriptor_with_validation(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    validation: ValidationState,
) -> (BatchCounters, DebugPollCounters) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        None,
        None,
        None,
        None,
        123_000_000_000,
        123,
        validation,
        None,
        None,
        -1,
        -1,
    None,
    )
}

/// #12191: drive the production descriptor path with caller-supplied conntrack
/// map fds, so tests can observe the revalidation call-site wiring.
pub(super) fn txn_run_descriptor_with_conntrack_fds(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    validation: ValidationState,
    conntrack_v4_fd: std::os::raw::c_int,
    conntrack_v6_fd: std::os::raw::c_int,
) -> (BatchCounters, DebugPollCounters) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        None,
        None,
        None,
        None,
        123_000_000_000,
        123,
        validation,
        None,
        None,
        conntrack_v4_fd,
        conntrack_v6_fd,
    None,
    )
}

/// Descriptor driver variant that preserves a caller-owned screen runtime
/// across packets, for poll-order and screen-state regression cells.
pub(super) fn txn_run_descriptor_with_screen_state(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    screen: &mut ScreenState,
) -> (BatchCounters, DebugPollCounters) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        None,
        None,
        None,
        None,
        123_000_000_000,
        123,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        Some(screen),
        None,
        -1,
        -1,
    None,
    )
}

/// Descriptor driver variant that keeps a caller-owned screen runtime and
/// captures its emitted dataplane events across repeated packets.
pub(super) fn txn_run_descriptor_with_screen_state_capturing_events(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    screen: &mut ScreenState,
) -> (
    BatchCounters,
    DebugPollCounters,
    crate::event_stream::EventStreamWorkerHandle,
    std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
) {
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
        40,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let (batch, debug) = txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &local_tunnel_deliveries,
        &shared_sessions,
        None,
        None,
        None,
        None,
        None,
        123_000_000_000,
        123,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        Some(screen),
        Some(&event_handle),
        -1,
        -1,
    None,
    );
    (batch, debug, event_handle, event_rx)
}

pub(super) fn txn_run_descriptor_inner_with_slow_path_and_ike(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    desc_len: Option<u32>,
    slow_path: Option<&Arc<crate::slowpath::SlowPathReinjector>>,
    ike_exchanges: &Arc<crate::afxdp::forwarding::IkeExchangeTable>,
) -> (BatchCounters, DebugPollCounters) {
    txn_run_descriptor_inner_with_slow_path_impl(
        binding,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        local_tunnel_deliveries,
        shared_sessions,
        desc_len,
        slow_path,
        Some(ike_exchanges),
        None,
        None,
        123_000_000_000,
        123,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        None,
        None,
        -1,
        -1,
    None,
    )
}

fn txn_run_descriptor_inner_with_slow_path_impl(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    desc_len: Option<u32>,
    slow_path: Option<&Arc<crate::slowpath::SlowPathReinjector>>,
    ike_exchanges: Option<&Arc<crate::afxdp::forwarding::IkeExchangeTable>>,
    shared_nat_sessions_override: Option<&Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>>,
    shared_owner_rg_indexes_override: Option<&SharedSessionOwnerRgIndexes>,
    now_ns: u64,
    now_secs: u64,
    validation: ValidationState,
    screen_state: Option<&mut ScreenState>,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    conntrack_v4_fd: std::os::raw::c_int,
    conntrack_v6_fd: std::os::raw::c_int,
    exceptions_out: Option<&Arc<Mutex<ExceptionEventRing>>>,
) -> (BatchCounters, DebugPollCounters) {
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128;
    let meta_offset = frame_offset - meta_len;
    let meta_bytes = unsafe {
        std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
    };
    unsafe {
        binding
            .umem
            .area()
            .slice_mut_unchecked(meta_offset, meta_len)
            .expect("meta slice")
            .copy_from_slice(meta_bytes);
        binding
            .umem
            .area()
            .slice_mut_unchecked(frame_offset, frame.len())
            .expect("frame slice")
            .copy_from_slice(frame);
    }
    binding.xsk.rx.push_for_test(XdpDesc {
        addr: frame_offset as u64,
        len: desc_len.unwrap_or(frame.len() as u32),
        options: 0,
    });

    let ident = binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(binding));
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
    let default_shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_nat_sessions = shared_nat_sessions_override.unwrap_or(&default_shared_nat_sessions);
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let default_shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    let shared_owner_rg_indexes =
        shared_owner_rg_indexes_override.unwrap_or(&default_shared_owner_rg_indexes);
    let default_ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let ike_exchanges = ike_exchanges.unwrap_or(&default_ike_exchanges);
    let recent_exceptions = exceptions_out
        .cloned()
        .unwrap_or_else(|| Arc::new(Mutex::new(ExceptionEventRing::new())));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands = Vec::new();

    let rg_epochs = std::array::from_fn(|_| AtomicU32::new(0));
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        slow_path,
        event_stream,
        local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut default_screen = ScreenState::new();
    let screen = screen_state.unwrap_or(&mut default_screen);
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area_handle = UmemAreaHandle::from_umem(&binding.umem);
    poll_binding_process_descriptor(
        binding,
        0,
        &area_handle,
        1,
        sessions,
        screen,
        validation,
        now_ns,
        now_secs,
        0,
        0,
        conntrack_v4_fd,
        conntrack_v6_fd,
        &worker_ctx,
        &mut telemetry,
    );
    assert_descriptor_arrived_10646(&batch, &dbg);
    (batch, dbg)
}
/// Reuses poll-descriptor context scaffolding across packet calls so allocation
/// cells can measure the dataplane rather than per-invocation test setup.
pub(super) struct TxnHarness {
    ident: BindingIdentity,
    binding_lookup: WorkerBindingLookup,
    mirror_targets: MirrorTargetMap,
    dynamic_neighbors: Arc<ShardedNeighborMap>,
    shared_sessions: Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: Arc<Mutex<FastMap<crate::session::SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions:
        Arc<Mutex<FastMap<crate::session::SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: SharedSessionOwnerRgIndexes,
    ike_exchanges: crate::afxdp::forwarding::SharedIkeExchangeTable,
    local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    recent_exceptions: Arc<Mutex<ExceptionEventRing>>,
    last_resolution: Arc<Mutex<Option<ResolutionEvent>>>,
    rg_epochs: [AtomicU32; MAX_RG_EPOCHS],
    pptp_control: Arc<crate::session::pptp_control::PptpControlInbox>,
    screen: ScreenState,
}

impl TxnHarness {
    pub(super) fn new(binding: &BindingWorker) -> Self {
        Self {
            ident: binding.identity(),
            binding_lookup: WorkerBindingLookup::from_bindings(std::slice::from_ref(binding)),
            mirror_targets: MirrorTargetMap::default(),
            dynamic_neighbors: Arc::new(ShardedNeighborMap::default()),
            shared_sessions: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            shared_nat_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_owner_rg_indexes: SharedSessionOwnerRgIndexes::default(),
            ike_exchanges: Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new()),
            local_tunnel_deliveries: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            recent_exceptions: Arc::new(Mutex::new(ExceptionEventRing::new())),
            last_resolution: Arc::new(Mutex::new(None)),
            rg_epochs: std::array::from_fn(|_| AtomicU32::new(0)),
            pptp_control: Arc::new(crate::session::pptp_control::PptpControlInbox::default()),
            screen: ScreenState::new(),
        }
    }

    pub(super) fn enable_syn_cookie_for_zone(&mut self, zone: &str, master_key: [u8; 16]) {
        let mut profiles = FxHashMap::default();
        profiles.insert(
            zone.to_string(),
            crate::screen::ScreenProfile {
                syn_flood_threshold: 1,
                syn_cookie: true,
                ..crate::screen::ScreenProfile::default()
            },
        );
        self.screen.update_profiles(profiles);
        self.screen.update_syn_cookie_master_key(Some(master_key));
    }

    pub(super) fn run(
        &mut self,
        binding: &mut BindingWorker,
        sessions: &mut SessionTable,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        frame: &[u8],
        meta: UserspaceDpMeta,
    ) -> ((BatchCounters, DebugPollCounters), u64) {
        let meta_len = std::mem::size_of::<UserspaceDpMeta>();
        let frame_offset = 128;
        let meta_offset = frame_offset - meta_len;
        let meta_bytes = unsafe {
            std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
        };
        unsafe {
            binding
                .umem
                .area()
                .slice_mut_unchecked(meta_offset, meta_len)
                .expect("meta slice")
                .copy_from_slice(meta_bytes);
            binding
                .umem
                .area()
                .slice_mut_unchecked(frame_offset, frame.len())
                .expect("frame slice")
                .copy_from_slice(frame);
        }
        binding.xsk.rx.push_for_test(XdpDesc {
            addr: frame_offset as u64,
            len: frame.len() as u32,
            options: 0,
        });

        let peer_worker_commands = Vec::new();
        let worker_ctx = WorkerContext {
            pptp_control: &self.pptp_control,
            ident: &self.ident,
            binding_lookup: &self.binding_lookup,
            mirror_targets: &self.mirror_targets,
            forwarding,
            ha_state,
            forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
            dynamic_neighbors: &self.dynamic_neighbors,
            neighbor_resolver: None,
            shared_sessions: &self.shared_sessions,
            shared_nat_sessions: &self.shared_nat_sessions,
            shared_forward_wire_sessions: &self.shared_forward_wire_sessions,
            shared_owner_rg_indexes: &self.shared_owner_rg_indexes,
            ike_exchanges: &self.ike_exchanges,
            slow_path: None,
            event_stream: None,
            local_tunnel_deliveries: &self.local_tunnel_deliveries,
            recent_exceptions: &self.recent_exceptions,
            last_resolution: &self.last_resolution,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            rg_epochs: &self.rg_epochs,
            cold_path_sample_mask: 0xff,
        };
        let mut batch = BatchCounters::default();
        let mut dbg = DebugPollCounters::default();
        let mut telemetry = TelemetryContext {
            dbg: &mut dbg,
            counters: &mut batch,
        };
        let area_handle = UmemAreaHandle::from_umem(&binding.umem);
        let mut poll = || {
            poll_binding_process_descriptor(
                binding,
                0,
                &area_handle,
                1,
                sessions,
                &mut self.screen,
                ValidationState {
                    snapshot_installed: true,
                    config_generation: 7,
                    fib_generation: 9,
                    neighbor_generation: 0,
                },
                123_000_000_000,
                123,
                0,
                0,
                -1,
                -1,
                &worker_ctx,
                &mut telemetry,
            );
        };
        let (_, allocations) = crate::test_alloc::count_allocs(|| poll());
        drop(poll);
        assert_descriptor_arrived_10646(&batch, &dbg);
        ((batch, dbg), allocations)
    }
}
/// #17272: setup-once multi-binding live harness for tunnel allocation cells.
///
/// Unlike `txn_run_multi_binding_with_shared_maps`, which rebuilds its
/// `WorkerBindingLookup` and neighbor map on every call, this harness owns
/// that backing state once. It creates only stack worker context for each
/// pass, so the counted window can isolate the production
/// `enqueue_pending_forwards_with_dynamic` sequence. Frame staging and egress
/// capture stay outside the counted closure.
pub(super) struct LiveTunnelAllocHarness {
    binding_lookup: WorkerBindingLookup,
    mirror_targets: MirrorTargetMap,
    dynamic_neighbors: Arc<ShardedNeighborMap>,
    shared_sessions: Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: SharedSessionOwnerRgIndexes,
    ike_exchanges: Arc<crate::afxdp::forwarding::IkeExchangeTable>,
    local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    recent_exceptions: Arc<Mutex<ExceptionEventRing>>,
    last_resolution: Arc<Mutex<Option<ResolutionEvent>>>,
    pptp_control: Arc<crate::session::pptp_control::PptpControlInbox>,
    rg_epochs: [AtomicU32; MAX_RG_EPOCHS],
    screen: ScreenState,
    worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>>,
}

/// Counters and first sibling egress frame from one harness pass.
pub(super) struct LiveTunnelPass {
    pub(super) batch: BatchCounters,
    pub(super) dbg: DebugPollCounters,
    pub(super) egress: Option<Vec<u8>>,
}

impl LiveTunnelAllocHarness {
    pub(super) fn new(bindings: &[BindingWorker]) -> Self {
        Self {
            binding_lookup: WorkerBindingLookup::from_bindings(bindings),
            mirror_targets: MirrorTargetMap::default(),
            dynamic_neighbors: Arc::new(ShardedNeighborMap::default()),
            shared_sessions: std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new()),
            shared_nat_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
            shared_owner_rg_indexes: SharedSessionOwnerRgIndexes::default(),
            ike_exchanges: Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new()),
            local_tunnel_deliveries: Arc::new(ArcSwap::from_pointee(BTreeMap::new())),
            recent_exceptions: Arc::new(Mutex::new(ExceptionEventRing::new())),
            last_resolution: Arc::new(Mutex::new(None)),
            pptp_control: Arc::new(crate::session::pptp_control::PptpControlInbox::default()),
            rg_epochs: std::array::from_fn(|_| AtomicU32::new(0)),
            screen: ScreenState::new(),
            worker_commands_by_id: BTreeMap::new(),
        }
    }

    /// Seed every static neighbor from the forwarding snapshot (the
    /// production static-neighbor source), outside any counted window.
    pub(super) fn seed_static_neighbors(&self, forwarding: &ForwardingState) {
        for ((ifindex, ip), mac) in production_static_neighbors_15958b(forwarding) {
            self.dynamic_neighbors
                .insert((ifindex, ip), NeighborEntry { mac });
        }
    }

    /// Stage one descriptor on the ingress binding (outside the count).
    pub(super) fn stage(
        bindings: &mut [BindingWorker],
        ingress_index: usize,
        frame: &[u8],
        meta: UserspaceDpMeta,
    ) {
        let meta_len = std::mem::size_of::<UserspaceDpMeta>();
        let frame_offset = 128usize;
        let meta_offset = frame_offset - meta_len;
        let meta_bytes = unsafe {
            std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
        };
        let ingress = &mut bindings[ingress_index];
        unsafe {
            ingress
                .umem
                .area()
                .slice_mut_unchecked(meta_offset, meta_len)
                .expect("meta slice")
                .copy_from_slice(meta_bytes);
            ingress
                .umem
                .area()
                .slice_mut_unchecked(frame_offset, frame.len())
                .expect("frame slice")
                .copy_from_slice(frame);
        }
        ingress.xsk.rx.push_for_test(XdpDesc {
            addr: frame_offset as u64,
            len: frame.len() as u32,
            options: 0,
        });
    }
    /// Prepare a Live forward request without an RX poll. This lets tunnel
    /// builder cells isolate the production TX dispatch while still reading
    /// the original packet from ingress UMEM as the real Live arm does.
    pub(super) fn live_request(
        bindings: &mut [BindingWorker],
        ingress_index: usize,
        frame: &[u8],
        meta: UserspaceDpMeta,
        decision: SessionDecision,
        target_ifindex: i32,
        target_binding_index: usize,
    ) -> PendingForwardRequest {
        let frame_offset = 128usize;
        let ingress = &mut bindings[ingress_index];
        unsafe {
            ingress
                .umem
                .area()
                .slice_mut_unchecked(frame_offset, frame.len())
                .expect("live frame slice")
                .copy_from_slice(frame);
        }
        let expected_ports = Some((meta.flow_src_port, meta.flow_dst_port));
        PendingForwardRequest {
            target_ifindex,
            target_binding_index: Some(target_binding_index),
            ingress_queue_id: 0,
            desc: XdpDesc {
                addr: frame_offset as u64,
                len: frame.len() as u32,
                options: 0,
            },
            frame: PendingForwardFrame::Live,
            meta: meta.into(),
            decision,
            apply_nat_on_fabric: false,
            expected_ports,
            flow_key: None,
            nat64_reverse: None,
            overlap_admissions: None,
            cos_queue_id: None,
            dscp_rewrite: None,
            cos_tx_selection_resolved: true,
        }
    }

    fn run_pass(
        &mut self,
        bindings: &mut Vec<BindingWorker>,
        ingress_index: usize,
        sessions: &mut SessionTable,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        measure_enqueue: bool,
        pending_request: Option<PendingForwardRequest>,
    ) -> (LiveTunnelPass, u64) {
        let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();
        let (left, rest) = bindings.split_at_mut(ingress_index);
        let (binding, right) = rest.split_first_mut().expect("ingress binding");
        let ident = binding.identity();
        let worker_ctx = WorkerContext {
            pptp_control: &self.pptp_control,
            ident: &ident,
            binding_lookup: &self.binding_lookup,
            mirror_targets: &self.mirror_targets,
            forwarding,
            ha_state,
            forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
            dynamic_neighbors: &self.dynamic_neighbors,
            neighbor_resolver: None,
            shared_sessions: &self.shared_sessions,
            shared_nat_sessions: &self.shared_nat_sessions,
            shared_forward_wire_sessions: &self.shared_forward_wire_sessions,
            shared_owner_rg_indexes: &self.shared_owner_rg_indexes,
            ike_exchanges: &self.ike_exchanges,
            slow_path: None,
            event_stream: None,
            local_tunnel_deliveries: &self.local_tunnel_deliveries,
            recent_exceptions: &self.recent_exceptions,
            last_resolution: &self.last_resolution,
            peer_worker_commands: &peer_worker_commands,
            worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
            rg_epochs: &self.rg_epochs,
            cold_path_sample_mask: 0xff,
        };
        let mut batch = BatchCounters::default();
        let mut dbg = DebugPollCounters::default();
        let area_handle = UmemAreaHandle::from_umem(&binding.umem);
        let ingress_ident = binding.identity();
        let ingress_live_ptr = &*binding.live as *const BindingLiveState;

        if let Some(request) = pending_request {
            binding.scratch.scratch_forwards.clear();
            binding.scratch.scratch_post_recycles.clear();
            binding.scratch.scratch_forwards.push(request);
        } else {
            // The descriptor poll is real and uncounted. It constructs the
            // queued PendingForwardRequest; only the production enqueue/build/
            // encapsulation call below is measured.
            let mut telemetry = TelemetryContext {
                dbg: &mut dbg,
                counters: &mut batch,
            };
            super::poll_descriptor::poll_binding_process_descriptor_with_injection(
                binding,
                ingress_index,
                left,
                right,
                &area_handle,
                1,
                None,
                sessions,
                &mut self.screen,
                ValidationState {
                    snapshot_installed: true,
                    config_generation: 7,
                    fib_generation: 9,
                    neighbor_generation: 0,
                },
                123_000_000_000,
                123,
                0,
                0,
                -1,
                -1,
                &worker_ctx,
                &mut telemetry,
            );
            assert_descriptor_arrived_10646(&batch, &dbg);
        }
        let mut pending_forwards = core::mem::take(&mut binding.scratch.scratch_forwards);
        let mut post_recycles = core::mem::take(&mut binding.scratch.scratch_post_recycles);
        assert_eq!(
            pending_forwards.len(),
            1,
            "one live forward request must be queued"
        );
        assert_ne!(
            pending_forwards[0].decision.resolution.tunnel_endpoint_id,
            0,
            "the pending forward must carry a live tunnel decision"
        );
        let mut enqueue_dbg = DebugPollCounters::default();
        let mut enqueue_counters = BatchCounters::default();
        let allocations = {
            let mut enqueue = || {
                super::tx::dispatch::enqueue_pending_forwards_with_dynamic(
                    left,
                    ingress_index,
                    binding,
                    right,
                    &self.binding_lookup,
                    &self.mirror_targets,
                    &mut pending_forwards,
                    &mut post_recycles,
                    123_000_000_000,
                    forwarding,
                    None,
                    &ingress_ident,
                    unsafe { &*ingress_live_ptr },
                    None,
                    &self.local_tunnel_deliveries,
                    &self.recent_exceptions,
                    &mut enqueue_dbg,
                    &mut enqueue_counters,
                    0,
                    &self.worker_commands_by_id,
                    Some(&self.dynamic_neighbors),
                    None,
                );
            };
            if measure_enqueue {
                let (_, allocations) = crate::test_alloc::count_allocs(enqueue);
                allocations
            } else {
                enqueue();
                0
            }
        };
        binding.scratch.scratch_forwards = pending_forwards;
        binding.scratch.scratch_post_recycles = post_recycles;

        batch.touched |= enqueue_counters.touched;
        if enqueue_counters.forward_build_failures != 0 {
            batch.cold().forward_build_failures += enqueue_counters.forward_build_failures;
        }
        if enqueue_counters.no_egress_binding_drops != 0 {
            batch.cold().no_egress_binding_drops += enqueue_counters.no_egress_binding_drops;
        }
        dbg.build_fail += enqueue_dbg.build_fail;
        dbg.no_egress_binding += enqueue_dbg.no_egress_binding;
        dbg.enqueue_ok += enqueue_dbg.enqueue_ok;
        dbg.enqueue_inplace += enqueue_dbg.enqueue_inplace;
        dbg.enqueue_direct += enqueue_dbg.enqueue_direct;
        dbg.enqueue_copy += enqueue_dbg.enqueue_copy;
        dbg.tx_bytes_total += enqueue_dbg.tx_bytes_total;
        dbg.tx_max_frame = dbg.tx_max_frame.max(enqueue_dbg.tx_max_frame);
        // Capture the emitted frame before drain consumes the TX queue.
        let mut egress: Option<Vec<u8>> = None;
        for sibling in left.iter().chain(right.iter()) {
            if let Some(req) = sibling.tx_pipeline.pending_tx_prepared.front() {
                egress = sibling
                    .umem
                    .area()
                    .slice(req.offset as usize, req.len as usize)
                    .map(|bytes| bytes.to_vec());
                break;
            }
            if let Some(req) = sibling.tx_pipeline.pending_tx_local.front() {
                egress = Some(req.bytes.clone());
                break;
            }
        }

        // Drain so the next staged pass starts from empty TX queues.
        let mut shared_recycles: Vec<(u32, u64)> = Vec::new();
        super::tx::drain::drain_pending_tx(
            binding,
            123_000_000_000,
            &mut shared_recycles,
            forwarding,
            0,
            &self.worker_commands_by_id,
        );
        for sibling in left.iter_mut().chain(right.iter_mut()) {
            super::tx::drain::drain_pending_tx(
                sibling,
                123_000_000_000,
                &mut shared_recycles,
                forwarding,
                0,
                &self.worker_commands_by_id,
            );
        }
        (
            LiveTunnelPass {
                batch,
                dbg,
                egress,
            },
            allocations,
        )
    }

    /// Uncounted warm pass: a descriptor is polled into scratch, then its
    /// queued forward traverses the production enqueue/build/encap path.
    pub(super) fn warm_poll_and_enqueue(
        &mut self,
        bindings: &mut Vec<BindingWorker>,
        ingress_index: usize,
        sessions: &mut SessionTable,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
    ) -> LiveTunnelPass {
        self.run_pass(bindings, ingress_index, sessions, forwarding, ha_state, false, None)
            .0
    }

    /// Counted enqueue: a real descriptor poll creates the pending forward
    /// outside the window; only `enqueue_pending_forwards_with_dynamic` is counted.
    pub(super) fn measure_live_enqueue_after_poll(
        &mut self,
        bindings: &mut Vec<BindingWorker>,
        ingress_index: usize,
        sessions: &mut SessionTable,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
    ) -> (LiveTunnelPass, u64) {
        self.run_pass(bindings, ingress_index, sessions, forwarding, ha_state, true, None)
    }
    /// Uncounted warm pass using a prepared Live request and real ingress UMEM.
    pub(super) fn warm_live_request_and_enqueue(
        &mut self,
        bindings: &mut Vec<BindingWorker>,
        ingress_index: usize,
        sessions: &mut SessionTable,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        request: PendingForwardRequest,
    ) -> LiveTunnelPass {
        self.run_pass(
            bindings,
            ingress_index,
            sessions,
            forwarding,
            ha_state,
            false,
            Some(request),
        )
        .0
    }

    /// Count only production enqueue/build/encapsulation on a prepared Live request.
    pub(super) fn measure_live_request_enqueue(
        &mut self,
        bindings: &mut Vec<BindingWorker>,
        ingress_index: usize,
        sessions: &mut SessionTable,
        forwarding: &ForwardingState,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        request: PendingForwardRequest,
    ) -> (LiveTunnelPass, u64) {
        self.run_pass(
            bindings,
            ingress_index,
            sessions,
            forwarding,
            ha_state,
            true,
            Some(request),
        )
    }
}



/// `txn_run_descriptor` with an event stream wired so a cold-path emit (deny /
/// filter-log / host-inbound deny) can be observed on the returned receiver.
/// Returns the batch + debug counters AND the event handle/receiver.
pub(super) fn txn_run_descriptor_capturing_events(
    binding: &mut BindingWorker,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (
    BatchCounters,
    DebugPollCounters,
    crate::event_stream::EventStreamWorkerHandle,
    std::sync::mpsc::Receiver<crate::event_stream::codec::EventFrame>,
) {
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128;
    let meta_offset = frame_offset - meta_len;
    let meta_bytes = unsafe {
        std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
    };
    unsafe {
        binding
            .umem
            .area()
            .slice_mut_unchecked(meta_offset, meta_len)
            .expect("meta slice")
            .copy_from_slice(meta_bytes);
        binding
            .umem
            .area()
            .slice_mut_unchecked(frame_offset, frame.len())
            .expect("frame slice")
            .copy_from_slice(frame);
    }
    binding.xsk.rx.push_for_test(XdpDesc {
        addr: frame_offset as u64,
        len: frame.len() as u32,
        options: 0,
    });

    let ident = binding.identity();
    let binding_lookup = WorkerBindingLookup::from_bindings(std::slice::from_ref(binding));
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
    let (event_handle, event_rx) = crate::event_stream::test_worker_handle(
        8,
        crate::event_stream::DataplaneEventRateLimitConfig {
            events_per_second: 0,
            burst: 0,
            session_close_events_per_second: 0,
            session_close_burst: 0,
            session_create_events_per_second: 0,
            session_create_burst: 0,
        },
    );
    let __pptp_control_7699 =
        std::sync::Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let now_ns = crate::afxdp::neighbor::monotonic_nanos();
    let restamped_ha_state = restamped_ha_state(ha_state, now_ns);
    let worker_ctx = WorkerContext {
        pptp_control: &__pptp_control_7699,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state: &restamped_ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes: &shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        slow_path: None,
        event_stream: Some(&event_handle),
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs: &rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut screen = ScreenState::new();
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area_handle = UmemAreaHandle::from_umem(&binding.umem);
    poll_binding_process_descriptor(
        binding,
        0,
        &area_handle,
        1,
        sessions,
        &mut screen,
        ValidationState {
            snapshot_installed: true,
            config_generation: 7,
            fib_generation: 9,
            neighbor_generation: 0,
        },
        now_ns,
        now_ns / 1_000_000_000,
        0,
        0,
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
    );
    assert_descriptor_arrived_10646(&batch, &dbg);
    (batch, dbg, event_handle, event_rx)
}

pub(super) fn txn_flow_cache_entries(binding: &BindingWorker) -> usize {
    binding.flow.flow_cache.entries.iter().flatten().count()
}

pub(super) fn build_txn_tcp_syn_frame_v6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    dst_mac: [u8; 6],
) -> Vec<u8> {
    build_txn_tcp_frame_v6(src, dst, src_port, dst_port, TCP_FLAG_SYN, dst_mac)
}

/// #9382: `build_txn_tcp_syn_frame_v6` with the TCP FLAGS as a parameter, for a
/// multi-phase pin that needs a second, ESTABLISHED packet of the same v6 flow.
///
/// A parameter rather than patching the flags byte in the caller: the TCP
/// checksum covers that byte, so an in-place edit leaves a frame whose checksum
/// contradicts its flags — which is not a shape any real arrival has, and the
/// next reader cannot tell whether a failure came from the flags or the
/// checksum.
pub(super) fn build_txn_tcp_frame_v6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    tcp_flags: u8,
    dst_mac: [u8; 6],
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        dst_mac,
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        0,
        0x86dd,
    );
    // IPv6 header: version 6, payload len 20 (TCP), next header TCP, hop 64.
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00, 0x00, 0x14, PROTO_TCP, 64]);
    frame.extend_from_slice(&src.octets());
    frame.extend_from_slice(&dst.octets());
    let tcp_start = frame.len();
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&1u32.to_be_bytes());
    frame.extend_from_slice(&0u32.to_be_bytes());
    frame.extend_from_slice(&[0x50, tcp_flags, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00]);
    let csum = checksum16_ipv6(src, dst, PROTO_TCP, &frame[tcp_start..]);
    frame[tcp_start + 16] = (csum >> 8) as u8;
    frame[tcp_start + 17] = csum as u8;
    frame
}

pub(super) fn tunnel_gate_test_fixture() -> (
    BindingIdentity,
    BindingLiveState,
    Arc<Mutex<ExceptionEventRing>>,
    UserspaceDpMeta,
    Vec<u8>,
) {
    let frame = build_icmp_echo_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(1, 1, 1, 1),
        64,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let binding = BindingIdentity {
        slot: 7,
        queue_id: 0,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-2"),
        ifindex: 6,
    };
    let live = BindingLiveState::new();
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let meta = UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        l3_offset: 14,
        l4_offset: 34,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_ICMP,
        ..UserspaceDpMeta::default()
    };
    (binding, live, recent_exceptions, meta, frame)
}

pub(super) fn tunnel_marked_decision(disposition: ForwardingDisposition) -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition,
            local_ifindex: 0,
            egress_ifindex: 6,
            tx_ifindex: 0,
            tunnel_endpoint_id: 824,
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

/// #1885 fixture: WAN underlay (reth0.80, VLAN 80) + a gre endpoint
/// whose local outer address is 172.16.80.8 and whose gr- interface
/// (ifindex 77) carries the inner address 10.255.0.1/30, so an inner
/// packet to 10.255.0.1 resolves LocalDelivery with
/// `local_ifindex == 77` — the `local_tunnel_deliveries` key.
/// Default-permit so host-inbound resolution, not policy, decides.
pub(super) fn gre_to_self_snapshot() -> ConfigSnapshot {
    let mut snapshot = nat_snapshot();
    snapshot.default_policy = "permit".to_string();
    snapshot.policies.clear();
    snapshot.source_nat_rules.clear();
    // The outer GRE descriptor arrives on this physical parent (ifindex 11);
    // its configured MAC is required by the ingress gate before tunnel delivery.
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "ge-0/0/0".to_string(),
        zone: "wan".to_string(),
        linux_name: "ge-0-0-0".to_string(),
        ifindex: 11,
        hardware_addr: "02:bf:72:00:80:08".to_string(),
        ..Default::default()
    });
    snapshot.interfaces.push(InterfaceSnapshot {
        name: "gr-0/0/0.0".to_string(),
        zone: "wan".to_string(),
        linux_name: "gr-0-0-0".to_string(),
        ifindex: 77,
        tunnel: true,
        addresses: vec![InterfaceAddressSnapshot {
            family: "inet".to_string(),
            address: "10.255.0.1/30".to_string(),
            scope: 0,
        ..Default::default()
    }],
        ..Default::default()
    });
    snapshot.tunnel_endpoints = vec![crate::protocol::snapshot::TunnelEndpointSnapshot {
        id: 824,
        interface: "gr-0/0/0.0".to_string(),
        linux_name: "gr-0-0-0".to_string(),
        ifindex: 77,
        zone: "wan".to_string(),
        mode: "gre".to_string(),
        outer_family: "inet".to_string(),
        source: "172.16.80.8".to_string(),
        destination: "203.0.113.9".to_string(),
        transport_table: "inet.0".to_string(),
        ttl: 64,
        ..Default::default()
    }];
    snapshot
}

/// GRE-to-self fixture with its untagged underlay explicitly classified as
/// native VLAN 80. The base NAT fixture has a VLAN-80 child on ifindex 11;
/// without this native-VLAN selection, VID-0 frames are correctly rejected
/// before GRE decapsulation as unknown ingress.
pub(super) fn gre_to_self_native_untagged_snapshot() -> ConfigSnapshot {
    let mut snapshot = gre_to_self_snapshot();
    let parent = snapshot
        .interfaces
        .iter_mut()
        .find(|iface| iface.ifindex == 11 && iface.parent_ifindex == 0)
        .expect("GRE fixture has the base underlay row");
    parent.native_vlan_id = 80;
    snapshot
}

/// Inner ICMP echo request 10.255.0.2 -> 10.255.0.1 (the gr-local
/// inner address): 20-byte IPv4 header + 8-byte ICMP + 8 payload.
pub(super) fn build_gre_inner_icmp_packet_v4() -> Vec<u8> {
    let mut packet = Vec::new();
    packet.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x24, 0x00, 0x01, 0x00, 0x00, 64, PROTO_ICMP, 0x00, 0x00, 10, 255, 0, 2,
        10, 255, 0, 1,
    ]);
    let ip_sum = checksum16(&packet[0..20]);
    packet[10] = (ip_sum >> 8) as u8;
    packet[11] = ip_sum as u8;
    let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
    icmp.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33]);
    let icmp_sum = checksum16(&icmp);
    icmp[2] = (icmp_sum >> 8) as u8;
    icmp[3] = icmp_sum as u8;
    packet.extend_from_slice(&icmp);
    packet
}

/// GRE-to-self OUTER frame: peer 203.0.113.9 -> local 172.16.80.8,
/// proto 47, flagless GRE (proto 0x0800) wrapping `inner`. `vlan_id`
/// 0 = untagged underlay (L3 at 14); nonzero = 802.1Q-tagged underlay
/// (L3 at 18) — the live reth0.80 shape from #1885.
pub(super) fn build_gre_to_self_outer_frame_v4(vlan_id: u16, inner: &[u8]) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08],
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        vlan_id,
        0x0800,
    );
    let l3 = frame.len();
    let total = (20 + 4 + inner.len()) as u16;
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&[
        0x00, 0x01, 0x00, 0x00, 64, PROTO_GRE, 0x00, 0x00, 203, 0, 113, 9, 172, 16, 80, 8,
    ]);
    let ip_sum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10] = (ip_sum >> 8) as u8;
    frame[l3 + 11] = ip_sum as u8;
    frame.extend_from_slice(&[0x00, 0x00, 0x08, 0x00]); // flagless GRE, proto IPv4
    frame.extend_from_slice(inner);
    frame
}

/// Shim-contract meta for the GRE OUTER frame (`parse_l2` in
/// userspace-xdp is VLAN-aware: tagged L3 at 18, untagged at 14).
pub(super) fn gre_to_self_outer_meta(vlan_id: u16, frame_len: usize) -> UserspaceDpMeta {
    let l3: u16 = if vlan_id > 0 { 18 } else { 14 };
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 11,
        ingress_vlan_id: vlan_id,
        ingress_vlan_present: u8::from(vlan_id > 0),
        l3_offset: l3,
        l4_offset: l3 + 20,
        payload_offset: l3 + 24,
        pkt_len: frame_len as u16,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_GRE,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

/// #1885 driver: run one GRE-to-self outer frame end-to-end through
/// `poll_binding_process_descriptor` with a registered gr- delivery
/// channel and assert the TUN-bound payload is the decapped INNER
/// packet, byte-identical, delivered EXACTLY once.
pub(super) fn assert_gre_to_self_delivers_inner_exactly_once(vlan_id: u16) {
    let snapshot = if vlan_id == 0 {
        gre_to_self_native_untagged_snapshot()
    } else {
        gre_to_self_snapshot()
    };
    let forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 11, 0);
    binding.interface = Arc::<str>::from("ge-0-0-0");
    let mut sessions = SessionTable::new();

    let inner = build_gre_inner_icmp_packet_v4();
    let frame = build_gre_to_self_outer_frame_v4(vlan_id, &inner);
    let meta = gre_to_self_outer_meta(vlan_id, frame.len());

    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));

    txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
    );

    let delivered = rx
        .try_recv()
        .expect("GRE-to-self inner packet must reach the gr- delivery channel");
    assert_eq!(
        delivered[0] >> 4,
        4,
        "TUN-bound payload must start with the IP version nibble \
         (IFF_NO_PI contract — the #1885 EINVAL observable), got {:02x?}",
        &delivered[..delivered.len().min(8)]
    );
    assert_eq!(
        delivered, inner,
        "delivery must be the decapped INNER packet byte-identical — \
         not an outer-frame slice (mis-paired frame/meta, #1885)"
    );
    assert!(
        rx.try_recv().is_err(),
        "exactly ONE delivery per packet — the LocalDelivery arm must \
         not enqueue in addition to the leg's trailing chokepoint"
    );
}

/// #3019: gre_to_self_snapshot (default-permit, lan ingress, 10.255.0.1 local)
/// optionally extended with a `from-zone lan to-zone junos-host` policy.
pub(super) fn junos_host_local_delivery_snapshot(action: Option<&str>) -> ConfigSnapshot {
    let mut snapshot = gre_to_self_snapshot();
    if let Some(act) = action {
        snapshot.policies.push(PolicyRuleSnapshot {
            name: "host-policy".to_string(),
            from_zone: "lan".to_string(),
            to_zone: "junos-host".to_string(),
            source_addresses: vec!["any".to_string()],
            destination_addresses: vec!["any".to_string()],
            applications: vec!["any".to_string()],
            application_terms: Vec::new(),
            action: act.to_string(),
            ..Default::default()
        });
    }
    snapshot
}

/// #3019: gre_to_self_snapshot extended with a `from-zone lan to-zone
/// junos-host then permit` policy carrying an explicit `then log` selection and
/// a non-zero admitting `policy_id` — the #3706 fixture. `log_init`/`log_close`
/// drive the policy's Junos `then log session-init`/`session-close` selection.
pub(super) fn junos_host_local_delivery_permit_snapshot(
    log_init: bool,
    log_close: bool,
    policy_id: u32,
) -> ConfigSnapshot {
    junos_host_local_delivery_permit_snapshot_with_timeout(log_init, log_close, policy_id, None)
}

/// #12863: same permit fixture, but its application term (TCP/179, the port
/// `run_junos_host_permit_local_delivery` drives) carries a per-application
/// `inactivity_timeout` of `timeout_secs` seconds (`None` keeps the
/// use-global default, byte-identical to the pre-#12863 fixture).
pub(super) fn junos_host_local_delivery_permit_snapshot_with_timeout(
    log_init: bool,
    log_close: bool,
    policy_id: u32,
    timeout_secs: Option<u32>,
) -> ConfigSnapshot {
    let mut snapshot = gre_to_self_snapshot();
    snapshot.policies.push(PolicyRuleSnapshot {
        name: "host-permit-log".to_string(),
        from_zone: "lan".to_string(),
        to_zone: "junos-host".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec!["any".to_string()],
        applications: vec!["host-bgp-179".to_string()],
        application_terms: vec![crate::PolicyApplicationSnapshot {
            name: "host-bgp-179".to_string(),
            protocol: "tcp".to_string(),
            source_port: String::new(),
            destination_port: "179".to_string(),
            icmp_type: None,
            icmp_code: None,
            inactivity_timeout: timeout_secs,
        }],
        action: "permit".to_string(),
        log_session_init: log_init,
        log_session_close: log_close,
        policy_id,
        ..Default::default()
    });
    snapshot
}

/// #3706 helper: run the session-MISS LocalDelivery descriptor for a host-bound
/// TCP/179 SYN under `snapshot` and return the metadata of the single installed
/// host-local session (log flags, admitting policy id, hit-counter handle),
/// asserting exactly one session was cached and it was not policy-denied.
pub(super) fn run_junos_host_permit_local_delivery(
    snapshot: &ConfigSnapshot,
) -> (bool, bool, u32, u32, Option<u64>) {
    let forwarding = build_forwarding_state(snapshot);
    let ha_state = txn_ha_state();
    let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
    binding.interface = Arc::<str>::from("reth1.0");
    let mut sessions = SessionTable::new();

    let frame = build_txn_tcp_syn_frame_v4(
        Ipv4Addr::new(10, 0, 61, 102),
        Ipv4Addr::new(10, 255, 0, 1),
        12345,
        179,
        TCP_FLAG_SYN,
        crate::afxdp::tests_support::TEST_LAN_MAC,
    );
    let meta = txn_meta_v4(24, TCP_FLAG_SYN, frame.len() as u16);

    let (tx, rx) = mpsc::sync_channel(8);
    let wake = Arc::new(TunnelWake::new().expect("eventfd"));
    let mut deliveries = BTreeMap::new();
    deliveries.insert(77, LocalTunnelDelivery { tx, wake });
    let local_tunnel_deliveries = Arc::new(ArcSwap::from_pointee(deliveries));

    let (_batch, dbg) = txn_run_descriptor_with_deliveries(
        &mut binding,
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &local_tunnel_deliveries,
    );
    let _ = rx;

    assert_eq!(dbg.local, 1, "packet must take the LocalDelivery arm");
    assert_eq!(
        dbg.policy_deny, 0,
        "a to-zone junos-host permit must NOT policy-deny the host-bound flow"
    );
    assert_eq!(
        sessions.len(),
        1,
        "a permitted host-bound flow must cache exactly one host-local session"
    );
    let mut seen = None;
    sessions.iter_with_origin(|_key, _decision, md, _origin| {
        seen = Some((
            md.log_session_init,
            md.log_session_close,
            md.policy_id,
            md.policy_counter_idx,
            md.inactivity_timeout_ns,
        ));
    });
    seen.expect("a host-local session must be installed for a permitted flow")
}

/// #2782: GRE-to-self OUTER frame whose GRE header carries the optional
/// fields selected by `flags` (any of `GRE_FLAG_CHECKSUM` / `GRE_FLAG_KEY`
/// / `GRE_FLAG_SEQUENCE`), wrapping `inner`. When the Checksum-Present (C)
/// bit is set the 4-byte Checksum+Reserved1 field is emitted FIRST (RFC
/// 2890 fixed order: Checksum, Key, Sequence) and the 16-bit checksum is
/// computed over the whole GRE header + payload (IP one's-complement,
/// checksum field zeroed during the sum) so a conformant peer's frame is
/// reproduced. `corrupt_checksum` flips one payload byte AFTER the
/// checksum is written, so the C-bit frame fails verification — used to
/// drive the invalid-checksum drop counter. The outer IPv4 Total Length
/// is set to exactly cover the GRE header + inner (no trailing pad), so
/// the decap-side checksum region is bounded correctly.
pub(super) fn build_gre_checksum_present_outer_frame_v4(
    vlan_id: u16,
    flags: u16,
    key: u32,
    seq: u32,
    inner: &[u8],
    corrupt_checksum: bool,
) -> Vec<u8> {
    let checksum_present = (flags & 0x8000) != 0;
    let key_present = (flags & 0x2000) != 0;
    let sequence_present = (flags & 0x1000) != 0;

    // Build the GRE header + payload separately so we can compute the
    // checksum over exactly that region.
    let mut gre = Vec::new();
    gre.extend_from_slice(&flags.to_be_bytes());
    gre.extend_from_slice(&0x0800u16.to_be_bytes()); // inner proto IPv4
    let checksum_field_at = if checksum_present {
        let at = gre.len();
        gre.extend_from_slice(&[0x00, 0x00]); // Checksum (filled below)
        gre.extend_from_slice(&[0x00, 0x00]); // Reserved1
        Some(at)
    } else {
        None
    };
    if key_present {
        gre.extend_from_slice(&key.to_be_bytes());
    }
    if sequence_present {
        gre.extend_from_slice(&seq.to_be_bytes());
    }
    gre.extend_from_slice(inner);
    if let Some(at) = checksum_field_at {
        let sum = checksum16(&gre);
        gre[at] = (sum >> 8) as u8;
        gre[at + 1] = sum as u8;
    }
    if corrupt_checksum {
        // Flip a payload byte after the checksum is sealed so the C-bit
        // verification fails (but a flagless decap would still parse it).
        let last = gre.len() - 1;
        gre[last] ^= 0xff;
    }

    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08],
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        vlan_id,
        0x0800,
    );
    let l3 = frame.len();
    let total = (20 + gre.len()) as u16;
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&[
        0x00, 0x01, 0x00, 0x00, 64, PROTO_GRE, 0x00, 0x00, 203, 0, 113, 9, 172, 16, 80, 8,
    ]);
    let ip_sum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10] = (ip_sum >> 8) as u8;
    frame[l3 + 11] = ip_sum as u8;
    frame.extend_from_slice(&gre);
    frame
}

/// Build a flagless-GRE OUTER frame (peer 203.0.113.9 -> local
/// 172.16.80.8, the `gre_to_self_snapshot` tunnel tuple) carrying an
/// arbitrary `inner` packet under the GRE inner proto `gre_inner_proto`
/// (0x0800 = IPv4 inner, 0x86dd = IPv6 inner). The outer IP total length
/// is taken from the actual byte counts so a deliberately short inner
/// still produces a well-formed OUTER — the truncation is purely in the
/// inner, which is what the #2376 guard inspects. Untagged underlay
/// (L3 at 14).
pub(super) fn build_gre_to_self_outer_frame_with_inner(
    gre_inner_proto: u16,
    inner: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08],
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        0,
        0x0800,
    );
    let l3 = frame.len();
    let total = (20 + 4 + inner.len()) as u16;
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&total.to_be_bytes());
    frame.extend_from_slice(&[
        0x00, 0x01, 0x00, 0x00, 64, PROTO_GRE, 0x00, 0x00, 203, 0, 113, 9, 172, 16, 80, 8,
    ]);
    let ip_sum = checksum16(&frame[l3..l3 + 20]);
    frame[l3 + 10] = (ip_sum >> 8) as u8;
    frame[l3 + 11] = ip_sum as u8;
    // Flagless GRE header: flags/version = 0, protocol = gre_inner_proto.
    frame.extend_from_slice(&[0x00, 0x00]);
    frame.extend_from_slice(&gre_inner_proto.to_be_bytes());
    frame.extend_from_slice(inner);
    frame
}

/// IPv4 inner with `protocol` and `total_len` set to `ihl + l4_bytes`
/// (ihl = 20). `l4_bytes` is how many bytes of L4 follow the IP header in
/// the IP-declared length; the physical packet is padded to the declared
/// length so `packet_trimmed_len` returns `total_len` (the truncation
/// being tested is "declared length too short for the L4 header", not a
/// short physical buffer).
pub(super) fn build_gre_inner_v4(protocol: u8, l4_bytes: usize) -> Vec<u8> {
    let total = 20 + l4_bytes;
    let mut packet = vec![
        0x45,
        0x00,
        (total >> 8) as u8,
        total as u8,
        0x00,
        0x01,
        0x00,
        0x00,
        64,
        protocol,
        0x00,
        0x00,
        10,
        255,
        0,
        2,
        10,
        255,
        0,
        1,
    ];
    let ip_sum = checksum16(&packet[0..20]);
    packet[10] = (ip_sum >> 8) as u8;
    packet[11] = ip_sum as u8;
    packet.extend(std::iter::repeat(0u8).take(l4_bytes));
    packet
}

/// IPv6 inner with the given next-header `protocol`, `payload_len`
/// L4 bytes after the 40-byte fixed header. Physical buffer padded to the
/// declared length so the truncation is in the IP-declared length, not
/// the buffer.
pub(super) fn build_gre_inner_v6(protocol: u8, payload_len: usize) -> Vec<u8> {
    let mut packet = vec![0x60, 0x00, 0x00, 0x00];
    packet.extend_from_slice(&(payload_len as u16).to_be_bytes());
    packet.push(protocol);
    packet.push(64); // hop limit
    // src 2001:db8::2, dst 2001:db8::1
    packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    packet.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    packet.extend(std::iter::repeat(0u8).take(payload_len));
    packet
}

/// #1902 fixture: inner TCP SYN L3 packet (no Ethernet header — it is
/// the flagless-GRE proto-0x0800 payload) 10.255.0.2 -> `dst`. With
/// `dst` on the reth1.0 connected subnet the decap-INBOUND forward
/// decision egresses a PLAIN interface (`tunnel_endpoint_id == 0`) —
/// not LocalDelivery, not a tunnel-marked encap — so a cold neighbor
/// reaches the MissingNeighbor pending_neigh admission site.
pub(super) fn build_gre_inner_tcp_syn_packet_v4(dst: Ipv4Addr) -> Vec<u8> {
    let mut packet = Vec::new();
    let d = dst.octets();
    packet.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 64, PROTO_TCP, 0x00, 0x00, 10, 255, 0, 2,
        d[0], d[1], d[2], d[3],
    ]);
    let ip_sum = checksum16(&packet[0..20]);
    packet[10] = (ip_sum >> 8) as u8;
    packet[11] = ip_sum as u8;
    packet.extend_from_slice(&12345u16.to_be_bytes());
    packet.extend_from_slice(&443u16.to_be_bytes());
    packet.extend_from_slice(&1u32.to_be_bytes());
    packet.extend_from_slice(&0u32.to_be_bytes());
    packet.extend_from_slice(&[0x50, TCP_FLAG_SYN, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00]);
    packet
}

/// #1902/#11326 regression driver: one GRE-to-self outer frame whose inner
/// packet selects MissingNeighbor, driven through `poll_binding_process_descriptor`.
/// It verifies the mismatched decapped frame is not buffered for retry and the
/// original packet is not copied through q0 TUN without its ingress identity.
/// The test inserts a synthetic neighbor, then confirms retry sees nothing
/// held: recovery after this first-packet drop requires neighbor resolution and
/// a retransmitted packet.
pub(super) fn assert_decapped_missing_neighbor_never_buffered_or_retried(vlan_id: u16) {
    let mut snapshot = gre_to_self_snapshot();
    if vlan_id == 0 {
        // Model untagged ingress as the configured native VLAN on this trunk.
        snapshot
            .interfaces
            .iter_mut()
            .find(|iface| iface.ifindex == 11)
            .expect("GRE underlay parent")
            .native_vlan_id = 80;
    }
    let mut forwarding = build_forwarding_state(&snapshot);
    let ha_state = txn_ha_state();
    // bindings[0] = WAN parent ingress (ifindex 11); bindings[1] = the
    // inner-egress LAN binding (ifindex 24) so a defective retry TX has
    // a real target binding and would land in its pending_tx_prepared.
    let mut bindings = vec![
        BindingWorker::new_for_mirror_test(0, 0, 11, 0),
        BindingWorker::new_for_mirror_test(1, 0, 24, 0),
    ];
    bindings[0].interface = Arc::<str>::from("ge-0-0-0");
    bindings[1].interface = Arc::<str>::from("ge-0-0-1");
    let mut sessions = SessionTable::new();

    let inner_dst = Ipv4Addr::new(10, 0, 61, 50);
    let inner = build_gre_inner_tcp_syn_packet_v4(inner_dst);
    let frame = build_gre_to_self_outer_frame_v4(vlan_id, &inner);
    let meta = gre_to_self_outer_meta(vlan_id, frame.len());
    assert!(crate::afxdp::forwarding::ingress_destination_mac_accepted(
        &forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        &frame,
    ));
    let reinjector = Arc::new(crate::slowpath::SlowPathReinjector::new_without_worker(
        1500,
    ));

    let (_batch, dbg) = txn_run_descriptor_with_reinjector(
        &mut bindings[0],
        &mut sessions,
        &forwarding,
        &ha_state,
        &frame,
        meta,
        &reinjector,
    );
    assert_eq!(
        dbg.missing_neigh, 1,
        "inner dst neighbor is cold -> the packet must take the MissingNeighbor arm"
    );
    assert!(
        bindings[0].pending_neigh.is_empty(),
        "#1902: a GRE-decapped packet must NEVER be admitted to pending_neigh — \
         desc references the un-decapped OUTER frame while meta/decision \
         describe the synthetic INNER frame"
    );
    assert_eq!(
        bindings[0]
            .live
            .pending_neigh_decap_drops
            .load(Ordering::Relaxed),
        1,
        "the decap-refusal gate must count the refused candidate"
    );
    assert!(
        bindings[0].scratch.scratch_recycle.contains(&128),
        "the refused frame must be recycled now, not pinned in pending_neigh"
    );
    assert_eq!(
        bindings[0].live.slow_path_packets.load(Ordering::Relaxed),
        0
    );
    assert_eq!(bindings[0].live.slow_path_drops.load(Ordering::Relaxed), 1);
    assert!(
        reinjector.test_enqueued_delegated().is_empty(),
        "#11326: the default-table GRE-decap MissingNeighbor must not enqueue \
         an adjudicated q0 TUN copy"
    );

    // Resolve the inner next-hop and run the retry sweep: nothing may be
    // TXed from the (empty) buffer. Pre-#1902 this swept the mis-paired
    // entry into bindings[1].tx_pipeline.pending_tx_prepared.
    forwarding.neighbors.insert(
        (24, IpAddr::V4(inner_dst)),
        NeighborEntry {
            mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        },
    );
    let lookup = WorkerBindingLookup::from_bindings(&bindings);
    let mirror_targets = MirrorTargetMap::default();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    let mut shared_recycles = Vec::new();
    let area = bindings[0].umem.area() as *const MmapArea;
    let (left, rest) = bindings.split_at_mut(0);
    let (binding, right) = rest.split_first_mut().expect("ingress binding");
    let recent_exceptions = std::sync::Arc::new(std::sync::Mutex::new(
        crate::afxdp::ExceptionEventRing::new(),
    ));
    let mut debug_counters = crate::afxdp::DebugPollCounters::default();
    retry_pending_neigh(
        binding,
        left,
        0,
        right,
        &lookup,
        &mirror_targets,
        &forwarding,
        &dynamic_neighbors,
        None,
        123_000_000_100,
        // SAFETY: `area` was cast from `&MmapArea` borrowed out of
        // bindings[0].umem just above; the allocation lives past this
        // call, the split borrows cover disjoint binding state (not the
        // umem area), and the test is single-threaded.
        unsafe { &*area },
        &mut shared_recycles,
        None,
        &mut BatchCounters::default(),
        &recent_exceptions,
        &mut debug_counters,
    );
    for (i, b) in bindings.iter().enumerate() {
        assert!(
            b.tx_pipeline.pending_tx_prepared.is_empty(),
            "binding {i}: no retried TX may exist for a decapped packet — \
             pre-#1902 the untagged variant held the OUTER GRE frame \
             (proto 47, outer dst = the firewall itself) truncated to the \
             inner length and MAC-rewritten toward the inner next-hop"
        );
    }
}

pub(super) fn dnat_snat_decision() -> NatDecision {
    NatDecision {
        rewrite_src: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 8))),
        rewrite_src_port: Some(54321),
        ..NatDecision::default()
    }
}

pub(super) fn dnat_v4_key() -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 61, 100)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200)),
        src_port: 12345,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

pub(super) fn dnat_v6_key() -> SessionKey {
    SessionKey {
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        src_ip: IpAddr::V6("2001:559:8585:61::100".parse::<Ipv6Addr>().unwrap()),
        dst_ip: IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()),
        src_port: 12345,
        dst_port: 443,
        discriminator: Default::default(),
        routing_domain: 0,
    }
}

pub(super) fn dnat_snat_decision_v6() -> NatDecision {
    NatDecision {
        rewrite_src: Some(IpAddr::V6(
            "2001:559:8585:80::8".parse::<Ipv6Addr>().unwrap(),
        )),
        rewrite_src_port: Some(54321),
        ..NatDecision::default()
    }
}

/// v6 ingress meta for the txn harness (TCP, ingress on `ifindex`).
pub(super) fn txn_meta_v6(ingress_ifindex: u32, frame_len: usize) -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex,
        l3_offset: 14,
        l4_offset: 54,
        payload_offset: 74,
        pkt_len: frame_len as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_TCP,
        tcp_flags: TCP_FLAG_SYN,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

/// Build a wan->lan inbound DNAT snapshot: public VIP 172.16.80.8:443 is
/// port-DNAT'd to the internal LAN host 10.0.61.102:8443. The internal
/// host is directly connected on reth1.0 (10.0.61.0/24) and given a
/// neighbor so the translated destination resolves to a ForwardCandidate.
/// The caller supplies the single from=wan/to=lan policy.
pub(super) fn inbound_dnat_snapshot(policy: PolicyRuleSnapshot) -> ConfigSnapshot {
    let mut snapshot = nat_snapshot();
    snapshot.destination_nat_rules = vec![DestinationNATRuleSnapshot {
        counter_id: 0,
        name: "web-dnat".to_string(),
        from_zone: "wan".to_string(),
        from_interface: String::new(),
        from_routing_instance: String::new(),
        source_addresses: vec![],
        destination_address: "172.16.80.8".to_string(),
        destination_prefix: String::new(),
        destination_port: 443,
        protocol: "tcp".to_string(),
        pool_address: "10.0.61.102".to_string(),
        pool_port: 8443,
        match_source_ports: vec![],
        match_destination_ports: vec![],
        match_icmp_type: None,
        match_icmp_code: None,
        off: false,
        lenient_match_dropped: false,
    }];
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "reth1.0".to_string(),
        ifindex: 24,
        family: "inet".to_string(),
        ip: "10.0.61.102".to_string(),
        mac: "02:aa:bb:cc:dd:01".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,

        ..Default::default()
    });
    // Replace the default lan->wan permit with the caller's wan->lan rule
    // so the only policy that can match the inbound flow is the one under
    // test (default-policy stays deny).
    snapshot.policies = vec![policy];
    snapshot
}

pub(super) fn wan_to_lan_permit(dst: &str, name: &str) -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        name: name.to_string(),
        from_zone: "wan".to_string(),
        to_zone: "lan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec![dst.to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    }
}

/// Build a wan-ingress inbound NPTv6 snapshot. The external prefix
/// 2602:fd41:70::/48 is translated to the internal prefix
/// fd35:1940:27::/48; a route + neighbor for the internal prefix make the
/// translated destination a ForwardCandidate out reth1.0 (lan). The
/// caller supplies the single wan->lan policy under test.
pub(super) fn inbound_nptv6_snapshot(policy: PolicyRuleSnapshot) -> ConfigSnapshot {
    let mut snapshot = nat_snapshot();
    snapshot.nptv6_rules = vec![crate::protocol::Nptv6RuleSnapshot {
        name: "nptv6".to_string(),
        from_zone: "wan".to_string(),
        internal_prefix: "fd35:1940:27::/48".to_string(),
        external_prefix: "2602:fd41:70::/48".to_string(),
    }];
    // Route the internal /48 toward the LAN host (reth1.0) so the
    // translated destination resolves on the inside.
    snapshot.routes.push(RouteSnapshot {
        reject: false,
            cluster_terminal: false,
        table: "inet6.0".to_string(),
        family: "inet6".to_string(),
        destination: "fd35:1940:27::/48".to_string(),
        next_hops: vec!["fd35:1940:27:100::102@reth1.0".to_string()],
        next_hop_weights: vec![],
        discard: false,
        next_table: String::new(),
        preference: 0,
        rule_priority: 0,
        mtu: 0,
        next_table_route: false,
    });
    snapshot.neighbors.push(NeighborSnapshot {
        interface: "reth1.0".to_string(),
        ifindex: 24,
        family: "inet6".to_string(),
        ip: "fd35:1940:27:100::102".to_string(),
        mac: "02:aa:bb:cc:dd:02".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,

        ..Default::default()
    });
    snapshot.policies = vec![policy];
    snapshot
}

/// Build a NAT64 snapshot: the synthetic IPv6 destination 64:ff9b::808:808
/// extracts the IPv4 server 8.8.8.8 (routed out wan via the default route).
/// Ingress is on reth1.0 (lan, ifindex 24); egress zone is wan. The caller
/// supplies the lan->wan policy under test.
pub(super) fn nat64_snapshot(policy: PolicyRuleSnapshot) -> ConfigSnapshot {
    let mut snapshot = nat_snapshot();
    snapshot.nat64_rules = vec![crate::protocol::NAT64RuleSnapshot {
        name: "nat64".to_string(),
        prefix: "64:ff9b::/96".to_string(),
        pool_addresses: vec!["172.16.80.50".to_string()],
        no_v6_frag_header: false,
        ..Default::default()
    }];
    snapshot.policies = vec![policy];
    snapshot
}

pub(super) fn lan_to_wan_permit(dst: &str, name: &str) -> PolicyRuleSnapshot {
    PolicyRuleSnapshot {
        name: name.to_string(),
        from_zone: "lan".to_string(),
        to_zone: "wan".to_string(),
        source_addresses: vec!["any".to_string()],
        destination_addresses: vec![dst.to_string()],
        applications: vec!["any".to_string()],
        application_terms: Vec::new(),
        action: "permit".to_string(),
        ..Default::default()
    }
}

/// Drop a neighbor entry (by IP) from a snapshot so its next hop stays
/// unresolved → MissingNeighbor.
pub(super) fn drop_neighbor(snapshot: &mut ConfigSnapshot, ip: &str) {
    snapshot.neighbors.retain(|n| n.ip != ip);
}

/// Ethernet (14B) + IPv4 header with the given `frag_off` (raw flags+offset
/// field) + `payload`. A non-first fragment carries payload where an L4
/// header would be; we plant TCP-port-shaped bytes there to prove they are
/// NOT parsed as ports.
pub(super) fn eth_ipv4_frag_frame(frag_off: u16, payload: &[u8], dst_mac: [u8; 6]) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&dst_mac);
    f.extend_from_slice(&[
        // src mac
        0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5, // ethertype IPv4
        0x08, 0x00,
    ]);
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    let total = (20 + payload.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[4..6].copy_from_slice(&0x1234u16.to_be_bytes()); // id
    ip[6..8].copy_from_slice(&frag_off.to_be_bytes());
    ip[8] = 64; // ttl
    ip[9] = PROTO_TCP;
    ip[12..16].copy_from_slice(&[10, 0, 61, 100]); // src
    ip[16..20].copy_from_slice(&[172, 16, 80, 200]); // dst
    f.extend_from_slice(&ip);
    f.extend_from_slice(payload);
    f
}

/// The egress output-filter that DISCARDs TCP traffic to dst port 443.
/// Re-used from `build_live_forward_request_from_frame_drops_logged_output_filter_discard`.
pub(super) fn wan_drop_443_forwarding() -> ForwardingState {
    build_forwarding_state(&ConfigSnapshot {
        interfaces: vec![InterfaceSnapshot {
            name: "reth0.0".into(),
            ifindex: 12,
            hardware_addr: "02:bf:72:00:80:08".into(),
            filter_output_v4: "wan-drop".into(),
            ..Default::default()
        }],
        filters: vec![FirewallFilterSnapshot {
            name: "wan-drop".into(),
            family: "inet".into(),
            terms: vec![FirewallTermSnapshot {
                name: "drop-web".into(),
                protocols: vec!["tcp".into()],
                destination_ports: vec!["443".into()],
                action: "discard".into(),
                log: true,
                ..Default::default()
            }],
            ..Default::default()
        }],
        ..Default::default()
    })
}

pub(super) fn frag_test_ingress_ident() -> BindingIdentity {
    BindingIdentity {
        slot: 7,
        queue_id: 3,
        worker_id: 0,
        interface: Arc::<str>::from("ge-0-0-1"),
        ifindex: 10,
    }
}

pub(super) fn frag_test_decision() -> SessionDecision {
    SessionDecision {
        resolution: ForwardingResolution {
            disposition: ForwardingDisposition::ForwardCandidate,
            local_ifindex: 0,
            egress_ifindex: 12,
            tx_ifindex: 11,
            tunnel_endpoint_id: 0,
            next_hop: Some(IpAddr::V4(Ipv4Addr::new(172, 16, 80, 200))),
            neighbor_mac: Some([0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5]),
            src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
            tx_vlan_id: 80,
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

/// Meta describing a flowless TCP packet whose stamped flow_* fields claim
/// dst port 443 (what the shim would write from the bytes at the post-IP
/// offset of a non-first fragment). flow_*_addr are non-zero so
/// `parse_session_flow_from_meta` returns Some (the meta fallback the gate
/// must suppress for a fragment).
pub(super) fn frag_test_meta(l3_offset: u16) -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 10,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        pkt_len: 60,
        l3_offset,
        flow_src_port: 33333,
        flow_dst_port: 443,
        flow_src_addr: [10, 0, 61, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        flow_dst_addr: [172, 16, 80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ..UserspaceDpMeta::default()
    }
}

/// Full (non-fragment) IPv4 ICMP frame: eth(14) + IPv4(20, proto=ICMP) + an
/// 8-byte ICMP header of the given type. `total_len` covers the ICMP header so
/// the type byte and the [l4+4..l4+6] word both lie inside the declared
/// datagram. Bytes [l4+4..l4+6] are 0xBEEF — what the shim stamps as the
/// ungated pseudo source port.
pub(super) fn eth_ipv4_icmp_frame(icmp_type: u8) -> Vec<u8> {
    let mut f = vec![
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, 0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5, 0x08, 0x00,
    ];
    let icmp = [icmp_type, 0x00, 0x00, 0x00, 0xbe, 0xef, 0x00, 0x01];
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    let total = (20 + icmp.len()) as u16;
    ip[2..4].copy_from_slice(&total.to_be_bytes());
    ip[8] = 64; // ttl
    ip[9] = PROTO_ICMP;
    ip[12..16].copy_from_slice(&[10, 0, 61, 100]); // src
    ip[16..20].copy_from_slice(&[172, 16, 80, 200]); // dst
    f.extend_from_slice(&ip);
    f.extend_from_slice(&icmp);
    f
}

/// Meta for a non-first IPv4 TCP fragment ingressing on `reth1.0` (lan,
/// ifindex 24) toward 172.16.80.200 (wan). `flow_*_addr` carry the L3 identity
/// the shim stamps even for a fragment; the stamped ports are deliberately the
/// hostile payload bytes — the gate forces ports = 0 / l4_present = false and
/// MUST NOT trust them.
pub(super) fn frag_v4_transit_meta() -> UserspaceDpMeta {
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 24,
        addr_family: libc::AF_INET as u8,
        protocol: PROTO_TCP,
        pkt_len: 28,
        l3_offset: 14,
        flow_src_port: 33333,
        flow_dst_port: 443,
        flow_src_addr: [10, 0, 61, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        flow_dst_addr: [172, 16, 80, 200, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

/// A reachable wan neighbor for 172.16.80.200 so the fragment resolves
/// ForwardCandidate (not MissingNeighbor) and reaches the transit gate.
pub(super) fn frag_transit_wan_neighbor() -> NeighborSnapshot {
    NeighborSnapshot {
        interface: "ge-0-0-0.80".to_string(),
        ifindex: 12,
        family: "inet".to_string(),
        ip: "172.16.80.200".to_string(),
        mac: "00:aa:bb:cc:dd:ee".to_string(),
        state: "reachable".to_string(),
        router: false,
        link_local: false,

        ..Default::default()
    }
}

/// A non-first IPv4 fragment frame (offset != 0 => flowless per #2344).
pub(super) fn frag_v4_transit_frame(dst_mac: [u8; 6]) -> Vec<u8> {
    eth_ipv4_frag_frame(0x0001, &[0x82, 0x35, 0x01, 0xbb, 0, 0, 0, 0], dst_mac)
}

/// Build N attacker-constructible flowless v4 metas differing only in the
/// (src_port, dst_port) pair — the input the fabric hash mixes when there
/// is no session flow yet.
pub(super) fn fabric_adversarial_metas(n: u16) -> Vec<(UserspaceDpMeta, (u16, u16))> {
    (0..n)
        .map(|i| {
            let mut meta = frag_test_meta(14);
            let src = 40000u16.wrapping_add(i);
            let dst = 443u16;
            meta.flow_src_port = src;
            meta.flow_dst_port = dst;
            (meta, (src, dst))
        })
        .collect()
}

/// Ethernet (14B) + IPv6 header + fragment header (44) + `payload`. A
/// non-first fragment has fragment-offset bits set.
pub(super) fn eth_ipv6_frag_frame(frag_off: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = vec![
        0x02, 0xbf, 0x72, 0x00, 0x80, 0x08, 0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5, 0x86, 0xdd,
    ];
    let mut ip = vec![0u8; 40];
    ip[0] = 0x60;
    ip[6] = 44; // next header = fragment
    ip[7] = 64; // hop limit
    // src 2001:559:8585:80::100, dst 2001:559:8585:80::200
    ip[8..24].copy_from_slice(&[
        0x20, 0x01, 0x05, 0x59, 0x85, 0x85, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0x01, 0x00,
    ]);
    ip[24..40].copy_from_slice(&[
        0x20, 0x01, 0x05, 0x59, 0x85, 0x85, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x00,
    ]);
    let mut frag = [0u8; 8];
    frag[0] = PROTO_TCP; // next header after fragment
    frag[2..4].copy_from_slice(&frag_off.to_be_bytes());
    frag[4..8].copy_from_slice(&0xdead_beefu32.to_be_bytes());
    let plen = (8 + payload.len()) as u16;
    ip[4..6].copy_from_slice(&plen.to_be_bytes());
    f.extend_from_slice(&ip);
    f.extend_from_slice(&frag);
    f.extend_from_slice(payload);
    f
}

// ── #7541: IPv6-OUTER GRE fixtures ──────────────────────────────────────────
//
// #6748 bounded native GRE decap by the outer IP datagram, but every GRE frame
// builder in the crate wrote an IPv4 outer, so the decap-level cells could only
// exercise one family. `outer_datagram_end` is unit-tested for both, yet no v6
// frame was ever decapped end-to-end — so a regression in how a v6 outer REACHES
// that function (a wrong `l3_offset` for a v6 underlay, an extension-header
// assumption, a `parse_outer_addresses` mismatch) had no cell.
//
// The v6 outer end is `l3 + 40 + Payload Length`, and Payload Length EXCLUDES
// the 40-byte header — unlike IPv4's Total Length, which includes its own. That
// difference is why these builders exist rather than a parameterised v4 one:
// getting it wrong produces a frame that is self-consistent and tests nothing.

/// The v6 tunnel tuple used by `gre_to_self_snapshot_v6` and every v6 builder
/// below. Peer -> local, mirroring the v4 pair (203.0.113.9 -> 172.16.80.8).
pub(super) const GRE_V6_PEER: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x09,
];
pub(super) const GRE_V6_LOCAL: [u8; 16] = [
    0x20, 0x01, 0x05, 0x59, 0x85, 0x85, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0x00, 0x08,
];

/// `gre_to_self_snapshot` with an IPv6-outer tunnel endpoint, so
/// `match_tunnel_endpoint` resolves a v6 frame. The endpoint is otherwise
/// identical to the v4 one — same interface, ifindex, zone, mode and inner
/// addressing — so a cell that behaves differently across the two families is
/// isolating the OUTER family and nothing else.
pub(super) fn gre_to_self_snapshot_v6() -> ConfigSnapshot {
    let mut snapshot = gre_to_self_snapshot();
    for ep in snapshot.tunnel_endpoints.iter_mut() {
        ep.outer_family = "inet6".to_string();
        ep.source = "2001:559:8585:80::8".to_string();
        ep.destination = "2001:db8::109".to_string();
        ep.transport_table = "inet6.0".to_string();
    }
    snapshot
}

/// Write the IPv6 outer header for a GRE frame whose GRE region (header +
/// inner) is `gre`. Shared by both v6 builders so the Payload Length rule is
/// stated once — the acceptance criterion for #7541 is that the two families
/// cannot drift into testing different things, and two copies of this
/// arithmetic is exactly how that starts.
fn write_gre_v6_outer(frame: &mut Vec<u8>, vlan_id: u16, gre: &[u8]) {
    write_eth_header(
        frame,
        [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08],
        [0xba, 0x86, 0xe9, 0xf6, 0x4b, 0xd5],
        vlan_id,
        0x86dd,
    );
    // Version 6, TC 0, flow label 0.
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    // Payload Length: the bytes AFTER the 40-byte header — the GRE region only.
    // (IPv4 writes 20 + gre.len() here; v6 must not include its own header.)
    frame.extend_from_slice(&(gre.len() as u16).to_be_bytes());
    frame.push(PROTO_GRE); // Next Header
    frame.push(64); // Hop Limit
    frame.extend_from_slice(&GRE_V6_PEER); // Source  = the remote endpoint
    frame.extend_from_slice(&GRE_V6_LOCAL); // Dest   = us
    frame.extend_from_slice(gre);
}

/// IPv6-outer flagless-GRE frame carrying `inner` (an IPv4 inner packet).
/// The v6 mirror of `build_gre_to_self_outer_frame_v4`.
pub(super) fn build_gre_to_self_outer_frame_v6(vlan_id: u16, inner: &[u8]) -> Vec<u8> {
    let mut gre = Vec::new();
    gre.extend_from_slice(&[0x00, 0x00, 0x08, 0x00]); // flagless GRE, proto IPv4
    gre.extend_from_slice(inner);
    let mut frame = Vec::new();
    write_gre_v6_outer(&mut frame, vlan_id, &gre);
    frame
}

/// IPv6-outer GRE frame with option fields present. The v6 mirror of
/// `build_gre_checksum_present_outer_frame_v4`, and it builds the GRE region
/// the same way — separately, so the checksum covers exactly that region.
pub(super) fn build_gre_checksum_present_outer_frame_v6(
    vlan_id: u16,
    flags: u16,
    key: u32,
    seq: u32,
    inner: &[u8],
) -> Vec<u8> {
    let checksum_present = (flags & 0x8000) != 0;
    let key_present = (flags & 0x2000) != 0;
    let sequence_present = (flags & 0x1000) != 0;

    let mut gre = Vec::new();
    gre.extend_from_slice(&flags.to_be_bytes());
    gre.extend_from_slice(&0x0800u16.to_be_bytes()); // inner proto IPv4
    let checksum_field_at = if checksum_present {
        let at = gre.len();
        gre.extend_from_slice(&[0x00, 0x00]); // Checksum (filled below)
        gre.extend_from_slice(&[0x00, 0x00]); // Reserved1
        Some(at)
    } else {
        None
    };
    if key_present {
        gre.extend_from_slice(&key.to_be_bytes());
    }
    if sequence_present {
        gre.extend_from_slice(&seq.to_be_bytes());
    }
    gre.extend_from_slice(inner);
    if let Some(at) = checksum_field_at {
        let sum = checksum16(&gre);
        gre[at] = (sum >> 8) as u8;
        gre[at + 1] = sum as u8;
    }

    let mut frame = Vec::new();
    write_gre_v6_outer(&mut frame, vlan_id, &gre);
    frame
}

/// Shim-contract meta for an IPv6-outer GRE frame. The v6 mirror of
/// `gre_to_self_outer_meta`: same VLAN-aware L3 offset, but AF_INET6 and a
/// 40-byte fixed header, so `l4_offset`/`payload_offset` move accordingly.
pub(super) fn gre_to_self_outer_meta_v6(vlan_id: u16, frame_len: usize) -> UserspaceDpMeta {
    let l3: u16 = if vlan_id > 0 { 18 } else { 14 };
    UserspaceDpMeta {
        magic: USERSPACE_META_MAGIC,
        version: USERSPACE_META_VERSION,
        length: std::mem::size_of::<UserspaceDpMeta>() as u16,
        ingress_ifindex: 11,
        ingress_vlan_id: vlan_id,
        ingress_vlan_present: u8::from(vlan_id > 0),
        l3_offset: l3,
        l4_offset: l3 + 40,
        payload_offset: l3 + 44,
        pkt_len: frame_len as u16,
        addr_family: libc::AF_INET6 as u8,
        protocol: PROTO_GRE,
        config_generation: 7,
        fib_generation: 9,
        ..UserspaceDpMeta::default()
    }
}

/// #9298: an ICMPv4 Time Exceeded quoting a PPTP (RFC 2637 enhanced GRE,
/// VERSION 1) data packet.
///
/// A separate builder rather than another `embedded_proto` arm on
/// `build_icmp_te_frame_v4`, because the two GRE dialects differ in the field
/// that matters: version 0's 32 bits after the flags are an RFC 2890 Key, and
/// version 1 re-purposes the same 32 bits as `Payload Length | Call ID`. One
/// builder emitting both from one `snat_port` argument would make it easy to
/// write a cell that looks like it is about PPTP and is really about a Key.
///
/// Layout of the quoted GRE header, RFC 2637 s4.1:
///   [0..2] flags|version  K bit set (0x2000) + version 1 (0x0001) = 0x3001
///   [2..4] protocol type  0x880B (PPP)
///   [4..6] payload length VARIES PER PACKET - deliberately non-zero here, so a
///                         reader that took the whole 32-bit word as a Key
///                         would produce a different identity per packet
///   [6..8] call id        the id the DESTINATION allocated
pub(super) fn build_icmp_te_frame_v4_pptp(
    router_ip: Ipv4Addr,
    snat_ip: Ipv4Addr,
    server_ip: Ipv4Addr,
    call_id: u16,
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x0800,
    );
    let ip_start = frame.len();

    let mut embedded = Vec::new();
    embedded.extend_from_slice(&[
        0x45, 0x00, 0x00, 0x00, // version/IHL, DSCP, total length (filled below)
        0x00, 0x01, 0x00, 0x00, // ID, flags, fragment offset
        64, PROTO_GRE, 0x00, 0x00, // TTL, protocol, checksum (filled below)
    ]);
    embedded.extend_from_slice(&snat_ip.octets());
    embedded.extend_from_slice(&server_ip.octets());
    embedded.extend_from_slice(&[0x30, 0x01, 0x88, 0x0b]); // K + version 1, PPP
    embedded.extend_from_slice(&[0x05, 0xdc]); // payload length (per-packet)
    embedded.extend_from_slice(&call_id.to_be_bytes());
    let emb_total = embedded.len() as u16;
    embedded[2..4].copy_from_slice(&emb_total.to_be_bytes());
    embedded[10..12].copy_from_slice(&[0, 0]);
    let emb_ip_csum = checksum16(&embedded[..20]);
    embedded[10..12].copy_from_slice(&emb_ip_csum.to_be_bytes());

    let mut icmp = Vec::new();
    icmp.extend_from_slice(&[11, 0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    icmp.extend_from_slice(&embedded);
    icmp[2..4].copy_from_slice(&[0, 0]);
    let icmp_csum = checksum16(&icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());

    let outer_total_len = (20 + icmp.len()) as u16;
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&outer_total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x02, 0x00, 0x00, 64, PROTO_ICMP, 0x00, 0x00]);
    frame.extend_from_slice(&router_ip.octets());
    frame.extend_from_slice(&snat_ip.octets());
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&[0, 0]);
    let ip_csum = checksum16(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_csum.to_be_bytes());
    frame.extend_from_slice(&icmp);
    frame
}

/// #9298: the IPv6 counterpart of [`build_icmp_te_frame_v4_pptp`].
///
/// `nat_match_v6` is a SEPARATE production arm with its own key constructor, so
/// a v4-only cell leaves the v6 call site free to be reverted with every test
/// still green.
pub(super) fn build_icmpv6_te_frame_pptp(
    router_ip: Ipv6Addr,
    snat_ip: Ipv6Addr,
    server_ip: Ipv6Addr,
    call_id: u16,
) -> Vec<u8> {
    let mut frame = Vec::new();
    write_eth_header(
        &mut frame,
        [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff],
        [0x00, 0x25, 0x90, 0x12, 0x34, 0x56],
        0,
        0x86dd,
    );

    let mut embedded = Vec::new();
    embedded.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    embedded.extend_from_slice(&8u16.to_be_bytes()); // 8 bytes of GRE
    embedded.push(PROTO_GRE);
    embedded.push(64);
    embedded.extend_from_slice(&snat_ip.octets());
    embedded.extend_from_slice(&server_ip.octets());
    embedded.extend_from_slice(&[0x30, 0x01, 0x88, 0x0b]);
    embedded.extend_from_slice(&[0x05, 0xdc]);
    embedded.extend_from_slice(&call_id.to_be_bytes());

    let mut icmp6 = Vec::new();
    icmp6.extend_from_slice(&[3, 0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    icmp6.extend_from_slice(&embedded);

    let payload_len = icmp6.len() as u16;
    frame.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(&payload_len.to_be_bytes());
    frame.push(PROTO_ICMPV6);
    frame.push(64);
    frame.extend_from_slice(&router_ip.octets());
    frame.extend_from_slice(&snat_ip.octets());

    icmp6[2..4].copy_from_slice(&[0, 0]);
    let csum = checksum16_ipv6(router_ip, snat_ip, PROTO_ICMPV6, &icmp6);
    icmp6[2..4].copy_from_slice(&csum.to_be_bytes());
    frame.extend_from_slice(&icmp6);
    frame
}

/// #15958 multi-binding poll driver for a worker with fabric + LAN
/// bindings on separate UMEMs. Pushes one frame onto `bindings[ingress_index]`
/// (its UMEM/RX ring), drives the production
/// `poll_binding_process_descriptor_with_injection` with the sliced
/// left/ingress/right bindings and a `WorkerBindingLookup` built over ALL
/// bindings (never `slice::from_ref`), then runs
/// `enqueue_pending_forwards_with_dynamic` on the queued forwards and
/// `drain_pending_tx` on the ingress and every sibling binding.
///
/// Returns `(poll_batch, poll_dbg, egress_frame)`: the bytes of the first
/// frame queued for TX on a non-ingress binding (its prepared UMEM frame
/// or its owned local bytes), or `None` when no sibling queued anything.
/// The single-binding `txn_run_descriptor*` family cannot express this:
/// their lookup sees only the ingress binding, so a cross-binding (and
/// cross-UMEM) LAN egress is unresolvable there.
/// #15958b: (ifindex, ip) -> MAC for every static neighbor in the
/// forwarding snapshot's neighbor table (the production static
/// neighbor source frame building consults alongside dynamic
/// neighbors). Test-harness only.
pub(super) fn production_static_neighbors_15958b(
    forwarding: &ForwardingState,
) -> Vec<((i32, IpAddr), [u8; 6])> {
    let mut out = Vec::new();
    for ((ifindex, ip), entry) in forwarding.neighbors.iter() {
        out.push(((*ifindex, *ip), entry.mac));
    }
    out
}

pub(super) fn txn_run_multi_binding_15958(
    bindings: &mut Vec<BindingWorker>,
    ingress_index: usize,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
) -> (BatchCounters, DebugPollCounters, Option<Vec<u8>>) {
    let shared_sessions = std::sync::Arc::new(crate::afxdp::ShardedSharedSessions::new());
    txn_run_multi_binding_with_shared_sessions_17012(
        bindings,
        ingress_index,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        &shared_sessions,
    )
}

pub(super) fn txn_run_multi_binding_with_shared_sessions_17012(
    bindings: &mut Vec<BindingWorker>,
    ingress_index: usize,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
) -> (BatchCounters, DebugPollCounters, Option<Vec<u8>>) {
    txn_run_multi_binding_at_neighbor_generation(
        bindings,
        ingress_index,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        shared_sessions,
        0,
    )
}

/// As `txn_run_multi_binding_with_shared_sessions_17012`, with the pass's
/// helper-local neighbor-set generation (#16109) supplied by the caller. In
/// production every netlink neighbor batch advances it, so a row last judged
/// under an older generation reads source-NAT-Stale on its next slow-path
/// hit while the flow cache kept serving it (#18531).
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn txn_run_multi_binding_at_neighbor_generation(
    bindings: &mut Vec<BindingWorker>,
    ingress_index: usize,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    neighbor_generation: u64,
) -> (BatchCounters, DebugPollCounters, Option<Vec<u8>>) {
    txn_run_multi_binding_at_generations(
        bindings,
        ingress_index,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        shared_sessions,
        7,
        neighbor_generation,
    )
}

/// As `txn_run_multi_binding_at_neighbor_generation`, with the pass's config
/// generation supplied too: a commit (for example a withdrawn SNAT rule)
/// advances it, which a reverse-hit revocation cell needs (#18531).
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn txn_run_multi_binding_at_generations(
    bindings: &mut Vec<BindingWorker>,
    ingress_index: usize,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    config_generation: u64,
    neighbor_generation: u64,
) -> (BatchCounters, DebugPollCounters, Option<Vec<u8>>) {
    let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
    let shared_owner_rg_indexes = SharedSessionOwnerRgIndexes::default();
    txn_run_multi_binding_with_shared_maps(
        bindings,
        ingress_index,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        shared_sessions,
        &shared_nat_sessions,
        &shared_forward_wire_sessions,
        &shared_owner_rg_indexes,
        config_generation,
        neighbor_generation,
    )
}

/// As `txn_run_multi_binding_at_generations`, with every shared session map
/// supplied by the caller, so two worker tables can share one shared view
/// (a flow created on one worker, its reply polled on another; #18710).
#[expect(clippy::too_many_arguments, reason = "test harness")]
pub(super) fn txn_run_multi_binding_with_shared_maps(
    bindings: &mut Vec<BindingWorker>,
    ingress_index: usize,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    config_generation: u64,
    neighbor_generation: u64,
) -> (BatchCounters, DebugPollCounters, Option<Vec<u8>>) {
    txn_run_multi_binding_with_rg_epochs(
        bindings,
        ingress_index,
        sessions,
        forwarding,
        ha_state,
        frame,
        meta,
        shared_sessions,
        shared_nat_sessions,
        shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        config_generation,
        neighbor_generation,
        None,
    )
}

/// As `txn_run_multi_binding_with_shared_maps`, with the worker's RG epoch
/// array supplied by the caller (`None`: a fresh all-zero array, as before),
/// so a cell can bump an RG's epoch between packets the way an HA
/// transition does (`ha/state.rs`) and see the flow cache's epoch fence
/// fire on a cache that persists across packets (#19191).
#[expect(clippy::too_many_arguments, reason = "test harness")]
pub(super) fn txn_run_multi_binding_with_rg_epochs(
    bindings: &mut Vec<BindingWorker>,
    ingress_index: usize,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    frame: &[u8],
    meta: UserspaceDpMeta,
    shared_sessions: &Arc<crate::afxdp::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    config_generation: u64,
    neighbor_generation: u64,
    caller_rg_epochs: Option<&[AtomicU32; MAX_RG_EPOCHS]>,
) -> (BatchCounters, DebugPollCounters, Option<Vec<u8>>) {
    let meta_len = std::mem::size_of::<UserspaceDpMeta>();
    let frame_offset = 128usize;
    let meta_offset = frame_offset - meta_len;
    let meta_bytes = unsafe {
        std::slice::from_raw_parts((&meta as *const UserspaceDpMeta).cast::<u8>(), meta_len)
    };
    {
        let ingress = &mut bindings[ingress_index];
        unsafe {
            ingress
                .umem
                .area()
                .slice_mut_unchecked(meta_offset, meta_len)
                .expect("meta slice")
                .copy_from_slice(meta_bytes);
            ingress
                .umem
                .area()
                .slice_mut_unchecked(frame_offset, frame.len())
                .expect("frame slice")
                .copy_from_slice(frame);
        }
        ingress.xsk.rx.push_for_test(XdpDesc {
            addr: frame_offset as u64,
            len: frame.len() as u32,
            options: 0,
        });
    }

    let binding_lookup = WorkerBindingLookup::from_bindings(bindings);
    let mirror_targets = MirrorTargetMap::default();
    // #15958b Codex8 harness fix: serve snapshot static neighbors
    // via the dynamic map (see production_static_neighbors_15958b).
    let dynamic_neighbors = {
        let map = ShardedNeighborMap::default();
        for ((ifindex, ip), mac) in production_static_neighbors_15958b(forwarding) {
            map.insert((ifindex, ip), NeighborEntry { mac });
        }
        Arc::new(map)
    };
    let ike_exchanges = Arc::new(crate::afxdp::forwarding::IkeExchangeTable::new());
    let recent_exceptions = Arc::new(Mutex::new(ExceptionEventRing::new()));
    let last_resolution = Arc::new(Mutex::new(None));
    let peer_worker_commands: Vec<Arc<crate::afxdp::WorkerCommandQueue>> = Vec::new();

    let fresh_rg_epochs: [AtomicU32; MAX_RG_EPOCHS] = std::array::from_fn(|_| AtomicU32::new(0));
    let rg_epochs = caller_rg_epochs.unwrap_or(&fresh_rg_epochs);
    let pptp_control = Arc::new(crate::session::pptp_control::PptpControlInbox::default());
    let local_tunnel_deliveries: Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>> =
        Arc::new(ArcSwap::from_pointee(BTreeMap::new()));
    let (left, rest) = bindings.split_at_mut(ingress_index);
    let (binding, right) = rest.split_first_mut().expect("ingress binding");
    let ident = binding.identity();
    let worker_ctx = WorkerContext {
        pptp_control: &pptp_control,
        ident: &ident,
        binding_lookup: &binding_lookup,
        mirror_targets: &mirror_targets,
        forwarding,
        ha_state,
        forwarding_active_rgs: &*EMPTY_FWD_ACTIVE_RGS_16217,
        dynamic_neighbors: &dynamic_neighbors,
        neighbor_resolver: None,
        shared_sessions: &shared_sessions,
        shared_nat_sessions: &shared_nat_sessions,
        shared_forward_wire_sessions: &shared_forward_wire_sessions,
        shared_owner_rg_indexes,
        ike_exchanges: &ike_exchanges,
        slow_path: None,
        event_stream: None,
        local_tunnel_deliveries: &local_tunnel_deliveries,
        recent_exceptions: &recent_exceptions,
        last_resolution: &last_resolution,
        peer_worker_commands: &peer_worker_commands,
        worker_commands_by_id: crate::afxdp::empty_worker_commands_by_id(),
        rg_epochs,
        cold_path_sample_mask: 0xff,
    };
    let mut screen = ScreenState::new();
    let mut batch = BatchCounters::default();
    let mut dbg = DebugPollCounters::default();
    let mut telemetry = TelemetryContext {
        dbg: &mut dbg,
        counters: &mut batch,
    };
    let area_handle = UmemAreaHandle::from_umem(&binding.umem);
    let ingress_ident = binding.identity();
    let ingress_live_ptr = &*binding.live as *const BindingLiveState;
    super::poll_descriptor::poll_binding_process_descriptor_with_injection(
        binding,
        ingress_index,
        left,
        right,
        &area_handle,
        1,
        None,
        sessions,
        &mut screen,
        ValidationState {
            snapshot_installed: true,
            config_generation,
            fib_generation: 9,
            neighbor_generation,
        },
        monotonic_nanos(),
        monotonic_nanos() / 1_000_000_000,
        0,
        0,
        -1,
        -1,
        &worker_ctx,
        &mut telemetry,
    );
    assert_descriptor_arrived_10646(&batch, &dbg);
    let mut pending_forwards = core::mem::take(&mut binding.scratch.scratch_forwards);
    let mut post_recycles = core::mem::take(&mut binding.scratch.scratch_post_recycles);
    let mut enqueue_dbg = DebugPollCounters::default();
    let mut enqueue_counters = BatchCounters::default();
    let worker_commands_by_id: BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>> = BTreeMap::new();
    super::tx::dispatch::enqueue_pending_forwards_with_dynamic(
        left,
        ingress_index,
        binding,
        right,
        &binding_lookup,
        &mirror_targets,
        &mut pending_forwards,
        &mut post_recycles,
        123_000_000_000,
        forwarding,
        None,
        &ingress_ident,
        unsafe { &*ingress_live_ptr },
        None,
        &local_tunnel_deliveries,
        &recent_exceptions,
        &mut enqueue_dbg,
        &mut enqueue_counters,
        0,
        &worker_commands_by_id,
        Some(&dynamic_neighbors),
        None,
    );
    batch.touched |= enqueue_counters.touched;
    if enqueue_counters.forward_build_failures != 0 {
        batch.cold().forward_build_failures += enqueue_counters.forward_build_failures;
    }
    if enqueue_counters.no_egress_binding_drops != 0 {
        batch.cold().no_egress_binding_drops += enqueue_counters.no_egress_binding_drops;
    }
    dbg.build_fail += enqueue_dbg.build_fail;

    // Pre-drain capture (see egress_frame below): drain consumes queues.
    let mut pre_drain_egress: Option<Vec<u8>> = None;
    for sibling in left.iter().chain(right.iter()) {
        if let Some(req) = sibling.tx_pipeline.pending_tx_prepared.front() {
            pre_drain_egress = sibling
                .umem
                .area()
                .slice(req.offset as usize, req.len as usize)
                .map(|bytes| bytes.to_vec());
            break;
        }
        if let Some(req) = sibling.tx_pipeline.pending_tx_local.front() {
            pre_drain_egress = Some(req.bytes.clone());
            break;
        }
    }

    let mut shared_recycles: Vec<(u32, u64)> = Vec::new();
    super::tx::drain::drain_pending_tx(
        binding,
        123_000_000_000,
        &mut shared_recycles,
        forwarding,
        0,
        &worker_commands_by_id,
    );
    for sibling in left.iter_mut().chain(right.iter_mut()) {
        super::tx::drain::drain_pending_tx(
            sibling,
            123_000_000_000,
            &mut shared_recycles,
            forwarding,
            0,
            &worker_commands_by_id,
        );
    }

    let mut egress_frame = pre_drain_egress;
    if egress_frame.is_none() {
        for sibling in left.iter().chain(right.iter()) {
            if let Some(req) = sibling.tx_pipeline.pending_tx_prepared.front() {
                egress_frame = sibling
                    .umem
                    .area()
                    .slice(req.offset as usize, req.len as usize)
                    .map(|bytes| bytes.to_vec());
                break;
            }
            if let Some(req) = sibling.tx_pipeline.pending_tx_local.front() {
                egress_frame = Some(req.bytes.clone());
                break;
            }
        }
    }
    (batch, dbg, egress_frame)
}

/// #10646: the N1 non-arrival mutant detector, pinned. A descriptor whose
/// metadata cannot parse (corrupt magic here; bad version/generation behave
/// the same) recycles with sessions==0 — exactly the outcomes a deny cell
/// asserts — so without the precondition the cell passes on nothing. The
/// shared drivers now panic instead; this cell proves the detector fires.
#[cfg(test)]
mod antivacuity_10646_tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::Arc;

    #[test]
    #[should_panic(expected = "#10646")]
    fn non_arrival_mutant_panics_instead_of_passing_vacuously_10646() {
        let forwarding = build_forwarding_state(&nat_snapshot());
        let ha_state = txn_ha_state();
        let mut binding = BindingWorker::new_for_mirror_test(0, 0, 24, 0);
        binding.interface = Arc::<str>::from("reth1.0");
        let mut sessions = SessionTable::new();
        let frame = build_txn_tcp_syn_frame_v4(
            Ipv4Addr::new(10, 0, 61, 102),
            Ipv4Addr::new(172, 16, 80, 200),
            12345,
            443,
            crate::tcp_flags::TCP_SYN,
            TEST_LAN_MAC,
        );
        let mut meta = txn_meta_v4(24, crate::tcp_flags::TCP_SYN, frame.len() as u16);
        meta.magic = 0;
        let _ = txn_run_descriptor_checked(
            &mut binding,
            &mut sessions,
            &forwarding,
            &ha_state,
            &frame,
            meta,
            true,
        );
    }
}
