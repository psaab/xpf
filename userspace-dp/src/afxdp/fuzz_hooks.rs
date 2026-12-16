//! Internal fuzz entrypoints bridging untrusted byte slices directly into
//! `userspace-dp`'s production parsers, fragment trackers, embedded-ICMP
//! handlers, tunnel framers, filter evaluator, and NAT/checksum rewriters.
//!
//! Compiled only under `#[cfg(any(test, feature = "fuzz-harness"))]` so
//! release builds carry zero extra symbols.

use super::*;
use crate::filter::{evaluate_lo0_filter_counted, parse_filter_state};
use crate::fragment_assoc::{
    FragAuthority, first_fragment_key, fragment_range, nonfirst_fragment_key,
};
use crate::fragment_overlap::{OverlapParse, OverlapTracker, overlap_parse};
use crate::nat64::ipv6_fragment_header;
use crate::protocol::{FirewallFilterSnapshot, FirewallTermSnapshot};
use crate::screen::extract_screen_info;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

/// Build a synthetic `UserspaceDpMeta` from a selector byte and raw frame so
/// fuzz inputs exercise both wire-derived and metadata-stamped code paths
/// (including untrusted/adversarial offset stamps).
fn synth_meta(selector: u8, frame: &[u8]) -> UserspaceDpMeta {
    let af = match selector & 0x03 {
        0 => libc::AF_INET as u8,
        1 => libc::AF_INET6 as u8,
        2 => 0,
        _ => selector,
    };
    let l3 = if (selector & 0x04) != 0 {
        frame::frame_l3_offset(frame).unwrap_or(14)
    } else if (selector & 0x08) != 0 {
        18
    } else {
        14
    };
    let l4 = frame::frame_l4_offset(frame, af).unwrap_or(l3.saturating_add(20));
    let proto = match (selector >> 4) & 0x07 {
        0 => PROTO_TCP,
        1 => PROTO_UDP,
        2 => PROTO_ICMP,
        3 => PROTO_ICMPV6,
        4 => PROTO_GRE,
        5 => 50, // ESP
        6 => 44, // IPv6 Fragment
        _ => selector,
    };

    let mut meta = UserspaceDpMeta::default();
    meta.ingress_ifindex = 1;
    meta.ingress_zone = 1;
    meta.ingress_vlan_id = if l3 == 18 { 100 } else { 0 };
    meta.ingress_vlan_present = if l3 == 18 { 1 } else { 0 };
    meta.l3_offset = l3.min(u16::MAX as usize) as u16;
    meta.l4_offset = l4.min(u16::MAX as usize) as u16;
    meta.pkt_len = frame.len().min(u16::MAX as usize) as u16;
    meta.addr_family = af;
    meta.protocol = proto;
    meta.tcp_flags = selector;
    meta.dscp = selector & 0x3f;
    meta
}

#[cfg(test)]
pub(crate) fn ndp_na_counter_lock() -> std::sync::MutexGuard<'static, ()> {
    parser::ndp_na_refusal_counter_test_lock()
}

#[cfg(test)]
pub(crate) fn embedded_quote_counter_lock() -> std::sync::MutexGuard<'static, ()> {
    icmp_embed::embedded_quote_refused_counter_test_lock()
}

/// Target 1: L2/VLAN/QinQ/IPv4/IPv6/ext-headers/TCP/UDP/ICMP/ARP/NDP parsing
/// plus screen header extraction.
pub(crate) fn fuzz_parse_packet(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let selector = data[0];
    let frame = &data[1..];
    let meta = synth_meta(selector, frame);

    let l3 = frame::frame_l3_offset(frame);
    let _ = parser::parse_eth_offsets(frame);
    let _ = parser::classify_arp(frame);
    let _ = parser::parse_ndp_neighbor_advert(frame);

    for af in [libc::AF_INET as u8, libc::AF_INET6 as u8, meta.addr_family] {
        let _ = frame::frame_l4_offset(frame, af);
        let _ = frame::ipv6_ext_chain_over_limit(frame, af);
        let _ = frame::ipv6_frame_has_v4_mapped_or_compat(frame, af);
        if let Some(off) = l3 {
            if let Some(pkt) = frame.get(off..) {
                let _ = frame::packet_rel_l4_offset(pkt, af);
                let _ = frame::packet_rel_l4_offset_and_protocol(pkt, af);
                let _ = frame::is_non_first_fragment(pkt, af);
                let _ = frame::is_any_fragment(pkt, af);
            }
            let _ = frame::walk_ipv6_ext_chain(frame, off);
            let _ = frame::declared_l3_end(frame, off, af);
        }
    }

    let l4_probe = meta.l4_offset as usize;
    let _ = frame::parse_flow_ports(frame, l4_probe, meta.protocol, frame.len());
    let _ = frame::parse_session_flow_from_bytes(frame, meta);
    let _ = frame::parse_session_flow_from_frame(frame, meta);
    let _ = frame::parse_packet_destination_from_frame(frame, meta);
    let _ = frame::parse_packet_source_from_frame(frame, meta);
    let _ = frame::decode_frame_summary(frame);
    let _ = frame::is_ndp_hop255_frame(frame, meta);
    let _ = frame::frame_l4_flags_unknown(frame, meta);

    let l3_off = l3.unwrap_or(0);
    let (src_ip, dst_ip) = if meta.addr_family as i32 == libc::AF_INET6 {
        (IpAddr::V6(Ipv6Addr::LOCALHOST), IpAddr::V6(Ipv6Addr::LOCALHOST))
    } else {
        (IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V4(Ipv4Addr::LOCALHOST))
    };
    let _ = extract_screen_info(
        frame,
        meta.addr_family,
        meta.protocol,
        meta.tcp_flags,
        meta.pkt_len,
        src_ip,
        dst_ip,
        meta.flow_src_port,
        meta.flow_dst_port,
        l3_off,
    );
}

/// Target 2: IPv4/IPv6 fragment parsing, NAT64 fragment-header inspection,
/// fragment-association key derivation, and fragment-overlap detection.
pub(crate) fn fuzz_fragments(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let selector = data[0];
    let raw = &data[1..];
    let authority = FragAuthority {
        ingress_ifindex: 1,
        ingress_vlan_id: if (selector & 0x01) != 0 { 100 } else { 0 },
        ingress_inner_vlan_id: 0,
        ingress_zone: 1,
        routing_table: 0,
    };

    // Exercise both raw L3 slices and Ethernet-framed inputs.
    let l3_slice = frame::frame_l3_offset(raw)
        .and_then(|off| raw.get(off..))
        .unwrap_or(raw);

    let overlap_cache = OverlapTracker::new();
    let drop_counter = AtomicU64::new(0);
    for pkt in [raw, l3_slice] {
        let _ = ipv6_fragment_header(pkt);
        for af in [libc::AF_INET, libc::AF_INET6] {
            let _ = first_fragment_key(pkt, af, authority);
            let _ = nonfirst_fragment_key(pkt, af, authority);
            let _ = fragment_range(pkt, af, authority);
            let _ = frame::is_non_first_fragment(pkt, af as u8);
            let _ = frame::is_any_fragment(pkt, af as u8);
            if let OverlapParse::Fragment(key, _proto, start, end, is_last) = overlap_parse(pkt, af)
            {
                let _ = overlap_cache.check_and_record_fragment_detailed(
                    key,
                    start,
                    end,
                    is_last,
                    1_000_000_000,
                    &drop_counter,
                );
            }
        }
    }

    // If the input is long enough to split into two fragments, feed both into
    // the same overlap tracker to exercise overlap/duplicate/reordered states.
    if raw.len() >= 48 {
        let mid = raw.len() / 2;
        let af = if (selector & 0x02) != 0 {
            libc::AF_INET6
        } else {
            libc::AF_INET
        };
        for (idx, chunk) in [&raw[..mid], &raw[mid..]].iter().enumerate() {
            if let OverlapParse::Fragment(key, _proto, start, end, is_last) =
                overlap_parse(chunk, af)
            {
                let ts = 2_000_000_000u64 + (idx as u64) * 1_000_000;
                let _ = overlap_cache.check_and_record_fragment_detailed(
                    key,
                    start,
                    end,
                    is_last,
                    ts,
                    &drop_counter,
                );
            }
        }
    }
}

/// Target 3: RFC 5508 embedded ICMPv4/ICMPv6 parsing and NAT-reversal/SNAT
/// rewrite builders.
pub(crate) fn fuzz_icmp_embedded(data: &[u8]) {
    icmp_embed::fuzz_embedded_icmp(data);
}

/// Target 4: GRE, PPTP enhanced GRE, and WireGuard handshake/cookie/data
/// record framing parsers.
pub(crate) fn fuzz_tunnels(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let selector = data[0];
    let payload = &data[1..];
    let meta = synth_meta(selector, payload);

    // GRE / PPTP transit discriminator & outer datagram bounds.
    let outer_end = gre::outer_datagram_end(payload, meta).unwrap_or(payload.len());
    let gre_off = meta.l4_offset as usize;
    let _ = gre_discriminator::gre_transit_discriminator(payload, gre_off, outer_end);
    let _ = gre_discriminator::pptp_call_id(payload, gre_off, outer_end);
    // Also probe offset 0 directly so raw GRE headers without Eth/IP reach
    // every flag/version branch immediately.
    let _ = gre_discriminator::gre_transit_discriminator(payload, 0, payload.len());
    let _ = gre_discriminator::pptp_call_id(payload, 0, payload.len());

    // WireGuard transport-data, initiation (type 1), response (type 2), and
    // cookie-reply (type 3) parsers.
    let static_pub = [0x42u8; wg::WG_KEY_LEN];
    let mac1_key = wg::handshake::mac1_key_for(&static_pub);
    let aad_mac1 = [0x11u8; wg::WG_MAC_LEN];

    let _ = wg::framing::parse_data_header(payload);
    let _ = wg::handshake::parse_initiation_with_key(payload, &mac1_key);
    let _ = wg::handshake::parse_response_with_key(payload, &mac1_key);
    let _ = wg::cookie::CookieChecker::decrypt_cookie_reply(payload, &static_pub, &aad_mac1);

    // If payload looks like a full L2/IP/UDP frame, also feed its UDP payload
    // into the WireGuard parsers.
    if let Some(l4) = frame::frame_l4_offset(payload, meta.addr_family) {
        if let Some(udp_body) = payload.get(l4.saturating_add(8)..) {
            let _ = wg::framing::parse_data_header(udp_body);
            let _ = wg::handshake::parse_initiation_with_key(udp_body, &mac1_key);
            let _ = wg::handshake::parse_response_with_key(udp_body, &mac1_key);
            let _ = wg::cookie::CookieChecker::decrypt_cookie_reply(
                udp_body,
                &static_pub,
                &aad_mac1,
            );
        }
    }
}

fn fuzz_filter_state() -> &'static crate::filter::FilterState {
    static STATE: OnceLock<crate::filter::FilterState> = OnceLock::new();
    STATE.get_or_init(|| {
        let v4_filter = FirewallFilterSnapshot {
            name: "fuzz-v4".to_string(),
            family: "inet".to_string(),
            origin_family: String::new(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "deny-telnet".to_string(),
                    protocols: vec!["tcp".to_string()],
                    destination_ports: vec!["23".to_string()],
                    action: "discard".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "accept-all".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
        };
        let v6_filter = FirewallFilterSnapshot {
            name: "fuzz-v6".to_string(),
            family: "inet6".to_string(),
            origin_family: String::new(),
            terms: vec![
                FirewallTermSnapshot {
                    name: "deny-telnet6".to_string(),
                    protocols: vec!["tcp".to_string()],
                    destination_ports: vec!["23".to_string()],
                    action: "reject".to_string(),
                    ..Default::default()
                },
                FirewallTermSnapshot {
                    name: "accept-all6".to_string(),
                    action: "accept".to_string(),
                    ..Default::default()
                },
            ],
        };
        parse_filter_state(&[v4_filter, v6_filter], &[], &[], "fuzz-v4", "fuzz-v6")
            .expect("static fuzz filter snapshot must compile")
    })
}

/// Target 5: Stateless firewall filter evaluation, RFC 1071/1624 checksum
/// helpers, and forwarded-frame NAT rewrite builder.
pub(crate) fn fuzz_filter_nat(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let selector = data[0];
    let frame = &data[1..];
    let meta = synth_meta(selector, frame);

    // Checksum primitives on arbitrary byte slices.
    let _ = frame::checksum::checksum16(frame);
    let _ = frame::checksum::checksum16_ipv4(
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(198, 51, 100, 1),
        meta.protocol,
        frame,
    );
    let _ = frame::checksum::checksum16_ipv6(
        Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 2),
        meta.protocol,
        frame,
    );

    // Stateless filter evaluation using parsed flow fields and wire-derived
    // L4/fragment/TCP-flag/flex match extras.
    let filter_state = fuzz_filter_state();
    if let Some(flow) = frame::parse_session_flow_from_frame(frame, meta) {
        let extra = frame::term_match_extra_from_frame(frame, meta);
        let is_v6 = matches!(flow.src_ip, IpAddr::V6(_));
        let _ = evaluate_lo0_filter_counted(
            filter_state,
            is_v6,
            flow.src_ip,
            flow.dst_ip,
            flow.forward_key.protocol,
            flow.forward_key.src_port,
            flow.forward_key.dst_port,
            meta.dscp,
            extra,
            frame.len() as u64,
            None,
        );

        let mut nat = NatDecision::default();
        match flow.src_ip {
            IpAddr::V4(_) => {
                nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42)));
                nat.rewrite_src_port = Some(41234);
                if (selector & 0x08) != 0 {
                    nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40)));
                    nat.rewrite_dst_port = Some(8080);
                }
            }
            IpAddr::V6(_) => {
                nat.rewrite_src = Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 0x42)));
                nat.rewrite_src_port = Some(41234);
            }
        }
        let _ = frame::checksum::compute_ip_csum_delta(&flow, &nat);
        let _ = frame::checksum::compute_l4_csum_delta(&flow, &nat);

        let decision = SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 2,
                tx_ifindex: 2,
                tunnel_endpoint_id: 0,
                next_hop: Some(flow.dst_ip),
                neighbor_mac: Some([0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee]),
                src_mac: Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]),
                tx_vlan_id: if (selector & 0x10) != 0 { 200 } else { 0 },
                source_ifindex: 0,
                route_mtu: 1500,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat,
            install_table_domain: 0,
            install_table_check: 0,
        };
        let forwarding = ForwardingState::default();
        let mut out = vec![0u8; frame.len().saturating_add(64).max(128)];
        let _ = frame::build_forwarded_frame_into_from_frame(
            &mut out,
            frame,
            meta.into(),
            &decision,
            &forwarding,
            true,
            Some((flow.forward_key.src_port, flow.forward_key.dst_port)),
        );
    }
}
