//! Userspace BVI ARP & IPv6 NDP Neighbor Solicitation responder helpers (#19575).
//!
//! Synthesizes untagged Ethernet ARP Reply and ICMPv6 Neighbor Advertisement
//! frames for `irb.<unit>` BVI addresses. Callers always route the resulting
//! untagged frame through `prepare_egress_member` so member egress L2 ACLs,
//! `egress_vlan_rewrite`, trunk `native_vlan_id`, MTU, and `link_up` apply
//! uniformly.

use super::fib::mac_is_learnable;
use super::vlan::inspect_outer_l2;
use std::net::{Ipv4Addr, Ipv6Addr};

const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const IPV6_HDR_LEN: usize = 40;
const PROTO_ICMPV6: u8 = 58;
const ICMPV6_NEIGHBOR_SOLICITATION: u8 = 135;
const ICMPV6_NEIGHBOR_ADVERTISEMENT: u8 = 136;
const NDP_OPT_SOURCE_LLADDR: u8 = 1;
const NDP_OPT_TARGET_LLADDR: u8 = 2;

/// Parsed ARP Request (opcode 1, Ethernet + IPv4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ArpRequestInfo {
    pub(crate) sender_mac: [u8; 6],
    pub(crate) sender_ip: Ipv4Addr,
    pub(crate) target_ip: Ipv4Addr,
}

/// Parsed IPv6 NDP Neighbor Solicitation (ICMPv6 type 135, hop limit 255).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NdpSolicitationInfo {
    pub(crate) sender_mac: [u8; 6],
    pub(crate) src_ip: Ipv6Addr,
    pub(crate) target_ip: Ipv6Addr,
}

/// Parse an ARP Request from an Ethernet frame (with optional single 802.1Q/802.1ad tag).
pub(crate) fn parse_arp_request_for_ip(frame: &[u8]) -> Option<ArpRequestInfo> {
    let (_, _, _, l3_off) = inspect_outer_l2(frame)?;
    let et = u16::from_be_bytes([frame[l3_off - 2], frame[l3_off - 1]]);
    if et != ETHERTYPE_ARP {
        return None;
    }
    let arp = frame.get(l3_off..l3_off + 28)?;
    let htype = u16::from_be_bytes([arp[0], arp[1]]);
    let ptype = u16::from_be_bytes([arp[2], arp[3]]);
    let hlen = arp[4];
    let plen = arp[5];
    let oper = u16::from_be_bytes([arp[6], arp[7]]);
    if htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4 || oper != 1 {
        return None;
    }
    let mut sender_mac = [0u8; 6];
    sender_mac.copy_from_slice(&arp[8..14]);
    let sender_ip = Ipv4Addr::new(arp[14], arp[15], arp[16], arp[17]);
    let target_ip = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
    Some(ArpRequestInfo {
        sender_mac,
        sender_ip,
        target_ip,
    })
}

/// Build an untagged ARP Reply Ethernet frame (42 bytes) from the BVI to `req.sender_mac`.
/// Caller must validate `mac_is_learnable(req.sender_mac)` and pass through `prepare_egress_member`.
pub(crate) fn build_untagged_arp_reply_for_bvi(
    req: ArpRequestInfo,
    bvi_mac: [u8; 6],
    bvi_ip: Ipv4Addr,
) -> [u8; 42] {
    let mut frame = [0u8; 42];
    frame[0..6].copy_from_slice(&req.sender_mac);
    frame[6..12].copy_from_slice(&bvi_mac);
    frame[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes()); // HTYPE Ethernet
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // PTYPE IPv4
    frame[18] = 6; // HLEN
    frame[19] = 4; // PLEN
    frame[20..22].copy_from_slice(&2u16.to_be_bytes()); // OPER Reply
    frame[22..28].copy_from_slice(&bvi_mac);
    frame[28..32].copy_from_slice(&bvi_ip.octets());
    frame[32..38].copy_from_slice(&req.sender_mac);
    frame[38..42].copy_from_slice(&req.sender_ip.octets());
    frame
}

/// Parse an IPv6 NDP Neighbor Solicitation (ICMPv6 type 135, code 0, hop limit 255).
pub(crate) fn parse_ndp_solicitation(frame: &[u8]) -> Option<NdpSolicitationInfo> {
    let (_, _, _, l3_off) = inspect_outer_l2(frame)?;
    let et = u16::from_be_bytes([frame[l3_off - 2], frame[l3_off - 1]]);
    if et != ETHERTYPE_IPV6 {
        return None;
    }
    let ip6 = frame.get(l3_off..l3_off + IPV6_HDR_LEN)?;
    if (ip6[0] >> 4) != 6 || ip6[6] != PROTO_ICMPV6 || ip6[7] != 255 {
        return None;
    }
    let payload_len = u16::from_be_bytes([ip6[4], ip6[5]]) as usize;
    if payload_len < 24 {
        return None;
    }
    let icmp = frame.get(l3_off + IPV6_HDR_LEN..l3_off + IPV6_HDR_LEN + payload_len)?;
    if icmp[0] != ICMPV6_NEIGHBOR_SOLICITATION || icmp[1] != 0 {
        return None;
    }
    let src_ip = Ipv6Addr::from(<[u8; 16]>::try_from(&ip6[8..24]).ok()?);
    let target_ip = Ipv6Addr::from(<[u8; 16]>::try_from(&icmp[8..24]).ok()?);
    if target_ip.is_multicast() {
        return None;
    }
    let mut eth_src = [0u8; 6];
    eth_src.copy_from_slice(&frame[6..12]);

    // Extract Source Link-Layer Address option (type 1, length 1 = 8 bytes) if present.
    let mut sender_mac = eth_src;
    let mut opt_off = 24usize;
    while opt_off + 2 <= icmp.len() {
        let opt_type = icmp[opt_off];
        let opt_len = (icmp[opt_off + 1] as usize) * 8;
        if opt_len == 0 || opt_off + opt_len > icmp.len() {
            return None;
        }
        if opt_type == NDP_OPT_SOURCE_LLADDR && opt_len >= 8 {
            sender_mac.copy_from_slice(&icmp[opt_off + 2..opt_off + 8]);
            break;
        }
        opt_off += opt_len;
    }
    if !mac_is_learnable(sender_mac) {
        return None;
    }
    Some(NdpSolicitationInfo {
        sender_mac,
        src_ip,
        target_ip,
    })
}

/// Parsed IPv6 NDP Neighbor Advertisement (ICMPv6 type 136, hop limit 255).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NdpAdvertInfo {
    pub(crate) target_ip: Ipv6Addr,
    pub(crate) target_mac: [u8; 6],
}

/// Parse an IPv6 NDP Neighbor Advertisement (ICMPv6 type 136, code 0, hop limit 255)
/// carrying a learnable Target Link-Layer Address option (type 2) or Ethernet source MAC.
pub(crate) fn parse_ndp_advert_for_bvi(frame: &[u8]) -> Option<NdpAdvertInfo> {
    let (_, _, _, l3_off) = inspect_outer_l2(frame)?;
    let et = u16::from_be_bytes([frame[l3_off - 2], frame[l3_off - 1]]);
    if et != ETHERTYPE_IPV6 {
        return None;
    }
    let ip6 = frame.get(l3_off..l3_off + IPV6_HDR_LEN)?;
    if (ip6[0] >> 4) != 6 || ip6[6] != PROTO_ICMPV6 || ip6[7] != 255 {
        return None;
    }
    let payload_len = u16::from_be_bytes([ip6[4], ip6[5]]) as usize;
    if payload_len < 24 {
        return None;
    }
    let icmp = frame.get(l3_off + IPV6_HDR_LEN..l3_off + IPV6_HDR_LEN + payload_len)?;
    if icmp[0] != ICMPV6_NEIGHBOR_ADVERTISEMENT || icmp[1] != 0 {
        return None;
    }
    let target_ip = Ipv6Addr::from(<[u8; 16]>::try_from(&icmp[8..24]).ok()?);
    if target_ip.is_unspecified() || target_ip.is_multicast() {
        return None;
    }
    let mut target_mac = [0u8; 6];
    target_mac.copy_from_slice(&frame[6..12]);
    let mut opt_off = 24usize;
    while opt_off + 2 <= icmp.len() {
        let opt_type = icmp[opt_off];
        let opt_len = (icmp[opt_off + 1] as usize) * 8;
        if opt_len == 0 || opt_off + opt_len > icmp.len() {
            return None;
        }
        if opt_type == NDP_OPT_TARGET_LLADDR && opt_len >= 8 {
            target_mac.copy_from_slice(&icmp[opt_off + 2..opt_off + 8]);
            break;
        }
        opt_off += opt_len;
    }
    if !mac_is_learnable(target_mac) {
        return None;
    }
    Some(NdpAdvertInfo {
        target_ip,
        target_mac,
    })
}

/// Build an untagged IPv6 NDP Neighbor Advertisement Ethernet frame (86 bytes) from the BVI.
/// Sets Router (0x80) + Override (0x20), plus Solicited (0x40) when `req.src_ip` is specified.
pub(crate) fn build_untagged_ndp_advert_for_bvi(
    req: NdpSolicitationInfo,
    bvi_mac: [u8; 6],
) -> [u8; 86] {
    let mut frame = [0u8; 86];
    let is_dad = req.src_ip.is_unspecified();
    let dst_mac = if is_dad {
        [0x33, 0x33, 0x00, 0x00, 0x00, 0x01] // ff02::1 all-nodes multicast
    } else {
        req.sender_mac
    };
    let dst_ip = if is_dad {
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)
    } else {
        req.src_ip
    };

    // Ethernet header (14 bytes)
    frame[0..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(&bvi_mac);
    frame[12..14].copy_from_slice(&ETHERTYPE_IPV6.to_be_bytes());

    // IPv6 header (40 bytes, payload_len = 32)
    frame[14] = 0x60;
    frame[18..20].copy_from_slice(&32u16.to_be_bytes());
    frame[20] = PROTO_ICMPV6;
    frame[21] = 255; // RFC 4861 hop limit
    frame[22..38].copy_from_slice(&req.target_ip.octets());
    frame[38..54].copy_from_slice(&dst_ip.octets());

    // ICMPv6 Neighbor Advertisement (24 bytes) + Target Link-Layer Address option (8 bytes)
    frame[54] = ICMPV6_NEIGHBOR_ADVERTISEMENT;
    frame[55] = 0; // code
    frame[58] = if is_dad { 0xA0 } else { 0xE0 }; // Router + (Solicited?) + Override
    frame[62..78].copy_from_slice(&req.target_ip.octets());
    frame[78] = NDP_OPT_TARGET_LLADDR;
    frame[79] = 1; // length in units of 8 octets
    frame[80..86].copy_from_slice(&bvi_mac);

    let csum = icmpv6_checksum(req.target_ip, dst_ip, &frame[54..86]);
    frame[56..58].copy_from_slice(&csum.to_be_bytes());
    frame
}

fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmp: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in src.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    sum += icmp.len() as u32;
    sum += u32::from(PROTO_ICMPV6);
    for chunk in icmp.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if icmp.len() % 2 == 1 {
        sum += u32::from(icmp[icmp.len() - 1]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
