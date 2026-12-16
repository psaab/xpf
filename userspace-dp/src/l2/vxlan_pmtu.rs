//! Path MTU Discovery (ICMPv4 Frag Needed / ICMPv6 Packet Too Big) for
//! IRB/BVI L3 -> VXLAN routed packets (#19576).
//!
//! When an IRB/BVI routes an L3 packet into a VXLAN-backed bridge domain and the
//! encapsulated outer packet exceeds the underlay interface MTU, the router MUST
//! inform the inner sender:
//! - IPv4 (with DF set): ICMPv4 Destination Unreachable / Fragmentation Needed
//!   (Type 3, Code 4, Next-Hop MTU = `underlay_mtu - outer_overhead`).
//! - IPv6: ICMPv6 Packet Too Big (Type 2, Code 0, MTU = `underlay_mtu - outer_overhead`).
//!
//! Enforces:
//! - RFC 1812 §4.3.2.7 & RFC 4443 §2.4 suppression (never reply to ICMP errors,
//!   non-first fragments, broadcast/multicast/unspecified addresses).
//! - Router-local source IP only (never peer-owned HA VIPs).
//! - HA active-RG gating (standby drops cleanly, emits nothing).
//! - Per-zone rate limiting (caller supplies rate-limit predicate).

use super::vxlan::{
    fold_ones_complement, inner_l3_offset, ipv4_header_checksum, ones_complement_add_bytes,
};
#[cfg(test)]
use super::vxlan::{VXLAN_IPV4_OVERHEAD, VXLAN_IPV6_OVERHEAD};
use crate::afxdp::cos::redirect_pool::{PooledBuffer, checkout_with_capacity};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const ETH_HDR_LEN: usize = 14;
const VLAN_TAG_LEN: usize = 4;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_VLAN: u16 = 0x8100;
const IPPROTO_ICMP: u8 = 1;
const IPPROTO_ICMPV6: u8 = 58;
const IPPROTO_IPV6_FRAG: u8 = 44;

/// Compute total outer VXLAN overhead in bytes subtracted from underlay MTU:
/// 50B for IPv4 underlay, 70B for IPv6 underlay, plus outer 802.1Q VLAN (4B) if present,
/// plus any inner VLAN tag bytes (4B per tag).
#[cfg(test)]
#[inline]
pub(crate) fn vxlan_outer_overhead(
    underlay_is_v6: bool,
    outer_has_vlan: bool,
    inner_vlan_bytes: usize,
) -> usize {
    let base = if underlay_is_v6 {
        VXLAN_IPV6_OVERHEAD
    } else {
        VXLAN_IPV4_OVERHEAD
    };
    base + if outer_has_vlan { VLAN_TAG_LEN } else { 0 } + inner_vlan_bytes
}

/// Effective post-encap inner L3 MTU for a VXLAN-backed bridge domain.
#[cfg(test)]
#[inline]
pub(crate) fn effective_vxlan_inner_mtu(
    underlay_mtu: usize,
    underlay_is_v6: bool,
    outer_has_vlan: bool,
    inner_vlan_bytes: usize,
) -> usize {
    underlay_mtu.saturating_sub(vxlan_outer_overhead(
        underlay_is_v6,
        outer_has_vlan,
        inner_vlan_bytes,
    ))
}

/// Parameters for building a VXLAN PMTU ICMP reply back to the original sender.
#[derive(Clone, Copy, Debug)]
pub(crate) struct VxlanPmtuReplyParams {
    pub(crate) reply_src_mac: [u8; 6],
    pub(crate) reply_dst_mac: [u8; 6],
    pub(crate) reply_vlan_id: u16,
    pub(crate) router_local_v4: Option<Ipv4Addr>,
    pub(crate) router_local_v6: Option<Ipv6Addr>,
    pub(crate) effective_inner_mtu: u32,
}

/// Inspect `trigger_frame` (the original ingress Ethernet frame that was routed into BVI->VXLAN)
/// and construct an ICMPv4 Fragmentation Needed (Type 3 Code 4) or ICMPv6 Packet Too Big
/// (Type 2 Code 0) reply into a [`PooledBuffer`] if RFC 1812/4443 and `rate_limit_ok` permit it.
pub(crate) fn build_vxlan_pmtu_icmp_reply(
    trigger_frame: &[u8],
    params: VxlanPmtuReplyParams,
    rate_limit_ok: impl FnOnce(IpAddr) -> bool,
) -> Option<PooledBuffer> {
    let (l3_off, eth_type) = inner_l3_offset(trigger_frame);
    match eth_type {
        ETHERTYPE_IPV4 => build_vxlan_frag_needed_v4(
            trigger_frame,
            l3_off,
            params,
            rate_limit_ok,
        ),
        ETHERTYPE_IPV6 => build_vxlan_packet_too_big_v6(
            trigger_frame,
            l3_off,
            params,
            rate_limit_ok,
        ),
        _ => None,
    }
}

fn icmp4_error_suppressed(ip: &[u8], ihl: usize) -> bool {
    if ip.len() < 20 || ihl < 20 || ip.len() < ihl {
        return true;
    }
    let frag = u16::from_be_bytes([ip[6], ip[7]]);
    // RFC 1812 §4.3.2.7: never reply to non-first fragment; Frag Needed requires DF set.
    if (frag & 0x1fff) != 0 || (frag & 0x4000) == 0 {
        return true;
    }
    let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    if src.is_unspecified()
        || src.is_multicast()
        || src.is_broadcast()
        || src.is_loopback()
        || dst.is_multicast()
        || dst.is_broadcast()
        || dst.is_unspecified()
    {
        return true;
    }
    // Never send ICMP error in response to an ICMP error message (Types 3, 4, 5, 11, 12).
    if ip[9] == IPPROTO_ICMP && ip.len() > ihl {
        let icmp_type = ip[ihl];
        if matches!(icmp_type, 3 | 4 | 5 | 11 | 12) {
            return true;
        }
    }
    false
}

fn build_vxlan_frag_needed_v4(
    trigger_frame: &[u8],
    l3_off: usize,
    params: VxlanPmtuReplyParams,
    rate_limit_ok: impl FnOnce(IpAddr) -> bool,
) -> Option<PooledBuffer> {
    if trigger_frame.len() < l3_off + 20 || (trigger_frame[l3_off] >> 4) != 4 {
        return None;
    }
    let orig_ip = &trigger_frame[l3_off..];
    let ihl = ((orig_ip[0] & 0x0f) as usize) * 4;
    if icmp4_error_suppressed(orig_ip, ihl) {
        return None;
    }
    let our_ip = params.router_local_v4?;
    if our_ip.is_unspecified() || our_ip.is_multicast() {
        return None;
    }
    let mtu = params.effective_inner_mtu.clamp(68, u16::MAX as u32) as u16;
    let orig_src = Ipv4Addr::new(orig_ip[12], orig_ip[13], orig_ip[14], orig_ip[15]);
    if !rate_limit_ok(IpAddr::V4(orig_src)) {
        return None;
    }

    // Quote original IPv4 header + up to 8 bytes of L4 payload (RFC 792 / RFC 1191).
    let ip_total = u16::from_be_bytes([orig_ip[2], orig_ip[3]]) as usize;
    let avail = orig_ip.len().min(ip_total.max(ihl));
    let quote_len = (ihl + 8).min(avail);
    let icmp_len = 8 + quote_len;
    let ip_len = 20 + icmp_len;
    let l2_len = ETH_HDR_LEN + if params.reply_vlan_id > 0 { VLAN_TAG_LEN } else { 0 };
    let total_len = l2_len + ip_len;

    let mut pooled = checkout_with_capacity(total_len);
    pooled.buf.resize(total_len, 0);
    let buf = pooled.buf.as_mut_slice();

    write_reply_eth_hdr(buf, params.reply_dst_mac, params.reply_src_mac, params.reply_vlan_id, ETHERTYPE_IPV4);

    // IPv4 header.
    let ip = &mut buf[l2_len..l2_len + 20];
    ip[0] = 0x45;
    ip[1] = 0x00;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = IPPROTO_ICMP;
    ip[10..12].copy_from_slice(&0u16.to_be_bytes());
    ip[12..16].copy_from_slice(&our_ip.octets());
    ip[16..20].copy_from_slice(&orig_src.octets());
    let ip_csum = ipv4_header_checksum(ip);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // ICMPv4 Type 3 (Destination Unreachable), Code 4 (Fragmentation Needed), Next-Hop MTU.
    let icmp = &mut buf[l2_len + 20..total_len];
    icmp[0] = 3;
    icmp[1] = 4;
    icmp[2..4].copy_from_slice(&0u16.to_be_bytes());
    icmp[4..6].copy_from_slice(&0u16.to_be_bytes());
    icmp[6..8].copy_from_slice(&mtu.to_be_bytes());
    icmp[8..8 + quote_len].copy_from_slice(&orig_ip[..quote_len]);
    let icmp_csum = fold_ones_complement(ones_complement_add_bytes(0, icmp));
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());

    Some(pooled)
}

fn icmp6_error_suppressed(ip6: &[u8]) -> bool {
    if ip6.len() < 40 || (ip6[0] >> 4) != 6 {
        return true;
    }
    let mut s = [0u8; 16];
    let mut d = [0u8; 16];
    s.copy_from_slice(&ip6[8..24]);
    d.copy_from_slice(&ip6[24..40]);
    let src = Ipv6Addr::from(s);
    let dst = Ipv6Addr::from(d);
    if src.is_unspecified()
        || src.is_multicast()
        || src.is_loopback()
        || dst.is_unspecified()
        || dst.is_multicast()
    {
        return true;
    }
    // Walk IPv6 extension headers (RFC 8200) to catch non-first fragments and
    // RFC 4443 §2.4 ICMPv6 error messages hidden behind Hop-by-Hop / Routing /
    // Destination-Options / first-Fragment headers.
    let mut next_hdr = ip6[6];
    let mut off = 40usize;
    for _ in 0..8 {
        match next_hdr {
            0 | 43 | 60 => {
                if off + 8 > ip6.len() {
                    return true;
                }
                let hdr_len = (ip6[off + 1] as usize + 1) * 8;
                if off + hdr_len > ip6.len() {
                    return true;
                }
                next_hdr = ip6[off];
                off += hdr_len;
            }
            IPPROTO_IPV6_FRAG => {
                if off + 8 > ip6.len() {
                    return true;
                }
                let frag_off_flags = u16::from_be_bytes([ip6[off + 2], ip6[off + 3]]);
                if (frag_off_flags & 0xfff8) != 0 {
                    return true;
                }
                next_hdr = ip6[off];
                off += 8;
            }
            IPPROTO_ICMPV6 => {
                if off < ip6.len() && ip6[off] < 128 {
                    return true;
                }
                return false;
            }
            _ => return false,
        }
    }
    false
}

fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmp6: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = ones_complement_add_bytes(sum, &src.octets());
    sum = ones_complement_add_bytes(sum, &dst.octets());
    let len = icmp6.len() as u32;
    sum += (len >> 16) & 0xffff;
    sum += len & 0xffff;
    sum += u32::from(IPPROTO_ICMPV6);
    sum = ones_complement_add_bytes(sum, icmp6);
    fold_ones_complement(sum)
}

fn build_vxlan_packet_too_big_v6(
    trigger_frame: &[u8],
    l3_off: usize,
    params: VxlanPmtuReplyParams,
    rate_limit_ok: impl FnOnce(IpAddr) -> bool,
) -> Option<PooledBuffer> {
    if trigger_frame.len() < l3_off + 40 {
        return None;
    }
    let orig_ip6 = &trigger_frame[l3_off..];
    if icmp6_error_suppressed(orig_ip6) {
        return None;
    }
    let our_ip = params.router_local_v6?;
    if our_ip.is_unspecified() || our_ip.is_multicast() {
        return None;
    }
    let mut s = [0u8; 16];
    s.copy_from_slice(&orig_ip6[8..24]);
    let orig_src = Ipv6Addr::from(s);
    if !rate_limit_ok(IpAddr::V6(orig_src)) {
        return None;
    }

    // RFC 4443 §3.2: Packet Too Big MTU (at least 1280 per RFC 8200, or effective inner MTU).
    let mtu = params.effective_inner_mtu.max(1280);
    let orig_payload_len = u16::from_be_bytes([orig_ip6[4], orig_ip6[5]]) as usize;
    let avail = orig_ip6.len().min(40 + orig_payload_len);
    let max_quote = 1280 - 40 - 8;
    let quote_len = avail.min(max_quote);
    let icmp_len = 8 + quote_len;
    let l2_len = ETH_HDR_LEN + if params.reply_vlan_id > 0 { VLAN_TAG_LEN } else { 0 };
    let total_len = l2_len + 40 + icmp_len;

    let mut pooled = checkout_with_capacity(total_len);
    pooled.buf.resize(total_len, 0);
    let buf = pooled.buf.as_mut_slice();

    write_reply_eth_hdr(buf, params.reply_dst_mac, params.reply_src_mac, params.reply_vlan_id, ETHERTYPE_IPV6);

    let ip6 = &mut buf[l2_len..l2_len + 40];
    ip6[0] = 0x60;
    ip6[1] = 0;
    ip6[2] = 0;
    ip6[3] = 0;
    ip6[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    ip6[6] = IPPROTO_ICMPV6;
    ip6[7] = 64;
    ip6[8..24].copy_from_slice(&our_ip.octets());
    ip6[24..40].copy_from_slice(&orig_src.octets());

    let icmp = &mut buf[l2_len + 40..total_len];
    icmp[0] = 2; // Packet Too Big
    icmp[1] = 0; // Code 0
    icmp[2..4].copy_from_slice(&0u16.to_be_bytes());
    icmp[4..8].copy_from_slice(&mtu.to_be_bytes());
    icmp[8..8 + quote_len].copy_from_slice(&orig_ip6[..quote_len]);
    let csum = icmpv6_checksum(our_ip, orig_src, icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());

    Some(pooled)
}

fn write_reply_eth_hdr(
    buf: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: u16,
    ethertype: u16,
) {
    buf[0..6].copy_from_slice(&dst_mac);
    buf[6..12].copy_from_slice(&src_mac);
    if vlan_id > 0 {
        buf[12..14].copy_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
        buf[14..16].copy_from_slice(&(vlan_id & 0x0FFF).to_be_bytes());
        buf[16..18].copy_from_slice(&ethertype.to_be_bytes());
    } else {
        buf[12..14].copy_from_slice(&ethertype.to_be_bytes());
    }
}
