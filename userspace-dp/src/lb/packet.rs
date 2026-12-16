//! Zero-panic L2/L3/L4 packet transformations for Maglev load-balancer modes:
//! - Cross-VLAN L2 header builder (`copy_frame_with_egress_l2_into`) enforcing
//!   IP-declared length, fragment rejection, and UMEM frame bounds.
//! - DSR-L2 (IPv4 & IPv6): L2 MAC + VLAN rewrite + TTL/hop-limit decrement; VIP dst IP preserved.
//! - DSR-Encap (IPv4-in-IPv4 proto=4 & IPv6-in-IPv6 next-header=41): IP-in-IP
//!   encapsulation with non-zero outer IPv4 ID (when DF=0), UMEM capacity guard,
//!   and outer MTU/PTB check.
//! - Stateful DNAT + optional SNAT/PAT (IPv4 & IPv6, forward & reverse): address
//!   and port rewrite with exact RFC 1624 incremental L3/L4 checksum updates,
//!   IPv6 extension-header `l4_off` support, and RFC 6935/6936 UDP zero-checksum
//!   preservation.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU16, Ordering};

const PROTO_IPIP: u8 = 4;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_IPV6_ENCAP: u8 = 41;

const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;

/// Default maximum wire frame size matching AF_XDP UMEM frame size (4096 B).
#[cfg(test)]
pub(crate) const LB_MAX_FRAME_SIZE: usize = 4096;

static OUTER_IPV4_ID: AtomicU16 = AtomicU16::new(1);

#[inline(always)]
fn next_outer_ipv4_id() -> u16 {
    loop {
        let id = OUTER_IPV4_ID.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LbPacketError {
    Truncated,
    Fragmented,
    TtlExpired,
    UnsupportedProtocol,
    MtuExceeded { needed: usize, mtu: u16 },
    FrameTooLarge { needed: usize, max: usize },
}

#[inline(always)]
fn csum_word_delta(sum: u32, old: u16, new: u16) -> u32 {
    sum + ((!u32::from(old)) & 0xffff) + u32::from(new)
}

#[inline(always)]
fn fold_csum_add(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[inline(always)]
fn apply_incremental_csum(old_csum: u16, delta_sum: u32, is_udp: bool) -> u16 {
    if is_udp && old_csum == 0 {
        // RFC 768 (IPv4) & RFC 6935/6936 / #19466 (IPv6 tunnel/zero-csum):
        // preserve stored 0x0000 UDP checksum rather than corrupting it.
        return 0;
    }
    let sum = ((!u32::from(old_csum)) & 0xffff) + delta_sum;
    let folded = !fold_csum_add(sum);
    if is_udp && folded == 0 {
        // Both RFC 768 (v4) and RFC 8200 §8.1 (v6) map computed 0x0000 -> 0xffff.
        0xffff
    } else {
        folded
    }
}

#[inline]
pub(crate) fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < hdr.len() {
        if i != 10 {
            sum += u32::from(u16::from_be_bytes([hdr[i], hdr[i + 1]]));
        }
        i += 2;
    }
    !fold_csum_add(sum)
}

#[inline]
fn ipv4_words(ip: Ipv4Addr) -> [u16; 2] {
    let o = ip.octets();
    [
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([o[2], o[3]]),
    ]
}

#[inline]
fn ipv6_words(ip: Ipv6Addr) -> [u16; 8] {
    let o = ip.octets();
    [
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([o[2], o[3]]),
        u16::from_be_bytes([o[4], o[5]]),
        u16::from_be_bytes([o[6], o[7]]),
        u16::from_be_bytes([o[8], o[9]]),
        u16::from_be_bytes([o[10], o[11]]),
        u16::from_be_bytes([o[12], o[13]]),
        u16::from_be_bytes([o[14], o[15]]),
    ]
}

/// Validate IP-declared L3 length and reject IPv4 fragments.
#[inline]
pub(crate) fn validated_l3_len(
    frame: &[u8],
    l3_off: usize,
    is_v6: bool,
) -> Result<usize, LbPacketError> {
    if l3_off < 14 {
        return Err(LbPacketError::Truncated);
    }
    if is_v6 {
        if frame.len() < l3_off + 40 {
            return Err(LbPacketError::Truncated);
        }
        let payload_len = u16::from_be_bytes([frame[l3_off + 4], frame[l3_off + 5]]) as usize;
        let l3_len = 40 + payload_len;
        if l3_off + l3_len > frame.len() {
            return Err(LbPacketError::Truncated);
        }
        Ok(l3_len)
    } else {
        if frame.len() < l3_off + 20 {
            return Err(LbPacketError::Truncated);
        }
        let ihl = ((frame[l3_off] & 0x0f) as usize) * 4;
        if ihl < 20 {
            return Err(LbPacketError::Truncated);
        }
        let frag_word = u16::from_be_bytes([frame[l3_off + 6], frame[l3_off + 7]]);
        if (frag_word & 0x3fff) != 0 {
            return Err(LbPacketError::Fragmented);
        }
        let total_len = u16::from_be_bytes([frame[l3_off + 2], frame[l3_off + 3]]) as usize;
        if total_len < ihl || l3_off + total_len > frame.len() {
            return Err(LbPacketError::Truncated);
        }
        Ok(total_len)
    }
}

/// Copy the validated L3 packet from `src[l3_off..l3_off + l3_len]` into `out`
/// with a freshly constructed Ethernet (+ optional 802.1Q VLAN) header matching
/// `dst_mac`, `src_mac`, and `egress_vlan_id`.
///
/// Reuses `out`'s existing capacity (zero heap allocation on warmed `PooledBuffer`),
/// handles untagged<->tagged and VLAN-A<->VLAN-B rewrites, trims L2 padding to
/// IP-declared length, and returns `(new_l3_off, l3_len)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn copy_frame_with_egress_l2_into(
    out: &mut Vec<u8>,
    src: &[u8],
    l3_off: usize,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    egress_vlan_id: u16,
    is_v6: bool,
    max_frame_size: usize,
) -> Result<(usize, usize), LbPacketError> {
    let l3_len = validated_l3_len(src, l3_off, is_v6)?;
    let new_l3_off = if egress_vlan_id > 0 { 18 } else { 14 };
    let total_frame_len = new_l3_off + l3_len;
    if total_frame_len > max_frame_size {
        return Err(LbPacketError::FrameTooLarge {
            needed: total_frame_len,
            max: max_frame_size,
        });
    }
    out.clear();
    if out.capacity() < total_frame_len {
        out.reserve(total_frame_len - out.capacity());
    }
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&src_mac);
    if egress_vlan_id > 0 {
        out.extend_from_slice(&0x8100u16.to_be_bytes());
        out.extend_from_slice(&(egress_vlan_id & 0x0fff).to_be_bytes());
    }
    let ethertype = if is_v6 { ETH_P_IPV6 } else { ETH_P_IPV4 };
    out.extend_from_slice(&ethertype.to_be_bytes());
    out.extend_from_slice(&src[l3_off..l3_off + l3_len]);
    Ok((new_l3_off, l3_len))
}

/// DSR-L2 in-place rewrite (IPv4 or IPv6):
/// Rewrites Ethernet dst MAC to backend MAC, src MAC to egress interface MAC,
/// and decrements TTL/hop-limit while keeping the VIP destination IP and L4
/// header intact.
pub(crate) fn rewrite_dsr_l2(
    frame: &mut [u8],
    l3_off: usize,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    is_v6: bool,
) -> Result<(), LbPacketError> {
    let _ = validated_l3_len(frame, l3_off, is_v6)?;
    if is_v6 {
        if frame[l3_off + 7] <= 1 {
            return Err(LbPacketError::TtlExpired);
        }
        frame[l3_off + 7] -= 1;
    } else {
        if frame[l3_off + 8] <= 1 {
            return Err(LbPacketError::TtlExpired);
        }
        frame[l3_off + 8] -= 1;
        let old_csum = u16::from_be_bytes([frame[l3_off + 10], frame[l3_off + 11]]);
        let sum = ((!u32::from(old_csum)) & 0xffff) + 0xfeff;
        let new_csum = !fold_csum_add(sum);
        frame[l3_off + 10..l3_off + 12].copy_from_slice(&new_csum.to_be_bytes());
    }
    frame[0..6].copy_from_slice(&dst_mac);
    frame[6..12].copy_from_slice(&src_mac);
    Ok(())
}

/// DSR-Encap IPv4-in-IPv4 (RFC 2003, protocol 4) into caller-provided buffer.
/// Wraps the inner IPv4 packet (with decremented TTL) in a new 20-byte outer
/// IPv4 header from `encap_src` to `backend_dst`, with Ethernet `dst_mac`/`src_mac`
/// and optional outer 802.1Q VLAN tag. Enforces `outer_mtu` and `max_frame_size`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encap_dsr_ipip_v4_into(
    out: &mut Vec<u8>,
    frame: &[u8],
    l3_off: usize,
    encap_src: Ipv4Addr,
    backend_dst: Ipv4Addr,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    egress_vlan_id: u16,
    outer_mtu: u16,
    max_frame_size: usize,
) -> Result<(), LbPacketError> {
    let inner_total_len = validated_l3_len(frame, l3_off, false)?;
    if frame[l3_off + 8] <= 1 {
        return Err(LbPacketError::TtlExpired);
    }
    let outer_l3_len = 20 + inner_total_len;
    if outer_l3_len > u16::MAX as usize {
        return Err(LbPacketError::MtuExceeded {
            needed: outer_l3_len,
            mtu: outer_mtu,
        });
    }
    if outer_mtu > 0 && outer_l3_len > outer_mtu as usize {
        return Err(LbPacketError::MtuExceeded {
            needed: outer_l3_len,
            mtu: outer_mtu,
        });
    }

    let eth_len = if egress_vlan_id > 0 { 18 } else { 14 };
    let wire_len = eth_len + outer_l3_len;
    if wire_len > max_frame_size {
        return Err(LbPacketError::FrameTooLarge {
            needed: wire_len,
            max: max_frame_size,
        });
    }

    out.clear();
    if out.capacity() < wire_len {
        out.reserve(wire_len - out.capacity());
    }
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&src_mac);
    if egress_vlan_id > 0 {
        out.extend_from_slice(&0x8100u16.to_be_bytes());
        out.extend_from_slice(&(egress_vlan_id & 0x0fff).to_be_bytes());
    }
    out.extend_from_slice(&ETH_P_IPV4.to_be_bytes());

    let inner_tos = frame[l3_off + 1];
    let inner_df = frame[l3_off + 6] & 0x40;
    let outer_id = if inner_df == 0 { next_outer_ipv4_id() } else { 0 };
    let mut outer_hdr = [0u8; 20];
    outer_hdr[0] = 0x45; // v4, IHL=5
    outer_hdr[1] = inner_tos;
    outer_hdr[2..4].copy_from_slice(&(outer_l3_len as u16).to_be_bytes());
    outer_hdr[4..6].copy_from_slice(&outer_id.to_be_bytes());
    outer_hdr[6] = inner_df;
    outer_hdr[8] = 64; // outer TTL
    outer_hdr[9] = PROTO_IPIP;
    outer_hdr[12..16].copy_from_slice(&encap_src.octets());
    outer_hdr[16..20].copy_from_slice(&backend_dst.octets());
    let outer_csum = ipv4_header_checksum(&outer_hdr);
    outer_hdr[10..12].copy_from_slice(&outer_csum.to_be_bytes());
    out.extend_from_slice(&outer_hdr);

    // Append inner IPv4 packet and decrement inner TTL + adjust inner header checksum.
    let inner_start = out.len();
    out.extend_from_slice(&frame[l3_off..l3_off + inner_total_len]);
    out[inner_start + 8] -= 1;
    let old_csum = u16::from_be_bytes([out[inner_start + 10], out[inner_start + 11]]);
    let sum = ((!u32::from(old_csum)) & 0xffff) + 0xfeff;
    let new_csum = !fold_csum_add(sum);
    out[inner_start + 10..inner_start + 12].copy_from_slice(&new_csum.to_be_bytes());

    Ok(())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn encap_dsr_ipip_v4(
    frame: &[u8],
    l3_off: usize,
    encap_src: Ipv4Addr,
    backend_dst: Ipv4Addr,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    egress_vlan_id: u16,
    outer_mtu: u16,
) -> Result<Vec<u8>, LbPacketError> {
    let mut out = Vec::new();
    encap_dsr_ipip_v4_into(
        &mut out,
        frame,
        l3_off,
        encap_src,
        backend_dst,
        dst_mac,
        src_mac,
        egress_vlan_id,
        outer_mtu,
        LB_MAX_FRAME_SIZE,
    )?;
    Ok(out)
}

/// DSR-Encap IPv6-in-IPv6 (RFC 2473, next-header 41) into caller-provided buffer.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encap_dsr_ipip_v6_into(
    out: &mut Vec<u8>,
    frame: &[u8],
    l3_off: usize,
    encap_src: Ipv6Addr,
    backend_dst: Ipv6Addr,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    egress_vlan_id: u16,
    outer_mtu: u16,
    max_frame_size: usize,
) -> Result<(), LbPacketError> {
    let inner_l3_len = validated_l3_len(frame, l3_off, true)?;
    if frame[l3_off + 7] <= 1 {
        return Err(LbPacketError::TtlExpired);
    }
    let outer_l3_len = 40 + inner_l3_len;
    if inner_l3_len > u16::MAX as usize {
        return Err(LbPacketError::MtuExceeded {
            needed: outer_l3_len,
            mtu: outer_mtu,
        });
    }
    if outer_mtu > 0 && outer_l3_len > outer_mtu as usize {
        return Err(LbPacketError::MtuExceeded {
            needed: outer_l3_len,
            mtu: outer_mtu,
        });
    }

    let eth_len = if egress_vlan_id > 0 { 18 } else { 14 };
    let wire_len = eth_len + outer_l3_len;
    if wire_len > max_frame_size {
        return Err(LbPacketError::FrameTooLarge {
            needed: wire_len,
            max: max_frame_size,
        });
    }

    out.clear();
    if out.capacity() < wire_len {
        out.reserve(wire_len - out.capacity());
    }
    out.extend_from_slice(&dst_mac);
    out.extend_from_slice(&src_mac);
    if egress_vlan_id > 0 {
        out.extend_from_slice(&0x8100u16.to_be_bytes());
        out.extend_from_slice(&(egress_vlan_id & 0x0fff).to_be_bytes());
    }
    out.extend_from_slice(&ETH_P_IPV6.to_be_bytes());

    let mut outer_hdr = [0u8; 40];
    // Copy version=6 + Traffic Class + Flow Label from inner header.
    outer_hdr[0..4].copy_from_slice(&frame[l3_off..l3_off + 4]);
    outer_hdr[0] = (outer_hdr[0] & 0x0f) | 0x60;
    outer_hdr[4..6].copy_from_slice(&(inner_l3_len as u16).to_be_bytes());
    outer_hdr[6] = PROTO_IPV6_ENCAP;
    outer_hdr[7] = 64; // outer hop limit
    outer_hdr[8..24].copy_from_slice(&encap_src.octets());
    outer_hdr[24..40].copy_from_slice(&backend_dst.octets());
    out.extend_from_slice(&outer_hdr);

    let inner_start = out.len();
    out.extend_from_slice(&frame[l3_off..l3_off + inner_l3_len]);
    out[inner_start + 7] -= 1;

    Ok(())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn encap_dsr_ipip_v6(
    frame: &[u8],
    l3_off: usize,
    encap_src: Ipv6Addr,
    backend_dst: Ipv6Addr,
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    egress_vlan_id: u16,
    outer_mtu: u16,
) -> Result<Vec<u8>, LbPacketError> {
    let mut out = Vec::new();
    encap_dsr_ipip_v6_into(
        &mut out,
        frame,
        l3_off,
        encap_src,
        backend_dst,
        dst_mac,
        src_mac,
        egress_vlan_id,
        outer_mtu,
        LB_MAX_FRAME_SIZE,
    )?;
    Ok(out)
}

/// Stateful DNAT/SNAT in-place rewrite for IPv4 TCP/UDP packets (used for both
/// forward DNAT and reverse un-DNAT). Validates IP-declared `total_len` bounds
/// and rejects fragments.
pub(crate) fn rewrite_dnat_v4(
    frame: &mut [u8],
    l3_off: usize,
    new_src: Option<Ipv4Addr>,
    new_dst: Option<Ipv4Addr>,
    new_sport: Option<u16>,
    new_dport: Option<u16>,
    decrement_ttl: bool,
) -> Result<(), LbPacketError> {
    let total_len = validated_l3_len(frame, l3_off, false)?;
    let declared_end = l3_off + total_len;
    let ihl = ((frame[l3_off] & 0x0f) as usize) * 4;
    let proto = frame[l3_off + 9];
    let l4_csum_rel = match proto {
        PROTO_TCP => 16usize,
        PROTO_UDP => 6usize,
        _ => return Err(LbPacketError::UnsupportedProtocol),
    };
    let l4_off = l3_off + ihl;
    if declared_end < l4_off + l4_csum_rel + 2 {
        return Err(LbPacketError::Truncated);
    }
    if decrement_ttl && frame[l3_off + 8] <= 1 {
        return Err(LbPacketError::TtlExpired);
    }

    let mut ip_delta: u32 = 0;
    let mut l4_delta: u32 = 0;

    if let Some(ns) = new_src {
        let old_src = Ipv4Addr::new(
            frame[l3_off + 12],
            frame[l3_off + 13],
            frame[l3_off + 14],
            frame[l3_off + 15],
        );
        if old_src != ns {
            for (ow, nw) in ipv4_words(old_src).into_iter().zip(ipv4_words(ns)) {
                ip_delta = csum_word_delta(ip_delta, ow, nw);
                l4_delta = csum_word_delta(l4_delta, ow, nw);
            }
            frame[l3_off + 12..l3_off + 16].copy_from_slice(&ns.octets());
        }
    }
    if let Some(nd) = new_dst {
        let old_dst = Ipv4Addr::new(
            frame[l3_off + 16],
            frame[l3_off + 17],
            frame[l3_off + 18],
            frame[l3_off + 19],
        );
        if old_dst != nd {
            for (ow, nw) in ipv4_words(old_dst).into_iter().zip(ipv4_words(nd)) {
                ip_delta = csum_word_delta(ip_delta, ow, nw);
                l4_delta = csum_word_delta(l4_delta, ow, nw);
            }
            frame[l3_off + 16..l3_off + 20].copy_from_slice(&nd.octets());
        }
    }
    if let Some(nsp) = new_sport {
        let old_sp = u16::from_be_bytes([frame[l4_off], frame[l4_off + 1]]);
        if old_sp != nsp {
            l4_delta = csum_word_delta(l4_delta, old_sp, nsp);
            frame[l4_off..l4_off + 2].copy_from_slice(&nsp.to_be_bytes());
        }
    }
    if let Some(ndp) = new_dport {
        let old_dp = u16::from_be_bytes([frame[l4_off + 2], frame[l4_off + 3]]);
        if old_dp != ndp {
            l4_delta = csum_word_delta(l4_delta, old_dp, ndp);
            frame[l4_off + 2..l4_off + 4].copy_from_slice(&ndp.to_be_bytes());
        }
    }
    if decrement_ttl {
        frame[l3_off + 8] -= 1;
        ip_delta += 0xfeff;
    }

    if ip_delta != 0 {
        let old_ip_csum = u16::from_be_bytes([frame[l3_off + 10], frame[l3_off + 11]]);
        let sum = ((!u32::from(old_ip_csum)) & 0xffff) + ip_delta;
        let new_ip_csum = !fold_csum_add(sum);
        frame[l3_off + 10..l3_off + 12].copy_from_slice(&new_ip_csum.to_be_bytes());
    }
    if l4_delta != 0 {
        let csum_pos = l4_off + l4_csum_rel;
        let old_l4 = u16::from_be_bytes([frame[csum_pos], frame[csum_pos + 1]]);
        let new_l4 = apply_incremental_csum(old_l4, l4_delta, proto == PROTO_UDP);
        frame[csum_pos..csum_pos + 2].copy_from_slice(&new_l4.to_be_bytes());
    }
    Ok(())
}

/// Stateful DNAT/SNAT in-place rewrite for IPv6 TCP/UDP packets (forward & reverse).
/// Accepts caller-parsed `l4_off` and `proto` so IPv6 extension headers are handled
/// accurately; validates `l4_off >= l3_off + 40` and IP-declared payload length.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rewrite_dnat_v6_at(
    frame: &mut [u8],
    l3_off: usize,
    l4_off: usize,
    proto: u8,
    new_src: Option<Ipv6Addr>,
    new_dst: Option<Ipv6Addr>,
    new_sport: Option<u16>,
    new_dport: Option<u16>,
    decrement_hop_limit: bool,
) -> Result<(), LbPacketError> {
    let l3_len = validated_l3_len(frame, l3_off, true)?;
    let declared_end = l3_off + l3_len;
    let l4_csum_rel = match proto {
        PROTO_TCP => 16usize,
        PROTO_UDP => 6usize,
        _ => return Err(LbPacketError::UnsupportedProtocol),
    };
    if l4_off < l3_off + 40 || declared_end < l4_off + l4_csum_rel + 2 {
        return Err(LbPacketError::Truncated);
    }
    if decrement_hop_limit && frame[l3_off + 7] <= 1 {
        return Err(LbPacketError::TtlExpired);
    }

    let mut l4_delta: u32 = 0;

    if let Some(ns) = new_src {
        let old_src = Ipv6Addr::from(
            <[u8; 16]>::try_from(&frame[l3_off + 8..l3_off + 24])
                .map_err(|_| LbPacketError::Truncated)?,
        );
        if old_src != ns {
            for (ow, nw) in ipv6_words(old_src).into_iter().zip(ipv6_words(ns)) {
                l4_delta = csum_word_delta(l4_delta, ow, nw);
            }
            frame[l3_off + 8..l3_off + 24].copy_from_slice(&ns.octets());
        }
    }
    if let Some(nd) = new_dst {
        let old_dst = Ipv6Addr::from(
            <[u8; 16]>::try_from(&frame[l3_off + 24..l3_off + 40])
                .map_err(|_| LbPacketError::Truncated)?,
        );
        if old_dst != nd {
            for (ow, nw) in ipv6_words(old_dst).into_iter().zip(ipv6_words(nd)) {
                l4_delta = csum_word_delta(l4_delta, ow, nw);
            }
            frame[l3_off + 24..l3_off + 40].copy_from_slice(&nd.octets());
        }
    }
    if let Some(nsp) = new_sport {
        let old_sp = u16::from_be_bytes([frame[l4_off], frame[l4_off + 1]]);
        if old_sp != nsp {
            l4_delta = csum_word_delta(l4_delta, old_sp, nsp);
            frame[l4_off..l4_off + 2].copy_from_slice(&nsp.to_be_bytes());
        }
    }
    if let Some(ndp) = new_dport {
        let old_dp = u16::from_be_bytes([frame[l4_off + 2], frame[l4_off + 3]]);
        if old_dp != ndp {
            l4_delta = csum_word_delta(l4_delta, old_dp, ndp);
            frame[l4_off + 2..l4_off + 4].copy_from_slice(&ndp.to_be_bytes());
        }
    }
    if decrement_hop_limit {
        frame[l3_off + 7] -= 1;
    }

    if l4_delta != 0 {
        let csum_pos = l4_off + l4_csum_rel;
        let old_l4 = u16::from_be_bytes([frame[csum_pos], frame[csum_pos + 1]]);
        let new_l4 = apply_incremental_csum(old_l4, l4_delta, proto == PROTO_UDP);
        frame[csum_pos..csum_pos + 2].copy_from_slice(&new_l4.to_be_bytes());
    }
    Ok(())
}

/// Convenience wrapper for simple IPv6 packets with no extension headers.
#[cfg(test)]
pub(crate) fn rewrite_dnat_v6(
    frame: &mut [u8],
    l3_off: usize,
    new_src: Option<Ipv6Addr>,
    new_dst: Option<Ipv6Addr>,
    new_sport: Option<u16>,
    new_dport: Option<u16>,
    decrement_hop_limit: bool,
) -> Result<(), LbPacketError> {
    if frame.len() < l3_off + 40 {
        return Err(LbPacketError::Truncated);
    }
    let proto = frame[l3_off + 6];
    rewrite_dnat_v6_at(
        frame,
        l3_off,
        l3_off + 40,
        proto,
        new_src,
        new_dst,
        new_sport,
        new_dport,
        decrement_hop_limit,
    )
}

/// Extract TCP flags byte at validated `l4_off` if `proto == TCP` and `l4_off`
/// lies past the minimum IP header (`>= l3_off + 20`) within `frame`.
#[inline(always)]
pub(crate) fn tcp_flags_at(frame: &[u8], l3_off: usize, l4_off: usize, proto: u8) -> u8 {
    if proto == PROTO_TCP && l4_off >= l3_off.saturating_add(20) && frame.len() >= l4_off + 14 {
        frame[l4_off + 13]
    } else {
        0
    }
}
