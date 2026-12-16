//! Cold-path ICMPv4 Fragmentation Needed (type 3, code 4) and ICMPv6 Packet
//! Too Big (type 2, code 0) steering and translation for LB VIPs (#20032).
//!
//! When an intermediate router returns a PTB / Frag-Needed error addressed to an
//! LB VIP quoting a backend's VIP-sourced reply packet, this module validates the
//! embedded quote, looks up the pinned backend in stateful DNAT or DSR affinity
//! (NEVER minting a fresh backend selection), and rewrites or re-encapsulates the
//! error for delivery to that backend across `dnat`, `dsr-l2`, and `dsr-encap`.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::dnat::{DnatForwardKeyV4, DnatForwardKeyV6};
use super::flow_cache::{LbFlowKeyV4, LbFlowKeyV6, WorkerLbFlowCache};
use super::maglev::{flow_hash_v4, flow_hash_v6};
use super::packet::{LbPacketError, validated_l3_len};
use super::{LbEngine, LbMode, LbTable, PROTO_TCP, PROTO_UDP, VipKeyV4, VipKeyV6};

pub(crate) const PROTO_ICMP: u8 = 1;
pub(crate) const PROTO_ICMPV6: u8 = 58;

const ICMPV4_TYPE_DEST_UNREACH: u8 = 3;
const ICMPV4_CODE_FRAG_NEEDED: u8 = 4;
const ICMPV6_TYPE_PACKET_TOO_BIG: u8 = 2;
const ICMPV6_CODE_PTB: u8 = 0;

/// Validated embedded TCP/UDP tuple extracted from an ICMPv4 Frag-Needed error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct QuotedLbTupleV4 {
    pub(crate) proto: u8,
    pub(crate) vip_ip: Ipv4Addr,
    pub(crate) client_ip: Ipv4Addr,
    pub(crate) vip_port: u16,
    pub(crate) client_port: u16,
}

/// Validated embedded TCP/UDP tuple extracted from an ICMPv6 Packet Too Big error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct QuotedLbTupleV6 {
    pub(crate) proto: u8,
    pub(crate) vip_ip: Ipv6Addr,
    pub(crate) client_ip: Ipv6Addr,
    pub(crate) vip_port: u16,
    pub(crate) client_port: u16,
}

/// Read-only forwarding/translation plan for an IPv4 ICMP Frag-Needed to a VIP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LbIcmpPlanV4 {
    pub(crate) mode: LbMode,
    pub(crate) backend_ip: Ipv4Addr,
    pub(crate) backend_port: u16,
    pub(crate) translated_client_ip: Ipv4Addr,
    pub(crate) translated_client_port: u16,
    pub(crate) encap_source: Option<Ipv4Addr>,
    pub(crate) backend_mac: Option<[u8; 6]>,
    pub(crate) egress_ifindex: i32,
    pub(crate) redundancy_group: i32,
}

/// Read-only forwarding/translation plan for an IPv6 ICMPv6 PTB to a VIP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LbIcmpPlanV6 {
    pub(crate) mode: LbMode,
    pub(crate) backend_ip: Ipv6Addr,
    pub(crate) backend_port: u16,
    pub(crate) translated_client_ip: Ipv6Addr,
    pub(crate) translated_client_port: u16,
    pub(crate) encap_source: Option<Ipv6Addr>,
    pub(crate) backend_mac: Option<[u8; 6]>,
    pub(crate) egress_ifindex: i32,
    pub(crate) redundancy_group: i32,
}

/// Parse and validate an IPv4 ICMP Fragmentation Needed (type 3, code 4) error
/// whose embedded packet was sourced from `outer_dst_v4` (the VIP).
pub(crate) fn parse_icmpv4_frag_needed_quote(
    frame: &[u8],
    l3_off: usize,
    l4_off: usize,
    outer_dst_v4: Ipv4Addr,
) -> Option<QuotedLbTupleV4> {
    let l3_len = validated_l3_len(frame, l3_off, false).ok()?;
    let declared_end = l3_off.checked_add(l3_len)?;
    // Reject fragmented outer IPv4 ICMP errors (MF or non-zero fragment offset).
    let outer_frag = u16::from_be_bytes([frame[l3_off + 6], frame[l3_off + 7]]);
    if (outer_frag & 0x3fff) != 0 {
        return None;
    }
    if l4_off <= l3_off || l4_off.checked_add(8)? > declared_end {
        return None;
    }
    if frame[l4_off] != ICMPV4_TYPE_DEST_UNREACH || frame[l4_off + 1] != ICMPV4_CODE_FRAG_NEEDED {
        return None;
    }
    let emb_ip = l4_off + 8;
    if emb_ip.checked_add(20)? > declared_end {
        return None;
    }
    if (frame[emb_ip] >> 4) != 4 {
        return None;
    }
    let emb_ihl = ((frame[emb_ip] & 0x0f) as usize) * 4;
    if emb_ihl < 20 {
        return None;
    }
    // Bound quoted L4 reads by BOTH outer declared_end AND quoted IPv4 total_len (#20032).
    let inner_total_len = u16::from_be_bytes([frame[emb_ip + 2], frame[emb_ip + 3]]) as usize;
    if inner_total_len < emb_ihl {
        return None;
    }
    let quote_end = declared_end.min(emb_ip.checked_add(inner_total_len)?);
    // Non-first fragments have no L4 port header in the quote.
    let emb_frag = u16::from_be_bytes([frame[emb_ip + 6], frame[emb_ip + 7]]);
    if (emb_frag & 0x1fff) != 0 {
        return None;
    }
    let emb_proto = frame[emb_ip + 9];
    if emb_proto != PROTO_TCP && emb_proto != PROTO_UDP {
        return None;
    }
    let emb_src = Ipv4Addr::new(
        frame[emb_ip + 12],
        frame[emb_ip + 13],
        frame[emb_ip + 14],
        frame[emb_ip + 15],
    );
    // Strict admission check: quoted packet source must match outer destination VIP.
    if emb_src != outer_dst_v4 {
        return None;
    }
    let emb_dst = Ipv4Addr::new(
        frame[emb_ip + 16],
        frame[emb_ip + 17],
        frame[emb_ip + 18],
        frame[emb_ip + 19],
    );
    let emb_l4 = emb_ip.checked_add(emb_ihl)?;
    if emb_l4.checked_add(8)? > quote_end {
        return None;
    }
    let vip_port = u16::from_be_bytes([frame[emb_l4], frame[emb_l4 + 1]]);
    let client_port = u16::from_be_bytes([frame[emb_l4 + 2], frame[emb_l4 + 3]]);
    Some(QuotedLbTupleV4 {
        proto: emb_proto,
        vip_ip: emb_src,
        client_ip: emb_dst,
        vip_port,
        client_port,
    })
}

/// Walk IPv6 extension headers starting at `ip_off` (returns `(l4_off, proto)`).
/// When `require_atomic_frag` is true (outer IPv6 header), rejects non-atomic
/// fragments (`frag_off != 0` or `M == 1`). Handles Hop-by-Hop (0), Routing (43),
/// Fragment (44), AH (51), and Destination Options (60).
fn walk_ipv6_to_l4(
    buf: &[u8],
    ip_off: usize,
    end: usize,
    require_atomic_frag: bool,
) -> Option<(usize, u8)> {
    if ip_off.checked_add(40)? > end || (buf[ip_off] >> 4) != 6 {
        return None;
    }
    let mut next_hdr = buf[ip_off + 6];
    let mut off = ip_off + 40;
    for _ in 0..8 {
        match next_hdr {
            0 | 43 | 60 => {
                // Hop-by-Hop, Routing, Destination Options
                if off.checked_add(8)? > end {
                    return None;
                }
                let hdr_len = (buf[off + 1] as usize + 1) * 8;
                next_hdr = buf[off];
                off = off.checked_add(hdr_len)?;
                if off > end {
                    return None;
                }
            }
            44 => {
                // Fragment header: never allow non-first fragments; for outer headers
                // also reject non-atomic first fragments (M == 1).
                if off.checked_add(8)? > end {
                    return None;
                }
                let frag_field = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
                let frag_off = frag_field >> 3;
                let more_frags = (frag_field & 0x0001) != 0;
                if frag_off != 0 || (require_atomic_frag && more_frags) {
                    return None;
                }
                next_hdr = buf[off];
                off = off.checked_add(8)?;
            }
            51 => {
                // Authentication Header (RFC 4302): length in 32-bit words minus 2.
                if off.checked_add(8)? > end {
                    return None;
                }
                let hdr_len = (buf[off + 1] as usize + 2) * 4;
                next_hdr = buf[off];
                off = off.checked_add(hdr_len)?;
                if off > end {
                    return None;
                }
            }
            _ => return Some((off, next_hdr)),
        }
    }
    None
}

/// Parse and validate an IPv6 ICMPv6 Packet Too Big (type 2, code 0) error
/// whose embedded packet was sourced from `outer_dst_v6` (the VIP).
pub(crate) fn parse_icmpv6_ptb_quote(
    frame: &[u8],
    l3_off: usize,
    l4_off: usize,
    outer_dst_v6: Ipv6Addr,
) -> Option<QuotedLbTupleV6> {
    let l3_len = validated_l3_len(frame, l3_off, true).ok()?;
    let declared_end = l3_off.checked_add(l3_len)?;
    // Reject outer IPv6 non-atomic fragments (`frag_off != 0` or `M == 1`).
    let (outer_l4, outer_proto) = walk_ipv6_to_l4(frame, l3_off, declared_end, true)?;
    if outer_proto != PROTO_ICMPV6 || outer_l4 != l4_off {
        return None;
    }
    if l4_off <= l3_off || l4_off.checked_add(8)? > declared_end {
        return None;
    }
    if frame[l4_off] != ICMPV6_TYPE_PACKET_TOO_BIG || frame[l4_off + 1] != ICMPV6_CODE_PTB {
        return None;
    }
    let emb_ip = l4_off + 8;
    if emb_ip.checked_add(40)? > declared_end || (frame[emb_ip] >> 4) != 6 {
        return None;
    }
    // Bound quoted L4 reads by BOTH outer declared_end AND quoted IPv6 payload_len (#20032).
    let inner_payload_len = u16::from_be_bytes([frame[emb_ip + 4], frame[emb_ip + 5]]) as usize;
    let quote_end = declared_end.min(emb_ip.checked_add(40)?.checked_add(inner_payload_len)?);
    let (emb_l4, emb_proto) = walk_ipv6_to_l4(frame, emb_ip, quote_end, false)?;
    if emb_proto != PROTO_TCP && emb_proto != PROTO_UDP {
        return None;
    }
    let emb_src = Ipv6Addr::from(<[u8; 16]>::try_from(&frame[emb_ip + 8..emb_ip + 24]).ok()?);
    if emb_src != outer_dst_v6 {
        return None;
    }
    let emb_dst = Ipv6Addr::from(<[u8; 16]>::try_from(&frame[emb_ip + 24..emb_ip + 40]).ok()?);
    if emb_l4.checked_add(8)? > quote_end {
        return None;
    }
    let vip_port = u16::from_be_bytes([frame[emb_l4], frame[emb_l4 + 1]]);
    let client_port = u16::from_be_bytes([frame[emb_l4 + 2], frame[emb_l4 + 3]]);
    Some(QuotedLbTupleV6 {
        proto: emb_proto,
        vip_ip: emb_src,
        client_ip: emb_dst,
        vip_port,
        client_port,
    })
}

fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    if csum == 0 { 0xffff } else { csum }
}

pub(super) fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in src.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    for c in dst.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    sum += u32::from(u16::from_be_bytes([len_be[0], len_be[1]]));
    sum += u32::from(u16::from_be_bytes([len_be[2], len_be[3]]));
    sum += u32::from(PROTO_ICMPV6);
    let mut chunks = payload.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    if csum == 0 { 0xffff } else { csum }
}

/// Rewrite an IPv4 ICMP Fragmentation Needed packet in-place for DNAT delivery
/// to the pinned backend: updates outer dst IP + TTL + checksum, quoted src/dst
/// IP + checksum, quoted L4 src/dst ports, and outer ICMPv4 checksum.
pub(crate) fn rewrite_dnat_icmpv4_error(
    buf: &mut [u8],
    l3_off: usize,
    plan: &LbIcmpPlanV4,
) -> Result<(), LbPacketError> {
    let l3_len = validated_l3_len(buf, l3_off, false)?;
    let declared_end = l3_off.checked_add(l3_len).ok_or(LbPacketError::Truncated)?;
    let outer_ihl = ((buf[l3_off] & 0x0f) as usize) * 4;
    if outer_ihl < 20 || l3_off + outer_ihl + 8 > declared_end {
        return Err(LbPacketError::Truncated);
    }
    if buf[l3_off + 8] <= 1 {
        return Err(LbPacketError::TtlExpired);
    }
    buf[l3_off + 8] -= 1;
    buf[l3_off + 16..l3_off + 20].copy_from_slice(&plan.backend_ip.octets());
    buf[l3_off + 10..l3_off + 12].copy_from_slice(&[0, 0]);
    let outer_csum = ones_complement_checksum(&buf[l3_off..l3_off + outer_ihl]);
    buf[l3_off + 10..l3_off + 12].copy_from_slice(&outer_csum.to_be_bytes());

    let icmp_off = l3_off + outer_ihl;
    let emb_ip = icmp_off + 8;
    if emb_ip + 20 > declared_end {
        return Err(LbPacketError::Truncated);
    }
    let emb_ihl = ((buf[emb_ip] & 0x0f) as usize) * 4;
    let inner_total_len = u16::from_be_bytes([buf[emb_ip + 2], buf[emb_ip + 3]]) as usize;
    if emb_ihl < 20 || inner_total_len < emb_ihl {
        return Err(LbPacketError::Truncated);
    }
    let quote_end = declared_end.min(
        emb_ip
            .checked_add(inner_total_len)
            .ok_or(LbPacketError::Truncated)?,
    );
    if emb_ip + emb_ihl + 8 > quote_end {
        return Err(LbPacketError::Truncated);
    }
    // Quoted reply packet: src was VIP -> backend_ip; dst was client -> translated_client_ip.
    buf[emb_ip + 12..emb_ip + 16].copy_from_slice(&plan.backend_ip.octets());
    buf[emb_ip + 16..emb_ip + 20].copy_from_slice(&plan.translated_client_ip.octets());
    buf[emb_ip + 10..emb_ip + 12].copy_from_slice(&[0, 0]);
    let emb_csum = ones_complement_checksum(&buf[emb_ip..emb_ip + emb_ihl]);
    buf[emb_ip + 10..emb_ip + 12].copy_from_slice(&emb_csum.to_be_bytes());

    let emb_l4 = emb_ip + emb_ihl;
    buf[emb_l4..emb_l4 + 2].copy_from_slice(&plan.backend_port.to_be_bytes());
    buf[emb_l4 + 2..emb_l4 + 4].copy_from_slice(&plan.translated_client_port.to_be_bytes());

    // Recompute outer ICMPv4 checksum.
    buf[icmp_off + 2..icmp_off + 4].copy_from_slice(&[0, 0]);
    let icmp_csum = ones_complement_checksum(&buf[icmp_off..declared_end]);
    buf[icmp_off + 2..icmp_off + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    Ok(())
}

/// Rewrite an IPv6 ICMPv6 Packet Too Big packet in-place for DNAT delivery
/// to the pinned backend: updates outer dst IP + hop limit, quoted src/dst IP,
/// quoted L4 src/dst ports, and outer ICMPv6 checksum.
pub(crate) fn rewrite_dnat_icmpv6_error(
    buf: &mut [u8],
    l3_off: usize,
    plan: &LbIcmpPlanV6,
) -> Result<(), LbPacketError> {
    let l3_len = validated_l3_len(buf, l3_off, true)?;
    let declared_end = l3_off.checked_add(l3_len).ok_or(LbPacketError::Truncated)?;
    let (icmp_off, outer_proto) =
        walk_ipv6_to_l4(buf, l3_off, declared_end, true).ok_or(LbPacketError::Truncated)?;
    if outer_proto != PROTO_ICMPV6 || icmp_off + 8 > declared_end {
        return Err(LbPacketError::Truncated);
    }
    if buf[l3_off + 7] <= 1 {
        return Err(LbPacketError::TtlExpired);
    }
    buf[l3_off + 7] -= 1;
    let outer_src = Ipv6Addr::from(
        <[u8; 16]>::try_from(&buf[l3_off + 8..l3_off + 24]).map_err(|_| LbPacketError::Truncated)?,
    );
    buf[l3_off + 24..l3_off + 40].copy_from_slice(&plan.backend_ip.octets());

    let emb_ip = icmp_off + 8;
    if emb_ip + 40 > declared_end || (buf[emb_ip] >> 4) != 6 {
        return Err(LbPacketError::Truncated);
    }
    let inner_payload_len = u16::from_be_bytes([buf[emb_ip + 4], buf[emb_ip + 5]]) as usize;
    let quote_end = declared_end.min(
        emb_ip
            .checked_add(40)
            .and_then(|v| v.checked_add(inner_payload_len))
            .ok_or(LbPacketError::Truncated)?,
    );
    let (emb_l4, emb_proto) =
        walk_ipv6_to_l4(buf, emb_ip, quote_end, false).ok_or(LbPacketError::Truncated)?;
    if (emb_proto != PROTO_TCP && emb_proto != PROTO_UDP) || emb_l4 + 8 > quote_end {
        return Err(LbPacketError::Truncated);
    }
    buf[emb_ip + 8..emb_ip + 24].copy_from_slice(&plan.backend_ip.octets());
    buf[emb_ip + 24..emb_ip + 40].copy_from_slice(&plan.translated_client_ip.octets());
    buf[emb_l4..emb_l4 + 2].copy_from_slice(&plan.backend_port.to_be_bytes());
    buf[emb_l4 + 2..emb_l4 + 4].copy_from_slice(&plan.translated_client_port.to_be_bytes());

    buf[icmp_off + 2..icmp_off + 4].copy_from_slice(&[0, 0]);
    let csum = icmpv6_checksum(outer_src, plan.backend_ip, &buf[icmp_off..declared_end]);
    buf[icmp_off + 2..icmp_off + 4].copy_from_slice(&csum.to_be_bytes());
    Ok(())
}

impl LbEngine {
    /// Plan delivery of an IPv4 ICMP Frag-Needed error addressed to a VIP.
    /// Resolves strictly against existing pinned DNAT or DSR affinity state —
    /// NEVER creates a new backend selection or mutates LB tables (#20032).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_icmp_error_v4(
        &self,
        table: &LbTable,
        flow_cache: &WorkerLbFlowCache,
        routing_domain: u32,
        outer_dst_v4: Ipv4Addr,
        frame: &[u8],
        l3_off: usize,
        l4_off: usize,
        now_ns: u64,
    ) -> Option<LbIcmpPlanV4> {
        if !table.by_addr_v4.contains_key(&outer_dst_v4) {
            return None;
        }
        let quote = parse_icmpv4_frag_needed_quote(frame, l3_off, l4_off, outer_dst_v4)?;
        let vip_key = VipKeyV4 {
            routing_domain,
            addr: quote.vip_ip,
            proto: quote.proto,
            port: quote.vip_port,
        };
        let vip = table.vips_v4.get(&vip_key)?;

        match vip.mode {
            LbMode::Dnat => {
                let (rkey, rg) = self.dnat.lookup_forward_binding_v4(
                    DnatForwardKeyV4 {
                        routing_domain,
                        proto: quote.proto,
                        client_ip: u32::from(quote.client_ip),
                        vip_ip: u32::from(quote.vip_ip),
                        client_port: quote.client_port,
                        vip_port: quote.vip_port,
                    },
                    now_ns,
                )?;
                let backend_ip = Ipv4Addr::from(rkey.backend_ip);
                let &be_idx = vip.by_addr.get(&backend_ip)?;
                let be = &vip.backends[be_idx];
                Some(LbIcmpPlanV4 {
                    mode: LbMode::Dnat,
                    backend_ip,
                    backend_port: rkey.backend_port,
                    translated_client_ip: Ipv4Addr::from(rkey.client_ip),
                    translated_client_port: rkey.client_port,
                    encap_source: None,
                    backend_mac: be.mac,
                    egress_ifindex: be.egress_ifindex,
                    redundancy_group: rg,
                })
            }
            LbMode::DsrL2 | LbMode::DsrEncap => {
                let fh = flow_hash_v4(
                    quote.client_ip,
                    quote.vip_ip,
                    quote.client_port,
                    quote.vip_port,
                    quote.proto,
                ) ^ routing_domain.wrapping_mul(0x9e37_79b9);
                let fkey = LbFlowKeyV4 {
                    routing_domain,
                    src_ip: u32::from(quote.client_ip),
                    dst_ip: u32::from(quote.vip_ip),
                    src_port: quote.client_port,
                    dst_port: quote.vip_port,
                    proto: quote.proto,
                };
                let backend_ip = flow_cache
                    .v4()
                    .and_then(|c| c.lookup(fkey, fh, now_ns))
                    .or_else(|| self.dsr_affinity.lookup_v4(fkey, now_ns))?;
                let &be_idx = vip.by_addr.get(&backend_ip)?;
                let be = &vip.backends[be_idx];
                Some(LbIcmpPlanV4 {
                    mode: vip.mode,
                    backend_ip,
                    backend_port: quote.vip_port,
                    translated_client_ip: quote.client_ip,
                    translated_client_port: quote.client_port,
                    encap_source: vip.encap_source,
                    backend_mac: be.mac,
                    egress_ifindex: be.egress_ifindex,
                    redundancy_group: vip.redundancy_group,
                })
            }
        }
    }

    /// Plan delivery of an IPv6 ICMPv6 Packet Too Big error addressed to a VIP.
    /// Resolves strictly against existing pinned DNAT or DSR affinity state —
    /// NEVER creates a new backend selection or mutates LB tables (#20032).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_icmp_error_v6(
        &self,
        table: &LbTable,
        flow_cache: &WorkerLbFlowCache,
        routing_domain: u32,
        outer_dst_v6: Ipv6Addr,
        frame: &[u8],
        l3_off: usize,
        l4_off: usize,
        now_ns: u64,
    ) -> Option<LbIcmpPlanV6> {
        if !table.by_addr_v6.contains_key(&outer_dst_v6) {
            return None;
        }
        let quote = parse_icmpv6_ptb_quote(frame, l3_off, l4_off, outer_dst_v6)?;
        let vip_key = VipKeyV6 {
            routing_domain,
            addr: quote.vip_ip,
            proto: quote.proto,
            port: quote.vip_port,
        };
        let vip = table.vips_v6.get(&vip_key)?;

        match vip.mode {
            LbMode::Dnat => {
                let (rkey, rg) = self.dnat.lookup_forward_binding_v6(
                    DnatForwardKeyV6 {
                        routing_domain,
                        proto: quote.proto,
                        client_ip: quote.client_ip.octets(),
                        vip_ip: quote.vip_ip.octets(),
                        client_port: quote.client_port,
                        vip_port: quote.vip_port,
                    },
                    now_ns,
                )?;
                let backend_ip = Ipv6Addr::from(rkey.backend_ip);
                let &be_idx = vip.by_addr.get(&backend_ip)?;
                let be = &vip.backends[be_idx];
                Some(LbIcmpPlanV6 {
                    mode: LbMode::Dnat,
                    backend_ip,
                    backend_port: rkey.backend_port,
                    translated_client_ip: Ipv6Addr::from(rkey.client_ip),
                    translated_client_port: rkey.client_port,
                    encap_source: None,
                    backend_mac: be.mac,
                    egress_ifindex: be.egress_ifindex,
                    redundancy_group: rg,
                })
            }
            LbMode::DsrL2 | LbMode::DsrEncap => {
                let fh = flow_hash_v6(
                    quote.client_ip,
                    quote.vip_ip,
                    quote.client_port,
                    quote.vip_port,
                    quote.proto,
                ) ^ routing_domain.wrapping_mul(0x9e37_79b9);
                let fkey = LbFlowKeyV6 {
                    routing_domain,
                    src_ip: quote.client_ip.octets(),
                    dst_ip: quote.vip_ip.octets(),
                    src_port: quote.client_port,
                    dst_port: quote.vip_port,
                    proto: quote.proto,
                };
                let backend_ip = flow_cache
                    .v6()
                    .and_then(|c| c.lookup(fkey, fh, now_ns))
                    .or_else(|| self.dsr_affinity.lookup_v6(fkey, now_ns))?;
                let &be_idx = vip.by_addr.get(&backend_ip)?;
                let be = &vip.backends[be_idx];
                Some(LbIcmpPlanV6 {
                    mode: vip.mode,
                    backend_ip,
                    backend_port: quote.vip_port,
                    translated_client_ip: quote.client_ip,
                    translated_client_port: quote.client_port,
                    encap_source: vip.encap_source,
                    backend_mac: be.mac,
                    egress_ifindex: be.egress_ifindex,
                    redundancy_group: vip.redundancy_group,
                })
            }
        }
    }
}
