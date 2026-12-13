//! MPLS packet parsing, label switching (Swap/PHP/Pop/VrfPop), imposition,
//! flow hashing, and ICMPv4/ICMPv6 Time Exceeded synthesis.

use std::net::{Ipv4Addr, Ipv6Addr};

use super::lfib::{
    MplsAction, MplsDropReason, MplsImpositionEntry, MplsLfib, MplsNexthop, MplsPayloadHint,
    MplsTtlMode,
};
use super::{
    is_valid_unicast_mac, is_valid_wire_label, MplsLabelWord, ETHERTYPE_IPV4, ETHERTYPE_IPV6,
    ETHERTYPE_VLAN_8021AD, ETHERTYPE_VLAN_8021Q, MPLS_ETHERTYPE_MULTICAST,
    MPLS_ETHERTYPE_UNICAST, MPLS_LABEL_BYTES, MPLS_LABEL_IPV4_EXPLICIT_NULL,
    MPLS_LABEL_IPV6_EXPLICIT_NULL, MPLS_MAX_STACK_DEPTH,
};

/// Fast L2 EtherType classification for MPLS frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MplsFrameClass {
    NotMpls,
    Unicast,
    Multicast,
    Malformed,
}

/// Inspects an L2 frame's EtherType (past optional single 802.1Q/802.1ad tag).
#[inline(always)]
pub(crate) fn inspect_mpls_ethertype(frame: &[u8]) -> MplsFrameClass {
    if frame.len() < 14 {
        return MplsFrameClass::NotMpls;
    }
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    let (inner_et, l2_len) = if et == ETHERTYPE_VLAN_8021Q || et == ETHERTYPE_VLAN_8021AD {
        if frame.len() < 18 {
            return MplsFrameClass::NotMpls;
        }
        (u16::from_be_bytes([frame[16], frame[17]]), 18)
    } else {
        (et, 14)
    };
    match inner_et {
        MPLS_ETHERTYPE_UNICAST => {
            if frame.len() < l2_len + MPLS_LABEL_BYTES {
                MplsFrameClass::Malformed
            } else {
                MplsFrameClass::Unicast
            }
        }
        MPLS_ETHERTYPE_MULTICAST => MplsFrameClass::Multicast,
        _ => MplsFrameClass::NotMpls,
    }
}

/// Parsed outer L2 + top MPLS shim header metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MplsHeader {
    pub(crate) l2_len: usize,
    pub(crate) vlan_id: u16,
    pub(crate) top: MplsLabelWord,
}

/// Parses an Ethernet (+ optional single 802.1Q VLAN) frame with EtherType `0x8847`.
#[inline]
pub(crate) fn parse_mpls_header(frame: &[u8]) -> Option<MplsHeader> {
    if frame.len() < 14 + MPLS_LABEL_BYTES {
        return None;
    }
    let et = u16::from_be_bytes([frame[12], frame[13]]);
    let (l2_len, vlan_id, inner_et) = if et == ETHERTYPE_VLAN_8021Q || et == ETHERTYPE_VLAN_8021AD {
        if frame.len() < 18 + MPLS_LABEL_BYTES {
            return None;
        }
        let tci = u16::from_be_bytes([frame[14], frame[15]]) & 0x0fff;
        (18, tci, u16::from_be_bytes([frame[16], frame[17]]))
    } else {
        (14, 0, et)
    };
    if inner_et != MPLS_ETHERTYPE_UNICAST {
        return None;
    }
    let top = MplsLabelWord::decode([
        frame[l2_len],
        frame[l2_len + 1],
        frame[l2_len + 2],
        frame[l2_len + 3],
    ]);
    Some(MplsHeader {
        l2_len,
        vlan_id,
        top,
    })
}

/// Bounded ECMP/WCMP flow hash over the MPLS label stack (up to `MPLS_MAX_STACK_DEPTH`)
/// and inner IPv4/IPv6 5-tuple (skipping IPv4 L4 ports on non-first fragments and
/// including the RFC 6438 20-bit IPv6 Flow Label).
#[inline]
pub(crate) fn mpls_flow_hash(frame: &[u8], l2_len: usize) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut off = l2_len;
    let mut depth = 0usize;
    let mut found_bos = false;
    while off + MPLS_LABEL_BYTES <= frame.len() && depth < MPLS_MAX_STACK_DEPTH {
        let word = MplsLabelWord::decode([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
        h = fnv_mix_u32(h, word.label);
        off += MPLS_LABEL_BYTES;
        depth += 1;
        if word.bos {
            found_bos = true;
            break;
        }
    }
    if found_bos && off < frame.len() {
        h = hash_inner_ip(h, &frame[off..]);
    }
    h ^= h >> 16;
    h = h.wrapping_mul(0x7feb_352d);
    h ^= h >> 15;
    h
}

#[inline(always)]
fn fnv_mix_u32(mut h: u32, v: u32) -> u32 {
    h ^= v;
    h.wrapping_mul(0x0100_0193)
}

#[inline]
fn hash_inner_ip(mut h: u32, inner: &[u8]) -> u32 {
    match inner[0] >> 4 {
        4 if inner.len() >= 20 => {
            let src = u32::from_be_bytes([inner[12], inner[13], inner[14], inner[15]]);
            let dst = u32::from_be_bytes([inner[16], inner[17], inner[18], inner[19]]);
            let proto = inner[9];
            h = fnv_mix_u32(h, src);
            h = fnv_mix_u32(h, dst);
            h = fnv_mix_u32(h, u32::from(proto));
            let frag_off = u16::from_be_bytes([inner[6], inner[7]]) & 0x1fff;
            let ihl = ((inner[0] & 0x0f) as usize) * 4;
            if frag_off == 0
                && ihl >= 20
                && (proto == 6 || proto == 17)
                && inner.len() >= ihl + 4
            {
                let ports = u32::from_be_bytes([
                    inner[ihl],
                    inner[ihl + 1],
                    inner[ihl + 2],
                    inner[ihl + 3],
                ]);
                h = fnv_mix_u32(h, ports);
            }
        }
        6 if inner.len() >= 40 => {
            // Include 20-bit IPv6 Flow Label (RFC 6438).
            let flow_label =
                u32::from_be_bytes([inner[0], inner[1], inner[2], inner[3]]) & 0x000f_ffff;
            if flow_label != 0 {
                h = fnv_mix_u32(h, flow_label);
            }
            for chunk in inner[8..40].chunks_exact(4) {
                h = fnv_mix_u32(h, u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
            }
            let nh = inner[6];
            h = fnv_mix_u32(h, u32::from(nh));
            if (nh == 6 || nh == 17) && inner.len() >= 44 {
                let ports = u32::from_be_bytes([inner[40], inner[41], inner[42], inner[43]]);
                h = fnv_mix_u32(h, ports);
            }
        }
        _ => {}
    }
    h
}

/// Result of dataplane MPLS ingress processing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MplsIngressOutcome {
    /// Emit rewritten frame in `out_buf[..len]` directly via `tx_ifindex`/`egress_ifindex`.
    Transmit {
        egress_ifindex: i32,
        tx_ifindex: i32,
        len: usize,
    },
    /// BoS label popped: `out_buf[..len]` holds an Ethernet + IPv4/IPv6 frame to
    /// inject into the normal IP forwarding pipeline (with optional VRF target).
    DisposeToIp {
        len: usize,
        l2_len: usize,
        is_ipv6: bool,
        table_id: u32,
        vrf_table: Option<String>,
    },
    /// MPLS TTL reached 1 -> caller should emit ICMP Time Exceeded (rate-limited).
    TtlExceeded {
        l2_len: usize,
        inner_offset: usize,
    },
    /// Packet dropped with reason.
    Drop(MplsDropReason),
}

/// Validates and trims an exposed inner IPv4/IPv6 payload, returning
/// `(ether_type, is_ipv6, trimmed_ip_len)` or `MplsDropReason`.
#[inline]
fn validate_and_trim_inner_ip(
    remaining: &[u8],
    payload_hint: MplsPayloadHint,
) -> Result<(u16, bool, usize), MplsDropReason> {
    if remaining.is_empty() {
        return Err(MplsDropReason::Malformed);
    }
    match remaining[0] >> 4 {
        4 => {
            if matches!(payload_hint, MplsPayloadHint::Ipv6) {
                return Err(MplsDropReason::PayloadVersionMismatch);
            }
            if remaining.len() < 20 {
                return Err(MplsDropReason::Malformed);
            }
            let ihl = ((remaining[0] & 0x0f) as usize) * 4;
            let total_len = u16::from_be_bytes([remaining[2], remaining[3]]) as usize;
            if ihl < 20 || total_len < ihl || total_len > remaining.len() {
                return Err(MplsDropReason::Malformed);
            }
            Ok((ETHERTYPE_IPV4, false, total_len))
        }
        6 => {
            if matches!(payload_hint, MplsPayloadHint::Ipv4) {
                return Err(MplsDropReason::PayloadVersionMismatch);
            }
            if remaining.len() < 40 {
                return Err(MplsDropReason::Malformed);
            }
            let payload_len = u16::from_be_bytes([remaining[4], remaining[5]]) as usize;
            let total_len = 40usize.saturating_add(payload_len);
            if total_len > remaining.len() {
                return Err(MplsDropReason::Malformed);
            }
            Ok((ETHERTYPE_IPV6, true, total_len))
        }
        _ => Err(MplsDropReason::PayloadVersionMismatch),
    }
}

/// Writes an Ethernet (with optional 802.1Q VLAN tag) header into `out`, returning header length.
#[inline(always)]
fn write_eth_header(
    out: &mut [u8],
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    vlan_id: u16,
    ethertype: u16,
) -> Option<usize> {
    let l2_len = if vlan_id > 0 { 18 } else { 14 };
    if out.len() < l2_len {
        return None;
    }
    out[0..6].copy_from_slice(&dst_mac);
    out[6..12].copy_from_slice(&src_mac);
    if vlan_id > 0 {
        out[12..14].copy_from_slice(&ETHERTYPE_VLAN_8021Q.to_be_bytes());
        out[14..16].copy_from_slice(&(vlan_id & 0x0fff).to_be_bytes());
        out[16..18].copy_from_slice(&ethertype.to_be_bytes());
    } else {
        out[12..14].copy_from_slice(&ethertype.to_be_bytes());
    }
    Some(l2_len)
}

/// Walks the MPLS stack to verify bounded depth and find the inner IP offset.
#[inline]
fn find_inner_ip_offset(frame: &[u8], l2_len: usize) -> Result<(usize, usize), MplsDropReason> {
    let mut off = l2_len;
    let mut depth = 0usize;
    while off + MPLS_LABEL_BYTES <= frame.len() {
        depth += 1;
        if depth > MPLS_MAX_STACK_DEPTH {
            return Err(MplsDropReason::StackDepthExceeded);
        }
        let word = MplsLabelWord::decode([frame[off], frame[off + 1], frame[off + 2], frame[off + 3]]);
        off += MPLS_LABEL_BYTES;
        if word.bos {
            return Ok((off, depth));
        }
    }
    Err(MplsDropReason::Malformed)
}

/// Strips stacked explicit-null labels (0 or 2), tracking minimum TTL across the
/// popped stack to prevent TTL laundering, and returns `(effective_top, next_off, min_ttl)`.
fn strip_explicit_null_stack(
    frame: &[u8],
    l2_len: usize,
    top: MplsLabelWord,
    stats: &super::lfib::MplsAggregateCounters,
) -> Result<(MplsLabelWord, usize, u8), MplsIngressOutcome> {
    let mut cur_top = top;
    let mut cur_off = l2_len;
    let mut min_ttl = top.ttl;
    let mut popped = 0usize;

    while !cur_top.bos
        && (cur_top.label == MPLS_LABEL_IPV4_EXPLICIT_NULL
            || cur_top.label == MPLS_LABEL_IPV6_EXPLICIT_NULL)
    {
        if cur_top.ttl == 0 {
            stats.ttl_expired_drops.inc();
            return Err(MplsIngressOutcome::Drop(MplsDropReason::TtlExpired));
        }
        popped += 1;
        if popped >= MPLS_MAX_STACK_DEPTH {
            stats.stack_depth_drops.inc();
            return Err(MplsIngressOutcome::Drop(MplsDropReason::StackDepthExceeded));
        }
        cur_off += MPLS_LABEL_BYTES;
        if cur_off + MPLS_LABEL_BYTES > frame.len() {
            stats.malformed_drops.inc();
            return Err(MplsIngressOutcome::Drop(MplsDropReason::Malformed));
        }
        cur_top = MplsLabelWord::decode([
            frame[cur_off],
            frame[cur_off + 1],
            frame[cur_off + 2],
            frame[cur_off + 3],
        ]);
        if cur_top.ttl < min_ttl {
            min_ttl = cur_top.ttl;
        }
    }
    Ok((cur_top, cur_off, min_ttl))
}

/// Processes a single incoming MPLS unicast frame against the lock-free `MplsLfib`.
///
/// `resolve_path` inspects each WCMP candidate nexthop and returns `Some(dst_mac)`
/// if the path is HA-active and has a valid unicast neighbor MAC, or `None` if it
/// must be skipped (e.g. standby RG or unresolved neighbor).
pub(crate) fn process_mpls_ingress<F>(
    frame: &[u8],
    ingress_ifindex: i32,
    lfib: &MplsLfib,
    out_buf: &mut [u8],
    resolve_path: F,
) -> MplsIngressOutcome
where
    F: Fn(&MplsNexthop) -> Option<[u8; 6]>,
{
    if !lfib.is_interface_enabled(ingress_ifindex) {
        lfib.stats.disabled_if_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::DisabledInterface);
    }
    let Some(hdr) = parse_mpls_header(frame) else {
        lfib.stats.malformed_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::Malformed);
    };
    let (inner_offset, stack_depth) = match find_inner_ip_offset(frame, hdr.l2_len) {
        Ok(v) => v,
        Err(reason) => {
            match reason {
                MplsDropReason::StackDepthExceeded => lfib.stats.stack_depth_drops.inc(),
                _ => lfib.stats.malformed_drops.inc(),
            }
            return MplsIngressOutcome::Drop(reason);
        }
    };

    let (cur_top, cur_off, eff_ttl) = match strip_explicit_null_stack(frame, hdr.l2_len, hdr.top, &lfib.stats) {
        Ok(v) => v,
        Err(outcome) => return outcome,
    };

    let Some(entry) = lfib.lookup(cur_top.label, cur_top.bos) else {
        lfib.stats.label_miss_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::LabelMiss);
    };

    if let MplsAction::Drop(reason) = entry.action {
        entry.counters.record(frame.len() as u64);
        if reason == MplsDropReason::ReservedLabel {
            lfib.stats.reserved_label_drops.inc();
        }
        return MplsIngressOutcome::Drop(reason);
    }

    if eff_ttl == 0 {
        lfib.stats.ttl_expired_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::TtlExpired);
    }
    let remaining = &frame[cur_off + MPLS_LABEL_BYTES..];

    match &entry.action {
        MplsAction::Swap {
            paths,
            ttl_mode,
            exp_override,
            ..
        } => {
            if eff_ttl == 1 {
                lfib.stats.ttl_expired_drops.inc();
                return MplsIngressOutcome::TtlExceeded {
                    l2_len: hdr.l2_len,
                    inner_offset,
                };
            }
            let new_ttl = eff_ttl - 1;
            handle_swap_action(
                frame,
                hdr,
                cur_top,
                new_ttl,
                stack_depth,
                remaining,
                paths,
                *ttl_mode,
                *exp_override,
                inner_offset,
                entry,
                lfib,
                out_buf,
                &resolve_path,
            )
        }
        MplsAction::Php {
            paths,
            payload,
            ttl_mode,
            ..
        } => {
            if eff_ttl == 1 {
                lfib.stats.ttl_expired_drops.inc();
                return MplsIngressOutcome::TtlExceeded {
                    l2_len: hdr.l2_len,
                    inner_offset,
                };
            }
            let new_ttl = eff_ttl - 1;
            handle_php_action(
                frame,
                hdr,
                cur_top,
                new_ttl,
                remaining,
                paths,
                *payload,
                *ttl_mode,
                inner_offset,
                entry,
                lfib,
                out_buf,
                &resolve_path,
            )
        }
        MplsAction::Pop {
            payload,
            table_id,
            vrf_table,
            ttl_mode,
        } => handle_disposition_action(
            frame,
            hdr,
            remaining,
            eff_ttl,
            *payload,
            *table_id,
            vrf_table.clone(),
            *ttl_mode,
            entry,
            lfib,
            out_buf,
        ),
        MplsAction::VrfPop {
            table_id,
            vrf_table,
            payload,
            ttl_mode,
        } => handle_disposition_action(
            frame,
            hdr,
            remaining,
            eff_ttl,
            *payload,
            *table_id,
            Some(vrf_table.clone()),
            *ttl_mode,
            entry,
            lfib,
            out_buf,
        ),
        MplsAction::Drop(reason) => MplsIngressOutcome::Drop(*reason),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_swap_action<F>(
    frame: &[u8],
    hdr: MplsHeader,
    cur_top: MplsLabelWord,
    new_ttl: u8,
    stack_depth: usize,
    remaining: &[u8],
    paths: &[MplsNexthop],
    ttl_mode: MplsTtlMode,
    exp_override: Option<u8>,
    inner_offset: usize,
    entry: &super::lfib::MplsLfibEntry,
    lfib: &MplsLfib,
    out_buf: &mut [u8],
    resolve_path: &F,
) -> MplsIngressOutcome
where
    F: Fn(&MplsNexthop) -> Option<[u8; 6]>,
{
    let flow_hash = mpls_flow_hash(frame, hdr.l2_len);
    let Some(path) = MplsLfib::select_nexthop_where(paths, flow_hash, |p| {
        is_valid_unicast_mac(p.src_mac) && resolve_path(p).is_some()
    }) else {
        lfib.stats.no_neighbor_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::NoNeighbor);
    };
    let Some(dst_mac) = resolve_path(path) else {
        lfib.stats.no_neighbor_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::NoNeighbor);
    };

    // Mixed WCMP support: if this path is implicit-null PHP, execute PHP cleanly
    // instead of emitting EtherType 0x8847 with zero labels.
    if path.is_php {
        return emit_php_on_path(
            frame,
            hdr,
            cur_top,
            new_ttl,
            remaining,
            path,
            dst_mac,
            MplsPayloadHint::Any,
            ttl_mode,
            inner_offset,
            entry,
            lfib,
            out_buf,
        );
    }

    let push_len = path.out_labels.len();
    if push_len == 0 || stack_depth.saturating_sub(1).saturating_add(push_len) > MPLS_MAX_STACK_DEPTH
    {
        lfib.stats.stack_depth_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::StackDepthExceeded);
    }

    let new_l3_len = push_len * MPLS_LABEL_BYTES + remaining.len();
    if path.mtu > 0 && new_l3_len > usize::from(path.mtu) {
        lfib.stats.mtu_exceeded_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::MtuExceeded);
    }
    let Some(out_l2) = write_eth_header(out_buf, dst_mac, path.src_mac, path.vlan_id, MPLS_ETHERTYPE_UNICAST) else {
        lfib.stats.malformed_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::Malformed);
    };
    let total_len = out_l2 + new_l3_len;
    if total_len > out_buf.len() {
        lfib.stats.mtu_exceeded_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::MtuExceeded);
    }
    let tc = exp_override.unwrap_or(cur_top.tc) & 0x07;
    for (idx, &out_lbl) in path.out_labels.iter().enumerate() {
        let is_bottom_pushed = idx + 1 == push_len;
        // RFC 3443 §3.1: in multi-label Pipe swap, newly pushed outer transport
        // labels take TTL 255 while the bottom-most swapped label preserves `new_ttl`.
        let label_ttl = if ttl_mode == MplsTtlMode::Pipe && !is_bottom_pushed {
            255
        } else {
            new_ttl
        };
        let word = MplsLabelWord {
            label: out_lbl,
            tc,
            bos: is_bottom_pushed && cur_top.bos,
            ttl: label_ttl,
        };
        let off = out_l2 + idx * MPLS_LABEL_BYTES;
        out_buf[off..off + MPLS_LABEL_BYTES].copy_from_slice(&word.encode());
    }
    let payload_off = out_l2 + push_len * MPLS_LABEL_BYTES;
    out_buf[payload_off..payload_off + remaining.len()].copy_from_slice(remaining);

    entry.counters.record(frame.len() as u64);
    lfib.stats.switched_packets.inc();
    lfib.stats.switched_bytes.add(total_len as u64);
    MplsIngressOutcome::Transmit {
        egress_ifindex: path.egress_ifindex,
        tx_ifindex: path.tx_ifindex,
        len: total_len,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_php_action<F>(
    frame: &[u8],
    hdr: MplsHeader,
    cur_top: MplsLabelWord,
    new_ttl: u8,
    remaining: &[u8],
    paths: &[MplsNexthop],
    payload_hint: MplsPayloadHint,
    ttl_mode: MplsTtlMode,
    inner_offset: usize,
    entry: &super::lfib::MplsLfibEntry,
    lfib: &MplsLfib,
    out_buf: &mut [u8],
    resolve_path: &F,
) -> MplsIngressOutcome
where
    F: Fn(&MplsNexthop) -> Option<[u8; 6]>,
{
    let flow_hash = mpls_flow_hash(frame, hdr.l2_len);
    let Some(path) = MplsLfib::select_nexthop_where(paths, flow_hash, |p| {
        is_valid_unicast_mac(p.src_mac) && resolve_path(p).is_some()
    }) else {
        lfib.stats.no_neighbor_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::NoNeighbor);
    };
    let Some(dst_mac) = resolve_path(path) else {
        lfib.stats.no_neighbor_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::NoNeighbor);
    };
    emit_php_on_path(
        frame,
        hdr,
        cur_top,
        new_ttl,
        remaining,
        path,
        dst_mac,
        payload_hint,
        ttl_mode,
        inner_offset,
        entry,
        lfib,
        out_buf,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_php_on_path(
    frame: &[u8],
    hdr: MplsHeader,
    cur_top: MplsLabelWord,
    new_ttl: u8,
    remaining: &[u8],
    path: &MplsNexthop,
    dst_mac: [u8; 6],
    payload_hint: MplsPayloadHint,
    ttl_mode: MplsTtlMode,
    inner_offset: usize,
    entry: &super::lfib::MplsLfibEntry,
    lfib: &MplsLfib,
    out_buf: &mut [u8],
) -> MplsIngressOutcome {
    if cur_top.bos {
        let (ethertype, is_ipv6, trimmed_len) = match validate_and_trim_inner_ip(remaining, payload_hint) {
            Ok(v) => v,
            Err(r) => {
                lfib.stats.malformed_drops.inc();
                return MplsIngressOutcome::Drop(r);
            }
        };
        if path.mtu > 0 && trimmed_len > usize::from(path.mtu) {
            lfib.stats.mtu_exceeded_drops.inc();
            return MplsIngressOutcome::Drop(MplsDropReason::MtuExceeded);
        }
        let Some(out_l2) = write_eth_header(out_buf, dst_mac, path.src_mac, path.vlan_id, ethertype) else {
            lfib.stats.malformed_drops.inc();
            return MplsIngressOutcome::Drop(MplsDropReason::Malformed);
        };
        let total_len = out_l2 + trimmed_len;
        if total_len > out_buf.len() {
            lfib.stats.mtu_exceeded_drops.inc();
            return MplsIngressOutcome::Drop(MplsDropReason::MtuExceeded);
        }
        out_buf[out_l2..total_len].copy_from_slice(&remaining[..trimmed_len]);
        match apply_php_inner_ip_ttl(&mut out_buf[out_l2..total_len], is_ipv6, new_ttl, ttl_mode) {
            TtlCheckResult::Ok => {}
            TtlCheckResult::SilentDrop => {
                lfib.stats.ttl_expired_drops.inc();
                return MplsIngressOutcome::Drop(MplsDropReason::TtlExpired);
            }
            TtlCheckResult::EmitTimeExceeded => {
                lfib.stats.ttl_expired_drops.inc();
                return MplsIngressOutcome::TtlExceeded {
                    l2_len: hdr.l2_len,
                    inner_offset,
                };
            }
        }
        entry.counters.record(frame.len() as u64);
        lfib.stats.switched_packets.inc();
        lfib.stats.switched_bytes.add(total_len as u64);
        return MplsIngressOutcome::Transmit {
            egress_ifindex: path.egress_ifindex,
            tx_ifindex: path.tx_ifindex,
            len: total_len,
        };
    }

    // Non-BoS PHP: expose next MPLS label underneath and keep EtherType 0x8847.
    if remaining.len() < MPLS_LABEL_BYTES {
        lfib.stats.malformed_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::Malformed);
    }
    if path.mtu > 0 && remaining.len() > usize::from(path.mtu) {
        lfib.stats.mtu_exceeded_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::MtuExceeded);
    }
    let Some(out_l2) = write_eth_header(out_buf, dst_mac, path.src_mac, path.vlan_id, MPLS_ETHERTYPE_UNICAST) else {
        lfib.stats.malformed_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::Malformed);
    };
    let total_len = out_l2 + remaining.len();
    if total_len > out_buf.len() {
        lfib.stats.mtu_exceeded_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::MtuExceeded);
    }
    out_buf[out_l2..total_len].copy_from_slice(remaining);
    let mut inner_lbl = MplsLabelWord::decode([
        out_buf[out_l2],
        out_buf[out_l2 + 1],
        out_buf[out_l2 + 2],
        out_buf[out_l2 + 3],
    ]);
    match ttl_mode {
        MplsTtlMode::Uniform => {
            if inner_lbl.ttl == 0 {
                lfib.stats.ttl_expired_drops.inc();
                return MplsIngressOutcome::Drop(MplsDropReason::TtlExpired);
            }
            if new_ttl < inner_lbl.ttl {
                inner_lbl.ttl = new_ttl;
            }
        }
        MplsTtlMode::Pipe => {
            if inner_lbl.ttl == 0 {
                lfib.stats.ttl_expired_drops.inc();
                return MplsIngressOutcome::Drop(MplsDropReason::TtlExpired);
            }
            if inner_lbl.ttl == 1 {
                lfib.stats.ttl_expired_drops.inc();
                return MplsIngressOutcome::TtlExceeded {
                    l2_len: hdr.l2_len,
                    inner_offset,
                };
            }
            inner_lbl.ttl -= 1;
        }
    }
    out_buf[out_l2..out_l2 + MPLS_LABEL_BYTES].copy_from_slice(&inner_lbl.encode());

    entry.counters.record(frame.len() as u64);
    lfib.stats.switched_packets.inc();
    lfib.stats.switched_bytes.add(total_len as u64);
    MplsIngressOutcome::Transmit {
        egress_ifindex: path.egress_ifindex,
        tx_ifindex: path.tx_ifindex,
        len: total_len,
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_disposition_action(
    frame: &[u8],
    hdr: MplsHeader,
    remaining: &[u8],
    eff_ttl: u8,
    payload_hint: MplsPayloadHint,
    table_id: u32,
    vrf_table: Option<String>,
    ttl_mode: MplsTtlMode,
    entry: &super::lfib::MplsLfibEntry,
    lfib: &MplsLfib,
    out_buf: &mut [u8],
) -> MplsIngressOutcome {
    let (ethertype, is_ipv6, trimmed_len) = match validate_and_trim_inner_ip(remaining, payload_hint) {
        Ok(v) => v,
        Err(r) => {
            lfib.stats.malformed_drops.inc();
            return MplsIngressOutcome::Drop(r);
        }
    };
    let out_l2 = hdr.l2_len;
    let total_len = out_l2 + trimmed_len;
    if total_len > out_buf.len() || out_l2 < 14 {
        lfib.stats.malformed_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::Malformed);
    }
    out_buf[..out_l2].copy_from_slice(&frame[..out_l2]);
    out_buf[out_l2 - 2..out_l2].copy_from_slice(&ethertype.to_be_bytes());
    out_buf[out_l2..total_len].copy_from_slice(&remaining[..trimmed_len]);

    // DisposeToIp feeds directly into the normal IP forwarding pipeline, which
    // performs the single L3 hop TTL check/decrement (or delivers locally at
    // TTL == 1). Do NOT pre-decrement here: Uniform clamps to min(cur, eff_ttl)
    // and Pipe leaves inner TTL untouched (requiring cur >= 1).
    if !propagate_disposition_ip_ttl(&mut out_buf[out_l2..total_len], is_ipv6, eff_ttl, ttl_mode) {
        lfib.stats.ttl_expired_drops.inc();
        return MplsIngressOutcome::Drop(MplsDropReason::TtlExpired);
    }

    entry.counters.record(frame.len() as u64);
    if is_ipv6 {
        lfib.stats.disposed_v6_packets.inc();
    } else {
        lfib.stats.disposed_v4_packets.inc();
    }
    lfib.stats.disposed_bytes.add(total_len as u64);
    MplsIngressOutcome::DisposeToIp {
        len: total_len,
        l2_len: out_l2,
        is_ipv6,
        table_id,
        vrf_table,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TtlCheckResult {
    Ok,
    SilentDrop,
    EmitTimeExceeded,
}

/// Applies Uniform or Pipe TTL propagation to an exposed inner IPv4/IPv6 header
/// emitted directly on wire by BoS PHP (single L3 hop decrement happens here).
#[inline]
fn apply_php_inner_ip_ttl(
    ip: &mut [u8],
    is_ipv6: bool,
    outer_new_ttl: u8,
    ttl_mode: MplsTtlMode,
) -> TtlCheckResult {
    if is_ipv6 {
        if ip.len() < 40 {
            return TtlCheckResult::SilentDrop;
        }
        let cur = ip[7];
        if cur == 0 {
            return TtlCheckResult::SilentDrop;
        }
        match ttl_mode {
            MplsTtlMode::Uniform => {
                let eff = cur.min(outer_new_ttl);
                if eff == 0 {
                    return TtlCheckResult::SilentDrop;
                }
                ip[7] = eff;
            }
            MplsTtlMode::Pipe => {
                if cur == 1 {
                    return TtlCheckResult::EmitTimeExceeded;
                }
                ip[7] = cur - 1;
            }
        }
        TtlCheckResult::Ok
    } else {
        if ip.len() < 20 {
            return TtlCheckResult::SilentDrop;
        }
        let cur = ip[8];
        if cur == 0 {
            return TtlCheckResult::SilentDrop;
        }
        let next = match ttl_mode {
            MplsTtlMode::Uniform => {
                let eff = cur.min(outer_new_ttl);
                if eff == 0 {
                    return TtlCheckResult::SilentDrop;
                }
                eff
            }
            MplsTtlMode::Pipe => {
                if cur == 1 {
                    return TtlCheckResult::EmitTimeExceeded;
                }
                cur - 1
            }
        };
        if next != cur {
            ip[8] = next;
            update_ipv4_ttl_checksum(ip, cur, next);
        }
        TtlCheckResult::Ok
    }
}

/// Propagates MPLS TTL onto an exposed inner IPv4/IPv6 packet for `DisposeToIp`
/// WITHOUT pre-decrementing (the downstream IP pipeline performs the single L3
/// hop decrement or accepts TTL == 1 for local delivery).
/// Returns `false` only on invalid/zero inner TTL (silent drop).
#[inline]
fn propagate_disposition_ip_ttl(
    ip: &mut [u8],
    is_ipv6: bool,
    outer_eff_ttl: u8,
    ttl_mode: MplsTtlMode,
) -> bool {
    if is_ipv6 {
        if ip.len() < 40 {
            return false;
        }
        let cur = ip[7];
        if cur == 0 {
            return false;
        }
        if matches!(ttl_mode, MplsTtlMode::Uniform) {
            let eff = cur.min(outer_eff_ttl);
            if eff == 0 {
                return false;
            }
            ip[7] = eff;
        }
        true
    } else {
        if ip.len() < 20 {
            return false;
        }
        let cur = ip[8];
        if cur == 0 {
            return false;
        }
        if matches!(ttl_mode, MplsTtlMode::Uniform) {
            let eff = cur.min(outer_eff_ttl);
            if eff == 0 {
                return false;
            }
            if eff != cur {
                ip[8] = eff;
                update_ipv4_ttl_checksum(ip, cur, eff);
            }
        }
        true
    }
}

/// RFC 1624 incremental IPv4 header checksum update when TTL changes `old_ttl -> new_ttl`.
#[inline(always)]
fn update_ipv4_ttl_checksum(ip: &mut [u8], old_ttl: u8, new_ttl: u8) {
    let old_word = u16::from_be_bytes([old_ttl, ip[9]]);
    let new_word = u16::from_be_bytes([new_ttl, ip[9]]);
    let csum = u16::from_be_bytes([ip[10], ip[11]]);
    let mut sum = (!csum) as u32;
    sum = sum.wrapping_add((!old_word) as u32 & 0xffff);
    sum = sum.wrapping_add(new_word as u32);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let updated = !(sum as u16);
    ip[10..12].copy_from_slice(&updated.to_be_bytes());
}

/// Errors returned by IP-to-MPLS label imposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MplsImposeError {
    EmptyStack,
    StackTooDeep,
    InvalidLabel,
    BufferTooSmall,
    MtuExceeded,
    MalformedIp,
}

/// Imposes `imposition.out_labels` onto a built Ethernet+IPv4/IPv6 frame in-place inside
/// `buf` (whose valid bytes currently occupy `buf[..frame_len]`, with `buf.len()` as full
/// backing capacity). Rewrites EtherType to `0x8847` and returns the new frame length.
pub(crate) fn impose_mpls_labels(
    buf: &mut [u8],
    frame_len: usize,
    l2_len: usize,
    is_ipv6: bool,
    imposition: &MplsImpositionEntry,
    egress_mtu: usize,
) -> Result<usize, MplsImposeError> {
    let stack_count = imposition.out_labels.len();
    if stack_count == 0 {
        return Err(MplsImposeError::EmptyStack);
    }
    if stack_count > MPLS_MAX_STACK_DEPTH {
        return Err(MplsImposeError::StackTooDeep);
    }
    if imposition.out_labels.iter().any(|&l| !is_valid_wire_label(l)) {
        return Err(MplsImposeError::InvalidLabel);
    }
    let min_ip = if is_ipv6 { 40 } else { 20 };
    if l2_len < 14 || frame_len < l2_len + min_ip || frame_len > buf.len() {
        return Err(MplsImposeError::MalformedIp);
    }
    let stack_bytes = stack_count * MPLS_LABEL_BYTES;
    let new_len = frame_len + stack_bytes;
    let new_l3_len = new_len - l2_len;
    if egress_mtu > 0 && new_l3_len > egress_mtu {
        return Err(MplsImposeError::MtuExceeded);
    }
    if new_len > buf.len() {
        return Err(MplsImposeError::BufferTooSmall);
    }

    let (inner_ttl, dscp) = if is_ipv6 {
        let tc = ((buf[l2_len] & 0x0f) << 4) | (buf[l2_len + 1] >> 4);
        (buf[l2_len + 7], tc >> 2)
    } else {
        (buf[l2_len + 8], buf[l2_len + 1] >> 2)
    };
    let tc = imposition.exp_override.unwrap_or((dscp >> 3) & 0x07) & 0x07;
    let push_ttl = match imposition.ttl_mode {
        MplsTtlMode::Uniform => inner_ttl.max(1),
        MplsTtlMode::Pipe => 255,
    };

    buf.copy_within(l2_len..frame_len, l2_len + stack_bytes);
    buf[l2_len - 2..l2_len].copy_from_slice(&MPLS_ETHERTYPE_UNICAST.to_be_bytes());
    for (idx, &label) in imposition.out_labels.iter().enumerate() {
        let word = MplsLabelWord {
            label,
            tc,
            bos: idx + 1 == stack_count,
            ttl: push_ttl,
        };
        let off = l2_len + idx * MPLS_LABEL_BYTES;
        buf[off..off + MPLS_LABEL_BYTES].copy_from_slice(&word.encode());
    }
    Ok(new_len)
}

/// Context needed to synthesize an RFC 1812 / RFC 4443 ICMP Time Exceeded reply.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MplsIcmpContext {
    pub(crate) src_mac: [u8; 6],
    pub(crate) local_v4: Option<Ipv4Addr>,
    pub(crate) local_v6: Option<Ipv6Addr>,
}

/// Returns true if RFC 1812 §4.3.2.7 / RFC 4443 §2.4 forbids generating an ICMP
/// error in response to `inner` (already an ICMP error or a non-first fragment).
fn should_suppress_icmp_error(inner: &[u8], is_ipv6: bool) -> bool {
    if is_ipv6 {
        if inner.len() < 40 {
            return true;
        }
        let mut nh = inner[6];
        let mut off = 40usize;
        // Walk common extension headers (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60)
        // bounded to 4 hops to detect non-first fragments and inner ICMPv6 errors.
        for _ in 0..4 {
            match nh {
                44 => {
                    if off + 8 > inner.len() {
                        return true;
                    }
                    let frag_off = u16::from_be_bytes([inner[off + 2], inner[off + 3]]) & 0xfff8;
                    if frag_off != 0 {
                        return true;
                    }
                    nh = inner[off];
                    off += 8;
                }
                0 | 43 | 60 => {
                    if off + 2 > inner.len() {
                        return true;
                    }
                    let hdr_len = (inner[off + 1] as usize + 1) * 8;
                    if off + hdr_len > inner.len() {
                        return true;
                    }
                    nh = inner[off];
                    off += hdr_len;
                }
                58 => {
                    // ICMPv6 error messages have Type 0..=127 (RFC 4443 §2.4(e.1)).
                    return off >= inner.len() || inner[off] < 128;
                }
                _ => return false,
            }
        }
        false
    } else {
        if inner.len() < 20 {
            return true;
        }
        let frag_off = u16::from_be_bytes([inner[6], inner[7]]) & 0x1fff;
        if frag_off != 0 {
            return true;
        }
        let ihl = ((inner[0] & 0x0f) as usize) * 4;
        if ihl < 20 || ihl > inner.len() {
            return true;
        }
        if inner[9] == 1 {
            // Suppress on ICMPv4 error messages: Dest Unreach (3), Redirect (5),
            // Time Exceeded (11), Parameter Problem (12).
            if ihl >= inner.len() {
                return true;
            }
            return matches!(inner[ihl], 3 | 5 | 11 | 12);
        }
        false
    }
}

/// Builds an ICMPv4 Time Exceeded (Type 11, Code 0) or ICMPv6 Time Exceeded
/// (Type 3, Code 0) reply frame into `out_buf` for an expired MPLS packet.
/// Never spoofs the inner destination IP as the router source address.
pub(crate) fn build_mpls_ttl_exceeded_icmp(
    orig_frame: &[u8],
    l2_len: usize,
    inner_offset: usize,
    ctx: MplsIcmpContext,
    out_buf: &mut [u8],
) -> Option<usize> {
    if !is_valid_unicast_mac(ctx.src_mac)
        || orig_frame.len() < l2_len
        || inner_offset >= orig_frame.len()
        || l2_len < 14
    {
        return None;
    }
    let peer_mac: [u8; 6] = orig_frame[6..12].try_into().ok()?;
    if !is_valid_unicast_mac(peer_mac) {
        return None;
    }
    let vlan_id = if l2_len == 18 {
        u16::from_be_bytes([orig_frame[14], orig_frame[15]]) & 0x0fff
    } else {
        0
    };
    let inner = &orig_frame[inner_offset..];
    match inner[0] >> 4 {
        4 => build_icmpv4_time_exceeded(inner, peer_mac, vlan_id, ctx, out_buf),
        6 => build_icmpv6_time_exceeded(inner, peer_mac, vlan_id, ctx, out_buf),
        _ => None,
    }
}

fn build_icmpv4_time_exceeded(
    inner: &[u8],
    peer_mac: [u8; 6],
    vlan_id: u16,
    ctx: MplsIcmpContext,
    out_buf: &mut [u8],
) -> Option<usize> {
    let (_, _, ip_total_len) = validate_and_trim_inner_ip(inner, MplsPayloadHint::Ipv4).ok()?;
    let inner = &inner[..ip_total_len];
    if should_suppress_icmp_error(inner, false) {
        return None;
    }
    let router_src = ctx.local_v4?;
    let ihl = ((inner[0] & 0x0f) as usize) * 4;
    let dst_ip = Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15]);
    if dst_ip.is_unspecified() || dst_ip.is_multicast() || dst_ip.is_broadcast() {
        return None;
    }
    let quote_len = ip_total_len.min(ihl + 8);
    let icmp_len = 8 + quote_len;
    let total_ip_len = 20 + icmp_len;
    let out_l2 = write_eth_header(out_buf, peer_mac, ctx.src_mac, vlan_id, ETHERTYPE_IPV4)?;
    let total_frame = out_l2 + total_ip_len;
    if total_frame > out_buf.len() {
        return None;
    }
    let ip = &mut out_buf[out_l2..total_frame];
    ip[..20].fill(0);
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 1; // ICMPv4
    ip[12..16].copy_from_slice(&router_src.octets());
    ip[16..20].copy_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp = &mut ip[20..];
    icmp[..8].fill(0);
    icmp[0] = 11; // Time Exceeded
    icmp[1] = 0;  // TTL exceeded in transit
    icmp[8..8 + quote_len].copy_from_slice(&inner[..quote_len]);
    let icmp_csum = internet_checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(total_frame)
}

fn build_icmpv6_time_exceeded(
    inner: &[u8],
    peer_mac: [u8; 6],
    vlan_id: u16,
    ctx: MplsIcmpContext,
    out_buf: &mut [u8],
) -> Option<usize> {
    let (_, _, ip_total_len) = validate_and_trim_inner_ip(inner, MplsPayloadHint::Ipv6).ok()?;
    let inner = &inner[..ip_total_len];
    if should_suppress_icmp_error(inner, true) {
        return None;
    }
    let router_src = ctx.local_v6?;
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&inner[8..24]);
    let dst_ip = Ipv6Addr::from(dst_bytes);
    if dst_ip.is_unspecified() || dst_ip.is_multicast() {
        return None;
    }
    // RFC 4443 §2.4(c): keep ICMPv6 error packet <= 1280 bytes (40 IPv6 + 8 ICMPv6 + quote).
    let quote_len = ip_total_len.min(1280 - 48);
    let icmp_len = 8 + quote_len;
    let out_l2 = write_eth_header(out_buf, peer_mac, ctx.src_mac, vlan_id, ETHERTYPE_IPV6)?;
    let total_frame = out_l2 + 40 + icmp_len;
    if total_frame > out_buf.len() {
        return None;
    }
    let ip6 = &mut out_buf[out_l2..total_frame];
    ip6[..40].fill(0);
    ip6[0] = 0x60;
    ip6[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    ip6[6] = 58; // ICMPv6
    ip6[7] = 64;
    ip6[8..24].copy_from_slice(&router_src.octets());
    ip6[24..40].copy_from_slice(&dst_ip.octets());

    let icmp6 = &mut ip6[40..];
    icmp6[..8].fill(0);
    icmp6[0] = 3; // Time Exceeded
    icmp6[1] = 0; // Hop limit exceeded in transit
    icmp6[8..8 + quote_len].copy_from_slice(&inner[..quote_len]);
    let csum = icmpv6_checksum(router_src, dst_ip, icmp6);
    icmp6[2..4].copy_from_slice(&csum.to_be_bytes());
    Some(total_frame)
}

#[inline]
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, icmp6: &[u8]) -> u16 {
    let mut sum = 0u32;
    for c in src.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    for c in dst.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    let len = icmp6.len() as u32;
    sum += (len >> 16) + (len & 0xffff);
    sum += 58u32; // Next Header = ICMPv6
    let mut chunks = icmp6.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
