//! Orchestrator for `apply_rewrite_descriptor`.
//!
//! The orchestrator declines NAT64 and malformed non-v6 NPTv6 descriptors,
//! then uses `rewrite_plan_eth_from_parts` to prepare L2 changes. It commits
//! those changes after validation gates pass before dispatching to the
//! address-family helper.
//!
//! Codegen contract (see docs/pr/1352-frame-build-rewrite-split/plan.md):
//!   - This orchestrator is `#[inline]` (standard hint). It has
//!     exactly ONE caller (`poll_descriptor.rs:746` inside the
//!     per-packet SIMD descriptor loop). Transitive duplication is
//!     impossible with one caller; LLVM may inline fully or keep
//!     ONE standalone definition. Both are acceptable.
//!   - Per-family helpers (`rewrite/ipv4.rs`, `rewrite/ipv6.rs`) are
//!     `#[inline(always)]` to fold into this orchestrator's body.

mod ipv4;
mod ipv6;

use ipv4::{apply_rewrite_descriptor_ipv4, validate_rewrite_descriptor_ipv4};
use ipv6::{apply_rewrite_descriptor_ipv6, validate_rewrite_descriptor_ipv6};

use super::{
    is_non_first_fragment, rewrite_commit_eth_from_plan, verify_built_frame_checksums,
    write_eth_header_slice, InPlaceRewriteResult, RewriteEthParams,
};
use crate::afxdp::{InPlaceL2Rewrite, MmapArea, RewriteDescriptor, UserspaceDpMeta, XdpDesc};

/// Apply a precomputed `RewriteDescriptor` to a frame in-place inside
/// a UMEM-resident packet. Mirrors the byte-level rewrite semantics of
/// the generic in-place rewrite (`rewrite_forwarded_frame_in_place`)
/// but uses the descriptor's precomputed checksum deltas instead of
/// recomputing the L4 checksum from scratch. Since the
/// #1838/#1839/#1840 trio fix this mirroring is BYTE-EXACT on the
/// shared success domain and is permanently guarded by the unmasked
/// descriptor-vs-generic differential in `frame/prop_tests/rewrite.rs`
/// (P-N3, empty exclusion mask).
///
/// **Returns** `Some(InPlaceRewriteResult)` on success, `None` when the
/// frame fails any validation (TTL expired, header too short, port
/// mismatch, or a truncated L4 checksum field when a non-zero NAT delta
/// will be folded — caller falls back to generic rewrite).
///
/// **Scope**: IPv4/IPv6 TCP and UDP only (flow cache gates on
/// ACK-only TCP + UDP). Does NOT handle: ICMP identifier repair,
/// NAT64 (header-size change — always falls back to the generic frame
/// builder). NPTv6 IS handled (#2652): it is a same-family IPv6 address
/// rewrite whose checksum rule is shared with the descriptor-delta builder.
/// A pure single-sided NPTv6 rewrite leaves the L4 checksum untouched;
/// when it composes with DNAT and both address slots are present, the
/// DNAT-side delta is folded instead of being blanket-skipped.
#[cfg(test)]
#[inline]
pub(in crate::afxdp) fn apply_rewrite_descriptor(
    area: &MmapArea,
    desc: XdpDesc,
    meta: UserspaceDpMeta,
    rd: &RewriteDescriptor,
    expected_ports: Option<(u16, u16)>,
) -> Option<InPlaceRewriteResult> {
    apply_rewrite_descriptor_with_l3_info(area, desc, &meta, rd, expected_ports, None)
}

#[inline]
pub(in crate::afxdp) fn apply_rewrite_descriptor_with_l3_info(
    area: &MmapArea,
    desc: XdpDesc,
    meta: &UserspaceDpMeta,
    rd: &RewriteDescriptor,
    expected_ports: Option<(u16, u16)>,
    l3_info: Option<super::ParsedPacketL3Info>,
) -> Option<InPlaceRewriteResult> {
    // NAT64 is a version-changing translation (IPv6 40B <-> IPv4 20B header
    // rebuild, fragment handling) built by the generic NAT64 frame builder —
    // the in-place descriptor byte-write path cannot express it, so fall back.
    if rd.nat64 {
        return None;
    }
    // #2652 defense-in-depth: NPTv6 is IPv6-only. A descriptor flagged nptv6
    // with a non-v6 ether_type is a malformed/inconsistent cache entry; fall
    // back to the generic path rather than misapply a v4 rewrite.
    if rd.nptv6 && rd.ether_type != 0x86dd {
        return None;
    }

    let eth_params = RewriteEthParams {
        dst_mac: rd.dst_mac,
        src_mac: rd.src_mac,
        vlan_id: rd.tx_vlan_id,
        ether_type: rd.ether_type,
        apply_nat: !rd.fabric_redirect || rd.apply_nat_on_fabric,
        preencoded_eth: (rd.eth_len != 0).then_some((rd.eth_header, rd.eth_len)),
    };

    let plan = super::rewrite_plan_eth_from_parts_with_l3_info(
        area,
        desc,
        (*meta).into(),
        &eth_params,
        l3_info,
    )?;
    let skip_ttl = plan.prep.skip_ttl;
    let apply_nat = plan.prep.apply_nat;
    let fold_l4_csum = apply_nat && rd.l4_csum_delta != 0;

    // Read-only validation runs FIRST against the pristine frame (#5466
    // transactionality: ZERO UMEM mutation before every bail gate passes).
    let (rel_l4, l4_checksum_field_offset, v6_meta) = {
        let frame = area.slice(desc.addr as usize, desc.len as usize)?;
        let l3_end = plan.l3.checked_add(plan.payload_len)?;
        let l3_payload = frame.get(plan.l3..l3_end)?;
        // #1852: the descriptor fast path applies a precomputed L4-checksum
        // delta and inline port writes at the L4 offset, both of which would
        // corrupt a non-first fragment's payload. Defer to the generic path
        // (`rewrite_forwarded_frame_in_place` via the caller's
        // `.or_else(...)`), which carries the leaf-level fragment gate.
        let skip_non_first_frag_check =
            l3_info.is_some_and(|info| info.valid && !info.is_non_first_frag);
        if !skip_non_first_frag_check
            && !l3_payload.is_empty()
            && is_non_first_fragment(l3_payload, meta.addr_family)
        {
            return None;
        }
        match rd.ether_type {
            0x0800 => {
                let (rel_l4, csum_off) = validate_rewrite_descriptor_ipv4(
                    l3_payload,
                    skip_ttl,
                    meta.protocol,
                    expected_ports,
                    fold_l4_csum,
                )?;
                (rel_l4, csum_off, None)
            }
            0x86dd => {
                // Cohered offsets for IPv6 transport validation/apply.
                let mut adj = *meta;
                adj.l3_offset = plan.l3 as u16;
                if !plan.stamp_trusted {
                    adj.l4_offset = plan.l3 as u16;
                }
                let (rel_l4, csum_off) = validate_rewrite_descriptor_ipv6(
                    l3_payload,
                    skip_ttl,
                    adj,
                    expected_ports,
                    fold_l4_csum,
                )?;
                (rel_l4, csum_off, Some(adj))
            }
            _ => return None,
        }
    };

    // All gates cleared: commit Ethernet header + L3/L4 mutations.
    // On the hot non-memmove path, fuse Ethernet header write + IP/L4 mutation
    // into ONE `slice_mut_unchecked` with fixed-width 14B/18B Eth stores.
    let needs_memmove = matches!(
        plan.prep.l2_rewrite,
        InPlaceL2Rewrite::VlanPushMemmoveNoHeadroom | InPlaceL2Rewrite::UnsupportedMemmove
    );
    if needs_memmove {
        rewrite_commit_eth_from_plan(area, desc, &plan, &eth_params)?;
    }
    let frame_len = plan.prep.frame_len;
    let eth_len = plan.prep.eth_len;
    let packet = unsafe { area.slice_mut_unchecked(plan.prep.tx_offset as usize, frame_len)? };
    if !needs_memmove {
        if rd.eth_len as usize == eth_len {
            if eth_len == 14 {
                packet[..14].copy_from_slice(&rd.eth_header[..14]);
            } else {
                packet[..18].copy_from_slice(&rd.eth_header[..18]);
            }
        } else {
            write_eth_header_slice(
                &mut packet[..eth_len],
                rd.dst_mac,
                rd.src_mac,
                rd.tx_vlan_id,
                rd.ether_type,
            )?;
        }
    }
    let ip = plan.prep.ip_start;

    match rd.ether_type {
        0x0800 => apply_rewrite_descriptor_ipv4(
            packet,
            ip,
            rel_l4,
            l4_checksum_field_offset,
            skip_ttl,
            apply_nat,
            meta.protocol,
            rd,
        ),
        0x86dd => apply_rewrite_descriptor_ipv6(
            packet,
            ip,
            rel_l4,
            l4_checksum_field_offset,
            skip_ttl,
            apply_nat,
            v6_meta.expect("validated IPv6 meta"),
            rd,
        ),
        // Unreachable: `rd.ether_type` was validated above before the commit.
        _ => return None,
    }

    // Checksum verification for descriptor path (debug only).
    if cfg!(feature = "debug-log") {
        verify_built_frame_checksums(&packet[..frame_len]);
    }
    Some(InPlaceRewriteResult {
        offset: plan.prep.tx_offset,
        len: frame_len as u32,
        l2_rewrite: plan.prep.l2_rewrite,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::afxdp::frame::ParsedPacketL3Info;
    use crate::afxdp::PROTO_TCP;

    #[test]
    fn ipv4_no_nat_one_step_ttl_csum_matches_two_step_for_all_u16() {
        let rd = RewriteDescriptor {
            dst_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            src_mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            ether_type: 0x0800,
            ..RewriteDescriptor::default()
        };
        assert!(!rd.has_nat());

        let mut pkt = [0u8; 54];
        pkt[14] = 0x45;
        for old_csum in 0u16..=u16::MAX {
            pkt[14 + 8] = 64;
            pkt[14 + 10..14 + 12].copy_from_slice(&old_csum.to_be_bytes());
            apply_rewrite_descriptor_ipv4(&mut pkt, 14, 20, None, false, true, PROTO_TCP, &rd);
            let fast = u16::from_be_bytes([pkt[14 + 10], pkt[14 + 11]]);

            let mut sum = ((!old_csum as u32) & 0xffff) + 0xFEFF;
            sum = (sum & 0xffff) + (sum >> 16);
            sum = (sum & 0xffff) + (sum >> 16);
            let reference = !(sum as u16);
            assert_eq!(
                fast, reference,
                "1-step TTL-1 IPv4 checksum diverged for old_csum={old_csum:#06x}"
            );
            assert_eq!(pkt[14 + 8], 63);
        }
    }

    #[test]
    fn fused_non_memmove_rewrite_preserves_5466_transactionality_and_eth_stores() {
        let mut area = MmapArea::new(8192).expect("mmap");
        let addr = 256u64;
        // Minimal valid IPv4 TCP frame (14B eth + 20B IPv4 + 20B TCP = 54B).
        let mut frame = [0u8; 54];
        frame[0..6].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        frame[6..12].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&40u16.to_be_bytes());
        frame[22] = 1; // TTL=1 -> must bail with ZERO UMEM writes (#5466).
        frame[23] = PROTO_TCP;
        frame[34..36].copy_from_slice(&12345u16.to_be_bytes());
        frame[36..38].copy_from_slice(&80u16.to_be_bytes());
        area.slice_mut(addr as usize, frame.len())
            .unwrap()
            .copy_from_slice(&frame);

        let dst_mac = [0x02, 0xde, 0xad, 0xbe, 0xef, 0x01];
        let src_mac = [0x02, 0xca, 0xfe, 0xba, 0xbe, 0x02];
        let (eth_header, eth_len) = RewriteDescriptor::encode_eth_header(dst_mac, src_mac, 0, 0x0800);
        let rd = RewriteDescriptor {
            dst_mac,
            src_mac,
            ether_type: 0x0800,
            eth_header,
            eth_len,
            ..RewriteDescriptor::default()
        };
        let meta = UserspaceDpMeta {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            l3_offset: 14,
            l4_offset: 34,
            pkt_len: 54,
            ..UserspaceDpMeta::default()
        };
        let desc = XdpDesc {
            addr,
            len: 54,
            options: 0,
        };
        let l3_info = ParsedPacketL3Info {
            l3_offset: 14,
            declared_l3_end: 54,
            ip_declared_len: 40,
            stamp_trusted: true,
            is_non_first_frag: false,
            is_any_frag: false,
            valid: true,
        };

        // Case 1: TTL=1 bail -> UMEM bytes must stay pristine (#5466).
        assert!(
            apply_rewrite_descriptor_with_l3_info(&area, desc, &meta, &rd, Some((12345, 80)), Some(l3_info))
                .is_none()
        );
        assert_eq!(area.slice(addr as usize, 54).unwrap(), &frame);

        // Case 2: TTL=64 but wrong expected port -> UMEM bytes must stay pristine (#5466).
        frame[22] = 64;
        area.slice_mut(addr as usize, frame.len())
            .unwrap()
            .copy_from_slice(&frame);
        assert!(
            apply_rewrite_descriptor_with_l3_info(&area, desc, &meta, &rd, Some((9999, 80)), Some(l3_info))
                .is_none()
        );
        assert_eq!(area.slice(addr as usize, 54).unwrap(), &frame);

        // Case 3: valid packet -> fused single-slice rewrite updates 14B Eth + TTL=63.
        let res = apply_rewrite_descriptor_with_l3_info(
            &area,
            desc,
            &meta,
            &rd,
            Some((12345, 80)),
            Some(l3_info),
        )
        .expect("valid fused rewrite must succeed");
        assert_eq!(res.offset, addr);
        assert_eq!(res.len, 54);
        let out = area.slice(addr as usize, 54).unwrap();
        assert_eq!(&out[..14], &eth_header[..14]);
        assert_eq!(out[22], 63);

        // Case 4: VLAN push with headroom (18B Eth store at addr - 4).
        area.slice_mut(addr as usize, frame.len())
            .unwrap()
            .copy_from_slice(&frame);
        let (vlan_hdr, vlan_len) = RewriteDescriptor::encode_eth_header(dst_mac, src_mac, 100, 0x0800);
        let rd_vlan = RewriteDescriptor {
            dst_mac,
            src_mac,
            tx_vlan_id: 100,
            ether_type: 0x0800,
            eth_header: vlan_hdr,
            eth_len: vlan_len,
            ..RewriteDescriptor::default()
        };
        let res_vlan = apply_rewrite_descriptor_with_l3_info(
            &area,
            desc,
            &meta,
            &rd_vlan,
            Some((12345, 80)),
            Some(l3_info),
        )
        .expect("valid 18B VLAN push rewrite must succeed");
        assert_eq!(res_vlan.offset, addr - 4);
        assert_eq!(res_vlan.len, 58);
        let out_vlan = area.slice(res_vlan.offset as usize, 58).unwrap();
        assert_eq!(&out_vlan[..18], &vlan_hdr[..18]);
        assert_eq!(out_vlan[18 + 8], 63);
    }
}
