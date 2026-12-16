//! Orchestrator for `build_forwarded_frame_into_from_frame`.
//!
//! Computes the L2 prelude (eth header write + payload memcpy +
//! resolution of `apply_nat` / `selected_tcp_mss` / `force_tunnel_l4_recompute`)
//! and dispatches to the address-family helper.
//!
//! Codegen contract (see docs/pr/1352-frame-build-rewrite-split/plan.md):
//!   - This orchestrator is `#[inline(never)]` + concrete `meta:
//!     ForwardPacketMeta` to structurally guarantee ONE binary
//!     definition (no transitive duplication through the 5 caller
//!     wrappers, no generic monomorphization fanout).
//!   - Per-family helpers (`build/ipv4.rs`, `build/ipv6.rs`) are
//!     `#[inline(always)]` to fold into this orchestrator's body.

mod ipv4;
mod ipv6;

use ipv4::build_forwarded_frame_into_ipv4;
use ipv6::build_forwarded_frame_into_ipv6;

use super::{
    decode_frame_summary, frame_has_tcp_rst, frame_l3_offset, ipv6_ah_sighted, nibble_checked_l3,
    select_tcp_mss, trim_l3_payload, verify_built_frame_checksums, write_eth_header_slice,
    ForwardPacketMeta, ForwardingDisposition, ForwardingState, SessionDecision,
};
use smallvec::SmallVec;

#[inline(never)]
pub(in crate::afxdp) fn build_forwarded_frame_into_from_frame(
    out: &mut [u8],
    frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    apply_nat_on_fabric: bool,
    expected_ports: Option<(u16, u16)>,
) -> Option<usize> {
    build_forwarded_frame_into_from_frame_with_dscp(
        out,
        frame,
        meta,
        decision,
        forwarding,
        apply_nat_on_fabric,
        expected_ports,
        None,
    )
}

pub(in crate::afxdp) fn build_forwarded_frame_into_from_frame_with_dscp(
    out: &mut [u8],
    frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    apply_nat_on_fabric: bool,
    expected_ports: Option<(u16, u16)>,
    dscp_rewrite: Option<u8>,
) -> Option<usize> {
    let dst_mac = decision.resolution.neighbor_mac?;
    // Trust the stamped L3 offset only when the nibble at it matches the
    // family (#9900 F-095); a wrong-but-plausible stamp falls back to the
    // wire parse instead of shifting the payload copy and every L3 rewrite.
    // GPT-5: the L4 stamp dies with a distrusted L3 (neutralize to `l3`,
    // forcing wire derivation in `v6_rel_l4_offset`).
    let checked = nibble_checked_l3(frame, meta.l3_offset, meta.addr_family)?;
    let l3 = checked.l3;
    let mut meta = meta;
    meta.l3_offset = l3 as u16;
    if !checked.stamp_trusted {
        meta.l4_offset = l3 as u16;
    }
    if l3 >= frame.len() {
        return None;
    }
    let raw_payload = &frame[l3..];
    let payload = trim_l3_payload(raw_payload, meta);
    let (src_mac, vlan_id, apply_nat) =
        if decision.resolution.disposition == ForwardingDisposition::FabricRedirect {
            (
                decision.resolution.src_mac?,
                decision.resolution.tx_vlan_id,
                apply_nat_on_fabric,
            )
        } else {
            (
                decision.resolution.src_mac?,
                decision.resolution.tx_vlan_id,
                true,
            )
        };
    let qinq_tag = forwarding
        .parity
        .qinq_egress_tag(decision.resolution.egress_ifindex);
    let eth_len = if qinq_tag.is_some() {
        22
    } else if vlan_id > 0 {
        18
    } else {
        14
    };
    let ether_type = match meta.addr_family as i32 {
        libc::AF_INET => 0x0800,
        libc::AF_INET6 => 0x86dd,
        _ => return None,
    };
    let frame_len = eth_len + payload.len();
    if frame_len > out.len() {
        return None;
    }
    if let Some(qinq) = qinq_tag {
        super::qinq::write_eth_header_qinq_slice(
            out.get_mut(..eth_len)?,
            dst_mac,
            src_mac,
            qinq,
            ether_type,
        )?;
    } else {
        write_eth_header_slice(
            out.get_mut(..eth_len)?,
            dst_mac,
            src_mac,
            vlan_id,
            ether_type,
        )?;
    }
    let payload_out = out.get_mut(eth_len..frame_len)?;
    // SAFETY: source (payload) and destination (payload_out) are distinct
    // buffers — payload is from the ingress UMEM, payload_out is in the
    // egress UMEM. Lengths are equal because both span eth_len..frame_len.
    debug_assert_eq!(payload_out.len(), payload.len());
    unsafe {
        core::ptr::copy_nonoverlapping(payload.as_ptr(), payload_out.as_mut_ptr(), payload.len());
    }
    let force_tunnel_l4_recompute = decision.resolution.tunnel_endpoint_id != 0
        || forwarding
            .tailscale
            .matches_egress_ifindex_in(forwarding, decision.resolution.egress_ifindex);
    // #2486: select the MSS clamp by per-packet forwarding context
    // (all-tcp / gre-in / tunnel-egress). #2299: tunnel egress still
    // dispatches by kind inside `select_tcp_mss` — WG needs the larger
    // WG-overhead-aware value, not the GRE formula (which would clamp too
    // high and get the peer's full-MSS data dropped at the WG encap MTU
    // guard). Plain forwarded SYNs now clamp to `all-tcp`; GRE-decapped
    // ingress SYNs clamp to `gre-in` (was previously dead config).
    // #10729 X2-F6: never clamp through AH (see the in-place path gate).
    let selected_tcp_mss = if ipv6_ah_sighted(frame, meta.addr_family, l3) {
        0
    } else {
        select_tcp_mss(forwarding, decision, &meta)
    };
    let ip_start = eth_len;
    match meta.addr_family as i32 {
        libc::AF_INET => build_forwarded_frame_into_ipv4(
            &mut out[..frame_len],
            ip_start,
            meta,
            decision,
            apply_nat,
            expected_ports,
            selected_tcp_mss,
            force_tunnel_l4_recompute,
        )?,
        libc::AF_INET6 => build_forwarded_frame_into_ipv6(
            &mut out[..frame_len],
            ip_start,
            meta,
            decision,
            apply_nat,
            expected_ports,
            selected_tcp_mss,
            force_tunnel_l4_recompute,
        )?,
        _ => return None,
    }
    // Debug: dump first N built frames' Ethernet + IP headers to see post-NAT on wire
    if cfg!(feature = "debug-log") {
        thread_local! {
            static BUILD_FWD_DBG_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
        }
        BUILD_FWD_DBG_COUNT.with(|c| {
            let n = c.get();
            if n < 30 {
                c.set(n + 1);
                let pkt_detail = decode_frame_summary(out);
                eprintln!(
                    "DBG BUILT_ETH[{}]: vlan={} frame_len={} proto={} {}",
                    n, vlan_id, frame_len, meta.protocol, pkt_detail,
                );
                // For the first 3 frames, also dump the full IP+TCP header hex
                if n < 3 {
                    let dump_len = frame_len.min(out.len()).min(eth_len + 60);
                    let hex: String = out[..dump_len]
                        .iter()
                        .map(|b| format!("{:02x}", b))
                        .collect::<Vec<_>>()
                        .join(" ");
                    eprintln!("DBG BUILT_HEX[{n}]: {hex}");
                }
            }
        });
    }
    // Checksum verification: recompute from scratch and compare to incremental update.
    if cfg!(feature = "debug-log") {
        verify_built_frame_checksums(&out[..frame_len]);
    }

    // RST corruption check: detect if frame building introduced a TCP RST
    // that wasn't in the source frame.
    if cfg!(feature = "debug-log") {
        let out_has_rst = frame_has_tcp_rst(&out[..frame_len]);
        let in_has_rst = frame_has_tcp_rst(frame);
        if out_has_rst && !in_has_rst {
            thread_local! {
                static BUILD_RST_CORRUPT_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
            }
            BUILD_RST_CORRUPT_COUNT.with(|c| {
                let n = c.get();
                if n < 20 {
                    c.set(n + 1);
                    let in_summary = decode_frame_summary(frame);
                    let out_summary = decode_frame_summary(&out[..frame_len]);
                    eprintln!(
                        "RST_CORRUPT BUILD[{}]: frame build INTRODUCED RST! in=[{}] out=[{}]",
                        n, in_summary, out_summary,
                    );
                    let in_hex_len = frame.len().min(80);
                    let in_hex: String = frame[..in_hex_len]
                        .iter()
                        .map(|b| format!("{:02x}", b))
                        .collect::<Vec<_>>()
                        .join(" ");
                    let out_hex_len = frame_len.min(out.len()).min(80);
                    let out_hex: String = out[..out_hex_len]
                        .iter()
                        .map(|b| format!("{:02x}", b))
                        .collect::<Vec<_>>()
                        .join(" ");
                    eprintln!("RST_CORRUPT IN_HEX[{n}]: {in_hex}");
                    eprintln!("RST_CORRUPT OUT_HEX[{n}]: {out_hex}");
                }
            });
        }
    }
    // #19972: apply DSCP rewrite on the built IP header BEFORE MPLS label
    // imposition so labelled copy-fallback and deferred-retry frames carry the
    // rewritten inner DSCP and never run DSCP rewrite over EtherType 0x8847.
    if let Some(dscp) = dscp_rewrite {
        let _ = super::apply_dscp_rewrite_to_frame(&mut out[..frame_len], dscp);
    }
    // #19577: IP-to-MPLS label imposition for labelled egress routes.
    // Single predicted-false inline boolean check when MPLS is disabled.
    // Skipped for tunnel-inner plaintext (`tunnel_endpoint_id != 0`) and
    // receives the full backing `out` buffer so shifting by `stack_bytes` fits.
    if forwarding.has_mpls && !force_tunnel_l4_recompute {
        return crate::afxdp::mpls_stage::maybe_impose_mpls_on_built_frame(
            out,
            frame_len,
            eth_len,
            meta,
            decision,
            forwarding,
        )
        .ok();
    }
    Some(frame_len)
}

/// #19972: compute MPLS imposition overhead for a translated untunnelled NAT64 frame.
pub(super) fn nat64_mpls_imposition_overhead(
    inner: &[u8],
    translated_meta: Option<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> usize {
    if decision.resolution.tunnel_endpoint_id != 0
        || !forwarding.has_mpls
        || !forwarding.mpls.has_imposition
    {
        return 0;
    }
    let (Some(mut inner_meta), Some(eth_len)) = (translated_meta, frame_l3_offset(inner)) else {
        return 0;
    };
    inner_meta.l3_offset = eth_len as u16;
    crate::afxdp::mpls_stage::mpls_imposition_overhead_for_frame(
        inner, inner_meta, decision, forwarding,
    )
}

/// #19972: adjust NAT64 fragmentation MTUs for MPLS label stack overhead, failing closed
/// if the remaining budget cannot carry a minimum-size IPv4/IPv6 datagram.
pub(super) fn adjust_nat64_mtus_for_mpls(
    v4_mtu: usize,
    v6_mtu: usize,
    mpls_overhead: usize,
) -> Option<(usize, usize)> {
    if mpls_overhead == 0 {
        return Some((v4_mtu, v6_mtu));
    }
    let v4 = if v4_mtu > 0 {
        let rem = v4_mtu.saturating_sub(mpls_overhead);
        if rem < 68 {
            return None;
        }
        rem
    } else {
        0
    };
    let v6 = if v6_mtu > 0 {
        let rem = v6_mtu.saturating_sub(mpls_overhead);
        if rem < 1280 {
            return None;
        }
        rem
    } else {
        0
    };
    Some((v4, v6))
}

/// #19972: impose MPLS labels on every untunnelled NAT64 output frame (single or fragmented).
pub(super) fn impose_mpls_on_nat64_frames(
    inner_frames: SmallVec<[crate::afxdp::cos::redirect_pool::PooledBuffer; 1]>,
    mpls_overhead: usize,
    inner_meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> Option<SmallVec<[(crate::afxdp::cos::redirect_pool::PooledBuffer, Option<super::wg::WgEncapCommit>); 1]>>
{
    let mut out_frames: SmallVec<
        [(crate::afxdp::cos::redirect_pool::PooledBuffer, Option<super::wg::WgEncapCommit>); 1],
    > = SmallVec::new();
    let mut iter = inner_frames.into_iter();
    while let Some(frame) = iter.next() {
        let Some(eth_len) = frame_l3_offset(&frame) else {
            crate::afxdp::cos::redirect_pool::recycle(frame);
            for rem in iter {
                crate::afxdp::cos::redirect_pool::recycle(rem);
            }
            for (built, _) in out_frames {
                crate::afxdp::cos::redirect_pool::recycle(built);
            }
            return None;
        };
        let frame_len = frame.len();
        let target_len = frame_len.saturating_add(mpls_overhead);
        let mut out = crate::afxdp::cos::redirect_pool::checkout_with_capacity(target_len);
        crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut out, target_len);
        out[..frame_len].copy_from_slice(&frame);
        crate::afxdp::cos::redirect_pool::recycle(frame);
        match crate::afxdp::mpls_stage::maybe_impose_mpls_on_built_frame(
            &mut out,
            frame_len,
            eth_len,
            inner_meta,
            decision,
            forwarding,
        ) {
            Ok(new_len) => {
                out.truncate(new_len);
                out_frames.push((out, None));
            }
            Err(()) => {
                crate::afxdp::cos::redirect_pool::recycle(out);
                for rem in iter {
                    crate::afxdp::cos::redirect_pool::recycle(rem);
                }
                for (built, _) in out_frames {
                    crate::afxdp::cos::redirect_pool::recycle(built);
                }
                return None;
            }
        }
    }
    Some(out_frames)
}
