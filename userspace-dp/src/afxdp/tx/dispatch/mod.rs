// Dispatch module (#1443). Pure code-motion split of the original
// 1474-LOC `dispatch.rs` into cohesive submodules:
//
// - `cos`             — Phase 1 (CoS TX-selection resolve) +
//                       the COS fast-path helpers
//                       (cos_queue_fast_path_for_request,
//                        cos_owner_live_for_request,
//                        request_runs_under_shared_exact_policy,
//                        enqueue_local_request_to_target_or_owner).
// - `shared_recycle`  — Phase 10 + cross-tick recycle routing
//                       (apply_shared_recycles*,
//                        resolve_tx_binding_ifindex,
//                        and the slot-resolution helpers).
// - `slow_path`       — handle_forward_build_failure,
//                       maybe_reinject_slow_path*, slow_path_admit
//                       (the single admit/refuse decision, #6664),
//                       extract_l3_packet* family. All marked
//                       #[cold] #[inline(never)] per AGY round-2
//                       finding D.
//
// The orchestrator (`enqueue_pending_forwards`) and Phase 8
// (try_inplace_rewrite_or_build) intentionally stay in `mod.rs` for
// this PR — Phase 8 body extraction is deferred to a follow-up so
// reviewers can compare the in-tree control flow against current
// master without a body-shape diff. See plan.md §"Out of scope".
//
// External callers reach the re-exported symbols via the
// `use self::tx::dispatch::*;` glob at `afxdp/mod.rs:140`. The
// re-export block below preserves every `pub(in crate::afxdp)`
// symbol verbatim.

use super::*;
use smallvec::SmallVec;

use super::tcp_segmentation::segment_forwarded_tcp_frames_into_prepared;
use crate::afxdp::frame::{
    ForwardFrameBuildOptions, segment_forwarded_tcp_frames_from_frame_with_dscp,
};

mod cos;
mod shared_recycle;
mod slow_path;

use cos::{
    cos_owner_live_for_request, enqueue_local_request_to_target_or_owner,
    enqueue_local_request_to_target_or_owner_with_gre_seq, request_runs_under_shared_exact_policy,
};
pub(in crate::afxdp) use shared_recycle::{
    SplitRecycleCurrent, apply_shared_recycles, apply_shared_recycles_split,
    apply_shared_recycles_to_bindings, log_shared_recycle_unknown_slot_drops,
    log_shared_recycle_unknown_slot_rescues, record_shared_recycle_unknown_slot_drops,
    record_shared_recycle_unknown_slot_rescues, resolve_tx_binding_ifindex, split_is_single_region,
};
// Test-only access to internal shared_recycle helpers from the dispatch
// tests (the `tests/` submodule under this `mod.rs`, reached via `use
// super::*`).
#[cfg(test)]
use shared_recycle::{
    SHARED_RECYCLE_UNKNOWN_SLOT_DROPS_LOGGED, SHARED_RECYCLE_UNKNOWN_SLOT_RESCUES_LOGGED,
    shared_recycle_target_index, shared_recycle_target_index_for_split,
};
pub(in crate::afxdp) use slow_path::{
    SlowPathOutlet, handle_forward_build_failure, maybe_reinject_slow_path_from_frame_with_outlet,
    reinject_host_authorized, slow_path_admit, slow_path_l3_dst_ip,
};
#[cfg(test)]
pub(in crate::afxdp) use slow_path::{
    extract_l3_packet_with_nat, maybe_reinject_slow_path, maybe_reinject_slow_path_from_frame,
    slow_path_route_identity_requires_drop,
};
// pub(in crate::afxdp::tx) was previously pub(super) on the
// extract_l3_packet[_from_frame] family; the re-export keeps the
// pre-split sibling-tx/ visibility verbatim.

// #2208: test-only fault injection for the oversized-frame control flow.
// A built copy-path frame larger than `tx_frame_capacity()` (4096) cannot
// be produced from a single in-UMEM ingress frame in a unit test (the
// frame itself is capped at one UMEM frame), so this thread-local lets the
// dispatch tests force the oversized branch to prove it recycles the
// ingress descriptor (the pre-fix bare `continue;` leaked it). It is
// `#[cfg(test)]` only and DCEs out of release builds — the hot path keeps
// the bare `cp_len > tx_frame_capacity()` comparison with zero added cost.
#[cfg(test)]
thread_local! {
    static FORCE_OVERSIZED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[inline(always)]
fn copy_frame_is_oversized(cp_len: usize) -> bool {
    #[cfg(test)]
    if FORCE_OVERSIZED.with(|c| c.get()) {
        return true;
    }
    cp_len > tx_frame_capacity()
}

// #4041: test-only fault injection for the direct-TX tuple-mismatch
// diagnostic. The mismatch is a builder-bug paranoia check that a CORRECT
// builder can never trip — the call sites compare the built L4 ports
// against the POST-NAT expectation (`post_nat_expected_ports`), so a
// correct translation returns `None` on a real frame. (Pre-#9782 this
// relied on `enforce_expected_ports()` making built ports equal the
// pre-NAT tuple — which was the clobber being fixed.) To exercise the
// single-recycle invariant on the diagnostic branch (where the frame's
// `tx_offset` must be returned to `free_tx_frames` EXACTLY once), this
// thread-local forces the branch. Like `FORCE_OVERSIZED` above it is
// `#[cfg(test)]` only and DCEs out of release builds.
#[cfg(test)]
thread_local! {
    static FORCE_TUPLE_MISMATCH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// #4041: wrapper around `forward_tuple_mismatch_reason` that lets the dispatch
// tests force the direct-TX mismatch branch. The hot path is a single tail call
// (the `#[cfg(test)]` block DCEs out), so release builds keep the bare check.
#[inline(always)]
fn direct_tx_tuple_mismatch_reason(
    source_ports: Option<(u16, u16)>,
    expected_ports: Option<(u16, u16)>,
    built_ports: Option<(u16, u16)>,
) -> Option<String> {
    #[cfg(test)]
    if FORCE_TUPLE_MISMATCH.with(|c| c.get()) {
        return Some("forward_tuple_mismatch:forced-test".to_string());
    }
    forward_tuple_mismatch_reason(source_ports, expected_ports, built_ports)
}

#[inline]
pub(in crate::afxdp) fn recycle_ingress_source_frame(
    ingress_binding: &mut BindingWorker,
    source_offset: u64,
    source_is_tx_pool: bool,
    now_ns: u64,
) {
    if source_is_tx_pool {
        ingress_binding
            .tx_pipeline
            .free_tx_frames
            .push_back(source_offset);
        return;
    }
    ingress_binding
        .tx_pipeline
        .pending_fill_frames
        .push_back(source_offset);
    if ingress_binding.tx_pipeline.pending_fill_frames.len() >= FILL_BATCH_SIZE {
        let _ = drain_pending_fill(ingress_binding, now_ns);
    }
}

/// Derive the egress-MTU Path-MTU-Discovery reply for a forwarded frame the
/// TCP-segmentation path did not handle (non-TCP, TCP seg-miss, or
/// non-segmentable TCP). Pure code-motion split out of
/// `enqueue_pending_forwards` (#4408 increment 1) — behaviour is identical to
/// the inline block it replaces.
///
/// #2301 + #2330: #2301 handled ONLY plain forwards (size-preserving), where
/// the egress MTU compared against the SOURCE frame is exact. #2330 closes the
/// gap for the size-CHANGING paths (NAT64, native GRE, WireGuard): there the
/// on-wire frame grows (encap) or its header shrinks/grows (NAT64), so a
/// source-frame-vs-egress comparison is wrong. Instead we derive the
/// INNER-source MTU (the largest inner IP packet whose TRANSFORMED frame fits
/// the egress/transport MTU) from the #2300/#2331 SSOT helpers
/// (`native_gre_inner_mtu` / `wg::mss::wg_inner_mtu` / the NAT64 v6<->v4 header
/// delta) and compare the SAME inner `source_frame` against THAT.
///
/// In all three transformed cases `source_frame` IS the pre-encap /
/// pre-translation inner packet and `meta.addr_family` is the inner family, so
/// the existing `build_frag_needed_v4` / `build_packet_too_big_v6` builders
/// already target the correct inner source — they just carry the inner MTU
/// instead of the egress MTU. The generated PTB then routes through
/// `classify_generated_reply` (#2328) at the finalizer, exactly like the plain
/// path. When `mtu` is 0 (no MTU resolvable / unknown tunnel kind)
/// `forwarded_egress_mtu_decision` returns `Forward` (fail-open) and the
/// transformed frame falls through to its normal build (and, for GRE/WG
/// oversize, the #2331 encap drop guard). This CLOSES the signal #2331
/// deferred here: an oversized GRE/WG inner now yields a PTB instead of a
/// silent `GRE_ENCAP_DF_OVERSIZE_DROPS` / `encap_mtu_drops`.
///
/// Returns `(ptb_reply, mtu_signalled)`:
/// - `ptb_reply` — the built ICMP Frag-Needed (v4) / Packet-Too-Big (v6) to
///   emit back out the ingress interface, or `None` when no PTB is needed, the
///   reply is RFC/rate-limit suppressed, or the builder returned `None`.
/// - `mtu_signalled` — `true` when the oversized original MUST be dropped (a
///   PTB decision fired, whether or not a reply could be built). A `None`
///   `ptb_reply` with `mtu_signalled == true` is the fail-closed silent drop.
/// #16512: outcome of the egress-MTU decision. `outer_fragments` carries
/// built outer frames (GRE/WG, already fragmented below IPv6) that the
/// caller enqueues on the EGRESS binding instead of forwarding the
/// original; non-empty implies `mtu_signalled == false` (delivery, not
/// a PTB drop) and `ptb_reply == None`.
pub(in crate::afxdp) struct EgressPtbOutcome {
    pub(in crate::afxdp) ptb_reply: Option<Vec<u8>>,
    pub(in crate::afxdp) mtu_signalled: bool,
    pub(in crate::afxdp) outer_fragments: Vec<Vec<u8>>,
    pub(in crate::afxdp) outer_wg_commit: Option<crate::afxdp::frame::WgEncapCommit>,
}

#[cfg(test)]
#[inline]
pub(in crate::afxdp) fn compute_forwarded_egress_ptb(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    is_nat64: bool,
    uses_native_tunnel: bool,
    ingress_ident: &BindingIdentity,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
) -> EgressPtbOutcome {
    compute_forwarded_egress_ptb_with_dynamic(
        source_frame,
        meta,
        decision,
        forwarding,
        is_nat64,
        uses_native_tunnel,
        ingress_ident,
        recent_exceptions,
        None,
    )
}

#[cfg(test)]
pub(in crate::afxdp) fn compute_forwarded_egress_ptb_with_dynamic(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    is_nat64: bool,
    uses_native_tunnel: bool,
    ingress_ident: &BindingIdentity,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> EgressPtbOutcome {
    compute_forwarded_egress_ptb_with_dynamic_and_dscp(
        source_frame,
        meta,
        decision,
        forwarding,
        is_nat64,
        uses_native_tunnel,
        ingress_ident,
        recent_exceptions,
        dynamic_neighbors,
        None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "#19326: mirrors compute_forwarded_egress_ptb_with_dynamic with pre-encap DSCP rewrite"
)]
pub(in crate::afxdp) fn compute_forwarded_egress_ptb_with_dynamic_and_dscp(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    is_nat64: bool,
    uses_native_tunnel: bool,
    ingress_ident: &BindingIdentity,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    dscp_rewrite: Option<u8>,
) -> EgressPtbOutcome {
    let mut ptb_reply: Option<Vec<u8>> = None;
    let mut mtu_signalled = false;
    let is_fabric_redirect =
        decision.resolution.disposition == ForwardingDisposition::FabricRedirect;
    let peer_mtu_info = decision.resolution.fabric_redirect_peer_mtu();
    let effective_is_nat64 = is_nat64 || peer_mtu_info.is_nat64;
    // #19236: session-miss NAT64 (`!is_nat64 && peer_mtu_info.is_nat64`) crosses
    // the fabric wire untranslated in the ingress family (the peer translates on
    // egress). Established NAT64 (`is_nat64 == true`) translates on THIS node
    // before fabric TX, so it crosses the fabric in the translated family and
    // uses the standard `else if is_nat64 || uses_native_tunnel` path where
    // `egress_mtu = min_nonzero_mtu(fabric_interface_mtu, peer_mtu_info.mtu)`.
    let peer_miss_nat64 = is_fabric_redirect && !is_nat64 && peer_mtu_info.is_nat64;
    let effective_uses_native_tunnel =
        uses_native_tunnel || (peer_mtu_info.uses_native_tunnel && peer_mtu_info.mtu != 0);
    let fabric_interface_mtu = if is_fabric_redirect {
        forwarding
            .egress
            .get(&decision.resolution.egress_ifindex)
            .or_else(|| forwarding.egress.get(&decision.resolution.tx_ifindex))
            .map(|egress| egress.mtu)
            .unwrap_or(0)
    } else {
        0
    };
    let egress_mtu = forwarded_egress_mtu(decision, forwarding);
    // WG's MTU lookup must use the destination in the transformed inner frame:
    // NAT64 still has the original-family destination in `source_frame`.
    // Perf #14300: inner_dst is consumed only by the WireGuard arm of
    // `post_transform_inner_mtu`; skip the frame parse on every other
    // path (plain / NAT64-only / GRE), where it was computed and dropped.
    let inner_dst = crate::afxdp::icmp_ptb::post_transform_inner_destination(
        source_frame,
        meta,
        decision,
        is_nat64,
        crate::afxdp::icmp_ptb::post_transform_needs_inner_dst(decision, forwarding),
    );
    let mut mpls_imposition_overhead = 0usize;
    let (mtu, run_nat64_v6_v4_branch) = if peer_miss_nat64 {
        // #19236: for a session-miss NAT64 fabric redirect, `peer_mtu_info.mtu`
        // is the peer's effective egress (or tunnel inner) MTU in the
        // translated family, while the packet crosses the fabric wire
        // untranslated in the inner family. When the peer egress MTU is known,
        // apply the RFC 7915 ±20 header delta and cap against the fabric link
        // MTU; when unknown (0), fall back to a plain check against the fabric
        // link MTU only.
        let peer_base = peer_mtu_info.mtu as usize;
        if peer_base == 0 {
            (fabric_interface_mtu, false)
        } else {
            let peer_inner = match meta.addr_family as i32 {
                libc::AF_INET6 => peer_base.saturating_add(20),
                libc::AF_INET => peer_base.saturating_sub(20),
                _ => 0,
            };
            (
                crate::afxdp::forwarding::min_nonzero_mtu(fabric_interface_mtu, peer_inner),
                meta.addr_family as i32 == libc::AF_INET6,
            )
        }
    } else if is_nat64 || uses_native_tunnel {
        // #19972: untunnelled NAT64 over a labelled MPLS egress must account
        // for label-stack overhead in the post-translation MTU budget so
        // oversized packets trigger PMTUD instead of silent downstream drops.
        let effective_egress_mtu = if is_nat64
            && !uses_native_tunnel
            && forwarding.has_mpls
            && decision.resolution.disposition != ForwardingDisposition::FabricRedirect
        {
            mpls_imposition_overhead = crate::afxdp::mpls_stage::mpls_imposition_overhead_for_frame(
                source_frame,
                meta,
                decision,
                forwarding,
            );
            if mpls_imposition_overhead > 0 && egress_mtu > 0 {
                egress_mtu.saturating_sub(mpls_imposition_overhead).max(1)
            } else {
                egress_mtu
            }
        } else {
            egress_mtu
        };
        (
            crate::afxdp::icmp_ptb::post_transform_inner_mtu(
                decision,
                forwarding,
                is_nat64,
                meta.addr_family,
                effective_egress_mtu,
                inner_dst,
                dynamic_neighbors,
            ),
            is_nat64 && meta.addr_family as i32 == libc::AF_INET6,
        )
    } else if forwarding.has_mpls {
        mpls_imposition_overhead = crate::afxdp::mpls_stage::mpls_imposition_overhead_for_frame(
            source_frame,
            meta,
            decision,
            forwarding,
        );
        if mpls_imposition_overhead > 0 && egress_mtu > 0 {
            (
                egress_mtu.saturating_sub(mpls_imposition_overhead).max(1),
                false,
            )
        } else {
            (egress_mtu, false)
        }
    } else {
        (egress_mtu, false)
    };
    let ptb_meta: UserspaceDpMeta = meta.into();
    // Perf #14300: prefer the shim-stamped L3 offset (one nibble check,
    // already trusted by every other hot-path consumer) and only fall
    // back to the ethertype walk on a distrusted stamp — the previous
    // order walked the ethertype first and discarded the stamp check.
    let l3 =
        crate::afxdp::frame::nibble_trusted_stamp(source_frame, meta.l3_offset, meta.addr_family)
            .or_else(|| frame_l3_offset(source_frame));
    if let Some(l3) = l3 {
        // #9901 (F-074): the decision below runs with NO known MTU — it will
        // fail-open to `Forward` (never invent an MTU smaller than the link).
        // Count it: before, "unknown" was indistinguishable from "fits".
        // Predicate is `mtu == 0` AND L3 readable (this arm); the
        // unparseable-frame fallthrough below never consults an MTU and is
        // excluded.
        if mtu == 0 {
            crate::afxdp::icmp_ptb::counters::EGRESS_MTU_UNKNOWN_FORWARD_TOTAL
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        let egress_decision = if run_nat64_v6_v4_branch {
            let translated = &source_frame[l3..];
            let nat64_decision = match crate::nat64::v6_to_v4_output_len(translated) {
                Some(translated_len) if mtu != 0 => {
                    let v4_mtu = mtu.saturating_sub(20);
                    if translated_len <= v4_mtu
                        || translated_len <= 1260
                        || forwarding.nat64.no_v6_frag_header
                        || crate::nat64::ipv6_fragment_header(translated).is_some()
                    {
                        // RFC 7915 §5.1: the IPv4 output is fragmentable, so
                        // fragment it to the next-hop MTU instead of reporting
                        // an IPv6 Packet Too Big for a packet the translator
                        // can deliver.
                        EgressMtuDecision::Forward
                    } else {
                        EgressMtuDecision::EmitPacketTooBig {
                            next_hop_mtu: crate::afxdp::icmp_ptb::clamp_next_hop_mtu(
                                mtu,
                                meta.addr_family,
                            ),
                        }
                    }
                }
                Some(_) => EgressMtuDecision::Forward,
                // A fragment that the NAT64 translator cannot handle must
                // not fall back to a generic IPv6 MTU verdict: that can emit
                // an unsolicited PTB for a packet which will be dropped by
                // translation anyway. Valid translatable TCP/UDP fragments
                // already have a preflight length above; keep the remaining
                // fragments out of the generic path as well.
                None if crate::nat64::ipv6_fragment_header(translated).is_some() => {
                    EgressMtuDecision::Forward
                }
                None => forwarded_egress_mtu_decision(source_frame, l3, meta.addr_family, mtu),
            };
            // #19236: for session-miss NAT64 (`!is_nat64`), if NAT64 allows v4
            // fragmentation on the peer, the untranslated IPv6 packet still
            // must fit the fabric link MTU. Established NAT64 (`is_nat64`) has
            // already translated to IPv4 before fabric TX, so its wire length
            // is bounded by `egress_mtu` above rather than the raw IPv6 length.
            if peer_miss_nat64
                && fabric_interface_mtu != 0
                && matches!(nat64_decision, EgressMtuDecision::Forward)
            {
                forwarded_egress_mtu_decision(
                    source_frame,
                    l3,
                    meta.addr_family,
                    fabric_interface_mtu,
                )
            } else {
                nat64_decision
            }
        } else {
            forwarded_egress_mtu_decision(source_frame, l3, meta.addr_family, mtu)
        };
        // #10705: on a NATIVE-TUNNEL path a DF-clear oversize inner is NOT
        // forwardable — the encap builders refuse to emit it (#2331 GRE /
        // #1865 WG: the outer carries DF=1 and cannot fragment
        // downstream), so #9395 forward-whole would die at the encap guard
        // as a counter-only drop with no PMTUD signal back to the inner
        // source (PMTUD-dependent applications hang rather than adapt).
        // Convert to a PTB advertising the SAME post-transform inner MTU
        // the DF arm quotes (`mtu` here IS that budget on tunnel paths),
        // reusing the existing build + RFC suppression + per-ingress-zone
        // rate-limit machinery below. Plain forwards keep #9395
        // forward-whole (measured to deliver); NAT64-only (no tunnel
        // endpoint) likewise — the override fires only when the tunnel
        // arm resolved a usable inner budget (`mtu != 0`; the unknown-MTU
        // fail-open above is untouched). A non-first-fragment trigger is
        // still RFC-suppressed below (fail-closed drop, same disposition
        // the encap guard gave it, now with an exception record).
        let egress_decision = match egress_decision {
            EgressMtuDecision::ForwardOversizeNoDf
                if (effective_uses_native_tunnel || mpls_imposition_overhead > 0) && mtu != 0 =>
            {
                EgressMtuDecision::EmitPacketTooBig {
                    next_hop_mtu: crate::afxdp::icmp_ptb::clamp_next_hop_mtu(mtu, meta.addr_family),
                }
            }
            d => d,
        };
        if mpls_imposition_overhead > 0
            && matches!(egress_decision, EgressMtuDecision::EmitPacketTooBig { .. })
        {
            forwarding.mpls.stats.mtu_exceeded_drops.inc();
        }
        // #9328: an oversized DF-CLEAR IPv4 datagram is still forwarded at full
        // length, but it is no longer booked as a plain successful forward. It
        // used to be indistinguishable from a frame that FITS: same `Forward`
        // value, then `enqueue_ok`, `enqueue_copy`, `pending_copy_tx_packets`
        // and `tx_bytes_total`, and no exception.
        //
        // The TCP arm of an oversized forward has recorded
        // `tcp_segmentation_miss` since #1282; this is the non-TCP counterpart,
        // for UDP, ICMP, ESP, GRE and every forwarded IPv4 fragment.
        //
        // Recorded, NOT dropped (#9395). What happens next on each path is
        // stated once, on `EgressMtuDecision::ForwardOversizeNoDf`. The
        // exception is a sampled record, delivered or not.
        if matches!(egress_decision, EgressMtuDecision::ForwardOversizeNoDf) {
            record_exception(
                recent_exceptions,
                ingress_ident,
                "egress_mtu_exceeded_forwarded_no_df",
                source_frame.len() as u32,
                Some(meta.into()),
                None,
                forwarding,
            );
        }
        // #19236 + #16512: on a FabricRedirect whose peer egress is an
        // IPv4-outer native tunnel with inner budget < 1280, an IPv6 inner
        // <= 1280 that fits the fabric link will be delivered by the peer via
        // outer IPv4 fragmentation. Forward it across fabric instead of
        // PTB(1280)+dropping on the redirecting node.
        if is_fabric_redirect
            && !effective_is_nat64
            && peer_mtu_info.sub1280_v4_outer_tunnel
            && meta.addr_family as i32 == libc::AF_INET6
            && matches!(egress_decision, EgressMtuDecision::EmitPacketTooBig { .. })
        {
            let inner_len =
                crate::afxdp::frame::packet_trimmed_len(&source_frame[l3..], meta.addr_family);
            if inner_len.is_some_and(|len| {
                len <= 1280 && (fabric_interface_mtu == 0 || len <= fabric_interface_mtu)
            }) {
                return EgressPtbOutcome {
                    ptb_reply: None,
                    mtu_signalled: false,
                    outer_fragments: Vec::new(),
                    outer_wg_commit: None,
                };
            }
        }
        // #16512: an IPv6 inner in (budget, 1280] on a sub-1280 tunnel
        // must be DELIVERED by outer fragmentation, never PTB(1280)+drop.
        let sub1280_tunnel = crate::afxdp::icmp_ptb::ipv6_tunnel_inner_below_link_minimum(
            meta.addr_family,
            mtu,
            uses_native_tunnel,
        );
        if !is_nat64
            && sub1280_tunnel
            && matches!(egress_decision, EgressMtuDecision::EmitPacketTooBig { .. })
        {
            if let Some((fragments, outer_wg_commit)) =
                build_sub1280_tunnel_outer_fragments_with_dscp(
                    source_frame,
                    meta,
                    decision,
                    forwarding,
                    inner_dst,
                    dynamic_neighbors,
                    dscp_rewrite,
                )
            {
                return EgressPtbOutcome {
                    ptb_reply: None,
                    mtu_signalled: false,
                    outer_fragments: fragments,
                    outer_wg_commit,
                };
            }
            // Fragmentation unavailable: fall through to PTB+drop.
        }
        if let EgressMtuDecision::EmitPacketTooBig { next_hop_mtu } = egress_decision {
            // RFC 792 / RFC 4443 suppression: never reply to
            // a non-first fragment or an inbound ICMP error.
            // #2472/#5856: AND a per-reason, PER-INGRESS-ZONE
            // token-bucket rate limit — an oversized-DF / IPv6
            // flood would otherwise emit one PTB per trigger
            // packet, unbounded (CPU/TX amplification +
            // reflection). On bucket-empty the PTB is suppressed
            // (the `PacketTooBig` rate-limited counter is bumped
            // inside the gate); the oversized original is still
            // dropped below (`mtu_signalled`), so this never
            // falls through to forward the MTU-violating frame.
            // #5856: the bucket is PER INGRESS (from) ZONE,
            // resolved from the PHYSICAL ingress bind ifindex
            // `ingress_ident.ifindex` via `ifindex_to_zone_id`. This
            // site does NOT resolve the logical unit like the #3618
            // reject path does, so VLAN sub-interfaces on one physical
            // port SHARE that port's PTB bucket (the physical parent
            // inherits its first sub-interface's zone); an untagged
            // port has physical == logical, so its zone is exact. Even
            // so an oversized-DF flood ingressing ONE physical port can
            // no longer drain a single global bucket and suppress
            // legitimate PMTUD for every OTHER port/zone — strictly
            // better than the pre-#5856 global bucket, just coarser than
            // the reject path's per-logical-unit granularity. An
            // unzoned / unknown ingress (id 0) falls back to the
            // shared `PACKET_TOO_BIG_FALLBACK_LIMITER`.
            if !ptb_reply_suppressed(source_frame, ptb_meta, l3, forwarding) {
                // #5567: build the PTB FIRST — the build IS the feasibility
                // proof (each builder returns None on a missing egress object
                // for the ingress ifindex, a missing primary address of the
                // inbound family, or an unparseable trigger) — then consume the
                // per-reason token ONLY when a reply was actually produced.
                // Previously the token was spent before the build, so a flood
                // of reply-eligible-but-UNBUILDABLE oversized-DF / IPv6 triggers
                // on one interface drained the shared PacketTooBig bucket and
                // starved buildable PMTUD on ANOTHER interface (a cross-interface
                // false-deny DoS). Mirrors the reject path's #3656 H11
                // build-before-consume ordering; the suppression gate above
                // still runs first, so no token is spent on a suppressed PTB.
                // #6102: resolve the LOGICAL ingress unit for the reply BUILD.
                // `build_frag_needed_v4`/`build_packet_too_big_v6` each do
                // `forwarding.egress.get(&ingress_ifindex)` — egress is keyed by
                // the logical unit ifindex, while `ingress_ident.ifindex` is the
                // PHYSICAL bind port (#6046, a VLAN sub-if's physical parent).
                // Passing the physical index silently dropped the PTB on a
                // tagged sub-if with no untagged parent unit (egress miss →
                // `?`-drop → PMTUD blackhole). Mirrors the reject (#3976) /
                // cookie (#3035) precedent; the PHYSICAL index stays for the XSK
                // transmit and the #5856 per-zone bucket below. Untagged: logical
                // == physical (no-op).
                let logical_ingress =
                    crate::afxdp::icmp::resolve_generated_reply_logical_ingress(
                        forwarding,
                        ingress_ident.ifindex,
                        ptb_meta,
                        source_frame,
                    );
                let built = match meta.addr_family as i32 {
                    libc::AF_INET => build_frag_needed_v4_with_phys(
                        source_frame,
                        ptb_meta,
                        logical_ingress,
                        ingress_ident.ifindex,
                        forwarding,
                        next_hop_mtu,
                    ),
                    libc::AF_INET6 => build_packet_too_big_v6_with_phys(
                        source_frame,
                        ptb_meta,
                        logical_ingress,
                        ingress_ident.ifindex,
                        forwarding,
                        next_hop_mtu as u32,
                    ),
                    _ => None,
                };
                // #11437: the oversized original is still dropped below when
                // a reply cannot be built; count that separately from rate limits.
                if built.is_none() {
                    crate::afxdp::icmp_ptb::counters::PTB_UNBUILDABLE_TOTAL
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                // A buildable reply the token DENIES is rate-limited (dropped,
                // token consumed + `PacketTooBig` counter bumped inside the
                // gate). An UNBUILDABLE reply short-circuits the `&&`, so the
                // token is NOT consumed. Either way the oversized original is
                // still dropped below (`mtu_signalled`), so the trigger
                // disposition is unchanged. #5856: the token is taken from the
                // ingress zone's per-zone PTB bucket, resolved from the PHYSICAL
                // ingress bind ifindex `ingress_ident.ifindex` via
                // `ifindex_to_zone_id` — NOT the logical unit (unlike the #3618
                // reject path), so VLAN sub-interfaces on one physical port share
                // that port's limiter (unzoned / unknown → the shared
                // `PACKET_TOO_BIG_FALLBACK_LIMITER`).
                let from_zone_id = if forwarding.l2.lookup_bvi(logical_ingress).is_some() {
                    forwarding
                        .ifindex_to_zone_id
                        .get(&logical_ingress)
                        .or_else(|| forwarding.ifindex_to_zone_id.get(&ingress_ident.ifindex))
                        .copied()
                        .unwrap_or(0)
                } else {
                    forwarding
                        .ifindex_to_zone_id
                        .get(&ingress_ident.ifindex)
                        .copied()
                        .unwrap_or(0)
                };
                // #9901 (F-074) / #20317: key the limiter's per-source tier on
                // the shim-stamped pre-NAT META addrs rather than re-parsing
                // `source_frame` bytes (`source_frame` is also the pre-NAT /
                // pre-encap ingress or decapsulated inner packet that the PTB
                // builders above address from; reading `meta` avoids redundant
                // header parsing and matches TE/reject). Use
                // `l3_addrs_unfiltered` (not `l3_addrs`, which bumps the #7890
                // filter-enforcement witness) + drop an unspecified source to
                // the shared overflow tier.
                let ptb_src = meta
                    .l3_addrs_unfiltered()
                    .map(|(src, _)| src)
                    .filter(|s| !s.is_unspecified());
                if built.is_some()
                    && allow_generated_error_zoned(
                        forwarding,
                        GeneratedErrorReason::PacketTooBig,
                        from_zone_id,
                        ptb_src,
                    )
                {
                    ptb_reply = built;
                }
            }
            // Drop the oversized original regardless of
            // whether the PTB could be built (a suppressed
            // or unbuildable PTB must not fall through to
            // forward the MTU-violating frame). `ptb_reply`
            // being None here is the fail-closed silent drop.
            mtu_signalled = true;
            record_exception(
                recent_exceptions,
                ingress_ident,
                "egress_mtu_exceeded",
                source_frame.len() as u32,
                Some(meta.into()),
                None,
                forwarding,
            );
        }
    }
    EgressPtbOutcome {
        ptb_reply,
        mtu_signalled,
        outer_fragments: Vec::new(),
        outer_wg_commit: None,
    }
}

/// #16512 / #19530: build the tunnel outer for a sub-1280 IPv6 inner (up to
/// 1280 octets, including already-fragmented IPv6 inners produced after xpf's
/// own PTB(1280)) and fragment it at the outer MTU (RFC 8200 §5). Returns the
/// outer fragments and deferred WG encap commit, or `None` when delivery is
/// impossible here (NAT64, inner > 1280, IPv6 outer, DF outer, encap failure)
/// — the caller then keeps PTB+drop.
#[cfg(test)]
fn build_sub1280_tunnel_outer_fragments(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    inner_dst: Option<std::net::IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> Option<(Vec<Vec<u8>>, Option<crate::afxdp::frame::WgEncapCommit>)> {
    build_sub1280_tunnel_outer_fragments_with_dscp(
        source_frame,
        meta,
        decision,
        forwarding,
        inner_dst,
        dynamic_neighbors,
        None,
    )
}

fn build_sub1280_tunnel_outer_fragments_with_dscp(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    inner_dst: Option<std::net::IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    dscp_rewrite: Option<u8>,
) -> Option<(Vec<Vec<u8>>, Option<crate::afxdp::frame::WgEncapCommit>)> {
    if decision.nat.nat64 {
        return None;
    }
    let l3 =
        crate::afxdp::frame::nibble_trusted_stamp(source_frame, meta.l3_offset, meta.addr_family)
            .or_else(|| frame_l3_offset(source_frame))?;
    let inner = source_frame.get(l3..)?;
    let inner_len = crate::afxdp::frame::packet_trimmed_len(inner, meta.addr_family)?;
    if inner_len > 1280 {
        return None;
    }
    let (outer_family, outer_mtu) = tunnel_outer_for_frag(
        decision,
        forwarding,
        decision.nat.rewrite_dst.or(inner_dst),
        dynamic_neighbors,
    )?;
    if outer_family != libc::AF_INET {
        return None;
    }
    let (built, wg_commit) = crate::afxdp::frame::build_forwarded_frame_from_frame_with_options(
        source_frame,
        meta,
        decision,
        forwarding,
        ForwardFrameBuildOptions {
            apply_nat_on_fabric: false,
            expected_ports: None,
            dscp_rewrite,
            allow_sub1280_outer_frag: true,
        },
        dynamic_neighbors,
    )?;
    let Some(outer_l3) = frame_l3_offset(&built) else {
        crate::afxdp::cos::redirect_pool::recycle(built);
        return None;
    };
    let Some(outer_ip) = built.get(outer_l3..) else {
        crate::afxdp::cos::redirect_pool::recycle(built);
        return None;
    };
    if outer_ip.len() < 20 || outer_ip[0] >> 4 != 4 {
        crate::afxdp::cos::redirect_pool::recycle(built);
        return None;
    }
    let outer_total = u16::from_be_bytes([outer_ip[2], outer_ip[3]]) as usize;
    let fragments = if outer_total <= outer_mtu {
        vec![built.buf]
    } else {
        let frags =
            crate::afxdp::outer_frag::fragment_outer_ipv4_frame(&built, outer_l3, outer_mtu);
        crate::afxdp::cos::redirect_pool::recycle(built);
        frags?
    };
    Some((fragments, wg_commit))
}

fn tunnel_outer_for_frag(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    inner_dst: Option<std::net::IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> Option<(i32, usize)> {
    let endpoint = forwarding
        .tunnel_endpoints
        .get(&decision.resolution.tunnel_endpoint_id)?;
    match endpoint.kind {
        crate::afxdp::forwarding_build::TunnelKind::Gre => Some((
            endpoint.outer_family,
            crate::afxdp::forwarding::tunnel_outer_mtu(forwarding, decision, endpoint),
        )),
        crate::afxdp::forwarding_build::TunnelKind::WireGuard => {
            Some(crate::afxdp::frame::wg_selected_peer_outer(
                decision,
                forwarding,
                endpoint,
                inner_dst,
                dynamic_neighbors,
            ))
        }
        _ => None,
    }
}
/// Classify and queue a generated egress-MTU reply back out the ingress
/// interface. Shared by the ordinary forward finalizer and resolved-neighbor
/// replay so generated PTBs observe the same output filter, CoS rewrite, queue
/// bounds, and counters.
pub(in crate::afxdp) fn enqueue_forwarded_ptb_reply(
    ingress_binding: &mut BindingWorker,
    forwarding: &ForwardingState,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    ingress_ident: &BindingIdentity,
    meta: ForwardPacketMeta,
    ptb_bytes: Vec<u8>,
    now_ns: u64,
    dbg: &mut DebugPollCounters,
    counters: &mut BatchCounters,
) {
    let logical_ingress = crate::afxdp::icmp::resolve_generated_reply_logical_ingress(
        forwarding,
        ingress_ident.ifindex,
        meta.into(),
        &ptb_bytes,
    );
    // #15268: the PTB's zone token was already taken in
    // `compute_forwarded_egress_ptb_with_dynamic`, so admission is the
    // successful settle below.
    let mut verdict = classify_generated_reply_deferred(forwarding, logical_ingress, &ptb_bytes);
    if verdict.drop {
        if verdict.parse_error {
            counters.cold().generated_reply_classify_parse_errors += 1;
        } else {
            counters.cold().ptb_output_filter_drops += 1;
            if let Some(log_match) = verdict.filter_log {
                crate::afxdp::poll_descriptor::filter::emit_generated_reply_filter_log(
                    forwarding,
                    event_stream,
                    &ptb_bytes,
                    meta.into(),
                    logical_ingress,
                    log_match,
                    false,
                    now_ns,
                );
            }
        }
        return;
    }
    if verdict.settle_deferred_side_effects(now_ns) {
        counters.cold().ptb_output_filter_drops += 1;
        if let Some(log_match) = verdict.filter_log {
            crate::afxdp::poll_descriptor::filter::emit_generated_reply_filter_log(
                forwarding,
                event_stream,
                &ptb_bytes,
                meta.into(),
                logical_ingress,
                log_match,
                false,
                now_ns,
            );
        }
        return;
    }
    if let Some(log_match) = verdict.filter_log {
        crate::afxdp::poll_descriptor::filter::emit_generated_reply_filter_log(
            forwarding,
            event_stream,
            &ptb_bytes,
            meta.into(),
            logical_ingress,
            log_match,
            true,
            now_ns,
        );
    }

    #[cfg(any(test, feature = "debug-log"))]
    let ptb_len = ptb_bytes.len();
    #[cfg(not(any(test, feature = "debug-log")))]
    let _ = dbg;
    // `cos_queue_id` belongs to the classified logical unit. Keep that CoS key
    // while the request stays on the physical ingress binding for XSK TX.
    ingress_binding
        .tx_pipeline
        .pending_tx_local
        .push_back(TxRequest {
            bytes: ptb_bytes.into(),
            expected_ports: None,
            expected_addr_family: meta.addr_family,
            expected_protocol: meta.protocol,
            flow_key: None,
            egress_ifindex: logical_ingress,
            cos_queue_id: verdict.cos_queue_id,
            dscp_rewrite: verdict.dscp_rewrite,
            mirror_clone: false,
            overlap_admissions: None,
            enqueue_ns: 0,
        });
    bound_pending_tx_local(ingress_binding);
    ingress_binding.tx_counters.pending_copy_tx_packets += 1;
    dbg_count! {
        dbg.enqueue_ok += 1;
        dbg.enqueue_copy += 1;
        dbg.tx_bytes_total += ptb_len as u64;
        if (ptb_len as u32) > dbg.tx_max_frame {
            dbg.tx_max_frame = ptb_len as u32;
        }
    }
}
/// The immutable per-request inputs the copy fallback reads.
///
/// Bundled by REFERENCE, and the reason is the module discipline rather than
/// taste. The helper below needs eleven inputs; `docs/engineering-style.md`
/// draws a line at eight parameters, and shipping a signature over it silently
/// is worse than either fixing it or declaring it. This fixes it: the struct is
/// stack-only and holds only borrows, so the no-allocation hot-path invariant is
/// untouched, and the three `&mut` receivers stay separate parameters because
/// folding them in would borrow-conflict at the call sites.
struct CopyFallbackInputs<'a> {
    source_frame: &'a [u8],
    request: &'a PendingForwardRequest,
    overlap_admissions: Option<Box<crate::fragment_overlap::OverlapAdmissionTokens>>,
    expected_ports: Option<(u16, u16)>,
    is_nat64: bool,
    forwarding: &'a ForwardingState,
    dynamic_neighbors: Option<&'a Arc<ShardedNeighborMap>>,
    mirror_targets: &'a MirrorTargetMap,
    ingress_ident: &'a BindingIdentity,
    recent_exceptions: &'a Arc<Mutex<ExceptionEventRing>>,
    now_ns: u64,
    /// Optional rewrite span decision inherited from a failed primary rewrite
    /// attempt on this SAME packet (`None` = no prior attempt, start fresh;
    /// `Some(span)` = reuse prior sampled/unsampled decision without
    /// re-advancing `profile_stage_span_seq` to avoid stride aliasing).
    inherited_rewrite_span: Option<Option<crate::afxdp::stage_profile::BindingStageSpan>>,
}

#[inline]
fn is_native_tunnel_request(request: &PendingForwardRequest, forwarding: &ForwardingState) -> bool {
    request.decision.resolution.tunnel_endpoint_id != 0
        || forwarding
            .tailscale
            .matches_egress_ifindex_in(forwarding, request.decision.resolution.egress_ifindex)
}

/// Capture the exact pre-encapsulation inner L3 packet (`CAP_DIR_TUNNEL_OUT`,
/// `LINKTYPE_RAW`) when capture is armed on a native tunnel egress path (#19679).
/// Disarmed workers execute ONLY the inline cache-line-0 `any_armed_mask()` load
/// before touching any tunnel/Tailscale metadata.
#[inline]
fn maybe_capture_outbound_tunnel_inner(
    target_binding: &BindingWorker,
    source_frame: &[u8],
    request: &PendingForwardRequest,
    expected_ports: Option<(u16, u16)>,
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    now_ns: u64,
) {
    let Some(obs) = target_binding.telemetry.observability.as_ref() else {
        return;
    };
    if (obs.any_armed_mask() & crate::afxdp::stage_profile::OBS_BIT_CAPTURE) == 0 {
        return;
    }
    if !is_native_tunnel_request(request, forwarding) {
        return;
    }
    capture_outbound_tunnel_inner_cold(
        target_binding,
        source_frame,
        request,
        expected_ports,
        forwarding,
        dynamic_neighbors,
        now_ns,
    );
}

#[inline(never)]
fn capture_outbound_tunnel_inner_cold(
    target_binding: &BindingWorker,
    source_frame: &[u8],
    request: &PendingForwardRequest,
    expected_ports: Option<(u16, u16)>,
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    now_ns: u64,
) {
    let tunnel_ifindex = request.decision.resolution.egress_ifindex;
    if request.decision.nat.nat64 {
        let (v4_egress_mtu, v6_egress_mtu) = if request.meta.addr_family as i32 == libc::AF_INET6 {
            (
                nat64_v4_egress_mtu_with_dynamic(
                    source_frame,
                    request.meta,
                    &request.decision,
                    forwarding,
                    dynamic_neighbors,
                ),
                0,
            )
        } else {
            let l3 = frame_l3_offset(source_frame).unwrap_or(request.meta.l3_offset as usize);
            let input_df = source_frame.get(l3 + 6).is_some_and(|b| b & 0x40 != 0);
            (
                0,
                if input_df {
                    0
                } else {
                    nat64_v6_egress_mtu_with_dynamic(
                        source_frame,
                        request.meta,
                        &request.decision,
                        forwarding,
                        dynamic_neighbors,
                    )
                },
            )
        };
        let mut inner_decision = request.decision.clone();
        inner_decision.resolution.tunnel_endpoint_id = 0;
        inner_decision.resolution.tx_vlan_id = 0;
        if inner_decision.resolution.neighbor_mac.is_none() {
            inner_decision.resolution.neighbor_mac = Some([0u8; 6]);
        }
        if inner_decision.resolution.src_mac.is_none() {
            inner_decision.resolution.src_mac = Some([0u8; 6]);
        }
        if let Some(inner_frames) = crate::afxdp::frame::build_nat64_forwarded_frames_with_dscp(
            source_frame,
            request.meta,
            &inner_decision,
            request.nat64_reverse.as_ref(),
            forwarding.nat64.no_v6_frag_header,
            forwarding,
            v4_egress_mtu,
            v6_egress_mtu,
            dynamic_neighbors,
            request.dscp_rewrite,
        ) {
            for (mut frame, _) in inner_frames {
                if let Some(dscp) = request.dscp_rewrite {
                    let _ = crate::afxdp::frame::apply_dscp_rewrite_to_frame(&mut frame, dscp);
                }
                let l3_off = frame_l3_offset(&frame).unwrap_or(14);
                if l3_off < frame.len() {
                    crate::afxdp::capture::capture_tunnel_inner_out(
                        target_binding,
                        tunnel_ifindex,
                        &frame[l3_off..],
                        now_ns,
                    );
                }
                crate::afxdp::cos::redirect_pool::recycle(frame);
            }
            return;
        }
    } else {
        let mut decision_owned;
        let decision_ref = if request.decision.resolution.tunnel_endpoint_id == 0
            && (request.decision.resolution.neighbor_mac.is_none()
                || request.decision.resolution.src_mac.is_none())
        {
            decision_owned = request.decision.clone();
            if decision_owned.resolution.neighbor_mac.is_none() {
                decision_owned.resolution.neighbor_mac = Some([0u8; 6]);
            }
            if decision_owned.resolution.src_mac.is_none() {
                decision_owned.resolution.src_mac = Some([0u8; 6]);
            }
            decision_owned.resolution.tx_vlan_id = 0;
            &decision_owned
        } else {
            &request.decision
        };
        let capacity = source_frame.len().saturating_add(4);
        let captured =
            crate::afxdp::cos::redirect_pool::with_ephemeral_build_buf(capacity, |out| {
                let written = crate::afxdp::frame::build_forwarded_frame_into_from_frame(
                    out,
                    source_frame,
                    request.meta,
                    decision_ref,
                    forwarding,
                    request.apply_nat_on_fabric,
                    expected_ports,
                )?;
                let inner = &mut out[..written];
                if let Some(dscp) = request.dscp_rewrite {
                    let _ = crate::afxdp::frame::apply_dscp_rewrite_to_frame(inner, dscp);
                }
                let l3_off = frame_l3_offset(inner).unwrap_or(request.meta.l3_offset as usize);
                if l3_off < inner.len() {
                    crate::afxdp::capture::capture_tunnel_inner_out(
                        target_binding,
                        tunnel_ifindex,
                        &inner[l3_off..],
                        now_ns,
                    );
                    Some(())
                } else {
                    None
                }
            });
        if captured.is_some() {
            return;
        }
    }
    let l3_off = frame_l3_offset(source_frame)
        .unwrap_or(request.meta.l3_offset as usize)
        .min(source_frame.len());
    if l3_off < source_frame.len() {
        crate::afxdp::capture::capture_tunnel_inner_out(
            target_binding,
            tunnel_ifindex,
            &source_frame[l3_off..],
            now_ns,
        );
    }
}

/// Build the forwarded frame into a `Vec` and enqueue it, returning
/// `(build_failed, fallback_to_slow_path, enqueued_any)` for the caller's
/// finalizer flags and staged mirror-clone commit decision.
///
/// #6922: this was written TWICE, verbatim -- 102 lines agreeing on 100, the
/// only differences being an enclosing `None => match` versus a bare `match`
/// and one local's name. Two independently-fixed behaviours lived in both: the
/// NAT64 build-`None` drop attribution (#5625 ext-header eligibility, #2562
/// fragment guards) and the #2208 oversized / enqueue-fail recycle handling.
///
/// SINGLE-SOURCED rather than bound by an agreement test, because a divergence
/// between the two copies is ALWAYS a bug: they are the same fallback, for the
/// same frame, with the same semantics, and the two call sites differ only in
/// which upstream condition sent them here. A NAT64 drop attributed differently
/// depending on whether the in-place rewrite returned `None` or direct TX was
/// unavailable would classify one packet by an unrelated TX-path condition, and
/// an operator reading the counters could not tell which had happened.
///
/// The rationale for the attribution ORDER now lives with the code instead of
/// being an English cross-reference between two copies -- and the copy that
/// held it was the DEAD one (see
/// `nat64_never_reaches_the_in_place_rewrite_path_6922`). It mirrors the
/// translator's own guard order: `write_v6_to_v4_into` applies the #5625
/// eligibility gate BEFORE the #2562 fragment guards, so an AH / active-Routing
/// / Mobility / HIP / Shim6 packet is attributed to `nat64_exthdr_ineligible`
/// and only a genuine non-ext-header fragment drop falls through to
/// `nat64_frag_dropped`. Bound by
/// `nat64_build_none_attributes_exthdr_before_fragment_6922`, on a fixture BOTH
/// predicates match -- the order is unobservable on any frame only one matches.
///
/// `#[inline(always)]`: this is the hottest TX path in the dataplane and the two
/// call sites are the only ones. Outlining it would add a call per copy-fallback
/// packet for no benefit; #4404 is the precedent for not splitting this cascade.
#[inline(always)]
fn enqueue_copy_fallback_frame(
    inputs: &mut CopyFallbackInputs<'_>,
    target_binding: &mut BindingWorker,
    flow_key: &mut Option<SessionKey>,
    dbg: &mut DebugPollCounters,
    counters: &mut BatchCounters,
) -> (bool, bool, bool) {
    #[cfg(not(any(test, feature = "debug-log")))]
    let _ = dbg;
    let source_frame = inputs.source_frame;
    let request = inputs.request;
    let overlap_admissions = &mut inputs.overlap_admissions;
    let expected_ports = inputs.expected_ports;
    let is_nat64 = inputs.is_nat64;
    let forwarding = inputs.forwarding;
    let ingress_ident = inputs.ingress_ident;
    let recent_exceptions = inputs.recent_exceptions;
    let mut build_failed = false;
    let mut fallback_to_slow_path = false;
    let mut enqueued_any = false;
    let rewrite_span = match inputs.inherited_rewrite_span.take() {
        Some(Some(mut span)) => {
            span.restart();
            Some(span)
        }
        Some(None) => None,
        None => crate::afxdp::stage_profile::start_binding_stage_span(
            target_binding,
            crate::afxdp::stage_profile::ProfileStage::Rewrite,
            inputs.now_ns,
        ),
    };
    let built_frames = if is_nat64 {
        let (v4_egress_mtu, v6_egress_mtu) = if request.meta.addr_family as i32 == libc::AF_INET6 {
            (
                nat64_v4_egress_mtu_with_dynamic(
                    source_frame,
                    request.meta,
                    &request.decision,
                    forwarding,
                    inputs.dynamic_neighbors,
                ),
                0,
            )
        } else {
            let l3 = frame_l3_offset(source_frame).unwrap_or(request.meta.l3_offset as usize);
            let input_df = source_frame.get(l3 + 6).is_some_and(|b| b & 0x40 != 0);
            (
                0,
                if input_df {
                    0
                } else {
                    nat64_v6_egress_mtu_with_dynamic(
                        source_frame,
                        request.meta,
                        &request.decision,
                        forwarding,
                        inputs.dynamic_neighbors,
                    )
                },
            )
        };
        crate::afxdp::frame::build_nat64_forwarded_frames_with_dscp(
            source_frame,
            request.meta,
            &request.decision,
            request.nat64_reverse.as_ref(),
            forwarding.nat64.no_v6_frag_header,
            forwarding,
            v4_egress_mtu,
            v6_egress_mtu,
            inputs.dynamic_neighbors,
            request.dscp_rewrite,
        )
    } else {
        crate::afxdp::frame::build_forwarded_frame_from_frame_with_options(
            source_frame,
            request.meta,
            &request.decision,
            forwarding,
            ForwardFrameBuildOptions {
                apply_nat_on_fabric: request.apply_nat_on_fabric,
                expected_ports,
                dscp_rewrite: request.dscp_rewrite,
                allow_sub1280_outer_frag: false,
            },
            inputs.dynamic_neighbors,
        )
        .map(|built| {
            let mut frames = SmallVec::new();
            frames.push(built);
            frames
        })
    };
    crate::afxdp::stage_profile::end_binding_stage_span(
        target_binding,
        crate::afxdp::stage_profile::ProfileStage::Rewrite,
        rewrite_span,
        built_frames.as_ref().map_or(0, |f| f.len() as u64),
    );
    match built_frames {
        Some(frames) => {
            // #15947 (H26-04): pre-validate every built frame BEFORE any
            // enqueue or commit. The pre-fix loop enqueued fragment 0,
            // fired its WireGuard commit and consumed the overlap
            // admission, then discovered fragment 1 was oversized — with
            // fragment 0 already on the wire, state committed, and
            // fallback_to_slow_path=false (enqueued != 0), so the partial
            // datagram could never be retried whole.
            if frames
                .iter()
                .any(|(frame, _)| copy_frame_is_oversized(frame.len()))
            {
                for (frame, _) in frames {
                    let copy_len = frame.len();
                    if copy_frame_is_oversized(copy_len) {
                        record_exception(
                            recent_exceptions,
                            ingress_ident,
                            "oversized_forward_frame",
                            copy_len as u32,
                            Some(request.meta.into()),
                            None,
                            forwarding,
                        );
                    }
                    crate::afxdp::cos::redirect_pool::recycle(frame);
                }
                // Oversized is undeliverable by construction: recycle
                // and drop WITHOUT slow-path reinject (base contract).
                return (true, false, false);
            }
            let mut enqueued = 0usize;
            // WireGuard commits are held until every fragment is accepted
            // by an enqueue API whose Ok is an admission receipt. The
            // cross-owner path now uses `try_enqueue_tx_owned`, so Ok
            // means the bounded inbox actually retained the request. The
            // local `pending_tx_local` VecDeque is unbounded at push time
            // and later FIFO-bounded by `bound_pending_tx_local`; that is
            // a documented queue-eviction contract, not an admission
            // refusal this fast loop can observe synchronously. Do not
            // claim hardware delivery—only queue admission.
            let mut pending_wg_commits: SmallVec<[_; 2]> = SmallVec::new();
            let mut frames_iter = frames.into_iter();
            while let Some((frame, wg_commit)) = frames_iter.next() {
                if cfg!(feature = "debug-log") && enqueued == 0 {
                    let source_ports = live_frame_ports_from_meta_bytes(source_frame, request.meta);
                    // #9782: compare against the POST-NAT tuple — built output
                    // carries translations. nat_applied mirrors the builders'
                    // fabric gate (build/mod.rs).
                    let nat_applied = request.decision.resolution.disposition
                        != ForwardingDisposition::FabricRedirect
                        || request.apply_nat_on_fabric;
                    if let Some(reason) = forward_tuple_mismatch_reason(
                        source_ports,
                        post_nat_expected_ports(
                            expected_ports,
                            source_ports,
                            request.decision.nat,
                            nat_applied,
                        ),
                        live_frame_ports_bytes(
                            &frame,
                            request.meta.addr_family,
                            request.meta.protocol,
                        ),
                    ) {
                        record_exception_owned(
                            recent_exceptions,
                            ingress_ident,
                            &reason,
                            frame.len() as u32,
                            Some(request.meta.into()),
                            None,
                        );
                        // Don't continue — the frame was built successfully,
                        // forward it anyway. Mismatch is diagnostic only.
                    }
                }
                let copy_len = frame.len();
                // Oversize was pre-validated above for the whole datagram;
                // this arm is now unreachable but stays fail-closed.
                if copy_frame_is_oversized(copy_len) {
                    build_failed = true;
                    fallback_to_slow_path = enqueued == 0;
                    crate::afxdp::cos::redirect_pool::recycle(frame);
                    for (rem, _) in frames_iter {
                        crate::afxdp::cos::redirect_pool::recycle(rem);
                    }
                    break;
                }
                let frame_is_mpls = forwarding.has_mpls
                    && crate::afxdp::qinq::parse_ethernet_tags(&frame)
                        .is_some_and(|eth| eth.inner_ethertype == 0x8847);
                let req = TxRequest {
                    bytes: frame,
                    expected_ports,
                    expected_addr_family: request.meta.addr_family,
                    expected_protocol: request.meta.protocol,
                    // #15947 (H26-04): every fragment carries the flow key
                    // (cloned), like the TCP-segmentation sibling sites —
                    // the pre-fix `take()` on fragment 0 left fragments 2+
                    // keyless, hashing them into the reserved CoS bucket 0
                    // instead of the datagram's 5-tuple bucket.
                    flow_key: flow_key.clone(),
                    egress_ifindex: request.decision.resolution.egress_ifindex,
                    cos_queue_id: request.cos_queue_id,
                    // #19326 / #19578 / #19972: native tunnel, Tailscale, NAT64,
                    // and plain copy-fallback frames with MPLS imposition already
                    // applied DSCP rewrite before encap/imposition. Clearing
                    // `dscp_rewrite` here guarantees TX drain never runs DSCP
                    // rewrite over an EtherType 0x8847 MPLS label stack.
                    dscp_rewrite: if request.decision.resolution.tunnel_endpoint_id != 0
                        || forwarding.tailscale.matches_egress_ifindex_in(
                            forwarding,
                            request.decision.resolution.egress_ifindex,
                        )
                        || frame_is_mpls
                    {
                        None
                    } else {
                        request.dscp_rewrite
                    },
                    mirror_clone: false,
                    overlap_admissions: if enqueued == 0 {
                        overlap_admissions.take()
                    } else {
                        None
                    },
                    enqueue_ns: 0,
                };
                let gre_seq_owner = crate::afxdp::gre_seq_tx::gre_seq_tx_owner_live(
                    forwarding,
                    request.decision.resolution.tunnel_endpoint_id,
                    target_binding.ifindex,
                    inputs.mirror_targets,
                );
                if let Err(rejected) = enqueue_local_request_to_target_or_owner_with_gre_seq(
                    target_binding,
                    req,
                    gre_seq_owner,
                )
                {
                    crate::afxdp::cos::redirect_pool::recycle(rejected.bytes);
                    for (rem, _) in frames_iter {
                        crate::afxdp::cos::redirect_pool::recycle(rem);
                    }
                    // #2208: cross-binding CoS-owner queue full (TX
                    // congestion). Set the build-failure flags and FALL
                    // THROUGH to the finalizer instead of the old bare
                    // `continue;`, which skipped both
                    // handle_forward_build_failure (the slow-path reinject
                    // the flags request) AND recycle_ingress_frame
                    // (leaking the ingress descriptor under congestion).
                    // Note: fragments already enqueued stay enqueued (they
                    // cannot be recalled); the held WireGuard commits are
                    // dropped un-fired below, so no encap state is
                    // committed for the undelivered tail.
                    build_failed = true;
                    fallback_to_slow_path = enqueued == 0;
                    break;
                }
                if let Some(commit) = wg_commit {
                    pending_wg_commits.push(commit);
                }
                target_binding.tx_counters.pending_copy_tx_packets += 1;
                dbg_count! {
                    dbg.enqueue_ok += 1;
                    dbg.enqueue_copy += 1;
                    dbg.tx_bytes_total += copy_len as u64;
                    if (copy_len as u32) > dbg.tx_max_frame {
                        dbg.tx_max_frame = copy_len as u32;
                    }
                }
                enqueued += 1;
                enqueued_any = true;
            }
            // #15947 (H26-04): fire WireGuard commits once, only after
            // every fragment of the datagram has enqueued.
            if !build_failed {
                if enqueued_any {
                    maybe_capture_outbound_tunnel_inner(
                        target_binding,
                        source_frame,
                        request,
                        expected_ports,
                        forwarding,
                        inputs.dynamic_neighbors,
                        inputs.now_ns,
                    );
                }
                for commit in pending_wg_commits {
                    if let Some(engine) = forwarding
                        .wg_engines
                        .get(&request.decision.resolution.tunnel_endpoint_id)
                    {
                        engine.note_encap_sent(&commit.peer_pubkey, commit.outcome);
                    }
                }
            }
        }
        None => {
            build_failed = true;
            fallback_to_slow_path = true;
            // Attribute a NAT64 build-`None` to a distinct
            // fail-closed drop counter — #5625 ext-header
            // ineligibility first, else #2562 fragment drop.
            //
            // This comment used to end "(same SSOT predicates +
            // translator-order rationale as the direct/in-place
            // copy path above)". There is no longer an "above":
            // #6922 collapsed the two copies into this one owner,
            // and the rationale it pointed at now lives in this
            // function's doc comment, with the code it explains.
            // Left as a cross-reference it would name a copy that
            // does not exist — the stale-pointer half of the
            // defect this change closes.
            if is_nat64 {
                // #8890 FIRST, mirroring the builder's own guard order: the
                // tunnel check is the first statement in
                // `build_nat64_forwarded_frame`, so a tunnel-marked decision
                // returns `None` for THAT reason whatever else the frame also
                // is. Attributing it to an ext-header or fragment reason would
                // send an operator chasing a translation problem when the real
                // signal is "this NAT64 + tunnel route is not forwarded at all".
                if request.decision.resolution.tunnel_endpoint_id != 0
                    && !nat64_tunnel_is_encapsulable(
                        forwarding,
                        request.decision.resolution.tunnel_endpoint_id,
                    )
                {
                    // §8896 NARROWED THIS. `tunnel_endpoint_id != 0` used to be
                    // the whole condition, because §8890 refused the entire
                    // combination. A known mode is now encapsulated, so
                    // attributing every tunnel-marked NAT64 `None` here would
                    // report "unsupported" for a route that IS supported and
                    // failed for an ordinary reason -- sending an operator to
                    // look for a missing capability instead of at the
                    // ext-header / fragment signal the next arms carry.
                    //
                    // What remains is the genuine §2327 residue: an endpoint id
                    // resolving to NO row, or to a row whose mode is neither
                    // GRE nor WireGuard.
                    counters.record_nat64_tunnel_encap_unsupported();
                } else if crate::nat64::frame_is_nat64_exthdr_ineligible(
                    source_frame,
                    request.meta.addr_family as i32,
                ) {
                    counters.record_nat64_exthdr_ineligible();
                } else if crate::nat64::frame_is_nat64_fragment_drop(
                    source_frame,
                    request.meta.addr_family as i32,
                ) {
                    counters.record_nat64_frag_dropped();
                }
            }
        }
    }
    (build_failed, fallback_to_slow_path, enqueued_any)
}

pub(in crate::afxdp) fn enqueue_pending_forwards(
    left: &mut [BindingWorker],
    ingress_index: usize,
    ingress_binding: &mut BindingWorker,
    right: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    mirror_targets: &MirrorTargetMap,
    pending_forwards: &mut Vec<PendingForwardRequest>,
    post_recycles: &mut Vec<(u32, u64)>,
    now_ns: u64,
    forwarding: &ForwardingState,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    ingress_ident: &BindingIdentity,
    ingress_live: &BindingLiveState,
    slow_path: Option<&Arc<SlowPathReinjector>>,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    dbg: &mut DebugPollCounters,
    counters: &mut BatchCounters,
    worker_id: u32,
    worker_commands_by_id: &BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>>,
) {
    enqueue_pending_forwards_with_dynamic(
        left,
        ingress_index,
        ingress_binding,
        right,
        binding_lookup,
        mirror_targets,
        pending_forwards,
        post_recycles,
        now_ns,
        forwarding,
        event_stream,
        ingress_ident,
        ingress_live,
        slow_path,
        local_tunnel_deliveries,
        recent_exceptions,
        dbg,
        counters,
        worker_id,
        worker_commands_by_id,
        None,
        None,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(in crate::afxdp) fn enqueue_pending_forwards_with_dynamic(
    left: &mut [BindingWorker],
    ingress_index: usize,
    ingress_binding: &mut BindingWorker,
    right: &mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    mirror_targets: &MirrorTargetMap,
    pending_forwards: &mut Vec<PendingForwardRequest>,
    post_recycles: &mut Vec<(u32, u64)>,
    now_ns: u64,
    forwarding: &ForwardingState,
    event_stream: Option<&crate::event_stream::EventStreamWorkerHandle>,
    ingress_ident: &BindingIdentity,
    ingress_live: &BindingLiveState,
    slow_path: Option<&Arc<SlowPathReinjector>>,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    dbg: &mut DebugPollCounters,
    counters: &mut BatchCounters,
    worker_id: u32,
    worker_commands_by_id: &BTreeMap<u32, Arc<crate::afxdp::WorkerCommandQueue>>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    forwarding_active_rgs: Option<&ForwardingActiveRgs>,
) {
    if pending_forwards.is_empty() {
        return;
    }
    // #16184: one owned handle per forward batch (never per request).
    // The `Rc` clone keeps the ingress area alive across the
    // `&mut ingress_binding` borrows taken while walking the batch.
    let ingress_area = UmemAreaHandle::from_umem(&ingress_binding.umem);
    post_recycles.clear();
    // Walk the scratch vector in place. Moving large PendingForwardRequest
    // values through the iterator path was still forcing per-request memcpy
    // traffic before any forwarding work started.
    for request in pending_forwards.iter_mut() {
        let mut overlap_admissions = request.overlap_admissions.take();
        let source_offset = request.desc.addr;
        let source_meta_flags = match &request.frame {
            PendingForwardFrame::PrebuiltTransit { ingress_meta, .. } => {
                request.meta.meta_flags | ingress_meta.meta_flags
            }
            _ => request.meta.meta_flags,
        };
        let source_is_tx_pool =
            (source_meta_flags & crate::afxdp::loopback_pair::LOOPBACK_REINJECT_INGRESS_FLAG) != 0;
        // #10683: keep a final TX choke point for live ingress frames. The
        // poll path enforces the same fence, while this backstop prevents a
        // queued forward from bypassing it after a later refactor.
        if matches!(
            request.decision.resolution.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::FabricRedirect
        ) && matches!(&request.frame, PendingForwardFrame::Live)
            && request
                .meta
                .l3_addrs_unfiltered()
                .is_some_and(|(source, destination)| {
                    forwarding.bindless_ipsec_selector_fence.matches_with_nat(
                        source,
                        destination,
                        request.decision.nat,
                    )
                })
        {
            dbg_count!(dbg.policy_deny += 1);
            counters.record_transit_ipsec_fence_drop();
            record_exception(
                recent_exceptions,
                ingress_ident,
                "transit_ipsec_selector_fence",
                request.desc.len,
                Some(request.meta.into()),
                None,
                forwarding,
            );
            recycle_ingress_source_frame(ingress_binding, source_offset, source_is_tx_pool, now_ns);
            continue;
        }
        // #11074: an admitted live or owned transit frame can wait in this
        // queue while the forwarding snapshot changes. Recheck the source
        // against the current domain-scoped martian index before final TX.
        if !matches!(
            &request.frame,
            PendingForwardFrame::Prebuilt(_) | PendingForwardFrame::PrebuiltTransit { .. }
        ) && request
            .meta
            .l3_addrs_unfiltered()
            .is_some_and(|(source, _)| {
                crate::afxdp::poll_descriptor::transit_source_class_drop(
                    forwarding,
                    request.decision.resolution.disposition,
                    source,
                    request
                        .flow_key
                        .as_ref()
                        .map_or(0, |flow| flow.routing_domain),
                    request.meta,
                    None,
                )
            })
        {
            dbg_count!(dbg.policy_deny += 1);
            counters.record_transit_source_martian_drop();
            record_exception(
                recent_exceptions,
                ingress_ident,
                "transit_source_martian",
                request.desc.len,
                Some(request.meta.into()),
                None,
                forwarding,
            );
            recycle_ingress_source_frame(ingress_binding, source_offset, source_is_tx_pool, now_ns);
            continue;
        }
        // #11413: keep a final destination-class backstop for live transit
        // requests that wait in this queue while forwarding state changes.
        if !matches!(
            &request.frame,
            PendingForwardFrame::Prebuilt(_) | PendingForwardFrame::PrebuiltTransit { .. }
        ) && request
            .meta
            .l3_addrs_unfiltered()
            .is_some_and(|(_, destination)| {
                crate::afxdp::poll_descriptor::transit_destination_class_drop(
                    forwarding,
                    request.decision.resolution.disposition,
                    destination,
                    request.decision.nat.rewrite_dst,
                    request
                        .flow_key
                        .as_ref()
                        .map_or(0, |flow| flow.routing_domain),
                    request.meta,
                    None,
                )
            })
        {
            counters.record_martian_drop();
            record_exception(
                recent_exceptions,
                ingress_ident,
                "transit_destination_martian",
                request.desc.len,
                Some(request.meta.into()),
                None,
                forwarding,
            );
            recycle_ingress_source_frame(ingress_binding, source_offset, source_is_tx_pool, now_ns);
            continue;
        }
        let ingress_slot = ingress_binding.slot;
        // #19587: paired virtual loopback (`lt-*`) egress re-injects directly
        // onto the peer unit inside this worker with zero kernel `veth`
        // transition and a strict loop TTL/hop guard.
        if !forwarding.parity.loopback_peers.is_empty()
            && crate::afxdp::loopback_pair::try_intercept_pending_loopback_forward(
                forwarding,
                ingress_binding,
                &request,
                forwarding_active_rgs,
            )
        {
            // #19996: EVERY PendingForwardRequest holds a live ingress UMEM
            // descriptor at `source_offset` regardless of `PendingForwardFrame`
            // variant (`Live`, `Owned`, `Prebuilt`, `PrebuiltTransit`), matching
            // the sibling BVI interceptor (`l2_bridge.rs`). Recycle any pooled
            // prebuilt buffer and return `source_offset` origin-aware (#19995).
            match &mut request.frame {
                PendingForwardFrame::Prebuilt(buf)
                | PendingForwardFrame::PrebuiltTransit { frame: buf, .. } => {
                    crate::afxdp::cos::redirect_pool::recycle(core::mem::take(buf));
                }
                PendingForwardFrame::Live | PendingForwardFrame::Owned(_) => {}
            }
            recycle_ingress_source_frame(
                ingress_binding,
                source_offset,
                source_is_tx_pool,
                now_ns,
            );
            continue;
        }
        // #hb166 T-7: the deferred CoS-TX-selection resolution that used to
        // live here was DEAD. Every PendingForwardRequest is constructed
        // with `cos_tx_selection_resolved = true` (forward_request.rs,
        // icmp.rs, poll_descriptor/mod.rs), so CoS TX selection is always
        // resolved upstream and never deferred to this dispatch loop. The
        // removed block also carried two latent bugs that only mattered if
        // it ever went live: an UNCONDITIONAL `recycle_ingress_frame` that
        // mis-/double-recycled Prebuilt/Owned frames (whose `source_offset`
        // is not a live ingress frame), and a fully UNCOUNTED drop (no
        // tx_errors / CoS drop / fabric_redirect_unsendable_drops). Deleting
        // the dead path drops both. The `cos_tx_selection_resolved` field is
        // retained as the load-bearing invariant marker (asserted by the
        // constructor tests).
        // #19575: L3 -> IRB/BVI egress bridging. Single predicted-not-taken branch
        // when no bridge domains exist; bridges routed frames targeting `irb.<unit>`
        // directly into the bridge domain's member port(s) with zero kernel bounce.
        if forwarding.l2.has_bridge_domains
            && forwarding
                .l2
                .bvi_by_ifindex
                .contains_key(&request.decision.resolution.egress_ifindex)
        {
            crate::afxdp::poll_descriptor::l2_bridge::dispatch_l3_to_bvi_forward(
                left,
                ingress_binding,
                right,
                &ingress_area,
                request,
                source_offset,
                now_ns,
                forwarding,
                ingress_ident,
                recent_exceptions,
                dynamic_neighbors,
            );
            continue;
        }
        let target_binding_index = request.target_binding_index.or_else(|| {
            binding_lookup.target_index(
                ingress_index,
                ingress_binding.ifindex,
                request.ingress_queue_id,
                request.target_ifindex,
            )
        });

        // Fast path: prebuilt frame (e.g. ICMP error NAT reversal).
        // The frame is already fully rewritten — just enqueue for TX.
        // #17718: retain the original ingress source without copying it.
        // Mirror row resolution and sampling happen below, after the primary
        // target is known, and `snapshot_staged_mirror_clone` makes the sole
        // staged copy only for a selected sample.
        let mirror_sample_counter_pre = ingress_binding.mirror_sample_counter;
        let is_prebuilt = matches!(
            &request.frame,
            PendingForwardFrame::Prebuilt(_) | PendingForwardFrame::PrebuiltTransit { .. }
        );
        if is_prebuilt {
            // #1946: a Prebuilt frame (e.g. an embedded-ICMP NAT-reversed
            // error) can carry a FabricRedirect resolution
            // (`finalize_embedded_icmp_resolution`). When that frame is
            // unsendable to the peer — no fabric XSK binding, or the
            // local enqueue fails — drop it fail-closed AND count it on
            // `fabric_redirect_unsendable_drops`, the same observability
            // invariant as the desc-frame no-binding / build-failure
            // paths. (Non-FabricRedirect Prebuilt no-binding drops count as
            // missing-egress-binding below.)
            let prebuilt_is_fabric_redirect =
                request.decision.resolution.disposition == ForwardingDisposition::FabricRedirect;
            let Some(target_binding) = resolve_pending_forward_target_binding(
                left,
                ingress_index,
                ingress_binding,
                request.ingress_queue_id,
                right,
                binding_lookup,
                target_binding_index,
                request.target_ifindex,
            ) else {
                if prebuilt_is_fabric_redirect {
                    ingress_live
                        .fabric_redirect_unsendable_drops
                        .fetch_add(1, Ordering::Relaxed);
                    record_exception(
                        recent_exceptions,
                        ingress_ident,
                        "fabric_redirect_no_binding",
                        request.desc.len,
                        Some(request.meta.into()),
                        None,
                        forwarding,
                    );
                } else {
                    counters.record_no_egress_binding_drop();
                    record_exception(
                        recent_exceptions,
                        ingress_ident,
                        "missing_egress_binding",
                        request.desc.len,
                        Some(request.meta.into()),
                        None,
                        forwarding,
                    );
                }
                recycle_ingress_source_frame(
                    ingress_binding,
                    source_offset,
                    source_is_tx_pool,
                    now_ns,
                );
                continue;
            };
            // #15947 (H26-02 arm 4) + #16603: decide whether this packet
            // has a mirror row and is sampled BEFORE copying any bytes.
            // PrebuiltTransit reads the received frame from its original
            // descriptor (or already-owned GRE-decapsulated frame); plain
            // Prebuilt continues to mirror its generated wire bytes.
            let (mirror_frame, mirror_meta): (&[u8], ForwardPacketMeta) = match &request.frame {
                PendingForwardFrame::PrebuiltTransit {
                    ingress_source,
                    ingress_meta,
                    ..
                } => {
                    let ingress_frame = match ingress_source {
                        PrebuiltTransitIngress::Descriptor => ingress_area
                            .area()
                            .slice(request.desc.addr as usize, request.desc.len as usize)
                            .unwrap_or(&[]),
                        PrebuiltTransitIngress::Owned(frame) => frame.as_slice(),
                    };
                    (ingress_frame, *ingress_meta)
                }
                PendingForwardFrame::Prebuilt(prebuilt) => (prebuilt.as_slice(), request.meta),
                _ => unreachable!("prebuilt dispatch arm"),
            };
            let mut staged_mirror = stage_sampled_mirror_clone(
                forwarding,
                mirror_meta.ingress_ifindex as i32,
                mirror_meta.ingress_vlan_id,
                mirror_sample_counter_pre,
                mirror_frame,
                mirror_meta,
                request.flow_key.as_ref(),
            );
            if let Some(staged) = staged_mirror.as_mut() {
                if staged.is_selected() {
                    snapshot_staged_mirror_clone(staged, mirror_frame);
                }
            }
            let prebuilt = match &mut request.frame {
                PendingForwardFrame::Prebuilt(prebuilt)
                | PendingForwardFrame::PrebuiltTransit {
                    frame: prebuilt, ..
                } => prebuilt,
                _ => unreachable!("prebuilt dispatch arm"),
            };
            #[cfg(any(test, feature = "debug-log"))]
            let frame_len = prebuilt.len();
            let req = TxRequest {
                bytes: core::mem::take(prebuilt),
                expected_ports: None,
                expected_addr_family: request.meta.addr_family,
                expected_protocol: request.meta.protocol,
                flow_key: request.flow_key.clone(),
                egress_ifindex: request.decision.resolution.egress_ifindex,
                cos_queue_id: request.cos_queue_id,
                dscp_rewrite: request.dscp_rewrite,
                mirror_clone: false,
                overlap_admissions: overlap_admissions.take(),
                enqueue_ns: 0,
            };
            // #15251 (A75-04) + #16603: a successfully enqueued Prebuilt
            // transit frame (embedded-ICMP NAT reversal, incl. NAT64) must
            // also be port-mirrored like Live/Owned frames. The sample was
            // staged above (#15947/#16603); commit it here, after the
            // enqueue succeeds, honouring sampling and the analyzer output
            // filter (inside commit). For transit reversals the staged
            // bytes/meta are the RECEIVED frame and ingress meta, so the
            // analyzer sees the original Ethernet frame (ingress L2/VLAN,
            // pre-reversal addresses, original family/TTL); flow_key is
            // None for flowless errors, which mirror_output_filter_drops
            // handles fail-closed on port terms via the ingress meta.
            if enqueue_local_request_to_target_or_owner(target_binding, req).is_err() {
                if prebuilt_is_fabric_redirect {
                    ingress_live
                        .fabric_redirect_unsendable_drops
                        .fetch_add(1, Ordering::Relaxed);
                    record_exception(
                        recent_exceptions,
                        ingress_ident,
                        "fabric_redirect_build_failed",
                        request.desc.len,
                        Some(request.meta.into()),
                        None,
                        forwarding,
                    );
                } else {
                    // #15941: non-fabric Prebuilt enqueue failure (today
                    // reachable only via test fault injection; count it
                    // like the dispatch build-failure family regardless).
                    counters.record_forward_build_failure();
                    record_exception(
                        recent_exceptions,
                        ingress_ident,
                        "forward_build_failed",
                        request.desc.len,
                        Some(request.meta.into()),
                        None,
                        forwarding,
                    );
                }
                recycle_ingress_source_frame(
                    ingress_binding,
                    source_offset,
                    source_is_tx_pool,
                    now_ns,
                );
                continue;
            }
            target_binding.tx_counters.pending_copy_tx_packets += 1;
            dbg_count! {
                dbg.enqueue_ok += 1;
                dbg.enqueue_copy += 1;
                dbg.tx_bytes_total += frame_len as u64;
                if (frame_len as u32) > dbg.tx_max_frame {
                    dbg.tx_max_frame = frame_len as u32;
                }
            }
            if let Some(staged) = staged_mirror {
                // A selected in-capacity snapshot owns the only copied
                // bytes. Oversize selections have no snapshot; commit uses
                // the staged length to record NoFrame before consulting this
                // empty fallback. Unselected samples return before fallback.
                commit_staged_mirror_clone(
                    left,
                    ingress_index,
                    ingress_binding,
                    right,
                    binding_lookup,
                    mirror_targets,
                    forwarding,
                    request.ingress_queue_id,
                    staged,
                    &[],
                    now_ns,
                );
            }
            recycle_ingress_source_frame(ingress_binding, source_offset, source_is_tx_pool, now_ns);
            continue;
        }

        // Read source frame directly from ingress UMEM — no heap copy needed.
        // The frame stays safe to read for the whole dispatch of this request:
        // the RX ring released it, but the success-path recycle (the only path
        // that can publish it to the fill ring at the batch threshold) is
        // deferred until after the staged mirror clone is committed (#14641).
        // The retained/in-place arm keeps it owned by the prepared TX request
        // instead. Failure/drop arms recycle without any later read.
        let source_frame = match &request.frame {
            PendingForwardFrame::Owned(frame) => frame.as_slice(),
            PendingForwardFrame::Live => {
                if let Some(frame) = ingress_area
                    .area()
                    .slice(request.desc.addr as usize, request.desc.len as usize)
                {
                    frame
                } else {
                    counters.record_forward_build_failure();
                    record_exception(
                        recent_exceptions,
                        ingress_ident,
                        "forward_live_slice_failed",
                        request.desc.len,
                        Some(request.meta.into()),
                        None,
                        forwarding,
                    );
                    recycle_ingress_source_frame(
                        ingress_binding,
                        source_offset,
                        source_is_tx_pool,
                        now_ns,
                    );
                    continue;
                }
            }
            PendingForwardFrame::Prebuilt(_) | PendingForwardFrame::PrebuiltTransit { .. } => {
                unreachable!()
            }
        };
        let mut enqueued_any = false;
        let mirror_sample_counter = ingress_binding.mirror_sample_counter;
        let expected_ports = request.expected_ports;
        let ingress_umem_ptr = ingress_binding.umem.allocation_ptr();
        let Some(target_binding) = resolve_pending_forward_target_binding(
            left,
            ingress_index,
            ingress_binding,
            request.ingress_queue_id,
            right,
            binding_lookup,
            target_binding_index,
            request.target_ifindex,
        ) else {
            // No XSK binding for the target interface.  Normally fabric
            // parents have bindings; this is a safety-net fallback in case
            // the binding is not yet ready or bind() failed.
            if request.decision.resolution.disposition == ForwardingDisposition::FabricRedirect {
                // #1946: a FabricRedirect with no XSK binding on the
                // fabric parent is a rare safety net (bind not ready /
                // bind() failed). The frame is a cross-chassis L2 redirect
                // destined for the peer's pipeline, NOT a kernel-FIB-
                // routable packet — reinjecting it to the local kernel
                // slow path is a wrong-path / conntrack-poison hazard (the
                // pre-#1946 PendingForwardFrame::Owned branch did exactly
                // that, while the Live branch was silently dropped by the
                // filtered maybe_reinject_slow_path wrapper). Drop BOTH
                // frame kinds identically, fail-closed, and count (cf. the
                // #1873 R-C tunnel_encap_unresolved_drops gate). We touch
                // neither frame, so the Owned (GRE-decapped copy) vs Live
                // (raw in-UMEM) representation difference is irrelevant.
                ingress_live
                    .fabric_redirect_unsendable_drops
                    .fetch_add(1, Ordering::Relaxed);
                record_exception(
                    recent_exceptions,
                    ingress_ident,
                    "fabric_redirect_no_binding",
                    request.desc.len,
                    Some(request.meta.into()),
                    None,
                    forwarding,
                );
                recycle_ingress_source_frame(
                    ingress_binding,
                    source_offset,
                    source_is_tx_pool,
                    now_ns,
                );
                continue;
            }
            // Relay-only Tailscale peer (#19619): when `ts0` has no XSK binding
            // because the selected peer has `endpoint == None && derp_region > 0`,
            // run inner rewrites + `encap_egress_frame` to enqueue onto `derp_egress`
            // (or trigger a Noise IK handshake) instead of dropping at no_egress_binding.
            if forwarding.tailscale.is_relay_only_egress_candidate(
                &request.decision,
                forwarding,
                source_frame,
                request.meta.addr_family,
                request.meta.l3_offset,
            ) {
                let _ = crate::afxdp::frame::build_forwarded_frame_from_frame_with_options(
                    source_frame,
                    request.meta,
                    &request.decision,
                    forwarding,
                    ForwardFrameBuildOptions {
                        apply_nat_on_fabric: request.apply_nat_on_fabric,
                        expected_ports,
                        dscp_rewrite: request.dscp_rewrite,
                        allow_sub1280_outer_frag: false,
                    },
                    dynamic_neighbors,
                );
                recycle_ingress_source_frame(
                    ingress_binding,
                    source_offset,
                    source_is_tx_pool,
                    now_ns,
                );
                continue;
            }
            dbg_count!(dbg.no_egress_binding += 1);
            counters.record_no_egress_binding_drop();
            #[cfg(feature = "debug-log")]
            if dbg.no_egress_binding <= 3 {
                debug_log!(
                    "DBG NO_EGRESS_BINDING: target_ifindex={} ingress_if={} ingress_q={}",
                    request.target_ifindex,
                    ingress_ident.ifindex,
                    request.ingress_queue_id,
                );
            }
            record_exception(
                recent_exceptions,
                ingress_ident,
                "missing_egress_binding",
                request.desc.len,
                None,
                None,
                forwarding,
            );
            recycle_ingress_source_frame(ingress_binding, source_offset, source_is_tx_pool, now_ns);
            continue;
        };
        let mut staged_mirror = stage_sampled_mirror_clone(
            forwarding,
            request.meta.ingress_ifindex as i32,
            request.meta.ingress_vlan_id,
            mirror_sample_counter,
            source_frame,
            request.meta,
            request.flow_key.as_ref(),
        );
        let mut build_failed = false;
        let mut fallback_to_slow_path = false;
        let mut copied_source_frame = false;
        let mut retained_source_frame = false;
        // #2301: a locally-generated ICMP Frag-Needed / Packet-Too-Big to
        // send back out the ingress interface when the forwarded frame
        // exceeds the egress MTU and the TCP-segmentation path did not
        // handle it. Built inside the `target_binding` borrow (it needs
        // only `source_frame`/`meta`/`ingress_ident`/`forwarding`) and
        // enqueued onto `ingress_binding` in the finalizer once that
        // borrow ends. `mtu_signalled` suppresses the oversized build.
        let mut ptb_reply: Option<Vec<u8>> = None;
        let mut mtu_signalled = false;
        let mut outer_fragments: Vec<Vec<u8>> = Vec::new();
        let mut outer_wg_commit: Option<crate::afxdp::frame::WgEncapCommit> = None;
        let mut flow_key = request.flow_key.take();
        {
            let tcp_segmentation_needed = forwarded_tcp_may_need_segmentation(
                source_frame,
                request.meta,
                &request.decision,
                forwarding,
            );
            if tcp_segmentation_needed {
                let seg_prep_span = crate::afxdp::stage_profile::start_binding_stage_span(
                    target_binding,
                    crate::afxdp::stage_profile::ProfileStage::Rewrite,
                    now_ns,
                );
                let seg_prepared = segment_forwarded_tcp_frames_into_prepared(
                    target_binding,
                    source_frame,
                    request.meta,
                    &request.decision,
                    forwarding,
                    request.apply_nat_on_fabric,
                    expected_ports,
                    flow_key.clone(),
                    request.cos_queue_id,
                    request.dscp_rewrite,
                    now_ns,
                    post_recycles,
                    worker_id,
                    worker_commands_by_id,
                );
                if let Some((segments, bytes, max_frame)) = seg_prepared {
                    crate::afxdp::stage_profile::end_binding_stage_span(
                        target_binding,
                        crate::afxdp::stage_profile::ProfileStage::Rewrite,
                        seg_prep_span,
                        segments as u64,
                    );
                    #[cfg(not(any(test, feature = "debug-log")))]
                    let _ = (bytes, max_frame);
                    target_binding.tx_counters.pending_direct_tx_packets += segments as u64;
                    if segments > 0 {
                        enqueued_any = true;
                    }
                    dbg_count! {
                        dbg.enqueue_ok += segments as u64;
                        dbg.enqueue_direct += segments as u64;
                        dbg.tx_bytes_total += bytes;
                        if max_frame > dbg.tx_max_frame {
                            dbg.tx_max_frame = max_frame;
                        }
                    }
                    if enqueued_any && !build_failed {
                        maybe_capture_outbound_tunnel_inner(
                            target_binding,
                            source_frame,
                            request,
                            expected_ports,
                            forwarding,
                            dynamic_neighbors,
                            now_ns,
                        );
                    }
                    copied_source_frame = true;
                    if target_binding.tx_pipeline.pending_tx_prepared.len() >= TX_BATCH_SIZE {
                        let _ = drain_pending_tx(
                            target_binding,
                            now_ns,
                            post_recycles,
                            forwarding,
                            worker_id,
                            worker_commands_by_id,
                        );
                    }
                } else {
                    let seg_copy_span = seg_prep_span.map(|mut s| {
                        s.restart();
                        s
                    });
                    let segmented = segment_forwarded_tcp_frames_from_frame_with_dscp(
                        source_frame,
                        request.meta,
                        &request.decision,
                        forwarding,
                        request.apply_nat_on_fabric,
                        expected_ports,
                        dynamic_neighbors,
                        request.dscp_rewrite,
                    );
                    crate::afxdp::stage_profile::end_binding_stage_span(
                        target_binding,
                        crate::afxdp::stage_profile::ProfileStage::Rewrite,
                        seg_copy_span,
                        segmented.as_ref().map_or(0, |s| s.len() as u64),
                    );
                    if let Some(segmented) = segmented {
                        // #14661: segmented copies ride TxRequest with
                        // overlap_admissions: None below, so the taken tokens
                        // have no queue-service owner. Commit explicitly —
                        // dropping them invoked the RAII fail() guard and
                        // pinned a transmitted datagram as failed until TTL.
                        if let Some(mut admissions) = overlap_admissions.take() {
                            admissions.commit();
                        }
                        let mut seg_iter = segmented.into_iter();
                        while let Some((frame, wg_commit)) = seg_iter.next() {
                            if cfg!(feature = "debug-log") {
                                let source_ports =
                                    live_frame_ports_from_meta_bytes(source_frame, request.meta);
                                // #9782: compare against the POST-NAT tuple (see
                                // the copy-fallback site above for the gate).
                                let nat_applied = request.decision.resolution.disposition
                                    != ForwardingDisposition::FabricRedirect
                                    || request.apply_nat_on_fabric;
                                if let Some(reason) = forward_tuple_mismatch_reason(
                                    source_ports,
                                    post_nat_expected_ports(
                                        expected_ports,
                                        source_ports,
                                        request.decision.nat,
                                        nat_applied,
                                    ),
                                    live_frame_ports_bytes(
                                        &frame,
                                        request.meta.addr_family,
                                        request.meta.protocol,
                                    ),
                                ) {
                                    record_exception_owned(
                                        recent_exceptions,
                                        ingress_ident,
                                        &reason,
                                        frame.len() as u32,
                                        Some(request.meta.into()),
                                        None,
                                    );
                                    crate::afxdp::cos::redirect_pool::recycle(frame);
                                    for (rem, _) in seg_iter {
                                        crate::afxdp::cos::redirect_pool::recycle(rem);
                                    }
                                    build_failed = true;
                                    break;
                                }
                            }
                            #[cfg(any(test, feature = "debug-log"))]
                            let seg_frame_len = frame.len();
                            let seg_req = TxRequest {
                                    bytes: frame,
                                    expected_ports,
                                    expected_addr_family: request.meta.addr_family,
                                    expected_protocol: request.meta.protocol,
                                    flow_key: flow_key.clone(),
                                    egress_ifindex: request.decision.resolution.egress_ifindex,
                                    cos_queue_id: request.cos_queue_id,
                                    dscp_rewrite: if request.decision.resolution.tunnel_endpoint_id
                                        != 0
                                        || forwarding.tailscale.matches_egress_ifindex_in(
                                            forwarding,
                                            request.decision.resolution.egress_ifindex,
                                        )
                                        || (forwarding.has_mpls
                                            && crate::afxdp::mpls_stage::mpls_imposition_overhead_for_frame(
                                                source_frame,
                                                request.meta,
                                                &request.decision,
                                                forwarding,
                                            ) > 0)
                                    {
                                        None
                                    } else {
                                        request.dscp_rewrite
                                    },
                                    mirror_clone: false,
                                    overlap_admissions: None,
                                    enqueue_ns: 0,
                                };
                            let gre_seq_owner = crate::afxdp::gre_seq_tx::gre_seq_tx_owner_live(
                                forwarding,
                                request.decision.resolution.tunnel_endpoint_id,
                                target_binding.ifindex,
                                mirror_targets,
                            );
                            if let Some(owner_live) = gre_seq_owner
                                && !Arc::ptr_eq(owner_live, &target_binding.live)
                            {
                                if let Err(rejected) = owner_live.try_enqueue_tx_owned(seg_req) {
                                    crate::afxdp::cos::redirect_pool::recycle(rejected.bytes);
                                    build_failed = true;
                                    break;
                                }
                            } else {
                                target_binding.tx_pipeline.pending_tx_local.push_back(seg_req);
                                bound_pending_tx_local(target_binding);
                            }
                            if let Some(commit) = wg_commit {
                                if let Some(engine) = forwarding
                                    .wg_engines
                                    .get(&request.decision.resolution.tunnel_endpoint_id)
                                {
                                    engine.note_encap_sent(&commit.peer_pubkey, commit.outcome);
                                }
                            }
                            target_binding.tx_counters.pending_copy_tx_packets += 1;
                            enqueued_any = true;
                            dbg_count! {
                                dbg.enqueue_ok += 1;
                                dbg.enqueue_copy += 1;
                                dbg.tx_bytes_total += seg_frame_len as u64;
                                if (seg_frame_len as u32) > dbg.tx_max_frame {
                                    dbg.tx_max_frame = seg_frame_len as u32;
                                }
                            }
                        }
                        if enqueued_any && !build_failed {
                            maybe_capture_outbound_tunnel_inner(
                                target_binding,
                                source_frame,
                                request,
                                expected_ports,
                                forwarding,
                                dynamic_neighbors,
                                now_ns,
                            );
                        }
                        copied_source_frame = true;
                        if target_binding.tx_pipeline.pending_tx_local.len() >= TX_BATCH_SIZE {
                            let _ = drain_pending_tx(
                                target_binding,
                                now_ns,
                                post_recycles,
                                forwarding,
                                worker_id,
                                worker_commands_by_id,
                            );
                        }
                    }
                }
            }
            // Track when segmentation was needed but both builders returned None.
            if count_forwarded_tcp_segmentation_miss_if_needed(
                dbg,
                copied_source_frame,
                tcp_segmentation_needed,
            ) {
                thread_local! {
                    static SEG_MISS_LOG: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
                }
                SEG_MISS_LOG.with(|cap| {
                    record_forwarded_tcp_segmentation_miss(
                        cap,
                        recent_exceptions,
                        ingress_ident,
                        source_frame,
                        request,
                        forwarding,
                    );
                });
            }
            if !copied_source_frame {
                // NAT64: header size changes prevent in-place rewrite.
                // Always use copy path with NAT64-specific frame builder.
                let is_nat64 = request.decision.nat.nat64;
                let uses_native_tunnel = request.decision.resolution.tunnel_endpoint_id != 0
                    || forwarding.tailscale.matches_egress_ifindex_in(
                        forwarding,
                        request.decision.resolution.egress_ifindex,
                    );

                // #2301 + #2330 + #2845: PMTUD for forwarded frames the TCP
                // segmentation path did not handle. Extracted to
                // `compute_forwarded_egress_ptb` (#4408 increment 1); see its
                // doc comment for the full rationale. Pure code-motion: same
                // inner-MTU derivation, `forwarded_egress_mtu_decision`, PTB
                // build, and `egress_mtu_exceeded` exception recording.
                let ptb_outcome = compute_forwarded_egress_ptb_with_dynamic_and_dscp(
                    source_frame,
                    request.meta,
                    &request.decision,
                    forwarding,
                    is_nat64,
                    uses_native_tunnel,
                    ingress_ident,
                    recent_exceptions,
                    dynamic_neighbors,
                    request.dscp_rewrite,
                );
                ptb_reply = ptb_outcome.ptb_reply;
                mtu_signalled = ptb_outcome.mtu_signalled;
                outer_fragments = ptb_outcome.outer_fragments;
                outer_wg_commit = ptb_outcome.outer_wg_commit;
                // Skip the oversized-frame build/forward entirely when an
                // egress-MTU PTB was signalled or sub-1280 outer fragments
                // were produced (enqueued below on the target binding).
                if !mtu_signalled && outer_fragments.is_empty() {
                    // #1598 secondary fix: gate on `shared_exact` policy
                    // (not on `shared_queue_lease.is_some()`), see the
                    // doc comment on `request_runs_under_shared_exact_policy`
                    // in dispatch/cos.rs. Non-exact uncapped queues now
                    // qualify for the local in-place rewrite path.
                    let owner_matches_target = request_runs_under_shared_exact_policy(
                        &target_binding.cos.cos_fast_interfaces,
                        request.decision.resolution.egress_ifindex,
                        request.cos_queue_id,
                    ) || cos_owner_live_for_request(
                        &target_binding.cos.cos_fast_interfaces,
                        request.decision.resolution.egress_ifindex,
                        request.cos_queue_id,
                    )
                    .is_none_or(|live| Arc::ptr_eq(live, &target_binding.live));

                    /*
                     * In-place TX optimization: rewrite the ingress frame directly in UMEM
                     * and submit it to the target binding's TX ring without copying.
                     * This is valid whenever ingress and egress bindings share the same
                     * UMEM allocation. That includes same-binding hairpin and the narrow
                     * shared-UMEM groups.
                     */
                    let has_mpls_imposition = forwarding.has_mpls
                        && crate::afxdp::mpls_stage::mpls_imposition_overhead_for_frame(
                            source_frame,
                            request.meta,
                            &request.decision,
                            forwarding,
                        ) > 0;
                    let can_rewrite_in_place = target_binding.umem.allocation_ptr()
                        == ingress_umem_ptr
                        && !is_nat64
                        && !uses_native_tunnel
                        && !has_mpls_imposition
                        && owner_matches_target
                        && forwarding
                            .parity
                            .qinq_egress_tag(request.decision.resolution.egress_ifindex)
                            .is_none()
                        && !source_is_tx_pool
                        && matches!(request.frame, PendingForwardFrame::Live);
                    if can_rewrite_in_place {
                        let selected_tcp_mss =
                            select_tcp_mss(forwarding, &request.decision, &request.meta);
                        if let Some(staged) = staged_mirror.as_mut() {
                            snapshot_staged_mirror_clone(staged, source_frame);
                        }
                        let rewrite_span = crate::afxdp::stage_profile::start_binding_stage_span(
                            target_binding,
                            crate::afxdp::stage_profile::ProfileStage::Rewrite,
                            now_ns,
                        );
                        let rewrite_res = rewrite_forwarded_frame_in_place(
                            ingress_area.area(),
                            request.desc,
                            request.meta,
                            &request.decision,
                            request.apply_nat_on_fabric,
                            expected_ports,
                            selected_tcp_mss,
                        );
                        match rewrite_res {
                            Some(rewrite_result) => {
                                crate::afxdp::stage_profile::end_binding_stage_span(
                                    target_binding,
                                    crate::afxdp::stage_profile::ProfileStage::Rewrite,
                                    rewrite_span,
                                    1,
                                );
                                target_binding.tx_pipeline.pending_tx_prepared.push_back(
                                    PreparedTxRequest {
                                        offset: rewrite_result.offset,
                                        len: rewrite_result.len,
                                        recycle: PreparedTxRecycle::fill_on_slot(
                                            ingress_slot,
                                            rewrite_result.offset,
                                            source_offset,
                                        ),
                                        expected_ports,
                                        expected_addr_family: request.meta.addr_family,
                                        expected_protocol: request.meta.protocol,
                                        flow_key: flow_key.take(),
                                        overlap_admissions: overlap_admissions.take(),
                                        egress_ifindex: request.decision.resolution.egress_ifindex,
                                        cos_queue_id: request.cos_queue_id,
                                        dscp_rewrite: request.dscp_rewrite,
                                        mirror_clone: false,
                                        enqueue_ns: 0,
                                    },
                                );
                                bound_pending_tx_prepared(target_binding, post_recycles);
                                target_binding.tx_counters.pending_in_place_tx_packets += 1;
                                target_binding
                                    .tx_counters
                                    .record_in_place_l2_rewrite(rewrite_result.l2_rewrite);
                                enqueued_any = true;
                                dbg_count! {
                                    dbg.enqueue_ok += 1;
                                    dbg.enqueue_inplace += 1;
                                    dbg.tx_bytes_total += rewrite_result.len as u64;
                                    if rewrite_result.len > dbg.tx_max_frame {
                                        dbg.tx_max_frame = rewrite_result.len;
                                    }
                                }
                                retained_source_frame = true;
                            }
                            None => {
                                let mut fallback_inputs = CopyFallbackInputs {
                                    source_frame,
                                    request,
                                    overlap_admissions: overlap_admissions.take(),
                                    expected_ports,
                                    is_nat64,
                                    forwarding,
                                    dynamic_neighbors,
                                    mirror_targets,
                                    ingress_ident,
                                    recent_exceptions,
                                    now_ns,
                                    inherited_rewrite_span: Some(rewrite_span),
                                };
                                let (bf, fs, eq) = enqueue_copy_fallback_frame(
                                    &mut fallback_inputs,
                                    target_binding,
                                    &mut flow_key,
                                    dbg,
                                    counters,
                                );
                                build_failed |= bf;
                                fallback_to_slow_path |= fs;
                                enqueued_any |= eq;
                            }
                        }
                    } else {
                        enum DirectTxFallbackReason {
                            NoFreeTxFrame,
                            BuildReturnedNone,
                            DisallowedByRewriteMode,
                        }
                        // Direct TX build: write the forwarded frame directly into
                        // the target binding's UMEM TX frame, eliminating the
                        // intermediate Vec allocation and one memcpy.
                        // NAT64 cannot use direct TX (header size changes), so
                        // it falls through to the copy path below.
                        let mut direct_tx_offset =
                            target_binding.tx_pipeline.free_tx_frames.pop_front();
                        if direct_tx_offset.is_none()
                            && (target_binding.tx_pipeline.outstanding_tx > 0
                                || !target_binding.tx_pipeline.pending_tx_prepared.is_empty()
                                || !target_binding.tx_pipeline.pending_tx_local.is_empty())
                        {
                            let _ = drain_pending_tx(
                                target_binding,
                                now_ns,
                                post_recycles,
                                forwarding,
                                worker_id,
                                worker_commands_by_id,
                            );
                            direct_tx_offset =
                                target_binding.tx_pipeline.free_tx_frames.pop_front();
                        }
                        let mut direct_tx_fallback_reason = None;
                        let mut attempted_direct_rewrite_span: Option<
                            Option<crate::afxdp::stage_profile::BindingStageSpan>,
                        > = None;
                        let direct_built = if is_nat64 || uses_native_tunnel {
                            // NAT64 can't use direct TX — return the frame if we popped one.
                            if let Some(off) = direct_tx_offset {
                                target_binding.tx_pipeline.free_tx_frames.push_front(off);
                            }
                            direct_tx_fallback_reason =
                                Some(DirectTxFallbackReason::DisallowedByRewriteMode);
                            false
                        } else if !owner_matches_target {
                            if let Some(off) = direct_tx_offset {
                                target_binding.tx_pipeline.free_tx_frames.push_front(off);
                            }
                            // A prepared/direct frame on a non-owner binding would be
                            // cloned back into a local Vec during CoS owner redirection.
                            // Skip that waste and fall back to the single-copy local path.
                            direct_tx_fallback_reason =
                                Some(DirectTxFallbackReason::DisallowedByRewriteMode);
                            false
                        } else if let Some(tx_offset) = direct_tx_offset {
                            let rewrite_span =
                                crate::afxdp::stage_profile::start_binding_stage_span(
                                    target_binding,
                                    crate::afxdp::stage_profile::ProfileStage::Rewrite,
                                    now_ns,
                                );
                            let target_area = target_binding.umem.area();
                            // Prefetch target frame to warm cache before copy.
                            #[cfg(target_arch = "x86_64")]
                            if let Some(pf) = target_area.slice(tx_offset as usize, 64) {
                                unsafe {
                                    core::arch::x86_64::_mm_prefetch(
                                        pf.as_ptr() as *const i8,
                                        core::arch::x86_64::_MM_HINT_T0,
                                    );
                                }
                            }
                            #[cfg(target_arch = "aarch64")]
                            if let Some(pf) = target_area.slice(tx_offset as usize, 64) {
                                unsafe {
                                    let p = pf.as_ptr();
                                    core::arch::asm!(
                                        "prfm pstl1keep, [{0}]",
                                        in(reg) p,
                                        options(nostack, readonly, preserves_flags),
                                    );
                                }
                            }
                            let written = unsafe {
                                target_area
                                    .slice_mut_unchecked(tx_offset as usize, tx_frame_capacity())
                            }
                            .and_then(|out| {
                                build_forwarded_frame_into_from_frame(
                                    out,
                                    source_frame,
                                    request.meta,
                                    &request.decision,
                                    forwarding,
                                    request.apply_nat_on_fabric,
                                    expected_ports,
                                )
                            });
                            if let Some(written) = written {
                                crate::afxdp::stage_profile::end_binding_stage_span(
                                    target_binding,
                                    crate::afxdp::stage_profile::ProfileStage::Rewrite,
                                    rewrite_span,
                                    1,
                                );
                                // Debug-only: validate built frame ports match the
                                // POST-NAT expectation (a correct translation must
                                // match after #9782 moved enforcement pre-NAT);
                                // this catches builder bugs.
                                if cfg!(feature = "debug-log") {
                                    let built_ports = unsafe {
                                        target_area.slice_mut_unchecked(tx_offset as usize, written)
                                    }
                                    .and_then(|f| {
                                        live_frame_ports_bytes(
                                            f,
                                            request.meta.addr_family,
                                            request.meta.protocol,
                                        )
                                    });
                                    let source_ports = live_frame_ports_from_meta_bytes(
                                        source_frame,
                                        request.meta,
                                    );
                                    // #9782: compare against the POST-NAT tuple (see
                                    // the copy-fallback site above for the gate).
                                    let nat_applied = request.decision.resolution.disposition
                                        != ForwardingDisposition::FabricRedirect
                                        || request.apply_nat_on_fabric;
                                    if let Some(reason) = direct_tx_tuple_mismatch_reason(
                                        source_ports,
                                        post_nat_expected_ports(
                                            expected_ports,
                                            source_ports,
                                            request.decision.nat,
                                            nat_applied,
                                        ),
                                        built_ports,
                                    ) {
                                        // #4041: DO NOT recycle `tx_offset` here.
                                        // Setting `build_failed` routes this frame
                                        // through the single `if build_failed`
                                        // recycle below, which pushes the offset
                                        // back onto `free_tx_frames` exactly once.
                                        // Pushing it in this diagnostic branch too
                                        // double-recycled the offset — it would be
                                        // handed out twice on a later TX and alias
                                        // an in-flight frame (on-wire corruption /
                                        // double-free on the debug-log build). The
                                        // `record_exception` below still surfaces
                                        // the mismatch to operators.
                                        record_exception_owned(
                                            recent_exceptions,
                                            ingress_ident,
                                            &reason,
                                            written as u32,
                                            Some(request.meta.into()),
                                            None,
                                        );
                                        build_failed = true;
                                    }
                                }
                                if build_failed {
                                    target_binding
                                        .tx_pipeline
                                        .free_tx_frames
                                        .push_front(tx_offset);
                                    true
                                } else if written > tx_frame_capacity() {
                                    target_binding
                                        .tx_pipeline
                                        .free_tx_frames
                                        .push_front(tx_offset);
                                    record_exception(
                                        recent_exceptions,
                                        ingress_ident,
                                        "oversized_forward_frame",
                                        written as u32,
                                        Some(request.meta.into()),
                                        None,
                                        forwarding,
                                    );
                                    true
                                } else {
                                    target_binding.tx_pipeline.pending_tx_prepared.push_back(
                                        PreparedTxRequest {
                                            offset: tx_offset,
                                            len: written as u32,
                                            recycle: PreparedTxRecycle::FreeTxFrame,
                                            expected_ports,
                                            expected_addr_family: request.meta.addr_family,
                                            expected_protocol: request.meta.protocol,
                                            flow_key: flow_key.take(),
                                            overlap_admissions: overlap_admissions.take(),
                                            egress_ifindex: request
                                                .decision
                                                .resolution
                                                .egress_ifindex,
                                            cos_queue_id: request.cos_queue_id,
                                            dscp_rewrite: request.dscp_rewrite,
                                            mirror_clone: false,
                                            enqueue_ns: 0,
                                        },
                                    );
                                    bound_pending_tx_prepared(target_binding, post_recycles);
                                    target_binding.tx_counters.pending_direct_tx_packets += 1;
                                    enqueued_any = true;
                                    dbg_count! {
                                        dbg.enqueue_ok += 1;
                                        dbg.enqueue_direct += 1;
                                        dbg.tx_bytes_total += written as u64;
                                        if (written as u32) > dbg.tx_max_frame {
                                            dbg.tx_max_frame = written as u32;
                                        }
                                    }
                                    true
                                }
                            } else {
                                attempted_direct_rewrite_span = Some(rewrite_span);
                                target_binding
                                    .tx_pipeline
                                    .free_tx_frames
                                    .push_front(tx_offset);
                                direct_tx_fallback_reason =
                                    Some(DirectTxFallbackReason::BuildReturnedNone);
                                false
                            }
                        } else {
                            direct_tx_fallback_reason = Some(DirectTxFallbackReason::NoFreeTxFrame);
                            false
                        };
                        // Fallback: Vec copy path when direct build unavailable.
                        if !direct_built {
                            match direct_tx_fallback_reason {
                                Some(DirectTxFallbackReason::NoFreeTxFrame) => {
                                    target_binding
                                        .tx_counters
                                        .pending_direct_tx_no_frame_fallback_packets += 1;
                                }
                                Some(DirectTxFallbackReason::BuildReturnedNone) => {
                                    target_binding
                                        .tx_counters
                                        .pending_direct_tx_build_fallback_packets += 1;
                                }
                                Some(DirectTxFallbackReason::DisallowedByRewriteMode) => {
                                    target_binding
                                        .tx_counters
                                        .pending_direct_tx_disallowed_fallback_packets += 1;
                                }
                                None => {}
                            }
                            let mut fallback_inputs = CopyFallbackInputs {
                                source_frame,
                                request,
                                overlap_admissions: overlap_admissions.take(),
                                expected_ports,
                                is_nat64,
                                forwarding,
                                dynamic_neighbors,
                                mirror_targets,
                                ingress_ident,
                                recent_exceptions,
                                now_ns,
                                inherited_rewrite_span: attempted_direct_rewrite_span,
                            };
                            let (bf, fs, eq) = enqueue_copy_fallback_frame(
                                &mut fallback_inputs,
                                target_binding,
                                &mut flow_key,
                                dbg,
                                counters,
                            );
                            build_failed |= bf;
                            fallback_to_slow_path |= fs;
                            enqueued_any |= eq;
                        }
                    }
                } // close `if !mtu_signalled` (#2301 egress-MTU PTB)
            }
            if target_binding.tx_pipeline.pending_tx_prepared.len() >= TX_BATCH_SIZE
                || target_binding.tx_pipeline.pending_tx_local.len() >= TX_BATCH_SIZE
            {
                let _ = drain_pending_tx(
                    target_binding,
                    now_ns,
                    post_recycles,
                    forwarding,
                    worker_id,
                    worker_commands_by_id,
                );
            }
        }
        if !post_recycles.is_empty() {
            apply_shared_recycles(
                left,
                ingress_index,
                ingress_binding,
                right,
                binding_lookup,
                post_recycles,
            );
        }
        // The target borrow has ended, so the generated reply can be queued
        // on the ingress binding. `mtu_signalled` still drops the original
        // independently of whether the reply was suppressed or unbuildable.
        if let Some(ptb_bytes) = ptb_reply.take() {
            enqueue_forwarded_ptb_reply(
                ingress_binding,
                forwarding,
                event_stream,
                ingress_ident,
                request.meta,
                ptb_bytes,
                now_ns,
                dbg,
                counters,
            );
        }
        // #16512: deliver sub-1280 tunnel inners as fragmented outers on
        // the EGRESS (target) binding.
        if !outer_fragments.is_empty() {
            let fragments = std::mem::take(&mut outer_fragments);
            if let Some(target_binding) = resolve_pending_forward_target_binding(
                left,
                ingress_index,
                ingress_binding,
                request.ingress_queue_id,
                right,
                binding_lookup,
                target_binding_index,
                request.target_ifindex,
            ) {
                let mut enqueued_all = true;
                for frag in fragments {
                    #[cfg(any(test, feature = "debug-log"))]
                    let frag_len = frag.len();
                    let req = TxRequest {
                        bytes: frag.into(),
                        expected_ports: None,
                        expected_addr_family: request.meta.addr_family,
                        expected_protocol: request.meta.protocol,
                        flow_key: flow_key.clone(),
                        egress_ifindex: request.decision.resolution.egress_ifindex,
                        cos_queue_id: request.cos_queue_id,
                        // #19326: sub-1280 outer fragments already carry the
                        // pre-encap remarked inner + outer DSCP.
                        dscp_rewrite: None,
                        mirror_clone: false,
                        overlap_admissions: overlap_admissions.take(),
                        enqueue_ns: 0,
                    };
                    let gre_seq_owner = crate::afxdp::gre_seq_tx::gre_seq_tx_owner_live(
                        forwarding,
                        request.decision.resolution.tunnel_endpoint_id,
                        target_binding.ifindex,
                        mirror_targets,
                    );
                    match enqueue_local_request_to_target_or_owner_with_gre_seq(
                        target_binding,
                        req,
                        gre_seq_owner,
                    ) {
                        Ok(()) => {
                            target_binding.tx_counters.pending_copy_tx_packets += 1;
                            enqueued_any = true;
                            dbg_count! {
                                dbg.enqueue_ok += 1;
                                dbg.enqueue_copy += 1;
                                dbg.tx_bytes_total += frag_len as u64;
                                if (frag_len as u32) > dbg.tx_max_frame {
                                    dbg.tx_max_frame = frag_len as u32;
                                }
                            }
                        }
                        Err(rejected) => {
                            crate::afxdp::cos::redirect_pool::recycle(rejected.bytes);
                            build_failed = true;
                            enqueued_all = false;
                            break;
                        }
                    }
                }
                if enqueued_all {
                    maybe_capture_outbound_tunnel_inner(
                        target_binding,
                        source_frame,
                        request,
                        expected_ports,
                        forwarding,
                        dynamic_neighbors,
                        now_ns,
                    );
                    if let Some(commit) = outer_wg_commit.take() {
                        if let Some(engine) = forwarding
                            .wg_engines
                            .get(&request.decision.resolution.tunnel_endpoint_id)
                        {
                            engine.note_encap_sent(&commit.peer_pubkey, commit.outcome);
                        }
                    }
                }
            } else {
                build_failed = true;
            }
            let _ = &copied_source_frame;
        }
        if build_failed {
            handle_forward_build_failure(
                ingress_ident,
                ingress_live,
                slow_path,
                local_tunnel_deliveries,
                recent_exceptions,
                dbg,
                request.target_ifindex,
                request.desc.len,
                source_frame,
                request.meta,
                request.decision,
                fallback_to_slow_path,
                forwarding,
            );
            if !retained_source_frame {
                recycle_ingress_source_frame(
                    ingress_binding,
                    source_offset,
                    source_is_tx_pool,
                    now_ns,
                );
            }
            continue;
        }
        // #14641: commit the staged mirror clone BEFORE recycling the
        // ingress frame. On the non-in-place arm the staged clone holds no
        // snapshot, so `commit_staged_mirror_clone` copies bytes out of
        // `source_frame` (live ingress UMEM). Recycling first could
        // synchronously publish the chunk to the kernel FILL ring at the
        // 1024-batch threshold (`recycle_ingress_frame` -> `drain_pending_fill`),
        // after which userspace must not read it — the kernel may DMA a
        // different packet into it and the analyzer would receive the wrong
        // bytes (cross-flow disclosure). This matches the commit-before-
        // recycle ordering already used in `neighbor_dispatch.rs`.
        if !mtu_signalled && enqueued_any {
            if let Some(staged) = staged_mirror {
                commit_staged_mirror_clone(
                    left,
                    ingress_index,
                    ingress_binding,
                    right,
                    binding_lookup,
                    mirror_targets,
                    forwarding,
                    request.ingress_queue_id,
                    staged,
                    source_frame,
                    now_ns,
                );
            }
        }
        if !retained_source_frame {
            recycle_ingress_source_frame(ingress_binding, source_offset, source_is_tx_pool, now_ns);
        }
    }
    while !ingress_binding.tx_pipeline.pending_fill_frames.is_empty() {
        let pending_before = ingress_binding.tx_pipeline.pending_fill_frames.len();
        let _ = drain_pending_fill(ingress_binding, now_ns);
        if ingress_binding.tx_pipeline.pending_fill_frames.len() >= pending_before {
            break;
        }
    }
    update_binding_debug_state(ingress_binding);
    pending_forwards.clear();
}

fn resolve_pending_forward_target_binding<'a>(
    left: &'a mut [BindingWorker],
    ingress_index: usize,
    ingress_binding: &'a mut BindingWorker,
    ingress_queue_id: u32,
    right: &'a mut [BindingWorker],
    binding_lookup: &WorkerBindingLookup,
    target_binding_index: Option<usize>,
    target_ifindex: i32,
) -> Option<&'a mut BindingWorker> {
    if let Some(target_index) = target_binding_index {
        return binding_by_index_mut(left, ingress_index, ingress_binding, right, target_index);
    }
    find_target_binding_mut(
        left,
        ingress_index,
        ingress_binding,
        ingress_queue_id,
        right,
        binding_lookup,
        target_ifindex,
    )
}

#[inline(always)]
fn count_forwarded_tcp_segmentation_miss_if_needed(
    dbg: &mut DebugPollCounters,
    copied_source_frame: bool,
    tcp_segmentation_needed: bool,
) -> bool {
    #[cfg(not(any(test, feature = "debug-log")))]
    let _ = dbg;
    if copied_source_frame || !tcp_segmentation_needed {
        return false;
    }
    dbg_count!(dbg.seg_needed_but_none += 1);
    true
}

/// Surface a genuine TCP segmentation miss to operators, rate-capped per
/// worker thread.
///
/// #1282: when segmentation is needed but both frame builders return
/// `None`, the dispatcher falls back to forwarding the original oversized
/// frame whole; for a DF-clear IPv4 frame, what then happens is stated on
/// `EgressMtuDecision::ForwardOversizeNoDf`.
/// The `dbg.seg_needed_but_none` counter that records this is
/// `pub(in crate::afxdp)` and is never exported to Go/CLI, so it is not an
/// operator-visible signal. We record a first-class `tcp_segmentation_miss`
/// exception so the event shows up under `Recent exceptions` in `show
/// chassis cluster data-plane statistics` even in release builds.
///
/// The recording is rate-capped via the caller-owned `cap` cell (20 per
/// worker thread) so a pathological per-packet seg-miss cannot spin the
/// `recent_exceptions` mutex on the hot path. The `DBG SEG_MISS` packet-
/// shape print is `debug-log`-only, matching the sibling debug prints in
/// this file; it DCEs out of release builds.
#[inline(always)]
fn record_forwarded_tcp_segmentation_miss(
    cap: &std::cell::Cell<u32>,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    ingress_ident: &BindingIdentity,
    source_frame: &[u8],
    request: &PendingForwardRequest,
    forwarding: &ForwardingState,
) {
    let n = cap.get();
    if n >= 20 {
        return;
    }
    cap.set(n + 1);
    record_exception(
        recent_exceptions,
        ingress_ident,
        "tcp_segmentation_miss",
        source_frame.len() as u32,
        Some(request.meta.into()),
        None,
        forwarding,
    );
    if cfg!(feature = "debug-log") {
        let egress_mtu = forwarding
            .egress
            .get(&request.decision.resolution.egress_ifindex)
            .or_else(|| {
                forwarding
                    .egress
                    .get(&request.decision.resolution.tx_ifindex)
            })
            .map(|e| e.mtu);
        eprintln!(
            "DBG SEG_MISS[{}]: frame_len={} proto={} egress_if={} tx_if={} egress_mtu={:?} \
             target_if={} src_frame_bytes={}",
            n,
            source_frame.len(),
            request.meta.protocol,
            request.decision.resolution.egress_ifindex,
            request.decision.resolution.tx_ifindex,
            egress_mtu,
            request.target_ifindex,
            source_frame.len(),
        );
    }
}

#[inline(always)]
/// §8896: can this tunnel endpoint actually be encapsulated by the NAT64
/// builder? True only for a row that EXISTS and whose mode is one the frame
/// builders handle. Mirrors the §2327 dispatch in
/// `build_nat64_forwarded_frame` so the counter and the builder cannot
/// disagree about what "unsupported" means.
fn nat64_tunnel_is_encapsulable(forwarding: &ForwardingState, tunnel_endpoint_id: u16) -> bool {
    forwarding
        .tunnel_endpoints
        .get(&tunnel_endpoint_id)
        .is_some_and(|e| {
            matches!(
                e.kind,
                crate::afxdp::forwarding_build::TunnelKind::Gre
                    | crate::afxdp::forwarding_build::TunnelKind::WireGuard
            )
        })
}

/// Resolve the effective egress MTU: the selected route constrains a plain
/// forward, while tunnel transport MTUs are composed after encapsulation-aware
/// conversion in `post_transform_inner_mtu`.
#[inline(always)]
pub(in crate::afxdp) fn forwarded_egress_mtu(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> usize {
    let interface_mtu = forwarding
        .egress
        .get(&decision.resolution.egress_ifindex)
        .or_else(|| forwarding.egress.get(&decision.resolution.tx_ifindex))
        .map(|egress| egress.mtu)
        .unwrap_or(0);
    if decision.resolution.tunnel_endpoint_id != 0 {
        return interface_mtu;
    }
    crate::afxdp::forwarding::min_nonzero_mtu(interface_mtu, decision.resolution.route_mtu as usize)
}

#[inline(always)]
fn nat64_v4_egress_mtu(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> usize {
    nat64_v4_egress_mtu_with_dynamic(source_frame, meta, decision, forwarding, None)
}

#[inline(always)]
fn nat64_v4_egress_mtu_with_dynamic(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> usize {
    crate::afxdp::icmp_ptb::post_transform_inner_mtu(
        decision,
        forwarding,
        true,
        meta.addr_family,
        forwarded_egress_mtu(decision, forwarding),
        crate::afxdp::icmp_ptb::post_transform_inner_destination(
            source_frame,
            meta,
            decision,
            true,
            crate::afxdp::icmp_ptb::post_transform_needs_inner_dst(decision, forwarding),
        ),
        dynamic_neighbors,
    )
    .saturating_sub(20)
}

/// #13943: egress IPv6 L3 MTU budget for a translated IPv4 input, i.e. the
/// post-transform inner MTU (`post_transform_inner_mtu` already subtracts
/// the 20-byte header delta for AF_INET, and composes tunnel budgets).
/// `0` means no MTU is resolvable — the builder then forwards whole.
#[inline(always)]
fn nat64_v6_egress_mtu(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> usize {
    nat64_v6_egress_mtu_with_dynamic(source_frame, meta, decision, forwarding, None)
}

#[inline(always)]
fn nat64_v6_egress_mtu_with_dynamic(
    source_frame: &[u8],
    meta: ForwardPacketMeta,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> usize {
    let mtu = crate::afxdp::icmp_ptb::post_transform_inner_mtu(
        decision,
        forwarding,
        true,
        meta.addr_family,
        forwarded_egress_mtu(decision, forwarding),
        crate::afxdp::icmp_ptb::post_transform_inner_destination(
            source_frame,
            meta,
            decision,
            true,
            crate::afxdp::icmp_ptb::post_transform_needs_inner_dst(decision, forwarding),
        ),
        dynamic_neighbors,
    );
    if mtu == 0 { 0 } else { mtu.saturating_add(20) }
}

mod cache_hit_gate;
pub(in crate::afxdp) use cache_hit_gate::flow_cache_hit_requires_pending_forward_with_features;
#[cfg(test)]
pub(in crate::afxdp) use cache_hit_gate::{
    flow_cache_hit_requires_pending_forward, flow_cache_hit_requires_pending_forward_with_hints,
};

#[inline(always)]
fn forwarded_tcp_may_need_segmentation(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
) -> bool {
    let meta = meta.into();
    // NAT64 must translate to IPv4 before applying the IPv4 egress MTU; the
    // generic segmenters would preserve the input IPv6 family.
    if meta.protocol != PROTO_TCP
        || decision.nat.nat64
        || decision.resolution.tunnel_endpoint_id != 0
        || forwarding
            .tailscale
            .matches_egress_ifindex_in(forwarding, decision.resolution.egress_ifindex)
        || decision
            .resolution
            .fabric_redirect_peer_uses_native_tunnel()
        || decision.resolution.fabric_redirect_peer_nat64()
    {
        return false;
    }
    // #5159: use the ACTUAL egress MTU, in lockstep with both segmentation
    // builders. The prior `.max(1280)` floored a valid IPv4 MTU of 68-1279 to
    // the IPv6-minimum LINK MTU (1280 is NOT an IPv4 floor; IPv4 min is 68), so
    // this gate never admitted a non-DF TCP datagram whose L3 length fell in
    // (real_mtu, 1280] and it was submitted OVERSIZE to AF_XDP TX. Treat 0 (no
    // egress entry / unknown MTU) as "don't segment" — forward unchanged,
    // matching the builders' now-live `mtu == 0` guard.
    let mpls_overhead = if forwarding.has_mpls {
        crate::afxdp::mpls_stage::mpls_imposition_overhead_for_frame(
            frame, meta, decision, forwarding,
        )
    } else {
        0
    };
    let mtu = forwarded_egress_mtu(decision, forwarding).saturating_sub(mpls_overhead);
    if mtu == 0 {
        return false;
    }
    // Prefer the actual Ethernet header in the frame. Metadata can lag
    // behind VLAN normalization; a VLAN frame with 18 bytes of L2 and a
    // 1500-byte L3 payload is 1518 bytes total, and treating stale
    // `l3_offset=14` as authoritative falsely flags it as needing TCP
    // segmentation. The segmentation builders already re-derive L3 from
    // the frame, so keep this predicate aligned with them.
    let l3 = frame_l3_offset(frame).or_else(|| {
        crate::afxdp::frame::nibble_trusted_stamp(frame, meta.l3_offset, meta.addr_family)
    });
    let Some(l3) = l3 else {
        return false;
    };
    if l3 >= frame.len() {
        return false;
    }
    // #1852 + #5148: NEVER TCP-segment ANY IP fragment — first or
    // non-first. A non-first fragment (#1852) has no TCP header at the
    // post-IP offset (its "L4" bytes are payload). A FIRST fragment (IPv4
    // MF=1 offset=0, or an IPv6 packet carrying a Fragment header) DOES
    // carry a real TCP header, so the pre-#5148 non-first-only gate
    // admitted it into the segmentation builders. Segmentation then cloned
    // the fragment-bearing IP header (Identification / MF / offset) into
    // every output while rewriting seq/checksum — emitting overlapping
    // offset-0 pseudo-fragments that break reassembly at the receiver.
    // `meta.protocol == PROTO_TCP` holds for both classes (the shim reads
    // the protocol from the IP header / v6 fragment next-header). A
    // fragmented datagram must never be transformed into independent TCP
    // segments — segmentation is only for WHOLE (unfragmented) over-MTU TCP
    // datagrams. Route any fragment to the normal forwarding path unchanged
    // (same disposition as the sibling #1852 non-first handling).
    if is_any_fragment(&frame[l3..], meta.addr_family) {
        return false;
    }
    // #5141: admit on the IP-DECLARED datagram length, not the raw backing
    // length. `frame.len() - l3` counts trailing Ethernet slack / appended
    // bytes that the segmentation builders now clamp away via
    // `declared_l3_end`. Admitting on the backing length would flag a
    // within-MTU datagram that merely carries slack as "needs segmentation",
    // and the builder would then clamp and refuse — a wasted admission plus a
    // spurious `tcp_segmentation_miss`. Keep this gate in lockstep with the
    // builders: segment only when the declared datagram itself exceeds the
    // egress MTU. A truncated/unknown-family L3 header fails closed (no seg).
    let Some(l3_end) = declared_l3_end(frame, l3, meta.addr_family) else {
        return false;
    };
    // #15119: never admit a TCP-MD5 (kind 19) or TCP-AO (kind 29)
    // datagram for segmentation. Both builders clone the authentication
    // option onto every output while rewriting seq/lengths/checksums, so
    // every segment fails the receiver's authentication check. Declining
    // here (in lockstep with both builders' own guards) routes the frame
    // to `compute_forwarded_egress_ptb`: DF-set IPv4 / IPv6 emit
    // Frag-Needed/PTB, DF-clear IPv4 forwards whole (#9328).
    if let Some(tcp) = frame
        .get(l3..l3_end)
        .and_then(|payload| {
            packet_rel_l4_offset(payload, meta.addr_family).map(|off| (payload, off))
        })
        .and_then(|(payload, off)| {
            let header_len = ((payload.get(off + 12)? >> 4) as usize) * 4;
            payload.get(off..off + header_len).map(|h| (h, header_len))
        })
    {
        if tcp_header_has_auth_option(tcp.0, tcp.1) {
            return false;
        }
    }
    l3_end.saturating_sub(l3) > mtu
}

#[cfg(test)]
mod tests;
