// Slow-path / exception / build-failure routing for the dispatch
// loop (#1443).
//
// Pure code motion from `dispatch/mod.rs`. Hot-path callers reach
// these helpers only on exception branches (build failure, missing
// egress binding, fabric-redirect fallback), so we tag the
// reinjection family `#[cold] #[inline(never)]` per AGY round-2
// finding D — `#[cold]` alone does not stop LLVM from inlining a
// single-caller helper and bloating the hot i-cache footprint;
// `#[inline(never)]` guarantees the cold body stays out-of-line.
//
// The dispatch `mod.rs` re-exports
// - `handle_forward_build_failure`,
// - `maybe_reinject_slow_path`,
// - `maybe_reinject_slow_path_from_frame`,
// - `extract_l3_packet_with_nat`
// at `pub(in crate::afxdp)`; `extract_l3_packet` and
// `extract_l3_packet_from_frame` keep their pre-split `pub(super)`
// (visible to all of `tx/`) via `pub(in crate::afxdp::tx)`.

use super::*;

#[cold]
#[inline(never)]
pub(in crate::afxdp) fn handle_forward_build_failure(
    binding: &BindingIdentity,
    live: &BindingLiveState,
    slow_path: Option<&Arc<SlowPathReinjector>>,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    dbg: &mut DebugPollCounters,
    _target_ifindex: i32,
    packet_length: u32,
    frame: &[u8],
    meta: impl Into<UserspaceDpMeta>,
    decision: SessionDecision,
    fallback_to_slow_path: bool,
    forwarding: &ForwardingState,
) {
    let meta = meta.into();
    #[cfg(not(any(test, feature = "debug-log")))]
    let _ = dbg;
    dbg_count!(dbg.build_fail += 1);
    // #15941: release-visible mirror of dbg.build_fail (direct atomic —
    // this handler already receives the live state).
    live.forward_build_failures.fetch_add(1, Ordering::Relaxed);
    #[cfg(feature = "debug-log")]
    if dbg.build_fail <= 3 {
        debug_log!(
            "DBG BUILD_FAIL: target_ifindex={} len={} fallback_slow={}",
            _target_ifindex,
            packet_length,
            fallback_to_slow_path,
        );
    }
    record_exception(
        recent_exceptions,
        binding,
        "forward_build_failed",
        packet_length,
        Some(meta),
        None,
        forwarding,
    );
    // #1946: a FabricRedirect frame is a cross-chassis L2 redirect for the
    // peer's pipeline, never a kernel-FIB-routable packet. If the
    // forward-frame build/enqueue failed (binding present but build/TX
    // failed), reinjecting it to the local kernel slow path via the raw
    // `maybe_reinject_slow_path_from_frame` primitive is the same
    // wrong-path / conntrack-poison hazard the no-binding fallback in
    // `tx/dispatch/mod.rs` now avoids. Drop fail-closed and count on the
    // SHARED `fabric_redirect_unsendable_drops` counter (distinct
    // exception reason for path observability). This also keeps the
    // documented invariant true: after #1946 the only intentional
    // unfiltered caller of the raw primitive ON A RESOLVED DISPOSITION is
    // the ForwardCandidate build-failure path below. #11326's shared reinject
    // boundary refuses its non-default table-stamped cases because the TUN
    // loses the original iif/table identity; only MAIN-table candidates reach
    // the kernel fallback. #6664 corrects the scope of that sentence:
    // `poll_stages.rs` also calls the raw primitive unfiltered, but with a
    // SYNTHETIC `LocalDelivery` decision for host-terminated IPsec passthrough,
    // so it never carries a resolved disposition past the predicate.
    if decision.resolution.disposition == ForwardingDisposition::FabricRedirect {
        live.fabric_redirect_unsendable_drops
            .fetch_add(1, Ordering::Relaxed);
        record_exception(
            recent_exceptions,
            binding,
            "fabric_redirect_build_failed",
            packet_length,
            Some(meta),
            None,
            forwarding,
        );
        return;
    }
    if fallback_to_slow_path {
        maybe_reinject_slow_path_from_frame(
            binding,
            live,
            slow_path,
            local_tunnel_deliveries,
            frame,
            meta,
            decision,
            // #9637/#11326: the build-failure fallback carries a FORWARD
            // disposition (possibly firewall-local via a non-owning table)
            // that never passed a host gate, so it selects the delegated
            // outlet. The shared reinject boundary drops explicit-table
            // decisions before TUN; only an unstamped MAIN decision reaches
            // the kernel FIB.
            false,
            recent_exceptions,
            "forward_build_slow_path",
            forwarding,
        );
    }
}

/// #1913/#6664: the ONE place that asks whether a disposition may be handed to
/// the kernel slow path, and the one place a refusal is accounted.
///
/// Returns true to admit. On a refusal it records the per-disposition
/// fail-closed drop, which is why this is a function rather than two calls to
/// `is_slow_path_eligible`: the predicate and the accounting must never
/// disagree about a frame. Both refusal points -- this module's filtered
/// wrapper and the trailing chokepoint in `poll_descriptor` -- route through
/// here, so there is a single site to bind and a single site to get wrong.
///
/// Before #6664 the accounting lived at each caller. That is a divergence that
/// could only ever be a bug, never a policy difference, and it showed up as one
/// immediately: a mutation deleting the `poll_descriptor` copy passed the whole
/// suite because no test exercised that copy's fail-closed accounting at the
/// time (the `txn_run_descriptor*` / `txn_run_descriptor_with_reinjector`
/// harness does drive `poll_binding_process_descriptor` end to end — see
/// #10522, #13769 and #17292). Collapsing the two sites into one ensures the
/// predicate and accounting cannot diverge even across untested paths.
pub(in crate::afxdp) fn slow_path_admit(
    live: &BindingLiveState,
    disposition: ForwardingDisposition,
) -> bool {
    if disposition.is_slow_path_eligible() {
        return true;
    }
    // #6664: NextTableUnsupported left the allow-list, so its refusal is
    // counted here. Without this the signal would vanish with the accept-path
    // counter it used to bump (`slow_path_next_table_packets`), which is
    // exported to Prometheus and would have frozen at zero -- to an operator,
    // indistinguishable from "no such packets ever arrived".
    if disposition == ForwardingDisposition::NextTableUnsupported {
        live.record_next_table_unsupported_drop();
    }
    // #9752: same accounting shape as #6664 above — the refusal must be
    // counted where it happens or the signal vanishes.
    if disposition == ForwardingDisposition::TableUnavailable {
        live.record_table_unavailable_drop();
    }
    false
}

/// #9637/#10391 operator narrowing: which slow-path outlet a reinject takes.
///
/// `Trusted` is the gated LocalDelivery outlet (`xpf-usp0`). `Adjudicated`
/// is policy-permitted xfrm/reinject traffic on queue zero of the shared
/// `xpf-usp1` TUN; the TC classifier converts that queue identity to the
/// fence mark. `Delegated` is queue one of `xpf-usp1` and remains unmarked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum SlowPathOutlet {
    Trusted,
    Adjudicated,
    Delegated,
    /// #19214: dedicated reply-only TUN (`xpf-usp2`) with isolated queue and
    /// lock-free pre-allocation rate limiter; kernel `xpf_hostinbound` and
    /// `xpf_lo0` drop every non-reply packet arriving on this device.
    HostReply,
}

/// The ONLY trusted path is a `LocalDelivery` disposition through the
/// FILTERED chokepoint (`poll_descriptor`, downstream of the session-hit /
/// session-miss / flowless host-inbound gates — every deny `continue`s before
/// reinject). `gate_proof` is the per-packet bit the chokepoint threads from
/// the gate pass arms: Trusted requires a gate-produced proof, so an unproven
/// `LocalDelivery` (no gate passed — unreachable today, but a future ungated
/// arm must fail closed) takes the delegated outlet (destination-judged).
/// All other reinject classes are delegated or explicitly adjudicated at
/// their policy-gated outlet.
pub(in crate::afxdp) fn reinject_host_authorized(
    disposition: ForwardingDisposition,
    gate_proof: bool,
) -> bool {
    matches!(disposition, ForwardingDisposition::LocalDelivery) && gate_proof
}

/// Extract the L3 destination IP directly from `frame` at `meta.l3_offset`
/// (zero-allocation fallback for slow-path boundary checks when shim flow
/// metadata is absent or untested).
pub(in crate::afxdp) fn slow_path_l3_dst_ip(frame: &[u8], meta: UserspaceDpMeta) -> Option<IpAddr> {
    let l3 = meta.l3_offset as usize;
    match meta.addr_family as i32 {
        libc::AF_INET => {
            let bytes = frame.get(l3 + 16..l3 + 20)?;
            Some(IpAddr::V4(Ipv4Addr::new(
                bytes[0], bytes[1], bytes[2], bytes[3],
            )))
        }
        libc::AF_INET6 => {
            let bytes: [u8; 16] = frame.get(l3 + 24..l3 + 40)?.try_into().ok()?;
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

/// A generic TUN cannot retain the original ingress iif. Refuse every
/// non-tunnel MissingNeighbor copy on ordinary link-layer interfaces because
/// the q0 mark can admit it even when the table stamp is zero; native packets
/// remain in the userspace neighbor retry queue, while GRE-decapped packets
/// keep the existing probe/resolver and retransmission recovery.
///
/// #19213 exception: an unstamped MAIN-table (`install_table_domain == 0`)
/// MissingNeighbor whose post-NAT destination resolves directly in the default
/// MAIN table (`inet.0` / `inet6.0`, with NO `next-table` / `leak_rules`
/// handoff and NO non-MAIN routing instance) to an `egress_ifindex` in
/// `forwarding.lladdrless_egress` (an IPsec `xfrmi`, `ARPHRD_NONE`) is
/// admitted to `Adjudicated` q0 because the kernel XFRM stack is its sole
/// egress path. Table-stamped (`install_table_domain != 0`), VRF/non-MAIN, and
/// default-instance `next-table` -> `xfrmi` decisions remain refused, along
/// with stamped NoRoute and build-failure ForwardCandidate fallbacks, because
/// `xpf-usp1` loses the ingress/VRF/FBF selector and would look them up in
/// kernel MAIN.
pub(in crate::afxdp) fn slow_path_route_identity_requires_drop(
    decision: SessionDecision,
    forwarding: &ForwardingState,
    post_nat_dst: Option<IpAddr>,
) -> bool {
    if decision.resolution.tunnel_endpoint_id != 0 {
        return false;
    }
    if decision.install_table_domain != 0 {
        return matches!(
            decision.resolution.disposition,
            ForwardingDisposition::MissingNeighbor
                | ForwardingDisposition::ForwardCandidate
                | ForwardingDisposition::NoRoute
        );
    }
    decision.resolution.disposition == ForwardingDisposition::MissingNeighbor
        && !post_nat_dst.is_some_and(|dst| {
            crate::afxdp::forwarding::direct_main_table_resolves_lladdrless_egress(
                forwarding,
                dst,
                decision.resolution.egress_ifindex,
            )
        })
}

#[cold]
#[inline(never)]
pub(in crate::afxdp) fn maybe_reinject_slow_path(
    binding: &BindingIdentity,
    live: &BindingLiveState,
    slow_path: Option<&Arc<SlowPathReinjector>>,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    area: &MmapArea,
    desc: XdpDesc,
    meta: impl Into<UserspaceDpMeta>,
    decision: SessionDecision,
    // #9637: test-only wrapper (no production callers) — threaded through
    // so tests pin the outlet under test explicitly.
    host_authorized: bool,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    forwarding: &ForwardingState,
) {
    let meta = meta.into();
    // #1913: single source of truth for the slow-path allow-list. A
    // disposition the predicate rejects (PolicyDenied / HAInactive /
    // DiscardRoute / ForwardCandidate / FabricRedirect) must be dropped,
    // never reinjected to the kernel FIB.
    if !slow_path_admit(live, decision.resolution.disposition) {
        return;
    }
    let Some(frame) = area.slice(desc.addr as usize, desc.len as usize) else {
        live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
        record_exception(
            recent_exceptions,
            binding,
            "slow_path_extract_failed",
            desc.len as u32,
            Some(meta),
            None,
            forwarding,
        );
        return;
    };
    maybe_reinject_slow_path_from_frame(
        binding,
        live,
        slow_path,
        local_tunnel_deliveries,
        frame,
        meta,
        decision,
        host_authorized,
        recent_exceptions,
        "slow_path",
        forwarding,
    );
}

/// Disposition-unfiltered slow-path reinjection primitive.
///
/// This helper does NOT apply [`ForwardingDisposition::is_slow_path_eligible`]:
/// callers must apply that allow-list unless they have a documented reason to
/// bypass it. The shared output boundary refuses non-tunnel MissingNeighbor
/// copies on ordinary link-layer interfaces (the q0 mark can admit these
/// without their original iif), VRF/FBF-stamped and `next-table`-resolved
/// `lladdrless_egress` copies (#19213/#11326), plus table-stamped NoRoute and
/// ForwardCandidate fallbacks. Direct MAIN-table `lladdrless_egress` (`xfrmi`)
/// MissingNeighbor copies are admitted on `Adjudicated` q0.
///
/// The filtered entry point is the `maybe_reinject_slow_path` wrapper
/// above (and the gated trailing chokepoint in
/// `poll_descriptor::poll_binding_process_descriptor`, #1913), which both
/// apply the disposition predicate.
/// These callers rely on bypassing the disposition allow-list; do NOT add a
/// disposition filter inside this primitive (it would break them — #1913
/// Path B, rejected).
///
/// The TWO INTENTIONAL unfiltered callers (disposition deliberately
/// outside the allow-list):
///   - `handle_forward_build_failure` (above): reinjects a
///     `ForwardCandidate` frame when the forward descriptor build fails
///     (ForwardCandidate IS a route the kernel FIB may legitimately
///     serve). That helper now drops `FabricRedirect` fail-closed BEFORE
///     reaching this primitive (#1946), so it never raw-reinjects a
///     fabric frame. This is the only unfiltered caller that carries a
///     RESOLVED disposition.
///   - the host-terminated IPsec passthrough in `poll_stages.rs`
///     (#6664): calls this primitive with a SYNTHETIC `LocalDelivery`
///     decision, so it never carries a resolved disposition past the
///     predicate. ESP/AH, ESP-in-UDP and NAT-T keepalives are
///     unconditionally exempt; IKE faces its own host-inbound admit
///     checks (#4323/#6471) before reaching this call.
///
/// #7480: this enumeration is PINNED by
/// `tests/slow_path_admit_single_site_6664.rs`
/// (`raw_reinject_primitive_caller_set_is_pinned_7480`), so a new call
/// site reds rather than silently invalidating this list. It went stale
/// once already: #1946 wrote "ONE", #6664 found the second caller and
/// corrected the SIBLING comment at the build-failure call site while
/// leaving this block — the one a caller actually reads before bypassing
/// the predicate — saying "ONE".
///
/// #1946: the former second unfiltered caller — the `tx/dispatch/mod.rs`
/// FabricRedirect-Owned no-binding fallback — was removed; a
/// FabricRedirect with no fabric XSK binding (or whose build/enqueue
/// failed) is now dropped fail-closed and counted
/// (`fabric_redirect_unsendable_drops`) rather than reinjected to the
/// local kernel FIB (a cross-chassis L2 redirect is never kernel-FIB
/// routable).
#[cold]
#[inline(never)]
pub(in crate::afxdp) fn maybe_reinject_slow_path_from_frame(
    binding: &BindingIdentity,
    live: &BindingLiveState,
    slow_path: Option<&Arc<SlowPathReinjector>>,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    frame: &[u8],
    meta: impl Into<UserspaceDpMeta>,
    decision: SessionDecision,
    // #9637 compatibility wrapper: callers that already have the historical
    // boolean contract map true to the trusted outlet and false to delegated.
    host_authorized: bool,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    reason: &'static str,
    forwarding: &ForwardingState,
) -> bool {
    maybe_reinject_slow_path_from_frame_with_outlet(
        binding,
        live,
        slow_path,
        local_tunnel_deliveries,
        frame,
        meta,
        decision,
        if host_authorized {
            SlowPathOutlet::Trusted
        } else {
            SlowPathOutlet::Delegated
        },
        None,
        recent_exceptions,
        reason,
        forwarding,
    )
}

#[cold]
#[inline(never)]
pub(in crate::afxdp) fn maybe_reinject_slow_path_from_frame_with_outlet(
    binding: &BindingIdentity,
    live: &BindingLiveState,
    slow_path: Option<&Arc<SlowPathReinjector>>,
    local_tunnel_deliveries: &Arc<ArcSwap<BTreeMap<i32, LocalTunnelDelivery>>>,
    frame: &[u8],
    meta: impl Into<UserspaceDpMeta>,
    decision: SessionDecision,
    outlet: SlowPathOutlet,
    nat64_reverse: Option<&crate::nat64::Nat64ReverseInfo>,
    recent_exceptions: &Arc<Mutex<ExceptionEventRing>>,
    reason: &'static str,
    forwarding: &ForwardingState,
) -> bool {
    let meta = meta.into();
    let post_nat_dst = decision
        .nat
        .rewrite_dst
        .or_else(|| slow_path_l3_dst_ip(frame, meta));
    if slow_path_route_identity_requires_drop(decision, forwarding, post_nat_dst) {
        live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
        record_exception(
            recent_exceptions,
            binding,
            "slow_path_ingress_identity_lost",
            frame.len() as u32,
            Some(meta),
            None,
            forwarding,
        );
        return false;
    }
    if outlet == SlowPathOutlet::HostReply {
        // #19214: fast-fail before allocating `Vec<u8>` or touching the global
        // `recent_exceptions` mutex so an external WAN flood targeting an
        // interface-SNAT IP cannot churn heap memory or starve `xpf-usp1`.
        if decision.resolution.tunnel_endpoint_id != 0 {
            live.tunnel_encap_unresolved_drops
                .fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let l3 = meta.l3_offset as usize;
        let Some(l3_slice) = frame.get(l3..).filter(|s| !s.is_empty()) else {
            live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        let Some(slow_path) = slow_path else {
            live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        };
        return match slow_path.try_enqueue_host_reply_slice(l3_slice) {
            Ok(EnqueueOutcome::Accepted) => {
                live.record_slow_path_accept(
                    decision.resolution.disposition,
                    reason,
                    l3_slice.len() as u64,
                );
                true
            }
            Ok(EnqueueOutcome::RateLimited) => {
                live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
                live.slow_path_rate_limited.fetch_add(1, Ordering::Relaxed);
                false
            }
            Ok(EnqueueOutcome::QueueFull) | Ok(EnqueueOutcome::MtuExceeded) | Err(_) => {
                live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
                false
            }
        };
    }
    // #16511 / #19213 / #19467: select the TCP MSS budget for transit
    // slow-path reinjections (opposite family for NAT64; `all-tcp` / `gre-in`
    // for same-family transit such as outbound `xfrmi` `MissingNeighbor`,
    // permitted `NoRoute`, and `ForwardCandidate` build-failure fallbacks).
    // `LocalDelivery` (host-inbound) is NOT transit, so leave its SYNs
    // unclamped.
    let selected_mss = if decision.resolution.disposition == ForwardingDisposition::LocalDelivery {
        0
    } else {
        let mut mss_meta = crate::afxdp::ForwardPacketMeta::from(meta);
        if decision.nat.nat64 {
            mss_meta.addr_family = match mss_meta.addr_family as i32 {
                x if x == libc::AF_INET => libc::AF_INET6 as u8,
                x if x == libc::AF_INET6 => libc::AF_INET as u8,
                other => other as u8,
            };
        }
        crate::afxdp::forwarding::select_tcp_mss(forwarding, &decision, &mss_meta)
    };
    let packet = if decision.nat.nat64 {
        crate::afxdp::frame::build_nat64_l3_packet_for_slow_path_with_mss(
            frame,
            meta,
            &decision,
            nat64_reverse,
            forwarding.nat64.no_v6_frag_header,
            selected_mss,
        )
    } else {
        let mut pkt = extract_l3_packet_with_nat(frame, meta, decision.nat);
        if let Some(ref mut l3) = pkt
            && selected_mss > 0
        {
            let _ = crate::afxdp::frame::clamp_tcp_mss(l3, selected_mss);
        }
        pkt
    };
    let Some(packet) = packet else {
        live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
        let failure_reason = if decision.nat.nat64 {
            "nat64_slow_path_prepare_failed"
        } else {
            "slow_path_prepare_failed"
        };
        record_exception(
            recent_exceptions,
            binding,
            failure_reason,
            frame.len() as u32,
            Some(meta),
            None,
            forwarding,
        );
        return false;
    };
    let packet_len = packet.len() as u64;
    let tunnel_delivery = if decision.resolution.disposition == ForwardingDisposition::LocalDelivery
        && decision.resolution.local_ifindex > 0
    {
        local_tunnel_deliveries
            .load()
            .get(&decision.resolution.local_ifindex)
            .cloned()
    } else {
        None
    };
    if let Some(delivery) = tunnel_delivery {
        let accepted = match delivery.try_send(packet) {
            Ok(()) => {
                live.record_slow_path_accept(decision.resolution.disposition, reason, packet_len);
                true
            }
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
                record_exception(
                    recent_exceptions,
                    binding,
                    "local_tunnel_delivery_queue_full",
                    frame.len() as u32,
                    Some(meta),
                    None,
                    forwarding,
                );
                false
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => {
                live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
                record_exception(
                    recent_exceptions,
                    binding,
                    "local_tunnel_delivery_unavailable",
                    frame.len() as u32,
                    Some(meta),
                    None,
                    forwarding,
                );
                false
            }
        };
        return accepted;
    }
    // #1873 R-C (blanket gate, plan v4): a tunnel-marked inner packet
    // is NEVER enqueued to the kernel slow-path TUN. Reinjection hands
    // the UNENCAPSULATED inner packet to the kernel FIB; whenever the
    // kernel's view diverges from the userspace FIB (tunnel removed,
    // admin-down with the route withdrawn, VRF-table divergence) the
    // kernel default-routes it — a plaintext leak (AGY plan r1/r3,
    // verified). The gate is unconditional: the supposed WG cold-path
    // benefit of reinjection is illusory (wg_control's TUN-read encap
    // hits the same EncapError::NoSession and drops, and the worker
    // already armed the handshake before the build returned None —
    // frame/wg.rs), and GRE outer-neighbor cold start is recovered by
    // the #1769 prober + retransmission. The local_tunnel_deliveries
    // branch above stays open: that is GRE local-origin INBOUND
    // delivery keyed by local_ifindex, never the generic TUN.
    if decision.resolution.tunnel_endpoint_id != 0 {
        live.tunnel_encap_unresolved_drops
            .fetch_add(1, Ordering::Relaxed);
        record_exception(
            recent_exceptions,
            binding,
            "tunnel_encap_unresolved",
            frame.len() as u32,
            Some(meta),
            None,
            forwarding,
        );
        return false;
    }
    let selected_path = slow_path.cloned();
    let Some(slow_path) = selected_path else {
        live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
        record_exception(
            recent_exceptions,
            binding,
            "slow_path_unavailable",
            frame.len() as u32,
            Some(meta),
            None,
            forwarding,
        );
        return false;
    };
    // #9637/#10391 operator narrowing: the outlet is structural. Trusted
    // uses xpf-usp0; adjudicated and delegated share xpf-usp1 but queue zero
    // alone receives the exact fence mark from the TC classifier.
    let enqueue_outcome = match outlet {
        SlowPathOutlet::Trusted => slow_path.enqueue(packet),
        SlowPathOutlet::Adjudicated => slow_path.enqueue_adjudicated(packet),
        SlowPathOutlet::Delegated => slow_path.enqueue_delegated(packet),
        SlowPathOutlet::HostReply => {
            unreachable!("HostReply returns via pre-allocation path above")
        }
    };
    let accepted = match enqueue_outcome {
        Ok(EnqueueOutcome::Accepted) => {
            live.record_slow_path_accept(decision.resolution.disposition, reason, packet_len);
            true
        }
        Ok(EnqueueOutcome::RateLimited) => {
            live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
            live.slow_path_rate_limited.fetch_add(1, Ordering::Relaxed);
            // #6101: `reason` + a `'static` suffix — recorded alloc-free
            // (no per-event `format!`) so a reinject-failure flood cannot
            // allocate a `String` per event. The operator-visible reason is
            // reconstructed as `"{reason}_rate_limited"` on the status thread.
            record_exception_suffixed(
                recent_exceptions,
                binding,
                reason,
                "_rate_limited",
                frame.len() as u32,
                Some(meta),
                None,
            );
            false
        }
        Ok(EnqueueOutcome::QueueFull) => {
            live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
            record_exception_suffixed(
                recent_exceptions,
                binding,
                reason,
                "_queue_full",
                frame.len() as u32,
                Some(meta),
                None,
            );
            false
        }
        // #2471: the slow path is degraded (MTU programming failed); the live
        // TUN is at 1500 and this frame is jumbo. Refused at enqueue with a
        // counted exception rather than being silently dropped by the kernel.
        Ok(EnqueueOutcome::MtuExceeded) => {
            live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
            record_exception_suffixed(
                recent_exceptions,
                binding,
                reason,
                "_slow_path_mtu_exceeded",
                frame.len() as u32,
                Some(meta),
                None,
            );
            false
        }
        Err(err) => {
            live.slow_path_drops.fetch_add(1, Ordering::Relaxed);
            live.set_error(err);
            record_exception_suffixed(
                recent_exceptions,
                binding,
                reason,
                "_enqueue_failed",
                frame.len() as u32,
                Some(meta),
                None,
            );
            false
        }
    };
    accepted
}

#[expect(dead_code, reason = "#17195: dead in every build checked (release and --tests stripped probes in docs/log/17195.md); retained deliberately, so expect fires if a caller appears and the item should then lose this attribute instead of regaining allow(dead_code)")]
pub(in crate::afxdp::tx) fn extract_l3_packet(
    area: &MmapArea,
    desc: XdpDesc,
    meta: UserspaceDpMeta,
) -> Option<Vec<u8>> {
    let frame = area.slice(desc.addr as usize, desc.len as usize)?;
    extract_l3_packet_from_frame(frame, meta)
}

pub(in crate::afxdp::tx) fn extract_l3_packet_from_frame(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
) -> Option<Vec<u8>> {
    let meta = meta.into();
    let l3 = meta.l3_offset as usize;
    if l3 >= frame.len() {
        return None;
    }
    Some(frame[l3..].to_vec())
}

pub(in crate::afxdp) fn extract_l3_packet_with_nat(
    frame: &[u8],
    meta: impl Into<ForwardPacketMeta>,
    nat: NatDecision,
) -> Option<Vec<u8>> {
    let meta = meta.into();
    let mut packet = extract_l3_packet_from_frame(frame, meta)?;
    // #1852: non-first-fragment predicate, computed once and threaded.
    let non_first_fragment = is_non_first_fragment(&packet, meta.addr_family);
    match meta.addr_family as i32 {
        libc::AF_INET => apply_nat_ipv4(&mut packet, meta.protocol, nat, non_first_fragment)?,
        libc::AF_INET6 => {
            // Ext-aware L4 offset via the shared helper (#1838).
            let rel_l4 =
                v6_rel_l4_offset(&packet, meta.l3_offset, meta.l4_offset, meta.addr_family)?;
            apply_nat_ipv6(&mut packet, rel_l4, meta.protocol, nat, non_first_fragment)?
        }
        _ => return None,
    }
    Some(packet)
}
