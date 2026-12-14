// Provenance: extracted at 3b1f56a851 (2026-05-26, #1327
// Step 1) from the inline body of
// poll_binding_process_descriptor (formerly lines 563-894 of
// the flat poll_descriptor.rs). The flow-cache fast path was
// the single largest self-contained `continue`-terminated
// block in the function and the only stage cleanly liftable
// without touching the order-coupled stage-12+ slow path. See
// docs/pr/1327-poll-descriptor-stages/plan.md for the
// architectural verdict on remaining stages. That is a
// split-time record: this file has been edited since.
//
// #6433: the SEED (write) half of the cache contract now lives in the
// `flow_cache_seed.rs` sibling (`stage_flow_cache_seed`) — the #1861
// §5.4 refused-install gate, the #3048/#3918/#5147 pre-resolve
// shard-epoch stamp, and the #3073/#3322 policy-counter stamps review
// against this hit path as one contract.
//
// HOT PATH discipline:
//   - `#[inline(always)]` on `stage_flow_cache_hit`: it has a
//     single call site (in mod.rs), so forcing it inline keeps
//     the extracted body in the caller's codegen unit instead
//     of paying a per-packet call edge on the established-flow
//     fast path. The body has grown well past its split-time
//     size (it spans most of this file today), so treat this
//     as a deliberate single-call-site choice to re-measure
//     with `cargo asm` / perf before changing it — no asm
//     check is recorded against the current body.
//   - Zero new per-packet allocations: every `cached_*` binding
//     is a borrow into the existing flow-cache Cache entry, never
//     a clone. The two heap interactions in the body are the
//     existing `owned_packet_frame.take()` and the
//     `PendingForwardRequest` build — both pre-existing.
//   - All `scratch_recycle.push` and `scratch_forwards.push`
//     sites run inside this helper. On `FlowCacheOutcome::Consumed`
//     the caller MUST `continue` without touching `desc.addr`
//     again.
//
// Recycle-exit map (verbatim translation of the original 3
// `continue` sites in the source):
//   - Drop path (cached descriptor `.drop` or policer `.drop`):
//     `scratch_recycle.push(desc.addr)` then `return Consumed`.
//   - TTL/hop-limit exceeded → local ICMP TE: `scratch_forwards.push(request)`
//     then `return Consumed` (frame returned via pending_fill_frames
//     later; MUST NOT recycle now — matches the original comment
//     at the line-653 site).
//   - Final fall-out: conditional `scratch_recycle.push(desc.addr)`
//     based on helper-local `recycle_now`, then `return Consumed`.

use std::sync::Arc;

use super::filter::{emit_cached_input_filter_log, emit_cached_output_filter_log};
use super::worker::{WorkerFlowCacheState, WorkerScratch, WorkerTxCounters, WorkerTxPipeline};
use super::*;

/// Outcome of the flow-cache fast-path stage.
///
/// The helper owns `desc.addr` disposition on `Consumed` — the
/// caller must `continue` without touching the descriptor.
///
/// On `FallThrough`, the helper performed no terminal side effect
/// (it may have invalidated a stale cache slot, but it did not
/// push to `scratch_recycle` or `scratch_forwards`); the caller
/// continues to the slow-path session resolution code with
/// `owned_packet_frame` and the descriptor untouched.
pub(super) enum FlowCacheOutcome {
    /// Cache hit. Helper performed any necessary
    /// `scratch_recycle.push` / `scratch_forwards.push`. Caller
    /// MUST `continue` without touching `desc.addr` again.
    Consumed,
    /// Cache miss or HA-invalid cached slot. Caller falls through
    /// to slow-path session resolution.
    FallThrough,
}

/// #14945 (3): one binding the inline cache-hit TX may hand a prepared
/// request to. On the cross-binding arm these are the TARGET's fields,
/// so its counters and queue bound are charged, not the ingress's.
pub(super) struct InlineTxTarget<'a> {
    pub(super) tx_pipeline: &'a mut WorkerTxPipeline,
    pub(super) tx_counters: &'a mut WorkerTxCounters,
}

/// #14945 (3): the split bindings of this worker, handed to
/// `stage_flow_cache_hit` so a cache hit whose egress binding differs
/// from the ingress binding can still take the inline in-place rewrite
/// when both bindings share one UMEM allocation.
///
/// `ingress` is the binding currently being polled; `left`/`right` are
/// its siblings in the worker's slice (the `poll_binding` split). Only
/// `WorkerUmem::allocation_ptr` equality admits the cross-binding arm:
/// the prepared request carries an offset into the INGRESS UMEM, so it
/// is meaningful on the target only when that is the same allocation
/// (cf. `can_rewrite_in_place` in tx/dispatch/mod.rs, #8916).
pub(super) struct InlineTxBindings<'a> {
    pub(super) ingress: InlineTxTarget<'a>,
    pub(super) left: &'a mut [BindingWorker],
    pub(super) right: &'a mut [BindingWorker],
}

/// #19222: stack-only borrowed identity of the ingress binding passed to
/// `InlineTxBindings::bound_target` so evicted cross-slot fill recycles route
/// through the canonical `apply_shared_recycles_split` resolver with zero
/// allocations and zero locks.
struct IngressRecycleContext<'a> {
    index: usize,
    slot: u32,
    umem: &'a WorkerUmem,
    live: &'a BindingLiveState,
}

impl InlineTxBindings<'_> {
    fn get_mut(&mut self, target_bi: usize, binding_index: usize) -> Option<InlineTxTarget<'_>> {
        if target_bi == binding_index {
            return Some(InlineTxTarget {
                tx_pipeline: &mut *self.ingress.tx_pipeline,
                tx_counters: &mut *self.ingress.tx_counters,
            });
        }
        let target = if target_bi < binding_index {
            self.left.get_mut(target_bi)?
        } else {
            self.right.get_mut(target_bi - binding_index - 1)?
        };
        Some(InlineTxTarget {
            tx_pipeline: &mut target.tx_pipeline,
            tx_counters: &mut target.tx_counters,
        })
    }

    /// Bound the TARGET binding's prepared queue after a cross-binding
    /// push, exactly as the dispatcher does (`bound_pending_tx_prepared`
    /// needs the whole binding for overflow recycling/telemetry), and
    /// immediately route any evicted cross-slot fill recycles back to
    /// their owning binding via `apply_shared_recycles_split` (#19222).
    ///
    /// On the non-overflow hot path (`len <= max_pending_tx`),
    /// `shared_recycles` stays empty and `apply_shared_recycles_split` is
    /// skipped completely (zero allocations, zero scans).
    fn bound_target(
        &mut self,
        target_bi: usize,
        ingress: IngressRecycleContext<'_>,
        binding_lookup: &WorkerBindingLookup,
        shared_recycles: &mut Vec<(u32, u64)>,
    ) {
        if target_bi == ingress.index {
            return;
        }
        let target = if target_bi < ingress.index {
            self.left.get_mut(target_bi)
        } else {
            self.right.get_mut(target_bi - ingress.index - 1)
        };
        if let Some(target) = target {
            bound_pending_tx_prepared(target, shared_recycles);
        }
        if !shared_recycles.is_empty() {
            apply_shared_recycles_split(
                self.left,
                SplitRecycleCurrent {
                    index: ingress.index,
                    slot: ingress.slot,
                    umem: ingress.umem,
                    pending_fill_frames: &mut self.ingress.tx_pipeline.pending_fill_frames,
                    live: ingress.live,
                },
                self.right,
                binding_lookup,
                shared_recycles,
            );
        }
    }
}

/// Phase 4: optional caller-precomputed ingress hints threaded from
/// `poll_binding_process_descriptor` into `stage_flow_cache_hit` so the
/// established-flow fast path avoids redundant `resolve_ingress_logical_ifindex`
/// and `ingress_routing_domain` map probes while direct test callers pass
/// `Default::default()` and preserve their exact resolution behavior.
#[derive(Default)]
pub(super) struct FlowCacheHitHints<'a> {
    pub(super) logical_ingress_ifindex: Option<i32>,
    pub(super) qinq_logical_override: Option<i32>,
    pub(super) stamped_routing_domain: Option<u32>,
    pub(super) batch_ha: Option<&'a super::BatchHaTable<'a>>,
    pub(super) policy_hit_coalescer: Option<&'a mut crate::policy::PolicyHitCoalescer>,
    pub(super) zone_traffic_coalescer:
        Option<&'a mut crate::afxdp::zone_counters::BatchZoneTrafficCoalescer>,
    pub(super) parsed_l3_info: crate::afxdp::frame::ParsedPacketL3Info,
    pub(super) trace_outcome: Option<&'a mut super::observability::FlowCacheTraceOutcome>,
    pub(super) profile_acc: Option<&'a mut crate::afxdp::stage_profile::BatchStageAccumulator>,
}

impl<'a> FlowCacheHitHints<'a> {
    #[inline]
    fn start_stage(&self) -> u64 {
        self.profile_acc.as_deref().map_or(0, |p| p.start_span())
    }
    #[inline]
    fn end_stage(
        &mut self,
        stage: crate::afxdp::stage_profile::ProfileStage,
        start_tick: u64,
        packets: u64,
    ) {
        if let Some(p) = self.profile_acc.as_deref_mut() {
            p.end_span(stage, start_tick, packets);
        }
    }
    #[inline]
    fn set_trace_outcome(&mut self, outcome: super::observability::FlowCacheTraceOutcome) {
        if let Some(slot) = self.trace_outcome.as_deref_mut() {
            *slot = outcome;
        }
    }
    #[inline]
    fn record_policy_hit(
        &mut self,
        counter: &std::sync::Arc<crate::policy::PolicyRuleCounter>,
        packet_bytes: u64,
    ) {
        if let Some(coalescer) = self.policy_hit_coalescer.as_deref_mut() {
            coalescer.record(counter, packet_bytes);
        } else {
            crate::policy::record_policy_hit_counter(counter, packet_bytes);
        }
    }

    #[inline]
    fn record_zone_traffic(
        &mut self,
        slot_map: &crate::afxdp::zone_slot_counters::ZoneSlotMap,
        ingress_zone_id: u32,
        egress_zone_id: u32,
        packet_bytes: u64,
    ) {
        if let Some(coalescer) = self.zone_traffic_coalescer.as_deref_mut() {
            coalescer.record(slot_map, ingress_zone_id, egress_zone_id, packet_bytes);
        } else {
            crate::afxdp::zone_counters::record_zone_traffic(
                slot_map,
                ingress_zone_id,
                egress_zone_id,
                packet_bytes,
            );
        }
    }
}

#[inline(always)]
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(super) fn stage_flow_cache_hit(
    flow_state: &mut WorkerFlowCacheState,
    tx: &mut InlineTxBindings<'_>,
    scratch: &mut WorkerScratch,
    mirror_sample_counter: &mut u64,
    live: &Arc<BindingLiveState>,
    binding_slot: u32,
    binding_index: usize,
    ingress_umem: &WorkerUmem,
    desc: XdpDesc,
    area: &UmemAreaHandle,
    raw_frame: &[u8],
    owned_packet_frame: &mut Option<Vec<u8>>,
    meta: UserspaceDpMeta,
    flow: &SessionFlow,
    packet_fabric_ingress: bool,
    // #10670: validated peer-zone stamp for stamped fabric; absent otherwise.
    fabric_arrival_zone: Option<u32>,
    // #10314: this is the actual parent-or-overlay arrival identity. It is
    // separate from the validated stamp/overlay flag above because an
    // unstamped parent frame must not serve a cached FabricRedirect.
    fabric_link_ingress: bool,
    // #10691: pre-classified on the raw native Ethernet frame; false for
    // injected or decapsulated packets so outer pkt_type never leaks inward.
    l2_group_unicast_ip: bool,
    validation: ValidationState,
    sessions: &mut SessionTable,
    conntrack_v4_fd: libc::c_int,
    conntrack_v6_fd: libc::c_int,
    now_ns: u64,
    now_secs: u64,
    worker_ctx: &WorkerContext,
    last_learned_neighbor: &mut LearnedNeighborDedup,
    telemetry: &mut TelemetryContext,
    mut hints: FlowCacheHitHints<'_>,
) -> FlowCacheOutcome {
    // Re-derive packet_frame locally (matches L477 of the caller's
    // pre-flow-cache code). The shared borrow lives only inside
    // this helper; NLL releases it before the take() at the
    // fallback-forward branch.
    let packet_frame: &[u8] = owned_packet_frame.as_deref().unwrap_or(raw_frame);
    // The helper may move an owned decapsulated frame into a queued request.
    // Only native live frames are eligible for source-neighbor learning.
    let learn_from_live_frame = owned_packet_frame.is_none();
    let live_source_mac: Option<[u8; 6]> = if learn_from_live_frame {
        packet_frame
            .get(6..12)
            .and_then(|bytes| bytes.try_into().ok())
    } else {
        None
    };
    let sess_t0 = hints.start_stage();
    // #10670: the cache key omits the validated fabric arrival zone. Check
    // the live session before lookup_counted can account a foreign packet as
    // a cache hit or touch the owner's entry. Preserve same-zone hits; foreign
    // stamps fall through to the session authority judgment without evicting.
    let fabric_session_live = if let Some(arrival_zone) = fabric_arrival_zone {
        match sessions.live_ingress_zone_matches_at(&flow.forward_key, now_ns, arrival_zone) {
            Some(true) => true,
            Some(false) => {
                flow_state.flow_cache.misses += 1;
                return FlowCacheOutcome::FallThrough;
            }
            None => false,
        }
    } else {
        false
    };

    let lookup = match hints.logical_ingress_ifindex {
        Some(logical) => FlowCacheLookup::for_packet_with_logical(meta, logical, validation),
        None => FlowCacheLookup::for_packet(meta, validation, worker_ctx.forwarding),
    };
    let logical_ingress_ifindex = lookup.logical_ingress_ifindex;
    if let Some(cached) = flow_state
        .flow_cache
        .lookup_counted_with_scheduler_expiry_and_ha(
            &flow.forward_key,
            // #5139: resolve the LOGICAL (VLAN-selecting) ingress ifindex into the
            // lookup identity so co-parented VLANs don't alias — `worker_ctx.
            // forwarding` carries the (physical, vlan) → logical map.
            lookup,
            now_secs,
            &worker_ctx.rg_epochs,
            meta.pkt_len,
            &worker_ctx.forwarding.policy,
            worker_ctx
                .forwarding
                .policy
                .scheduler_rules_expired_at(now_ns),
            // #14943: validate/re-stamp the entry against the CURRENT runtime
            // lease from this batch's live HA snapshot, not the insert stamp.
            worker_ctx.ha_state,
            hints.batch_ha,
            worker_ctx.forwarding,
        )
    {
        // #3048/#5147: an ARP/NDP MAC replacement or neighbor deletion may
        // invalidate this descriptor's next-hop mapping (gateway VRRP
        // failover, NIC swap, or DELNEIGH). The neighbor map advances only
        // the changed neighbor's shard — same-MAC refreshes and absent-key
        // removals do not bump — so this comparison avoids steady-state
        // re-misses, and unrelated-shard changes do not evict this flow. The
        // check reads only this flow's own shard slot: a single indexed
        // relaxed atomic load + compare. A mismatch means the cached dst_mac
        // or neighbor liveness may be stale;
        let neighbor_mac_stale = cached.neighbor_mac_epoch_stale(worker_ctx.dynamic_neighbors);
        // #16217 (fold B6): on EVERY hit a marked (adopted) entry's
        // ownership is re-derived via `revalidate_fabric_established_fresh`
        // — judged against the AUTHORITATIVE fresh RG set
        // (`forwarding_active_rgs`, loaded from the coordinator ArcSwap
        // for THIS packet), the same ownership evidence the adoption
        // gate proves. The result DRIVES the `EnforceChanged`
        // suppression below (a lapsed mark suppresses nothing). Pre-fold
        // the fresh revalidation was computed against the lagging
        // `ha_state` snapshot and then DISCARDED (`let _ =
        // adopted_mark_revalidated;`), so the raw mark alone suppressed
        // the demotion even after failback. The mark NEVER suppresses
        // `ForwardCandidateEgressDeparted` (checked BEFORE enforce in the
        // validator), so a departed egress supersedes despite a live mark
        // and re-resolves toward FabricRedirect. Unmarked entries compute
        // `false` and are bit-identical.
        // #18533: judged on the entry the lookup returned. It was a
        // separate side-effect-free `peek_entry` BEFORE the lookup — a
        // second flow-cache set hash and way scan on every hit — but the
        // lookup matches the same identity (key, binding-substituted
        // ingress, logical ingress) and writes neither input
        // (`fabric_established`, `decision.resolution`), so the verdict
        // is the same.
        let adopted_mark_revalidated =
            crate::afxdp::forwarding::revalidate_fabric_established_fresh(
                worker_ctx.forwarding,
                worker_ctx.forwarding_active_rgs,
                cached.fabric_established,
                cached.decision.resolution,
            );
        // #16220: sub-attribute the decision revalidation so the live
        // readout names the exact rejecting check.
        // #16217: an entry seeded by the fabric-adoption resolve carries
        // `fabric_established` — the adoption gate already proved this exact
        // tuple Established with this node as RG owner. The `EnforceChanged`
        // arm must not evict it: the receiving worker's HA snapshot may still
        // read the egress RG inactive (the stale-snapshot shape the adoption
        // resolve itself bypasses), and evicting only re-runs that demotion
        // on the session-hit path. Only `EnforceChanged` is suppressed; the
        // neighbor-MAC, generation, lease, and remaining decision arms still
        // revalidate the entry every hit. Non-adopted entries are untouched.
        //
        // #16217: the suppression reads the REVALIDATED mark
        // (peeked above) and covers ONLY the adoption-window
        // `EnforceChanged` demotion while this node still owns the
        // egress RG. Once the egress RG has departed in the live
        // snapshot (`forward_candidate_egress_departed`, checked
        // BEFORE enforce in the validator), ordinary revalidation
        // owns the entry: it supersedes and re-resolves toward
        // FabricRedirect -- failback converts again.
        let mut cached_egress_mtu: Option<usize> = None;
        let invalid_reason = if neighbor_mac_stale
            || (fabric_link_ingress
                && cached.decision.resolution.disposition == ForwardingDisposition::FabricRedirect)
        {
            None
        } else {
            // #18534 + Phase 4: egress owner RG, egress MTU, and destination
            // connected-owner RG are memoized per published forwarding snapshot
            // on the cached entry; live HA activeness is checked per packet.
            let (egress_rg, egress_mtu) = cached.egress_owner_rg_and_mtu(worker_ctx.forwarding);
            cached_egress_mtu = Some(egress_mtu);
            let target_ip = resolution_target_for_session(flow, cached.decision);
            let install_table =
                install_table_name_for_session(worker_ctx.forwarding, cached.decision, target_ip);
            let reason = crate::afxdp::forwarding::cached_flow_decision_invalid_reason_for_cached_flow_with_egress_rg_and_ha(
                worker_ctx.forwarding,
                worker_ctx.ha_state,
                hints.batch_ha,
                worker_ctx.dynamic_neighbors,
                now_secs,
                cached.stamp.owner_rg_id,
                packet_fabric_ingress,
                fabric_link_ingress,
                Some(&flow.forward_key),
                target_ip,
                install_table,
                cached.decision.resolution,
                Some(egress_rg),
                || cached.destination_owner_rg(worker_ctx.forwarding, target_ip, install_table),
            );
            // #16217 (fold B6): the mark suppresses ONLY the
            // `EnforceChanged` demotion, and ONLY while the FRESH
            // revalidation (peeked above, judged against
            // `forwarding_active_rgs`) still proves this node owns
            // the egress RG. Departure is checked BEFORE enforce in
            // the validator, so a departed egress returns
            // `ForwardCandidateEgressDeparted` here and is never
            // matched — a marked entry with a departed egress evicts
            // despite its mark and re-resolves toward FabricRedirect.
            // Pre-fold the revalidation result was discarded here
            // (`let _ = adopted_mark_revalidated;`) and the raw mark
            // alone suppressed the demotion.
            if adopted_mark_revalidated
                && matches!(
                    reason,
                    Some(crate::afxdp::forwarding::CachedDecisionInvalid::EnforceChanged)
                )
            {
                None
            } else {
                reason
            }
        };
        // #19171 (raw-lookup census U1): a cached WireGuard transit decision is
        // judged on its SELECTED peer's outer egress, which the decision
        // revalidation above cannot see (the session-level gate keys on the
        // default gateway). An inactive peer RG evicts the entry like any
        // HA enforcement change; the slow path then carries the packet to the
        // owner over the fabric (or refuses a fabric-link arrival).
        let invalid_reason = invalid_reason.or_else(|| {
            crate::afxdp::frame::wg_transit_selected_peer_inactive_rg(
                &cached.decision,
                worker_ctx.forwarding,
                worker_ctx.ha_state,
                now_secs,
                packet_frame,
                meta.addr_family,
                meta.l3_offset,
                cached.metadata.nat64_reverse.as_ref(),
            )
            .map(|_| crate::afxdp::forwarding::CachedDecisionInvalid::EnforceChanged)
        });
        // #16222 DISC (scratch observability, debug-log builds only):
        // per-tuple dump for starved-tuple diagnosis — seeded decision
        // kind, stamp owner RG, stored resolution, cache outcome per
        // packet. Tuple-gated on the live split-RG shape
        // (10.0.61.102 -> 172.16.80.200:5211) so the log stays bounded
        // to the starved streams; compiled out in non-debug builds.
        #[cfg(feature = "debug-log")]
        {
            let k = &flow.forward_key;
            let is_starved_tuple = k.src_ip
                == std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 61, 102))
                && k.dst_ip == std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 16, 80, 200))
                && k.dst_port == 5211;
            if is_starved_tuple {
                debug_log!(
                    "DISC16222 tuple={}:{}->{}:{} proto={} ingress_if={} packet_fabric_ingress={} fabric_link_ingress={} seeded_kind={:?} stamp_owner_rg={} stored_resolution={:?} egress_if={} local_owner_rg={} invalid_reason={:?} outcome={}",
                    k.src_ip,
                    k.src_port,
                    k.dst_ip,
                    k.dst_port,
                    k.protocol,
                    meta.ingress_ifindex,
                    packet_fabric_ingress,
                    fabric_link_ingress,
                    cached.decision.resolution.disposition,
                    cached.stamp.owner_rg_id,
                    cached.decision.resolution.disposition,
                    cached.decision.resolution.egress_ifindex,
                    crate::afxdp::forwarding::owner_rg_for_resolution(
                        worker_ctx.forwarding,
                        cached.decision.resolution
                    ),
                    invalid_reason,
                    if neighbor_mac_stale
                        || (fabric_link_ingress
                            && cached.decision.resolution.disposition
                                == ForwardingDisposition::FabricRedirect)
                        || invalid_reason.is_some()
                    {
                        "evict"
                    } else {
                        "serve"
                    },
                );
            }
        }
        // evict and re-resolve on the slow path.
        if neighbor_mac_stale
            || (fabric_link_ingress
                && cached.decision.resolution.disposition == ForwardingDisposition::FabricRedirect)
            || invalid_reason.is_some()
        {
            // #16220: attribute the arm — neighbor-MAC staleness vs the
            // HA/fabric decision revalidation sub-check.
            let arm = if neighbor_mac_stale {
                crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitNeighborMac
            } else if fabric_link_ingress
                && cached.decision.resolution.disposition == ForwardingDisposition::FabricRedirect
            {
                crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitFabricRedirectOnFabricIngress
            } else {
                match invalid_reason {
                    Some(crate::afxdp::forwarding::CachedDecisionInvalid::EnforceChanged) => {
                        crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitEnforceChanged
                    }
                    Some(crate::afxdp::forwarding::CachedDecisionInvalid::OwnerActiveRedirect) => {
                        crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitOwnerActiveRedirect
                    }
                    Some(
                        crate::afxdp::forwarding::CachedDecisionInvalid::FabricRedirectDestinationNowLocal,
                    ) => crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitFabricRedirectDestinationNowLocal,
                    Some(crate::afxdp::forwarding::CachedDecisionInvalid::FabricLocalWins) => {
                        crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitFabricLocalWins
                    }
                    Some(
                        crate::afxdp::forwarding::CachedDecisionInvalid::FabricLocalWinsSameOwner,
                    ) => crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitFabricLocalWinsSameOwner,
                    Some(crate::afxdp::forwarding::CachedDecisionInvalid::FabricIngressLocalWins) => {
                        crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitFabricIngressLocalWins
                    }
                    Some(
                        crate::afxdp::forwarding::CachedDecisionInvalid::FabricIngressDiscardNowLocal,
                    ) => crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitFabricIngressDiscardNowLocal,
                    Some(
                        crate::afxdp::forwarding::CachedDecisionInvalid::ForwardCandidateEgressDeparted,
                    ) => crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitForwardCandidateEgressDeparted,
                    None => crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitDecisionInvalid,
                }
            };
            flow_state
                .flow_cache
                .invalidate_slot(&flow.forward_key, meta.ingress_ifindex as i32);
            // #5190 (A1-b1-F6): `lookup_counted` above already counted this
            // candidate as a served HIT — it commits the tally before it can
            // hand out the borrow the validation below needs. The packet is
            // NOT served from the cache; it falls through to full slow-path
            // resolution. Move it to the miss/eviction tallies so the
            // published `flow_cache_hits` counts packets the cache actually
            // served, and a neighbor-MAC / HA churn event shows up as the
            // hit-rate drop it is instead of hiding inside the hit count.
            flow_state.flow_cache.reclassify_hit_as_miss_arm(arm);
            // Fall through to slow path for full HA resolution / re-resolve
            // the current neighbor MAC (#3048) / fabric redirect.
            return FlowCacheOutcome::FallThrough;
        }
        let cached_decision = cached.decision;
        let cached_descriptor = &cached.descriptor;
        let cached_metadata = &cached.metadata;
        if matches!(
            cached_decision.resolution.disposition,
            ForwardingDisposition::PolicyDenied | ForwardingDisposition::DiscardRoute
        ) {
            let deny_info = cached.policy_deny;
            let outcome = handle_cached_terminal_deny(
                tx,
                scratch,
                desc,
                packet_frame,
                &meta,
                flow,
                cached_decision,
                deny_info,
                cached_descriptor,
                cached_metadata,
                sessions,
                now_ns,
                worker_ctx,
                telemetry,
                &mut hints,
            );
            if matches!(outcome, FlowCacheOutcome::FallThrough) {
                flow_state
                    .flow_cache
                    .invalidate_slot(&flow.forward_key, meta.ingress_ifindex as i32);
                flow_state.flow_cache.reclassify_hit_as_miss_arm(
                    crate::afxdp::flow_cache::FlowCacheEvictionArm::PostHitDenySuperseded,
                );
            } else {
                hints.end_stage(
                    crate::afxdp::stage_profile::ProfileStage::SessionLookup,
                    sess_t0,
                    1,
                );
            }
            return outcome;
        }
        // #11413 + #18533 round 2 + Phase 4: both address-class gates judge in
        // one routing domain. Production poll loop passes the already-stamped
        // routing domain (skipping duplicate `ingress_routing_domain` when
        // domain == 0); direct test callers fall back to `transit_class_routing_domain`.
        // Once both martian gates pass for `(publish_epoch, transit_domain)`,
        // memoize that pure-function verdict on the cached entry.
        let transit_domain = match hints.stamped_routing_domain {
            Some(domain) => {
                transit_source_class_disposition(cached_decision.resolution.disposition)
                    .then_some(domain)
            }
            None => transit_class_routing_domain(
                worker_ctx.forwarding,
                cached_decision.resolution.disposition,
                flow.forward_key.routing_domain,
                ForwardPacketMeta::from(meta),
                fabric_arrival_zone,
            ),
        };
        let transit_class_memo_hit = transit_domain
            .is_some_and(|domain| cached.transit_class_ok_for(worker_ctx.forwarding, domain));
        if !transit_class_memo_hit
            && transit_destination_class_drop_in(
                worker_ctx.forwarding,
                flow.dst_ip,
                cached_decision.nat.rewrite_dst,
                transit_domain,
            )
        {
            hints.end_stage(
                crate::afxdp::stage_profile::ProfileStage::SessionLookup,
                sess_t0,
                1,
            );
            hints.set_trace_outcome(super::observability::FlowCacheTraceOutcome::MartianDrop);
            scratch.scratch_recycle.push(desc.addr);
            telemetry.counters.record_martian_drop();
            return FlowCacheOutcome::Consumed;
        }
        // #10683: cached transit decisions still require the immutable
        // bind-less selector fence; an SA-up transition never authorizes
        // bypassing policy-based XFRM through AF_XDP.
        if !worker_ctx
            .forwarding
            .bindless_ipsec_selector_fence
            .is_empty()
            && matches!(
                cached_decision.resolution.disposition,
                ForwardingDisposition::ForwardCandidate | ForwardingDisposition::FabricRedirect
            )
            && ForwardPacketMeta::from(meta)
                .l3_addrs_unfiltered()
                .is_some_and(|(source, destination)| {
                    worker_ctx
                        .forwarding
                        .bindless_ipsec_selector_fence
                        .matches_with_nat(source, destination, cached_decision.nat)
                })
        {
            hints.end_stage(
                crate::afxdp::stage_profile::ProfileStage::SessionLookup,
                sess_t0,
                1,
            );
            hints.set_trace_outcome(super::observability::FlowCacheTraceOutcome::IpsecFenceDrop);
            scratch.scratch_recycle.push(desc.addr);
            dbg_count!(telemetry.dbg.policy_deny += 1);
            telemetry.counters.record_transit_ipsec_fence_drop();
            return FlowCacheOutcome::Consumed;
        }

        // #10689: a Consumed flow-cache hit bypasses every poll-loop
        // slow-path source-class gate, so enforce the same transit invariant
        // here before liveness, TTL, filters, accounting or TX side effects.
        if !transit_class_memo_hit {
            if transit_source_class_drop_in(worker_ctx.forwarding, flow.src_ip, transit_domain) {
                hints.end_stage(
                    crate::afxdp::stage_profile::ProfileStage::SessionLookup,
                    sess_t0,
                    1,
                );
                hints.set_trace_outcome(super::observability::FlowCacheTraceOutcome::MartianDrop);
                scratch.scratch_recycle.push(desc.addr);
                telemetry.counters.record_transit_source_martian_drop();
                return FlowCacheOutcome::Consumed;
            }
            if let Some(domain) = transit_domain {
                cached.record_transit_class_ok(worker_ctx.forwarding, domain);
            }
        }
        // #10691: a Consumed flow-cache hit bypasses every poll-loop
        // slow-path pkt_type gate, so enforce the same transit invariant
        // here before liveness, TTL, filters, accounting or TX side effects.
        if matches!(
            cached_decision.resolution.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::FabricRedirect
        ) && l2_group_unicast_ip
        {
            hints.end_stage(
                crate::afxdp::stage_profile::ProfileStage::SessionLookup,
                sess_t0,
                1,
            );
            hints.set_trace_outcome(super::observability::FlowCacheTraceOutcome::MartianDrop);
            scratch.scratch_recycle.push(desc.addr);
            telemetry.counters.record_transit_l2_group_drop();
            return FlowCacheOutcome::Consumed;
        }
        // #9991/#10670/#14945: a cached descriptor requires a live backing
        // session. The stamped-fabric preflight above checked liveness and
        // zone together; the fused probe below re-checks the idle deadline
        // under its single borrow (a live entry at the same `now_ns`
        // cannot fail it) while performing the throttled keepalive
        // (#14939 handshake completion, #14935/#10885 closing gates) and
        // the packet accounting. The TTL check stays between the probe
        // and the filter/policer/log replay, so a TTL-expired packet is
        // still never refreshed, completed, or charged — a would-expire
        // packet takes the liveness-only probe instead, matching the slow
        // path, which also drops before accounting.
        let ttl_would_expire =
            matches!(
                cached_decision.resolution.disposition,
                ForwardingDisposition::ForwardCandidate | ForwardingDisposition::FabricRedirect
            ) && matches!(packet_ttl_would_expire(packet_frame, meta), Some(true));
        // #16479 (b): strict-syn-check must never serve a data-bearing
        // segment from the flow cache while the backing session's
        // handshake is incomplete. A SYN-ACK seeds the cache
        // (is_ack_only ignores payload-carrying PSH), so without this
        // fence the completing ACK+data would take the fast path and
        // bypass the poll-loop pre-handshake drop. Fall through BEFORE
        // the fused probe below (which would complete the handshake
        // and account the segment): the slow path's strict gate drops
        // it, and a payload-free completing segment re-seeds/completes
        // normally. Gated on the knob, so non-strict fast paths pay
        // one bool check. Not a served hit, so move the tally to miss.
        let strict_payload_len = if worker_ctx.forwarding.tcp_strict_syn_check
            && meta.protocol == crate::ip_proto::PROTO_TCP
        {
            super::tcp_payload_len(packet_frame, meta)
        } else {
            0
        };
        if strict_payload_len > 0
            && sessions
                .strict_pre_handshake_state(&flow.forward_key, now_ns)
                .is_some_and(|(established, handshake_pending, syn_ack_first, closing)| {
                    super::session_admission::strict_syn_check_drops_pre_handshake_data(
                        true,
                        meta.tcp_flags,
                        strict_payload_len,
                        established,
                        handshake_pending,
                        syn_ack_first,
                        closing,
                    )
                })
        {
            flow_state.flow_cache.reclassify_hit_as_miss();
            return FlowCacheOutcome::FallThrough;
        }
        // #18656: the probe's verdict names which refusal fired, so a dead
        // backing session is counted under its own eviction arm below.
        // The TTL liveness-only probe does not attribute, and it does not
        // check the backing incarnation (#19173): a would-expire packet is
        // answered with a locally built Time Exceeded, never forwarded on
        // the cached decision, and the next forwarded packet takes the
        // fused probe below. When the probe
        // served a post-NAT forward tuple through the forward-wire scope it
        // names the canonical key it recorded its undo/deferred work under;
        // the admit/rollback/transition calls below must use that key.
        let mut probe_wire_canonical: Option<crate::session::SessionKey> = None;
        let probe_verdict = if ttl_would_expire {
            if fabric_session_live || sessions.session_is_live_at(&flow.forward_key, now_ns) {
                crate::session::ProbeHitVerdict::Live
            } else {
                crate::session::ProbeHitVerdict::NoRecord
            }
        } else {
            // HA completion is published only after output-filter/policer
            // admission below; probe state update is deferred until then.
            // #16042/#17268: re-derive the packet ACK via L2/L3/L4 frame parse
            // only if a handshake candidate or progress arm needs it;
            // #19211: read (seq, ack, window) in O(1) at stamped `meta.l4_offset`
            // (already L1-d resident) so established cache hits keep closing
            // sequence state current with zero frame walk and zero extra key hash.
            let tcp_seq =
                crate::afxdp::frame::extract_tcp_seq_ack_window_from_meta(packet_frame, meta).map(
                    |(seq, ack, window)| crate::session::TcpHitSeq {
                        seq,
                        ack,
                        window,
                        max_window: worker_ctx.forwarding.tcp_maximum_window,
                    },
                );
            sessions.probe_hit_deferring_state_update_with_seq_verdict_lazy_with_hints(
                &flow.forward_key,
                // #19173: the incarnation this entry was seeded from. A
                // same-key replacement since the seed is refused as
                // `Replaced` and evicted below like a dead row.
                cached.backing_install_epoch,
                now_ns,
                meta.pkt_len as u64,
                meta.tcp_flags,
                super::tcp_payload_len_with_l3_info(packet_frame, meta, hints.parsed_l3_info),
                meta.dscp,
                || {
                    crate::afxdp::frame::extract_tcp_seq_ack_window(packet_frame)
                        .map(|(_, ack, _)| ack)
                },
                cached_descriptor.tx_selection.drop
                    || !cached_descriptor
                        .tx_selection
                        .three_color_policers
                        .is_empty(),
                tcp_seq,
                &mut probe_wire_canonical,
                (&cached.backing_handle_hint, &cached.backing_fwd_handle_hint),
            )
        };
        let probe_session_key = probe_wire_canonical.as_ref().unwrap_or(&flow.forward_key);
        if !probe_verdict.is_live() {
            // #19173 fold: the refusal is cold; its attribution and the
            // replaced-row count live out of line so the established hit
            // carries only the call.
            evict_refused_cache_hit(
                flow_state,
                &flow.forward_key,
                meta.ingress_ifindex as i32,
                ttl_would_expire,
                probe_verdict,
            );
            return FlowCacheOutcome::FallThrough;
        }
        hints.end_stage(
            crate::afxdp::stage_profile::ProfileStage::SessionLookup,
            sess_t0,
            1,
        );
        // #3779: TTL/hop-limit check BEFORE any egress side effect. The slow
        // paths (session-hit `poll_descriptor/mod.rs`, session-miss) test TTL
        // before egress accounting, but the cache-hit path used to run the
        // output `then count` replay, the policy hit counter, the three-color
        // policers, the filter logs, AND the terminal drop FIRST — so a TTL=1
        // packet on a red-policer or terminal-output-drop cached flow was
        // dropped/charged without ever emitting ICMP Time Exceeded, and every
        // would-expire packet charged counters/logs/telemetry for traffic that
        // never egressed. Hoist it: for a forward disposition a would-expire
        // packet becomes a Time Exceeded reply, or — when TE is suppressed
        // (ICMP-of-ICMP, rate limited, or an output-filter drop of the reply) —
        // is dropped, in BOTH cases before any egress counter/policer/log moves.
        // Non-expiring packets fall straight through (Some(false)) with no
        // behavior change. A TTL-expired hit returns Consumed here BEFORE the
        // session accounting further down (sessions.account_packet /
        // touch_if_stale): an expired packet is never egressed, so it must not
        // charge session byte/packet counters or refresh the idle timer —
        // matching the slow path, which also drops before accounting.
        if ttl_would_expire {
            return handle_cache_hit_ttl_expired(
                packet_frame,
                desc,
                &meta,
                flow,
                worker_ctx,
                now_secs,
                telemetry,
                scratch,
                &mut hints,
            );
        }
        // (The fused `probe_hit` above already performed the #9991
        // keepalive + accounting for this hit.)
        let flt_t0 = hints.start_stage();
        if cached_descriptor
            .tx_selection
            .filter_forwarding_class_fallback_pinned
        {
            crate::afxdp::tx::record_filter_forwarding_class_fallback();
        }
        // #2573: replay ALL matched `then count` term counters, not just the
        // last. A #2544 fall-through flow can match multiple count terms.
        cached_descriptor
            .tx_selection
            .filter_counters
            .for_each(|counter| {
                crate::filter::record_filter_counter(counter, meta.pkt_len as u64);
            });
        // #3777: replay the interface INPUT filter `then count` handles too.
        // The output/TX side above replayed on every hit since #2573, but the
        // input side captured only a log descriptor — so an input `then count`
        // reported only the seed packet of an N-packet cacheable flow. The
        // routing-instance (PBR) count is excluded at capture time (owned by the
        // routing evaluator), so this cannot double-count a mixed filter.
        cached_descriptor.input_filter_counters.for_each(|counter| {
            crate::filter::record_filter_counter(counter, meta.pkt_len as u64);
        });
        // #3073: re-count this cached established-session packet against the
        // admitting policy's hit counter, mirroring the `then count` filter
        // replay above. This is the hot path for long-lived flows (most
        // packets of a permitted flow are served from the flow cache), so
        // without it `show security policies hit-count` would still show only
        // the first frame. Counted before the policer/drop checks below to
        // match the cold-path "count at policy match" semantics. The
        // per-worker coalescer keeps it off the shared counter cacheline.
        // #3322: prefer the cached entry's reorder-stable bound handle over
        // the positional idx so a live policy reorder cannot re-attribute this
        // cached flow's packets to a different rule.
        if let Some(counter) = worker_ctx.forwarding.policy.resolve_session_hit_counter(
            cached_metadata.policy_counter.as_ref(),
            cached_metadata.policy_counter_idx,
        ) {
            hints.record_policy_hit(counter, meta.pkt_len as u64);
        }
        let policer_action = crate::filter::apply_cached_three_color_policers(
            &cached_descriptor.tx_selection.three_color_policers,
            now_ns,
            meta.pkt_len as u64,
        );
        emit_cached_input_filter_log(
            worker_ctx.forwarding,
            worker_ctx.event_stream,
            flow,
            meta,
            cached_descriptor,
            now_ns,
        );
        // #3608: an output firewall-filter `then reject` cached on this flow now
        // emits the same active reply (TCP RST / ICMP admin-prohibited) the
        // input/lo0 path already produces (#2521) rather than the historical
        // silent drop. Only the `then reject` subset synthesizes; `then discard`
        // and a red three-color policer stay silent. Enqueue the reply FIRST so
        // the cached output filter-log below reports the TRUTHFUL action (#3615)
        // — a reject whose reply fail-closes logs DENY, not REJECT.
        let output_reject_reply_enqueued = if cached_descriptor.tx_selection.reject {
            super::reject_reply::enqueue_filter_reject_reply(
                tx.ingress.tx_pipeline,
                worker_ctx.forwarding,
                worker_ctx.event_stream,
                worker_ctx.ident.ifindex,
                packet_frame,
                meta,
                flow,
                telemetry.counters,
                // #6854: the cached descriptor carries the configured
                // message-type, so a replayed output reject sends the same
                // code the first packet did.
                cached_descriptor.tx_selection.reject_message,
            )
        } else {
            false
        };
        emit_cached_output_filter_log(
            worker_ctx.forwarding,
            worker_ctx.event_stream,
            flow,
            meta,
            cached_decision,
            cached_descriptor,
            cached_metadata,
            output_reject_reply_enqueued,
            now_ns,
        );
        hints.end_stage(crate::afxdp::stage_profile::ProfileStage::Filter, flt_t0, 1);
        if cached_descriptor.tx_selection.drop || policer_action.drop {
            hints.set_trace_outcome(if cached_descriptor.tx_selection.drop {
                super::observability::FlowCacheTraceOutcome::OutputFilterDrop
            } else {
                super::observability::FlowCacheTraceOutcome::OutputPolicerDrop
            });
            return handle_cache_hit_output_drop(
                cached_descriptor,
                probe_session_key,
                desc,
                &meta,
                sessions,
                worker_ctx,
                telemetry,
                scratch,
            );
        }
        // The packet survived the cached output-filter/policer verdicts;
        // only now may a completing ACK's HA transition be published.
        sessions.emit_probe_hit_state_update(probe_session_key);
        if let Some((stage_forward_key, stage_forward_nat)) =
            sessions.take_probe_stage_transition_forward(probe_session_key)
        {
            handle_cache_hit_stage_transition(
                sessions,
                worker_ctx,
                conntrack_v4_fd,
                conntrack_v6_fd,
                stage_forward_key,
                stage_forward_nat,
            );
        }
        // #3778/#11430/#11679: BA queue and LP inputs are packet-dependent,
        // but a filter-pinned queue must not be reclassified. The separate
        // `cos_lp_reclassify` arm refreshes only that pinned queue's rewrite.
        let ba_selection = if cached_descriptor.tx_selection.ba_reclassify {
            reclassify_cached_ba_queue_and_lp_rewrite_with_logical(
                worker_ctx.forwarding,
                cached_decision.resolution.egress_ifindex,
                meta.dscp,
                meta.ingress_pcp,
                meta.ingress_vlan_present != 0,
                meta.ingress_ifindex,
                meta.fabric_ingress_ifindex,
                logical_ingress_ifindex,
            )
        } else {
            None
        };
        let cached_queue_id = ba_selection
            .map(|(queue_id, _)| queue_id)
            .or(cached_descriptor.tx_selection.queue_id);
        let cos_lp_rewrite = if cached_descriptor.tx_selection.cos_lp_reclassify {
            cached_queue_id.and_then(|queue_id| {
                reclassify_cached_cos_lp_rewrite_with_logical(
                    worker_ctx.forwarding,
                    cached_decision.resolution.egress_ifindex,
                    queue_id,
                    meta.dscp,
                    meta.ingress_pcp,
                    meta.ingress_vlan_present != 0,
                    meta.ingress_ifindex,
                    meta.fabric_ingress_ifindex,
                    logical_ingress_ifindex,
                    cached_descriptor.tx_selection.filter_class_queue_id,
                )
            })
        } else {
            None
        };
        // Policer rewrite outranks the cached filter rewrite, which outranks
        // the current CoS rewrite. An LP-only miss intentionally replaces the
        // seed's rewrite with None rather than replaying stale packet state.
        let cached_dscp_rewrite = policer_action
            .dscp_rewrite
            .or(cached_descriptor.tx_selection.filter_dscp_rewrite)
            .or_else(|| {
                if cached_descriptor.tx_selection.ba_reclassify {
                    ba_selection.and_then(|(_, rewrite)| rewrite)
                } else if cached_descriptor.tx_selection.cos_lp_reclassify {
                    cos_lp_rewrite
                } else {
                    cached_descriptor.tx_selection.dscp_rewrite
                }
            });
        // #13077: this packet is now being served on `cached_queue_id`
        // (BA-reclassified or the pinned seed queue). Stamp it on the
        // cached entry — through the borrow this function already holds,
        // so no second cache scan on the hit path — so the debug scan
        // attributes the flow to the queue that actually served its
        // latest packet instead of the frozen seed selection. Only the
        // mutable tail is touched; `cached_descriptor`'s shared borrow
        // above has ended (NLL) and the later descriptor reads re-borrow.
        if cached_queue_id.is_some() {
            // SAFETY: `cached` is the `&FlowCacheEntry` handed out by
            // `lookup_counted_with_scheduler_expiry`; the cache is
            // worker-owned and single-threaded on this path, and no other
            // borrow of the entry is live at this point. The raw-pointer
            // store mirrors the entry-mutation the lookup itself already
            // performed (`last_used_epoch`/`observed_bytes`) before handing
            // out the shared borrow.
            unsafe {
                let entry_ptr = cached as *const FlowCacheEntry as *mut FlowCacheEntry;
                (*entry_ptr).descriptor.last_queue_id = cached_queue_id;
            }
        }
        // #2501/#2749/#14945: this forwarded packet was already accounted
        // against the session by the fused `probe_hit` above (resolved from
        // its OWN tuple `flow.forward_key`, or — #18656 — from the canonical
        // key behind that tuple in the forward-wire scope, `probe_session_key`;
        // direction derived from the resolved entry, both directions folded
        // onto the canonical forward entry, TCP control bits + DSCP observed
        // for the SESSION_CLOSE RT_FLOW frame). No second session probe runs
        // here.
        let mut recycle_now = true;
        if matches!(
            cached_decision.resolution.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::FabricRedirect
        ) {
            // #3779: the TTL/hop-limit check (and any ICMP Time Exceeded) was
            // hoisted ABOVE the egress side effects earlier in this function, so
            // a packet reaching here has a live TTL. No TTL test remains on the
            // forward fast path.
            telemetry.counters.forward_candidate_packets += 1;
            // #12865: use the zone pair stamped by admission. Raw shim metadata
            // identifies the physical ingress and is ambiguous on VLAN trunks
            // and unzoned fabric parents; FabricRedirect's egress_ifindex is
            // the fabric transport, not the policy-resolved destination.
            hints.record_zone_traffic(
                &worker_ctx.forwarding.zone_counter_slot_map,
                cached_metadata.ingress_zone,
                if cached_decision.resolution.disposition == ForwardingDisposition::FabricRedirect
                    || cached_metadata.egress_zone != 0
                {
                    cached_metadata.egress_zone
                } else {
                    worker_ctx
                        .forwarding
                        .egress_zone_id(cached_decision.resolution.egress_ifindex)
                },
                meta.pkt_len as u64,
            );
            if cached_decision.nat.rewrite_src.is_some() {
                telemetry.counters.snat_packets += 1;
            }
            if cached_decision.nat.rewrite_dst.is_some() {
                telemetry.counters.dnat_packets += 1;
            }
            // ── Inline in-place rewrite fast path ──
            // Skip PendingForwardRequest + enqueue_pending_forwards entirely.
            // Resolve target binding, rewrite frame in UMEM, push PreparedTxRequest.
            let target_ifindex = if cached_decision.resolution.tx_ifindex > 0 {
                cached_decision.resolution.tx_ifindex
            } else {
                resolve_tx_binding_ifindex(
                    worker_ctx.forwarding,
                    cached_decision.resolution.egress_ifindex,
                )
            };
            let expected_ports = authoritative_forward_ports(packet_frame, meta, Some(flow));
            let target_bi = cached_descriptor.target_binding_index.or_else(|| {
                if cached_decision.resolution.disposition == ForwardingDisposition::FabricRedirect {
                    worker_ctx.binding_lookup.fabric_target_index(
                        target_ifindex,
                        // #2357: a flow-cache hit is a real established
                        // session (never a flowless fragment), so the
                        // non-first-fragment gate is `false` here.
                        fabric_queue_hash(Some(flow), expected_ports, meta, false),
                    )
                } else {
                    worker_ctx.binding_lookup.target_index(
                        binding_index,
                        worker_ctx.ident.ifindex,
                        worker_ctx.ident.queue_id,
                        target_ifindex,
                    )
                }
            });
            let is_self_target = target_bi == Some(binding_index);
            // #14945 (3): the inline path is gated on the target sharing
            // THIS worker's UMEM allocation (`allocation_ptr` equality, as
            // tx/dispatch/mod.rs tests for `can_rewrite_in_place`), not on
            // binding identity. A LAN->WAN transit hit whose egress binding
            // lives on the same worker and shares the allocation now takes
            // the in-place rewrite and hands the prepared request to the
            // TARGET binding; only a foreign-allocation (or unresolved)
            // target detours through `PendingForwardRequest`.
            let inline_target = target_bi.and_then(|target_bi| {
                if target_bi == binding_index {
                    return Some(target_bi);
                }
                let target_umem = if target_bi < binding_index {
                    tx.left.get(target_bi).map(|binding| &binding.umem)
                } else {
                    tx.right
                        .get(target_bi - binding_index - 1)
                        .map(|binding| &binding.umem)
                };
                target_umem
                    .filter(|target_umem| {
                        target_umem.allocation_ptr() == ingress_umem.allocation_ptr()
                    })
                    .map(|_| target_bi)
            });
            // A direct cache-hit TX bypasses `enqueue_pending_forwards`,
            // where PMTUD and TCP segmentation are admitted. Keep oversized
            // packets on that path; it also derives the correct inner MTU and
            // encapsulates native-tunnel forwards.
            let egress_mtu = cached_egress_mtu.unwrap_or_else(|| {
                crate::afxdp::tx::forwarded_egress_mtu(&cached_decision, worker_ctx.forwarding)
            });
            let has_mpls_imposition = worker_ctx.forwarding.has_mpls
                && crate::afxdp::mpls_stage::decision_has_mpls_imposition(
                    &cached_decision,
                    flow.forward_key.dst_ip,
                    flow.forward_key.routing_domain,
                    worker_ctx.forwarding,
                );
            let parity_requires_pending = worker_ctx
                .forwarding
                .parity
                .qinq_egress_tag(cached_decision.resolution.egress_ifindex)
                .is_some()
                || worker_ctx
                    .forwarding
                    .parity
                    .loopback_peer(cached_decision.resolution.egress_ifindex)
                    .is_some();
            let requires_pending_forward =
                if worker_ctx.forwarding.tailscale.matches_egress_ifindex_in(
                    worker_ctx.forwarding,
                    cached_decision.resolution.egress_ifindex,
                ) || has_mpls_imposition
                    || parity_requires_pending
                {
                    true
                } else if hints.parsed_l3_info.valid {
                    if cached_decision.nat.nat64
                        || cached_decision.resolution.tunnel_endpoint_id != 0
                        || cached_decision.resolution.fabric_redirect_peer_nat64()
                    {
                        true
                    } else if egress_mtu == 0
                        || usize::from(hints.parsed_l3_info.ip_declared_len) <= egress_mtu
                    {
                        false
                    } else {
                        crate::afxdp::tx::flow_cache_hit_requires_pending_forward_with_mtu(
                            packet_frame,
                            meta,
                            &cached_decision,
                            egress_mtu,
                        )
                    }
                } else {
                    crate::afxdp::tx::flow_cache_hit_requires_pending_forward_with_mtu(
                        packet_frame,
                        meta,
                        &cached_decision,
                        egress_mtu,
                    )
                };
            if inline_target.is_some() && owned_packet_frame.is_none() && !requires_pending_forward
            {
                let ingress_slot = binding_slot;
                let flow_key = flow.forward_key.clone();
                let mirror_config = resolve_mirror_config_with_logical(
                    worker_ctx.forwarding,
                    meta.ingress_ifindex as i32,
                    meta.ingress_vlan_id,
                    logical_ingress_ifindex,
                );
                let mut mirror_state = if let Some(config) = mirror_config {
                    Some(admit_cache_hit_mirror_clone(
                        config,
                        *mirror_sample_counter,
                        worker_ctx,
                        packet_frame,
                    ))
                } else {
                    None
                };
                // Try descriptor-based straight-line rewrite first (no branches
                // for AF, NAT type, or checksum recomputation). Falls back to
                // generic rewrite on port mismatch, NAT64, or NPTv6.
                let rw_t0 = hints.start_stage();
                let rewrite_result = crate::afxdp::frame::apply_rewrite_descriptor_with_l3_info(
                    area.area(),
                    desc,
                    &meta,
                    &cached_descriptor,
                    expected_ports,
                    Some(hints.parsed_l3_info),
                )
                .or_else(|| {
                    fallback_cache_hit_in_place_rewrite(
                        area.area(),
                        desc,
                        &meta,
                        &cached_decision,
                        cached_descriptor.apply_nat_on_fabric,
                        expected_ports,
                        worker_ctx.forwarding,
                    )
                });
                if rewrite_result.is_some() {
                    hints.end_stage(crate::afxdp::stage_profile::ProfileStage::Rewrite, rw_t0, 1);
                }
                if let Some(rewrite_result) = rewrite_result {
                    if let Some(state) = mirror_state.take() {
                        finish_cache_hit_mirror_clone(
                            state,
                            mirror_sample_counter,
                            live,
                            worker_ctx.forwarding,
                            &meta,
                            &flow_key,
                            now_ns,
                        );
                    }
                    // #14945 (3): hand the prepared request to the TARGET
                    // binding (the ingress binding itself on the hairpin
                    // arm). The rewrite ran in the shared UMEM, so the
                    // offset addresses the same frame on the target; its
                    // completion recycles to the ingress slot via the
                    // shared-recycle path. Bound the target queue exactly
                    // as the dispatcher does.
                    let Some(target_tx) =
                        inline_target.and_then(|target_bi| tx.get_mut(target_bi, binding_index))
                    else {
                        unreachable!("inline_target resolved above");
                    };
                    target_tx
                        .tx_pipeline
                        .pending_tx_prepared
                        .push_back(PreparedTxRequest {
                            offset: rewrite_result.offset,
                            len: rewrite_result.len,
                            recycle: PreparedTxRecycle::fill_on_slot(
                                ingress_slot,
                                rewrite_result.offset,
                                desc.addr,
                            ),
                            expected_ports,
                            expected_addr_family: meta.addr_family,
                            expected_protocol: meta.protocol,
                            flow_key: Some(flow_key),
                            egress_ifindex: cached_decision.resolution.egress_ifindex,
                            cos_queue_id: cached_queue_id,
                            dscp_rewrite: cached_dscp_rewrite,
                            mirror_clone: false,
                            overlap_admissions: None,
                            enqueue_ns: 0,
                        });
                    target_tx.tx_counters.pending_in_place_tx_packets += 1;
                    target_tx
                        .tx_counters
                        .record_in_place_l2_rewrite(rewrite_result.l2_rewrite);
                    // `target_tx`'s mutable borrows end here (no Drop impl; the prepared request is already queued).
                    // Cross-binding only: bound the target queue exactly
                    // as the dispatcher does. The hairpin arm keeps the
                    // historic push onto the ingress queue.
                    if !is_self_target {
                        if let Some(target_bi) = inline_target {
                            tx.bound_target(
                                target_bi,
                                IngressRecycleContext {
                                    index: binding_index,
                                    slot: ingress_slot,
                                    umem: ingress_umem,
                                    live,
                                },
                                worker_ctx.binding_lookup,
                                &mut scratch.scratch_post_recycles,
                            );
                        }
                    }
                    dbg_count! {
                        telemetry.dbg.forward += 1;
                        telemetry.dbg.tx += 1;
                    }
                    recycle_now = false;
                }
            }
            // Fallback: PendingForwardRequest path for a foreign-UMEM
            // target, an unresolved target, or a failed inline rewrite.
            if recycle_now {
                recycle_now = !build_cache_hit_pending_forward(
                    binding_index,
                    desc,
                    raw_frame,
                    owned_packet_frame,
                    &meta,
                    &cached_decision,
                    cached_descriptor,
                    cached_metadata,
                    flow,
                    cached_queue_id,
                    cached_dscp_rewrite,
                    expected_ports,
                    target_bi,
                    now_ns,
                    worker_ctx,
                    telemetry,
                    scratch,
                );
            }
        }
        if !recycle_now
            && !cached_metadata.is_reverse
            && cached.fwd_group_decision != 0
            && worker_ctx.forwarding.forwarding_groups.is_configured()
        {
            let fg_dec = crate::forwarding_groups::FwdDecision(cached.fwd_group_decision);
            let fg_fwd_bytes = if meta.pkt_len > 0 {
                meta.pkt_len as u64
            } else {
                desc.len as u64
            };
            super::forwarding_groups_stage::account_forwarding_group_tx(
                worker_ctx.forwarding,
                worker_ctx.ident.worker_id as usize,
                fg_dec,
                fg_fwd_bytes,
            );
        }
        if !recycle_now && let Some(src_mac) = live_source_mac {
            // Per-flow neighbor-learn memo: skip post-admission neighbor
            // learning when this flow is known off-link or freshly learned
            // with unchanged ingress ifindex, VLAN, MAC, refresh window, and
            // shard_mac_epoch (#18533). For stacked QinQ units (#19728), key
            // memo, on-link validation, and insertion on the synthetic unit.
            let qinq_override = hints.qinq_logical_override.or_else(|| {
                if !worker_ctx.forwarding.parity.qinq_egress.is_empty() {
                    hints
                        .logical_ingress_ifindex
                        .filter(|&ifx| worker_ctx.forwarding.parity.qinq_egress_tag(ifx).is_some())
                } else {
                    None
                }
            });
            let ingress_ifindex = qinq_override.unwrap_or(meta.ingress_ifindex as i32);
            if !cached.neighbor_learn_memo_hit(
                worker_ctx.forwarding,
                worker_ctx.dynamic_neighbors,
                ingress_ifindex,
                meta.ingress_vlan_id,
                src_mac,
                now_ns,
            ) {
                match crate::afxdp::neighbor_dispatch::learn_dynamic_neighbor_after_admission_ref_with_logical(
                    &meta,
                    qinq_override,
                    flow.src_ip,
                    src_mac,
                    now_ns,
                    last_learned_neighbor,
                    worker_ctx.forwarding,
                    worker_ctx.dynamic_neighbors,
                ) {
                    crate::afxdp::neighbor_dispatch::PostAdmissionNeighborLearnOutcome::OffLink => {
                        cached.record_neighbor_learn_off_link(
                            worker_ctx.forwarding,
                            ingress_ifindex,
                            meta.ingress_vlan_id,
                        );
                    }
                    crate::afxdp::neighbor_dispatch::PostAdmissionNeighborLearnOutcome::Fresh
                    | crate::afxdp::neighbor_dispatch::PostAdmissionNeighborLearnOutcome::Learned =>
                    {
                        cached.record_neighbor_learn_fresh(
                            worker_ctx.forwarding,
                            last_learned_neighbor,
                            ingress_ifindex,
                            meta.ingress_vlan_id,
                            src_mac,
                        );
                    }
                    crate::afxdp::neighbor_dispatch::PostAdmissionNeighborLearnOutcome::Skipped => {
                    }
                }
            }
        }
        if recycle_now {
            scratch.scratch_recycle.push(desc.addr);
        } else {
            hints.set_trace_outcome(super::observability::FlowCacheTraceOutcome::Forwarded);
        }
        return FlowCacheOutcome::Consumed;
    }
    FlowCacheOutcome::FallThrough
}

// #6304: bind the LIVE mirror call site above. The #6114 tests drive the same
// sample-before-CAS invariant through the DEAD
// `enqueue_sampled_mirror_clone_to_live` wrapper via the shared
// `sample_then_admit_mirror_clone`, so reverting ONLY this call site left the
// suite green. These tests drive `stage_flow_cache_hit` itself.
#[cfg(test)]
#[path = "flow_cache_hit_tests.rs"]
mod flow_cache_hit_tests;

// #7091: the WIRING guard lives beside the #6304 stage tests it complements —
// those bind what the stage does with the counter it is HANDED, this binds which
// counter the poll loop hands it.
#[cfg(test)]
#[path = "mirror_wiring_7091_tests.rs"]
mod mirror_wiring_7091_tests;

/// #18656/#19173: evict a cache entry the fused probe refused and attribute
/// the eviction. The TTL liveness-only probe does not attribute
/// (`post_hit_session_dead`); an idle-crossed record has its own arm; a
/// missing record and (#19173) a replaced incarnation share the no-record
/// arm, and the replaced subset is also counted in the cold process-global
/// `FLOW_CACHE_REPLACED_EVICTIONS` (a dedicated arm cost ~6 ns per
/// established hit in layout shift, docs/log/19173.md). Out of line and cold:
/// it never runs on an established hit.
#[cold]
#[inline(never)]
fn evict_refused_cache_hit(
    flow_state: &mut WorkerFlowCacheState,
    key: &crate::session::SessionKey,
    ingress_ifindex: i32,
    ttl_would_expire: bool,
    verdict: crate::session::ProbeHitVerdict,
) {
    use crate::afxdp::flow_cache::FlowCacheEvictionArm as Arm;
    let arm = match (ttl_would_expire, verdict) {
        (true, _) => Arm::PostHitSessionDead,
        (false, crate::session::ProbeHitVerdict::IdleCrossed) => Arm::PostHitSessionDeadIdleCrossed,
        (false, crate::session::ProbeHitVerdict::Replaced) => {
            crate::afxdp::flow_cache::note_flow_cache_replaced_eviction();
            Arm::PostHitSessionDeadNoRecord
        }
        (false, _) => Arm::PostHitSessionDeadNoRecord,
    };
    flow_state.flow_cache.invalidate_slot(key, ingress_ifindex);
    flow_state.flow_cache.reclassify_hit_as_miss_arm(arm);
}

struct CachedMirrorState {
    next_counter: u64,
    admission: Option<(
        MirrorRuntimeConfig,
        Result<PendingTxAdmission, MirrorCloneResult>,
    )>,
    frame_len: usize,
    frame: Option<Vec<u8>>,
}

#[cold]
#[inline(never)]
#[expect(
    clippy::too_many_arguments,
    reason = "outlined cold arm of stage_flow_cache_hit"
)]
fn handle_cached_terminal_deny(
    tx: &mut InlineTxBindings<'_>,
    scratch: &mut WorkerScratch,
    desc: XdpDesc,
    packet_frame: &[u8],
    meta: &UserspaceDpMeta,
    flow: &SessionFlow,
    cached_decision: SessionDecision,
    policy_deny: Option<crate::afxdp::flow_cache::CachedPolicyDeny>,
    cached_descriptor: &RewriteDescriptor,
    cached_metadata: &SessionMetadata,
    sessions: &mut SessionTable,
    now_ns: u64,
    worker_ctx: &WorkerContext,
    telemetry: &mut TelemetryContext,
    hints: &mut FlowCacheHitHints<'_>,
) -> FlowCacheOutcome {
    if let Some(next_hop) = cached_decision.resolution.next_hop {
        let neigh_if = super::super::forwarding::outer_neighbor_ifindex(
            worker_ctx.forwarding,
            Some(worker_ctx.dynamic_neighbors),
            &cached_decision.resolution,
        );
        let neighbor_landed = super::super::forwarding::lookup_neighbor_entry(
            worker_ctx.forwarding,
            Some(worker_ctx.dynamic_neighbors),
            neigh_if,
            next_hop,
        )
        .is_some_and(|live| {
            cached_decision
                .resolution
                .neighbor_mac
                .is_none_or(|cached_mac| cached_mac == live.mac)
        });
        if neighbor_landed {
            return FlowCacheOutcome::FallThrough;
        }
    }
    if sessions.has_session_hit_at(&flow.forward_key, now_ns) {
        return FlowCacheOutcome::FallThrough;
    }
    if cached_decision.resolution.disposition == ForwardingDisposition::PolicyDenied
        && policy_deny.is_none()
    {
        return FlowCacheOutcome::FallThrough;
    }
    cached_descriptor.input_filter_counters.for_each(|counter| {
        crate::filter::record_filter_counter(counter, meta.pkt_len as u64);
    });
    emit_cached_input_filter_log(
        worker_ctx.forwarding,
        worker_ctx.event_stream,
        flow,
        *meta,
        cached_descriptor,
        now_ns,
    );
    if let Some(deny) = policy_deny {
        if deny.reply_allowed {
            super::reject_reply::deny_reply_and_emit(
                tx.ingress.tx_pipeline,
                worker_ctx.forwarding,
                worker_ctx.event_stream,
                worker_ctx.ident.ifindex,
                packet_frame,
                *meta,
                flow,
                telemetry.counters,
                &cached_decision.nat,
                cached_metadata.ingress_zone,
                cached_metadata.egress_zone,
                cached_metadata.owner_rg_id,
                deny.policy_id,
                deny.action,
                deny.application_id,
                now_ns,
            );
        } else {
            super::emit_policy_deny_event(
                worker_ctx.event_stream,
                flow,
                &cached_decision.nat,
                *meta,
                cached_metadata.ingress_zone,
                cached_metadata.egress_zone,
                cached_metadata.owner_rg_id,
                deny.policy_id,
                deny.action,
                deny.application_id,
                false,
                now_ns,
            );
        }
        if let Some(counter) = worker_ctx.forwarding.policy.resolve_session_hit_counter(
            cached_metadata.policy_counter.as_ref(),
            cached_metadata.policy_counter_idx,
        ) {
            hints.record_policy_hit(counter, meta.pkt_len as u64);
        }
    }
    let resolution_debug = ResolutionDebug::from_flow(meta.ingress_ifindex as i32, flow);
    record_forwarding_disposition(
        &worker_ctx.ident,
        DispositionCounters::Hot(telemetry.counters),
        cached_decision.resolution,
        meta.pkt_len as u32,
        Some(*meta),
        Some(&resolution_debug),
        worker_ctx.recent_exceptions,
        worker_ctx.last_resolution,
        worker_ctx.forwarding,
    );
    match cached_decision.resolution.disposition {
        ForwardingDisposition::PolicyDenied => {
            dbg_count!(telemetry.dbg.policy_deny += 1);
            hints.set_trace_outcome(
                if policy_deny
                    .is_some_and(|d| matches!(d.action, crate::policy::PolicyAction::Reject))
                {
                    super::observability::FlowCacheTraceOutcome::PolicyReject
                } else {
                    super::observability::FlowCacheTraceOutcome::PolicyDeny
                },
            );
        }
        ForwardingDisposition::DiscardRoute => {
            dbg_count!(telemetry.dbg.disposition_other += 1);
            hints.set_trace_outcome(super::observability::FlowCacheTraceOutcome::DiscardRoute);
        }
        _ => unreachable!("only cached terminal denies reach this branch"),
    }
    scratch.scratch_recycle.push(desc.addr);
    FlowCacheOutcome::Consumed
}

#[cold]
#[inline(never)]
#[expect(
    clippy::too_many_arguments,
    reason = "outlined cold arm of stage_flow_cache_hit"
)]
fn handle_cache_hit_ttl_expired(
    packet_frame: &[u8],
    desc: XdpDesc,
    meta: &UserspaceDpMeta,
    flow: &SessionFlow,
    worker_ctx: &WorkerContext,
    now_secs: u64,
    telemetry: &mut TelemetryContext,
    scratch: &mut WorkerScratch,
    hints: &mut FlowCacheHitHints<'_>,
) -> FlowCacheOutcome {
    if let Some(request) = build_local_time_exceeded_request(
        packet_frame,
        desc,
        *meta,
        &worker_ctx.ident,
        flow,
        worker_ctx.forwarding,
        worker_ctx.event_stream,
        worker_ctx.dynamic_neighbors,
        worker_ctx.ha_state,
        now_secs,
        telemetry.counters,
    ) {
        hints.set_trace_outcome(super::observability::FlowCacheTraceOutcome::TtlExceededReply);
        scratch.scratch_forwards.push(request);
        return FlowCacheOutcome::Consumed;
    }
    hints.set_trace_outcome(super::observability::FlowCacheTraceOutcome::TtlExceededDrop);
    scratch.scratch_recycle.push(desc.addr);
    FlowCacheOutcome::Consumed
}

#[cold]
#[inline(never)]
#[expect(
    clippy::too_many_arguments,
    reason = "outlined cold arm of stage_flow_cache_hit"
)]
fn handle_cache_hit_output_drop(
    cached_descriptor: &RewriteDescriptor,
    probe_session_key: &crate::session::SessionKey,
    desc: XdpDesc,
    meta: &UserspaceDpMeta,
    sessions: &mut SessionTable,
    worker_ctx: &WorkerContext,
    #[cfg_attr(not(any(test, feature = "debug-log")), allow(unused_variables))]
    telemetry: &mut TelemetryContext,
    scratch: &mut WorkerScratch,
) -> FlowCacheOutcome {
    debug_assert!(
        cached_descriptor.tx_selection.drop
            || !cached_descriptor
                .tx_selection
                .three_color_policers
                .is_empty(),
        "a policer drop requires a policer"
    );
    sessions.rollback_dropped_probe_hit(probe_session_key, meta.pkt_len as u64, meta.tcp_flags);
    telemetry.counters.record_transit_output_filter_drop();
    if cached_descriptor.tx_selection.drop {
        telemetry.counters.record_forward_build_failure();
        dbg_count!(telemetry.dbg.build_fail += 1);
        record_exception(
            worker_ctx.recent_exceptions,
            &worker_ctx.ident,
            "transit_output_filter_drop",
            desc.len,
            Some(*meta),
            None,
            worker_ctx.forwarding,
        );
    }
    scratch.scratch_recycle.push(desc.addr);
    FlowCacheOutcome::Consumed
}

#[cold]
#[inline(never)]
fn handle_cache_hit_stage_transition(
    sessions: &SessionTable,
    worker_ctx: &WorkerContext,
    conntrack_v4_fd: libc::c_int,
    conntrack_v6_fd: libc::c_int,
    stage_forward_key: crate::session::SessionKey,
    stage_forward_nat: NatDecision,
) {
    let (fwd, rev, packet_seen_ns) =
        sessions.packet_counts_and_last_packet_seen_for(&stage_forward_key);
    crate::afxdp::shared_ops::restamp_shared_packet_counts(
        worker_ctx.shared_sessions,
        worker_ctx.shared_forward_wire_sessions,
        &stage_forward_key,
        stage_forward_nat,
        sessions.session_id_namespace(),
        sessions.session_id_for(&stage_forward_key),
        packet_seen_ns,
        fwd,
        rev,
    );
    let rev = sessions.rev_packets_for(&stage_forward_key);
    if rev > 0 {
        crate::afxdp::shared_ops::restamp_shared_rev_packets(
            worker_ctx.shared_sessions,
            &stage_forward_key,
            stage_forward_nat,
            rev,
        );
    }
    crate::afxdp::shared_ops::restamp_shared_handshake_established(
        worker_ctx.shared_sessions,
        &stage_forward_key,
        stage_forward_nat,
    );
    crate::afxdp::shared_ops::restamp_shared_forward_wire_established(
        worker_ctx.shared_forward_wire_sessions,
        &[(stage_forward_key.clone(), stage_forward_nat)],
    );
    let timeout_secs = sessions.timeout_secs_for(&stage_forward_key);
    let state = sessions.conntrack_state_for(&stage_forward_key);
    crate::afxdp::bpf_map::restamp_bpf_conntrack_timeout_and_state(
        conntrack_v4_fd,
        conntrack_v6_fd,
        &stage_forward_key,
        timeout_secs,
        state,
    );
}

#[cold]
#[inline(never)]
fn admit_cache_hit_mirror_clone(
    config: MirrorRuntimeConfig,
    cur_counter: u64,
    worker_ctx: &WorkerContext,
    packet_frame: &[u8],
) -> CachedMirrorState {
    let mut next_counter = cur_counter;
    let admission = sample_then_admit_mirror_clone(
        config.rate,
        &mut next_counter,
        worker_ctx.mirror_targets,
        resolve_tx_binding_ifindex(worker_ctx.forwarding, config.output_ifindex),
        worker_ctx.ident.queue_id,
        packet_frame.len(),
    );
    let admission = match admission {
        MirrorSampleAdmission::NotSampled => None,
        MirrorSampleAdmission::Sampled(result) => Some((config, result)),
    };
    let frame_len = packet_frame.len();
    let frame = admission
        .as_ref()
        .and_then(|(_, admission)| admission.as_ref().ok())
        .map(|_| packet_frame.to_vec());
    CachedMirrorState {
        next_counter,
        admission,
        frame_len,
        frame,
    }
}

#[cold]
#[inline(never)]
fn finish_cache_hit_mirror_clone(
    mut state: CachedMirrorState,
    mirror_sample_counter: &mut u64,
    live: &Arc<BindingLiveState>,
    forwarding: &ForwardingState,
    meta: &UserspaceDpMeta,
    flow_key: &crate::session::SessionKey,
    now_ns: u64,
) {
    *mirror_sample_counter = state.next_counter;
    if let Some((mirror_config, admission)) = state.admission.take() {
        let result = match admission {
            Ok(admission) => {
                if let Some(mirror_frame) = state.frame.take() {
                    let cos_queue_id = mirror_cos_queue_id(
                        forwarding,
                        mirror_config.output_ifindex,
                        (*meta).into(),
                        Some(flow_key),
                    );
                    if mirror_output_filter_drops(
                        forwarding,
                        mirror_config.output_ifindex,
                        &mirror_frame,
                        (*meta).into(),
                        Some(flow_key),
                        now_ns,
                    ) {
                        MirrorCloneResult::OutputFiltered
                    } else {
                        enqueue_admitted_mirror_clone_to_live(
                            admission,
                            forwarding,
                            mirror_config,
                            mirror_frame,
                            (*meta).into(),
                            Some(flow_key),
                            cos_queue_id,
                            now_ns,
                        )
                    }
                } else {
                    MirrorCloneResult::NoFrame
                }
            }
            Err(result) => result,
        };
        record_mirror_clone_result(live, result, state.frame_len);
    }
}

#[cold]
#[inline(never)]
fn fallback_cache_hit_in_place_rewrite(
    area: &MmapArea,
    desc: XdpDesc,
    meta: &UserspaceDpMeta,
    cached_decision: &SessionDecision,
    apply_nat_on_fabric: bool,
    expected_ports: Option<(u16, u16)>,
    forwarding: &ForwardingState,
) -> Option<crate::afxdp::types::InPlaceRewriteResult> {
    let selected_tcp_mss = select_tcp_mss(forwarding, cached_decision, &(*meta).into());
    rewrite_forwarded_frame_in_place(
        area,
        desc,
        *meta,
        cached_decision,
        apply_nat_on_fabric,
        expected_ports,
        selected_tcp_mss,
    )
}

#[cold]
#[inline(never)]
#[expect(
    clippy::too_many_arguments,
    reason = "outlined cold arm of stage_flow_cache_hit"
)]
fn build_cache_hit_pending_forward(
    binding_index: usize,
    desc: XdpDesc,
    raw_frame: &[u8],
    owned_packet_frame: &mut Option<Vec<u8>>,
    meta: &UserspaceDpMeta,
    cached_decision: &SessionDecision,
    cached_descriptor: &RewriteDescriptor,
    cached_metadata: &SessionMetadata,
    flow: &SessionFlow,
    cached_queue_id: Option<u8>,
    cached_dscp_rewrite: Option<u8>,
    expected_ports: Option<(u16, u16)>,
    target_bi: Option<usize>,
    now_ns: u64,
    worker_ctx: &WorkerContext,
    #[cfg_attr(not(any(test, feature = "debug-log")), allow(unused_variables))]
    telemetry: &mut TelemetryContext,
    scratch: &mut WorkerScratch,
) -> bool {
    let cached_precomputed_tx_selection = CachedTxSelectionDescriptor {
        queue_id: cached_queue_id,
        dscp_rewrite: cached_dscp_rewrite,
        drop: cached_descriptor.tx_selection.drop,
        ..CachedTxSelectionDescriptor::default()
    };
    let built = {
        let packet_frame = owned_packet_frame.as_deref().unwrap_or(raw_frame);
        build_live_forward_request_from_frame_with_dynamic(
            worker_ctx.binding_lookup,
            binding_index,
            worker_ctx.ident,
            desc,
            packet_frame,
            *meta,
            cached_decision,
            worker_ctx.forwarding,
            Some(flow),
            Some(cached_metadata.ingress_zone),
            cached_descriptor.apply_nat_on_fabric,
            now_ns,
            worker_ctx.event_stream,
            Some(PendingForwardHints {
                expected_ports,
                target_binding_index: target_bi,
            }),
            Some(&cached_precomputed_tx_selection),
            None,
            cached_metadata.nat64_reverse,
            Some(worker_ctx.dynamic_neighbors),
        )
    };
    if let Some(mut request) = built {
        request.frame = owned_packet_frame
            .take()
            .map(PendingForwardFrame::Owned)
            .unwrap_or(PendingForwardFrame::Live);
        dbg_count! {
            telemetry.dbg.forward += 1;
            telemetry.dbg.tx += 1;
        }
        scratch.scratch_forwards.push(request);
        return true;
    }
    false
}
