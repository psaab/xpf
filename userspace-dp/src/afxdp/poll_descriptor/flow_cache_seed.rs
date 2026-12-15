// #6433: the flow-cache SEED (write) path, extracted from the inline
// body of `poll_binding_process_descriptor` where it sat fused to the
// forward-request push. The READ path already lives in the
// `flow_cache_hit.rs` sibling (#1327 Step 1); colocating the seed here
// lets the cache's eviction invariants — the #1861 §5.4 refused-install
// gate, the #3048/#3918/#5147 pre-resolve shard-epoch stamp, the
// #3073/#3322 policy-counter stamps, and #11073's denial metadata — be
// reviewed as ONE contract against the hit path that consumes them.
//
// The forwarding seed remains the extracted inline block and runs once per
// cache-miss forward (the session-install slow path), never per established
// flow packet. The separate deny seed runs only for flow-backed terminal
// PolicyDenied/DiscardRoute decisions. Both are cold-path writes; neither
// adds work to an established forwarding hit.
//
// Epoch-handling contract (moved verbatim from the inline block): the
// stamped neighbor-MAC epoch MUST come from the caller's PRE-RESOLVE
// whole-vector snapshot (`neighbor_epoch_snapshot`), keyed by the SAME
// `outer_neighbor_ifindex` ifindex (reading `resolution.outer_egress_ifindex`
// directly for tunnel resolutions per #19078, never re-resolving) that
// `FlowCacheEntry::from_forward_decision` derives internally and that
// `insert_if_changed` bumps on — never from a fresh post-resolve read
// (#3918 TOCTOU) and never keyed by the logical egress ifindex for a
// tunnel flow (#5147 review MAJOR).

use super::super::sharded_neighbor::ShardEpochSnapshot;
use super::filter::{
    established_input_filter_log, evaluate_non_pbr_input_filter_counters_cached_with_logical,
};
use super::*;
use crate::filter::TermMatchExtra;

#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn stage_flow_cache_seed(
    flow_cache: &mut FlowCache,
    flow: &Option<SessionFlow>,
    meta: UserspaceDpMeta,
    validation: ValidationState,
    decision: SessionDecision,
    request_target_binding_index: Option<usize>,
    flow_cache_owner_rg_id: i32,
    session_ingress_zone: Option<u32>,
    flow_cache_install_failed: bool,
    // #10566: true when a counted evaluator already charged this seed
    // packet. Hit-path static ACCEPTs return false; miss-path evaluation
    // charges before reaching this common seed.
    seed_packet_already_counted: bool,
    flow_cache_policy_counter_idx: u32,
    flow_cache_policy_counter: &Option<std::sync::Arc<crate::policy::PolicyRuleCounter>>,
    filter_match_extra: TermMatchExtra<'static>,
    ingress_zone_override: Option<u32>,
    // #17031: withheld #15916 ambiguous claimed zone, promoted by the
    // same admission rule as every policy site.
    ambiguous_zone: Option<u32>,
    now_secs: u64,
    // #12865: the admission-resolved egress zone captured by the caller
    // before any fabric redirect replaced the resolution.
    admission_egress_zone: u32,
    apply_nat_on_fabric: bool,
    // #16217: true when this seed comes from the fabric-adoption resolve
    // (or an adopted session-hit re-resolve): the cached entry carries
    // `fabric_established` so hit-path revalidation does not evict it on
    // the `EnforceChanged` arm. Ordinary resolves pass false.
    fabric_established: bool,
    neighbor_epoch_snapshot: &ShardEpochSnapshot,
    // #19173: the worker's session table, read (never written) to bind the
    // entry to the incarnation of its backing record, and the packet's
    // `now_ns` for the forward-wire candidate's liveness.
    sessions: &SessionTable,
    now_ns: u64,
    worker_ctx: &WorkerContext,
    // #19866: caller-resolved logical ingress ifindex (covering QinQ / BVI
    // units that are absent from the single-tag `(phys, vlan)` map).
    logical_ingress_ifindex: Option<i32>,
) {
    // ── Flow cache population ────────────────────
    // Cache ForwardCandidate decisions for established
    // TCP/UDP flows. Skip NAT64/NPTv6 (non-cacheable).
    // #1861 §5.4: never cache a decision whose backing
    // session install was attempted and refused
    // (flow_cache_install_failed) — a cached
    // sessionless decision would suppress the
    // per-packet reply repair until cache
    // invalidation. "No install required" paths
    // (DNS fast-path, fabric-return) keep the flag
    // false and cache as before.
    //
    // #5147 / #19078: extract the pre-resolve epoch of THIS flow's
    // resolved next-hop shard from the whole-vector
    // snapshot taken before the resolve. Computed here,
    // while `decision` is still owned (it is moved into
    // `from_forward_decision` below), from the neighbor's
    // ACTUAL key ifindex — the selected OUTER transport ifindex
    // recorded on `decision.resolution.outer_egress_ifindex` for a
    // tunnel egress, or `egress_ifindex` for a direct resolution —
    // via `outer_neighbor_ifindex`, the same ifindex
    // `insert_if_changed` bumps on. Neither this site nor
    // `from_forward_decision` re-resolves the outer route once
    // `outer_egress_ifindex` is stamped, so dynamic-only outer ECMP
    // and concurrent neighbor churn still stamp the exact member the
    // live resolution chose. Keying on the logical `egress_ifindex`
    // for tunnels was the review MAJOR — it stamped a different
    // shard than the bump, so a tunnel flow never evicted on
    // its outer gateway's mapping change (#3048 blackhole). A
    // resolution with no next-hop stamps 0 (paired with a
    // `NEIGHBOR_SHARD_NONE` shard → never neighbor-stale).
    let neighbor_mac_epoch_at_resolve = match decision.resolution.next_hop {
        Some(nh) => neighbor_epoch_snapshot.epoch_for(&(
            outer_neighbor_ifindex(worker_ctx.forwarding, None, &decision.resolution),
            nh,
        )),
        None => 0,
    };
    // #11315: never seed a stale neighbor resolution with the fresh epoch
    // above. The session-hit path rechecks live state before serving a cached
    // resolution; any stale ForwardCandidate reaching this path must not be
    // laundered by pairing its old MAC with a fresh pre-resolve epoch. A
    // missing binding is stale too: removing the row advances its shard
    // epoch, and the first subsequent learn does not bump again. FabricRedirect
    // carries a fabric peer MAC rather than a neighbor-table binding, so it
    // is exempt.
    if decision.resolution.disposition == ForwardingDisposition::ForwardCandidate
        && let (Some(next_hop), Some(stored_mac)) =
            (decision.resolution.next_hop, decision.resolution.neighbor_mac)
    {
        let live_ifindex = outer_neighbor_ifindex(
            worker_ctx.forwarding,
            Some(worker_ctx.dynamic_neighbors),
            &decision.resolution,
        );
        let live_mac_matches = lookup_neighbor_entry(
            worker_ctx.forwarding,
            Some(worker_ctx.dynamic_neighbors),
            live_ifindex,
            next_hop,
        )
        .is_some_and(|live| live.mac == stored_mac);
        if !live_mac_matches {
            return;
        }
    }
    if !flow_cache_install_failed
        && let Some(flow) = flow.as_ref()
    {
        let resolved_logical_ingress = logical_ingress_ifindex.unwrap_or_else(|| {
            resolve_ingress_logical_ifindex(
                worker_ctx.forwarding,
                meta.ingress_ifindex as i32,
                meta.ingress_vlan_id,
            )
            .unwrap_or(meta.ingress_ifindex as i32)
        });
        let input_filter_counters = evaluate_non_pbr_input_filter_counters_cached_with_logical(
            worker_ctx.forwarding,
            Some(flow),
            meta,
            Some(resolved_logical_ingress),
        );
        // #17038: capture via the single established-flow derivation, so the
        // frozen record carries the `Pbr`/`Input` source the uncached paths
        // name for the same term. No input filter (or no `then log` term)
        // captures nothing, exactly as the old log-only copy did.
        let seed_input_filter_log = {
            let ingress_ifindex = resolved_logical_ingress;
            let is_v6 = matches!(flow.dst_ip, std::net::IpAddr::V6(_));
            crate::filter::interface_input_filter(
                &worker_ctx.forwarding.filter_state,
                ingress_ifindex,
                is_v6,
            )
            .and_then(|filter| {
                established_input_filter_log(
                    worker_ctx.forwarding,
                    filter,
                    flow,
                    meta,
                    ingress_zone_override,
                    ingress_ifindex,
                    filter_match_extra,
                    None,
                )
            })
        };
        if let Some(mut entry) = FlowCacheEntry::from_forward_decision_with_logical(
            flow,
            meta,
            validation,
            decision,
            flow_cache_owner_rg_id,
            session_ingress_zone,
            request_target_binding_index,
            seed_input_filter_log,
            // #3777/#10566: capture the input `then count` handles so cache
            // hits replay them. A miss-path seed was already counted by the
            // cold evaluator; a hit-path static ACCEPT was not. Charge the
            // latter only after the cache entry exists, so refused installs,
            // foreign/non-cacheable packets, and failed descriptor builds
            // cannot charge a packet that was not seeded.
            input_filter_counters.clone(),
            worker_ctx.forwarding,
            worker_ctx.ha_state,
            apply_nat_on_fabric,
            worker_ctx.rg_epochs,
            // #3048/#3918/#5147: stamp the PER-SHARD
            // neighbor-resolution epoch snapshotted BEFORE
            // the resolve above (the resolved shard's slot
            // of `neighbor_epoch_snapshot`), not a fresh
            // post-resolve read. A later MAC replacement or
            // deletion of THIS descriptor's next-hop neighbor
            // advances that shard's live epoch past this
            // stamp, so the cached descriptor is evicted on
            // its next fast-path hit
            // (`neighbor_mac_epoch_stale`) — while a change
            // to an unrelated neighbor (a different shard)
            // leaves this flow cached (#5147). A mapping change
            // racing the resolve is caught too, because the
            // pre-resolve snapshot cannot already reflect it
            // (closes the #3918 TOCTOU).
            neighbor_mac_epoch_at_resolve,
            Some(resolved_logical_ingress),
        )
    {
        if !seed_packet_already_counted {
            // Charge the original capture, not the entry's post-dedup set:
            // `from_forward_decision` removes handles duplicated in TX
            // selection so cache hits replay them only once, but the seed
            // packet still owes each matching INPUT term once.
            input_filter_counters.for_each(|counter| {
                crate::filter::record_filter_counter(counter, meta.pkt_len as u64);
            });
        }
        // #3073: stamp the admitting rule's hit-counter handle
        // onto the cached entry (the seed constructor leaves
        // it 0). The flow-cache hit path
        // (`stage_flow_cache_hit`) then re-counts every cached
        // packet against the same policy, so cacheable flows
        // count their full load — not just the first frame.
        entry.metadata.policy_counter_idx = flow_cache_policy_counter_idx;
        // #3322: stamp the reorder-stable bound handle so the
        // flow-cache hit path counts against the admitting
        // rule even after a live policy reorder.
        entry.metadata.policy_counter = flow_cache_policy_counter.clone();
        // #12865: stamp the admission zone pair. from_forward_decision
        // leaves egress_zone 0 (and ingress 0 for miss-seeded entries),
        // which would make flow-cache hits credit nothing (or the fabric
        // transport) instead of the zones the packet was adjudicated under.
        if entry.metadata.egress_zone == 0 && admission_egress_zone != 0 {
            entry.metadata.egress_zone = admission_egress_zone;
            entry.metadata.egress_zone_check =
                crate::session::zone_vintage_check_for_id(
                    &worker_ctx.forwarding.zone_id_to_name,
                    admission_egress_zone,
                );
        }
        if entry.metadata.ingress_zone == 0 {
            let logical = resolved_logical_ingress;
            // #12865 / #17031: use the admission zone pair, exactly as
            // the admission sites do — the ONE rule in
            // `transit_policy::admission_zone_override`; the raw claimed
            // zone (proved or ambiguous) must not be stamped when the
            // gate declines it.
            let gated_override = super::transit_policy::admission_zone_override(
                worker_ctx.forwarding,
                worker_ctx.ha_state,
                now_secs,
                ingress_zone_override,
                ambiguous_zone,
                entry.decision.resolution,
            );
            let (from_zone, _) = zone_pair_ids_for_flow_with_override(
                worker_ctx.forwarding,
                logical,
                gated_override,
                entry.decision.resolution.egress_ifindex,
            );
            if from_zone != 0 {
                entry.metadata.ingress_zone = from_zone;
                entry.metadata.ingress_zone_check =
                    crate::session::zone_vintage_check_for_id(
                        &worker_ctx.forwarding.zone_id_to_name,
                        from_zone,
                    );
            }
        }
        // #16217: carry the adoption mark onto the cached entry (see
        // `FlowCacheEntry::fabric_established`).
        entry.fabric_established = fabric_established;
        // #19173: bind the entry to the incarnation of the record the hit
        // probe will resolve for this key. Read here, after this packet's
        // slow path has installed, replaced or promoted it, so the stamp
        // names the row the seeded decision came from. A later same-key
        // replacement stamps a new epoch and the probe refuses the hit.
        // Cold path: one extra key lookup per seed, never per hit.
        entry.backing_install_epoch = sessions
            .backing_install_epoch_for_cache_hit(&flow.forward_key, now_ns)
            .unwrap_or(crate::session::PROBE_NO_BACKING_ROW);
        entry.fwd_group_decision = if !entry.metadata.is_reverse
            && worker_ctx.forwarding.forwarding_groups.is_configured()
        {
            sessions.fwd_group_decision_for(&flow.forward_key)
        } else {
            0
        };
        flow_cache.insert(entry);
    }
    }
    // ── End flow cache population ────────────────
}

/// Seed a flow-backed terminal deny/drop after its cold-path accounting has
/// completed. Unlike forwarding seeds, these entries carry no live-session
/// dependency or neighbor descriptor; lookup generation, scheduler, RG, and
/// short-expiry fences authorize replay.
#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn stage_flow_cache_deny_seed(
    flow_cache: &mut FlowCache,
    flow: Option<&SessionFlow>,
    meta: UserspaceDpMeta,
    validation: ValidationState,
    decision: SessionDecision,
    flow_cache_owner_rg_id: i32,
    ingress_zone: u32,
    egress_zone: u32,
    policy_counter_idx: u32,
    policy_counter: Option<std::sync::Arc<crate::policy::PolicyRuleCounter>>,
    policy_deny: Option<CachedPolicyDeny>,
    filter_match_extra: TermMatchExtra<'static>,
    ingress_zone_override: Option<u32>,
    now_ns: u64,
    now_secs: u64,
    worker_ctx: &WorkerContext,
    logical_ingress_ifindex: Option<i32>,
) {
    // A scheduled DENY/REJECT is already enforced by the slow path while its
    // lease is expired. Do not seed an entry that lookup will immediately
    // evict on every packet (#13639 seed-then-evict cache thrash).
    if worker_ctx.forwarding.policy.is_scheduler_policy_counter_idx(policy_counter_idx)
        && worker_ctx.forwarding.policy.scheduler_rules_expired_at(now_ns)
    {
        return;
    }
    let Some(flow) = flow else {
        return;
    };
    let resolved_logical_ingress = logical_ingress_ifindex.unwrap_or_else(|| {
        resolve_ingress_logical_ifindex(
            worker_ctx.forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
        )
        .unwrap_or(meta.ingress_ifindex as i32)
    });
    let input_filter_counters = evaluate_non_pbr_input_filter_counters_cached_with_logical(
        worker_ctx.forwarding,
        Some(flow),
        meta,
        Some(resolved_logical_ingress),
    );
    let input_filter_log = {
        let ingress_ifindex = resolved_logical_ingress;
        let is_v6 = matches!(flow.dst_ip, std::net::IpAddr::V6(_));
        crate::filter::interface_input_filter(
            &worker_ctx.forwarding.filter_state,
            ingress_ifindex,
            is_v6,
        )
        .and_then(|filter| {
            established_input_filter_log(
                worker_ctx.forwarding,
                filter,
                flow,
                meta,
                ingress_zone_override,
                ingress_ifindex,
                filter_match_extra,
                None,
            )
        })
    };
    if let Some(entry) = FlowCacheEntry::from_deny_decision_with_logical(
        flow,
        meta,
        validation,
        decision,
        flow_cache_owner_rg_id,
        ingress_zone,
        egress_zone,
        policy_counter_idx,
        policy_counter,
        policy_deny,
        input_filter_log,
        input_filter_counters,
        now_secs.saturating_add(DENY_CACHE_TTL_SECS),
        worker_ctx.forwarding,
        worker_ctx.ha_state,
        worker_ctx.rg_epochs,
        Some(resolved_logical_ingress),
    ) {
        flow_cache.insert(entry);
    }
}
