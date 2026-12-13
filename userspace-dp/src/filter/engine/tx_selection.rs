// TX-selection evaluation extracted from engine.rs by #1546.
// Bodies byte-identical with the pre-split versions; `term_matches*`
// invocations go through `super::matching::*` and policer application
// through `super::policer::apply_term_three_color_policer_dedup`.
//
// Hot path on the userspace-dp dataplane:
//   evaluate_filter_ref_tx_selection_counted_v{4,6}
//     -> term_matches_v{4,6}                  (super::matching, inline(always))
//     -> apply_term_three_color_policer_dedup (super::policer, inline)
//     -> TxSelectionFilterResult::default() | construct return
//
// `policer_action.dscp_rewrite.or(term.dscp_rewrite)` precedence is
// preserved exactly — policer-imposed rewrite wins over the term's
// configured rewrite.

use super::super::*;
use super::super::tss::{TssFamily, find_next_matching_term};
use super::eval::filter_log_match;
use super::matching::{V4Family, V6Family};
use super::policer::{MeteredThreeColorPolicers, apply_term_three_color_policer_dedup};

#[inline]
pub(crate) fn evaluate_filter_ref_tx_selection_counted<'a>(
    filter: &'a Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_runtime(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        None,
        true,
        false,
        None,
    )
}

/// #4085: TX-selection walk that extracts forwarding-class / dscp-rewrite /
/// three-color-policer modifiers but does NOT record `then count` term
/// counters. Used for the INGRESS input filter's tx-selection leg
/// (`resolve_cos_tx_selection_internal`) — that filter's `then count`
/// counters are already recorded once by the input-filter ACTION evaluation
/// (`evaluate_non_pbr_input_filter`, `poll_descriptor`), so a second increment
/// here double-counted every packet of a non-cacheable flow (and the seed
/// packet of a cacheable one). The three-color policer METER still runs (it is
/// metered nowhere else); only the counter increment is suppressed.
#[inline]
pub(crate) fn evaluate_filter_ref_tx_selection_uncounted<'a>(
    filter: &'a Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_runtime(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        None,
        false,
        false,
        None,
    )
}

pub(crate) fn evaluate_filter_ref_tx_selection_runtime_counted<'a>(
    filter: &'a Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: u64,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_runtime(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        Some(now_ns),
        true,
        false,
        None,
    )
}

/// #19472: counted, metered TX-selection walk sharing a stack-resident
/// [`MeteredThreeColorPolicers`] tracker across the egress `filter output`
/// walk and the ingress `filter input` re-walk so a shared policer runtime ID
/// is never charged twice per packet (parity with `CachedThreeColorPolicers`).
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(crate) fn evaluate_filter_ref_tx_selection_runtime_counted_dedup<'a>(
    filter: &'a Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: u64,
    metered: &mut MeteredThreeColorPolicers,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_runtime(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        Some(now_ns),
        true,
        false,
        Some(metered),
    )
}

/// #4085: three-color-policer-metered but counter-suppressed sibling of
/// [`evaluate_filter_ref_tx_selection_runtime_counted`]. Production callers
/// thread a shared [`MeteredThreeColorPolicers`] via
/// [`evaluate_filter_ref_tx_selection_runtime_uncounted_dedup`] (#19472);
/// this standalone wrapper stays `#[cfg(test)]` for unit tests.
#[cfg(test)]
pub(crate) fn evaluate_filter_ref_tx_selection_runtime_uncounted<'a>(
    filter: &'a Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: u64,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_runtime(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        Some(now_ns),
        false,
        false,
        None,
    )
}

/// #4085/#19472: counter-suppressed, policer-deduped ingress TX-selection
/// sibling of [`evaluate_filter_ref_tx_selection_runtime_counted_dedup`].
/// Skips re-metering any policer runtime ID already charged by the egress
/// output walk (or earlier in this walk) without cloning `Arc` handles or
/// heap-allocating on the fast path.
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(crate) fn evaluate_filter_ref_tx_selection_runtime_uncounted_dedup<'a>(
    filter: &'a Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: u64,
    metered: &mut MeteredThreeColorPolicers,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_runtime(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        Some(now_ns),
        false,
        false,
        Some(metered),
    )
}

/// #16496: deferrable TX-selection walk for generated replies (#15268).
/// Neither records `then count` nor meters three-color policers inline;
/// matched handles are COLLECTED (`collect_deferred == true`) so the caller
/// can replay them exactly once after admission. This is the ONLY walk
/// that collects handles — live metered/counted walks charge inline and
/// must not pay per-packet `Arc` strong-count RMWs or SmallVec spill for
/// handles they immediately discard.
#[inline]
pub(crate) fn evaluate_filter_ref_tx_selection_deferred<'a>(
    filter: &'a Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_runtime(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        None,
        false,
        true,
        None,
    )
}

#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn evaluate_filter_ref_tx_selection_runtime<'a>(
    filter: &'a Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: Option<u64>,
    // #4085: when false, matched `then count` terms are NOT recorded (the
    // policer meter + fc/dscp/log modifiers still apply). The ingress
    // tx-selection leg passes false — the input-filter action-eval owns that
    // count.
    count_terms: bool,
    // #16496: when true, matched counter/policer handles are collected
    // into the result for deferred replay (#15268 generated replies).
    // Only the deferrable walk passes true; live walks charge inline and
    // collect nothing.
    collect_deferred: bool,
    metered: Option<&mut MeteredThreeColorPolicers>,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_runtime_inner(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        now_ns,
        count_terms,
        collect_deferred,
        0,
        metered,
    )
}

#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn evaluate_filter_ref_tx_selection_runtime_inner<'a>(
    filter: &'a Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: Option<u64>,
    count_terms: bool,
    collect_deferred: bool,
    // #15189: first term index to walk; 0 for every full walk. The inline
    // routing-bearing remainder passes its defer index so already-metered
    // terms are not charged again.
    from_term: usize,
    metered: Option<&mut MeteredThreeColorPolicers>,
) -> TxSelectionFilterResult<'a> {
    debug_assert!(from_term <= filter.terms.len());
    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => evaluate_filter_ref_tx_selection_counted_v4(
            filter,
            src,
            dst,
            protocol,
            src_port,
            dst_port,
            dscp,
            extra,
            packet_bytes,
            now_ns,
            count_terms,
            collect_deferred,
            from_term,
            metered,
        ),
        (IpAddr::V6(src), IpAddr::V6(dst)) => evaluate_filter_ref_tx_selection_counted_v6(
            filter,
            src,
            dst,
            protocol,
            src_port,
            dst_port,
            dscp,
            extra,
            packet_bytes,
            now_ns,
            count_terms,
            collect_deferred,
            from_term,
            metered,
        ),
        _ => TxSelectionFilterResult::default(),
    }
}

#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn evaluate_filter_ref_tx_selection_counted_family<'a, F: TssFamily>(
    filter: &'a Filter,
    src_ip: F::Addr,
    dst_ip: F::Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: Option<u64>,
    count_terms: bool,
    collect_deferred: bool,
    from_term: usize,
    metered: Option<&mut MeteredThreeColorPolicers>,
) -> TxSelectionFilterResult<'a> {
    // #2544: accumulate modifiers across fall-through terms (forwarding-class,
    // dscp-rewrite, policer metering + drop, log). A matched fall-through term
    // applies its modifiers and continues; a matched terminating term applies
    // its action+modifiers and returns. The policer meter is a side effect that
    // must run for a fall-through term too, so it is invoked on every match.
    // #15189: the term slice starts at `from_term` (0 on full walks).
    // #16128: one family-generic body behind the v4/v6 wrappers.
    // #19472: dedup metered policer runtime IDs via a stack-resident tracker
    // (shared across output + ingress walks when supplied, or local to this
    // metered walk) to stay meter-identical with `CachedThreeColorPolicers`.
    let mut local_metered = MeteredThreeColorPolicers::new();
    let mut metered = if now_ns.is_some() {
        Some(metered.unwrap_or(&mut local_metered))
    } else {
        None
    };
    let geo_guard = filter.has_geo_match_terms.then(|| filter.geo_table.load());
    let extra = match geo_guard.as_deref() {
        Some(g) => extra.with_geo(g),
        None => extra,
    };
    let mut acc = TxSelectionFilterResult::default();
    let mut next_idx = from_term.min(filter.terms.len());
    while let Some(term_idx) = find_next_matching_term::<F>(
        filter, src_ip, dst_ip, protocol, src_port, dst_port, dscp, extra, next_idx,
    ) {
        let term = &filter.terms[term_idx];
        // #4085: skip the counter on the ingress tx-selection leg (count_terms
        // == false) — the input-filter action-eval already recorded it once.
        if count_terms && term.has_count {
            record_filter_counter(&term.counter, packet_bytes);
        }
        // #14659: a matched routing-instance (PBR) term is terminal (its
        // `continue_term` is false), so merge its modifiers — three-color
        // policer meter, forwarding-class, dscp-rewrite, log — and let the
        // `!continue_term` arm below return. Deferring here discarded all
        // of them on the transit TX-selection leg, the sole enforcer.
        merge_matched_tx_modifiers(
            &mut acc,
            filter,
            term,
            now_ns,
            packet_bytes,
            collect_deferred,
            metered.as_deref_mut(),
        );
        if !term.continue_term {
            acc.action = term.action;
            return acc;
        }
        next_idx = term_idx + 1;
    }
    acc
}

#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn evaluate_filter_ref_tx_selection_counted_v4<'a>(
    filter: &'a Filter,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: Option<u64>,
    count_terms: bool,
    collect_deferred: bool,
    from_term: usize,
    metered: Option<&mut MeteredThreeColorPolicers>,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_counted_family::<V4Family>(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        now_ns,
        count_terms,
        collect_deferred,
        from_term,
        metered,
    )
}

/// #2544: merge a matched term's TX-selection modifiers into the running result.
/// Invokes the three-color policer meter (a side effect that must run on every
/// matched term, fall-through or terminating) and folds forwarding-class,
/// dscp-rewrite, policer drop, and the log diagnostic. Latest matched term wins
/// for forwarding-class and dscp-rewrite; `policer_drop` is OR'd so any matched
/// term whose policer drops the packet forces the drop. The
/// `policer_action.dscp_rewrite.or(term.dscp_rewrite)` precedence (policer wins
/// over the term's configured rewrite) is preserved per matched term. The action
/// is set only by the caller for a terminating term.
#[inline]
fn merge_matched_tx_modifiers<'a>(
    acc: &mut TxSelectionFilterResult<'a>,
    filter: &'a Filter,
    term: &'a FilterTerm,
    now_ns: Option<u64>,
    packet_bytes: u64,
    // #16496: only the deferrable walk collects handles for replay;
    // live walks charge inline and must not clone them.
    collect_deferred: bool,
    // #19472: per-packet dedup tracker for metered walks (no Arc clones).
    metered: Option<&mut MeteredThreeColorPolicers>,
) {
    // #15268: deferrable walks (`now_ns == None` + `collect_deferred`)
    // collect the policer handle and meter at admission instead of
    // metering a reply that may never be sent. Metered walks keep
    // metering inline, deduplicating shared runtime IDs via `metered`.
    let policer_action = if now_ns.is_some() {
        apply_term_three_color_policer_dedup(term, now_ns, packet_bytes, metered)
    } else {
        ThreeColorPolicerAction::default()
    };
    if collect_deferred {
        if let Some(runtime) = term.three_color_policer.as_ref() {
            acc.three_color_policers
                .push(std::sync::Arc::clone(runtime));
        }
        if term.has_count {
            acc.counters.push(term.counter.clone());
        }
    }
    if !term.forwarding_class.is_empty() {
        acc.forwarding_class = Some(term.forwarding_class.as_ref());
    }
    if let Some(rewrite) = policer_action.dscp_rewrite.or(term.dscp_rewrite) {
        acc.dscp_rewrite = Some(rewrite);
    }
    acc.policer_drop |= policer_action.drop;
    acc.policer_metered |= policer_action.metered;
    if let Some(lm) = filter_log_match(filter, term) {
        acc.log_match = Some(lm);
    }
}

#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn evaluate_filter_ref_tx_selection_counted_v6<'a>(
    filter: &'a Filter,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: Option<u64>,
    count_terms: bool,
    collect_deferred: bool,
    from_term: usize,
    metered: Option<&mut MeteredThreeColorPolicers>,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_counted_family::<V6Family>(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        now_ns,
        count_terms,
        collect_deferred,
        from_term,
        metered,
    )
}

/// #14120/#14659: counter-suppressed, policer-metered TX-selection walk for
/// callers that own the PBR verdict separately (host-bound / Stage-11
/// remainder and the tunnel outer gate). Since #14659 the walk merges a
/// matched routing-instance term's modifiers, so only the meter (and the
/// folded drop) is consumed from the result.
#[inline]
pub(crate) fn evaluate_filter_ref_tx_selection_runtime_routing_bearing<'a>(
    filter: &'a Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: u64,
) -> TxSelectionFilterResult<'a> {
    evaluate_filter_ref_tx_selection_runtime_inner(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        Some(now_ns),
        false,
        false,
        0,
        None,
    )
}

/// #15189: the routing-bearing remainder, restricted to terms at or after
/// `from_term`. The inline-metered input-filter caller
/// (`evaluate_non_pbr_input_filter`) passes the index its non-routing walk
/// deferred at: terms before it were already metered by that walk, and the
/// pre-#15189 full re-walk charged them a second time whenever the filter
/// carried ANY routing-instance term — matching or not. Returns an owned
/// drop flag (not a borrowing result): the caller consumes only
/// `policer_drop`, so no sliced `Filter` view is materialized.
#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(crate) fn routing_bearing_remainder_policer_drop_from(
    filter: &Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
    now_ns: u64,
    from_term: usize,
) -> bool {
    evaluate_filter_ref_tx_selection_runtime_inner(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
        Some(now_ns),
        false,
        false,
        from_term,
        None,
    )
    .policer_drop
}

pub(crate) fn evaluate_interface_filter_tx_selection_counted<'a>(
    state: &'a FilterState,
    ifindex: i32,
    is_v6: bool,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
) -> TxSelectionFilterResult<'a> {
    let filter = if is_v6 {
        state.iface_filter_v6_fast.get(&ifindex).map(Arc::as_ref)
    } else {
        state.iface_filter_v4_fast.get(&ifindex).map(Arc::as_ref)
    };
    let Some(filter) = filter else {
        return TxSelectionFilterResult::default();
    };
    evaluate_filter_ref_tx_selection_counted(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
    )
}

pub(crate) fn evaluate_interface_output_filter_tx_selection_counted<'a>(
    state: &'a FilterState,
    ifindex: i32,
    is_v6: bool,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
    packet_bytes: u64,
) -> TxSelectionFilterResult<'a> {
    let filter = if is_v6 {
        state
            .iface_filter_out_v6_fast
            .get(&ifindex)
            .map(Arc::as_ref)
    } else {
        state
            .iface_filter_out_v4_fast
            .get(&ifindex)
            .map(Arc::as_ref)
    };
    let Some(filter) = filter else {
        return TxSelectionFilterResult::default();
    };
    evaluate_filter_ref_tx_selection_counted(
        filter,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        dscp,
        extra,
        packet_bytes,
    )
}

/// #6236 PR-2C: test-only reference implementing the OLD independent two-step
/// lookup — its OWN `.get()` on the per-interface output fast map, then
/// `Filter::needs_tx_eval()` on the borrow. Every production consumer now takes
/// the folded borrow accessor [`interface_output_filter_needing_tx_eval`]
/// directly, so this bool has no runtime caller — it survives only as the
/// INDEPENDENT reference the accessor-equivalence tests (`filter/tests.rs`)
/// compare the folded path against. A delegating `.is_some()` view over the
/// borrow accessor would make that comparison tautological (`X == X`), so the
/// reference deliberately re-derives the flag by an independent lookup.
/// `#[cfg(test)]` keeps it out of the shipped binary.
#[cfg(test)]
pub(crate) fn interface_output_filter_needs_tx_eval(
    state: &FilterState,
    ifindex: i32,
    is_v6: bool,
) -> bool {
    let filter = if is_v6 {
        state.iface_filter_out_v6_fast.get(&ifindex)
    } else {
        state.iface_filter_out_v4_fast.get(&ifindex)
    };
    filter.is_some_and(|f| f.needs_tx_eval())
}

/// #6236 PR-2C: single-lookup borrow of the per-interface OUTPUT filter for this
/// family, gated on `Filter::needs_tx_eval()`. This is the SOLE lookup+gate —
/// every `cos_classify` TX arm borrows the returned `&Filter` straight into the
/// tx-selection evaluator so the needs-tx-eval gate and the walk share ONE
/// `.get()` (PR-2B ran the gate and the fetch as two separate lookups of the
/// same ifindex, then re-checked `needs_tx_eval()` on the borrow). The
/// test-only [`interface_output_filter_needs_tx_eval`] bool is `.is_some()` of
/// this same lookup+gate.
///
/// The PR-2A family-wide `has_output_needs_tx_eval_*` aggregate still
/// short-circuits the whole `cos_classify` TX path upstream
/// (`tx_selection_enabled_v{4,6}`), BEFORE this per-interface lookup ever runs —
/// this fold does not touch that gate.
pub(crate) fn interface_output_filter_needing_tx_eval(
    state: &FilterState,
    ifindex: i32,
    is_v6: bool,
) -> Option<&Filter> {
    let filter = if is_v6 {
        state.iface_filter_out_v6_fast.get(&ifindex)
    } else {
        state.iface_filter_out_v4_fast.get(&ifindex)
    };
    filter.map(Arc::as_ref).filter(|filter| filter.needs_tx_eval())
}

#[inline]
pub(crate) fn filter_state_has_input_tx_selection(state: &FilterState, is_v6: bool) -> bool {
    if is_v6 {
        state.has_input_tx_selection_v6
    } else {
        state.has_input_tx_selection_v4
    }
}

// #6236 PR-2B: `filter_state_has_output_tx_selection` (and the
// `has_output_tx_selection_v*` fields it read) are deleted. PR-2A already
// rewired the global TX gate onto `has_output_needs_tx_eval_*`, which subsumes
// the old `affects_tx_selection`-only aggregate; the accessor had no production
// consumer left.
