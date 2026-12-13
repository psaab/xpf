// Cache-sensitive evaluation helpers extracted from engine.rs by #1546. Bodies
// byte-identical with the pre-split versions; `term_matches*` invocations route
// through `super::matching::*`.
//
// Module responsibility (#6237 split): this parent holds the two products of the
// same seed/replay descriptor workflow —
//   1. the cached/snapshot TX-selection rebuild path (flow-cache hit fast path);
//   2. the input `then count` descriptor capture replayed on cache hits.
// The cold filter-rotation semantic-comparison domain (the structural-equality
// predicates that decide when cached decisions must be INVALIDATED on a config
// rotation) lives in the `rotation` submodule and is re-exported below so the
// engine/mod.rs surface and all consumers stay untouched. Splitting rotation out
// is safe because the #5293 compile-time exhaustive FilterTerm destructure (now
// in rotation.rs) — not file co-location — is the anti-drift guard that replaced
// the original #1546 "keep the predicates and the rebuild path in one file"
// motivation.

use super::super::*;
use super::super::tss::{TssFamily, find_next_matching_term};
use super::eval::filter_log_match;
use super::matching::{V4Family, V6Family};

mod rotation;

pub(crate) use rotation::{
    filter_term_counter_shape_matches, input_dscp_filter_ifindexes_changed,
    input_per_packet_l4_filter_ifindexes_changed, interface_input_filter_has_dscp_match,
    interface_input_filter_has_per_packet_l4_match,
    interface_output_filter_has_dscp_match, interface_output_filter_has_per_packet_l4_match,
    lo0_filter_families_changed,
};
#[cfg(test)]
pub(crate) use rotation::interface_input_filter_varies_per_packet;

pub(crate) fn evaluate_filter_ref_tx_selection_cached(
    filter: &Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
) -> CachedTxSelectionFilterResult {
    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => evaluate_filter_ref_tx_selection_cached_v4(
            filter, src, dst, protocol, src_port, dst_port, dscp, false,
        ),
        (IpAddr::V6(src), IpAddr::V6(dst)) => evaluate_filter_ref_tx_selection_cached_v6(
            filter, src, dst, protocol, src_port, dst_port, dscp, false,
        ),
        _ => CachedTxSelectionFilterResult::default(),
    }
}

fn evaluate_filter_ref_tx_selection_cached_family<F: TssFamily>(
    filter: &Filter,
    src_ip: F::Addr,
    dst_ip: F::Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    ports_unknown: bool,
) -> CachedTxSelectionFilterResult {
    // #2544: accumulate modifiers across fall-through terms; return on the first
    // terminating matched term. See merge_matched_cached_modifiers.
    // #16128: one family-generic body behind the v4/v6 wrappers.
    let geo_guard = filter.has_geo_match_terms.then(|| filter.geo_table.load());
    let extra = TermMatchExtra {
        ports_unknown,
        geo: geo_guard.as_deref().map(|v| &**v),
        ..Default::default()
    };
    let mut acc = CachedTxSelectionFilterResult::default();
    let mut next_idx = 0usize;
    while let Some(term_idx) = find_next_matching_term::<F>(
        filter, src_ip, dst_ip, protocol, src_port, dst_port, dscp, extra, next_idx,
    ) {
        let term = &filter.terms[term_idx];
        merge_matched_cached_modifiers(&mut acc, filter, term);
        if !term.continue_term {
            acc.action = term.action;
            return acc;
        }
        next_idx = term_idx + 1;
    }
    acc
}

fn evaluate_filter_ref_tx_selection_cached_v4(
    filter: &Filter,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    ports_unknown: bool,
) -> CachedTxSelectionFilterResult {
    evaluate_filter_ref_tx_selection_cached_family::<V4Family>(
        filter, src_ip, dst_ip, protocol, src_port, dst_port, dscp, ports_unknown,
    )
}

/// #2544: merge a matched term's modifiers into the cached TX-selection result.
/// Used for both fall-through and terminating matches. Latest matched term wins
/// for forwarding-class, dscp-rewrite, and log; three-color policers AND
/// `then count` term counters accumulate so a counter/policer on every matched
/// term still records on the cached rebuild path. The action is set only by the
/// caller for a terminating term.
///
/// #2573: `counters` accumulates EVERY matched `then count` term (deduped by
/// counter identity), not just the last. With #2544 fall-through a single packet
/// can match multiple `then count` terms; the old single-Arc slot kept only the
/// last, so the earlier fall-through count terms were silently under-counted on
/// the cached replay path while the uncached full-eval path counted each.
#[inline]
fn merge_matched_cached_modifiers(
    acc: &mut CachedTxSelectionFilterResult,
    filter: &Filter,
    term: &FilterTerm,
) {
    if !term.forwarding_class.is_empty() {
        acc.forwarding_class = Some(term.forwarding_class.clone());
    }
    if term.dscp_rewrite.is_some() {
        acc.dscp_rewrite = term.dscp_rewrite;
    }
    if term.has_count {
        acc.counters.push(term.counter.clone());
    }
    acc.three_color_policers
        .extend(CachedThreeColorPolicers::from_option(
            term.three_color_policer.clone(),
        ));
    if let Some(lm) = filter_log_match(filter, term) {
        acc.log_match = Some(lm);
    }
}

fn evaluate_filter_ref_tx_selection_cached_v6(
    filter: &Filter,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    ports_unknown: bool,
) -> CachedTxSelectionFilterResult {
    evaluate_filter_ref_tx_selection_cached_family::<V6Family>(
        filter, src_ip, dst_ip, protocol, src_port, dst_port, dscp, ports_unknown,
    )
}

/// #3777: capture the interface INPUT filter `then count` term handles matched
/// by an established (cacheable) flow's 5-tuple, for replay on every flow-cache
/// HIT. Output/TX `then count` terms are already replayed on the cached path
/// (#2573 via [`evaluate_filter_ref_tx_selection_cached`]); INPUT `then count`
/// terms were not, so an interface input filter with `then count` reported only
/// the seed (first) packet of an N-packet cacheable flow.
///
/// The walk mirrors the `Always`-policy walk of
/// `evaluate_filter_ref_non_routing_counted` combined with the routing-instance
/// walk: it captures every matched `then count` term up to AND INCLUDING the
/// terminal action term. A matched routing-instance (PBR) term is terminal for
/// this purpose (#14121): its `then count`/`then log` are part of the admitted
/// flow's per-packet accounting, so the handle is collected before returning
/// instead of being deferred to a routing evaluator that never runs on a
/// flow-cache HIT. Fall-through terms before it are collected in order.
/// Caller-side seed charging stays exactly-once via the existing
/// `seed_packet_already_counted` split.
///
/// This only COLLECTS `Arc<FilterTermCounter>` handles; it never calls
/// `record_filter_counter`. The seed path charges the handles exactly once —
/// the cold evaluator for a miss, or the insert arm for an uncounted
/// established-hit ACCEPT. Cache-declined DSCP / per-packet-L4 input filters
/// never reach a cached flow, so their matched set is irrelevant to seeding;
/// `TermMatchExtra::default()` remains the capture convention.
pub(crate) fn evaluate_interface_input_filter_counters_cached(
    state: &FilterState,
    ifindex: i32,
    is_v6: bool,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
) -> CachedFilterCounters {
    let filter = if is_v6 {
        state.iface_filter_v6_fast.get(&ifindex).map(Arc::as_ref)
    } else {
        state.iface_filter_v4_fast.get(&ifindex).map(Arc::as_ref)
    };
    let Some(filter) = filter else {
        return CachedFilterCounters::default();
    };
    // Common case: no `then count` term on this input filter — skip the walk.
    if !filter.has_counter_terms {
        return CachedFilterCounters::default();
    }
    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            capture_input_filter_counters_v4(filter, src, dst, protocol, src_port, dst_port, dscp)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            capture_input_filter_counters_v6(filter, src, dst, protocol, src_port, dst_port, dscp)
        }
        _ => CachedFilterCounters::default(),
    }
}

#[inline]
fn capture_input_filter_counters_family<F: TssFamily>(
    filter: &Filter,
    src_ip: F::Addr,
    dst_ip: F::Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
) -> CachedFilterCounters {
    // #16128: one family-generic body behind the v4/v6 wrappers.
    let geo_guard = filter.has_geo_match_terms.then(|| filter.geo_table.load());
    let extra = TermMatchExtra {
        geo: geo_guard.as_deref().map(|v| &**v),
        ..Default::default()
    };
    let mut counters = CachedFilterCounters::default();
    let mut next_idx = 0usize;
    while let Some(term_idx) = find_next_matching_term::<F>(
        filter, src_ip, dst_ip, protocol, src_port, dst_port, dscp, extra, next_idx,
    ) {
        let term = &filter.terms[term_idx];
        if term.has_count {
            counters.push(term.counter.clone());
        }
        // #14121: a matched routing-instance term is the terminal steering
        // term for an admitted flow. Include its counter (above) before
        // stopping, mirroring the routing evaluator's cold-path charge.
        if !term.routing_instance.is_empty() {
            return counters;
        }
        if !term.continue_term {
            return counters;
        }
        next_idx = term_idx + 1;
    }
    counters
}

#[inline]
fn capture_input_filter_counters_v4(
    filter: &Filter,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
) -> CachedFilterCounters {
    capture_input_filter_counters_family::<V4Family>(
        filter, src_ip, dst_ip, protocol, src_port, dst_port, dscp,
    )
}
/// #14120/#14659: capture the interface INPUT filter's matched three-color
/// policer handles for a host-bound (LocalDelivery) flow, mirroring the counter
/// capture above: every matched term up to and including the terminal one,
/// including a routing-instance term (its policer handle is extended before
/// stopping, mirroring the #14121 counter fix — the routing evaluator never
/// runs on a session hit, so excluding it left PBR policers unenforced).
/// The LocalDelivery arms replay these per packet because such flows never take
/// the TX-selection leg that meters transit input policers, and they are
/// never flow-cached (LocalDelivery is not a cacheable disposition), so the
/// session table is their only per-flow state. Handles only — metering is
/// the replay site's `apply_cached_three_color_policers` call.
pub(crate) fn evaluate_interface_input_filter_policers_cached(
    state: &FilterState,
    ifindex: i32,
    is_v6: bool,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
) -> CachedThreeColorPolicers {
    let filter = if is_v6 {
        state.iface_filter_v6_fast.get(&ifindex).map(Arc::as_ref)
    } else {
        state.iface_filter_v4_fast.get(&ifindex).map(Arc::as_ref)
    };
    let Some(filter) = filter else {
        return CachedThreeColorPolicers::default();
    };
    if !filter.has_three_color_policer_terms {
        return CachedThreeColorPolicers::default();
    }
    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => capture_input_filter_policers_v4(
            filter, src, dst, protocol, src_port, dst_port, dscp, extra,
        ),
        (IpAddr::V6(src), IpAddr::V6(dst)) => capture_input_filter_policers_v6(
            filter, src, dst, protocol, src_port, dst_port, dscp, extra,
        ),
        _ => CachedThreeColorPolicers::default(),
    }
}

#[inline]
fn capture_input_filter_policers_family<F: TssFamily>(
    filter: &Filter,
    src_ip: F::Addr,
    dst_ip: F::Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
) -> CachedThreeColorPolicers {
    // #16128: one family-generic body behind the v4/v6 wrappers.
    let geo_guard = filter.has_geo_match_terms.then(|| filter.geo_table.load());
    let extra = match geo_guard.as_deref() {
        Some(g) => extra.with_geo(g),
        None => extra,
    };
    let mut policers = CachedThreeColorPolicers::default();
    let mut next_idx = 0usize;
    while let Some(term_idx) = find_next_matching_term::<F>(
        filter, src_ip, dst_ip, protocol, src_port, dst_port, dscp, extra, next_idx,
    ) {
        let term = &filter.terms[term_idx];
        // #14659: include the PBR term's policer before stopping (terminal).
        policers.extend(CachedThreeColorPolicers::from_option(
            term.three_color_policer.clone(),
        ));
        if !term.routing_instance.is_empty() {
            return policers;
        }
        if !term.continue_term {
            return policers;
        }
        next_idx = term_idx + 1;
    }
    policers
}

#[inline]
fn capture_input_filter_policers_v4(
    filter: &Filter,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
) -> CachedThreeColorPolicers {
    capture_input_filter_policers_family::<V4Family>(
        filter, src_ip, dst_ip, protocol, src_port, dst_port, dscp, extra,
    )
}

#[inline]
fn capture_input_filter_policers_v6(
    filter: &Filter,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
    extra: TermMatchExtra<'_>,
) -> CachedThreeColorPolicers {
    capture_input_filter_policers_family::<V6Family>(
        filter, src_ip, dst_ip, protocol, src_port, dst_port, dscp, extra,
    )
}

/// #7992: the cache-replay evaluator for a caller that has NO PORTS AT ALL.
///
/// It takes no port arguments, which is the point: the FLOWLESS arm of
/// `resolve_cached_cos_tx_selection_impl` used to call the ported entry point
/// with literal `0, 0`, and literal zero is not "no port" — it is a port value
/// that a term can match on. `destination-port-except 22` matches everything
/// that is not 22, and 0 is not 22, so the exception matched and an egress
/// `then discard` fired on a packet whose real port was excepted (#7174 C19,
/// second reachability path).
///
/// The arm's own comment argued this was safe because "a port-BEARING term never
/// matches (no spurious drop)". That is true of `from destination-port 22` and
/// FALSE of the except form — a claim correct for the case its author had in
/// mind that silently generalised to the case where it inverts.
///
/// Removing the parameters rather than passing a flag is deliberate: it makes
/// the defect unrepresentable at this call site instead of relying on the next
/// caller to pass the right bool.
pub(crate) fn evaluate_filter_ref_tx_selection_cached_portless(
    filter: &Filter,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: u8,
    dscp: u8,
) -> CachedTxSelectionFilterResult {
    match (src_ip, dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            evaluate_filter_ref_tx_selection_cached_v4(filter, src, dst, protocol, 0, 0, dscp, true)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            evaluate_filter_ref_tx_selection_cached_v6(filter, src, dst, protocol, 0, 0, dscp, true)
        }
        _ => CachedTxSelectionFilterResult::default(),
    }
}


#[inline]
fn capture_input_filter_counters_v6(
    filter: &Filter,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
    dscp: u8,
) -> CachedFilterCounters {
    capture_input_filter_counters_family::<V6Family>(
        filter, src_ip, dst_ip, protocol, src_port, dst_port, dscp,
    )
}
