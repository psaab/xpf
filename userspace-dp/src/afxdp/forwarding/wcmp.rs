//! Precomputed weighted ECMP (WCMP) bucket tables for O(1) flow-consistent
//! next-hop selection (#19587).
//!
//! For multi-path routes (`candidates.len() > 1`), `build_wcmp_buckets`
//! apportions a power-of-2 bucket table (`>= 256` buckets) across the
//! candidates in exact proportion to their configured weights using the
//! Hamilton / largest-remainder method (floor of 1 bucket per candidate so no
//! path is black-holed). Candidates are ordered by stable candidate identity
//! before apportionment so reordering authored next-hops yields the identical
//! bucket table.
//!
//! At lookup time, `select_route_next_hop_with_buckets` hashes the flow key
//! into one bucket in O(1). If that bucket's candidate is live, it returns
//! immediately with zero floating-point math and zero loop over siblings,
//! while preserving surviving flow pins whenever another member fails. If the
//! bucket's candidate is down or unresolved, it falls back seamlessly to
//! weighted rendezvous (`select_route_next_hop_with_status`).

use super::*;

pub(in crate::afxdp) const WCMP_MIN_BUCKETS: usize = 256;
/// Upper bound on per-route precomputed WCMP bucket table length (`4096 * 2B = 8 KiB`).
/// Routes requiring more buckets to satisfy the weight-accuracy bound fall back
/// seamlessly to weighted rendezvous (`WcmpBucketTable::default()`) (#19732).
pub(in crate::afxdp) const WCMP_MAX_BUCKETS: usize = 4096;
/// Maximum allowed Total Variation Distance (TVD) between realized bucket
/// shares and target weight shares, in basis points (100 bps = 1.00%).
/// Using TVD instead of L-infinity prevents high-fanout tables from masking
/// large aggregate distortion across hundreds of lightweight members (#19732).
const WCMP_MAX_TVD_BPS: u128 = 100;

/// Choose the power-of-2 bucket table size for `num_candidates`.
#[inline]
pub(in crate::afxdp) fn wcmp_table_size(num_candidates: usize) -> usize {
    let mut t = WCMP_MIN_BUCKETS;
    while t < num_candidates {
        t <<= 1;
    }
    t
}

/// Choose a power-of-2 bucket table size (bounded by `WCMP_MAX_BUCKETS`) with
/// enough resolution for `weights` so mandatory floor-of-1 minimums do not
/// collapse heavy paths at exact power-of-2 fanout boundaries (#19732).
pub(in crate::afxdp) fn wcmp_table_size_for_weights(weights: &[u32]) -> Option<usize> {
    let n = weights.len();
    if n == 0 || n > WCMP_MAX_BUCKETS {
        return None;
    }
    let first = weights[0].max(1);
    let mut all_equal = true;
    let mut min_w = first;
    let mut sum = 0u64;
    for &raw in weights {
        let w = raw.max(1);
        if w != first {
            all_equal = false;
        }
        if w < min_w {
            min_w = w;
        }
        sum = sum.saturating_add(u64::from(w));
    }
    let mut t = wcmp_table_size(n);
    if !all_equal {
        while t < WCMP_MAX_BUCKETS && (t as u64).saturating_mul(u64::from(min_w)) < sum {
            t <<= 1;
        }
    }
    (t <= WCMP_MAX_BUCKETS).then_some(t)
}

fn wcmp_counts_within_error_bound(total_buckets: usize, weights: &[u32], counts: &[usize]) -> bool {
    let sum: u128 = weights.iter().map(|&w| u128::from(w.max(1))).sum();
    if sum == 0 || total_buckets == 0 {
        return false;
    }
    let t = total_buckets as u128;
    let mut total_abs_diff = 0u128;
    for (&count, &raw_w) in counts.iter().zip(weights.iter()) {
        if count == 0 {
            return false;
        }
        let lhs = (count as u128).saturating_mul(sum);
        let rhs = u128::from(raw_w.max(1)).saturating_mul(t);
        total_abs_diff = total_abs_diff.saturating_add(lhs.abs_diff(rhs));
    }
    // TVD = total_abs_diff / (2 * t * sum) <= WCMP_MAX_TVD_BPS / 10_000.
    total_abs_diff.saturating_mul(10_000)
        <= 2u128
            .saturating_mul(WCMP_MAX_TVD_BPS)
            .saturating_mul(t)
            .saturating_mul(sum)
}

/// Apportion `total_buckets` across `weights` using Hamilton / largest-remainder
/// integer arithmetic, guaranteeing at least 1 bucket per candidate and exact
/// sum `== total_buckets`.
pub(in crate::afxdp) fn wcmp_bucket_counts(total_buckets: usize, weights: &[u32]) -> Vec<usize> {
    let n = weights.len();
    if n == 0 {
        return Vec::new();
    }
    let mut counts = vec![0usize; n];
    let sum: u64 = weights.iter().map(|&w| u64::from(w.max(1))).sum();
    if sum == 0 {
        let base = total_buckets / n;
        let rem = total_buckets % n;
        for (i, c) in counts.iter_mut().enumerate() {
            *c = base + usize::from(i < rem);
        }
        return counts;
    }

    let mut remainders = vec![0u64; n];
    let mut assigned = 0usize;
    for (i, &w) in weights.iter().enumerate() {
        let num = (total_buckets as u64).saturating_mul(u64::from(w.max(1)));
        counts[i] = (num / sum) as usize;
        remainders[i] = num % sum;
        assigned += counts[i];
    }

    while assigned < total_buckets {
        let mut best = 0usize;
        for i in 1..n {
            if remainders[i] > remainders[best] {
                best = i;
            }
        }
        counts[best] += 1;
        remainders[best] = 0;
        assigned += 1;
    }

    // Floor of 1 bucket per candidate so a tiny weight is never black-holed.
    for i in 0..n {
        if counts[i] == 0 {
            let mut donor = 0usize;
            for j in 1..n {
                if counts[j] > counts[donor] {
                    donor = j;
                }
            }
            if counts[donor] > 1 {
                counts[donor] -= 1;
                counts[i] = 1;
            }
        }
    }
    counts
}

/// Build a candidate-identity-ordered WCMP bucket table for a multi-path route.
/// Single-path routes return an empty table (zero allocation).
#[cfg(test)]
pub(in crate::afxdp) fn build_wcmp_buckets<T>(
    candidates: &[T],
    candidate_id: impl Fn(&T) -> u64,
    weight_of: impl Fn(&T) -> u32,
) -> WcmpBucketTable {
    build_wcmp_buckets_with_previous(candidates, None, candidate_id, weight_of)
}

/// #20103: build a WCMP bucket table while preserving surviving candidates'
/// bucket ownership from `previous` (if present). Removing one or more members
/// leaves every surviving candidate's bucket assignments untouched in place
/// (`0` survivor flow movement) and reassigns only the vacated buckets to
/// satisfy the exact Hamilton/TVD-bounded weight counts.
pub(in crate::afxdp) fn build_wcmp_buckets_with_previous<T>(
    candidates: &[T],
    previous: Option<(&[T], &WcmpBucketTable)>,
    candidate_id: impl Fn(&T) -> u64,
    weight_of: impl Fn(&T) -> u32,
) -> WcmpBucketTable {
    if candidates.len() < 2 || candidates.len() > usize::from(u16::MAX) {
        return WcmpBucketTable::default();
    }
    let mut ordered: Vec<(u64, usize, u32)> = candidates
        .iter()
        .enumerate()
        .map(|(idx, c)| (candidate_id(c), idx, weight_of(c).max(1)))
        .collect();
    ordered.sort_unstable_by_key(|&(id, idx, _)| (id, idx));

    let weights: Vec<u32> = ordered.iter().map(|&(_, _, w)| w).collect();
    let Some(mut table_size) = wcmp_table_size_for_weights(&weights) else {
        return WcmpBucketTable::default();
    };
    // #20608: when migrating from a valid prior power-of-two table, retain at
    // least `prev_len` (within `WCMP_MAX_BUCKETS`) so survivor buckets at `i`
    // and `i + new_len` never alias onto one slot under a smaller hash mask.
    if let Some((_, prev_table)) = previous {
        let prev_len = prev_table.as_slice().len();
        if prev_len > table_size && prev_len <= WCMP_MAX_BUCKETS && prev_len.is_power_of_two() {
            table_size = prev_len;
        }
    }
    let mut counts = wcmp_bucket_counts(table_size, &weights);
    while !wcmp_counts_within_error_bound(table_size, &weights, &counts) {
        if table_size >= WCMP_MAX_BUCKETS {
            return WcmpBucketTable::default();
        }
        table_size <<= 1;
        counts = wcmp_bucket_counts(table_size, &weights);
    }

    if let Some((prev_candidates, prev_table)) = previous {
        let prev_slice = prev_table.as_slice();
        let prev_len = prev_slice.len();
        if prev_len > 0 && prev_len.is_power_of_two() {
            let mut id_to_slot: FastMap<u64, usize> =
                FastMap::with_capacity_and_hasher(ordered.len(), Default::default());
            for (slot, &(id, _, _)) in ordered.iter().enumerate() {
                id_to_slot.entry(id).or_insert(slot);
            }
            const UNASSIGNED: u16 = u16::MAX;
            let mut buckets = vec![UNASSIGNED; table_size];
            let mut kept = vec![0usize; ordered.len()];
            let prev_mask = prev_len - 1;
            for (b, bucket_slot) in buckets.iter_mut().enumerate() {
                let prev_idx = prev_slice[b & prev_mask] as usize;
                if let Some(prev_cand) = prev_candidates.get(prev_idx) {
                    let prev_id = candidate_id(prev_cand);
                    if let Some(&slot) = id_to_slot.get(&prev_id) {
                        if kept[slot] < counts[slot] {
                            *bucket_slot = ordered[slot].1 as u16;
                            kept[slot] += 1;
                        }
                    }
                }
            }
            // Collect only slots still needing buckets so reassignment stays O(vacated * deficit_slots).
            let mut deficit_slots: Vec<usize> = (0..ordered.len())
                .filter(|&s| kept[s] < counts[s])
                .collect();
            for (b, bucket_slot) in buckets.iter_mut().enumerate() {
                if *bucket_slot != UNASSIGNED {
                    continue;
                }
                let mut best_pos = 0usize;
                let mut best_score = 0u64;
                for (pos, &slot) in deficit_slots.iter().enumerate() {
                    let seed = (b as u64)
                        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                        ^ ordered[slot].0;
                    let score = ecmp_hash_bytes(seed);
                    if pos == 0 || score > best_score {
                        best_score = score;
                        best_pos = pos;
                    }
                }
                let chosen = deficit_slots[best_pos];
                *bucket_slot = ordered[chosen].1 as u16;
                kept[chosen] += 1;
                if kept[chosen] == counts[chosen] {
                    deficit_slots.swap_remove(best_pos);
                }
            }
            debug_assert_eq!(kept, counts);
            return WcmpBucketTable::from_buckets(buckets);
        }
    }

    let mut buckets = Vec::with_capacity(table_size);
    for (slot, &(_, orig_idx, _)) in ordered.iter().enumerate() {
        let count = counts[slot];
        for _ in 0..count {
            buckets.push(orig_idx as u16);
        }
    }
    debug_assert_eq!(buckets.len(), table_size);
    WcmpBucketTable::from_buckets(buckets)
}

#[cfg(test)]
pub(in crate::afxdp) fn build_wcmp_buckets_v4(candidates: &[RouteNextHopV4]) -> WcmpBucketTable {
    build_wcmp_buckets(candidates, ecmp_candidate_id_v4, |nh| nh.weight)
}

pub(in crate::afxdp) fn build_wcmp_buckets_v4_with_previous(
    candidates: &[RouteNextHopV4],
    previous: Option<(&[RouteNextHopV4], &WcmpBucketTable)>,
) -> WcmpBucketTable {
    build_wcmp_buckets_with_previous(candidates, previous, ecmp_candidate_id_v4, |nh| nh.weight)
}

pub(in crate::afxdp) fn build_wcmp_buckets_v6_with_previous(
    candidates: &[RouteNextHopV6],
    previous: Option<(&[RouteNextHopV6], &WcmpBucketTable)>,
) -> WcmpBucketTable {
    build_wcmp_buckets_with_previous(candidates, previous, ecmp_candidate_id_v6, |nh| nh.weight)
}

/// #20787: single-pass predecessor route index keyed by `(prefix_key, preference)`
/// so warm forwarding snapshot rebuilds look up each weighted prefix in O(1)
/// instead of linearly rescanning `previous.routes_*[table]` for every route.
/// Preserves exact previous route order inside each `(prefix_key, preference)` slot
/// for overlapping preference tiers.
pub(in crate::afxdp) struct WcmpPrevRouteIndex<'a, K: Eq + std::hash::Hash, N> {
    by_key: FastMap<(K, i32), smallvec::SmallVec<[(&'a [N], &'a WcmpBucketTable); 1]>>,
}

impl<'a, K: Copy + Eq + std::hash::Hash, N> WcmpPrevRouteIndex<'a, K, N> {
    fn build<R>(
        prev_routes: &'a [R],
        prefix_key_of: impl Fn(&R) -> K,
        pref_of: impl Fn(&R) -> i32,
        has_wcmp: impl Fn(&R) -> bool,
        next_hops_of: impl Fn(&'a R) -> &'a [N],
        wcmp_at: impl Fn(usize) -> Option<&'a WcmpBucketTable>,
    ) -> Self {
        let mut by_key: FastMap<(K, i32), smallvec::SmallVec<[(&'a [N], &'a WcmpBucketTable); 1]>> =
            FastMap::default();
        for (pidx, pr) in prev_routes.iter().enumerate() {
            if !has_wcmp(pr) {
                continue;
            }
            if let Some(buckets) = wcmp_at(pidx) {
                by_key
                    .entry((prefix_key_of(pr), pref_of(pr)))
                    .or_default()
                    .push((next_hops_of(pr), buckets));
            }
        }
        Self { by_key }
    }

    pub(in crate::afxdp) fn find_matching(
        &self,
        prefix_key: K,
        preference: i32,
        new_next_hops: &[N],
        candidate_id: impl Fn(&N) -> u64,
        mut visits: Option<&mut usize>,
    ) -> Option<(&'a [N], &'a WcmpBucketTable)> {
        let candidates = self.by_key.get(&(prefix_key, preference))?;
        for &(prev_nhs, prev_buckets) in candidates {
            if let Some(v) = visits.as_deref_mut() {
                *v += 1;
            }
            let overlaps = prev_nhs.iter().any(|pnh| {
                let pid = candidate_id(pnh);
                new_next_hops.iter().any(|nh| candidate_id(nh) == pid)
            });
            if overlaps {
                return Some((prev_nhs, prev_buckets));
            }
        }
        None
    }
}

#[inline(always)]
fn wcmp_prefix_key_v4(prefix: PrefixV4) -> (u32, u8) {
    (prefix.network_u32(), prefix.prefix_len())
}

#[inline(always)]
fn wcmp_prefix_key_v6(prefix: PrefixV6) -> (u128, u8) {
    (prefix.network_u128(), prefix.prefix_len())
}

impl<'a> WcmpPrevRouteIndex<'a, (u32, u8), RouteNextHopV4> {
    pub(in crate::afxdp) fn build_v4(table: &str, previous: &'a ForwardingState) -> Option<Self> {
        let prs = previous.routes_v4.get(table)?;
        Some(Self::build(
            prs,
            |pr| wcmp_prefix_key_v4(pr.prefix),
            |pr| pr.preference,
            |pr| pr.has_wcmp(),
            |pr| pr.next_hops.as_slice(),
            |pidx| previous.parity.wcmp_v4_at(table, pidx),
        ))
    }
}

impl<'a> WcmpPrevRouteIndex<'a, (u128, u8), RouteNextHopV6> {
    pub(in crate::afxdp) fn build_v6(table: &str, previous: &'a ForwardingState) -> Option<Self> {
        let prs = previous.routes_v6.get(table)?;
        Some(Self::build(
            prs,
            |pr| wcmp_prefix_key_v6(pr.prefix),
            |pr| pr.preference,
            |pr| pr.has_wcmp(),
            |pr| pr.next_hops.as_slice(),
            |pidx| previous.parity.wcmp_v6_at(table, pidx),
        ))
    }
}

pub(in crate::afxdp) fn build_wcmp_buckets_v4_for_route_indexed(
    route: &RouteEntryV4,
    prev_index: Option<&WcmpPrevRouteIndex<'_, (u32, u8), RouteNextHopV4>>,
    visits: Option<&mut usize>,
) -> WcmpBucketTable {
    let prev = prev_index.and_then(|idx| {
        idx.find_matching(
            wcmp_prefix_key_v4(route.prefix),
            route.preference,
            &route.next_hops,
            ecmp_candidate_id_v4,
            visits,
        )
    });
    build_wcmp_buckets_v4_with_previous(&route.next_hops, prev)
}

pub(in crate::afxdp) fn build_wcmp_buckets_v6_for_route_indexed(
    route: &RouteEntryV6,
    prev_index: Option<&WcmpPrevRouteIndex<'_, (u128, u8), RouteNextHopV6>>,
    visits: Option<&mut usize>,
) -> WcmpBucketTable {
    let prev = prev_index.and_then(|idx| {
        idx.find_matching(
            wcmp_prefix_key_v6(route.prefix),
            route.preference,
            &route.next_hops,
            ecmp_candidate_id_v6,
            visits,
        )
    });
    build_wcmp_buckets_v6_with_previous(&route.next_hops, prev)
}

/// O(1) bucket-indexed WCMP selection with seamless weighted-rendezvous
/// fallback when the selected bucket's member is down or unresolved.
#[inline]
pub(in crate::afxdp) fn select_route_next_hop_with_buckets<'a, T: Copy>(
    candidates: &'a [T],
    buckets: Option<&WcmpBucketTable>,
    flow_hash: u64,
    candidate_id: impl Fn(&T) -> u64,
    weight_of: impl Fn(&T) -> u32,
    is_live: impl Fn(&T) -> bool,
    is_drivable: impl Fn(&T) -> bool,
) -> Option<(&'a T, bool)> {
    if let Some(idx) = buckets.and_then(|b| b.pick_index(ecmp_hash_bytes(flow_hash))) {
        if let Some(candidate) = candidates.get(idx) {
            if is_live(candidate) {
                return Some((candidate, true));
            }
        }
    }
    select_route_next_hop_with_status(
        candidates,
        flow_hash,
        candidate_id,
        weight_of,
        is_live,
        is_drivable,
    )
}
