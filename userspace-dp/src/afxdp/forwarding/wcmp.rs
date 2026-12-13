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

/// Choose the power-of-2 bucket table size for `num_candidates`.
#[inline]
pub(in crate::afxdp) fn wcmp_table_size(num_candidates: usize) -> usize {
    let mut t = WCMP_MIN_BUCKETS;
    while t < num_candidates {
        t <<= 1;
    }
    t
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
pub(in crate::afxdp) fn build_wcmp_buckets<T>(
    candidates: &[T],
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

    let table_size = wcmp_table_size(ordered.len());
    let weights: Vec<u32> = ordered.iter().map(|&(_, _, w)| w).collect();
    let counts = wcmp_bucket_counts(table_size, &weights);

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

pub(in crate::afxdp) fn build_wcmp_buckets_v4(candidates: &[RouteNextHopV4]) -> WcmpBucketTable {
    build_wcmp_buckets(candidates, ecmp_candidate_id_v4, |nh| nh.weight)
}

pub(in crate::afxdp) fn build_wcmp_buckets_v6(candidates: &[RouteNextHopV6]) -> WcmpBucketTable {
    build_wcmp_buckets(candidates, ecmp_candidate_id_v6, |nh| nh.weight)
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
