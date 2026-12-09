//! #19232: worker-local, lock-free, zero-allocation aggregate neighbor-probe
//! budget (RFC 6583 defense).
//!
//! ## Why
//! Prior to #19232, every `MissingNeighbor` probe throttle in `userspace-dp`
//! was keyed solely by `(ifindex, next_hop)` (`resolver_enqueue_throttle`,
//! `pending_neigh`, `neg_neigh_cache`). A single permitted sender sweeping
//! distinct unused addresses in a connected `/64` (or `/24`) bypassed every
//! per-key throttle, drove unbounded synchronous `trigger_kernel_arp_probe`
//! syscalls on the AF_XDP worker thread, and flooded the Linux kernel neighbor
//! table past `gc_thresh3` (default 1024 per family), causing `RTM_DELNEIGH`
//! GC evictions of active gateways.
//!
//! ## What this bounds
//! Each worker (and the shared on-demand resolver thread) owns a fixed-size,
//! single-`Box` [`NeighborProbeBudget`] with zero heap allocations after
//! construction and zero cross-core atomics on packet admission (worker-local
//! drop deltas flush to `ResolverCounters::probe_budget_drops` once per tick):
//!
//! 1. **Per-`(ifindex, family)` token-bucket rate limit** for non-priority
//!    on-link destinations (`NEIGH_PROBE_BUDGET_BURST = 16`,
//!    `NEIGH_PROBE_BUDGET_RATE_PER_SEC = 16` probes/sec per worker). Bounds
//!    synchronous raw-socket syscall overhead on the AF_XDP poll loop and
//!    bounds `NUD_INCOMPLETE` creation rate in the kernel.
//! 2. **Per-`(ifindex, family)` outstanding-unresolved destination cap**
//!    (`NEIGH_PROBE_OUTSTANDING_CAP = 32` distinct unresolved IPs per worker,
//!    5 s TTL, enforced for both initial and retry probes). Resolved hosts
//!    immediately reclaim their slot via [`NeighborProbeBudget::mark_resolved`],
//!    so legitimate live hosts resolve at high rate while an unreachable `/64`
//!    sweep cannot push the kernel neighbor table anywhere near even Linux's
//!    default `gc_thresh2 = 512` / `gc_thresh3 = 1024`.
//! 3. **Isolated priority budget for configured next-hops, fabric peers, and
//!    resolved tunnel outer next-hops** (`ForwardingState::priority_neighbor_keys`,
//!    precomputed once per snapshot build). Priority keys consume from their own
//!    dedicated bucket and NEVER compete with normal on-link scan traffic for
//!    tokens or outstanding slots, guaranteeing an on-link scan can never starve
//!    gateway or fabric resolution.

use super::neighbor::{monotonic_nanos, trigger_kernel_arp_probe};
use super::neighbor_resolver::NeighborResolver;
use super::sharded_neighbor::ShardedNeighborMap;
use super::forwarding_build::TunnelKind;
use super::types::ForwardingState;
use crate::ConfigSnapshot;
use std::net::{IpAddr, Ipv4Addr};

/// Fixed number of per-`(ifindex, family)` buckets tracked per worker before
/// falling back to the shared per-family overflow bucket (always fail-closed).
pub(in crate::afxdp) const NEIGH_PROBE_BUDGET_BUCKETS: usize = 32;

/// Initial burst of non-priority probes per `(ifindex, family)` per worker.
pub(in crate::afxdp) const NEIGH_PROBE_BUDGET_BURST: u32 = 16;

/// Sustained refill rate of non-priority probes per second per `(ifindex, family)` per worker.
pub(in crate::afxdp) const NEIGH_PROBE_BUDGET_RATE_PER_SEC: u64 = 16;

const NEIGH_PROBE_NS_PER_TOKEN: u64 = 1_000_000_000 / NEIGH_PROBE_BUDGET_RATE_PER_SEC;
const NEIGH_PROBE_NORMAL_MAX_TOKENS_NS: u64 =
    (NEIGH_PROBE_BUDGET_BURST as u64) * NEIGH_PROBE_NS_PER_TOKEN;

/// Hard cap on distinct unresolved non-priority destinations tracked in flight
/// per `(ifindex, family)` per worker. Keeps aggregate unresolved kernel
/// `NUD_INCOMPLETE` pressure well below Linux's default `gc_thresh2 = 512` /
/// `gc_thresh3 = 1024` across multi-worker deployments even when sysctl tuning
/// is unavailable (e.g. read-only `/proc/sys`).
pub(in crate::afxdp) const NEIGH_PROBE_OUTSTANDING_CAP: usize = 32;

/// Dwell time of an unresolved non-priority outstanding slot before expiry if
/// not resolved earlier (5 s covers kernel `NUD_INCOMPLETE` + retransmit tail).
pub(in crate::afxdp) const NEIGH_PROBE_OUTSTANDING_TTL_NS: u64 = 5_000_000_000;

/// Dedicated isolated burst and sustained rate for configured priority
/// next-hops (static/dynamic route gateways, fabric peers, tunnel outer hops)
/// per `(ifindex, family)`.
pub(in crate::afxdp) const NEIGH_PROBE_PRIORITY_BURST: u32 = 64;
pub(in crate::afxdp) const NEIGH_PROBE_PRIORITY_RATE_PER_SEC: u64 = 64;

const NEIGH_PROBE_PRIORITY_NS_PER_TOKEN: u64 = 1_000_000_000 / NEIGH_PROBE_PRIORITY_RATE_PER_SEC;
const NEIGH_PROBE_PRIORITY_MAX_TOKENS_NS: u64 =
    (NEIGH_PROBE_PRIORITY_BURST as u64) * NEIGH_PROBE_PRIORITY_NS_PER_TOKEN;

const _: () = assert!(NEIGH_PROBE_BUDGET_BURST > 0);
const _: () = assert!(NEIGH_PROBE_BUDGET_RATE_PER_SEC > 0);
const _: () = assert!(NEIGH_PROBE_OUTSTANDING_CAP >= NEIGH_PROBE_BUDGET_BURST as usize);
const _: () = assert!(NEIGH_PROBE_PRIORITY_BURST >= NEIGH_PROBE_BUDGET_BURST);

#[derive(Clone, Copy)]
struct OutstandingSlot {
    /// Interface index paired with `ip` so link-local addresses (e.g. `fe80::1`)
    /// never alias across interfaces sharing an overflow bucket.
    ifindex: i32,
    ip: IpAddr,
    /// Monotonic expiry timestamp (`0` = empty slot).
    expires_ns: u64,
}

impl Default for OutstandingSlot {
    fn default() -> Self {
        Self {
            ifindex: 0,
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            expires_ns: 0,
        }
    }
}

#[derive(Clone, Copy)]
struct ProbeBucket {
    /// `0` = unused bucket slot.
    ifindex: i32,
    is_v6: bool,
    normal_initialized: bool,
    priority_initialized: bool,
    normal_tokens_ns: u64,
    normal_last_ns: u64,
    priority_tokens_ns: u64,
    priority_last_ns: u64,
    last_used_ns: u64,
    outstanding: [OutstandingSlot; NEIGH_PROBE_OUTSTANDING_CAP],
}

impl Default for ProbeBucket {
    fn default() -> Self {
        Self {
            ifindex: 0,
            is_v6: false,
            normal_initialized: false,
            priority_initialized: false,
            normal_tokens_ns: 0,
            normal_last_ns: 0,
            priority_tokens_ns: 0,
            priority_last_ns: 0,
            last_used_ns: 0,
            outstanding: [OutstandingSlot::default(); NEIGH_PROBE_OUTSTANDING_CAP],
        }
    }
}

impl ProbeBucket {
    fn reset_for(&mut self, ifindex: i32, is_v6: bool, now_ns: u64) {
        *self = Self::default();
        self.ifindex = ifindex;
        self.is_v6 = is_v6;
        self.last_used_ns = now_ns;
    }

    fn is_idle(&self, now_ns: u64) -> bool {
        self.ifindex != 0
            && now_ns.saturating_sub(self.last_used_ns) >= NEIGH_PROBE_OUTSTANDING_TTL_NS
            && self
                .outstanding
                .iter()
                .all(|slot| slot.expires_ns <= now_ns)
    }

    fn has_outstanding(&self, key: (i32, IpAddr), now_ns: u64) -> bool {
        self.outstanding
            .iter()
            .any(|slot| slot.expires_ns > now_ns && slot.ifindex == key.0 && slot.ip == key.1)
    }

    fn admit(
        &mut self,
        key: (i32, IpAddr),
        is_priority: bool,
        is_retry: bool,
        now_ns: u64,
    ) -> bool {
        self.last_used_ns = self.last_used_ns.max(now_ns);
        if is_priority {
            if !self.priority_initialized {
                self.priority_initialized = true;
                self.priority_tokens_ns = NEIGH_PROBE_PRIORITY_MAX_TOKENS_NS;
                self.priority_last_ns = now_ns;
            } else {
                let elapsed = now_ns.saturating_sub(self.priority_last_ns);
                self.priority_tokens_ns = self
                    .priority_tokens_ns
                    .saturating_add(elapsed)
                    .min(NEIGH_PROBE_PRIORITY_MAX_TOKENS_NS);
                self.priority_last_ns = self.priority_last_ns.max(now_ns);
            }
            if self.priority_tokens_ns < NEIGH_PROBE_PRIORITY_NS_PER_TOKEN {
                return false;
            }
            self.priority_tokens_ns -= NEIGH_PROBE_PRIORITY_NS_PER_TOKEN;
            return true;
        }

        // Non-priority on-link destination: enforce outstanding-unresolved cap
        // for BOTH initial and retry probes so a key that never passed initial
        // admission can never bypass NEIGH_PROBE_OUTSTANDING_CAP via retry.
        // Legitimate pending_neigh entries already hold `existing_idx` (their
        // 5 s TTL strictly exceeds pending_neigh_timeout_ns <= 2 s).
        let mut existing_idx: Option<usize> = None;
        let mut free_idx: Option<usize> = None;
        for (idx, slot) in self.outstanding.iter().enumerate() {
            if slot.expires_ns > now_ns {
                if slot.ifindex == key.0 && slot.ip == key.1 {
                    existing_idx = Some(idx);
                    break;
                }
            } else if free_idx.is_none() {
                free_idx = Some(idx);
            }
        }
        if existing_idx.is_none() && free_idx.is_none() {
            return false;
        }

        if !self.normal_initialized {
            self.normal_initialized = true;
            self.normal_tokens_ns = NEIGH_PROBE_NORMAL_MAX_TOKENS_NS;
            self.normal_last_ns = now_ns;
        } else {
            let elapsed = now_ns.saturating_sub(self.normal_last_ns);
            self.normal_tokens_ns = self
                .normal_tokens_ns
                .saturating_add(elapsed)
                .min(NEIGH_PROBE_NORMAL_MAX_TOKENS_NS);
            self.normal_last_ns = self.normal_last_ns.max(now_ns);
        }
        if self.normal_tokens_ns < NEIGH_PROBE_NS_PER_TOKEN {
            return false;
        }
        self.normal_tokens_ns -= NEIGH_PROBE_NS_PER_TOKEN;

        // Initial probes record/refresh the slot; retries preserve an existing
        // slot's original expiry so scheduled retries cannot extend dead dwell
        // past 5 s, while claiming a free slot only if absent.
        if !is_retry {
            if let Some(idx) = existing_idx.or(free_idx) {
                self.outstanding[idx] = OutstandingSlot {
                    ifindex: key.0,
                    ip: key.1,
                    expires_ns: now_ns.saturating_add(NEIGH_PROBE_OUTSTANDING_TTL_NS),
                };
            }
        } else if existing_idx.is_none()
            && let Some(idx) = free_idx
        {
            self.outstanding[idx] = OutstandingSlot {
                ifindex: key.0,
                ip: key.1,
                expires_ns: now_ns.saturating_add(NEIGH_PROBE_OUTSTANDING_TTL_NS),
            };
        }
        true
    }

    fn mark_resolved(&mut self, key: (i32, IpAddr)) {
        for slot in &mut self.outstanding {
            if slot.expires_ns != 0 && slot.ifindex == key.0 && slot.ip == key.1 {
                slot.expires_ns = 0;
            }
        }
    }
}

/// Outcome of a budgeted kernel neighbor probe attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum ProbeAttemptOutcome {
    /// Budget admitted the probe and `trigger_kernel_arp_probe` succeeded.
    Probed,
    /// Refused by the aggregate rate or outstanding-unresolved budget.
    BudgetDenied,
    /// Interface name unavailable or kernel socket probe failed.
    SkippedOrFailed,
}

struct NeighborProbeBudgetInner {
    buckets: [ProbeBucket; NEIGH_PROBE_BUDGET_BUCKETS],
    overflow_v4: ProbeBucket,
    overflow_v6: ProbeBucket,
}

/// Worker-local (or resolver-thread-local) aggregate neighbor probe budget.
/// All bucket state lives inside a single `Box` so `BindingWorker` grows by
/// only one pointer + two worker-local `u64` counters; packet-path admission
/// performs zero heap allocations and zero cross-core atomics.
pub(in crate::afxdp) struct NeighborProbeBudget {
    inner: Box<NeighborProbeBudgetInner>,
    throttled_drops: u64,
    unflushed_drops: u64,
}

impl NeighborProbeBudget {
    pub(in crate::afxdp) fn new() -> Self {
        Self {
            inner: Box::new(NeighborProbeBudgetInner {
                buckets: [ProbeBucket::default(); NEIGH_PROBE_BUDGET_BUCKETS],
                overflow_v4: ProbeBucket::default(),
                overflow_v6: ProbeBucket::default(),
            }),
            throttled_drops: 0,
            unflushed_drops: 0,
        }
    }

    fn bucket_for_mut(&mut self, ifindex: i32, is_v6: bool, now_ns: u64) -> &mut ProbeBucket {
        if let Some(pos) = self
            .inner
            .buckets
            .iter()
            .position(|b| b.ifindex == ifindex && b.is_v6 == is_v6)
        {
            return &mut self.inner.buckets[pos];
        }
        if let Some(pos) = self.inner.buckets.iter().position(|b| b.ifindex == 0) {
            self.inner.buckets[pos].reset_for(ifindex, is_v6, now_ns);
            return &mut self.inner.buckets[pos];
        }
        // Reclaim the least-recently-used completely idle bucket.
        let mut idle_victim: Option<(usize, u64)> = None;
        for (idx, b) in self.inner.buckets.iter().enumerate() {
            if b.is_idle(now_ns)
                && idle_victim.is_none_or(|(_, oldest)| b.last_used_ns < oldest)
            {
                idle_victim = Some((idx, b.last_used_ns));
            }
        }
        if let Some((pos, _)) = idle_victim {
            self.inner.buckets[pos].reset_for(ifindex, is_v6, now_ns);
            return &mut self.inner.buckets[pos];
        }
        if is_v6 {
            &mut self.inner.overflow_v6
        } else {
            &mut self.inner.overflow_v4
        }
    }

    /// Decide whether a kernel neighbor probe for `key = (ifindex, target)` may
    /// fire at `now_ns`. `is_priority` routes configured route next-hops,
    /// fabric peers, and resolved tunnel outer hops through the isolated
    /// priority bucket so an on-link scan can never starve gateway resolution.
    pub(in crate::afxdp) fn admit(
        &mut self,
        key: (i32, IpAddr),
        is_priority: bool,
        is_retry: bool,
        now_ns: u64,
    ) -> bool {
        if key.0 <= 0 {
            return false;
        }
        let now = now_ns.max(1);
        let is_v6 = key.1.is_ipv6();
        let admitted = self
            .bucket_for_mut(key.0, is_v6, now)
            .admit(key, is_priority, is_retry, now);
        if !admitted {
            self.throttled_drops = self.throttled_drops.saturating_add(1);
            self.unflushed_drops = self.unflushed_drops.saturating_add(1);
        }
        admitted
    }

    /// True iff `key` currently occupies an unexpired non-priority outstanding
    /// slot in either its primary bucket or the family overflow bucket.
    pub(in crate::afxdp) fn has_outstanding(&self, key: (i32, IpAddr), now_ns: u64) -> bool {
        if key.0 <= 0 {
            return false;
        }
        let now = now_ns.max(1);
        let is_v6 = key.1.is_ipv6();
        if let Some(bucket) = self
            .inner
            .buckets
            .iter()
            .find(|b| b.ifindex == key.0 && b.is_v6 == is_v6)
            && bucket.has_outstanding(key, now)
        {
            return true;
        }
        if is_v6 {
            self.inner.overflow_v6.has_outstanding(key, now)
        } else {
            self.inner.overflow_v4.has_outstanding(key, now)
        }
    }

    /// Release an outstanding-unresolved slot once `key` has resolved so live
    /// on-link hosts immediately free budget for subsequent legitimate hosts.
    /// Clears both any primary bucket and the family overflow bucket to handle
    /// interface migration from overflow into a reclaimed primary bucket.
    pub(in crate::afxdp) fn mark_resolved(&mut self, key: (i32, IpAddr)) {
        if key.0 <= 0 {
            return;
        }
        let is_v6 = key.1.is_ipv6();
        if let Some(bucket) = self
            .inner
            .buckets
            .iter_mut()
            .find(|b| b.ifindex == key.0 && b.is_v6 == is_v6)
        {
            bucket.mark_resolved(key);
        }
        if is_v6 {
            self.inner.overflow_v6.mark_resolved(key);
        } else {
            self.inner.overflow_v4.mark_resolved(key);
        }
    }

    /// Flush accumulated worker-local probe-budget drop delta into the shared
    /// `ResolverCounters` once per poll tick/batch (zero per-packet atomic
    /// contention under scan floods).
    #[inline]
    pub(in crate::afxdp) fn flush_drops_to(&mut self, resolver: Option<&NeighborResolver>) {
        if self.unflushed_drops != 0 {
            let delta = std::mem::take(&mut self.unflushed_drops);
            if let Some(resolver) = resolver {
                resolver.record_probe_budget_drops(delta);
            }
        }
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn throttled_drops(&self) -> u64 {
        self.throttled_drops
    }
}

/// Populate `ForwardingState::priority_neighbor_keys` once per snapshot build
/// from:
///  1. All configured/FIB IPv4 and IPv6 route next-hops (`tunnel_endpoint_id == 0`),
///  2. All resolved `state.fabrics` AND all configured `snapshot.fabrics`
///     (including peers whose MAC is not yet resolved at build time), and
///  3. All resolved on-link GRE and WireGuard tunnel outer transport next-hops.
/// Cardinality is strictly config/FIB-gateway bounded.
pub(in crate::afxdp) fn populate_priority_neighbor_keys(
    snapshot: &ConfigSnapshot,
    state: &mut ForwardingState,
) {
    state.priority_neighbor_keys.clear();
    for routes in state.routes_v4.values() {
        for route in routes {
            for nh in &route.next_hops {
                if nh.tunnel_endpoint_id == 0
                    && nh.ifindex > 0
                    && let Some(gw) = nh.next_hop
                {
                    state
                        .priority_neighbor_keys
                        .insert((nh.ifindex, IpAddr::V4(gw)));
                }
            }
        }
    }
    for routes in state.routes_v6.values() {
        for route in routes {
            for nh in &route.next_hops {
                if nh.tunnel_endpoint_id == 0
                    && nh.ifindex > 0
                    && let Some(gw) = nh.next_hop
                {
                    state
                        .priority_neighbor_keys
                        .insert((nh.ifindex, IpAddr::V6(gw)));
                }
            }
        }
    }
    for fabric in &state.fabrics {
        if fabric.parent_ifindex > 0 {
            state
                .priority_neighbor_keys
                .insert((fabric.parent_ifindex, fabric.peer_addr));
        }
        if fabric.overlay_ifindex > 0 {
            state
                .priority_neighbor_keys
                .insert((fabric.overlay_ifindex, fabric.peer_addr));
        }
    }
    // Include raw snapshot fabrics so an initially-unresolved fabric peer (not
    // yet admitted into `state.fabrics`) still gets priority probe isolation.
    for fabric in &snapshot.fabrics {
        let Ok(peer_addr) = fabric.peer_address.parse::<IpAddr>() else {
            continue;
        };
        if fabric.parent_ifindex > 0 {
            state
                .priority_neighbor_keys
                .insert((fabric.parent_ifindex, peer_addr));
        }
        if fabric.overlay_ifindex > 0 {
            state
                .priority_neighbor_keys
                .insert((fabric.overlay_ifindex, peer_addr));
        }
    }
    // Include resolved GRE and WireGuard outer transport next-hops so an
    // on-link tunnel peer on a connected subnet is never starved by a scan.
    let mut tunnel_outer_keys: Vec<(i32, IpAddr)> = Vec::new();
    for (&id, endpoint) in &state.tunnel_endpoints {
        match endpoint.kind {
            TunnelKind::Gre => {
                if let Some(outer) =
                    crate::afxdp::forwarding::resolve_tunnel_outer(state, None, id, 0)
                    && outer.resolution.egress_ifindex > 0
                    && let Some(hop) = outer.resolution.next_hop
                {
                    tunnel_outer_keys.push((outer.resolution.egress_ifindex, hop));
                }
            }
            TunnelKind::WireGuard => {
                for peer in &endpoint.wg_peers {
                    let Some(peer_endpoint) = peer.endpoint else {
                        continue;
                    };
                    let outer = crate::afxdp::forwarding::lookup_forwarding_resolution_inner(
                        state,
                        None,
                        peer_endpoint.ip(),
                        Some(&endpoint.transport_table),
                    )
                    .resolution;
                    if outer.egress_ifindex > 0
                        && let Some(hop) = outer.next_hop
                    {
                        tunnel_outer_keys.push((outer.egress_ifindex, hop));
                    }
                }
            }
            TunnelKind::Unknown => {}
        }
    }
    for key in tunnel_outer_keys {
        state.priority_neighbor_keys.insert(key);
    }
}

/// Canonical worker-side budgeted kernel neighbor probe helper (#19232).
/// Checks interface name resolution, enforces the per-`(ifindex, family)`
/// aggregate rate & outstanding-unresolved budget (with priority isolation for
/// configured gateways / fabric peers / tunnel outer hops) with zero per-packet
/// atomic contention, and fires `trigger_kernel_arp_probe` + records the
/// solicitation token on success.
pub(in crate::afxdp) fn try_trigger_budgeted_kernel_probe(
    budget: &mut NeighborProbeBudget,
    forwarding: &ForwardingState,
    dynamic_neighbors: &ShardedNeighborMap,
    key: (i32, IpAddr),
    is_retry: bool,
    now_ns: u64,
) -> ProbeAttemptOutcome {
    let Some(name) = forwarding.ifindex_to_name.get(&key.0).map(String::as_str) else {
        return ProbeAttemptOutcome::SkippedOrFailed;
    };
    let is_priority = forwarding.is_priority_neighbor_key(&key);
    if !budget.admit(key, is_priority, is_retry, now_ns) {
        return ProbeAttemptOutcome::BudgetDenied;
    }
    if trigger_kernel_arp_probe(name, key.0, key.1) {
        dynamic_neighbors.record_neighbor_probe(key, monotonic_nanos());
        ProbeAttemptOutcome::Probed
    } else {
        ProbeAttemptOutcome::SkippedOrFailed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    const T0: u64 = 10_000_000_000;

    fn v6_host(idx: u32) -> (i32, IpAddr) {
        (
            12,
            IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0xdb8,
                0xef00,
                0,
                0,
                0,
                (idx >> 16) as u16,
                (idx & 0xffff) as u16,
            )),
        )
    }

    #[test]
    fn normal_burst_and_outstanding_cap_bound_slash64_sweep_19232() {
        let mut budget = NeighborProbeBudget::new();
        let mut admitted_t0 = 0usize;
        for i in 1..=2000u32 {
            if budget.admit(v6_host(i), false, false, T0) {
                admitted_t0 += 1;
            }
        }
        assert_eq!(admitted_t0, NEIGH_PROBE_BUDGET_BURST as usize);
        assert_eq!(budget.throttled_drops(), (2000 - admitted_t0) as u64);

        let mut admitted_total = admitted_t0;
        for step in 1..=40u64 {
            let now = T0 + step * 100_000_000;
            for j in 0..50u32 {
                let idx = 10_000 + (step as u32) * 50 + j;
                if budget.admit(v6_host(idx), false, false, now) {
                    admitted_total += 1;
                }
            }
        }
        assert_eq!(
            admitted_total, NEIGH_PROBE_OUTSTANDING_CAP,
            "distinct unresolved probes inside 5 s TTL must stay capped at NEIGH_PROBE_OUTSTANDING_CAP"
        );
    }

    #[test]
    fn priority_gateway_never_starved_under_normal_sweep_19232() {
        let mut budget = NeighborProbeBudget::new();
        let gw = (12, IpAddr::V6("2001:db8:ef00::1".parse().unwrap()));

        for step in 0..30u64 {
            let now = T0 + step * 100_000_000;
            for j in 0..100u32 {
                let idx = 100 + (step as u32) * 100 + j;
                let _ = budget.admit(v6_host(idx), false, false, now);
            }
        }
        let t_check = T0 + 3_000_000_000;
        assert!(
            !budget.admit(v6_host(999_999), false, false, t_check),
            "normal scan destination must be refused when budget is saturated"
        );
        assert!(
            budget.admit(gw, true, false, t_check),
            "configured priority gateway on the same (ifindex, family) must still be admitted immediately"
        );
    }

    #[test]
    fn resolved_hosts_immediately_reclaim_outstanding_slots_19232() {
        let mut budget = NeighborProbeBudget::new();
        let mut admitted = 0usize;
        for i in 1..=100u32 {
            let now = T0 + (i as u64) * 100_000_000;
            let key = v6_host(i);
            assert!(
                budget.admit(key, false, false, now),
                "live resolved host {i} must not hit outstanding cap"
            );
            admitted += 1;
            budget.mark_resolved(key);
        }
        assert_eq!(admitted, 100);
        assert_eq!(budget.throttled_drops(), 0);
    }

    #[test]
    fn retry_does_not_bypass_outstanding_cap_and_ttl_expiry_reclaims_19232() {
        let mut budget = NeighborProbeBudget::new();
        // Saturate all 32 outstanding slots across 2.5 s (well inside 5 s TTL).
        let mut admitted = 0usize;
        for i in 1..=NEIGH_PROBE_OUTSTANDING_CAP as u32 {
            let now = T0 + (i as u64) * 70_000_000;
            assert!(budget.admit(v6_host(i), false, false, now));
            admitted += 1;
        }
        assert_eq!(admitted, NEIGH_PROBE_OUTSTANDING_CAP);

        let t_full = T0 + 3_000_000_000;
        // Retry for an already-admitted host succeeds (holds existing slot).
        assert!(
            budget.admit(v6_host(1), false, true, t_full),
            "retry for an already-admitted key must succeed while its slot is live"
        );
        // Retry for a brand-new unbudgeted host MUST NOT bypass outstanding cap!
        assert!(
            !budget.admit(v6_host(9999), false, true, t_full + 100_000_000),
            "retry for a key absent from outstanding slots must not bypass NEIGH_PROBE_OUTSTANDING_CAP"
        );

        // After 5 s TTL expires for slot 1 (and retries did NOT extend it), a
        // fresh destination reclaims the expired slot cleanly.
        let t_expired = T0 + 70_000_000 + NEIGH_PROBE_OUTSTANDING_TTL_NS + 1_000_000;
        assert!(
            budget.admit(v6_host(9999), false, false, t_expired),
            "expired outstanding slot must be reclaimed after 5 s TTL"
        );
    }

    #[test]
    fn overflow_interfaces_fail_closed_distinguish_link_local_and_reclaim_idle_19232() {
        let mut budget = NeighborProbeBudget::new();
        assert!(!budget.admit((0, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), false, false, T0));
        assert!(!budget.admit((-1, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))), false, false, T0));

        // Occupy all 32 primary IPv6 buckets at T0.
        for iface in 1..=(NEIGH_PROBE_BUDGET_BUCKETS as i32) {
            assert!(budget.admit(
                (iface, IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))),
                false,
                false,
                T0,
            ));
        }
        // Two overflow interfaces sharing fe80::1 must NOT alias in overflow_v6.
        let ll = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        assert!(budget.admit((98, ll), false, false, T0));
        assert!(budget.admit((99, ll), false, false, T0));
        assert!(budget.has_outstanding((98, ll), T0));
        assert!(budget.has_outstanding((99, ll), T0));
        budget.mark_resolved((98, ll));
        assert!(!budget.has_outstanding((98, ll), T0));
        assert!(
            budget.has_outstanding((99, ll), T0),
            "resolving fe80::1 on overflow ifindex 98 must not clear ifindex 99"
        );

        // Overflow bucket is still strictly rate-bounded.
        let mut overflow_admitted = 0usize;
        for host in 2..=200u16 {
            let ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, host));
            if budget.admit((99, ip), false, false, T0) {
                overflow_admitted += 1;
            }
        }
        assert_eq!(overflow_admitted, NEIGH_PROBE_BUDGET_BURST as usize - 2);

        // After 5 s idle TTL, an idle primary bucket is reclaimed for ifindex 99,
        // and mark_resolved clears both primary and overflow cleanly.
        let t_idle = T0 + NEIGH_PROBE_OUTSTANDING_TTL_NS + 1_000_000;
        assert!(budget.admit((99, ll), false, false, t_idle));
        assert!(budget.has_outstanding((99, ll), t_idle));
        budget.mark_resolved((99, ll));
        assert!(!budget.has_outstanding((99, ll), t_idle));
    }
}
