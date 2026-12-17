//! FIB / neighbor / fabric population for `build_forwarding_state`.
//!
//! Owns:
//!
//! - [`sort_connected`] — sort `state.connected_v[46]` by prefix length.
//! - [`populate_routes`] — walk `snapshot.routes`, push into
//!   `state.routes_v[46]` keyed by canonical table name.
//! - [`sort_routes`] — sort each route table by prefix length.
//! - [`populate_neighbors`] — copy usable neighbors into
//!   `state.neighbors`.
//! - [`populate_fabrics`] — append `FabricLink` entries to
//!   `state.fabrics`, resolving local + peer MACs through
//!   [`IfaceIndex`] and the populated `state.neighbors` map.
//!
//! Also hosts private route-target resolution helpers used while building FIB rows.

use super::super::*;
use super::interfaces::IfaceIndex;
use crate::RouteSnapshot;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_LEAK_INCARNATION: AtomicU64 = AtomicU64::new(1);

// #16130: diff-verified twin pairs only. The normalized per-pair diffs
// published in the PR show these bodies are verbatim after folding the
// family tokens (address/prefix/next-hop types, table field, parse fn);
// they are genericized below over the `FibFamily` trait, which is
// private to this module. Pairs whose diff is NOT empty stay as two
// explicit bodies and are listed at `recursive_static_target_v4` — no
// v6-only branch is folded in here.
/// Family operations for the diff-verified FIB twin pairs (#16130).
/// Private to this module: a new family cannot be added outside
/// this file, so every generic body keeps exactly the two monomorphized
trait FibFamily: Copy {
    type Addr: Copy + Ord + std::str::FromStr;
    type Leak;
    type NextHop;

    fn parse_next_hop(spec: &str) -> (Option<Self::Addr>, Option<String>);
    fn leak_identity_matches(a: &Self::Leak, b: &Self::Leak) -> bool;
    fn leak_incarnation(leak: &Self::Leak) -> u64;
    fn leak_incarnation_mut(leak: &mut Self::Leak) -> &mut u64;
    fn resolve_target<'a>(
        next_hop: Option<Self::Addr>,
        interface: Option<&str>,
        allow_forwarding_instance_default_interface: bool,
        names: &BTreeMap<String, i32>,
        linux_names: &BTreeMap<String, i32>,
        state: &ForwardingState,
        table: &str,
        recursive_routes: &RecursiveGatewayRoutes<'a>,
        excluded_route: &RouteSnapshot,
    ) -> Vec<(Option<Self::Addr>, i32, u16, u32)>;
    fn make_next_hop(
        next_hop: Option<Self::Addr>,
        ifindex: i32,
        logical_interface_id: u64,
        tunnel_endpoint_id: u16,
        link_down: bool,
        weight: u32,
    ) -> Self::NextHop;
}

#[derive(Clone, Copy)]
struct V4Family;
#[derive(Clone, Copy)]
struct V6Family;

impl FibFamily for V4Family {
    type Addr = Ipv4Addr;
    type Leak = LeakRuleV4;
    type NextHop = RouteNextHopV4;

    fn parse_next_hop(spec: &str) -> (Option<Self::Addr>, Option<String>) {
        parse_route_next_hop_generic(spec)
    }
    fn leak_identity_matches(a: &Self::Leak, b: &Self::Leak) -> bool {
        a.prefix == b.prefix && a.next_table == b.next_table && a.rule_priority == b.rule_priority && a.post_table == b.post_table
    }
    fn leak_incarnation(leak: &Self::Leak) -> u64 {
        leak.incarnation
    }
    fn leak_incarnation_mut(leak: &mut Self::Leak) -> &mut u64 {
        &mut leak.incarnation
    }
    fn resolve_target<'a>(
        next_hop: Option<Self::Addr>,
        interface: Option<&str>,
        allow_forwarding_instance_default_interface: bool,
        names: &BTreeMap<String, i32>,
        linux_names: &BTreeMap<String, i32>,
        state: &ForwardingState,
        table: &str,
        recursive_routes: &RecursiveGatewayRoutes<'a>,
        excluded_route: &RouteSnapshot,
    ) -> Vec<(Option<Self::Addr>, i32, u16, u32)> {
        resolve_next_hop_target_v4(
            next_hop,
            interface,
            allow_forwarding_instance_default_interface,
            names,
            linux_names,
            state,
            table,
            recursive_routes,
            excluded_route,
        )
    }
    fn make_next_hop(
        next_hop: Option<Self::Addr>,
        ifindex: i32,
        logical_interface_id: u64,
        tunnel_endpoint_id: u16,
        link_down: bool,
        weight: u32,
    ) -> Self::NextHop {
        RouteNextHopV4 {
            next_hop,
            ifindex,
            logical_interface_id,
            tunnel_endpoint_id,
            link_down,
            weight,
        }
    }
}

impl FibFamily for V6Family {
    type Addr = Ipv6Addr;
    type Leak = LeakRuleV6;
    type NextHop = RouteNextHopV6;

    fn parse_next_hop(spec: &str) -> (Option<Self::Addr>, Option<String>) {
        parse_route_next_hop_generic(spec)
    }
    fn leak_identity_matches(a: &Self::Leak, b: &Self::Leak) -> bool {
        a.prefix == b.prefix && a.next_table == b.next_table && a.rule_priority == b.rule_priority && a.post_table == b.post_table
    }
    fn leak_incarnation(leak: &Self::Leak) -> u64 {
        leak.incarnation
    }
    fn leak_incarnation_mut(leak: &mut Self::Leak) -> &mut u64 {
        &mut leak.incarnation
    }
    fn resolve_target<'a>(
        next_hop: Option<Self::Addr>,
        interface: Option<&str>,
        allow_forwarding_instance_default_interface: bool,
        names: &BTreeMap<String, i32>,
        linux_names: &BTreeMap<String, i32>,
        state: &ForwardingState,
        table: &str,
        recursive_routes: &RecursiveGatewayRoutes<'a>,
        excluded_route: &RouteSnapshot,
    ) -> Vec<(Option<Self::Addr>, i32, u16, u32)> {
        resolve_next_hop_target_v6(
            next_hop,
            interface,
            allow_forwarding_instance_default_interface,
            names,
            linux_names,
            state,
            table,
            recursive_routes,
            excluded_route,
        )
    }
    fn make_next_hop(
        next_hop: Option<Self::Addr>,
        ifindex: i32,
        logical_interface_id: u64,
        tunnel_endpoint_id: u16,
        link_down: bool,
        weight: u32,
    ) -> Self::NextHop {
        RouteNextHopV6 {
            next_hop,
            ifindex,
            logical_interface_id,
            tunnel_endpoint_id,
            link_down,
            weight,
        }
    }
}

fn merge_recursive_targets<A: Copy + Ord>(
    targets: Vec<(A, i32, u16, u32)>,
) -> Vec<(A, i32, u16, u32)> {
    let mut merged = BTreeMap::new();
    for (gateway, ifindex, endpoint, weight) in targets {
        let total = merged.entry((gateway, ifindex, endpoint)).or_insert(0u32);
        *total = total.saturating_add(weight);
    }
    merged
        .into_iter()
        .map(|((gateway, ifindex, endpoint), weight)| (gateway, ifindex, endpoint, weight))
        .collect()
}

fn parse_route_next_hop_generic<A: std::str::FromStr>(spec: &str) -> (Option<A>, Option<String>) {
    let (ip_part, if_part) = if let Some((lhs, rhs)) = spec.split_once('@') {
        (lhs, rhs)
    } else {
        (spec, "")
    };
    let ip = if ip_part.is_empty() {
        None
    } else {
        ip_part.parse::<A>().ok()
    };
    let iface = if if_part.is_empty() {
        None
    } else {
        Some(if_part.to_string())
    };
    (ip, iface)
}

/// #9951: retain a leak's incarnation across a config rebuild when the exact
/// rule remains. A rule absent from the previous state receives a fresh
/// process-local incarnation, so remove -> re-add cannot resurrect sessions
/// that still carry the removed rule's stamp.
fn assign_leak_incarnations_for<F: FibFamily>(
    leaks_by_table: &mut FastMap<String, Vec<F::Leak>>,
    previous: Option<&FastMap<String, Vec<F::Leak>>>,
) {
    for (table, leaks) in leaks_by_table {
        let old = previous.and_then(|prev| prev.get(table));
        for leak in leaks {
            let retained = old.and_then(|rules| {
                rules
                    .iter()
                    .find(|candidate| F::leak_identity_matches(candidate, leak))
                    .map(|candidate| F::leak_incarnation(candidate))
            });
            *F::leak_incarnation_mut(leak) =
                retained.unwrap_or_else(|| NEXT_LEAK_INCARNATION.fetch_add(1, Ordering::Relaxed));
        }
    }
}

/// #9951: retain a leak's incarnation across a config rebuild when the exact
/// rule remains. A rule absent from the previous state receives a fresh
/// process-local incarnation, so remove -> re-add cannot resurrect sessions
/// that still carry the removed rule's stamp.
pub(super) fn assign_leak_incarnations(
    state: &mut ForwardingState,
    previous: Option<&ForwardingState>,
) {
    assign_leak_incarnations_for::<V4Family>(
        &mut state.leak_rules_v4,
        previous.map(|prev| &prev.leak_rules_v4),
    );
    assign_leak_incarnations_for::<V6Family>(
        &mut state.leak_rules_v6,
        previous.map(|prev| &prev.leak_rules_v6),
    );
}

/// #9951: build the per-incarnation liveness index once per forwarding
/// snapshot so established-session hits do not scan every source-table rule.
pub(super) fn rebuild_leak_incarnation_indexes(state: &mut ForwardingState) {
    state.leak_incarnations_v4.clear();
    state.leak_incarnations_v6.clear();
    for leaks in state.leak_rules_v4.values() {
        for leak in leaks {
            if leak.incarnation != 0 {
                state
                    .leak_incarnations_v4
                    .entry(leak.incarnation)
                    .or_default()
                    .push(leak.prefix);
            }
        }
    }
    for leaks in state.leak_rules_v6.values() {
        for leak in leaks {
            if leak.incarnation != 0 {
                state
                    .leak_incarnations_v6
                    .entry(leak.incarnation)
                    .or_default()
                    .push(leak.prefix);
            }
        }
    }
}
pub(super) fn sort_connected(state: &mut ForwardingState) {
    // #19171: transit rows tie-break equal lengths to the LOWEST ifindex too,
    // the canonical rule `connected_lpm_ifindex` (#17053) and the peer-owned
    // list below already use. Peer-owned rows now live in transit, so a
    // gateway binding or lookup between equal-length rows never depends on
    // snapshot row order (before: a stable sort kept snapshot order).
    state.connected_v4.sort_by(|a, b| {
        b.prefix
            .prefix_len()
            .cmp(&a.prefix.prefix_len())
            .then(a.ifindex.cmp(&b.ifindex))
    });
    state.connected_v6.sort_by(|a, b| {
        b.prefix
            .prefix_len()
            .cmp(&a.prefix.prefix_len())
            .then(a.ifindex.cmp(&b.ifindex))
    });
    // #18517: equal-length peer-owned rows tie-break to the LOWEST ifindex
    // (the #10645/#17053 canonical rule), so the bound egress never depends
    // on snapshot row order.
    state.connected_v4_peer_owned.sort_by(|a, b| {
        b.prefix
            .prefix_len()
            .cmp(&a.prefix.prefix_len())
            .then(a.ifindex.cmp(&b.ifindex))
    });
    state.connected_v6_peer_owned.sort_by(|a, b| {
        b.prefix
            .prefix_len()
            .cmp(&a.prefix.prefix_len())
            .then(a.ifindex.cmp(&b.ifindex))
    });
}

/// Reject a numeric next-hop literal that the family-specific parser below
/// would otherwise turn into `(None, None)` (or an interface-only path).
/// Non-IP tokens and explicit interface-only forms retain their existing
/// parsing behavior. Negative and next-table routes do not use an IP gateway.
fn validate_route_next_hop_family(
    route: &RouteSnapshot,
    is_ipv6: bool,
) -> Result<(), crate::policy::SnapshotIntegrityError> {
    if route.discard || !route.next_table.is_empty() {
        return Ok(());
    }
    for next_hop in &route.next_hops {
        let ip_part = next_hop
            .split_once('@')
            .map_or(next_hop.as_str(), |(address, _)| address);
        let Ok(address) = ip_part.parse::<IpAddr>() else {
            continue;
        };
        let mismatch = matches!(
            (address, is_ipv6),
            (IpAddr::V4(_), true) | (IpAddr::V6(_), false)
        );
        if mismatch {
            return Err(
                crate::policy::SnapshotIntegrityError::RouteNextHopFamilyMismatch {
                    table: route.table.clone(),
                    destination: route.destination.clone(),
                    next_hop: next_hop.clone(),
                },
            );
        }
    }
    Ok(())
}

/// Snapshot-order-independent prefix index used during FIB construction.
/// Each route table is keyed by canonical network and prefix length, making
/// recursive longest-prefix selection bounded by the address width.
#[derive(Default)]
struct RecursiveGatewayRoutes<'a> {
    v4: BTreeMap<String, HashMap<(u32, u8), Vec<&'a RouteSnapshot>>>,
    v6: BTreeMap<String, HashMap<(u128, u8), Vec<&'a RouteSnapshot>>>,
}

#[cfg(test)]
thread_local! {
    static RECURSIVE_CANDIDATE_EXAMINATIONS: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn note_candidate_examination() {
    RECURSIVE_CANDIDATE_EXAMINATIONS.with(|count| count.set(count.get() + 1));
}

#[cfg(not(test))]
#[inline(always)]
fn note_candidate_examination() {}

#[cfg(test)]
fn candidate_examinations() -> u64 {
    RECURSIVE_CANDIDATE_EXAMINATIONS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn reset_candidate_examinations() {
    RECURSIVE_CANDIDATE_EXAMINATIONS.with(|count| count.set(0));
}

impl<'a> RecursiveGatewayRoutes<'a> {
    fn from_snapshot(snapshot: &'a ConfigSnapshot) -> Self {
        let mut index = Self::default();
        for route in &snapshot.routes {
            if let Ok(prefix) = route.destination.parse::<Ipv4Net>() {
                let prefix = PrefixV4::from_net(prefix);
                let table = canonical_route_table(&route.table, false).into_owned();
                index
                    .v4
                    .entry(table)
                    .or_default()
                    .entry((u32::from(prefix.addr()), prefix.prefix_len()))
                    .or_default()
                    .push(route);
            } else if let Ok(prefix) = route.destination.parse::<Ipv6Net>() {
                let prefix = PrefixV6::from_net(prefix);
                let table = canonical_route_table(&route.table, true).into_owned();
                index
                    .v6
                    .entry(table)
                    .or_default()
                    .entry((u128::from(prefix.addr()), prefix.prefix_len()))
                    .or_default()
                    .push(route);
            }
        }
        for prefixes in index.v4.values_mut() {
            for routes in prefixes.values_mut() {
                routes.sort_by_key(|route| route.preference);
            }
        }
        for prefixes in index.v6.values_mut() {
            for routes in prefixes.values_mut() {
                routes.sort_by_key(|route| route.preference);
            }
        }
        index
    }

    fn v4_candidates(&self, ip: Ipv4Addr, table: &str) -> Option<&[&'a RouteSnapshot]> {
        let prefixes = self.v4.get(table)?;
        let address = u32::from(ip);
        for len in (0..=32).rev() {
            note_candidate_examination();
            let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
            if let Some(routes) = prefixes.get(&(address & mask, len as u8)) {
                return Some(routes);
            }
        }
        None
    }

    fn v6_candidates(&self, ip: Ipv6Addr, table: &str) -> Option<&[&'a RouteSnapshot]> {
        let prefixes = self.v6.get(table)?;
        let address = u128::from(ip);
        for len in (0..=128).rev() {
            note_candidate_examination();
            let mask = if len == 0 {
                0
            } else {
                u128::MAX << (128 - len)
            };
            if let Some(routes) = prefixes.get(&(address & mask, len as u8)) {
                return Some(routes);
            }
        }
        None
    }
}

const MAX_RECURSIVE_STATIC_DEPTH: usize = 8;
// Limit total recursive route/gateway probes per authored next-hop. This turns
// adversarial branching route graphs into bounded, fail-closed work.
const MAX_RECURSIVE_STATIC_WORK: usize = 512;

// Recursive ECMP weights multiply along a route chain (authored weight ×
// covering-member weight). Keep that explicit policy in the u32 ABI by
// saturating on overflow; duplicate terminal paths sum with the same bound.
fn route_member_weight(route: &RouteSnapshot, index: usize) -> u32 {
    route
        .next_hop_weights
        .get(index)
        .copied()
        .filter(|weight| *weight != 0)
        .unwrap_or(1)
}

type RecursiveTargetV4 = (Ipv4Addr, i32, u16, u32);
type RecursiveTargetV6 = (Ipv6Addr, i32, u16, u32);

#[derive(Clone, Copy)]
struct RecursivePolicy {
    min_prefix_len: u8,
    allow_link_down: bool,
}

// #16130 NOT genericized: `recursive_static_target_v4`/`_v6` are not
// diff-verified twins. The v6 body carries the unicast-link-local
// recursion refusal and the `blocks_walk_up` terminal marker (returning
// `vec![(ip, 0, 0, 1)]`) with no v4 counterpart; folding either into a
// generic would hide a routing-semantics difference. Both bodies stay
// explicit, sharing only the diff-verified helpers above
// (`merge_recursive_targets`, `parse_route_next_hop_generic` via the
// family parse fns, and the generic gateway wrapper below).
fn recursive_static_target_v4<'a>(
    state: &ForwardingState,
    routes: &RecursiveGatewayRoutes<'a>,
    ip: Ipv4Addr,
    table: &str,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
    excluded_routes: &mut [Option<&'a RouteSnapshot>; MAX_RECURSIVE_STATIC_DEPTH],
    visited: &mut [Option<Ipv4Addr>; MAX_RECURSIVE_STATIC_DEPTH],
    depth: usize,
    work: &mut usize,
    policy: RecursivePolicy,
) -> Vec<RecursiveTargetV4> {
    if depth >= MAX_RECURSIVE_STATIC_DEPTH || visited[..depth].contains(&Some(ip)) || *work == 0 {
        return Vec::new();
    }
    *work -= 1;
    visited[depth] = Some(ip);
    let Some(prefixes) = routes.v4.get(table) else {
        return Vec::new();
    };
    let address = u32::from(ip);
    for prefix_len in (usize::from(policy.min_prefix_len)..=32).rev() {
        let mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        let Some(matching) = prefixes.get(&(address & mask, prefix_len as u8)) else {
            continue;
        };
        let mut offset = 0;
        while offset < matching.len() {
            while offset < matching.len()
                && excluded_routes[..=depth]
                    .iter()
                    .flatten()
                    .any(|excluded| std::ptr::eq(matching[offset], *excluded))
            {
                offset += 1;
            }
            if offset == matching.len() {
                break;
            }
            let route = matching[offset];
            offset += 1;
            if route.discard || route.reject {
                return Vec::new();
            }
            if !route.next_table.is_empty() {
                continue;
            }
            let mut expanded = Vec::new();
            for (index, spec) in route.next_hops.iter().enumerate() {
                if *work == 0 {
                    break;
                }
                *work -= 1;
                let weight = route_member_weight(route, index);
                let (gateway, interface) = parse_route_next_hop(spec);
                let allow_default_interface = gateway.is_some() || spec.starts_with('@');
                if let Some(name) = interface.as_deref() {
                    if let Some(ifindex) = explicit_ifindex_in_route_table(
                        name,
                        allow_default_interface,
                        names,
                        linux_names,
                        state,
                        table,
                    ) {
                        let endpoint = state
                            .tunnel_endpoint_by_ifindex
                            .get(&ifindex)
                            .copied()
                            .unwrap_or(0);
                        // #19229: skip a carrier-down explicit egress (or
                        // keepalive-down tunnel) during live recursion; the
                        // fallback pass (`allow_link_down`) retains it so LPM
                        // can fall back instead of collapsing to ifindex 0.
                        if policy.allow_link_down
                            || !crate::afxdp::forwarding::next_hop_link_down(
                                state, ifindex, endpoint,
                            )
                        {
                            expanded.push((gateway.unwrap_or(ip), ifindex, endpoint, weight));
                        }
                    }
                    continue;
                }
                let Some(gateway) = gateway else {
                    continue;
                };
                if let Some((ifindex, endpoint)) = infer_connected_route_target_v4_inner(
                    state,
                    gateway,
                    table,
                    policy.allow_link_down,
                ) {
                    expanded.push((gateway, ifindex, endpoint, weight));
                    continue;
                }
                let child_min_prefix_len = if !policy.allow_link_down
                    && infer_connected_route_target_v4_inner(state, gateway, table, true).is_some()
                {
                    1
                } else {
                    0
                };
                if depth + 1 < MAX_RECURSIVE_STATIC_DEPTH {
                    excluded_routes[depth + 1] = Some(route);
                }
                let children = recursive_static_target_v4(
                    state,
                    routes,
                    gateway,
                    table,
                    names,
                    linux_names,
                    excluded_routes,
                    visited,
                    depth + 1,
                    work,
                    RecursivePolicy {
                        min_prefix_len: child_min_prefix_len,
                        allow_link_down: policy.allow_link_down,
                    },
                );
                if depth + 1 < MAX_RECURSIVE_STATIC_DEPTH {
                    excluded_routes[depth + 1] = None;
                }
                expanded.extend(children.into_iter().map(
                    |(terminal, ifindex, endpoint, child_weight)| {
                        (
                            terminal,
                            ifindex,
                            endpoint,
                            weight.saturating_mul(child_weight),
                        )
                    },
                ));
                if *work == 0 {
                    return Vec::new();
                }
            }
            if *work == 0 {
                return Vec::new();
            }
            if !expanded.is_empty() {
                return merge_recursive_targets_v4(expanded);
            }
        }
    }
    Vec::new()
}

fn merge_recursive_targets_v4(targets: Vec<RecursiveTargetV4>) -> Vec<RecursiveTargetV4> {
    merge_recursive_targets(targets)
}

fn recursive_static_target_v6<'a>(
    state: &ForwardingState,
    routes: &RecursiveGatewayRoutes<'a>,
    ip: Ipv6Addr,
    table: &str,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
    excluded_routes: &mut [Option<&'a RouteSnapshot>; MAX_RECURSIVE_STATIC_DEPTH],
    visited: &mut [Option<Ipv6Addr>; MAX_RECURSIVE_STATIC_DEPTH],
    depth: usize,
    work: &mut usize,
    policy: RecursivePolicy,
) -> Vec<RecursiveTargetV6> {
    // Link-local next hops have no global table scope and must never recurse.
    if ip.is_unicast_link_local()
        || depth >= MAX_RECURSIVE_STATIC_DEPTH
        || visited[..depth].contains(&Some(ip))
        || *work == 0
    {
        return Vec::new();
    }
    *work -= 1;
    visited[depth] = Some(ip);
    let Some(prefixes) = routes.v6.get(table) else {
        return Vec::new();
    };
    let address = u128::from(ip);
    for prefix_len in (usize::from(policy.min_prefix_len)..=128).rev() {
        let mask = if prefix_len == 0 {
            0
        } else {
            u128::MAX << (128 - prefix_len)
        };
        let Some(matching) = prefixes.get(&(address & mask, prefix_len as u8)) else {
            continue;
        };
        let mut offset = 0;
        while offset < matching.len() {
            while offset < matching.len()
                && excluded_routes[..=depth]
                    .iter()
                    .flatten()
                    .any(|excluded| std::ptr::eq(matching[offset], *excluded))
            {
                offset += 1;
            }
            if offset == matching.len() {
                break;
            }
            let route = matching[offset];
            offset += 1;
            if route.discard || route.reject {
                return Vec::new();
            }
            if !route.next_table.is_empty() {
                continue;
            }
            let mut expanded = Vec::new();
            let mut blocks_walk_up = false;
            for (index, spec) in route.next_hops.iter().enumerate() {
                if *work == 0 {
                    break;
                }
                *work -= 1;
                let weight = route_member_weight(route, index);
                let (gateway, interface) = parse_route_next_hop_v6(spec);
                let allow_default_interface = gateway.is_some() || spec.starts_with('@');
                if let Some(name) = interface.as_deref() {
                    if let Some(ifindex) = explicit_ifindex_in_route_table(
                        name,
                        allow_default_interface,
                        names,
                        linux_names,
                        state,
                        table,
                    ) {
                        let endpoint = state
                            .tunnel_endpoint_by_ifindex
                            .get(&ifindex)
                            .copied()
                            .unwrap_or(0);
                        // #19229: v6 twin — skip carrier-down explicit egresses
                        // (or keepalive-down tunnels) during live recursion.
                        if policy.allow_link_down
                            || !crate::afxdp::forwarding::next_hop_link_down(
                                state, ifindex, endpoint,
                            )
                        {
                            expanded.push((gateway.unwrap_or(ip), ifindex, endpoint, weight));
                        }
                    }
                    continue;
                }
                let Some(gateway) = gateway else {
                    continue;
                };
                if gateway.is_unicast_link_local() {
                    blocks_walk_up = true;
                    continue;
                }
                if let Some((ifindex, endpoint)) = infer_connected_route_target_v6_inner(
                    state,
                    gateway,
                    table,
                    policy.allow_link_down,
                ) {
                    expanded.push((gateway, ifindex, endpoint, weight));
                    continue;
                }
                let child_min_prefix_len = if !policy.allow_link_down
                    && infer_connected_route_target_v6_inner(state, gateway, table, true).is_some()
                {
                    1
                } else {
                    0
                };
                if depth + 1 < MAX_RECURSIVE_STATIC_DEPTH {
                    excluded_routes[depth + 1] = Some(route);
                }
                let children = recursive_static_target_v6(
                    state,
                    routes,
                    gateway,
                    table,
                    names,
                    linux_names,
                    excluded_routes,
                    visited,
                    depth + 1,
                    work,
                    RecursivePolicy {
                        min_prefix_len: child_min_prefix_len,
                        allow_link_down: policy.allow_link_down,
                    },
                );
                if depth + 1 < MAX_RECURSIVE_STATIC_DEPTH {
                    excluded_routes[depth + 1] = None;
                }
                expanded.extend(children.into_iter().map(
                    |(terminal, ifindex, endpoint, child_weight)| {
                        (
                            terminal,
                            ifindex,
                            endpoint,
                            weight.saturating_mul(child_weight),
                        )
                    },
                ));
                if *work == 0 {
                    return Vec::new();
                }
            }
            if *work == 0 {
                return Vec::new();
            }
            if !expanded.is_empty() {
                return merge_recursive_targets_v6(expanded);
            }
            if blocks_walk_up {
                // Preserve the unresolved terminal as an ifindex-zero member.
                // This marker prevents every parent from walking up to a
                // global default route after a nested bare link-local gateway.
                return vec![(ip, 0, 0, 1)];
            }
        }
    }
    Vec::new()
}

fn merge_recursive_targets_v6(targets: Vec<RecursiveTargetV6>) -> Vec<RecursiveTargetV6> {
    merge_recursive_targets(targets)
}

fn recursive_gateway_target_generic<'a, A: Copy, F>(
    ip: A,
    excluded_route: &'a RouteSnapshot,
    resolve: F,
) -> Vec<(A, i32, u16, u32)>
where
    F: FnOnce(
        A,
        &mut [Option<&'a RouteSnapshot>; MAX_RECURSIVE_STATIC_DEPTH],
        &mut [Option<A>; MAX_RECURSIVE_STATIC_DEPTH],
        &mut usize,
    ) -> Vec<(A, i32, u16, u32)>,
{
    let mut work = MAX_RECURSIVE_STATIC_WORK;
    let mut visited = [None; MAX_RECURSIVE_STATIC_DEPTH];
    let mut excluded_routes = [None; MAX_RECURSIVE_STATIC_DEPTH];
    excluded_routes[0] = Some(excluded_route);
    resolve(ip, &mut excluded_routes, &mut visited, &mut work)
}

fn recursive_gateway_target_v4<'a>(
    state: &ForwardingState,
    routes: &RecursiveGatewayRoutes<'a>,
    ip: Ipv4Addr,
    table: &str,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
    excluded_route: &'a RouteSnapshot,
    policy: RecursivePolicy,
) -> Vec<RecursiveTargetV4> {
    recursive_gateway_target_generic(ip, excluded_route, |ip, excluded_routes, visited, work| {
        recursive_static_target_v4(
            state,
            routes,
            ip,
            table,
            names,
            linux_names,
            excluded_routes,
            visited,
            0,
            work,
            policy,
        )
    })
}

fn recursive_gateway_target_v6<'a>(
    state: &ForwardingState,
    routes: &RecursiveGatewayRoutes<'a>,
    ip: Ipv6Addr,
    table: &str,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
    excluded_route: &'a RouteSnapshot,
    policy: RecursivePolicy,
) -> Vec<RecursiveTargetV6> {
    recursive_gateway_target_generic(ip, excluded_route, |ip, excluded_routes, visited, work| {
        recursive_static_target_v6(
            state,
            routes,
            ip,
            table,
            names,
            linux_names,
            excluded_routes,
            visited,
            0,
            work,
            policy,
        )
    })
}

/// #19308: true only for a bare Go-emitted connected-route marker (no
/// next-hops, preference 0, mtu 0, rule_priority 0, non-terminal,
/// non-next-table). Corrupt non-connected empty-next-hop routes still fail
/// closed with `RouteEmptyNextHops`.
fn is_legacy_connected_route_marker(route: &RouteSnapshot) -> bool {
    route.next_hops.is_empty()
        && route.preference == 0
        && route.mtu == 0
        && route.rule_priority == 0
        && !route.cluster_terminal
        && !route.next_table_route
}

pub(super) fn populate_routes(
    snapshot: &ConfigSnapshot,
    state: &mut ForwardingState,
    iface_ctx: &IfaceIndex,
) -> Result<(), crate::policy::SnapshotIntegrityError> {
    use crate::policy::SnapshotIntegrityError;
    state
        .forwarding_tables
        .extend(snapshot.forwarding_tables.iter().cloned());
    let recursive_routes = RecursiveGatewayRoutes::from_snapshot(snapshot);
    for route in &snapshot.routes {
        // #3771 (L1): reject a NEGATIVE route preference. The FIB tie-breaks
        // same-prefix routes by ascending preference (`sort_routes`); a negative
        // value (e.g. i32::MIN) would sort ahead of every route and silently
        // hijack the selection for that prefix. Checked before the family/prefix
        // parse so it applies to every route shape.
        if route.preference < 0 {
            return Err(SnapshotIntegrityError::RoutePreferenceOutOfRange {
                table: route.table.clone(),
                destination: route.destination.clone(),
                preference: route.preference,
            });
        }
        // #11411: a negative route MTU is invalid. Do not cast it to u32,
        // where it would become an effectively unbounded MTU and disable PTB.
        if route.mtu < 0 {
            return Err(SnapshotIntegrityError::RouteMtuOutOfRange {
                table: route.table.clone(),
                destination: route.destination.clone(),
                mtu: route.mtu,
            });
        }
        if let Ok(prefix) = route.destination.parse::<Ipv4Net>() {
            // #3771 (M4): the destination parses as IPv4 — a NON-EMPTY declared
            // family must agree ("inet"), else the route's family metadata
            // contradicts the FIB it would install into. Fail CLOSED rather than
            // install into routes_v4 while `family` claims v6.
            if route_family_mismatch(&route.family, false) {
                return Err(SnapshotIntegrityError::RouteFamilyMismatch {
                    table: route.table.clone(),
                    destination: route.destination.clone(),
                    family: route.family.clone(),
                });
            }
            validate_route_next_hop_family(route, false)?;
            // #4446: compute the route's canonical install table BEFORE
            // resolving its next-hops, so a bare-gateway static route infers
            // its egress ifindex ONLY from a connected prefix in its OWN
            // table (mirrors the #2388 lookup-site connected filter, but at
            // BUILD time so the correct ifindex is baked into RouteEntryV4).
            let table = canonical_route_table(&route.table, false).into_owned();
            let next_hops = resolve_route_next_hops_v4_with_routes(
                route,
                &iface_ctx.name_to_ifindex,
                &iface_ctx.linux_to_ifindex,
                state,
                &table,
                &recursive_routes,
            );
            let prefix = PrefixV4::from_net(prefix);
            if !route.discard
                && !route.reject
                && route.next_table.is_empty()
                && next_hops.is_empty()
                && !state
                    .connected_v4
                    .iter()
                    .any(|connected| connected.table == table && connected.prefix == prefix)
            {
                // #19308: legacy/rolling-upgrade snapshots from pre-fix Go
                // daemons still emit empty-next-hop connected markers in inet.0
                // for management-VRF interfaces (fxp*/em*/fab*). Drop only
                // genuine connected-route markers (no next-hops, preference 0,
                // mtu 0, rule_priority 0, non-terminal/non-next-table) so
                // corrupt non-connected empty-next-hop routes still fail closed
                // with RouteEmptyNextHops.
                if table == "inet.0"
                    && is_legacy_connected_route_marker(route)
                    && iface_ctx.mgmt_vrf_connected_v4.contains(&prefix)
                {
                    continue;
                }
                return Err(SnapshotIntegrityError::RouteEmptyNextHops {
                    table: route.table.clone(),
                    destination: route.destination.clone(),
                });
            }
            if !route.next_table.is_empty() && !route.next_table_route {
                state
                    .leak_rules_v4
                    .entry(table)
                    .or_default()
                    .push(LeakRuleV4 {
                        prefix,
                        next_table: canonical_next_table(&route.next_table, false).into_owned(),
                        rule_priority: route.rule_priority,
                        // #16799: rib-group return rows carry a kernel
                        // priority in (1000, 2000) (see Go
                        // IsRibGroupReturnRulePriority, incl. legacy 1500).
                        // They run after the source VRF table's lookup.
                        post_table: route.rule_priority > 1000 && route.rule_priority < 2000,
                        incarnation: 0,
                    });
            } else {
                // #16614: a config next-table route keeps its target on
                // the ordinary entry so source-table LPM can select it;
                // kernel-model leaks keep next_table empty here.
                let entry_next_table = if route.next_table_route {
                    canonical_next_table(&route.next_table, false).into_owned()
                } else {
                    String::new()
                };
                let all_next_hops_link_down = !route.discard
                    && !route.reject
                    && !next_hops.is_empty()
                    && next_hops.iter().all(|nh| nh.link_down);
                let flags = crate::afxdp::types::route_entry_flags(
                    route.cluster_terminal,
                    route.next_table_route,
                    all_next_hops_link_down,
                );
                state
                    .routes_v4
                    .entry(table)
                    .or_default()
                    .push(RouteEntryV4 {
                        prefix,
                        next_hops,
                        discard: route.discard,
                        reject: route.reject,
                        flags,
                        next_table: entry_next_table,
                        preference: route.preference,
                        mtu: route.mtu as u32,
                        rule_priority: route.rule_priority,
                    });
            }
            continue;
        }
        if let Ok(prefix) = route.destination.parse::<Ipv6Net>() {
            // #3771 (M4): the destination parses as IPv6 — a NON-EMPTY declared
            // family must agree ("inet6").
            if route_family_mismatch(&route.family, true) {
                return Err(SnapshotIntegrityError::RouteFamilyMismatch {
                    table: route.table.clone(),
                    destination: route.destination.clone(),
                    family: route.family.clone(),
                });
            }
            validate_route_next_hop_family(route, true)?;
            // #4446: canonical install table computed before next-hop
            // resolution (see the v4 arm) so the connected-prefix inference
            // is scoped to the route's own table.
            let table = canonical_route_table(&route.table, true).into_owned();
            let next_hops = resolve_route_next_hops_v6_with_routes(
                route,
                &iface_ctx.name_to_ifindex,
                &iface_ctx.linux_to_ifindex,
                state,
                &table,
                &recursive_routes,
            );
            let prefix = PrefixV6::from_net(prefix);
            if !route.discard
                && !route.reject
                && route.next_table.is_empty()
                && next_hops.is_empty()
                && !state
                    .connected_v6
                    .iter()
                    .any(|connected| connected.table == table && connected.prefix == prefix)
            {
                // #19308: drop legacy inet6.0 management-VRF connected markers
                // from pre-fix snapshots (v4 twin above).
                if table == "inet6.0"
                    && is_legacy_connected_route_marker(route)
                    && iface_ctx.mgmt_vrf_connected_v6.contains(&prefix)
                {
                    continue;
                }
                return Err(SnapshotIntegrityError::RouteEmptyNextHops {
                    table: route.table.clone(),
                    destination: route.destination.clone(),
                });
            }
            if !route.next_table.is_empty() && !route.next_table_route {
                state
                    .leak_rules_v6
                    .entry(table)
                    .or_default()
                    .push(LeakRuleV6 {
                        prefix,
                        next_table: canonical_next_table(&route.next_table, true).into_owned(),
                        rule_priority: route.rule_priority,
                        post_table: route.rule_priority > 1000 && route.rule_priority < 2000,
                        incarnation: 0,
                    });
            } else {
                // #16614: v4 twin — config next-table routes keep their
                // target for source-table LPM selection.
                let entry_next_table = if route.next_table_route {
                    canonical_next_table(&route.next_table, true).into_owned()
                } else {
                    String::new()
                };
                let all_next_hops_link_down = !route.discard
                    && !route.reject
                    && !next_hops.is_empty()
                    && next_hops.iter().all(|nh| nh.link_down);
                let flags = crate::afxdp::types::route_entry_flags(
                    route.cluster_terminal,
                    route.next_table_route,
                    all_next_hops_link_down,
                );
                state
                    .routes_v6
                    .entry(table)
                    .or_default()
                    .push(RouteEntryV6 {
                        prefix,
                        next_hops,
                        discard: route.discard,
                        reject: route.reject,
                        flags,
                        next_table: entry_next_table,
                        preference: route.preference,
                        mtu: route.mtu as u32,
                        rule_priority: route.rule_priority,
                    });
            }
            continue;
        }
        // #6568 (member 1): the destination parses as NEITHER family. Before
        // this the loop body simply ended here — no Err, no counter, no log —
        // at a boundary whose whole #2409/#2410/#3771 contract is "no silent
        // skips", and for a discard/reject route that silence is a traffic
        // FAIL-OPEN: the blackhole entry is absent, the packet matches a
        // less-specific route and is forwarded. Fail CLOSED, like every sibling
        // check in this function.
        return Err(SnapshotIntegrityError::RouteDestinationUnparseable {
            table: route.table.clone(),
            destination: route.destination.clone(),
        });
    }
    Ok(())
}

/// #3771 (M4): true iff `family` is a NON-EMPTY declared address family that
/// does not match the actual family (`is_ipv6`). An empty family (older /
/// omitted producer) is unconstrained — the pre-fix parse-only behaviour — and
/// is never a mismatch. Any non-empty string other than the matching canonical
/// token ("inet" for v4, "inet6" for v6) is a mismatch, so a corrupt / unknown
/// family also fails closed.
fn route_family_mismatch(family: &str, is_ipv6: bool) -> bool {
    let fam = family.trim();
    if fam.is_empty() {
        return false;
    }
    if is_ipv6 {
        !fam.eq_ignore_ascii_case("inet6")
    } else {
        !fam.eq_ignore_ascii_case("inet")
    }
}

pub(super) fn sort_routes(state: &mut ForwardingState, previous: Option<&ForwardingState>) {
    // #2390/#11792: order each ordinary table by descending prefix length
    // (longest-match first), then ascending Junos preference (lower = more
    // preferred). Go represents same-preference QNH metric tiers as separate
    // rows ordered by metric; stable sort preserves that producer order so
    // lookup can ECMP within a row, then fall through to later metric rows.
    for routes in state.routes_v4.values_mut() {
        routes.sort_by(|a, b| {
            b.prefix
                .prefix_len()
                .cmp(&a.prefix.prefix_len())
                .then(a.preference.cmp(&b.preference))
        });
    }
    for routes in state.routes_v6.values_mut() {
        routes.sort_by(|a, b| {
            b.prefix
                .prefix_len()
                .cmp(&a.prefix.prefix_len())
                .then(a.preference.cmp(&b.preference))
        });
    }
    // #19587/#20103/#20787: build WCMP bucket tables AFTER sorting, indexing
    // `previous` ONCE per table by `(prefix, preference)` so warm rebuilds
    // stay O(N) instead of O(N^2) while preserving survivor bucket pins.
    state.parity.wcmp_v4.clear();
    for (table, routes) in &mut state.routes_v4 {
        let th = ParityForwardingExt::table_name_hash(table);
        let prev_index = previous.and_then(|p| {
            crate::afxdp::forwarding::WcmpPrevRouteIndex::build_v4(table, p)
        });
        for (idx, route) in routes.iter_mut().enumerate() {
            if route.next_hops.len() > 1
                && state.parity.register_wcmp_v4_at(
                    th,
                    idx,
                    crate::afxdp::forwarding::build_wcmp_buckets_v4_for_route_indexed(
                        route,
                        prev_index.as_ref(),
                        None,
                    ),
                )
            {
                route.flags |= crate::afxdp::types::ROUTE_FLAG_HAS_WCMP;
            }
        }
    }
    state.parity.wcmp_v6.clear();
    for (table, routes) in &mut state.routes_v6 {
        let th = ParityForwardingExt::table_name_hash(table);
        let prev_index = previous.and_then(|p| {
            crate::afxdp::forwarding::WcmpPrevRouteIndex::build_v6(table, p)
        });
        for (idx, route) in routes.iter_mut().enumerate() {
            if route.next_hops.len() > 1
                && state.parity.register_wcmp_v6_at(
                    th,
                    idx,
                    crate::afxdp::forwarding::build_wcmp_buckets_v6_for_route_indexed(
                        route,
                        prev_index.as_ref(),
                        None,
                    ),
                )
            {
                route.flags |= crate::afxdp::types::ROUTE_FLAG_HAS_WCMP;
            }
        }
    }
    // #9955/#11396: leak priorities are the kernel's stage-one ordering key.
    // The Go producer maps prefix length and leak kind into one shared LPM-first
    // range, so more-specific leaks sort first across sources. Keep this stable
    // priority sort and preserve producer order for equal-priority ties.
    for leaks in state.leak_rules_v4.values_mut() {
        leaks.sort_by_key(|leak| leak.rule_priority);
    }
    for leaks in state.leak_rules_v6.values_mut() {
        leaks.sort_by_key(|leak| leak.rule_priority);
    }
}

/// #16555: the single #13951 accept rule for a changed neighbor MAC,
/// shared by the mirror verb (`Coordinator::apply_manager_neighbors_*`)
/// and every snapshot build (`populate_neighbors`). A differing MAC is
/// accepted only when the row is NUD_PERMANENT or the monitor's dynamic
/// entry already carries the same MAC (probe-confirmed). Otherwise the
/// prior binding (static, else dynamic) is retained. A brand-new key
/// (no prior) is always accepted — there is no live binding to defend.
/// `None` previous/dynamic means no prior evidence, not a fence.
pub(crate) fn fenced_neighbor_mac(
    previous: Option<&ForwardingState>,
    dynamic: Option<&crate::afxdp::ShardedNeighborMap>,
    key: (i32, IpAddr),
    candidate_mac: [u8; 6],
    permanent: bool,
) -> [u8; 6] {
    fenced_neighbor_mac_inner(previous, dynamic, key, candidate_mac, permanent, false)
}

/// #20080: config-snapshot variant of `fenced_neighbor_mac`. A full config
/// snapshot is authoritative for the set of currently configured permanent
/// static ARP/ND entries: when a key was permanent in `previous` (or in
/// `dynamic` before `sync_permanent_neighbors` runs) and the new snapshot
/// carries a non-permanent kernel row for it, the operator just withdrew the
/// static entry, so the new kernel candidate must replace the withdrawn MAC
/// rather than resurrecting it.
pub(crate) fn fenced_neighbor_mac_for_snapshot(
    previous: Option<&ForwardingState>,
    dynamic: Option<&crate::afxdp::ShardedNeighborMap>,
    key: (i32, IpAddr),
    candidate_mac: [u8; 6],
    permanent: bool,
) -> [u8; 6] {
    fenced_neighbor_mac_inner(previous, dynamic, key, candidate_mac, permanent, true)
}

fn fenced_neighbor_mac_inner(
    previous: Option<&ForwardingState>,
    dynamic: Option<&crate::afxdp::ShardedNeighborMap>,
    key: (i32, IpAddr),
    candidate_mac: [u8; 6],
    permanent: bool,
    authoritative_permanent_set: bool,
) -> [u8; 6] {
    if permanent {
        return candidate_mac;
    }
    let prev_was_permanent = previous.is_some_and(|prev| prev.parity.is_permanent_neighbor(&key));
    let dyn_was_permanent = dynamic.is_some_and(|map| map.is_permanent(&key));
    if authoritative_permanent_set {
        // #20080: static entry was deleted in this config snapshot; accept the
        // current kernel candidate immediately instead of re-pinning the
        // withdrawn static MAC.
        if prev_was_permanent || dyn_was_permanent {
            return candidate_mac;
        }
    } else {
        // #19587: a non-permanent dynamic/kernel update must NEVER override a
        // currently configured permanent static ARP/ND entry.
        if prev_was_permanent {
            if let Some(prior) = previous.and_then(|prev| prev.neighbors.get(&key).copied()) {
                return prior.mac;
            }
        }
        if dyn_was_permanent {
            if let Some(prior) = dynamic.and_then(|map| map.get(&key)) {
                return prior.mac;
            }
        }
    }
    // #18621: peer-synced standby neighbor hints are unpinned hints, never
    // locally confirmed bindings; a local manager/snapshot neighbor always
    // wins immediately without #13951/#19231 refusal. Single-lock read avoids
    // any is_peer_synced + get TOCTOU.
    let dynamic_entry = dynamic.and_then(|map| map.get_locally_confirmed(&key));
    if dynamic_entry.is_some_and(|entry| entry.mac == candidate_mac) {
        return candidate_mac;
    }
    let prior_static = previous
        .and_then(|prev| prev.neighbors.get(&key).copied())
        .filter(|prior| !dynamic.is_some_and(|map| map.is_verified_dropped_mac(&key, prior.mac)));
    let prior = prior_static.or(dynamic_entry);
    match prior {
        Some(prior) if prior.mac != candidate_mac => prior.mac,
        _ => candidate_mac,
    }
}

pub(super) fn populate_neighbors(
    snapshot: &ConfigSnapshot,
    state: &mut ForwardingState,
    previous: Option<&ForwardingState>,
    dynamic: Option<&crate::afxdp::ShardedNeighborMap>,
) -> Result<(), crate::policy::SnapshotIntegrityError> {
    for neigh in &snapshot.neighbors {
        if neigh.ifindex <= 0 {
            continue;
        }
        let Ok(ip) = neigh.ip.parse::<IpAddr>() else {
            continue;
        };
        // #3771 (M11): fail CLOSED on a neighbor whose NON-EMPTY declared family
        // contradicts its parsed IP, rather than installing it under the wrong
        // family. Checked before the state / MAC skips so a family-metadata
        // corruption is surfaced regardless of whether the entry is installable.
        if neighbor_family_mismatch(&neigh.family, &ip) {
            return Err(
                crate::policy::SnapshotIntegrityError::NeighborFamilyMismatch {
                    interface: neigh.interface.clone(),
                    ip: neigh.ip.clone(),
                    family: neigh.family.clone(),
                },
            );
        }
        // #11033: a usable NUD row must not make a connected subnet
        // directed-broadcast destination forwardable on its own egress.
        if crate::afxdp::forwarding::is_connected_v4_directed_broadcast(state, neigh.ifindex, ip) {
            continue;
        }

        // #3771 (M12): allowlist neighbor states — skip a known-unusable state
        // (failed/incomplete) silently and COUNT an unknown/future state
        // (none/empty/corrupt), instead of the pre-fix denylist that installed
        // every unrecognized state that happened to carry a parseable IP+MAC.
        match classify_neighbor_state(&neigh.state) {
            NeighborStateClass::Usable => {}
            NeighborStateClass::KnownUnusable => continue,
            NeighborStateClass::Unknown => {
                NEIGHBOR_UNKNOWN_STATE_SKIPPED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                continue;
            }
        }
        let Some(mac) = parse_mac(&neigh.mac) else {
            continue;
        };
        // #16555: apply the #13951 fence at the build boundary. A Go
        // config snapshot is a mirror of the same kernel table the
        // mirror verb fences; without this a config apply (same-plan
        // refresh or full reconcile) launders a spoof-updated kernel
        // MAC into the static table, where it then wins lookup and the
        // fence defends it against the genuine MAC.
        let permanent = neigh
            .state
            .split('|')
            .any(|token| token.trim().eq_ignore_ascii_case("permanent"));
        let key = (neigh.ifindex, ip);
        let mac = fenced_neighbor_mac_for_snapshot(previous, dynamic, key, mac, permanent);
        state
            .neighbors
            .insert(key, NeighborEntry { mac });
        if permanent {
            state.parity.permanent_neighbors.insert(key);
            if let Some(dyn_map) = dynamic {
                dyn_map.clear_verified_dropped_mac(&key);
            }
        } else if let Some(dyn_map) = dynamic
            && previous.and_then(|prev| prev.neighbors.get(&key)).map(|e| e.mac) != Some(mac)
        {
            // #20078: a fresh config snapshot that newly installs, updates, or
            // restores `key` (as opposed to repeating an unchanged stale row)
            // supersedes any prior verified-dropped tombstone.
            dyn_map.clear_verified_dropped_mac(&key);
        }
    }
    // #19231 (variant 4b): retain a previously-installed static neighbor row
    // if the snapshot omitted it or marked it unusable because the kernel
    // diverged to a refused differing MAC `A` and failed/GC'd `A` while the
    // dataplane is still defending `G`. Divergence lives on `NeighborRecord`
    // so this check works even with zero active verifications and after >60 s.
    if let (Some(prev), Some(dyn_map)) = (previous, dynamic) {
        for (key, prior) in &prev.neighbors {
            if state.neighbors.contains_key(key)
                || prev.parity.is_permanent_neighbor(key)
                || !state.egress.contains_key(&key.0)
                || crate::afxdp::forwarding::is_connected_v4_directed_broadcast(state, key.0, key.1)
            {
                continue;
            }
            if dyn_map.is_kernel_diverged_for_held(key, prior.mac) {
                state.neighbors.insert(*key, *prior);
            }
        }
    }
    Ok(())
}

/// #3771 (M11): true iff `family` is a NON-EMPTY declared address family that
/// does not match the actual family of `ip`. An empty family (older / omitted
/// producer) is unconstrained and never a mismatch; any non-empty non-matching
/// value (including a corrupt/unknown token) fails closed.
pub(crate) fn neighbor_family_mismatch(family: &str, ip: &IpAddr) -> bool {
    let fam = family.trim();
    if fam.is_empty() {
        return false;
    }
    match ip {
        IpAddr::V4(_) => !fam.eq_ignore_ascii_case("inet"),
        IpAddr::V6(_) => !fam.eq_ignore_ascii_case("inet6"),
    }
}

pub(super) fn populate_fabrics(
    snapshot: &ConfigSnapshot,
    state: &mut ForwardingState,
    iface_ctx: &IfaceIndex,
) {
    for fabric in &snapshot.fabrics {
        // #3773 (M13): resolve the peer address + local/peer MAC through the
        // build-time iface/neighbor context, then classify the skip-vs-install
        // decision through the SHARED helper so this snapshot-build path and
        // the runtime-refresh path (`resolve_fabric_links_from_snapshots`)
        // stay in lockstep. A skipped link is COUNTED (malformed vs
        // unresolved-peer) and RECORDED by name in `state.fabric_skips` — no
        // more silent `continue`.
        let peer_addr = fabric.peer_address.parse::<IpAddr>().ok();
        let local_mac = parse_mac(&fabric.local_mac).or_else(|| {
            iface_ctx
                .mac_by_ifindex
                .get(&fabric.parent_ifindex)
                .copied()
        });
        let peer_mac = peer_addr.and_then(|addr| {
            parse_mac(&fabric.peer_mac).or_else(|| {
                // #19489: when the Go daemon pinned this peer's MAC and sent
                // an empty peer_mac (fail-closed), never fall back to unpinned
                // state.neighbors.
                if fabric.peer_mac_pinned {
                    return None;
                }
                state
                    .neighbors
                    .get(&(fabric.overlay_ifindex, addr))
                    .or_else(|| state.neighbors.get(&(fabric.parent_ifindex, addr)))
                    .map(|entry| entry.mac)
            })
        });
        match crate::afxdp::forwarding::build_fabric_link_or_skip(
            fabric, peer_addr, local_mac, peer_mac,
        ) {
            Ok(link) => state.fabrics.push(link),
            Err(skip) => state.fabric_skips.push(skip),
        }
    }
}

/// #2389: resolve EVERY configured next-hop of a static route into a
/// `RouteNextHopV4` candidate. A discard / next-table route has no forwarding
/// next-hop (returns empty). An explicit interface resolves when it belongs to
/// the route's canonical table. In a Go-marked forwarding-instance table, an
/// explicit default-instance interface in routing domain zero is also accepted
/// for a qualified gateway (#11420, #11684) or an interface-only `@interface`
/// member (#12036); other explicit cross-instance interfaces stay unresolved
/// and never fall back to gateway inference.
/// At FIB construction, bare gateways first infer from connected prefixes in
/// their own canonical table (#4446), then recursively resolve through
/// same-table static routes; the terminal gateway and egress ifindex are baked
/// into the member because lookup consumes `nh.next_hop` and `nh.ifindex`.
/// Candidates whose interface fails to resolve are retained with ifindex 0.
fn resolve_route_next_hops_with_routes<F: FibFamily>(
    route: &RouteSnapshot,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
    state: &ForwardingState,
    table: &str,
    recursive_routes: &RecursiveGatewayRoutes<'_>,
) -> Vec<F::NextHop> {
    if route.discard || !route.next_table.is_empty() {
        return Vec::new();
    }
    route
        .next_hops
        .iter()
        .enumerate()
        .flat_map(|(index, nh)| {
            let weight = route_member_weight(route, index);
            let (parsed_next_hop, interface) = F::parse_next_hop(nh.as_str());
            let targets = F::resolve_target(
                parsed_next_hop,
                interface.as_deref(),
                parsed_next_hop.is_some() || nh.starts_with('@'),
                names,
                linux_names,
                state,
                table,
                recursive_routes,
                route,
            );
            targets.into_iter().map(
                move |(next_hop, ifindex, tunnel_endpoint_id, recursive_weight)| {
                    let logical_interface = interface
                        .as_deref()
                        .filter(|name| names.contains_key(*name))
                        .or_else(|| {
                            state
                                .ifindex_to_config_name
                                .get(&ifindex)
                                .map(String::as_str)
                        })
                        .or(interface.as_deref())
                        .unwrap_or("");
                    let link_down = crate::afxdp::forwarding::next_hop_link_down(
                        state,
                        ifindex,
                        tunnel_endpoint_id,
                    );
                    F::make_next_hop(
                        next_hop,
                        ifindex,
                        crate::afxdp::types::ecmp_logical_interface_id(logical_interface),
                        tunnel_endpoint_id,
                        link_down,
                        weight.saturating_mul(recursive_weight),
                    )
                },
            )
        })
        .collect()
}

fn resolve_route_next_hops_v4_with_routes(
    route: &RouteSnapshot,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
    state: &ForwardingState,
    table: &str,
    recursive_routes: &RecursiveGatewayRoutes<'_>,
) -> Vec<RouteNextHopV4> {
    resolve_route_next_hops_with_routes::<V4Family>(
        route,
        names,
        linux_names,
        state,
        table,
        recursive_routes,
    )
}

/// #2389: resolve every authored IPv6 next-hop to one or more terminal members.
fn resolve_route_next_hops_v6_with_routes(
    route: &RouteSnapshot,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
    state: &ForwardingState,
    table: &str,
    recursive_routes: &RecursiveGatewayRoutes<'_>,
) -> Vec<RouteNextHopV6> {
    resolve_route_next_hops_with_routes::<V6Family>(
        route,
        names,
        linux_names,
        state,
        table,
        recursive_routes,
    )
}

fn route_table_instance(table: &str) -> Option<&str> {
    if table == "inet.0" || table == "inet6.0" {
        return Some("");
    }
    let instance = table
        .strip_suffix(".inet.0")
        .or_else(|| table.strip_suffix(".inet6.0"))?;
    (!instance.is_empty()).then_some(instance)
}

fn explicit_ifindex_in_route_table(
    name: &str,
    allow_forwarding_instance_default_interface: bool,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
    state: &ForwardingState,
    table: &str,
) -> Option<i32> {
    let route_instance = route_table_instance(table)?;
    let ifindex = resolve_ifindex(name, names, linux_names)?;
    let interface_instance = state.ifindex_to_routing_instance.get(&ifindex)?;
    if interface_instance == route_instance {
        return Some(ifindex);
    }
    let is_default_domain = state
        .ifindex_to_routing_domain
        .get(&ifindex)
        .copied()
        .unwrap_or(0)
        == 0;
    (allow_forwarding_instance_default_interface
        && interface_instance.is_empty()
        && is_default_domain
        && state.forwarding_tables.contains(table))
    .then_some(ifindex)
}

// #16130 NOT genericized: `resolve_next_hop_target_v6` carries the
// #12398 B1 link-local early return with no v4 counterpart. Both bodies
// stay explicit and are reached only through `FibFamily::resolve_target`.
fn resolve_next_hop_target_v4(
    next_hop: Option<Ipv4Addr>,
    interface: Option<&str>,
    allow_forwarding_instance_default_interface: bool,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
    state: &ForwardingState,
    table: &str,
    recursive_routes: &RecursiveGatewayRoutes<'_>,
    excluded_route: &RouteSnapshot,
) -> Vec<(Option<Ipv4Addr>, i32, u16, u32)> {
    if let Some(name) = interface {
        let ifindex = explicit_ifindex_in_route_table(
            name,
            allow_forwarding_instance_default_interface,
            names,
            linux_names,
            state,
            table,
        )
        .unwrap_or(0);
        return vec![(
            next_hop,
            ifindex,
            state
                .tunnel_endpoint_by_ifindex
                .get(&ifindex)
                .copied()
                .unwrap_or(0),
            1,
        )];
    }
    let Some(ip) = next_hop else {
        return vec![(None, 0, 0, 1)];
    };
    if let Some((ifindex, endpoint)) = infer_connected_route_target_v4(state, ip, table) {
        return vec![(Some(ip), ifindex, endpoint, 1)];
    }
    let has_any_link_down =
        !state.egress_link_down.is_empty() || !state.tunnel_endpoints_down.is_empty();
    let down_connected = has_any_link_down
        .then(|| infer_connected_route_target_v4_inner(state, ip, table, true))
        .flatten();
    // #19229: when a bare gateway sits on a carrier-down connected subnet,
    // disallow recursive resolution through `/0` (`min_prefix_len = 1`) so it
    // never bypasses same-prefix backups/terminals or covering discard/reject
    // routes; if no specific route covers it, retain the carrier-down binding
    // so lookup-time LPM descends cleanly.
    let min_prefix_len = u8::from(down_connected.is_some());
    let expanded = recursive_gateway_target_v4(
        state,
        recursive_routes,
        ip,
        table,
        names,
        linux_names,
        excluded_route,
        RecursivePolicy {
            min_prefix_len,
            allow_link_down: false,
        },
    );
    if !expanded.is_empty() {
        return expanded
            .into_iter()
            .map(|(gateway, ifindex, endpoint, weight)| (Some(gateway), ifindex, endpoint, weight))
            .collect();
    }
    if has_any_link_down {
        // #19229: if live recursion found nothing, retry allowing link-down
        // hops so a multi-hop recursive static whose intermediate egress is
        // carrier-down retains its link-down binding for LPM fallback instead
        // of collapsing to `ifindex == 0` (`NoRoute`).
        let down_expanded = recursive_gateway_target_v4(
            state,
            recursive_routes,
            ip,
            table,
            names,
            linux_names,
            excluded_route,
            RecursivePolicy {
                min_prefix_len,
                allow_link_down: true,
            },
        );
        if !down_expanded.is_empty() {
            return down_expanded
                .into_iter()
                .map(|(gateway, ifindex, endpoint, weight)| {
                    (Some(gateway), ifindex, endpoint, weight)
                })
                .collect();
        }
        if let Some((ifindex, endpoint)) = down_connected {
            return vec![(Some(ip), ifindex, endpoint, 1)];
        }
    }
    vec![(Some(ip), 0, 0, 1)]
}

fn resolve_next_hop_target_v6(
    next_hop: Option<Ipv6Addr>,
    interface: Option<&str>,
    allow_forwarding_instance_default_interface: bool,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
    state: &ForwardingState,
    table: &str,
    recursive_routes: &RecursiveGatewayRoutes<'_>,
    excluded_route: &RouteSnapshot,
) -> Vec<(Option<Ipv6Addr>, i32, u16, u32)> {
    if let Some(name) = interface {
        let ifindex = explicit_ifindex_in_route_table(
            name,
            allow_forwarding_instance_default_interface,
            names,
            linux_names,
            state,
            table,
        )
        .unwrap_or(0);
        return vec![(
            next_hop,
            ifindex,
            state
                .tunnel_endpoint_by_ifindex
                .get(&ifindex)
                .copied()
                .unwrap_or(0),
            1,
        )];
    }
    let Some(ip) = next_hop else {
        return vec![(None, 0, 0, 1)];
    };
    // #11322/#12398 B1/#19229: bare link-local gateways never recurse globally.
    // Scan scope-0 interfaces once so multi-interface tables remain unresolved
    // (`ifindex == 0`, fail-closed), while a unique interface binds (with
    // `link_down` precomputed on the resulting next-hop).
    if ip.is_unicast_link_local() {
        return match infer_unique_v6_link_local_target(state, table) {
            Some((ifindex, endpoint)) => vec![(Some(ip), ifindex, endpoint, 1)],
            None => vec![(Some(ip), 0, 0, 1)],
        };
    }
    if let Some((ifindex, endpoint)) = infer_connected_route_target_v6(state, ip, table) {
        return vec![(Some(ip), ifindex, endpoint, 1)];
    }
    let has_any_link_down =
        !state.egress_link_down.is_empty() || !state.tunnel_endpoints_down.is_empty();
    let down_connected = has_any_link_down
        .then(|| infer_connected_route_target_v6_inner(state, ip, table, true))
        .flatten();
    let min_prefix_len = u8::from(down_connected.is_some());
    let expanded = recursive_gateway_target_v6(
        state,
        recursive_routes,
        ip,
        table,
        names,
        linux_names,
        excluded_route,
        RecursivePolicy {
            min_prefix_len,
            allow_link_down: false,
        },
    );
    if !expanded.is_empty() {
        return expanded
            .into_iter()
            .map(|(gateway, ifindex, endpoint, weight)| (Some(gateway), ifindex, endpoint, weight))
            .collect();
    }
    if has_any_link_down {
        let down_expanded = recursive_gateway_target_v6(
            state,
            recursive_routes,
            ip,
            table,
            names,
            linux_names,
            excluded_route,
            RecursivePolicy {
                min_prefix_len,
                allow_link_down: true,
            },
        );
        if !down_expanded.is_empty() {
            return down_expanded
                .into_iter()
                .map(|(gateway, ifindex, endpoint, weight)| {
                    (Some(gateway), ifindex, endpoint, weight)
                })
                .collect();
        }
        if let Some((ifindex, endpoint)) = down_connected {
            return vec![(Some(ip), ifindex, endpoint, 1)];
        }
    }
    vec![(Some(ip), 0, 0, 1)]
}

/// Route literals are family-checked by `populate_routes` before this parser is
/// called. Without that guard, a valid IPv6 gateway on an IPv4 route would
/// silently produce `(None, None)` and the route would become NoRoute.
fn parse_route_next_hop(spec: &str) -> (Option<Ipv4Addr>, Option<String>) {
    parse_route_next_hop_generic(spec)
}

fn parse_route_next_hop_v6(spec: &str) -> (Option<Ipv6Addr>, Option<String>) {
    parse_route_next_hop_generic(spec)
}

fn resolve_ifindex(
    name: &str,
    names: &BTreeMap<String, i32>,
    linux_names: &BTreeMap<String, i32>,
) -> Option<i32> {
    names
        .get(name)
        .copied()
        .or_else(|| linux_names.get(name).copied())
}

// #16130 NOT genericized: `infer_connected_route_target_v6` carries the
// #11322 link-local candidate-collapse branch with no v4 counterpart.
// Both bodies stay explicit.
fn infer_connected_route_target_v4(
    state: &ForwardingState,
    ip: Ipv4Addr,
    table: &str,
) -> Option<(i32, u16)> {
    infer_connected_route_target_v4_inner(state, ip, table, false)
}

fn infer_connected_route_target_v4_inner(
    state: &ForwardingState,
    ip: Ipv4Addr,
    table: &str,
    allow_link_down: bool,
) -> Option<(i32, u16)> {
    // #4446: Gateway -> egress-interface inference at FIB-build time:
    // "which interface in the ROUTE'S OWN table can reach this next-hop
    // gateway IP". The connected scan is filtered on `entry.table == table`
    // (the canonical install table threaded from `populate_routes`),
    // mirroring the #2388 lookup-site connected filter. Without the filter
    // the scan was GLOBAL and a bare-gateway static route in VRF A could
    // bind VRF B's overlapping connected prefix -> cross-VRF wrong egress:
    // the inferred ifindex is baked into `RouteEntryV4.next_hops` and used
    // verbatim at lookup, so the lookup-time #2388 filter could NOT correct
    // it. A route-leak / next-table cross-VRF reach is not affected: a
    // leaked route is emitted as a `NextTable` snapshot with no forwarding
    // next-hop (never reaches this inference), and the recursion re-resolves
    // in the target table's own scope. `connected_v4` is sorted
    // longest-prefix-first, so the first in-table match is the most specific.
    // #19229: skip carrier-down interfaces and keepalive-down tunnels during
    // normal inference (`allow_link_down == false`) so a bare gateway on a dead
    // link can bind a live overlapping connected prefix or reach non-default
    // recursive resolution instead of pinning on-link to the dead egress.
    state
        .connected_v4
        .iter()
        .find(|entry| {
            entry.table == table
                && (allow_link_down
                    || !crate::afxdp::forwarding::next_hop_link_down(
                        state,
                        entry.ifindex,
                        entry.tunnel_endpoint_id,
                    ))
                && entry.prefix.contains(ip)
        })
        .map(|entry| (entry.ifindex, entry.tunnel_endpoint_id))
}

fn infer_unique_v6_link_local_target(state: &ForwardingState, table: &str) -> Option<(i32, u16)> {
    // #11322: only RT_SCOPE_UNIVERSE (0) connected rows are eligible, and only
    // when all candidates in `table` collapse to a single egress (checked
    // across up+down interfaces so carrier-down never collapses ambiguity onto
    // another L2 link).
    let mut target: Option<(i32, u16)> = None;
    for entry in state
        .connected_v6
        .iter()
        .filter(|entry| entry.table == table && entry.scope == 0)
    {
        let candidate = (entry.ifindex, entry.tunnel_endpoint_id);
        match target {
            Some(existing) if existing != candidate => return None,
            Some(_) => {}
            None => target = Some(candidate),
        }
    }
    target
}

fn infer_connected_route_target_v6(
    state: &ForwardingState,
    ip: Ipv6Addr,
    table: &str,
) -> Option<(i32, u16)> {
    infer_connected_route_target_v6_inner(state, ip, table, false)
}

fn infer_connected_route_target_v6_inner(
    state: &ForwardingState,
    ip: Ipv6Addr,
    table: &str,
    allow_link_down: bool,
) -> Option<(i32, u16)> {
    if ip.is_unicast_link_local() {
        return infer_unique_v6_link_local_target(state, table).filter(|&(ifindex, endpoint)| {
            allow_link_down
                || !crate::afxdp::forwarding::next_hop_link_down(state, ifindex, endpoint)
        });
    }

    // #4446/#19229: table-scoped, link-state-aware gateway inference — see
    // `infer_connected_route_target_v4_inner` for the full rationale. Global
    // next-hops keep longest-prefix selection.
    state
        .connected_v6
        .iter()
        .find(|entry| {
            entry.table == table
                && (allow_link_down
                    || !crate::afxdp::forwarding::next_hop_link_down(
                        state,
                        entry.ifindex,
                        entry.tunnel_endpoint_id,
                    ))
                && entry.prefix.contains(ip)
        })
        .map(|entry| (entry.ifindex, entry.tunnel_endpoint_id))
}
#[cfg(test)]
#[path = "fib_genericize_16130_tests.rs"]
mod fib_genericize_16130_tests;

#[cfg(test)]
mod recursive_cycle_guard_12398_tests {
    use super::*;

    #[test]
    fn repeated_gateway_is_rejected_before_static_lookup_12398() {
        let snapshot = ConfigSnapshot {
            interfaces: vec![InterfaceSnapshot {
                name: "ge-0-0-1".into(),
                ifindex: 201,
                addresses: vec![crate::protocol::snapshot::InterfaceAddressSnapshot {
                    family: "inet".into(),
                    address: "192.0.2.1/24".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
            routes: vec![RouteSnapshot {
                table: "inet.0".into(),
                family: "inet".into(),
                destination: "10.14.0.0/24".into(),
                next_hops: vec!["192.0.2.254".into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        let state = build_forwarding_state(&snapshot);
        let routes = RecursiveGatewayRoutes::from_snapshot(&snapshot);
        let gateway = Ipv4Addr::new(10, 14, 0, 1);
        let mut visited = [None; MAX_RECURSIVE_STATIC_DEPTH];
        visited[0] = Some(gateway);
        let mut work = MAX_RECURSIVE_STATIC_WORK;
        let mut excluded_routes = [None; MAX_RECURSIVE_STATIC_DEPTH];
        excluded_routes[0] = Some(&snapshot.routes[0]);

        let resolved = recursive_static_target_v4(
            &state,
            &routes,
            gateway,
            "inet.0",
            &BTreeMap::new(),
            &BTreeMap::new(),
            &mut excluded_routes,
            &mut visited,
            1,
            &mut work,
            RecursivePolicy {
                min_prefix_len: 0,
                allow_link_down: false,
            },
        );

        assert!(
            resolved.is_empty(),
            "a repeated gateway must be rejected instead of resolving through itself"
        );
    }
}
#[cfg(test)]
mod recursive_prefix_index_12617_tests {
    use super::*;
    use std::time::Instant;

    fn snapshot_v4(count: usize) -> ConfigSnapshot {
        let routes = (0..count)
            .map(|n| RouteSnapshot { reject: false, cluster_terminal: false, table: "inet.0".into(),
            family: "inet".into(),
            destination: format!("10.{}.{}.{} /32", (n >> 16) & 255, (n >> 8) & 255, n & 255)
                .replace(" ", ""),
            next_hops: vec!["203.0.113.1".into()],
            ..Default::default() })
            .collect();
        ConfigSnapshot {
            routes,
            ..Default::default()
        }
    }

    #[test]
    fn recursive_prefix_index_uses_prefix_width_not_table_size_12617() {
        let snapshot = snapshot_v4(65_536);
        let index = RecursiveGatewayRoutes::from_snapshot(&snapshot);
        reset_candidate_examinations();
        let candidates = index
            .v4_candidates("10.0.0.17".parse().unwrap(), "inet.0")
            .unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].destination, "10.0.0.17/32");
        assert_eq!(
            candidate_examinations(),
            1,
            "a /32 hit requires one keyed prefix probe regardless of 65,536 table rows"
        );
        reset_candidate_examinations();
        assert!(index
            .v4_candidates("203.0.113.1".parse().unwrap(), "inet.0")
            .is_none());
        assert_eq!(
            candidate_examinations(),
            33,
            "an IPv4 miss probes at most the 33 prefix lengths"
        );
    }

    #[test]
    fn recursive_prefix_index_keeps_lpm_and_route_tie_order_12617() {
        let snapshot = ConfigSnapshot {
            routes: vec![
                RouteSnapshot {
                    table: "inet.0".into(),
                    destination: "10.0.0.0/8".into(),
                    preference: 1,
                    ..Default::default()
                },
                RouteSnapshot {
                    table: "inet.0".into(),
                    destination: "10.1.0.0/16".into(),
                    preference: 20,
                    ..Default::default()
                },
                RouteSnapshot {
                    table: "inet.0".into(),
                    destination: "10.1.0.0/16".into(),
                    preference: 10,
                    ..Default::default()
                },
                RouteSnapshot {
                    table: "inet.0".into(),
                    destination: "0.0.0.0/0".into(),
                    preference: 1,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let index = RecursiveGatewayRoutes::from_snapshot(&snapshot);
        let routes = index
            .v4_candidates("10.1.2.3".parse().unwrap(), "inet.0")
            .unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].preference, 10);
        assert_eq!(routes[1].preference, 20);
        assert_eq!(
            index
                .v4_candidates("11.1.2.3".parse().unwrap(), "inet.0")
                .unwrap()[0]
                .destination,
            "0.0.0.0/0"
        );
    }

    #[test]
    fn recursive_prefix_index_ipv6_hit_and_miss_are_bounded_12617() {
        let snapshot = ConfigSnapshot {
            routes: vec![RouteSnapshot {
                table: "inet6.0".into(),
                destination: "2001:db8:1::/64".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let index = RecursiveGatewayRoutes::from_snapshot(&snapshot);
        reset_candidate_examinations();
        assert_eq!(
            index
                .v6_candidates("2001:db8:1::42".parse().unwrap(), "inet6.0")
                .unwrap()[0]
                .destination,
            "2001:db8:1::/64"
        );
        assert_eq!(candidate_examinations(), 65);
        reset_candidate_examinations();
        assert!(index
            .v6_candidates("2001:db8:2::42".parse().unwrap(), "inet6.0")
            .is_none());
        assert_eq!(candidate_examinations(), 129);
    }

    #[test]
    fn recursive_static_probe_budget_exhausts_closed_at_512_12617() {
        let misses = (1..=511).map(|n| format!("192.0.{}.{}", 2 + n / 256, n % 256));
        let mut next_hops: Vec<String> = misses.collect();
        next_hops.push("198.51.100.1".into());
        let snapshot = ConfigSnapshot {
            routes: vec![
                RouteSnapshot {
                    table: "inet.0".into(),
                    destination: "10.0.0.0/24".into(),
                    next_hops,
                    ..Default::default()
                },
                RouteSnapshot {
                    table: "inet.0".into(),
                    destination: "198.51.100.1/32".into(),
                    next_hops: vec!["192.0.4.1".into()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let index = RecursiveGatewayRoutes::from_snapshot(&snapshot);
        let mut state = ForwardingState::default();
        state.connected_v4.push(ConnectedRouteV4 {
            prefix: PrefixV4::from_net("192.0.4.0/24".parse().unwrap()),
            host: "192.0.4.1".parse().unwrap(),
            ifindex: 7,
            tunnel_endpoint_id: 0,
            table: "inet.0".into(),
        });
        let mut work = MAX_RECURSIVE_STATIC_WORK;
        let mut excluded_routes = [None; MAX_RECURSIVE_STATIC_DEPTH];
        excluded_routes[0] = Some(&snapshot.routes[1]);
        let resolved = recursive_static_target_v4(
            &state,
            &index,
            "10.0.0.1".parse().unwrap(),
            "inet.0",
            &BTreeMap::new(),
            &BTreeMap::new(),
            &mut excluded_routes,
            &mut [None; MAX_RECURSIVE_STATIC_DEPTH],
            0,
            &mut work,
            RecursivePolicy {
                min_prefix_len: 0,
                allow_link_down: false,
            },
        );
        assert!(
            resolved.is_empty(),
            "the reachable terminal beyond the budget must fail closed"
        );
        assert_eq!(
            work, 0,
            "the 512th recursive probe consumes the whole budget"
        );
    }

    #[test]
    #[ignore = "MEASUREMENT: manual learned-table build scaling probe for issue #12617; prints timings, asserts nothing"]
    fn recursive_prefix_index_build_scaling_probe_12617() {
        for count in [1_000, 4_000, 16_000, 65_000] {
            let snapshot = snapshot_v4(count);
            let started = Instant::now();
            let state = build_forwarding_state(&snapshot);
            println!(
                "rows={count} full_build_us={}",
                started.elapsed().as_micros()
            );
            std::hint::black_box(state);
        }
    }
}
