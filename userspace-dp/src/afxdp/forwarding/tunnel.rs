//! #5650: tunnel outer-header forwarding resolution and neighbor-entry lookup
//! for tunnel next-hops. Pure code-motion split out of
//! `forwarding/mod.rs` (behavior-identical).

use super::*;

/// Resolve a tunnel endpoint's OUTER transport destination.
///
/// Shared SSOT for the outer-hop lookup: returns the OUTER
/// `ForwardingLookupResult` (whose `.resolution.egress_ifindex` is the OUTER L3
/// egress interface where the outer next-hop neighbor is keyed, NOT the tunnel
/// logical ifindex), or `None` when the endpoint id is unknown OR the outer
/// destination resolves to local delivery / a tunnel interface (the recursion
/// guard). `resolve_tunnel_forwarding_resolution` re-maps the outer resolution
/// onto the tunnel logical ifindex while the FIB caller preserves its selected
/// inner route identity.
pub(in crate::afxdp) fn resolve_tunnel_outer(
    state: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    tunnel_endpoint_id: u16,
    depth: usize,
) -> Option<ForwardingLookupResult> {
    let endpoint = state.tunnel_endpoints.get(&tunnel_endpoint_id)?;
    resolve_tunnel_outer_to(
        state,
        dynamic_neighbors,
        endpoint,
        endpoint.destination,
        depth,
    )
}

/// #17194: destination-parameterised twin of `resolve_tunnel_outer` for
/// callers (WireGuard) whose outer destination is selected per packet rather
/// than read from the endpoint row. Lookup flags, transport table and the
/// recursion guard are shared with the row-destination wrapper so the two
/// cannot drift.
pub(in crate::afxdp) fn resolve_tunnel_outer_to(
    state: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    endpoint: &TunnelEndpoint,
    destination: IpAddr,
    depth: usize,
) -> Option<ForwardingLookupResult> {
    let outer = match destination {
        // #2734: tunnel OUTER resolution is per-tunnel-endpoint, not
        // per-inner-flow — no 5-tuple flow hash applies here, so pass
        // None (per-destination spread across outer-transport ECMP).
        IpAddr::V4(ip) => lookup_forwarding_resolution_v4(
            state,
            dynamic_neighbors,
            ip,
            &endpoint.transport_table,
            depth + 1,
            false,
            None,
        ),
        IpAddr::V6(ip) => lookup_forwarding_resolution_v6(
            state,
            dynamic_neighbors,
            ip,
            &endpoint.transport_table,
            depth + 1,
            false,
            None,
        ),
    };
    if outer.resolution.disposition == ForwardingDisposition::LocalDelivery
        || state
            .tunnel_interfaces
            .contains(&outer.resolution.egress_ifindex)
    {
        return None;
    }
    Some(outer)
}

/// #17194: map an outer lookup result onto the tunnel logical interface.
/// Carries the #11423 down-tunnel withdrawal and the #11411
/// `transport_route_mtu: outer.route_mtu` mapping so every caller (GRE FIB,
/// WG TUN-origin) shares one outer→logical contract.
pub(in crate::afxdp) fn map_outer_onto_tunnel_logical(
    state: &ForwardingState,
    tunnel_endpoint_id: u16,
    logical_ifindex: i32,
    destination: IpAddr,
    outer: ForwardingLookupResult,
) -> ForwardingResolution {
    // Route selection preserves a preferred drivable member as a cold-path
    // fallback when every member is non-live. Never let that fallback reopen a
    // down tunnel through an otherwise healthy outer underlay.
    if state.tunnel_endpoints_down.contains(&tunnel_endpoint_id) {
        return no_route_resolution(Some(destination));
    }
    let outer = outer.resolution;
    ForwardingResolution {
        disposition: outer.disposition,
        local_ifindex: outer.local_ifindex,
        egress_ifindex: logical_ifindex,
        tx_ifindex: outer.tx_ifindex,
        tunnel_endpoint_id,
        next_hop: outer.next_hop,
        neighbor_mac: outer.neighbor_mac,
        src_mac: outer.src_mac,
        tx_vlan_id: outer.tx_vlan_id,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: outer.route_mtu,
        outer_egress_ifindex: outer.egress_ifindex,
    }
}

pub(in crate::afxdp) fn resolve_tunnel_forwarding_resolution(
    state: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    tunnel_endpoint_id: u16,
    depth: usize,
) -> ForwardingResolution {
    let Some(endpoint) = state.tunnel_endpoints.get(&tunnel_endpoint_id) else {
        return no_route_resolution(None);
    };
    let logical_ifindex = endpoint.logical_ifindex;
    let destination = endpoint.destination;
    // #11423: check down before resolving so a down tunnel never even
    // consults its (possibly healthy) outer underlay.
    if state.tunnel_endpoints_down.contains(&tunnel_endpoint_id) {
        return no_route_resolution(Some(destination));
    }
    let Some(outer) = resolve_tunnel_outer(state, dynamic_neighbors, tunnel_endpoint_id, depth)
    else {
        return no_route_resolution(Some(destination));
    };
    map_outer_onto_tunnel_logical(
        state,
        tunnel_endpoint_id,
        logical_ifindex,
        destination,
        outer,
    )
}

/// The ifindex on which `resolution.next_hop` must be neighbor-resolved
/// (ARP/NDP probe + neighbor-map key + negative-cache key) on the cold
/// path. For a normal (non-tunnel) resolution this is `egress_ifindex`.
/// For a tunnel-marked resolution it is the OUTER transport's L3 egress
/// ifindex — where the outer next-hop neighbor (e.g. the GRE outer hop)
/// actually lives — which differs from `resolution.egress_ifindex` (the
/// tunnel LOGICAL ifindex, used for zone/policy/CoS) and from
/// `resolution.tx_ifindex` (the VLAN PARENT for a VLAN outer transport;
/// neighbors are keyed by the L3 subif, so `tx_ifindex` would be the wrong
/// key).
///
/// #19078: for a tunnel-marked resolution produced by
/// `map_outer_onto_tunnel_logical`, `resolution.outer_egress_ifindex`
/// ALREADY records the exact outer L3 egress ifindex selected when
/// `resolution.next_hop` and `resolution.neighbor_mac` were chosen. Return
/// it directly without re-resolving: a static-only re-resolution picks the
/// wrong ECMP member when only one member has a dynamic neighbor, and even
/// a live re-resolution can pick a different member after a concurrent
/// neighbor change.
///
/// Only when `outer_egress_ifindex <= 0` (e.g. a peer-synced or synthetic
/// resolution that did not go through `map_outer_onto_tunnel_logical`) do
/// we fall back to `resolve_tunnel_outer`, with the `> 0` guard falling
/// back to `resolution.egress_ifindex` rather than probing ifindex 0.
pub(in crate::afxdp) fn outer_neighbor_ifindex(
    state: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    resolution: &ForwardingResolution,
) -> i32 {
    if resolution.tunnel_endpoint_id == 0 {
        return resolution.egress_ifindex;
    }
    if resolution.outer_egress_ifindex > 0 {
        return resolution.outer_egress_ifindex;
    }
    match resolve_tunnel_outer(state, dynamic_neighbors, resolution.tunnel_endpoint_id, 0) {
        Some(outer) if outer.resolution.egress_ifindex > 0 => outer.resolution.egress_ifindex,
        _ => resolution.egress_ifindex,
    }
}

pub(in crate::afxdp) fn lookup_neighbor_entry(
    state: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    ifindex: i32,
    target: IpAddr,
) -> Option<NeighborEntry> {
    // The neighbor may be static, kernel-imported, or packet-learned; none
    // may resolve a directed broadcast on this connected egress.
    if super::is_connected_v4_directed_broadcast(state, ifindex, target) {
        return None;
    }

    let key = (ifindex, target);
    if let Some(entry) = state.neighbors.get(&key).copied() {
        let static_dead = !state.parity.is_permanent_neighbor(&key)
            && dynamic_neighbors
                .is_some_and(|dyn_map| dyn_map.is_verified_dropped_mac(&key, entry.mac));
        if !static_dead {
            return Some(entry);
        }
    }
    let Some(dynamic_neighbors) = dynamic_neighbors else {
        return None;
    };
    if let Some(entry) = dynamic_neighbors.get(&(ifindex, target)) {
        return Some(entry);
    }
    // The worker hot path must not block on shelling out to `ip neigh` or
    // active probes. Runtime neighbor discovery is maintained asynchronously
    // by the helper's own netlink dump+subscribe path.
    None
}
