//! WireGuard transit-egress encap for the AF_XDP copy path (#1432 S2a).
//!
//! This is the SECOND of the two S2a egress encap sites; the primary is
//! the WG control thread's TUN-read loop (coordinator/wg_control/mod.rs).
//! This site fires only when an AF_XDP forwarding decision targets a
//! `WireGuard-kind` tunnel endpoint id directly (a route/connected
//! entry carrying the WG endpoint id). In the canonical wgN-TUN topology
//! the kernel routes inner traffic to the wgN device and the control
//! thread owns egress, so this path is rarely hit; it exists so a
//! forwarding decision that does target the WG endpoint produces a valid
//! frame (and is correctly MTU-gated) rather than falling through to the
//! GRE builder.
//!
//! The non-WG fast path NEVER reaches here: `build_forwarded_frame_*`
//! only calls into the tunnel-encap branch when
//! `tunnel_endpoint_id != 0`, and a plain forward short-circuits long
//! before (tx/dispatch/mod.rs). The mode `match` in frame/mod.rs reads a
//! `&str` already loaded for the GRE lookup — no new branch on the
//! plain-forward path.

use super::super::wg::{EncapError, POLY1305_TAG_LEN, WG_DATA_HEADER_LEN, padded_len_capped};
use super::super::*;
use super::checksum::checksum16_ipv6;
use super::headers::{write_ipv4_tunnel_header, write_ipv6_header, write_udp_header};
use std::net::IpAddr;

/// Inner budget for `outer_mtu` (mirrors `wg_control::mtu::wg_inner_budget`).
#[inline]
fn wg_inner_budget(outer_mtu: usize, outer_v6: bool) -> usize {
    let overhead = WG_DATA_HEADER_LEN + POLY1305_TAG_LEN + if outer_v6 { 40 } else { 20 } + 8;
    outer_mtu.saturating_sub(overhead)
}

/// Test helper for the uncapped exact wire-size arithmetic used by the WG MTU
/// guard. The production guard calls `wg_encapped_size_with_outer_mtu` with
/// the selected physical MTU; this wrapper uses `usize::MAX` to isolate the
/// arithmetic in unit tests.
#[cfg(test)]
#[inline]
fn wg_encapped_size(inner_len: usize, outer_v6: bool) -> usize {
    wg_encapped_size_with_outer_mtu(inner_len, outer_v6, usize::MAX)
}

#[inline]
fn wg_encapped_size_with_outer_mtu(inner_len: usize, outer_v6: bool, outer_mtu: usize) -> usize {
    let outer_ip_len = if outer_v6 { 40 } else { 20 };
    let budget = wg_inner_budget(outer_mtu, outer_v6);
    let wg_record_len = WG_DATA_HEADER_LEN + padded_len_capped(inner_len, budget) + POLY1305_TAG_LEN;
    wg_record_len + outer_ip_len + 8
}

// Test-only seam: counts every entry into `outer_physical_egress_resolution`
// (each one performs exactly one outer-underlay FIB LPM). `wg_encap_frame`
// resolves the outer route ONCE per packet (#3992); a test resets this to 0,
// builds one frame, and asserts the count is exactly 1 (it was 2 before the
// dedup).
//
// #6294: this counter is THREAD-LOCAL, not a process-global atomic. The
// default `cargo test` runs the suite in parallel, and every sibling
// `wg_encap_frame` / `outer_*` test bumps this same counter. A process-global
// value let a sibling's bump land between #6294's reset and read, corrupting
// the exact `== 1` assertion (a load-sensitive flake, not a product bug). A
// thread-local counter isolates each test thread's count: a test resets,
// bumps, and reads entirely on its own thread, so no parallel sibling can
// interfere — strictly stronger than serializing every bumper behind a lock,
// and it needs no guard threaded through the ~14 outer-resolution tests. The
// single-threaded test flow (reset -> one `wg_encap_frame` -> read) is
// bit-identical to the former atomic. See `wg_tests.rs`'s
// `outer_route_resolve_count_is_thread_local_isolated` for the fail-on-revert.
#[cfg(test)]
thread_local! {
    static OUTER_ROUTE_RESOLVE_COUNT: std::cell::Cell<usize> = std::cell::Cell::new(0);
}

/// Reset THIS thread's `OUTER_ROUTE_RESOLVE_COUNT` (see the counter doc). A
/// test calls this immediately before the single `wg_encap_frame` it measures.
#[cfg(test)]
pub(super) fn outer_route_resolve_count_reset() {
    OUTER_ROUTE_RESOLVE_COUNT.with(|c| c.set(0));
}

/// Read THIS thread's `OUTER_ROUTE_RESOLVE_COUNT` (see the counter doc).
#[cfg(test)]
pub(super) fn outer_route_resolve_count() -> usize {
    OUTER_ROUTE_RESOLVE_COUNT.with(std::cell::Cell::get)
}

/// Bump THIS thread's `OUTER_ROUTE_RESOLVE_COUNT` by one. Called from the
/// single outer-underlay FIB LPM site (`outer_physical_egress_resolution`)
/// and, directly, by the #6294 thread-local-isolation fail-on-revert test.
#[cfg(test)]
pub(super) fn outer_route_resolve_count_bump() {
    OUTER_ROUTE_RESOLVE_COUNT.with(|c| c.set(c.get().wrapping_add(1)));
}

/// Test helper mirroring the physical underlay egress-ifindex selection for
/// the outer WG/UDP datagram in a tunnel-resolved encap decision (#2680/#2701).
///
/// The interface that matters here is the PHYSICAL underlay egress — the one
/// the outer WG/UDP datagram leaves on — NOT
/// `decision.resolution.egress_ifindex`, which for a tunnel-resolved flow is
/// the tunnel LOGICAL ifindex (the WG interface, MTU ~1420, address a tunnel
/// address, used for zone/policy/CoS). BOTH the outer-MTU guard AND the outer
/// IP SOURCE address must follow this SAME physical egress:
///   - #2680: gating the outer size against the LOGICAL MTU is
///     apples-to-oranges and silently drops inner packets whose outer datagram
///     fits the 1500-byte underlay (broken PMTUD / tunnel transit).
///   - #2701: sourcing the outer IP from the LOGICAL ifindex reads a tunnel
///     address (or, when the logical WG iface carries no primary, `None` →
///     drop). The outer UDP must be sourced from the physical WAN primary.
///
/// For WireGuard the outer destination is the SELECTED peer endpoint
/// (`engine.peer_for_dest` LPM), NOT the endpoint-level `destination` (which
/// the build path zeroes to `0.0.0.0` for WG — the peer carries the real
/// outer hop). So the physical egress is the route to `outer_dst` in the
/// endpoint's transport table — exactly the interface the encapped datagram
/// egresses. The egress ifindex comes from the ROUTE lookup, not from neighbor
/// resolution, so the static forwarding state suffices for that value alone.
/// (This is why `resolve_tunnel_outer`, which reads the zeroed endpoint
/// destination, cannot be reused here — it always NoRoutes for WG.)
///
/// #2837 (NON-REPRODUCING — investigated, no fix applicable): the original
/// report was that this re-resolution "drops the known physical tx_ifindex and
/// falls back to the logical wg ifindex when the underlay neighbor was
/// dynamic-learned". It does not reproduce, for two independent reasons both
/// confirmed against the real resolver:
///
///  1. Passing `None` for the dynamic-neighbor map does NOT lose the physical
///     egress for a dynamic-learned underlay. The egress ifindex is
///     ROUTE-derived, not neighbor-derived: a route whose next-hop neighbor is
///     unresolved resolves to disposition `MissingNeighbor` (NOT `NoRoute`)
///     with the PHYSICAL `egress_ifindex` still populated, and the FIRST arm
///     below accepts `MissingNeighbor`. (Verified: the route to the real peer
///     endpoint with `dynamic_neighbors = None` yields
///     `MissingNeighbor`/`egress_ifindex = <physical>`.) So the dynamic map
///     would only change the disposition/`neighbor_mac`, never the returned
///     ifindex — the first arm already returns the physical underlay egress
///     for the dynamic-learned case. The fallback is reached ONLY on a genuine
///     NoRoute to the peer endpoint, in which case there is no underlay to
///     deliver on regardless of which ifindex is chosen. (#14657: the encap
///     path nonetheless threads the map, because it DOES read
///     `neighbor_mac` — see `outer_physical_egress_resolution`.)
///
///  2. There is no admit-time physical `tx_ifindex` to fall back TO for a WG
///     session. `forwarding_build::tunnels` zeroes the WG endpoint destination
///     (`0.0.0.0`/`::` — the peer carries the real outer hop), so
///     `resolve_tunnel_forwarding_resolution` NoRoutes the outer and stores
///     `tx_ifindex = 0` (verified: the real resolver returns
///     `NoRoute`/`egress_ifindex = <logical>`/`tx_ifindex = 0` for the WG
///     endpoint). Even on a routable transport `populate_egress_resolution`
///     stores `tx_ifindex = egress.bind_ifindex` = the VLAN PARENT, which has
///     no `state.egress` row (rows are keyed by the L3 subif), so it could not
///     back the outer-source lookup anyway. A `tx_ifindex`-based fallback is
///     therefore dead code for WireGuard.
///
/// Fallback (conservative): if the outer route cannot be resolved (no FIB
/// entry / non-positive egress / the resolved egress is itself a tunnel
/// interface) fall back to the resolution's own `egress_ifindex` (the LOGICAL
/// ifindex). For the MTU guard this never makes it tighter than the pre-#2680
/// logical-MTU behaviour; for the source it preserves the pre-#2701 lookup, so
/// an unresolvable outer is no worse than before. This case is only reached
/// when the peer endpoint genuinely has no route (undeliverable), so the
/// choice of ifindex here cannot rescue the packet.
#[cfg(test)]
#[inline]
fn outer_physical_egress_ifindex(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
    outer_dst: IpAddr,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> i32 {
    // #3992: the outer underlay route is resolved ONCE per encapped packet
    // (shared by the MTU guard, the outer source, AND — since #5292 — the
    // outer L2/VLAN). `outer_physical_egress_resolution` performs the single
    // FIB LPM and bumps the per-packet count; a second resolution per packet
    // is the redundant lookup #3992 removed.
    let outer = outer_physical_egress_resolution(
        forwarding,
        endpoint,
        outer_dst,
        dynamic_neighbors,
    );
    outer_egress_ifindex_or_fallback(decision, forwarding, &outer)
}

/// #5292: resolve the FULL outer underlay `ForwardingLookupResult` for a WG
/// encap decision against its SELECTED peer endpoint. The WG endpoint-level
/// `destination` is zeroed (`0.0.0.0`/`::`) at build time — the peer carries
/// the real outer hop — so the outer egress, next-hop neighbor MAC, source,
/// and VLAN MUST all follow the peer route, NOT the placeholder (which
/// NoRoutes → blackhole, or matches the wrong default route's adjacency).
/// The result preserves the selected outer transport route identity; callers
/// derive the egress ifindex via `outer_egress_ifindex_or_fallback` and read
/// neighbor/L2 attributes from the same immutable forwarding snapshot.
///
/// Bumps `OUTER_ROUTE_RESOLVE_COUNT` exactly once — the #3992 single-FIB-LPM-
/// per-packet invariant. The egress ifindex is ROUTE-derived (a missing
/// underlay neighbor resolves to `MissingNeighbor` with the physical egress
/// still populated), but the encap path reads `neighbor_mac` from this same
/// resolution, so it MUST thread the runtime `dynamic_neighbors` map
/// (#14657): after #13978 removed the session-neighbor fallback, a next hop
/// learned only into `ShardedNeighborMap` resolved to `neighbor_mac = None`
/// here and `wg_encap_frame` failed closed on every transit
/// packet — a permanent blackhole, with no MissingNeighbor requeue. The
/// caller must not substitute a neighbor MAC from the session's unrelated
/// resolution.
#[inline]
fn outer_physical_egress_resolution(
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
    outer_dst: IpAddr,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> ForwardingLookupResult {
    #[cfg(test)]
    outer_route_resolve_count_bump();
    // #2734: WG outer underlay resolution is per-tunnel-endpoint, not
    // per-inner-flow — pass None (per-destination ECMP spread).
    match outer_dst {
        IpAddr::V4(ip) => lookup_forwarding_resolution_v4(
            forwarding,
            dynamic_neighbors,
            ip,
            &endpoint.transport_table,
            1,
            false,
            None,
        ),
        IpAddr::V6(ip) => lookup_forwarding_resolution_v6(
            forwarding,
            dynamic_neighbors,
            ip,
            &endpoint.transport_table,
            1,
            false,
            None,
        ),
    }
}

/// The physical underlay egress ifindex from a resolved outer resolution,
/// with the conservative fallback to the decision's own `egress_ifindex` (the
/// tunnel LOGICAL ifindex) when the peer endpoint is genuinely unrouted /
/// non-positive / resolves onto a tunnel interface. A route-derived egress
/// remains available for an unresolved (dynamic-learned) neighbor.
#[inline]
fn outer_egress_ifindex_or_fallback(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    outer: &ForwardingLookupResult,
) -> i32 {
    outer_egress_ifindex_for_fallback(decision.resolution.egress_ifindex, forwarding, outer)
}

#[inline]
fn outer_egress_ifindex_for_fallback(
    fallback_ifindex: i32,
    forwarding: &ForwardingState,
    outer: &ForwardingLookupResult,
) -> i32 {
    let outer = &outer.resolution;
    if outer.egress_ifindex > 0
        && outer.disposition != ForwardingDisposition::NoRoute
        && !forwarding.tunnel_interfaces.contains(&outer.egress_ifindex)
    {
        outer.egress_ifindex
    } else {
        fallback_ifindex
    }
}

/// (#2680). Derived from the same `outer_physical_egress_resolution` used for
/// the outer-source lookup, so the MTU guard and source resolve the SAME
/// physical egress.
///
/// The inner packet's own logical/PMTUD MTU is a SEPARATE concern handled
/// by the WG inner-MTU clamp / post-transform PMTUD on the TX dispatcher
/// (#2299/#2330/#2457); this helper is strictly outer-size-vs-physical-MTU.
/// Final fallback (egress row missing / MTU 0) is 1500.
#[inline]
fn outer_physical_egress_mtu(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
    outer_dst: IpAddr,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> usize {
    let outer = outer_physical_egress_resolution(
        forwarding,
        endpoint,
        outer_dst,
        dynamic_neighbors,
    );
    let physical_ifindex = outer_egress_ifindex_or_fallback(decision, forwarding, &outer);
    let base = outer_physical_egress_base_mtu(forwarding, physical_ifindex, &outer);
    // #16711: a learned per-peer outer PMTU (validated underlay PTB)
    // caps the local/route budget. Resolved by peer endpoint address
    // so every consumer of this SSOT (encap guard via its inline twin,
    // PTB, segmentation) honours the same learned value.
    match wg_learned_pmtu_for_endpoint(forwarding, endpoint, outer_dst) {
        Some(pmtu) => crate::afxdp::forwarding::min_nonzero_mtu(base, pmtu),
        None => base,
    }
}

#[inline]
fn outer_physical_egress_base_mtu(
    forwarding: &ForwardingState,
    physical_ifindex: i32,
    outer: &ForwardingLookupResult,
) -> usize {
    let interface_mtu = forwarding
        .egress
        .get(&physical_ifindex)
        .map(|e| e.mtu)
        .filter(|m| *m > 0)
        .unwrap_or(1500);
    crate::afxdp::forwarding::min_nonzero_mtu(
        interface_mtu,
        outer.resolution.route_mtu as usize,
    )
}

/// #16711: the fresh learned outer PMTU of the peer whose live
/// (configured-or-roamed) endpoint is `outer_dst`, in `endpoint`'s
/// own engine. Endpoint addresses are the underlay identity a PTB
/// quote names; several peers sharing one endpoint address share
/// the underlay, so the smallest fresh value wins. `None` when no
/// peer claims that endpoint or none has fresh state.
#[inline]
fn wg_learned_pmtu_for_endpoint(
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
    outer_dst: IpAddr,
) -> Option<usize> {
    forwarding
        .wg_engines
        .get(&endpoint.id)
        .and_then(|engine| {
            engine.learned_pmtu_for_endpoint_ip(outer_dst, monotonic_nanos())
        })
}

/// #16711: min of a local/route outer MTU and the selected peer's
/// fresh learned PMTU (by pubkey — the encap path already holds the
/// LPM-selected pubkey, so no endpoint scan is needed there).
#[inline]
fn cap_outer_mtu_with_peer_pmtu(
    engine: &crate::afxdp::wg::WgEngine,
    peer_pubkey: &[u8; 32],
    outer_mtu: usize,
) -> usize {
    match engine.peer_pmtu(peer_pubkey, monotonic_nanos()) {
        Some(pmtu) => crate::afxdp::forwarding::min_nonzero_mtu(outer_mtu, pmtu),
        None => outer_mtu,
    }
}
/// The peer-endpoint outer destination whose underlay MTU the PTB must
/// derive from, for a given inner destination (#2845).
///
/// The encap path selects the egress peer by the inner destination's
/// longest-prefix match in the AllowedIPs table
/// (`wg_encap_frame` → `engine.peer_for_dest`) and resolves the outer hop
/// from THAT peer's endpoint. Different peers of one wg interface can have
/// different endpoints / underlay paths / MTUs, so the PTB must select the
/// SAME peer rather than assuming one underlay per interface.
///
/// Resolution mirrors the encap path exactly: the live engine
/// (`forwarding.wg_engines`) owns the AllowedIPs LPM and the per-snapshot
/// endpoint binding (#2836), so the PTB and the encap agree on both the peer
/// and its (possibly roamed) endpoint.
///
/// Returns:
///   - `Some(ip)` — a covering peer was found with a known endpoint; resolve
///     the underlay via the route to `ip`.
///   - `None` — either no inner destination was available, no live engine is
///     present yet, or no peer covers the inner destination: fall back to the
///     pre-#2845 first-peer-with-endpoint behaviour (byte-identical in the
///     single-underlay common case, the only available answer with no inner
///     destination to select on).
///
/// NOTE: a covering peer found with NO endpoint (responder-only / unlearned)
/// resolves to that peer's `None` and is returned as `None` here — the caller
/// then uses the conservative logical-ifindex fallback rather than borrowing a
/// DIFFERENT peer's underlay (which would reintroduce the #2845 mismatch). The
/// encap path drops such a packet anyway, so the PTB value is moot.
/// `wg_peer_outer_dst` with an optional caller-loaded engine table
/// snapshot (#15250): a caller that selects the peer more than once
/// for one packet loads the table ONCE via `WgEngine::table_snapshot`
/// and passes it here, so the packet pays one ArcSwap load and every
/// selection observes the same atomic snapshot. `None` loads afresh
/// (single-selection callers).
#[inline]
fn wg_peer_outer_dst(
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
    inner_dst: Option<IpAddr>,
    table: Option<&std::sync::Arc<crate::afxdp::wg::PeerTable>>,
) -> Option<IpAddr> {
    if let Some(dst) = inner_dst {
        if let Some(engine) = forwarding.wg_engines.get(&endpoint.id) {
            let selected = match table {
                Some(t) => crate::afxdp::wg::WgEngine::peer_for_dest_in(t, dst),
                None => engine.peer_for_dest(dst),
            };
            if let Some((_pubkey, peer_endpoint)) = selected {
                // A covering peer was found: use ITS endpoint (or None if the
                // peer has no learned/configured endpoint — see the doc note).
                return peer_endpoint.map(|ep| ep.ip());
            }
        }
    }
    // No inner dst, no live engine, or no covering peer: the pre-#2845
    // first-peer-with-endpoint behaviour. Byte-identical in the single-
    // underlay common case (one peer, or all peers on one underlay).
    endpoint
        .wg_peers
        .iter()
        .find_map(|peer| peer.endpoint.map(|ep| ep.ip()))
}


/// #14118: the (outer family, physical outer MTU) of the peer the encap
/// path will SELECT for `inner_dst` — the family/MTU pair a pre-encap
/// inner-size budget (TCP segmentation, PTB) must subtract WG overhead
/// against. The family follows the SELECTED peer endpoint address
/// (canonicalized, so a v4-mapped learned endpoint charges the v4
/// overhead), NOT `endpoint.outer_family`: a WG row's outer family
/// describes its placeholder transport, while peers of one interface may
/// mix v4 and v6 endpoints on different underlays. The MTU comes from the
/// same `outer_physical_egress_mtu` used by the PTB path (per-peer route MTU
/// included). When no peer endpoint resolves, the family falls back to
/// the endpoint row's family and the MTU to the logical-ifindex fallback;
/// the encap path drops such a packet anyway, so the budget value is moot
/// beyond staying conservative.
#[inline]
pub(in crate::afxdp) fn wg_selected_peer_outer(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
    inner_dst: Option<IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> (i32, usize) {
    // Resolve the selected peer ONCE: with an engine present the LPM
    // answer (including a covering peer with NO endpoint, which must
    // NOT borrow another peer) mirrors `wg_peer_outer_dst`; without an
    // engine answer, fall back to its first-peer rule.
    let outer_dst = wg_peer_outer_dst(forwarding, endpoint, inner_dst, None);
    let outer_mtu = match outer_dst {
        Some(dst) => outer_physical_egress_mtu(
            decision,
            forwarding,
            endpoint,
            dst,
            dynamic_neighbors,
        ),
        None => forwarding
            .egress
            .get(&decision.resolution.egress_ifindex)
            .map(|e| e.mtu)
            .filter(|m| *m > 0)
            .unwrap_or(1500),
    };
    let outer_family = outer_dst
        .map(|dst| match crate::afxdp::wg::canonicalize_endpoint(
            std::net::SocketAddr::new(dst, 0),
        )
        .ip()
        {
            IpAddr::V6(_) => libc::AF_INET6,
            IpAddr::V4(_) => libc::AF_INET,
        })
        .unwrap_or(endpoint.outer_family);
    (outer_family, outer_mtu)
}

/// #6308: the PHYSICAL underlay egress ifindex a WG transit-egress frame must
/// be DISPATCHED to — resolved against the SAME selected-peer route #5292 uses
/// for the frame BYTES, so the dispatch SSOT and the frame-bytes SSOT agree on
/// one physical NIC.
///
/// The TX dispatcher picks the egress binding from `decision.resolution`'s
/// `tx_ifindex` (the physical bind ifindex) or, when that is 0, from
/// `resolve_tx_binding_ifindex(egress_ifindex)`. For a WG transit-egress
/// decision the resolution SSOT (`resolve_tunnel_forwarding_resolution`) is
/// built against the endpoint's ZEROED destination (`0.0.0.0`/`::` — the peer
/// carries the real outer hop, #2837), so it stores `egress_ifindex =` the
/// tunnel LOGICAL wgN ifindex and:
///   * WG transport table HAS a default route → `tx_ifindex =` the default
///     egress bind ifindex (= the physical WAN parent). Dispatch already
///     egresses the correct NIC; this helper is not consulted (the caller
///     keeps the `tx_ifindex > 0` fast path — common case, UNCHANGED).
///   * WG transport table has ONLY a specific peer route, NO default →
///     `0.0.0.0`/`::` NoRoutes → `tx_ifindex = 0`; the fallback
///     `resolve_tx_binding_ifindex(logical wgN)` returns the logical ifindex
///     (which has no XSK binding) → the TX dispatcher NO_EGRESS_BINDING-DROPS a
///     frame #5292 built correctly. This is the #6308 bug.
///
/// This helper resolves the physical underlay egress the SAME way #5292 does
/// for the frame bytes: select the egress peer by the inner destination's
/// AllowedIPs LPM (`wg_peer_outer_dst` → `engine.peer_for_dest`) and resolve
/// that peer's endpoint through the endpoint transport table
/// (`outer_physical_egress_resolution` → `outer_egress_ifindex_or_fallback`).
/// The caller feeds the result to `resolve_tx_binding_ifindex`, so a specific
/// peer route egresses its physical NIC (which has a binding) instead of the
/// logical wgN fallback.
///
/// #6340: the peer selection is keyed on the POST-NAT inner dst
/// (`decision.nat.rewrite_dst` when a same-family DNAT applies, else the frame
/// dst) so DISPATCH resolves the SAME peer `wg_encap_frame` emits bytes for —
/// the encap builder applies DNAT into the outgoing frame before its own peer
/// LPM (`inner_dst_ip(&out)`), so a DNAT-across-AllowedIPs-peers flow on
/// distinct underlays must not split the dispatch NIC from the byte NIC. NAT64
/// follows the same rule with its translated destination: for a forward
/// v6-to-v4 packet that is `rewrite_dst`, and for a reverse v4-to-v6 packet
/// that destination is not recoverable from the decision alone, so that
/// direction keeps the logical fallback (fail-closed, never mis-selected).
///
/// Returns `None` — the caller keeps the pre-#6308 logical fallback — when the
/// decision is not a WG transit-egress (no tunnel id / a GRE or unknown mode),
/// or no covering peer with an endpoint exists. `Some(logical egress_ifindex)`
/// on a genuine NoRoute to the selected peer (via
/// `outer_egress_ifindex_or_fallback`'s conservative fallback): the packet is
/// undeliverable regardless, so dispatch still fails closed exactly as before.
///
/// #3992: this resolves the outer route once for DISPATCH; `wg_encap_frame`
/// resolves it once more for the BYTES. Both firings happen ONLY on the
/// tx_ifindex == 0 (no-default-route) path — the previously-DROPPED case — so
/// no working (default-route) traffic pays a second FIB LPM.

#[inline]
fn wg_transit_inner_dst(
    decision: &SessionDecision,
    inner_frame: &[u8],
    inner_addr_family: u8,
    inner_l3_offset: u16,
    nat64_reverse: Option<&Nat64ReverseInfo>,
) -> Option<Option<IpAddr>> {
    // Same inner-destination peer selection the encap builder / PTB path use:
    // - NAT64 reverse (IPv4 -> IPv6): the translated IPv6 destination carried
    //   in `nat64_reverse.orig_src_v6` (fail-closed when absent);
    // - NAT64 forward (IPv6 -> IPv4): `decision.nat.rewrite_dst` (fail-closed
    //   when absent);
    // - non-NAT64: `decision.nat.rewrite_dst` when DNAT/NPTv6 applies, else
    //   the frame's parsed inner dst (with nibble-trusted `l3_offset` fallback).
    if decision.nat.nat64 {
        let translated = if inner_addr_family as i32 == libc::AF_INET {
            nat64_reverse.map(|info| IpAddr::V6(info.orig_src_v6))
        } else {
            decision.nat.rewrite_dst
        };
        // A NAT64 packet with no translated destination has no valid AllowedIPs
        // key: fail closed instead of letting `wg_peer_outer_dst` substitute an
        // arbitrary first peer.
        return translated.map(Some);
    }
    Some(decision.nat.rewrite_dst.or_else(|| {
        frame_l3_offset(inner_frame)
            .or_else(|| {
                crate::afxdp::frame::nibble_trusted_stamp(
                    inner_frame,
                    inner_l3_offset,
                    inner_addr_family,
                )
            })
            .and_then(|l3| inner_frame.get(l3..))
            .and_then(|pkt| crate::afxdp::gre::inner_dst_ip(pkt, inner_addr_family))
    }))
}

#[inline]
fn wg_transit_egress_physical_egress_ifindex_for_dst(
    resolution: ForwardingResolution,
    forwarding: &ForwardingState,
    inner_dst: Option<IpAddr>,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> Option<i32> {
    let id = resolution.tunnel_endpoint_id;
    if id == 0 {
        return None;
    }
    let endpoint = forwarding.tunnel_endpoints.get(&id)?;
    if endpoint.kind != TunnelKind::WireGuard {
        return None;
    }
    let outer_dst = wg_peer_outer_dst(forwarding, endpoint, inner_dst, None)?;
    let outer = outer_physical_egress_resolution(
        forwarding,
        endpoint,
        outer_dst,
        dynamic_neighbors,
    );
    Some(outer_egress_ifindex_for_fallback(
        resolution.egress_ifindex,
        forwarding,
        &outer,
    ))
}

pub(in crate::afxdp) fn wg_transit_egress_physical_egress_ifindex(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    inner_frame: &[u8],
    inner_addr_family: u8,
    inner_l3_offset: u16,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> Option<i32> {
    if decision.resolution.tunnel_endpoint_id == 0 {
        return None;
    }
    let inner_dst = wg_transit_inner_dst(
        decision,
        inner_frame,
        inner_addr_family,
        inner_l3_offset,
        None,
    )?;
    wg_transit_egress_physical_egress_ifindex_for_dst(
        decision.resolution,
        forwarding,
        inner_dst,
        dynamic_neighbors,
    )
}

/// #19171 (raw-lookup census U1): HA judgment of a WireGuard transit
/// resolution's SELECTED peer for an already-computed post-translation inner
/// destination (used on the miss path before session/NAT admission, where
/// `effective_resolution_target` already covers native v4/v6, DNAT, NPTv6, and
/// NAT64 forward).
///
/// Passes `None` for `dynamic_neighbors` because only the route-derived
/// `egress_ifindex` is needed and `neighbor_mac` is never read — eliminating a
/// redundant `ShardedNeighborMap` lookup per WireGuard packet.
#[inline]
pub(in crate::afxdp) fn wg_transit_selected_peer_inactive_rg_for_dst(
    resolution: ForwardingResolution,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    inner_dst: Option<IpAddr>,
) -> Option<i32> {
    if resolution.tunnel_endpoint_id == 0
        || ha_state.is_empty()
        || !matches!(
            resolution.disposition,
            ForwardingDisposition::ForwardCandidate
                | ForwardingDisposition::MissingNeighbor
                | ForwardingDisposition::HAInactive
        )
    {
        return None;
    }
    let peer_egress = wg_transit_egress_physical_egress_ifindex_for_dst(
        resolution, forwarding, inner_dst, None,
    )?;
    let rg = crate::afxdp::forwarding::owner_rg_for_flow(forwarding, peer_egress);
    (rg > 0
        && !ha_state
            .get(&rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs)))
    .then_some(rg)
}

/// #19171 (raw-lookup census U1): the HA judgment of a WireGuard transit
/// packet's SELECTED peer. Returns the outer-egress RG when that RG is
/// inactive here, else `None`.
///
/// The session-level gate (`enforce_ha_resolution_snapshot`'s WireGuard arm)
/// keys on the decision's outer next hop. A transit decision resolves the
/// endpoint row's unspecified destination, so that next hop is the transport
/// table's DEFAULT gateway, not the route to the peer AllowedIPs selects per
/// packet. A peer reached through another interface was never judged. Since
/// #19171 a peer-owned connected prefix answers the peer route with the
/// peer-owned interface, so a peer endpoint inside one transmitted there.
///
/// Threads `nat64_reverse` so NAT64 reverse (IPv4 -> IPv6) WireGuard transit
/// selects its peer from the translated IPv6 destination (`orig_src_v6`),
/// judged identically to native v4/v6 and NAT64 forward. Passes `None` for
/// `dynamic_neighbors` (only the route-derived `egress_ifindex` is needed,
/// never `neighbor_mac`). An empty HA map is a standalone node (no gate), as
/// in enforce. Non-tunnel and non-forwardable decisions return `None` before
/// any lookup.
#[expect(clippy::too_many_arguments, reason = "#19171: mirrors the dispatch helper plus HA and NAT64 reverse")]
#[inline]
pub(in crate::afxdp) fn wg_transit_selected_peer_inactive_rg(
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    inner_frame: &[u8],
    inner_addr_family: u8,
    inner_l3_offset: u16,
    nat64_reverse: Option<&Nat64ReverseInfo>,
) -> Option<i32> {
    if decision.resolution.tunnel_endpoint_id == 0
        || ha_state.is_empty()
        || !matches!(
            decision.resolution.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        )
    {
        return None;
    }
    let inner_dst = wg_transit_inner_dst(
        decision,
        inner_frame,
        inner_addr_family,
        inner_l3_offset,
        nat64_reverse,
    )?;
    wg_transit_selected_peer_inactive_rg_for_dst(
        decision.resolution,
        forwarding,
        ha_state,
        now_secs,
        inner_dst,
    )
}

/// #19237: resolve the outer IPv4 source for a WireGuard transit encap frame.
/// Uses the configured `endpoint.source` when it is a non-unspecified IPv4
/// address (so worker encap matches worker decap's `endpoint.source == dst_ip`
/// contract and the control socket's `IP_PKTINFO` pin even for secondary WAN or
/// loopback sources), falling back to the physical underlay egress primary
/// (#2701) when `endpoint.source` is unspecified or cross-family (IPv6).
#[inline]
fn wg_outer_source_v4(
    endpoint: &TunnelEndpoint,
    egress: Option<&EgressInterface>,
) -> Option<std::net::Ipv4Addr> {
    if let Some(IpAddr::V4(src)) = crate::afxdp::wg::canonical_wg_outer_source(endpoint.source) {
        return Some(src);
    }
    egress.and_then(|e| e.primary_v4)
}

/// #19237: resolve the outer IPv6 source for a WireGuard transit encap frame.
/// Uses the configured `endpoint.source` when it is a non-unspecified native
/// IPv6 address (excluding v4-mapped/compat), falling back to the physical
/// underlay egress primary (#2701) when unspecified or cross-family (IPv4).
#[inline]
fn wg_outer_source_v6(
    endpoint: &TunnelEndpoint,
    egress: Option<&EgressInterface>,
) -> Option<std::net::Ipv6Addr> {
    if let Some(IpAddr::V6(src)) = crate::afxdp::wg::canonical_wg_outer_source(endpoint.source) {
        return Some(src);
    }
    egress.and_then(|e| e.primary_v6)
}

pub(in crate::afxdp) struct WgEncapCommit {
    pub(in crate::afxdp) peer_pubkey: [u8; 32],
    pub(in crate::afxdp) outcome: crate::afxdp::wg::EncapOutcome,
}




pub(super) fn wg_encap_frame(
    inner_frame: &[u8],
    inner_meta: impl Into<ForwardPacketMeta>,
    decision: &SessionDecision,
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
) -> Option<(crate::afxdp::cos::redirect_pool::PooledBuffer, WgEncapCommit)> {
    let inner_meta = inner_meta.into();
    let id = decision.resolution.tunnel_endpoint_id;
    let endpoint = forwarding.tunnel_endpoints.get(&id)?;
    // #1873 (Codex code r2): refuse to encapsulate when the id's
    // owning netdev differs from the one recorded in the session's
    // stored resolution (egress_ifindex = logical_ifindex at resolve
    // time) — a re-owned id must fail the build (R-C gate drops the
    // frame), never encapsulate into the new owner.
    if decision.resolution.egress_ifindex > 0
        && endpoint.logical_ifindex != decision.resolution.egress_ifindex
    {
        return None;
    }
    let engine = forwarding.wg_engines.get(&id)?;

    // Extract the inner IP packet (strip L2). The stamp fallback is
    // nibble-gated (SPARK-m3): an unverified stamp must not select the
    // inner packet the encap path authenticates-and-sends.
    let inner_l3 = frame_l3_offset(inner_frame).or_else(|| {
        crate::afxdp::frame::nibble_trusted_stamp(
            inner_frame,
            inner_meta.l3_offset,
            inner_meta.addr_family,
        )
    })?;
    let inner_packet = inner_frame.get(inner_l3..)?;
    let inner_len = packet_trimmed_len(inner_packet, inner_meta.addr_family)?;
    let inner_packet = &inner_packet[..inner_len];

    // #1434 B1b cryptokey routing: select the egress peer by the inner
    // destination's longest-prefix match in the AllowedIPs table (NOT a
    // single scalar peer). A packet with no covering peer is dropped —
    // there is no peer to encrypt it to.
    let inner_dst = crate::afxdp::gre::inner_dst_ip(inner_packet, inner_meta.addr_family)?;
    let (peer_pubkey, peer_endpoint) = engine.peer_for_dest(inner_dst)?;
    // A responder-only peer with no learned endpoint cannot be an encap
    // TARGET on this transit path (the control thread learns the
    // endpoint from inbound traffic; this AF_XDP transit site has no
    // such state). Drop rather than encap to a phantom destination.
    let peer_endpoint = peer_endpoint?;
    // #2303: copy the inner DSCP+ECN onto the outer header (uniform
    // DSCP model + RFC 6040 ECN ingress copy) instead of hardcoding 0.
    let outer_tos = crate::afxdp::gre::inner_tos_byte(inner_packet, inner_meta.addr_family);

    // Outer family follows the peer endpoint address.
    let outer_v6 = peer_endpoint.is_ipv6();
    let outer_ip_len = if outer_v6 { 40 } else { 20 };

    // Exact pad-aware MTU guard (plan §7, Codex r3). The WG record is
    // WG_DATA_HEADER_LEN + pad_to_16(inner) + POLY1305_TAG_LEN; the full
    // outer frame adds eth + outer IP + UDP(8). Drop oversize rather than
    // letting the kernel fragment the outer datagram.
    //
    // #2680/#2701/#3992/#5292: resolve the PHYSICAL underlay egress ONCE per
    // packet (a single FIB LPM to the SELECTED peer endpoint — the real outer
    // hop for WG) and derive the FULL outer identity from that ONE snapshot:
    // the outer-MTU guard, the outer IP SOURCE, AND (since #5292) the outer L2
    // header (dst MAC / src MAC / VLAN). The WG endpoint destination is zeroed
    // (`0.0.0.0`/`::`) at build time, so `decision.resolution` — resolved
    // against that placeholder BEFORE the AllowedIPs peer selection above — is
    // either NoRoute (no L2 → blackhole) or the WRONG default route's adjacency
    // (its neighbor MAC / src MAC / VLAN describe a different egress than the
    // selected peer needs). The OUTER datagram must fit the PHYSICAL underlay
    // MTU and carry the PHYSICAL egress L2/VLAN, NOT
    // `decision.resolution.egress_ifindex` (the tunnel LOGICAL ifindex, MTU
    // ~1420, tunnel-address L2); the logical/inner MTU is a separate concern
    // handled by the inner-MTU clamp.
    //
    // #3992: `outer_physical_egress_resolution` performs the single FIB LPM
    // (pre-#3992 the identical route was resolved twice — MTU guard + source).
    // `outer_physical_egress_mtu` remains the SSOT used by PTB through
    // `wg_selected_peer_outer`; here we read the MTU straight off the
    // single shared `egress` row so the guard MTU is byte-identical.
    let outer_resolution = outer_physical_egress_resolution(
        forwarding,
        endpoint,
        peer_endpoint.ip(),
        dynamic_neighbors,
    );
    let physical_egress_ifindex =
        outer_egress_ifindex_or_fallback(decision, forwarding, &outer_resolution);
    let egress = forwarding.egress.get(&physical_egress_ifindex);
    let interface_mtu = egress.map(|e| e.mtu).filter(|m| *m > 0).unwrap_or(1500);
    let outer_mtu = crate::afxdp::forwarding::min_nonzero_mtu(
        interface_mtu,
        outer_resolution.resolution.route_mtu as usize,
    );
    // #16711: cap by the selected peer's learned outer PMTU (validated
    // underlay PTB). Without this the encap would re-emit an outer the
    // downstream hop already told us it cannot carry.
    let outer_mtu = cap_outer_mtu_with_peer_pmtu(engine, &peer_pubkey, outer_mtu);

    // #13978: never borrow the session's neighbor for this outer route. The
    // selected peer's underlay resolution is the only valid source of the
    // destination MAC: if its next hop is unresolved, fail closed rather than
    // emit a frame addressed to a potentially different adjacency.
    let src_mac = match egress {
        Some(e) => e.src_mac,
        None => decision.resolution.src_mac?,
    };
    let vlan_id = match egress {
        Some(_) => forwarding.egress_tx_vlan_id(physical_egress_ifindex),
        None => decision.resolution.tx_vlan_id,
    };
    let qinq_tag = forwarding
        .parity
        .qinq_egress_tag(physical_egress_ifindex)
        .or_else(|| {
            forwarding
                .parity
                .qinq_egress_tag(outer_resolution.resolution.egress_ifindex)
        });
    let dst_mac = outer_resolution.resolution.neighbor_mac?;
    let outer_eth_len = super::qinq::eth_header_len_with_qinq(vlan_id, qinq_tag);
    let inner_budget = wg_inner_budget(outer_mtu, outer_v6);
    let wg_record_len = WG_DATA_HEADER_LEN + padded_len_capped(inner_packet.len(), inner_budget) + POLY1305_TAG_LEN;
    // #16512: an IPv6 inner in (budget, 1280] on a sub-1280 tunnel is
    // delivered by fragmenting the OUTER IPv4 datagram below IPv6
    // (RFC 8200 §5), not dropped. Admit exactly that band (IPv4 outer
    // only); every other oversize keeps the drop.
    let sub1280_v6 = inner_meta.addr_family as i32 == libc::AF_INET6
        && !outer_v6
        && inner_packet.len() > inner_budget
        && inner_packet.len() <= 1280;
    if !sub1280_v6
        && (inner_packet.len() > inner_budget
            || wg_encapped_size_with_outer_mtu(inner_packet.len(), outer_v6, outer_mtu) > outer_mtu)
    {
        // #1865: the promised "follow-up" counter store — same
        // `encap_mtu_drops` counter as the control thread's symmetric
        // guard (the plan's both-guards requirement).
        //
        // #2330: when a PTB is OWED (inner IPv4 DF or IPv6), the TX
        // dispatcher's pre-build `post_transform_inner_mtu` decision fires
        // BEFORE this builder is called (advertising the WG inner MTU =
        // `wg::mss::wg_inner_mtu`, the inverse of `wg_encapped_size`),
        // `mtu_signalled` skips the encap build, and this site is never
        // reached for that case — so the PTB and this drop counter never
        // both fire. Since #10705 the same pre-build decision converts a
        // DF-clear oversize inner into a PTB as well, so this guard is the
        // backstop for a suppressed/unbuildable PTB or an unknown inner
        // MTU (fail-open forward), not the common case.
        crate::afxdp::wg::counters::WgCounters::bump(&engine.counters().encap_mtu_drops);
        return None;
    }

    // #2792 (agy-review-048 finding 048-11): eliminate the per-packet
    // heap churn. The pre-#2792 code allocated TWO Vecs per packet here —
    // an intermediate `wg_record` scratch for `try_encap`, then copied
    // that scratch into a second `out` frame Vec. Both are gone:
    //
    //   1. `wg_record` (removed): `try_encap` writes the WG transport
    //      record (data header + ciphertext + Poly1305 tag) starting at
    //      `out[0]` of whatever `&mut [u8]` it is handed. We hand it the
    //      UDP payload slot of `out` directly, so the encrypt lands in
    //      its final position — no intermediate buffer and no follow-up
    //      copy. The plaintext is staged on the stack inside `try_encap`
    //      (MaybeUninit), so the in-place encrypt is sound: snow's
    //      non-overlapping plaintext/ciphertext requirement is satisfied
    //      by that stack staging, not by a separate output buffer.
    //
    //   2. `out` is now sized ONCE to the pad-aware maximum record length
    //      (`wg_record_len`, the same arithmetic the MTU guard already
    //      validated above) and truncated to the actual encapped length
    //      after `try_encap` reports it. The single remaining `out`
    //      allocation is the function's owned return value (the
    //      `Vec<Vec<u8>>` TCP-segmentation caller needs an owned frame per
    //      segment) and is byte-for-byte identical to the GRE sibling's
    //      `encapsulate_native_gre_frame` output Vec — no WG-specific
    //      extra alloc remains.
    //
    // Wire output is unchanged: same header bytes, same ciphertext+tag,
    // same outer framing (proved byte-identical by
    // `wg_encap_in_place_matches_separate_buffer`).
    let outer_ip_start = outer_eth_len;
    let udp_start = outer_ip_start + outer_ip_len;
    let payload_start = udp_start + 8;
    // #19008: check out a reusable thread-local `PooledBuffer` sized to the
    // pad-aware maximum WG record; truncate to `frame_len` once `try_encap`
    // reports `outcome.len`, and recycle `out` on any failure arm. Every byte
    // in `0..frame_len` is overwritten (eth + outer IP + UDP + WG record).
    let max_frame_len = payload_start + wg_record_len;
    let mut out = crate::afxdp::cos::redirect_pool::checkout_with_capacity(max_frame_len);
    crate::afxdp::cos::redirect_pool::extend_pooled_for_build(&mut out, max_frame_len);

    let Some(commit) = (|| -> Option<WgEncapCommit> {
        let outcome = match engine.try_encap_capped(
            &peer_pubkey,
            inner_packet,
            out.get_mut(payload_start..payload_start + wg_record_len)?,
            inner_budget,
        ) {
            Ok(o) => o,
            Err(EncapError::NoSession) => {
                // Request a handshake for THIS peer (rate-limited relaxed atomic,
                // #5164) and drop.
                engine.request_handshake(&peer_pubkey, monotonic_nanos());
                return None;
            }
            Err(_) => return None,
        };
        let wg_record_actual = outcome.len;
        let udp_len = 8 + wg_record_actual;
        let frame_len = outer_eth_len + outer_ip_len + udp_len;
        out.truncate(frame_len);

        super::qinq::write_eth_header_or_qinq(
            out.get_mut(..outer_eth_len)?,
            dst_mac,
            src_mac,
            vlan_id,
            qinq_tag,
            if outer_v6 { 0x86dd } else { 0x0800 },
        )?;

        // Source IP/port: the configured tunnel source when same-family and
        // non-unspecified (#19237), otherwise the physical underlay egress primary
        // (#2701), plus the WG listen port; destination: the peer endpoint.
        //
        // #19237: worker decap (`wg/decap.rs`) requires same-family outer dst ==
        // `endpoint.source`, and the control socket pins `IP_PKTINFO`/`IPV6_PKTINFO`
        // to `endpoint.source`. Sourcing transit encap from `endpoint.source` keeps
        // secondary WAN / loopback sources symmetric across handshakes, encap, and
        // decap; unspecified or cross-family sources fall back cleanly to the
        // physical underlay egress primary resolved ONCE above (#3992).
        let src_port = endpoint.wg_listen_port;
        let dst_port = peer_endpoint.port();

        match (outer_v6, peer_endpoint.ip()) {
            (false, IpAddr::V4(dst)) => {
                let src = wg_outer_source_v4(endpoint, egress)?;
                let total_len = u16::try_from(outer_ip_len + udp_len).ok()?;
                write_ipv4_tunnel_header(
                    out.get_mut(outer_ip_start..outer_ip_start + 20)?,
                    src,
                    dst,
                    PROTO_UDP,
                    outer_tos,
                    endpoint.ttl,
                    total_len,
                    false,
                )?;
                // UDP checksum is optional over IPv4; leave 0 (disabled).
                write_udp_header(
                    out.get_mut(udp_start..udp_start + 8)?,
                    src_port,
                    dst_port,
                    u16::try_from(udp_len).ok()?,
                    0,
                )?;
            }
            (true, IpAddr::V6(dst)) => {
                let src = wg_outer_source_v6(endpoint, egress)?;
                let payload_len = u16::try_from(udp_len).ok()?;
                write_ipv6_header(
                    out.get_mut(outer_ip_start..outer_ip_start + 40)?,
                    src,
                    dst,
                    PROTO_UDP,
                    outer_tos,
                    /* flow_label */ 0,
                    endpoint.ttl,
                    payload_len,
                )?;
                // IPv6 mandates a non-zero UDP checksum. Compute over the
                // pseudo-header + UDP header + payload.
                write_udp_header(
                    out.get_mut(udp_start..udp_start + 8)?,
                    src_port,
                    dst_port,
                    payload_len,
                    0,
                )?;
                // #2651: use the AVX2-backed `checksum16_ipv6` helper (the same
                // routine the inner TCP/UDP/ICMPv6 paths use) instead of the
                // scalar word-at-a-time loop that used to live in
                // `udp6_checksum`. The pseudo-header layout is identical (src,
                // dst, payload-len-as-u32-BE, [0,0,0,next-header], payload) so the
                // one's-complement sum is byte-for-byte the same; we re-apply the
                // IPv6 mandatory 0x0000 -> 0xFFFF canonicalization at the call
                // site (RFC 768 / RFC 8200 — the UDPv6 checksum MUST be non-zero
                // on the wire, unlike v4 where 0 means "disabled"). Proven
                // byte-identical to the prior scalar reference across sizes
                // (odd/even, all-zero-sum -> 0xFFFF, max) by
                // `udp6_checksum_matches_scalar_reference`.
                let csum = udp6_checksum_optimized(src, dst, &out[udp_start..udp_start + udp_len]);
                out[udp_start + 6..udp_start + 8].copy_from_slice(&csum.to_be_bytes());
            }
            _ => return None,
        }
        Some(WgEncapCommit {
            peer_pubkey,
            outcome,
        })
    })() else {
        crate::afxdp::cos::redirect_pool::recycle(out);
        return None;
    };
    Some((out, commit))
}

/// #16711: outcome of consuming one underlay PTB candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum WgPtbOutcome {
    /// Quote validated against a live peer; PMTU stored/refreshed.
    Learned,
    /// Not a PTB for a live WG outer — caller falls through unchanged.
    Ignored,
}

/// #16711 / #19234: consume an admitted, non-decapped host-bound underlay
/// ICMPv6 Packet-Too-Big error addressed to a local WG outer source.
///
/// `frame` is the full L2 frame as received on `ingress_ifindex` (resolved
/// logical ingress interface); `l3_offset` is where its outer IP header
/// starts; `dynamic_neighbors` is the worker's live neighbor map for ECMP
/// underlay resolution; `now_ns` is the caller's batch monotonic timestamp.
/// Accepts ONLY:
///   - ICMPv6 type 2 code 0 (Packet Too Big), outer family IPv6, addressed
///     to an owned IPv6 interface/local address (`configured_iface_v6` or
///     `local_v6`, covering interface-mode SNAT WANs), with a valid ICMPv6
///     checksum over the declared IPv6 payload (trimming any L2 padding),
///     non-zero advertised MTU, and a quoted IPv6/UDP outer datagram whose
///     quoted payload length is >= 8 (UDP header) and whose declared L3
///     length strictly exceeds the advertised MTU (RFC 4443 §3.2), whose
///     quoted source equals the PTB's destination AND matches the WG
///     endpoint's outer underlay source (configured IPv6 source, or primary/
///     secondary IPv6 address on the resolved underlay egress / ECMP route
///     members when unspecified), whose quoted UDP src port equals the WG
///     endpoint's `wg_listen_port`, whose quoted UDP dst matches a live/
///     configured peer endpoint in `forwarding.wg_engines`, and whose
///     ingress routing instance matches the endpoint's `transport_table`.
///
/// #19234: ICMPv4 Type 3 Code 4 (Fragmentation Needed) is deliberately
/// ignored here: the AF_XDP WG IPv4 outer encap (`write_ipv4_tunnel_header`
/// with `df = false`) is always DF-clear, so conforming routers fragment
/// transit IPv4 outers rather than generating Frag-Needed. Accepting
/// ICMPv4 3/4 into the dataplane peer PMTU store served no legitimate
/// transit traffic while allowing a single off-path forged packet quoting
/// a peer's public 4-tuple to pin the peer's PMTU for 10 minutes. The
/// packet itself still falls through to normal `LocalDelivery` so the
/// kernel maintains its own PMTU cache for control-plane sockets.
///
/// Tunnel logical ingress interfaces and invalid (`<= 0`) ifindexes are
/// rejected; callers must additionally gate this behind host-inbound/lo0/
/// `junos-host` admission and exclude decapped/injected frames.
pub(in crate::afxdp) fn consume_wg_outer_ptb(
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    frame: &[u8],
    l3_offset: usize,
    ingress_ifindex: i32,
    now_ns: u64,
) -> WgPtbOutcome {
    if ingress_ifindex <= 0 || forwarding.tunnel_interfaces.contains(&ingress_ifindex) {
        return WgPtbOutcome::Ignored;
    }
    let Some(ip) = frame.get(l3_offset..) else {
        return WgPtbOutcome::Ignored;
    };
    if ip.is_empty() || forwarding.wg_engines.is_empty() {
        return WgPtbOutcome::Ignored;
    }
    match ip[0] >> 4 {
        6 => consume_wg_outer_ptb_v6(
            forwarding,
            dynamic_neighbors,
            ip,
            ingress_ifindex,
            now_ns,
        ),
        // #19234: AF_XDP WG IPv4 outer is DF-clear; do not learn dataplane
        // peer PMTU from ICMPv4 Frag-Needed.
        4 => WgPtbOutcome::Ignored,
        _ => WgPtbOutcome::Ignored,
    }
}

struct WgV6PtbQuote {
    outer_dst_local: std::net::Ipv6Addr,
    src_port: u16,
    quoted_dst: std::net::Ipv6Addr,
    dst_port: u16,
    advertised: usize,
}

fn consume_wg_outer_ptb_v6(
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    ip: &[u8],
    ingress_ifindex: i32,
    now_ns: u64,
) -> WgPtbOutcome {
    if ip.len() < 48 || ip[6] != PROTO_ICMPV6 {
        return WgPtbOutcome::Ignored;
    }
    // Trim Ethernet padding to the IPv6-declared payload length before
    // checksum verification and quote parsing. Minimum valid payload is
    // 8B ICMPv6 PTB header + 40B quoted IPv6 header + 8B quoted UDP = 56B.
    let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    if payload_len < 56 || ip.len() < 40 + payload_len {
        return WgPtbOutcome::Ignored;
    }
    let src = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&ip[8..24]).unwrap_or([0; 16]));
    let dst = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&ip[24..40]).unwrap_or([0; 16]));
    // #19234: check `configured_iface_v6` as well as `local_v6` (matching
    // `wg/decap.rs` / `owns_configured_ip`) so WAN interfaces using IPv6
    // interface-mode SNAT still accept valid ICMPv6 WG outer PTBs.
    if !forwarding.configured_iface_v6.contains(&dst) && !forwarding.local_v6.contains(&dst) {
        return WgPtbOutcome::Ignored;
    }
    let icmp = &ip[40..40 + payload_len];
    if icmp[0] != 2 || icmp[1] != 0 {
        return WgPtbOutcome::Ignored;
    }
    // #19234: verify ICMPv6 checksum before trusting advertised MTU or quote.
    if checksum16_ipv6(src, dst, PROTO_ICMPV6, icmp) != 0 {
        return WgPtbOutcome::Ignored;
    }
    let advertised = u32::from_be_bytes([icmp[4], icmp[5], icmp[6], icmp[7]]) as usize;
    if advertised == 0 {
        return WgPtbOutcome::Ignored;
    }
    let quote = &icmp[8..];
    // Quoted outer: IPv6 + UDP + 8-byte L4 floor (ports are in the
    // first 4; the floor mirrors the #9901 adequacy rule).
    if quote.len() < 48 || quote[0] >> 4 != 6 || quote[6] != PROTO_UDP {
        return WgPtbOutcome::Ignored;
    }
    // Reject structurally impossible UDP quotes (< 8B payload) and enforce
    // RFC 4443 §3.2: a PTB is only emitted when the quoted datagram's
    // declared length strictly exceeds the next-hop MTU advertised in it.
    let quoted_payload_len = u16::from_be_bytes([quote[4], quote[5]]) as usize;
    if quoted_payload_len < 8 {
        return WgPtbOutcome::Ignored;
    }
    let quoted_len = 40usize + quoted_payload_len;
    if quoted_len <= advertised {
        return WgPtbOutcome::Ignored;
    }
    let qsrc = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&quote[8..24]).unwrap_or([0; 16]));
    if qsrc != dst {
        // The quote's source must be the outer source the PTB was
        // addressed to (our egress primary); a mismatched quote did
        // not come from our datagram.
        return WgPtbOutcome::Ignored;
    }
    let quoted_dst =
        std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&quote[24..40]).unwrap_or([0; 16]));
    let src_port = u16::from_be_bytes([quote[40], quote[41]]);
    let dst_port = u16::from_be_bytes([quote[42], quote[43]]);
    learn_wg_pmtu(
        forwarding,
        dynamic_neighbors,
        ingress_ifindex,
        now_ns,
        WgV6PtbQuote {
            outer_dst_local: dst,
            src_port,
            quoted_dst,
            dst_port,
            advertised,
        },
    )
}

#[inline]
fn iface_owns_v6_outer_source(
    forwarding: &ForwardingState,
    ifindex: i32,
    outer_dst_local: std::net::Ipv6Addr,
) -> bool {
    if ifindex <= 0 || forwarding.tunnel_interfaces.contains(&ifindex) {
        return false;
    }
    if forwarding
        .egress
        .get(&ifindex)
        .and_then(|egress| egress.primary_v6)
        == Some(outer_dst_local)
    {
        return true;
    }
    forwarding
        .connected_v6
        .iter()
        .any(|row| row.ifindex == ifindex && row.host == outer_dst_local)
}

fn wg_underlay_v6_source_matches(
    forwarding: &ForwardingState,
    endpoint: &TunnelEndpoint,
    outer: &ForwardingLookupResult,
    quoted_dst: std::net::Ipv6Addr,
    outer_dst_local: std::net::Ipv6Addr,
) -> bool {
    if let Some(IpAddr::V6(src_v6)) = crate::afxdp::wg::canonical_wg_outer_source(endpoint.source) {
        return src_v6 == outer_dst_local;
    }
    if outer.resolution.disposition == ForwardingDisposition::NoRoute {
        return false;
    }
    if iface_owns_v6_outer_source(forwarding, outer.resolution.egress_ifindex, outer_dst_local) {
        return true;
    }
    // Check all ECMP next-hop members of the best matching IPv6 route for
    // `quoted_dst` in the endpoint's transport routing table so multi-path
    // underlay egress and secondary IPv6 addresses on any member still learn
    // while cross-VRF and unrelated interfaces stay rejected.
    let v6_table = if endpoint.transport_table.is_empty() {
        std::borrow::Cow::Borrowed("inet6.0")
    } else {
        crate::afxdp::forwarding::canonical_route_table(&endpoint.transport_table, true)
    };
    if let Some(routes) = forwarding.routes_v6.get(v6_table.as_ref())
        && let Some(best) = routes.iter().find(|r| {
            r.next_table.is_empty()
                && !r.discard
                && !r.reject
                && !r.all_next_hops_link_down()
                && r.prefix.contains(quoted_dst)
        })
    {
        let best_prefix_len = best.prefix.prefix_len();
        let best_pref = best.preference;
        for route in routes.iter().filter(|r| {
            r.next_table.is_empty()
                && !r.discard
                && !r.reject
                && !r.all_next_hops_link_down()
                && r.prefix.prefix_len() == best_prefix_len
                && r.preference == best_pref
                && r.prefix.contains(quoted_dst)
        }) {
            if route.next_hops.iter().any(|nh| {
                !nh.link_down
                    && iface_owns_v6_outer_source(forwarding, nh.ifindex, outer_dst_local)
            }) {
                return true;
            }
        }
    }
    false
}

fn learn_wg_pmtu(
    forwarding: &ForwardingState,
    dynamic_neighbors: Option<&Arc<ShardedNeighborMap>>,
    ingress_ifindex: i32,
    now_ns: u64,
    quote: WgV6PtbQuote,
) -> WgPtbOutcome {
    let ingress_instance = forwarding
        .ifindex_to_routing_instance
        .get(&ingress_ifindex)
        .map(String::as_str)
        .unwrap_or("");
    let quoted_dst_ip = IpAddr::V6(quote.quoted_dst);
    // Iterate `wg_engines` directly (matching `wg/decap.rs`) so non-WG
    // GRE/IPIP tunnel endpoints are never scanned.
    for (id, engine) in &forwarding.wg_engines {
        let Some(endpoint) = forwarding.tunnel_endpoints.get(id) else {
            continue;
        };
        if endpoint.kind != TunnelKind::WireGuard
            || endpoint.wg_listen_port == 0
            || endpoint.wg_listen_port != quote.src_port
        {
            continue;
        }
        // #19234: isolate PMTU learning to the endpoint's transport routing
        // instance so an arrival in another VRF cannot poison this tunnel.
        if transport_instance_of_table(&endpoint.transport_table) != ingress_instance {
            continue;
        }
        let Some(pubkey) = engine.peer_for_endpoint_ip_port(quoted_dst_ip, quote.dst_port) else {
            continue;
        };
        // Resolve the quoted peer's physical route exactly as
        // the encap and PTB consumers do, threading `dynamic_neighbors` so
        // ECMP next-hop selection sees live underlay reachability. This
        // local interface / static-route MTU is the maximum credible outer
        // PMTU; the peer's learned value must never exceed it.
        let outer = outer_physical_egress_resolution(
            forwarding,
            endpoint,
            quoted_dst_ip,
            dynamic_neighbors,
        );
        // #19234: the PTB destination (equal to quoted outer source) must
        // match the outer source address this WG endpoint actually uses for
        // that peer (configured IPv6 source, or primary/secondary IPv6 on
        // the resolved underlay egress / ECMP route members when unspecified),
        // never an unrelated local IP or NoRoute fallback.
        if !wg_underlay_v6_source_matches(
            forwarding,
            endpoint,
            &outer,
            quote.quoted_dst,
            quote.outer_dst_local,
        ) {
            continue;
        }
        let physical_ifindex =
            outer_egress_ifindex_for_fallback(endpoint.logical_ifindex, forwarding, &outer);
        let local_mtu = outer_physical_egress_base_mtu(forwarding, physical_ifindex, &outer);
        if engine.note_peer_pmtu(&pubkey, quote.advertised, true, local_mtu, now_ns) {
            crate::afxdp::wg::counters::WgCounters::bump(&engine.counters().pmtu_learned);
            return WgPtbOutcome::Learned;
        }
        return WgPtbOutcome::Ignored;
    }
    WgPtbOutcome::Ignored
}

/// RFC 768 / RFC 8200 IPv6 UDP checksum over the pseudo-header + UDP
/// datagram, computed with a deliberately naive scalar word-at-a-time
/// one's-complement loop. `udp` is the full UDP header+payload (checksum
/// field 0).
///
/// #2651: this was the production routine on the WG IPv6 egress hot path;
/// it has been replaced at the call site by the AVX2-backed
/// `checksum16_ipv6` helper. It is retained ONLY as the independent
/// reference oracle for the parity test
/// (`udp6_checksum_matches_scalar_reference`), which proves the optimized
/// helper produces the byte-identical wire checksum across odd/even
/// lengths, the all-zero-sum -> 0xFFFF mandatory-v6 case, and max size.
#[cfg(test)]
fn udp6_checksum_scalar_reference(
    src: std::net::Ipv6Addr,
    dst: std::net::Ipv6Addr,
    udp: &[u8],
) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.octets().chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    for chunk in dst.octets().chunks(2) {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    let len = udp.len() as u32;
    sum += (len >> 16) & 0xffff;
    sum += len & 0xffff;
    sum += PROTO_UDP as u32; // next-header
    let mut i = 0;
    while i + 1 < udp.len() {
        sum += u16::from_be_bytes([udp[i], udp[i + 1]]) as u32;
        i += 2;
    }
    if i < udp.len() {
        sum += (udp[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    if csum == 0 { 0xffff } else { csum }
}

/// The production WG IPv6 outer UDP checksum: the AVX2-backed
/// `checksum16_ipv6` one's-complement sum over the pseudo-header + UDP
/// datagram, with the RFC 768 / RFC 8200 mandatory 0x0000 -> 0xFFFF
/// canonicalization applied. Mirrors the call site so tests exercise the
/// exact production formula. `udp` is the full UDP header+payload
/// (checksum field 0).
fn udp6_checksum_optimized(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, udp: &[u8]) -> u16 {
    let csum = checksum16_ipv6(src, dst, PROTO_UDP, udp);
    if csum == 0 { 0xffff } else { csum }
}

#[cfg(test)]
#[path = "wg_tests.rs"]
mod tests;
