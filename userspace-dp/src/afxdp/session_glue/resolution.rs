use super::*;

pub(in crate::afxdp) fn resolution_target_for_session(flow: &SessionFlow,
decision: SessionDecision,) -> IpAddr {
    decision.nat.rewrite_dst.unwrap_or(flow.dst_ip)
}

/// Resolve the policy discriminator used by a helper policy-list read.
///
/// `prepublish` requests target IDs from the currently published policy
/// snapshot. A session's stored `policy_id` is its admission-time positional
/// value, so bound rows resolve through their stable rule handle. Unbound
/// peer-synced and SharedPromote rows are excluded from prepublish ID matching
/// because their scalar may be stale; locally authored unbound rows retain
/// scalar behavior. Legacy reads retain their timestamp-fenced scalar behavior.
pub(crate) fn policy_id_for_list_request(
    forwarding: &ForwardingState,
    metadata: &crate::session::SessionMetadata,
    origin: crate::session::SessionOrigin,
    mode: &str,
) -> Option<u32> {
    if mode != "prepublish" {
        return Some(metadata.policy_id);
    }
    let Some(counter) = metadata.policy_counter.as_ref() else {
        return (!(origin.is_peer_synced() || origin == crate::session::SessionOrigin::SharedPromote))
            .then_some(metadata.policy_id);
    };
    if counter.rule_id().is_empty() {
        return (!(origin.is_peer_synced() || origin == crate::session::SessionOrigin::SharedPromote))
            .then_some(metadata.policy_id);
    }
    Some(
        forwarding
            .policy
            .reresolve_session_policy_id(Some(counter), metadata.policy_id),
    )
}

/// #9752: the table-independent local outcome for an unresolvable installing
/// table is the any-table NAT wildcard (mirroring `fib.rs:274-284` with
/// ifindex 0 — no connected scan is possible without a table). Interface-NAT
/// addresses are table-owned (#12086), so they cannot be admitted here without
/// knowing which routing table owns the packet.
///
/// Deliberately NOT bumping `LOCAL_DELIVERY_IFINDEX0`, which counts
/// table-OWNED-no-ifindex, a different cause (asserted in cell 10).
pub(in crate::afxdp) fn local_resolution_without_install_table(
    forwarding: &ForwardingState,
    target: IpAddr,
) -> Option<ForwardingResolution> {
    let wildcard_owned = match target {
        IpAddr::V4(ip) => {
            forwarding.local_v4.contains(&ip) && forwarding.local_nat_any_table_v4.contains(&ip)
        }
        IpAddr::V6(ip) => {
            forwarding.local_v6.contains(&ip) && forwarding.local_nat_any_table_v6.contains(&ip)
        }
    };
    wildcard_owned.then(|| ForwardingResolution {
        disposition: ForwardingDisposition::LocalDelivery,
        local_ifindex: 0,
        egress_ifindex: 0,
        tx_ifindex: 0,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: None,
        src_mac: None,
        tx_vlan_id: 0,
        source_ifindex: 0,
        route_mtu: 0,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    })
}

/// #9752: per-worker purge-request flags, set when a re-resolve observes a
/// terminal installing-table outcome. Atomic (not plain bool) deliberately:
/// the observation sites span four functions across two files and share only
/// `worker_id`, so threading a `&mut bool` would churn every signature for a
/// cold-path single store; one relaxed store per terminal outcome plus one
/// load per loop pass. Same shape and ceiling as
/// `SESSION_DELETE_DROP_EPOCH` below.
pub(crate) static INSTALL_TABLE_PURGE_NEEDED: [crate::afxdp::CachePaddedAtomicBool;
    crate::nat::MAX_NAT_HOLDER_WORKERS as usize] =
    [const { crate::afxdp::CachePaddedAtomicBool::new(false) };
        crate::nat::MAX_NAT_HOLDER_WORKERS as usize];

const _: () = assert!(std::mem::align_of::<crate::afxdp::CachePaddedAtomicBool>() == 64);

pub(in crate::afxdp) fn flag_install_table_purge(worker_id: u32) {
    if let Some(slot) = INSTALL_TABLE_PURGE_NEEDED.get(worker_id as usize) {
        slot.store(true, Ordering::Relaxed);
    }
}

#[inline]
pub(in crate::afxdp) fn has_install_table_purge_flag(worker_id: u32) -> bool {
    INSTALL_TABLE_PURGE_NEEDED
        .get(worker_id as usize)
        .map(|slot| slot.load(Ordering::Relaxed))
        .unwrap_or(false)
}

#[inline]
pub(in crate::afxdp) fn take_install_table_purge_flag(worker_id: u32) -> bool {
    INSTALL_TABLE_PURGE_NEEDED
        .get(worker_id as usize)
        .map(|slot| {
            if !slot.load(Ordering::Relaxed) {
                false
            } else {
                slot.swap(false, Ordering::Relaxed)
            }
        })
        .unwrap_or(false)
}

/// #9752: a session's installing table, resolved and validated. The ONE
/// classifier shared by D4 re-resolve and every `prefer_local` / validation
/// call site (plus the D8 purge predicate, which mirrors it): `Default`
/// (unstamped — existing behavior), `Table` (validated, borrow the string),
/// or `Unresolvable` (unknown domain, owner mismatch, or absent family —
/// table-independent locals or terminal, never a wrong-table lookup).
/// Callers map `Default`/`Unresolvable` to a `None` table argument; for
/// `Unresolvable` that argument is unreached (the input resolution is
/// always `LocalDelivery` or terminal there, both early-returned — proven
/// in plan v4.1 §5 D4 and pinned by cell 10).
pub(in crate::afxdp) enum InstallTable <'a> {
    Default,
    Table(&'a str),
    Unresolvable,
}

pub(in crate::afxdp) fn resolve_install_table_for_session(forwarding: &ForwardingState,
decision: SessionDecision,
target: IpAddr,) -> InstallTable<'_> {
    if decision.install_table_domain == 0 {
        return InstallTable::Default;
    }
    let present = forwarding
        .install_tables
        .get(&decision.install_table_domain)
        .filter(|row| row.h2 == decision.install_table_check)
        .and_then(|row| match target {
            IpAddr::V4(_) => row.v4.as_deref(),
            IpAddr::V6(_) => row.v6.as_deref(),
        });
    match present {
        Some(table) => InstallTable::Table(table),
        None => InstallTable::Unresolvable,
    }
}

pub(in crate::afxdp) fn cached_session_resolution(forwarding: &ForwardingState,
dynamic_neighbors: &Arc<ShardedNeighborMap>,
cached: ForwardingResolution,) -> Option<ForwardingResolution> {
    if cached.disposition != ForwardingDisposition::ForwardCandidate {
        return None;
    }
    if cached.egress_ifindex <= 0 || cached.neighbor_mac.is_none() {
        return None;
    }
    // #11315: recheck the live neighbor binding before serving a stored
    // session resolution. The decision caches neighbor_mac at install; a
    // gateway failover can replace it, and FAILED/INCOMPLETE can remove it.
    // Either a contradictory or missing live binding makes the cached MAC
    // stale. The subsequent first learn after removal does not advance the
    // #3048 shard epoch, so accepting the cached MAC while absent could leave
    // it in the flow cache through recovery.
    let mut fallback = cached;
    if let (Some(next_hop), Some(stored_mac)) = (cached.next_hop, cached.neighbor_mac) {
        let ifindex = super::outer_neighbor_ifindex(forwarding, Some(dynamic_neighbors), &cached);
        let Some(live) =
            super::lookup_neighbor_entry(forwarding, Some(dynamic_neighbors), ifindex, next_hop)
        else {
            return None;
        };
        if live.mac != stored_mac {
            return None;
        }
        // #19078: a peer-synced tunnel resolution does not carry peer-local
        // `outer_egress_ifindex` on the wire. Once we validate its live outer
        // neighbor on `ifindex`, stamp that exact ifindex onto the returned
        // resolution so flow-cache epoch and shard stamping never re-resolve.
        if fallback.tunnel_endpoint_id != 0
            && fallback.outer_egress_ifindex <= 0
            && ifindex > 0
            && ifindex != fallback.egress_ifindex
        {
            fallback.outer_egress_ifindex = ifindex;
        }
    }
    fallback.disposition = ForwardingDisposition::ForwardCandidate;
    if fallback.tx_ifindex <= 0 {
        fallback.tx_ifindex = resolve_tx_binding_ifindex(forwarding, fallback.egress_ifindex);
    }
    if let Some(egress) = forwarding.egress.get(&fallback.egress_ifindex) {
        if fallback.src_mac.is_none() {
            fallback.src_mac = Some(egress.src_mac);
        }
        if fallback.tx_vlan_id == 0 {
            fallback.tx_vlan_id = forwarding.egress_tx_vlan_id(fallback.egress_ifindex);
        }
    }
    Some(fallback)
}

pub(in crate::afxdp) fn populate_egress_resolution(state: &ForwardingState,
egress_ifindex: i32,
resolution: &mut ForwardingResolution,) {
    if egress_ifindex <= 0 {
        return;
    }
    if let Some(egress) = state.egress.get(&egress_ifindex) {
        resolution.tx_ifindex = if egress.bind_ifindex > 0 {
            egress.bind_ifindex
        } else {
            egress_ifindex
        };
        resolution.src_mac = Some(egress.src_mac);
        resolution.tx_vlan_id = state.egress_tx_vlan_id(egress_ifindex);
    } else if resolution.tx_ifindex <= 0 {
        resolution.tx_ifindex = egress_ifindex;
    }
}

pub(in crate::afxdp) fn lookup_forwarding_resolution_for_session(forwarding: &ForwardingState,
dynamic_neighbors: &Arc<ShardedNeighborMap>,
flow: &SessionFlow,
decision: SessionDecision,) -> ForwardingLookupResult {
    lookup_forwarding_resolution_for_session_with_cache(
        forwarding,
        dynamic_neighbors,
        flow,
        decision,
        true,
        true,
    )
}

pub(in crate::afxdp) fn lookup_forwarding_resolution_for_session_without_cache(forwarding: &ForwardingState,
dynamic_neighbors: &Arc<ShardedNeighborMap>,
flow: &SessionFlow,
decision: SessionDecision,) -> ForwardingLookupResult {
    lookup_forwarding_resolution_for_session_with_cache(
        forwarding,
        dynamic_neighbors,
        flow,
        decision,
        false,
        false,
    )
}

/// #19187: verify whether THIS node's live FIB (pure route lookup in the
/// session's validated installing table, with no dynamic-neighbor or cached-
/// resolution shortcuts) resolves the forward row `(key, decision)` onto
/// `peer_egress`. Distinguishes true local FIB convergence from an
/// un-reresolved peer resolution carried by a freshly materialized
/// `shared_sessions` row.
pub(in crate::afxdp::session_glue) fn live_fib_converged_to_peer_egress(
    forwarding: &ForwardingState,
    key: &SessionKey,
    decision: SessionDecision,
    peer_egress: i32,
) -> bool {
    if decision.resolution.tunnel_endpoint_id != 0 {
        return false;
    }
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let target = resolution_target_for_session(&flow, decision);
    let table = match resolve_install_table_for_session(forwarding, decision, target) {
        InstallTable::Default => None,
        InstallTable::Table(table) => Some(table),
        InstallTable::Unresolvable => return false,
    };
    let live = crate::afxdp::forwarding::lookup_forwarding_resolution_inner_ecmp(
        forwarding,
        None,
        target,
        table,
        Some(crate::afxdp::forwarding::ecmp_hash_flow(key)),
    )
    .resolution;
    matches!(
        live.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) && live.egress_ifindex == peer_egress
}

/// #18714: whether `key`'s destination falls inside a peer-owned (inactive)
/// connected prefix without a more-specific route in its validated installing
/// table, meaning a local forwarding egress would be a split-FIB gateway
/// fallback rather than the true destination owner.
pub(in crate::afxdp::session_glue) fn is_peer_owned_connected_gateway_fallback(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    key: &SessionKey,
    decision: SessionDecision,
) -> bool {
    if ha_state.is_empty() {
        return false;
    }
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let target = resolution_target_for_session(&flow, decision);
    let table = match resolve_install_table_for_session(forwarding, decision, target) {
        InstallTable::Default => None,
        InstallTable::Table(table) => Some(table),
        InstallTable::Unresolvable => return true,
    };
    let dest_rg = connected_owner_rg_for_target_in_table(forwarding, target, table);
    matches!(
        DestinationOwner::from_dest_rg(dest_rg, ha_state, now_secs),
        DestinationOwner::Inactive(_)
    ) && !super::forwarding::more_specific_route_than_connected(forwarding, target, table)
}

/// #18714: re-resolve a forward partner `F` against this node's live active
/// FIB and HA snapshot before `reverse_hit_forward_partner` promotes `F` to
/// `SharedPromote`. Returns `Some(resolution)` only when live lookup yields a
/// forwarding disposition (`ForwardCandidate` or `MissingNeighbor`) on a live
/// `forwarding.egress` interface that matches `metadata.owner_rg_id`,
/// `metadata.egress_zone`, `metadata.peer_egress_ifindex` (if set), `#9951`
/// `leak_incarnation` (if stamped), and is not a peer-owned connected gateway
/// fallback.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp::session_glue) fn live_fib_forward_partner_resolution(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    key: &SessionKey,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    leak_incarnation: u64,
) -> Option<ForwardingResolution> {
    if decision.resolution.tunnel_endpoint_id != 0 {
        return None;
    }
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    let target = resolution_target_for_session(&flow, decision);
    let table = match resolve_install_table_for_session(forwarding, decision, target) {
        InstallTable::Default => None,
        InstallTable::Table(table) => Some(table),
        InstallTable::Unresolvable => return None,
    };
    if leak_incarnation != 0
        && super::forwarding::leak_incarnation_for_resolution(forwarding, target, table)
            != Some(leak_incarnation)
    {
        return None;
    }
    if !ha_state.is_empty() {
        let dest_rg = connected_owner_rg_for_target_in_table(forwarding, target, table);
        if matches!(
            DestinationOwner::from_dest_rg(dest_rg, ha_state, now_secs),
            DestinationOwner::Inactive(_)
        ) && !super::forwarding::more_specific_route_than_connected(forwarding, target, table)
        {
            return None;
        }
    }
    let raw = crate::afxdp::forwarding::lookup_forwarding_resolution_inner_ecmp(
        forwarding,
        None,
        target,
        table,
        Some(crate::afxdp::forwarding::ecmp_hash_flow(key)),
    )
    .resolution;
    let live = crate::afxdp::forwarding::enforce_ha_resolution_snapshot(
        forwarding, ha_state, now_secs, raw,
    );
    if !matches!(
        live.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) || live.egress_ifindex <= 0
        || !forwarding.egress.contains_key(&live.egress_ifindex)
    {
        return None;
    }
    if metadata.owner_rg_id > 0
        && owner_rg_for_resolution(forwarding, live) != metadata.owner_rg_id
    {
        return None;
    }
    if let Some(peer) = metadata.peer_egress_ifindex
        && live.egress_ifindex != peer.get()
    {
        return None;
    }
    if metadata.egress_zone != 0
        && !forwarding
            .egress
            .get(&live.egress_ifindex)
            .is_some_and(|egress| egress.zone_id == metadata.egress_zone)
    {
        return None;
    }
    Some(live)
}
/// #9752: the `prefer_local` / validation table argument for a session: the
/// validated installing table, or `None` for default (correct) and for
/// unresolvable (unreached — the input there is always `LocalDelivery` or
/// terminal, both early-returned; see `resolve_install_table_for_session`).
pub(in crate::afxdp) fn install_table_name_for_session(forwarding: &ForwardingState,
decision: SessionDecision,
target: IpAddr,) -> Option<&str> {
    match resolve_install_table_for_session(forwarding, decision, target) {
        InstallTable::Table(table) => Some(table),
        InstallTable::Default | InstallTable::Unresolvable => None,
    }
}

/// #9951/#10312: derive leak provenance from the validated installing-table
/// identity. `Unresolvable` is deliberately distinct from `Default`: it must
/// not use `None`, because that would inspect MAIN and could stamp an
/// unrelated leak after the native RI identity was invalidated.
pub(in crate::afxdp) fn leak_incarnation_for_session(forwarding: &ForwardingState,
decision: SessionDecision,
target: IpAddr,) -> Option<u64> {
    let source_table = match resolve_install_table_for_session(forwarding, decision, target) {
        InstallTable::Default => None,
        InstallTable::Table(table) => Some(table),
        InstallTable::Unresolvable => return None,
    };
    super::forwarding::leak_incarnation_for_resolution(forwarding, target, source_table)
}

pub(in crate::afxdp) fn lookup_forwarding_resolution_for_session_with_cache(forwarding: &ForwardingState,
dynamic_neighbors: &Arc<ShardedNeighborMap>,
flow: &SessionFlow,
decision: SessionDecision,
allow_cached_fast_path: bool,
allow_cached_fallback: bool,) -> ForwardingLookupResult { // #9752: validate a stamped installing table BEFORE any stored-resolution
// shortcut (Codex-r2-F2/F5: cached reuse, the lookup fallback, and the
// tunnel/local arms must not serve a session whose table is gone).
// Zero-stamped sessions skip validation entirely (existing behavior
// below, bit-exact — including the LocalDelivery-before-tunnel order
// that LocalDelivery+tunnel-ID outcomes depend on (Codex-r3-F2a)).
// Family presence is read off the POST-NAT target (cell 14: a NAT64
// v6→v4 rewrite uses the v4 table).
let table: Option<&str> = match resolve_install_table_for_session(
    forwarding,
    decision,
    resolution_target_for_session(flow, decision),
) {
    InstallTable::Default => None,
    InstallTable::Table(table) => Some(table),
    // Unknown domain, owner change, or absent family: serve a
    // table-independent local outcome if one exists, else terminal.
    // No cached reuse, no FIB lookup, no fallback.
    InstallTable::Unresolvable => {
        let target = resolution_target_for_session(flow, decision);
        let resolution = if let Some(local) =
            local_resolution_without_install_table(forwarding, target)
        {
            local
        } else {
            super::table_unavailable_resolution()
        };
        return ForwardingLookupResult {
            resolution,
            selected_route: None,
        };
    }
};
if allow_cached_fast_path
    && decision.resolution.disposition == ForwardingDisposition::LocalDelivery
{
    return ForwardingLookupResult {
        resolution: decision.resolution,
        selected_route: None,
    };
}
if decision.resolution.tunnel_endpoint_id != 0 {
    // #1873 (Codex code r2): the session's stored tunnel resolution
    // carries the owning netdev's kernel ifindex (egress_ifindex =
    // endpoint.logical_ifindex at resolve time). If the id has
    // since been re-owned by a DIFFERENT netdev (temporal hash
    // reuse: remove tunnel A, add tunnel B whose name folds to the
    // same id), the stale session must NEVER adopt the new owner —
    // no matter which forwarding state this worker held when the
    // session was created. Kernel ifindexes are not reused within
    // a boot, so inequality is authoritative. Tunnel-marked NoRoute
    // funnels the frame into the R-C gate (drop + count), never the
    // slow path and never B's encap.
    if decision.resolution.egress_ifindex > 0 {
        if let Some(row) = forwarding
            .tunnel_endpoints
            .get(&decision.resolution.tunnel_endpoint_id)
        {
            if row.logical_ifindex != decision.resolution.egress_ifindex {
                // PRESERVE the stale egress_ifindex: several paths
                // write the re-resolved value back into the stored
                // entry (maybe_promote_synced_session, UpsertSynced)
                // — zeroing it would erase the discriminator and let
                // the NEXT packet adopt the new owner. With it
                // preserved the entry stays gated until purged/GC'd.
                let mut gated = super::no_route_resolution(None);
                gated.tunnel_endpoint_id = decision.resolution.tunnel_endpoint_id;
                gated.egress_ifindex = decision.resolution.egress_ifindex;
                return ForwardingLookupResult {
                    resolution: gated,
                    selected_route: None,
                };
        }
    }
    }
    let mut resolved = super::resolve_tunnel_forwarding_resolution(
        forwarding,
        Some(dynamic_neighbors),
        decision.resolution.tunnel_endpoint_id,
        0,
    );
    resolved.route_mtu = decision.resolution.route_mtu;
    let resolution = match resolved.disposition {
        ForwardingDisposition::NoRoute | ForwardingDisposition::MissingNeighbor
            if allow_cached_fallback =>
        {
            cached_session_resolution(forwarding, dynamic_neighbors, decision.resolution)
                .unwrap_or(resolved)
        }
        _ => resolved,
    };
    return ForwardingLookupResult {
        resolution,
        selected_route: None,
    };
}
if allow_cached_fast_path {
    if let Some(cached) =
        cached_session_resolution(forwarding, dynamic_neighbors, decision.resolution)
    {
        return ForwardingLookupResult {
            resolution: cached,
            selected_route: None,
        };
    }
}
let target = resolution_target_for_session(flow, decision);
if let Some(local) = super::interface_nat_local_resolution(forwarding, target, table) {
    return ForwardingLookupResult {
        resolution: local,
        selected_route: None,
    };
}
// #2734: spread ECMP equal-cost members by the per-FLOW 5-tuple hash
// (the session forward key) so distinct flows to the same destination
// take different paths, while every packet of one flow stays pinned to
// one member (the resolution is cached on the session entry, and the
// hash is deterministic within a boot).
let resolved = match table {
    // #9752: re-resolve in the installing table (per-flow ECMP spread
    // preserved — the table must not disturb it).
    Some(table) => super::lookup_forwarding_resolution_with_dynamic_for_flow_in_table(
        forwarding,
        dynamic_neighbors,
        target,
        &flow.forward_key,
        table,
    ),
    None => lookup_forwarding_resolution_with_dynamic_for_flow(
        forwarding,
        dynamic_neighbors,
        target,
        &flow.forward_key,
    ),
};
match resolved.resolution.disposition {
    ForwardingDisposition::NoRoute | ForwardingDisposition::MissingNeighbor
        if allow_cached_fallback =>
    {
        match cached_session_resolution(
            forwarding,
            dynamic_neighbors,
            decision.resolution,
        ) {
            Some(resolution) => ForwardingLookupResult {
                resolution,
                selected_route: None,
            },
            None => resolved,
        }
    }
    _ => resolved,
} }

pub(super) fn lookup_forwarding_resolution_for_synced_session(forwarding: &ForwardingState,
dynamic_neighbors: &Arc<ShardedNeighborMap>,
flow: &SessionFlow,
decision: SessionDecision,) -> ForwardingLookupResult { lookup_forwarding_resolution_for_session_with_cache(
    forwarding,
    dynamic_neighbors,
    flow,
    decision,
    false,
    true,
) }

pub(in crate::afxdp) fn owner_rg_is_locally_active(ha_state: &BTreeMap<i32, HAGroupRuntime>,
owner_rg_id: i32,
now_secs: u64,) -> bool {
    owner_rg_id > 0
        && matches!(ha_state.get(&owner_rg_id), Some(group) if group.is_forwarding_active(now_secs))
}

pub(in crate::afxdp) fn synced_entry_allows_local_replace(ha_state: &BTreeMap<i32, HAGroupRuntime>,
owner_rg_id: i32,
now_secs: u64,) -> bool {
    if owner_rg_is_locally_active(ha_state, owner_rg_id, now_secs) {
        return false;
    }
    if owner_rg_id == 0
        && ha_state
            .values()
            .any(|group| group.is_forwarding_active(now_secs))
    {
        return false;
    }
    true
}

/// #15958b: the RG that owns `target` as a connected destination:
/// the redundancy group of the interface whose connected prefix
/// contains the address (per-address ownership, not per-zone —
/// a co-zoned interface owned by a different RG must not decide).
/// `connected_*_by_ifindex` is populated for every interface
/// regardless of HA suppression, so a peer-owned connected prefix
/// still names its owner here. 0 when no connected prefix matches.
#[cfg(test)]
pub(in crate::afxdp) fn connected_owner_rg_for_target(
    forwarding: &ForwardingState,
    target: IpAddr,
) -> i32 {
    connected_owner_rg_for_target_in_table(forwarding, target, None)
}

#[cfg(test)]
thread_local! {
    /// #18534 test instrument: connected-owner resolutions on this thread,
    /// so a cell can prove the cached hit path memoises them per snapshot.
    pub(in crate::afxdp) static CONNECTED_OWNER_RESOLVES_FOR_TEST: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// RI-scoped owner (round-5): only connected rows in `table` (the
/// session's installing table; None = default instance) may claim
/// ownership. A cross-RI interface with the same prefix must not
/// decide this session's destination owner.
pub(in crate::afxdp) fn connected_owner_rg_for_target_in_table(
    forwarding: &ForwardingState,
    target: IpAddr,
    table: Option<&str>,
) -> i32 {
    #[cfg(test)]
    CONNECTED_OWNER_RESOLVES_FOR_TEST.with(|count| count.set(count.get() + 1));
    // #17053: Source 1 is the canonical LPM (#15917) over the FIB
    // rows then the ledger — longest prefix wins and equal-length
    // ties pick the LOWEST ifindex, so the answer no longer depends
    // on Vec/FastMap iteration order. `Hit(0)` (matched prefix whose
    // interface has no RG) is final, exactly as the legacy scan's
    // populated `best` was: only a no-match falls through to
    // Source 2.
    // #17053 + #16217: when the build-time index is current, its
    // probe IS the canonical RowsThenLedger answer (owner RG at
    // build time); use it and skip the scan. A current `Miss` is
    // likewise authoritative: skip Source 1 entirely and go
    // straight to Source 2 (the pre-PR shortcut — the common
    // routed/WAN flow-cache-hit case must not pay a linear
    // connected scan per hit). A stale or absent index (unit
    // fixtures that push rows after the build) falls back to the
    // canonical LPM below — same answer, old scan cost.
    let index_current = forwarding.connected_owner_index_current();
    match forwarding.connected_owner_index_lookup(target, table) {
        Some(crate::afxdp::ConnectedOwnerIndex::Hit(rg)) if index_current => {
            return rg;
        }
        Some(crate::afxdp::ConnectedOwnerIndex::Miss) if index_current => {
            // Current Miss: no connected prefix contains the target;
            // skip Source 1, straight to Source 2 below.
        }
        _ => {
            // #17053 fold (Rev18099 F1): the dispatcher returns
            // `Option` so a matched winner is final EVEN when its
            // owner RG is 0 (missing egress row / RG 0) — exactly
            // the index's `Hit(0)` and the legacy scan's populated
            // `best`. Only `None` (no match) reaches Source 2.
            if let Some(ifindex) = crate::afxdp::forwarding::connected_lpm_ifindex(
                forwarding,
                target,
                table,
                crate::afxdp::forwarding::ConnectedSources::RowsThenLedger,
            ) {
                return crate::afxdp::forwarding::owner_rg_for_flow(forwarding, ifindex);
            }
        }
    }
    // Source 2: the interface-NAT local table (an interface address
    // IS its own connected /32): the target is this node's own
    // interface address; its owner is that interface's RG.
    match target {
        IpAddr::V4(ip) => {
            if let Some(by_table) = forwarding.interface_nat_v4.get(&ip) {
                let want = table.unwrap_or("inet.0");
                for (table_name, nat_ifindex) in by_table.iter() {
                    if table_name != want {
                        continue;
                    }
                    let rg = crate::afxdp::forwarding::owner_rg_for_flow(forwarding, *nat_ifindex);
                    if rg > 0 {
                        return rg;
                    }
                }
            }
        }
        IpAddr::V6(ip) => {
            if let Some(by_table) = forwarding.interface_nat_v6.get(&ip) {
                let want = table.unwrap_or("inet6.0");
                for (table_name, nat_ifindex) in by_table.iter() {
                    if table_name != want {
                        continue;
                    }
                    let rg = crate::afxdp::forwarding::owner_rg_for_flow(forwarding, *nat_ifindex);
                    if rg > 0 {
                        return rg;
                    }
                }
            }
        }
    }
    0
}

/// #15958b round-4: the egress ifindex of the connected interface
/// serving `target` (the destination's own LAN interface), by
/// longest connected prefix across the FIB connected rows and the
/// by-ifindex ledger. 0 when no connected prefix serves it.
#[cfg(test)]
pub(in crate::afxdp) fn connected_ifindex_for_target(
    forwarding: &ForwardingState,
    target: IpAddr,
) -> i32 {
    connected_ifindex_for_target_in_table(forwarding, target, None)
}

/// RI-scoped connected ifindex (round-5); see
/// `connected_owner_rg_for_target_in_table`.
///
/// #17053: delegates to the canonical LPM (#15917) in fib.rs —
/// longest prefix wins, equal-length ties pick the LOWEST ifindex.
/// The per-family twins and the divergent session_glue scan are
/// gone; this wrapper only fixes the `RowsThenLedger` source set.
pub(in crate::afxdp) fn connected_ifindex_for_target_in_table(
    forwarding: &ForwardingState,
    target: IpAddr,
    table: Option<&str>,
) -> i32 {
    crate::afxdp::forwarding::connected_lpm_ifindex(
        forwarding,
        target,
        table,
        crate::afxdp::forwarding::ConnectedSources::RowsThenLedger,
    )
    .unwrap_or(0)
}

/// #17047: the connected owner of a stored session's destination,
/// computed ONCE inside `reresolve_stored_session`. `Unknown` is
/// `dest_rg <= 0` (no connected prefix serves the target — a
/// gateway-routed destination); it is NOT peer ownership, so the
/// #16524 routed re-home applies. `Active`/`Inactive` carry the
/// known owner RG. This replaces the per-caller boolean owner
/// spelling that
/// was duplicated at four session_glue sites (and, with opposite
/// polarity, in reverse synthesis).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) enum DestinationOwner {
    Unknown,
    Active(i32),
    Inactive(i32),
}

impl DestinationOwner {
    pub(in crate::afxdp) fn from_dest_rg(
        dest_rg: i32,
        ha_state: &BTreeMap<i32, HAGroupRuntime>,
        now_secs: u64,
    ) -> Self {
        if dest_rg <= 0 {
            return DestinationOwner::Unknown;
        }
        if ha_state
            .get(&dest_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
        {
            DestinationOwner::Active(dest_rg)
        } else {
            DestinationOwner::Inactive(dest_rg)
        }
    }

    /// Legacy boolean view used by the retention decision:
    /// unknown counts as "keep the candidate" (no redirect), a
    /// known owner counts only when forwarding-active.
    pub(in crate::afxdp) fn is_active_or_unknown(self) -> bool {
        matches!(self, DestinationOwner::Unknown | DestinationOwner::Active(_))
    }
}

/// #17047: typed re-resolution context for the stored-session pipeline.
/// `Packet` carries packet-time facts used by the session enforcement
/// path (tunnel bypass and fabric adoption); `Command` is the no-packet
/// HA transition shape, using the stored `fabric_ingress` flag and plain
/// snapshot enforcement.
///
/// Compile-fail note: the enforcement and arrival axes are encoded
/// together, so `Session` + `Command` and `Snapshot` + `Packet` have
/// no representable value. The `Command` match arm below explicitly
/// applies snapshot enforcement.
#[derive(Clone, Copy)]
pub(in crate::afxdp) enum FabricArrival<'a> {
    Packet {
        fabric_ingress: bool,
        fabric_link_ingress: bool,
        ingress_ifindex: i32,
        ha_startup_grace_until_secs: u64,
        fabric_adopted: bool,
        adopted_recovery: Option<&'a AdoptedRecovery>,
    },
    Command {
        fabric_ingress: bool,
    },
}

impl FabricArrival<'_> {
    fn fabric_ingress(self) -> bool {
        match self {
            FabricArrival::Packet { fabric_ingress, .. } => fabric_ingress,
            FabricArrival::Command { fabric_ingress } => fabric_ingress,
        }
    }
    /// Anti-loop flag for the fabric re-redirect composition:
    /// packet arms use the fabric-LINK arrival; commands pass the
    /// stored metadata flag, as refresh/demote did.
    fn redirect_fabric_flag(self) -> bool {
        match self {
            FabricArrival::Packet {
                fabric_link_ingress, ..
            } => fabric_link_ingress,
            FabricArrival::Command { fabric_ingress } => fabric_ingress,
        }
    }
    /// Whether the rehome-or-retain verdict is skipped. Packet arms
    /// skip it on a fabric-LINK arrival (anti-loop); command arms
    /// NEVER skip it — refresh/demote always ran the verdict, even
    /// for fabric-ingress companions (the #15958b refresh cells pin
    /// exactly that shape).
    fn rehome_skipped(self) -> bool {
        match self {
            FabricArrival::Packet {
                fabric_link_ingress, ..
            } => fabric_link_ingress,
            FabricArrival::Command { .. } => false,
        }
    }
}

/// #17047: the ONE stored-session re-resolution pipeline, formerly
/// spelled out at four session_glue sites (session-hit arm,
/// reverse-synthesis arm, RefreshOwnerRGS, DemoteOwnerRGS). Every
/// stage runs exactly as the copies did, in the same order:
/// fresh lookup (the caller supplies it — hit arms choose cached /
/// synced / leak-revoked variants the helper must not hide), then
/// `prefer_local_forward_candidate_for_fabric_ingress_for_flow`, then HA
/// enforcement selected by `fabric` (`Packet` uses session enforcement;
/// `Command` uses snapshot enforcement), then — only for a stored
/// FabricRedirect — the fabric re-redirect composition and the
/// rehome-or-retain decision (#15958b + #16524, with
/// `DestinationOwner` computed inside from the installing table).
/// Non-redirect stored decisions keep the per-arm fabric redirect:
/// `_at` (HA-aware DiscardRoute rescue) for packet arms, the plain
/// wrapper for commands — matching each copy's original else arm.
///
/// Returns the final resolution; callers keep their own
/// post-processing (reverse-hit departed conversion, purge flags,
/// publish). `install_table` is evaluated once here and shared by
/// the prefer/owner/rehome stages (the copies evaluated it up to
/// three times with identical inputs).
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn reresolve_stored_session(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    stored: &SessionDecision,
    stored_metadata: &SessionMetadata,
    // #18531: the row's own (wire) key, read only to recognize a reverse
    // whose un-NAT names its own destination.
    wire_key: &SessionKey,
    target: IpAddr,
    looked_up: ForwardingResolution,
    fabric: FabricArrival<'_>,
) -> ForwardingResolution {
    // #18531 (third failback teardown): a self-targeting reverse generated
    // from a forward-wire alias belongs to the peer's canonical row, not to
    // the host or the raw WAN route. After RG activation, interface-SNAT
    // aliases resolve to `LocalDelivery`, while pool-SNAT aliases can resolve
    // as a WAN `ForwardCandidate` or `MissingNeighbor`; both must retain the
    // peer redirect. Restrict the pool case to non-fabric-ingress rows: an
    // already-unNATed reply arriving over the fabric targets its real client
    // and must keep the local FIB egress (loss diag8).
    // LocalDelivery stays ungated exactly as on master (a fabric-marked
    // self-targeting reverse must still hold HAInactive, never deliver
    // locally); only the two added WAN answers are restricted to
    // non-fabric arrivals (either flag spelling).
    if (looked_up.disposition == ForwardingDisposition::LocalDelivery
        || (!fabric.fabric_ingress()
            && !fabric.redirect_fabric_flag()
            && matches!(
                looked_up.disposition,
                ForwardingDisposition::MissingNeighbor | ForwardingDisposition::ForwardCandidate
            )))
        && reverse_un_nat_targets_itself(wire_key, stored.nat, stored_metadata)
    {
        return alias_reverse_return_resolution(
            forwarding,
            stored_metadata,
            fabric.redirect_fabric_flag(),
            looked_up,
        );
    }
    let install_table = install_table_name_for_session(forwarding, *stored, target);
    let looked_up = super::prefer_local_forward_candidate_for_fabric_ingress_for_flow(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        fabric.fabric_ingress(),
        Some(wire_key),
        target,
        install_table,
        looked_up,
    );
    let enforced = match fabric {
        FabricArrival::Packet {
            ingress_ifindex,
            ha_startup_grace_until_secs,
            fabric_adopted,
            adopted_recovery,
            ..
        } => {
            let enforced = enforce_session_ha_resolution(
                forwarding,
                ha_state,
                now_secs,
                looked_up,
                ingress_ifindex,
                ha_startup_grace_until_secs,
            );
            if fabric_adopted {
                fabric_adopted_resolution(
                    forwarding,
                    ha_state,
                    now_secs,
                    looked_up,
                    enforced,
                    dynamic_neighbors,
                    target,
                    adopted_recovery,
                )
            } else {
                enforced
            }
        }
        FabricArrival::Command { .. } => {
            enforce_ha_resolution_snapshot(forwarding, ha_state, now_secs, looked_up)
        }
    };
    if stored.resolution.disposition == ForwardingDisposition::FabricRedirect {
        let owner = DestinationOwner::from_dest_rg(
            connected_owner_rg_for_target_in_table(forwarding, target, install_table),
            ha_state,
            now_secs,
        );
        let enforced = redirect_session_via_fabric_if_needed_at_with_context(
            forwarding,
            &BTreeMap::new(),
            0,
            enforced,
            fabric.redirect_fabric_flag(),
            stored_metadata.ingress_zone,
            Some(target),
            Some(dynamic_neighbors),
        );
        if fabric.rehome_skipped() {
            enforced
        } else {
            rehome_or_retain_fabric_redirect(
                forwarding,
                stored.resolution,
                enforced,
                stored_metadata.egress_zone,
                owner,
                Some(target),
                install_table,
            )
        }
    } else {
        match fabric {
            FabricArrival::Packet { .. } => {
                redirect_session_via_fabric_if_needed_at_with_context(
                    forwarding,
                    ha_state,
                    now_secs,
                    enforced,
                    fabric.redirect_fabric_flag(),
                    stored_metadata.ingress_zone,
                    Some(target),
                    Some(dynamic_neighbors),
                )
            }
            FabricArrival::Command { .. } => {
                redirect_session_via_fabric_if_needed_at_with_context(
                    forwarding,
                    &BTreeMap::new(),
                    0,
                    enforced,
                    fabric.redirect_fabric_flag(),
                    stored_metadata.ingress_zone,
                    Some(target),
                    Some(dynamic_neighbors),
                )
            }
        }
    }
}

/// #19191: what the slow path would persist (#12265 Owner-persist) for the
/// row `decision` describes, on its first ordinary DIRECT arrival: a
/// non-fabric, non-adopted packet outside the HA startup grace, whose stale
/// forwarding stamp makes the hit re-resolve from `looked_up` (the
/// cache-free lookup). It runs [`reresolve_stored_session`] itself, so it
/// cannot drift from the packet path; only the arrival facts are fixed.
///
/// The HA import handler states the result to the install
/// (`LocalHaRederivation`) when it stores an unenforced local candidate. An
/// arrival that differs from this one (a fabric or adopted arrival, a tunnel
/// ingress in the startup grace) can persist something else; the install
/// then finds the row unequal to this derivation and does not carry, which
/// costs one re-seed, never a wrong decision.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn direct_arrival_rederivation(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_secs: u64,
    key: &SessionKey,
    decision: &SessionDecision,
    metadata: &SessionMetadata,
    looked_up: ForwardingResolution,
) -> ForwardingResolution {
    let flow = SessionFlow {
        src_ip: key.src_ip,
        dst_ip: key.dst_ip,
        forward_key: key.clone(),
    };
    reresolve_stored_session(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        decision,
        metadata,
        key,
        resolution_target_for_session(&flow, *decision),
        looked_up,
        FabricArrival::Packet {
            fabric_ingress: false,
            fabric_link_ingress: false,
            ingress_ifindex: metadata.ingress_ifindex as i32,
            ha_startup_grace_until_secs: 0,
            fabric_adopted: false,
            adopted_recovery: None,
        },
    )
}

/// RI-scoped re-home-or-retain verdict for a stored `FabricRedirect`
/// companion (#15958b round-3), applied per packet (hit) and per HA
/// transition (refresh/demote), AFTER the HAInactive composition.
///
/// Order (item 1 — #19171 Stage B): peer-owned connected rows stay in the
/// transit FIB, so if the destination address's RG is locally
/// forwarding-active NOW (`DestinationOwner::Active(_)`) or gateway-routed
/// (`DestinationOwner::Unknown`, #16524), `candidate` wins — the companion
/// re-homes to local forwarding directly (no transient withheld-FIB lag, no
/// extra connected-prefix scans) and the retained marker must not defeat
/// failback. This check runs before retention, per packet.
///
/// Otherwise (item 2 — `DestinationOwner::Inactive(_)`, compact
/// defense-in-depth #15958b/#18659): if a non-fabric local `ForwardCandidate`
/// or `MissingNeighbor` without a covering more-specific route reaches here
/// for a peer-owned connected destination whose zone is known, the redirect
/// is re-resolved against the CURRENT fabric peer list, so a replaced peer
/// (new parent/MAC) is the target — never the stored stale parent binding. If
/// no redirect is resolvable (peer identity unresolved/down), return a
/// `FabricRedirect` marker with zeroed egress/tx: the dispatcher finds no
/// sendable fabric binding and counts `fabric_redirect_unsendable_drops`
/// (fail closed) instead of transmitting to a stale parent or laundering to
/// WAN egress.
pub(in crate::afxdp) fn rehome_or_retain_fabric_redirect(
    forwarding: &ForwardingState,
    stored: ForwardingResolution,
    candidate: ForwardingResolution,
    destination_zone: u32,
    owner: DestinationOwner,
    target: Option<IpAddr>,
    table: Option<&str>,
) -> ForwardingResolution {
    if candidate.disposition == ForwardingDisposition::FabricRedirect
        || owner.is_active_or_unknown()
    {
        return candidate;
    }
    let local_candidate = matches!(
        candidate.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) && candidate.egress_ifindex > 0
        && !super::forwarding::ingress_is_fabric(forwarding, candidate.egress_ifindex);
    if !local_candidate {
        return candidate;
    }
    // #19171 fold 1 (codex-e P2-2): a local candidate for a target that a route
    // more specific than its covering connected prefix serves is that route
    // (connected wins every tie since #19171), whatever the connected owner's
    // state. It replaces the stored redirect.
    if let Some(target) = target
        && super::forwarding::more_specific_route_than_connected(forwarding, target, table)
    {
        return candidate;
    }
    let destination_zone_known = forwarding
        .egress
        .iter()
        .any(|(ifindex, _)| forwarding.egress_zone_id(*ifindex) == destination_zone)
        || forwarding
            .connected_v4_by_ifindex
            .keys()
            .chain(forwarding.connected_v6_by_ifindex.keys())
            .any(|ifindex| forwarding.egress_zone_id(*ifindex) == destination_zone);
    if !destination_zone_known {
        return candidate;
    }
    match super::forwarding::resolve_zone_encoded_fabric_redirect_by_id(
        forwarding,
        destination_zone,
    ) {
        Some(mut current_redirect) => {
            // #19236: preserve the peer-owned egress MTU carried on `stored`
            // (do not take `candidate`'s MTU — `candidate` is the wrong local
            // fallback route, not the peer-owned connected egress).
            if stored.disposition == ForwardingDisposition::FabricRedirect {
                current_redirect.apply_fabric_redirect_peer_mtu(stored.fabric_redirect_peer_mtu());
            }
            current_redirect
        }
        None => ForwardingResolution {
            disposition: ForwardingDisposition::FabricRedirect,
            egress_ifindex: 0,
            tx_ifindex: 0,
            neighbor_mac: None,
            src_mac: None,
            next_hop: None,
            ..stored
        },
    }
}

/// #18531/#18927: is this reverse row's un-NAT target one of its own wire
/// addresses or (for TCP/UDP) ports, and is it alias-proven: either its
/// imported forward row carried the producer-stamped forward-wire-alias
/// marker, or it matches the pre-child-4 destination arm exactly (the
/// legacy SNAT/NPTv6 companion shape, kept for unmarked rows from older
/// peers). The marker distinguishes an extra alias from an identity
/// translation, which has the same tuple/NAT fixed-point shape. NAT64
/// remains structurally excluded; NPTv6 uses the same address arms.
pub(in crate::afxdp) fn reverse_un_nat_targets_itself(
    key: &SessionKey,
    nat: NatDecision,
    metadata: &SessionMetadata,
) -> bool {
    if !metadata.is_reverse || nat.nat64 {
        return false;
    }

    let address_targets_itself =
        nat.rewrite_src == Some(key.src_ip) || nat.rewrite_dst == Some(key.dst_ip);
    let tcp_udp = matches!(
        key.protocol,
        crate::ip_proto::PROTO_TCP | crate::ip_proto::PROTO_UDP
    );
    let port_targets_itself = tcp_udp
        && (nat.rewrite_src_port == Some(key.src_port)
            || nat.rewrite_dst_port == Some(key.dst_port));
    if !address_targets_itself && !port_targets_itself {
        return false;
    }
    // Marked rows (new producer) hand off on the broad shape above.
    // Unmarked rows keep exactly the pre-child-4 predicate: only a
    // reverse whose un-NAT destination is its own destination (the
    // SNAT/NPTv6 companion shape) hands off, so a legacy peer loses
    // nothing it had and gains nothing it lacked.
    metadata.forward_wire_alias_origin
        || (nat.rewrite_dst == Some(key.dst_ip)
            && nat.rewrite_dst_port.is_none_or(|port| port == key.dst_port))
}

/// #18531/#18927: the resolution of a reverse row accepted by
/// [`reverse_un_nat_targets_itself`]. When the generating forward row was a
/// wire alias, its reply's un-NAT target can be the alias's own endpoint,
/// leading to `LocalDelivery` and host-inbound denial rather than reaching
/// the canonical mapping's owner. Hand it over the fabric (zone stamped with
/// the reply's arrival zone), never to the host. A fabric arrival is never
/// redirected back; it is dropped and held (`HAInactive`) instead of being
/// delivered locally.
pub(in crate::afxdp) fn alias_reverse_return_resolution(
    forwarding: &ForwardingState,
    metadata: &SessionMetadata,
    fabric_arrival: bool,
    fallback: ForwardingResolution,
) -> ForwardingResolution {
    if !fabric_arrival
        && let Some(redirect) =
            resolve_fabric_redirect_for_ingress_zone(forwarding, Some(metadata.ingress_zone))
    {
        // #19236: do NOT stamp `fallback`'s MTU here — when
        // `reverse_un_nat_targets_itself` holds, `fallback` is local VIP
        // `LocalDelivery` or wrong-side WAN egress rather than peer client
        // egress; leaving `peer_mtu == 0` falls back cleanly to fabric MTU.
        return redirect;
    }
    // No redirect (a fabric arrival, or no fabric): the reply is not this
    // node's to deliver or forward, whatever the raw lookup answered.
    ForwardingResolution {
        disposition: ForwardingDisposition::HAInactive,
        ..fallback
    }
}

pub(in crate::afxdp) fn redirect_session_resolution_for_metadata(forwarding: &ForwardingState,
resolution: ForwardingResolution,
metadata: &SessionMetadata,) -> ForwardingResolution {
    if resolution.disposition != ForwardingDisposition::HAInactive || metadata.fabric_ingress {
        return resolution;
    }
    resolve_fabric_redirect_for_ingress_zone(forwarding, Some(metadata.ingress_zone))
        .map(|redirect| {
            super::forwarding::stamp_fabric_redirect_peer_mtu(
                redirect, forwarding, resolution, None, None, false,
            )
        })
        .unwrap_or(resolution)
}

pub(in crate::afxdp) fn owner_rg_is_unseeded(forwarding: &ForwardingState,
ha_state: &BTreeMap<i32, HAGroupRuntime>,
resolution: ForwardingResolution,) -> bool {
    let owner_rg_id = owner_rg_for_resolution(forwarding, resolution);
    owner_rg_id > 0
        && matches!(
            ha_state.get(&owner_rg_id),
            None | Some(HAGroupRuntime {
                active: false,
                watchdog_timestamp: 0,
                ..
            })
        )
}

pub(super) fn should_bypass_unseeded_tunnel_ha(forwarding: &ForwardingState,
ha_state: &BTreeMap<i32, HAGroupRuntime>,
now_secs: u64,
resolution: ForwardingResolution,
ingress_ifindex: i32,
ha_startup_grace_until_secs: u64,) -> bool { resolution.disposition == ForwardingDisposition::ForwardCandidate
    && now_secs <= ha_startup_grace_until_secs
    && forwarding
        .tunnel_endpoint_by_ifindex
        .contains_key(&ingress_ifindex)
    && owner_rg_is_unseeded(forwarding, ha_state, resolution) }

