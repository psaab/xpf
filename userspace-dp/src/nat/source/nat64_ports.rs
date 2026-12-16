//! NAT64 pool-port lifecycle.
//!
//! allocate / release / reserve for NAT64 pool ports. Zero private dependencies
//! in either direction; every item is already `pub(crate)`.
//!
//! #6988: moved verbatim from `nat/source.rs` lines 2354-2493 at the
//! split commit (d85c20ffdf, 2026-08-28; merged as 22b9cb22d0), with
//! only the visibility widenings enumerated in `source/mod.rs`; no
//! logic, ordering or signature changed in that move. That claim
//! covers only the split: `allocate_nat64_pool_port_excluding`
//! below (added by 96f18976de, #16011, 2026-10-23) is new code with
//! a new signature, and this file has been edited repeatedly since.
//! The split itself was verified by
//! scripts/verify-nat-source-split-6988.py (pinned refs; it checks
//! the split merge, not the current tree).

use super::*;

/// RFC 6146 §3.5.2 binding-independent mapping for the standard round-robin
/// NAT64 pool path: allocate one translated tuple per IPv6 transport address
/// (protocol, source IPv6, source port), not per remote endpoint. Reuse the
/// source-NAT allocator's persistent lease table with `AnyRemoteHost`; its
/// active-flow refcount keeps the binding reserved until every session using
/// it closes, then the 300-second idle lease preserves the BIB as required by
/// RFC 6146. Deterministic NAPT64 uses a separate block allocator; its
/// per-remote allocation residual is tracked by #14091.
///
/// This thin wrapper keeps the module-private `TranslatedTuple` /
/// `PoolAddressFamily` types out of `nat64.rs`. NAT64 uses no address stickiness.
pub(crate) fn allocate_nat64_pool_port(
    allocator: &PortAllocator,
    flow: SourceNatFlowKey,
    pool_v4: &[Ipv4Addr],
    now_ns: u64,
    // #6522: the allocating worker — see `match_source_nat_result_for_tuple`.
    holder: NatHolder,
) -> Result<(Ipv4Addr, u16), SourceNatFailureReason> {
    allocate_nat64_pool_port_inner(allocator, flow, pool_v4, now_ns, holder, None)
}

/// FOLD (#16350 fold-2): NAT64 mint with probe exclusions, for callers
/// that know peer/static owners. Excluded `(addr_idx, port)` candidates
/// are skipped during the keyed probe; the probe advances instead of
/// re-minting the same port and rolling back.
pub(crate) fn allocate_nat64_pool_port_excluding(
    allocator: &PortAllocator,
    flow: SourceNatFlowKey,
    pool_v4: &[Ipv4Addr],
    now_ns: u64,
    holder: NatHolder,
    excluded: &dyn Fn(usize, u16) -> bool,
) -> Result<(Ipv4Addr, u16), SourceNatFailureReason> {
    allocate_nat64_pool_port_inner(allocator, flow, pool_v4, now_ns, holder, Some(excluded))
}

fn allocate_nat64_pool_port_inner(
    allocator: &PortAllocator,
    flow: SourceNatFlowKey,
    pool_v4: &[Ipv4Addr],
    now_ns: u64,
    holder: NatHolder,
    excluded: Option<&dyn Fn(usize, u16) -> bool>,
) -> Result<(Ipv4Addr, u16), SourceNatFailureReason> {
    let translated = allocator.allocate(&AllocRequest {
        flow,
        family_addresses: PoolAddressFamily::V4(pool_v4),
        family_offset: 0,
        address_persistent: false,
        persistent: Some(PersistentParams {
            permit: PersistentNatPermit::AnyRemoteHost,
            epoch: 0,
            timeout_ns: DETERMINISTIC_NAT64_BIB_TIMEOUT_NS,
        }),
        now_ns,
        holder,
        egress_scope: 0,
        mint_from_zone: None,
        pcp_scope: None,
        excluded,
    })?;
    match translated.ip {
        IpAddr::V4(v4) => Ok((v4, translated.port)),
        // The pool is always v4 for NAT64, so this is unreachable; fail closed.
        IpAddr::V6(_) => Err(SourceNatFailureReason::WrongAddressFamily),
    }
}

/// #4559: allocate a DETERMINISTIC translated `(pool v4 address, L4 port)` for
/// a NAPT64 (mode 2) forward flow — the IPv6 subscriber deterministically maps
/// to a fixed external IPv4 + port block ([`allocate_deterministic_v6`]).
/// Thin wrapper mirroring [`allocate_nat64_pool_port`] so the module-private
/// `TranslatedTuple` stays out of `nat64.rs`; `flow` carries the original IPv6
/// subscriber (`flow.src_ip`), from which the subscriber block is derived. The
/// pool is always v4 for NAT64, so a v6 translated tuple is unreachable and
/// fails closed.
pub(crate) fn allocate_nat64_pool_port_deterministic_v6(
    allocator: &PortAllocator,
    flow: SourceNatFlowKey,
    pool_v4: &[Ipv4Addr],
    params: DeterministicV6,
    src_v6: Ipv6Addr,
    now_ns: u64,
    // #6522: the allocating worker — see `match_source_nat_result_for_tuple`.
    holder: NatHolder,
) -> Result<(Ipv4Addr, u16), SourceNatFailureReason> {
    let translated =
        allocator.allocate_deterministic_v6_at(flow, pool_v4, params, src_v6, now_ns, holder)?;
    match translated.ip {
        IpAddr::V4(v4) => Ok((v4, translated.port)),
        IpAddr::V6(_) => Err(SourceNatFailureReason::WrongAddressFamily),
    }
}

/// #4381: release (or roll back) a NAT64 forward flow's translated pool port,
/// mirroring the flow-key / translated-tuple construction used by source NAT.
/// Normal release drops this flow's active reference; a persistent BIB lease
/// keeps the tuple allocated for its idle timeout. Rollback removes a
/// speculative activation that was never published.
pub(crate) fn release_nat64_pool_port(
    allocator: &PortAllocator,
    flow: SourceNatFlowKey,
    snat_v4: Ipv4Addr,
    port: u16,
    now_ns: u64,
    rollback: bool,
    // #6211 F2: the worker letting go. Synced reservations taken by N workers
    // are released once per holder; the final release retains the idle lease.
    holder: NatHolder,
) -> bool {
    let translated = TranslatedTuple {
        ip: IpAddr::V4(snat_v4),
        port,
    };
    if rollback {
        allocator.rollback_flow_matching_mode(flow, translated, Some(false), now_ns, holder)
    } else {
        allocator.release_flow_matching_mode(flow, translated, Some(false), now_ns, holder)
    }
}

/// #4512: reserve a peer-synced NAT64 forward flow's translated `(pool v4,
/// port/identifier)` in THIS node's NAT64 [`PortAllocator`] WITHOUT running the
/// round-robin cursor, mirroring [`reserve_synced_source_nat_allocation`] for
/// the pool-mode SNAT allocator (#4388).
///
/// The standby imports the active node's pre-computed NAT64 decision but never
/// calls `allocate_source`, so this joins the same endpoint-independent BIB
/// lease as a local flow. Multiple synchronized flows from the same IPv6
/// transport address share its translated tuple and active reference count.
/// The final flow release retains the 300-second idle lease.
///
/// `addr_index` is the position of `snat_v4` in the prefix's `pool_v4` — the
/// NAT64 allocator uses `family_offset == 0`, so the absolute allocator index
/// equals the pool position. Returns whether the reservation took (`false` if
/// another flow or incompatible BIB lease owns the translated tuple, in which
/// case the caller tries the next prefix).
///
/// #5178: `deterministic` carries the prefix's NAPT64 (mode 2) params when
/// the prefix runs a deterministic pool (`prefix.deterministic_v6`), so the
/// reservation is tagged deterministic (mode identity for BIB/lease
/// bookkeeping; #14625: release recycles every port) — matching the active
/// node's `allocate_deterministic_v6` release. A round-robin NAT64 pool
/// passes `None`. #15179: the params are threaded (not just a bool) so the
/// minted lease carries `deterministic_identity: Some(V6(params))` and the
/// local deterministic allocator can join it after failover.
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(crate) fn reserve_nat64_pool_port(
    allocator: &PortAllocator,
    flow: SourceNatFlowKey,
    snat_v4: Ipv4Addr,
    port: u16,
    addr_index: usize,
    deterministic: Option<DeterministicV6>,
    // #6528: threaded to `reserve_flow` for its stale-tuple eviction.
    now_ns: u64,
    // #6211 F2: the worker taking this reservation. The synced NAT64 entry is
    // fanned out to every worker against ONE shared allocator, exactly like the
    // pool-mode SNAT reservation.
    holder: NatHolder,
) -> bool {
    let translated = TranslatedTuple {
        ip: IpAddr::V4(snat_v4),
        port,
    };
    let persistent = Some((
        flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost),
        DETERMINISTIC_NAT64_BIB_TIMEOUT_NS,
    ));
    let mut previous_snapshot = None;
    allocator.reserve_flow_maybe_persistent_with_identity(
        flow,
        translated,
        addr_index,
        deterministic.is_some(),
        deterministic.map(|p| crate::nat::DeterministicPortedIdentity::V6(p)),
        now_ns,
        holder,
        persistent,
        false,
        &mut previous_snapshot,
    )
}

/// #19313: read-only conflict/ownership check twin of
/// [`reserve_nat64_pool_port_for_revalidation`] for non-owning
/// (`canonical_key.is_none()`) lazy NAT64 revalidation paths.
pub(crate) fn check_nat64_pool_port_for_revalidation(
    allocator: &PortAllocator,
    flow: SourceNatFlowKey,
    snat_v4: Ipv4Addr,
    port: u16,
    addr_index: usize,
    now_ns: u64,
) -> bool {
    let translated = TranslatedTuple {
        ip: IpAddr::V4(snat_v4),
        port,
    };
    let persistent = Some((
        flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost),
        DETERMINISTIC_NAT64_BIB_TIMEOUT_NS,
    ));
    allocator.check_flow_for_revalidation(flow, translated, addr_index, now_ns, persistent)
}

/// #19313: non-displacing twin of [`reserve_nat64_pool_port`] for lazy NAT64
/// revalidation. Confirms or re-claims `(snat_v4, port)` on the live prefix
/// allocator without ever displacing a newer different-tuple incarnation.
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(crate) fn reserve_nat64_pool_port_for_revalidation(
    allocator: &PortAllocator,
    flow: SourceNatFlowKey,
    snat_v4: Ipv4Addr,
    port: u16,
    addr_index: usize,
    deterministic: Option<DeterministicV6>,
    now_ns: u64,
    holder: NatHolder,
) -> super::super::allocator::RevalidationReserveResult {
    let translated = TranslatedTuple {
        ip: IpAddr::V4(snat_v4),
        port,
    };
    let persistent = Some((
        flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost),
        DETERMINISTIC_NAT64_BIB_TIMEOUT_NS,
    ));
    allocator.reserve_flow_for_revalidation_with_identity(
        flow,
        translated,
        addr_index,
        deterministic.is_some(),
        deterministic.map(crate::nat::DeterministicPortedIdentity::V6),
        now_ns,
        holder,
        persistent,
    )
}

/// #11478: coordinator form of [`reserve_nat64_pool_port`]. The holder mask is
/// captured by the allocator's same live guard that evicts and installs the
/// reservation, so worker OR/release operations cannot land between them.
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(crate) fn reserve_nat64_pool_port_capture_and_replace(
    allocator: &PortAllocator,
    flow: SourceNatFlowKey,
    snat_v4: Ipv4Addr,
    port: u16,
    addr_index: usize,
    deterministic: Option<DeterministicV6>,
    now_ns: u64,
    holder: NatHolder,
) -> (bool, Option<crate::nat::Nat64HolderSnapshot>) {
    let translated = TranslatedTuple {
        ip: IpAddr::V4(snat_v4),
        port,
    };
    let mut previous_snapshot = None;
    let reserved = allocator.reserve_flow_maybe_persistent_with_identity(
        flow,
        translated,
        addr_index,
        deterministic.is_some(),
        deterministic.map(|p| crate::nat::DeterministicPortedIdentity::V6(p)),
        now_ns,
        holder,
        Some((
            flow.persistent_source_key(PersistentNatPermit::AnyRemoteHost),
            DETERMINISTIC_NAT64_BIB_TIMEOUT_NS,
        )),
        true,
        &mut previous_snapshot,
    );
    (
        reserved,
        previous_snapshot.map(|snapshot| crate::nat::Nat64HolderSnapshot {
            workers: snapshot.holder_mask(),
            shared_held: snapshot.shared_held(),
        }),
    )
}

/// #20292: combined read-only probe exclusion predicate for NAT64 pool mints
/// (peer pools, interface NAT, and static NAT externals). Called outside the
/// NAT64 allocator's `live` lock during the keyed probe so conflicts advance
/// to a sibling port instead of repeatedly rolling back the same candidate.
#[expect(
    clippy::too_many_arguments,
    reason = "#20292: NAT64 exclusion probe checks peer/interface/static domains explicitly"
)]
pub(crate) fn nat64_identity_excluded(
    allocator: &PortAllocator,
    overlap_owners: Option<&PoolAddressOwners>,
    iface_overlap_owners: Option<&PoolAddressOwners>,
    iface_allocs: Option<&InterfaceNatAllocators>,
    static_externals: Option<&crate::nat::StaticExternalIdentities>,
    flow: SourceNatFlowKey,
    ip: Ipv4Addr,
    port: u16,
) -> bool {
    let tuple = TranslatedTuple {
        ip: IpAddr::V4(ip),
        port,
    };
    if peer_owns_identity_in(overlap_owners, allocator, flow, tuple) {
        return true;
    }
    if let Some(ia) = iface_allocs {
        let eff_owners = iface_overlap_owners.or(overlap_owners);
        if nat64_interface_owns(allocator, eff_owners, ia, flow, (ip, port)) {
            return true;
        }
    }
    static_owns_wire_identity(static_externals, tuple.ip, tuple.port)
}

/// #8115 R3: refuse a NAT64 mint whose translated identity a PEER allocator
/// already owns, and undo the reservation before failing.
///
/// One function rather than a copy in each mint arm. NAT64 has two —
/// round-robin PAT and deterministic NAPT64 (#4559) — and a check duplicated
/// into both is free to drift; a drifted copy still answers, just about a
/// different question. The caller applies this to whichever arm produced the
/// tuple.
///
/// Keeps the module-private `TranslatedTuple` out of `nat64.rs`, the same reason
/// [`allocate_nat64_pool_port`] exists.
///
/// `rollback_flow` rather than `release_flow`: this activation is being
/// WITHDRAWN, not completing, and the two take different persistent-lease arms
/// (#6528). It also matters for the DETERMINISTIC arm, whose block port must go
/// back through the recycling free (#14625) rather than being dropped.
pub(crate) fn nat64_refuse_if_peer_owns(
    allocator: &PortAllocator,
    owners: Option<&PoolAddressOwners>,
    flow: SourceNatFlowKey,
    translated: (Ipv4Addr, u16),
    now_ns: u64,
    holder: NatHolder,
) -> Result<(), SourceNatFailureReason> {
    let tuple = TranslatedTuple {
        ip: IpAddr::V4(translated.0),
        port: translated.1,
    };
    if !peer_owns_identity_in(owners, allocator, flow, tuple) {
        return Ok(());
    }
    allocator.rollback_flow(flow, tuple, now_ns, holder);
    Err(SourceNatFailureReason::PoolPeerAddressOverlap)
}

/// #14367/#19313: read-only check whether the interface registry owns a NAT64
/// candidate identity. `owners` when `Some` checks shared-address overlap peers
/// as well as direct lookup.
pub(crate) fn nat64_interface_owns(
    allocator: &PortAllocator,
    owners: Option<&PoolAddressOwners>,
    iface_allocs: &InterfaceNatAllocators,
    flow: SourceNatFlowKey,
    translated: (Ipv4Addr, u16),
) -> bool {
    let tuple = TranslatedTuple {
        ip: IpAddr::V4(translated.0),
        port: translated.1,
    };
    if let Some(o) = owners {
        std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
        o.interface_holds(flow, tuple, allocator)
            || direct_iface_owns_unfenced(iface_allocs, flow, tuple)
    } else {
        direct_iface_owns(iface_allocs, flow, tuple)
    }
}

/// #14367: refuse a NAT64 mint whose identity the interface registry owns.
/// `owners` when Some restricts to shared addresses; otherwise direct query.
pub(crate) fn nat64_refuse_if_interface_owns(
    allocator: &PortAllocator,
    owners: Option<&PoolAddressOwners>,
    iface_allocs: &InterfaceNatAllocators,
    flow: SourceNatFlowKey,
    translated: (Ipv4Addr, u16),
    now_ns: u64,
    holder: NatHolder,
) -> Result<(), SourceNatFailureReason> {
    if !nat64_interface_owns(allocator, owners, iface_allocs, flow, translated) {
        return Ok(());
    }
    let tuple = TranslatedTuple {
        ip: IpAddr::V4(translated.0),
        port: translated.1,
    };
    allocator.rollback_flow(flow, tuple, now_ns, holder);
    Err(SourceNatFailureReason::PoolPeerAddressOverlap)
}

/// #16488: does the interface registry hold a live PAT/address-only owner
/// at this translated base (any remote)? Interface allocators claim no
/// bitmap bit, so this is the base-index query only.
pub(crate) fn iface_peer_idle_any_contended(
    iface_allocs: &InterfaceNatAllocators,
    protocol: u8,
    translated: TranslatedTuple,
) -> bool {
    match iface_allocs.allocator_if_present(translated.ip) {
        Some(a) => {
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            a.peer_import_idle_any_contended(protocol, translated)
        }
        None => false,
    }
}

/// #19244: caller-fenced sibling of [`direct_iface_owns`] used when the caller
/// has already executed a `SeqCst` store-buffer fence on this probe path.
pub(super) fn direct_iface_owns_unfenced(
    iface_allocs: &InterfaceNatAllocators,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
) -> bool {
    match iface_allocs.allocator_if_present(translated.ip) {
        Some(a) => a.holds_address_only_identity(
            &super::super::allocator::AddressOnlyReverseKey::for_flow(
                &flow,
                translated.ip,
                translated.port,
            ),
        ),
        None => false,
    }
}

pub(crate) fn direct_iface_owns(
    iface_allocs: &InterfaceNatAllocators,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
) -> bool {
    match iface_allocs.allocator_if_present(translated.ip) {
        Some(a) => {
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            a.holds_address_only_identity(
                &super::super::allocator::AddressOnlyReverseKey::for_flow(
                    &flow,
                    translated.ip,
                    translated.port,
                ),
            )
        }
        None => false,
    }
}

/// #14367: does any pool/NAT64 peer own candidate for interface mint?
/// PAT bitmap remote-agnostic (PAT'd away), address-only remote-specific.
pub(crate) fn peer_owns_for_interface(
    owners: Option<&PoolAddressOwners>,
    own_iface: &PortAllocator,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
) -> bool {
    peer_owns_for_interface_opt(owners, Some(own_iface), flow, translated)
}

pub(crate) fn peer_owns_for_interface_opt(
    owners: Option<&PoolAddressOwners>,
    own_iface: Option<&PortAllocator>,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
) -> bool {
    let Some(o) = owners else {
        return false;
    };
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
    o.holds_for_interface_opt(flow, translated, own_iface)
}

pub(crate) fn iface_owns_for_pool(
    iface_allocs: &InterfaceNatAllocators,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
) -> bool {
    direct_iface_owns(iface_allocs, flow, translated)
}

/// #14368: the static twin of [`nat64_refuse_if_peer_owns`]. A static
/// external covering the minted tuple publishes it unconditionally, so the
/// mint rolls back and fails with the same reason rather than publishing a
/// duplicate the reverse index cannot attribute. One helper for both NAT64
/// mint arms and the synced reserve, for the same anti-drift reason as the
/// peer helper above.
pub(crate) fn nat64_refuse_if_static_owns(
    allocator: &PortAllocator,
    statics: Option<&crate::nat::StaticExternalIdentities>,
    flow: SourceNatFlowKey,
    translated: (Ipv4Addr, u16),
    now_ns: u64,
    holder: NatHolder,
) -> Result<(), SourceNatFailureReason> {
    if !static_owns_wire_identity(statics, IpAddr::V4(translated.0), translated.1) {
        return Ok(());
    }
    let tuple = TranslatedTuple {
        ip: IpAddr::V4(translated.0),
        port: translated.1,
    };
    allocator.rollback_flow(flow, tuple, now_ns, holder);
    Err(SourceNatFailureReason::PoolPeerAddressOverlap)
}
