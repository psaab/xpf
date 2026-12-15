//! Source-NAT match pipeline.
//!
//! The `match_source_nat*` family, including the 672-line
//! `match_source_nat_result_for_tuple` that is 20% of the pre-split file.
//! Reaches back into `source` for `SourceNatRule::matches` and
//! `address_has_draining_pool_occupancy`, both private in `mod.rs` and therefore
//! visible here without a visibility change (a private item is visible to its
//! module AND that module's descendants).
//!
//! #6988: moved verbatim from `nat/source.rs` lines 2495-3241 at the
//! split commit, with only the visibility widenings enumerated in
//! `source/mod.rs`; verified at the split by
//! scripts/verify-nat-source-split-6988.py (pinned refs; it checks
//! the split, not the current tree).
//!
//! That is no longer the whole story and the claim must not be left standing as
//! though it were: #6979 F6 added `reject_peer_owned_identity` here and calls
//! it at the three PAT allocation sites (deterministic-v4, v4 round-robin, v6
//! round-robin), and the file has been edited repeatedly since (e.g.
//! #16011). Everything else remains the moved code.

use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

/// #6979 F6: refuse a PAT identity a PEER pool already owns, and roll ours back.
///
/// Two source-NAT pools that cover one address are two independent occupancy
/// bitmaps (`SourceNatPoolAllocatorKey` carries the pool NAME), so each is blind
/// to the other's live translations and both can publish `203.0.113.1:20000`
/// for a different live flow — one wire identity, two sessions, replies the
/// reverse index cannot attribute. Measured on master.
///
/// Called AFTER the allocation, deliberately. Check-then-mint has a window: two
/// workers minting from two peer allocators can both see the tuple free and
/// both take it. Mint-then-check closes it — the claiming `fetch_or` runs
/// before either worker looks, so at least one sees the other's bit and rolls
/// back, and if they see each other simultaneously BOTH roll back. The worst
/// case is a refused flow, never a published duplicate.
///
/// # The `SeqCst` fence is what makes that argument true
///
/// The two workers store to DIFFERENT locations (each allocator owns its own
/// occupancy bitmap) and then load the other's. That is the store-buffer
/// litmus test, and it is NOT forbidden by the release/acquire pair the bitmap
/// already uses: `AddressOccupancy::claim_offset` is `fetch_or(AcqRel)` and
/// `is_occupied` is `load(Acquire)`, which together still permit both workers
/// to observe the peer as free and both to publish — the exact duplicate this
/// function exists to prevent. A `SeqCst` fence executed between the store and
/// the load ON BOTH SIDES is the standard fix, and both sides run this code.
///
/// It sits AFTER the `Option::is_none` early-out, so a config with no
/// overlapping pools — every config a strict commit accepts — never executes
/// it.
///
/// Stated plainly because it cannot be bound by a test: no unit test can
/// distinguish this fence's presence from its absence, since the reordering it
/// forbids is architecture- and timing-dependent (on x86-64 the `lock`-prefixed
/// `fetch_or` is already a full barrier, so the fence is a no-op there). It is
/// here for the memory model, not for an observed failure.
///
/// `None` on every config with no overlapping pools — `overlap_owners` is
/// `None` there and the whole call is one `Option::is_none`.
/// #8115 R1: the ADDRESS-ONLY sibling of [`reject_peer_owned_identity`].
///
/// Same shape as the PAT arm deliberately — post-mint check, rollback, and the
/// same `PoolPeerAddressOverlap` reason — so the two cannot drift on what a
/// peer-owned identity means.
///
/// Rolling back rather than rotating to a free sibling address is a deliberate
/// non-goal, not an oversight: the #6226 probe loop inside
/// `reserve_address_only_roundrobin` could consult peers per candidate address
/// and rotate, which would be strictly better, but it means threading the
/// overlap index into the allocator. Matching #6979 F6's reviewed shape keeps
/// this change the bounded one the split asked for. `rollback_flow` is correct
/// for an address-only record: #6528's `unlink_live_allocation_locked` clears
/// the reverse-identity token and frees NO port bit for an `address_only`
/// allocation, which is exactly what this mint claimed.
/// FOLD (#16350 fold-2): pure overlap predicate behind
/// [`reject_peer_owned_identity`] — true when a peer pool / interface
/// allocator / static external already owns this wire identity.
/// No rollback side effect, so the retry loop can consult it BEFORE
/// publishing (via allocator exclusions) as well as after.
/// #16015 zone-aware variant: pool rules know their packet's egress
/// (to) zone, the axis translate_outbound_result gates NPTv6 on. The plain
/// `pat_identity_excluded` (zone-blind, via exclusions closures that
/// lack the zone) is kept for the allocator probe; the post-mint and
/// address-only checks use this so split-horizon NPTv6 in a disjoint
/// zone does not refuse a legitimate mint.
/// #19244: O(1) gate indicating whether this pool rule may have any cross-domain
/// exclusion (peer pool, interface SNAT, static external, or NPTv6 external).
/// When false, `PortAllocator::allocate` passes `excluded: None` and keeps
/// persistent-NAT / pressure-fallback minting on its single-lock fast path.
#[inline]
fn rule_has_pat_exclusions(rule: &SourceNatRule, iface_allocs: &InterfaceNatAllocators) -> bool {
    rule.overlap_owners.is_some()
        || rule.iface_overlap_owners.is_some()
        || rule.static_externals.is_some()
        || rule.nptv6_externals.is_some()
        || !iface_allocs.is_empty()
}

fn pat_identity_excluded_zoned(
    rule: &SourceNatRule,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
    iface_allocs: Option<&InterfaceNatAllocators>,
    to_zone: &str,
) -> bool {
    // Peer/iface/static are zone-blind already; only the NPTv6 arm
    // differs — evaluate it zoned INSTEAD of the blind arm inside
    // pat_identity_excluded, or disjoint-zone prefixes would still
    // exclude via the blind term.
    let peer = peer_owns_wire_identity(rule, flow, translated);
    let iface = match (iface_allocs, rule.iface_overlap_owners.as_deref()) {
        (Some(ia), Some(o)) => {
            std::sync::atomic::fence(Ordering::SeqCst);
            o.interface_holds(flow, translated, &rule.pool_allocator)
                || super::nat64_ports::direct_iface_owns_unfenced(ia, flow, translated)
        }
        (Some(ia), None) => super::nat64_ports::direct_iface_owns(ia, flow, translated),
        _ => false,
    };
    let static_owns = static_owns_wire_identity(
        rule.static_externals.as_deref(),
        translated.ip,
        translated.port,
    );
    let nptv6_owns = nptv6_owns_wire_identity(
        rule.nptv6_externals.as_deref().map(|v| &v[..]),
        translated.ip,
        Some(to_zone),
    );
    peer || iface || static_owns || nptv6_owns
}

fn pat_identity_excluded(
    rule: &SourceNatRule,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
    iface_allocs: Option<&InterfaceNatAllocators>,
) -> bool {
    let peer = peer_owns_wire_identity(rule, flow, translated);
    let iface = match (iface_allocs, rule.iface_overlap_owners.as_deref()) {
        (Some(ia), Some(o)) => {
            std::sync::atomic::fence(Ordering::SeqCst);
            o.interface_holds(flow, translated, &rule.pool_allocator)
                || super::nat64_ports::direct_iface_owns_unfenced(ia, flow, translated)
        }
        (Some(ia), None) => super::nat64_ports::direct_iface_owns(ia, flow, translated),
        _ => false,
    };
    let static_owns = static_owns_wire_identity(
        rule.static_externals.as_deref(),
        translated.ip,
        translated.port,
    );
    // #16015 zone-blind arm for the allocator probe (no zone in the
    // exclusion closure): conservative — the probe may skip a
    // candidate the zoned post-mint check would have allowed, never
    // the reverse.
    let nptv6_owns = nptv6_owns_wire_identity(
        rule.nptv6_externals.as_deref().map(|v| &v[..]),
        translated.ip,
        None,
    );
    peer || iface || static_owns || nptv6_owns
}

/// #16034 / #19247: does any static external cover `rewrite_src` at ANY port,
/// for an interface mint? Consults the per-build memoized
/// [`crate::nat::StaticExternalIdentities`] shared by interface rules (and
/// touched pool-rule siblings) — the mint path never rescans the whole
/// static table. Own view first, then the identical shared view on
/// siblings; the `rules` scan is over view presence, not table entries.
fn interface_static_view<'a>(
    rule: &'a SourceNatRule,
    rules: &'a [SourceNatRule],
) -> Option<&'a crate::nat::StaticExternalIdentities> {
    rule.iface_static_externals.as_deref().or_else(|| {
        rules
            .iter()
            .find_map(|r| r.iface_static_externals.as_deref())
    })
}

fn interface_static_covers(
    rule: &SourceNatRule,
    rules: &[SourceNatRule],
    rewrite_src: IpAddr,
) -> bool {
    interface_static_view(rule, rules).is_some_and(|v| v.covers_address(rewrite_src))
}

/// Whole-address/block exclusion: a static covering `rewrite_src` with no
/// fixed port owns every port, so no PAT candidate can succeed. Checked
/// BEFORE entering the interface allocator (fold item 2) so a
/// whole-address static refuses in O(view) instead of walking the
/// allocator's whole port range candidate-by-candidate.
fn interface_static_owns_all_ports(
    rule: &SourceNatRule,
    rules: &[SourceNatRule],
    rewrite_src: IpAddr,
) -> bool {
    interface_static_view(rule, rules).is_some_and(|v| v.owns_all_ports(rewrite_src))
}

fn interface_static_owns_at(
    rule: &SourceNatRule,
    rules: &[SourceNatRule],
    rewrite_src: IpAddr,
    port: u16,
) -> bool {
    interface_static_view(rule, rules).is_some_and(|v| v.owns(rewrite_src, port))
}

fn reject_peer_owned_address_only_identity(
    rule: &SourceNatRule,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
    now_ns: u64,
    holder: NatHolder,
    iface_allocs: Option<&InterfaceNatAllocators>,
) -> Option<SourceNatLookup> {
    reject_peer_owned_address_only_identity_zoned(
        rule,
        flow,
        translated,
        now_ns,
        holder,
        iface_allocs,
        None,
    )
}

fn reject_peer_owned_address_only_identity_zoned(
    rule: &SourceNatRule,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
    now_ns: u64,
    holder: NatHolder,
    iface_allocs: Option<&InterfaceNatAllocators>,
    to_zone: Option<&str>,
) -> Option<SourceNatLookup> {
    let peer = peer_owns_wire_identity(rule, flow, translated);
    let iface = match (iface_allocs, rule.iface_overlap_owners.as_deref()) {
        (Some(ia), Some(o)) => {
            std::sync::atomic::fence(Ordering::SeqCst);
            o.interface_holds(flow, translated, &rule.pool_allocator)
                || super::nat64_ports::direct_iface_owns_unfenced(ia, flow, translated)
        }
        (Some(ia), None) => super::nat64_ports::direct_iface_owns(ia, flow, translated),
        _ => false,
    };
    // #14368: a static external covering this tuple publishes it
    // unconditionally, so refuse alongside the peer/iface checks.
    let static_owns = static_owns_wire_identity(
        rule.static_externals.as_deref(),
        translated.ip,
        translated.port,
    );
    // #16015: an NPTv6 external prefix covering this address publishes
    // it at the preserved port statelessly; refuse alongside.
    let nptv6_owns = nptv6_owns_wire_identity(
        rule.nptv6_externals.as_deref().map(|v| &v[..]),
        translated.ip,
        to_zone,
    );
    if !peer && !iface && !static_owns && !nptv6_owns {
        return None;
    }
    rule.pool_allocator
        .rollback_flow(flow, translated, now_ns, holder);
    Some(SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
        rule,
        SourceNatFailureReason::PoolPeerAddressOverlap,
    )))
}

fn reject_peer_owned_identity(
    rule: &SourceNatRule,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
    now_ns: u64,
    holder: NatHolder,
    iface_allocs: Option<&InterfaceNatAllocators>,
) -> Option<SourceNatLookup> {
    reject_peer_owned_identity_zoned(rule, flow, translated, now_ns, holder, iface_allocs, None)
}

fn reject_peer_owned_identity_zoned(
    rule: &SourceNatRule,
    flow: SourceNatFlowKey,
    translated: TranslatedTuple,
    now_ns: u64,
    holder: NatHolder,
    iface_allocs: Option<&InterfaceNatAllocators>,
    to_zone: Option<&str>,
) -> Option<SourceNatLookup> {
    let excluded = match to_zone {
        Some(z) => pat_identity_excluded_zoned(rule, flow, translated, iface_allocs, z),
        None => pat_identity_excluded(rule, flow, translated, iface_allocs),
    };
    if !excluded {
        return None;
    }
    rule.pool_allocator
        .rollback_flow(flow, translated, now_ns, holder);
    Some(SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
        rule,
        SourceNatFailureReason::PoolPeerAddressOverlap,
    )))
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(crate) fn match_source_nat(
    // #6751: threaded for signature symmetry with the tuple entry point. This
    // wrapper supplies NO L4 tuple, so it always takes the `tuple_unknown`
    // probe-pure arm and mints nothing — but the registry is passed rather
    // than defaulted so a future change to the branch ORDER cannot silently
    // start minting into a throwaway registry no release would ever reach.
    iface_allocs: &InterfaceNatAllocators,
    rules: &[SourceNatRule],
    scope: &NatScopeCtx,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    egress_v4: Option<Ipv4Addr>,
    egress_v6: Option<Ipv6Addr>,
) -> Option<NatDecision> {
    match match_source_nat_result(
        iface_allocs,
        rules,
        scope,
        from_zone,
        to_zone,
        src_ip,
        dst_ip,
        egress_v4,
        egress_v6,
    ) {
        SourceNatLookup::Matched(decision) => Some(decision),
        SourceNatLookup::NoMatch | SourceNatLookup::Unavailable(_) => None,
    }
}

#[cfg(test)]
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(crate) fn match_source_nat_result(
    // #6751: see `match_source_nat` — probe-pure, threaded for symmetry.
    iface_allocs: &InterfaceNatAllocators,
    rules: &[SourceNatRule],
    scope: &NatScopeCtx,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    egress_v4: Option<Ipv4Addr>,
    egress_v6: Option<Ipv6Addr>,
) -> SourceNatLookup {
    let mut counter = None;
    match_source_nat_result_for_tuple(
        iface_allocs,
        rules,
        scope,
        from_zone,
        to_zone,
        src_ip,
        dst_ip,
        // #5687: `None` is the out-of-band "L4 tuple unknown" signal for the
        // address-only wrapper — distinct from a real HOPOPT (`Some(0)`).
        None,
        0,
        0,
        egress_v4,
        egress_v6,
        0,
        false,
        // #4088: the address-only wrapper never carries an ICMP query id
        // (the tuple is unknown), so there is no identifier to preserve.
        false,
        // #6522: this TEST-ONLY wrapper has no worker context, so it keeps
        // the untracked contract (the `#[cfg(test)]` gate above is what
        // keeps a production caller from silently inheriting it).
        NatHolder::Untracked,
        &mut counter,
    )
}

/// #8447: the rule-match outcome counters live on this thin wrapper, so they
/// observe EVERY return of the real body. The body has many early returns and
/// per-return instrumentation would silently under-count the moment another is
/// added — the same reason the persistent-NAT admission pair is wrapped rather
/// than sprinkled.
///
/// `consulted` is bumped for every call including `NoMatch`, because the
/// question it answers is "did a packet reach source-NAT at all", not "did NAT
/// act on one". Without it a zero in the other three is unreadable.
/// #2218: same as `match_source_nat_result_for_tuple` but the matched
/// rule's per-rule hit counter (if any) is written to `matched_counter`.
/// The `SourceNatLookup` enum stays wire-/Eq-frozen (it is destructured
/// and `matches!`-compared in many tests and over no wire), so the counter
/// rides out via this out-parameter rather than a new enum payload — the
/// least-invasive shape. The cold-path commit site clones the captured
/// `Arc` and increments it once per committed translated flow.
#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(crate) fn match_source_nat_result_for_tuple(
    iface_allocs: &InterfaceNatAllocators,
    rules: &[SourceNatRule],
    scope: &NatScopeCtx,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: Option<u8>,
    src_port: u16,
    dst_port: u16,
    egress_v4: Option<Ipv4Addr>,
    egress_v6: Option<Ipv6Addr>,
    now_ns: u64,
    non_first_fragment: bool,
    icmp_identifier_present: bool,
    holder: NatHolder,
    matched_counter: &mut Option<Arc<NatRuleCounter>>,
) -> SourceNatLookup {
    match_source_nat_result_for_tuple_with_icmp(
        iface_allocs,
        rules,
        scope,
        from_zone,
        to_zone,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        egress_v4,
        egress_v6,
        now_ns,
        non_first_fragment,
        icmp_identifier_present,
        None,
        holder,
        matched_counter,
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
pub(crate) fn match_source_nat_result_for_tuple_with_icmp(
    iface_allocs: &InterfaceNatAllocators,
    rules: &[SourceNatRule],
    scope: &NatScopeCtx,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    protocol: Option<u8>,
    src_port: u16,
    dst_port: u16,
    egress_v4: Option<Ipv4Addr>,
    egress_v6: Option<Ipv6Addr>,
    now_ns: u64,
    non_first_fragment: bool,
    icmp_identifier_present: bool,
    packet_icmp: Option<(u8, u8)>,
    holder: NatHolder,
    matched_counter: &mut Option<Arc<NatRuleCounter>>,
) -> SourceNatLookup {
    let mut out = match_source_nat_result_for_tuple_inner(
        iface_allocs,
        rules,
        scope,
        from_zone,
        to_zone,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        egress_v4,
        egress_v6,
        now_ns,
        non_first_fragment,
        icmp_identifier_present,
        packet_icmp,
        holder,
        matched_counter,
    );
    if let Some(packet_icmp) = packet_icmp {
        if let SourceNatLookup::Matched(decision) = &mut out {
            if decision.rewrite_src.is_some() {
                decision.source_nat_icmp = Some(packet_icmp);
            }
        }
    }
    process_source_nat_match_counters().record(&out);
    out
}

#[expect(
    clippy::too_many_arguments,
    reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
)]
fn match_source_nat_result_for_tuple_inner(
    // #6751: the node-lifetime interface-mode identity registry. Interface
    // SNAT has no pool to allocate from, so this is where its translated
    // identity is minted — preserve the source port when its reverse
    // identity is free, PAT the later collider when it is not. FIRST
    // parameter (rather than appended) so it reads as the allocation
    // CONTEXT alongside `rules`, not as an afterthought.
    iface_allocs: &InterfaceNatAllocators,
    rules: &[SourceNatRule],
    scope: &NatScopeCtx,
    from_zone: &str,
    to_zone: &str,
    src_ip: IpAddr,
    dst_ip: IpAddr,
    // #5687: the L4 protocol is OUT-OF-BAND optional so a genuine IPv4
    // protocol 0 (HOPOPT) is representable and distinct from the synthetic
    // "L4 tuple unknown" caller:
    //   - `None`     => tuple unknown (the address-only `match_source_nat`
    //     wrapper, which has no L4 tuple to supply). Fails L4-constrained
    //     rules closed and takes the synthetic address-only path.
    //   - `Some(0)`  => a REAL protocol-0 (HOPOPT) packet. It is port-less
    //     like GRE/ESP/OSPF, so it takes the real address-only path
    //     (`reserve_address_only` mints the reverse-identity occupancy
    //     token) — its reverse tuple can now be matched.
    //   - `Some(n)`  => any other real protocol (TCP=6, UDP=17, ICMP=1, ...),
    //     byte-identical behavior to before this fix.
    // The `SourceNatFlowKey.protocol` reverse-index key stays `u8` (the real
    // value, 0 for HOPOPT), so the in-map / HA-sync tuple layout is unchanged.
    protocol: Option<u8>,
    src_port: u16,
    dst_port: u16,
    egress_v4: Option<Ipv4Addr>,
    egress_v6: Option<Ipv6Addr>,
    now_ns: u64,
    // #1852: when true, gate port-translating (pool-mode) allocation —
    // a non-first fragment has no L4 ports. Interface-mode (address-only)
    // and `off`/static rules are unaffected.
    non_first_fragment: bool,
    // #4088 (RFC 5508 §3.1): for an ICMP/ICMPv6 tuple this is the
    // authoritative "the tuple carries a real ICMP Query Identifier" signal,
    // replacing the old `src_port != 0` heuristic. The frame parser
    // (`parse_flow_ports`) only lifts an identifier into `src_port` for an
    // identifier-bearing query type, and a `SessionFlow` is only built for an
    // ICMP protocol when that gate matched — so the flow caller passes
    // `matches!(protocol, PROTO_ICMP | PROTO_ICMPV6)`. An ICMP Query
    // Identifier of 0 is a valid on-wire value (0..=65535); keying the query
    // gate on `src_port != 0` misclassified an id==0 query as flowless and
    // took the address-only path, colliding two id==0 flows behind one pool
    // address on the reverse tuple (pool_addr, 0). The synthetic /
    // address-only (`protocol == 0`) callers pass `false`.
    icmp_identifier_present: bool,
    // #11064: packet-scoped ICMP type/code carried by the frame being matched.
    packet_icmp: Option<(u8, u8)>,
    // #6522: the worker whose packet path is making this allocation. The record
    // this call inserts names its own holder, so a sibling worker's replica of
    // the resulting session cannot free a `(pool_addr, port)` this worker is
    // still forwarding through (see `NatHolder` / `LiveAllocation::holders`).
    // `NatHolder::Untracked` keeps the pre-#6522 single-holder contract for the
    // test entry points and the read-only fragment probe.
    holder: NatHolder,
    matched_counter: &mut Option<Arc<NatRuleCounter>>,
) -> SourceNatLookup {
    // #5687: decode the out-of-band protocol. `None` is the tuple-unknown
    // signal (address-only wrapper); a real HOPOPT arrives as `Some(0)` and is
    // NOT confused with it. The reverse-index key keeps the real u8 value.
    let tuple_unknown = protocol.is_none();
    let protocol = protocol.unwrap_or(0);
    let flow = SourceNatFlowKey {
        protocol,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        // #9062: separate two tenants' identical 5-tuples. This is
        // SessionKey.routing_domain, passed through the scope rather than
        // re-derived, so this key matches the one the release and HA-sync paths
        // build from the SessionKey.
        routing_scope: scope.routing_domain,
    };
    // #4161: this is first-match on slice order, and that is INTENTIONALLY
    // most-specific-scope-wins. The Go snapshot builder
    // (pkg/dataplane/userspace/nat.go buildSourceNATSnapshotsWithFeeds) STABLE-
    // sorts the rule-sets by Junos context specificity (interface > zone >
    // routing-instance > unscoped) before publishing, with config order as the
    // tie-break, so the first rule that matches here is the most-specific one.
    // Precedence therefore lives in the snapshot ORDER, not in this loop — do
    // not re-sort or assume raw config order.
    for rule in rules {
        let rule_match = rule.matches(
            scope,
            from_zone,
            to_zone,
            src_ip,
            dst_ip,
            tuple_unknown,
            protocol,
            src_port,
            dst_port,
            non_first_fragment,
            packet_icmp,
        );
        if rule_match == L4Match::NoMatch {
            continue;
        }
        // #14322/#15133: scope only this rule's permission grants by the
        // rule's normalized effective scope (authored scope fields with
        // empty zones replaced by the packet's resolved zones); lease/flow
        // keys stay unscoped. Keying by the raw packet (from, to) pair
        // merged interface-/RI-/global-scoped siblings that share a pool
        // into one grant bucket.
        let flow_egress_scope = rule.persistent_rule_scope(from_zone, to_zone, to_zone, scope);
        // #9874: a rule whose authored `match` constrains nothing claims the
        // flow and FAILS CLOSED (drop + count) — never a translation, never
        // an exemption, never fall-through to a later rule. Placed AFTER
        // `matches()` so scope and rule precedence still apply, and BEFORE
        // the `off` short-circuit below: an `off` rule returns a no-op match
        // before the pool_failure check, so without this a poisoned exemption
        // would bypass NAT for every flow in scope. The hit counter is
        // captured exactly as for a pool failure (the `Unavailable` caller
        // clears it); skipping the rule instead would forward the flow
        // untranslated or translate it under a later, wrong rule.
        if rule.lenient_match_dropped {
            *matched_counter = rule.hit_counter.clone();
            return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                rule,
                SourceNatFailureReason::AuthoredMatchEmpty,
            ));
        }
        if rule.off {
            if rule_match == L4Match::Possible {
                // A fragment's missing L4 fields cannot prove that a scoped
                // `off` exemption wins. Keep looking so a later possible NAT
                // match still fails closed instead of forwarding untranslated.
                continue;
            }
            // An `off` rule applies no translation — leave matched_counter
            // unset so no hit is counted for a no-op match.
            return SourceNatLookup::Matched(NatDecision::default());
        }
        *matched_counter = rule.hit_counter.clone();
        if rule.interface_mode {
            // #5688: interface SNAT translates the source to the egress
            // interface's OWN same-family address. Resolve it by the PACKET's
            // family — a v4 packet needs a v4 egress address, a v6 packet a v6
            // one. If the egress interface has NO address of that family there is
            // nothing to translate to. Returning `Matched` with a `None` rewrite
            // here forwarded the packet UNTRANSLATED — the private/internal source
            // leaked onto the egress. Fail CLOSED instead: report `Unavailable`
            // so the flow funnels through the same drop / `nat_alloc_fail`
            // disposition a pool-mode allocation failure takes, and the leak
            // cannot happen.
            let rewrite_src = match src_ip {
                IpAddr::V4(_) => egress_v4.map(IpAddr::V4),
                IpAddr::V6(_) => egress_v6.map(IpAddr::V6),
            };
            let Some(rewrite_src) = rewrite_src else {
                return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                    rule,
                    SourceNatFailureReason::InterfaceNoEgressAddress,
                ));
            };
            // #6751: PROBE PURITY. Both probe classes mint NOTHING. A
            // non-first fragment carries no L4 header, so the ports that
            // would key its identity are payload bytes; the address-only
            // wrapper (`tuple_unknown`) has no tuple at all. Minting on
            // either would claim an identity no real flow owns and no
            // teardown would ever free it — every fragment of one datagram
            // would claim its own. They keep the pre-#6751 decision exactly.
            if non_first_fragment || tuple_unknown {
                return SourceNatLookup::Matched(NatDecision {
                    rewrite_src: Some(rewrite_src),
                    rewrite_dst: None,
                    ..NatDecision::default()
                });
            }
            // #7717: UNIFORM MINT QUARANTINE. While a quarantined pool is
            // still DRAINING live allocations on this egress address, the two
            // domains keep independent occupancy — the interface registry
            // reports "uncontended" for a port the draining pool is actively
            // using, preserves it, and both flows go out as one wire identity.
            // That is the collision
            // `defect_pin_pool_and_interface_snat_mint_one_identity_7717`
            // demonstrates.
            //
            // Fail CLOSED rather than PAT around it. The interface registry
            // cannot see which ports the pool holds, so "PAT to something else"
            // would be a guess; and the plan's posture for a mint colliding
            // with a domain it cannot enumerate is to refuse. The refusal is
            // self-limiting: it lifts when the last draining flow closes, which
            // is what makes this a drain rather than a permanent quarantine.
            if address_has_draining_pool_occupancy(rules, rewrite_src) {
                return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                    rule,
                    SourceNatFailureReason::InterfaceOverlapDraining,
                ));
            }
            // #16034 fold (2): fail fast on a whole-address/block static
            // BEFORE entering the interface allocator. It owns every port
            // on this egress, so the PAT walk below could only exhaust
            // after probing the allocator's whole candidate range.
            if interface_static_owns_all_ports(rule, rules, rewrite_src) {
                crate::nat::INTERFACE_SNAT_IDENTITY_EXHAUSTION.fetch_add(1, Ordering::Relaxed);
                return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                    rule,
                    SourceNatFailureReason::InterfaceIdentityExhausted,
                ));
            }
            let Some(alloc) = iface_allocs.allocator_for(rewrite_src) else {
                // The registry cannot create state for this address and
                // nothing was reclaimable. Fail CLOSED rather than fall back
                // to the unconditional preserve — that fallback IS the bug.
                return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                    rule,
                    SourceNatFailureReason::InterfaceRegistryCap,
                ));
            };
            // #3111/#4088: a protocol with no L4 port concept (GRE/ESP/AH/
            // OSPF, and an ICMP control/error message with no Query
            // Identifier) has ONE identity per `(egress, remote)` and no
            // port to move, so it takes the same fail-closed address-only
            // token pool mode mints. `has_l4_ports` and the ICMP-query gate
            // are read exactly as the pool arm below reads them, so the two
            // arms cannot classify one protocol differently.
            let iface_icmp_query =
                matches!(protocol, PROTO_ICMP | PROTO_ICMPV6) && icmp_identifier_present;
            // #16015: an egress address inside an NPTv6 external prefix
            // for this egress zone is published by NPTv6 statelessly;
            // refuse before any interface mint (both arms below).
            {
                // Own view first (interface-only configs carry it on
                // the interface rule itself, #16015 fold), then siblings.
                let nptv6_hit = nptv6_owns_wire_identity(
                    rule.nptv6_externals.as_deref().map(|v| &v[..]),
                    rewrite_src,
                    Some(to_zone),
                ) || rules.iter().any(|r| {
                    nptv6_owns_wire_identity(
                        r.nptv6_externals.as_deref().map(|v| &v[..]),
                        rewrite_src,
                        Some(to_zone),
                    )
                });
                if nptv6_hit {
                    crate::nat::INTERFACE_SNAT_IDENTITY_EXHAUSTION.fetch_add(1, Ordering::Relaxed);
                    return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                        rule,
                        SourceNatFailureReason::InterfaceIdentityExhausted,
                    ));
                }
            }
            if !crate::ip_proto::has_l4_ports(protocol) && !iface_icmp_query {
                // #14367: address-only interface mint vs pool/NAT64.
                let cand = TranslatedTuple {
                    ip: rewrite_src,
                    port: flow.src_port,
                };
                // #16034: address-only interface mint vs static. The
                // mint cannot move its port, so any static covering this
                // address (whole-address: every port; port-mapped: its
                // fixed port, which the preserved source port can equal)
                // refuses — fail closed like the peer check below.
                let peer_owned = interface_static_covers(rule, rules, rewrite_src)
                    || super::nat64_ports::peer_owns_for_interface(
                        rule.iface_overlap_owners.as_deref(),
                        &alloc,
                        flow,
                        cand,
                    )
                    || rules.iter().any(|r| {
                        r.overlap_owners.is_some()
                            && super::nat64_ports::peer_owns_for_interface(
                                r.overlap_owners.as_deref(),
                                &alloc,
                                flow,
                                cand,
                            )
                    });
                if peer_owned {
                    crate::nat::INTERFACE_SNAT_IDENTITY_EXHAUSTION.fetch_add(1, Ordering::Relaxed);
                    return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                        rule,
                        SourceNatFailureReason::InterfaceIdentityExhausted,
                    ));
                }
                return match alloc.reserve_address_only(flow, rewrite_src, 0, holder) {
                    Ok(_) => SourceNatLookup::Matched(NatDecision {
                        rewrite_src: Some(rewrite_src),
                        rewrite_dst: None,
                        ..NatDecision::default()
                    }),
                    Err(_) => {
                        crate::nat::INTERFACE_SNAT_IDENTITY_EXHAUSTION
                            .fetch_add(1, Ordering::Relaxed);
                        SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                            rule,
                            SourceNatFailureReason::InterfaceIdentityExhausted,
                        ))
                    }
                };
            }
            // #14367 Check B / #15109: pre-check preserved port; if a peer
            // owns it, force PAT via the must-PAT allocator variant and
            // exclude every peer-owned PAT candidate, rather than minting
            // a synthetic dummy flow (whose rollback could unlink a real
            // host aliasing the fabricated key).
            let owners_combined = rule
                .iface_overlap_owners
                .clone()
                .or_else(|| rules.iter().find_map(|r| r.overlap_owners.clone()));
            let peer_owns = |port: u16| {
                // #16034: PAT interface mint vs static — full wire-tuple
                // check per candidate port. A whole-address static owns
                // every port (must_pat, and every PAT candidate excluded
                // ⇒ exhaustion ⇒ refused); a port-mapped static owns
                // only its fixed port (PAT around it, refuse only if
                // the allocator lands exactly there — the post-mint
                // recheck below then refuses).
                interface_static_owns_at(rule, rules, rewrite_src, port) || {
                    let cand = TranslatedTuple {
                        ip: rewrite_src,
                        port,
                    };
                    super::nat64_ports::peer_owns_for_interface(
                        owners_combined.as_deref(),
                        &alloc,
                        flow,
                        cand,
                    ) || rules.iter().any(|r| {
                        super::nat64_ports::peer_owns_for_interface(
                            r.overlap_owners.as_deref(),
                            &alloc,
                            flow,
                            cand,
                        )
                    })
                }
            };
            let must_pat = peer_owns(flow.src_port);
            return match alloc.allocate_interface_identity_excluding(
                flow,
                rewrite_src,
                holder,
                must_pat,
                &peer_owns,
            ) {
                Ok(identity) => {
                    let cand = TranslatedTuple {
                        ip: rewrite_src,
                        port: identity.port,
                    };
                    if peer_owns(identity.port) {
                        alloc.rollback_flow(flow, cand, now_ns, holder);
                        crate::nat::INTERFACE_SNAT_IDENTITY_EXHAUSTION
                            .fetch_add(1, Ordering::Relaxed);
                        SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                            rule,
                            SourceNatFailureReason::InterfaceIdentityExhausted,
                        ))
                    } else {
                        SourceNatLookup::Matched(NatDecision {
                            rewrite_src: Some(rewrite_src),
                            rewrite_dst: None,
                            rewrite_src_port: identity.patted.then_some(identity.port),
                            ..NatDecision::default()
                        })
                    }
                }
                Err(reason) => {
                    match reason {
                        SourceNatFailureReason::InterfaceRegistryCap => {
                            crate::nat::INTERFACE_SNAT_REGISTRY_CAP_EXHAUSTION
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        _ => {
                            crate::nat::INTERFACE_SNAT_IDENTITY_EXHAUSTION
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    SourceNatLookup::Unavailable(SourceNatFailure::for_rule(rule, reason))
                }
            };
        }
        if rule.pool_mode {
            if let Some(reason) = rule.pool_failure {
                return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(rule, reason));
            }
        } else {
            // This rule matched the zone/addresses but is neither
            // interface-mode nor pool-mode — it applies no translation, so
            // clear the tentatively-captured counter and try the next rule.
            *matched_counter = None;
            continue;
        }
        // #1852: pool-mode SNAT translates the L4 port. A non-first
        // fragment carries no L4 header at the post-IP offset (its
        // "ports" are payload), so allocating a mapping here would both
        // leak a pool port per fragment and write the allocated port into
        // payload bytes. Without datapath reassembly the fragment cannot
        // be correctly port-mapped — drop it (the caller records the
        // exception). Interface-mode SNAT (address-only) already returned
        // above, so it and static NAT keep working on fragments.
        if non_first_fragment {
            return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                rule,
                SourceNatFailureReason::NonFirstFragment,
            ));
        }
        // Pool-mode SNAT: pick address by source-IP hash when
        // address-persistent is enabled, otherwise round-robin by family.
        //
        // #3111: only TCP/UDP carry a 16-bit L4 port at offset +0/+2 that
        // pool-mode SNAT may translate via the flow-keyed allocator. A
        // protocol with NO L4 port concept (GRE/ESP/AH/OSPF/ICMP/...) must
        // NOT have a port allocated or written: pick a pool address and
        // leave `rewrite_src_port` unset so the packet rewriter touches
        // ONLY the IP address. Allocating a pseudo-port for these both
        // leaks a pool port per flow AND (via the descriptor fast path)
        // overwrites the first two L4 bytes, corrupting the tunnel header
        // (ESP SPI / GRE flags). The previous gate special-cased only
        // `protocol == 0`, so GRE/ESP/AH/OSPF fell through to
        // `allocate_translation` and were corrupted.
        //
        // #5687: the "L4 tuple unknown" case is the OUT-OF-BAND `tuple_unknown`
        // flag (`protocol == None` at the boundary), NOT the numeric value 0.
        // It is set only by the address-only `match_source_nat` wrapper (never a
        // real packet) and keeps its historical behavior — a round-robin port
        // via `try_next_port` with no flow-keyed mapping — because the packet
        // rewriters gate every L4 write on `has_l4_ports`, so the port it returns
        // can never be written to a frame. A genuine HOPOPT packet arrives as
        // `Some(0)` (`tuple_unknown == false`) and is classified `port_less`
        // below, exactly like GRE/ESP/OSPF: it takes the real address-only path
        // that mints a reverse-identity token, so its reverse tuple matches.
        // #4074 (RFC 5508 §3.1 "ICMP Query Mappings"): an ICMP/ICMPv6 echo or
        // query message carries a 16-bit Query Identifier that the flow parser
        // (`parse_flow_ports`) lifts into `src_port` (with `dst_port == 0`).
        // That identifier is the ICMP demux key — exactly the role a TCP/UDP
        // port plays — so pool-mode SNAT must translate it, or two internal
        // hosts pinging the same target with the same id, both hidden behind
        // one pool address, collide on the reverse tuple (pool_addr, id) and
        // their replies are mis-associated. A non-identifier ICMP control/error
        // message parses flowless (no `SessionFlow`, `icmp_identifier_present`
        // false) and keeps the address-only path — there is no id to translate.
        // `no_translation` (port no-translation) still preserves the id via the
        // `address_only` gate below. The translated id comes from the same pool
        // port/id space as the TCP/UDP PAT allocation (`allocate_translation`).
        //
        // #4088 (RFC 5508 §3.1): classify by the identifier-present signal, NOT
        // by `src_port != 0`. A valid ICMP echo whose Query Identifier is 0
        // must be treated as a real, keyable query (allocate + rewrite +
        // reverse-recover its id like any other), not misread as flowless.
        let icmp_query = matches!(protocol, PROTO_ICMP | PROTO_ICMPV6) && icmp_identifier_present;
        // #5687: gate `port_less` on the OUT-OF-BAND `tuple_unknown` flag, not
        // `protocol != 0`. A real HOPOPT (`Some(0)`, tuple_unknown == false) has
        // no L4 port, so it is port-less like GRE/ESP; the synthetic unknown
        // caller (tuple_unknown == true) is excluded here and handled by the
        // dedicated `tuple_unknown` branches below. `tuple_unknown` is decoded
        // at the top of the function from `protocol.is_none()`.
        let port_less = !tuple_unknown && !crate::ip_proto::has_l4_ports(protocol) && !icmp_query;
        // #3906: `port no-translation` translates the ADDRESS only and PRESERVES
        // the original source port. It takes the same address-only path as a
        // port-less protocol — pick a pool address, leave `rewrite_src_port`
        // unset so the packet rewriter keeps the packet's own source port
        // (checksum.rs `rewrite_src_port.unwrap_or(key.src_port)`). No pool port
        // is allocated. The chosen address is cached per-flow (flow_cache), so
        // the round-robin selection is stable for the flow's lifetime, exactly
        // like the port-less path.
        let address_only = port_less || tuple_unknown || rule.no_translation;
        match src_ip {
            IpAddr::V4(src_v4) if !rule.pool_addresses_v4.is_empty() => {
                // #4559: deterministic CGNAT (mode 1). The subscriber's internal
                // IPv4 fixes both the external pool address and the port block, so
                // no per-flow log is needed to reverse (external IP, port) back to
                // the subscriber. Address-only cases (port-less / no-translation /
                // tuple-unknown) still pick the DETERMINISTIC external address; a
                // REAL address-only flow additionally mints a reverse-identity
                // occupancy token so a colliding second flow fails closed (#5341,
                // mirroring the round-robin/persistent #5269/#5336 fix), while the
                // synthetic tuple-unknown wrapper mints none. The PAT case allocates
                // a port inside the subscriber's fixed block. An out-of-range
                // subscriber fails closed rather than silently round-robining.
                if let Some(det) = rule.deterministic_v4 {
                    if address_only {
                        let Some((ip_idx, _)) = deterministic_indices_v4(&det, src_v4) else {
                            return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                                rule,
                                SourceNatFailureReason::DeterministicSubscriberOutOfRange,
                            ));
                        };
                        if ip_idx >= rule.pool_addresses_v4.len() {
                            return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                                rule,
                                SourceNatFailureReason::AllocatorExhausted,
                            ));
                        }
                        let pool_addr = rule.pool_addresses_v4[ip_idx];
                        if tuple_unknown {
                            // Synthetic address-only wrapper (protocol == 0, never
                            // a framed packet): keep the historical round-robin port
                            // for the non-no-translation case, or preserve (None)
                            // for no-translation. No occupancy token — there is no
                            // real flow / reverse session entry to disambiguate and
                            // the returned port is never written to a frame.
                            // Symmetric with the round-robin/persistent branch
                            // below (#5269).
                            let port = if rule.no_translation {
                                None
                            } else {
                                match rule.pool_allocator.try_next_port_for(ip_idx, &flow) {
                                    Ok(port) => Some(port),
                                    Err(reason) => {
                                        return SourceNatLookup::Unavailable(
                                            SourceNatFailure::for_rule(rule, reason),
                                        );
                                    }
                                }
                            };
                            return SourceNatLookup::Matched(NatDecision {
                                rewrite_src: Some(IpAddr::V4(pool_addr)),
                                rewrite_dst: None,
                                rewrite_src_port: port,
                                rewrite_dst_port: None,
                                ..NatDecision::default()
                            });
                        }
                        // #5341: a REAL address-only flow on a DETERMINISTIC-CGNAT
                        // (mode 1) pool — `port no-translation` on a port-bearing
                        // protocol, or a port-less protocol (GRE/ESP/...). Like the
                        // round-robin/persistent branch (#5269, fixed in #5336),
                        // mint a reverse-identity occupancy token on the chosen
                        // DETERMINISTIC external address so a second flow that would
                        // collide on the SAME public reverse tuple (two subscribers
                        // sharing one deterministic pool address, same preserved
                        // source port, same remote) is DENIED as exhaustion instead
                        // of receiving an unowned duplicate the reverse (1:N) index
                        // cannot disambiguate. The wire packet keeps its own source
                        // port (rewrite_src_port left None — checksum.rs preserves
                        // it; the port-less frame rewriter is gated on
                        // `has_l4_ports`). The token is freed by the SAME teardown
                        // path (`release_source_nat_allocation` -> `release_flow`)
                        // as the round-robin branch — no new release site, no leak.
                        // #8597 K09: pass the CALLING WORKER's holder, not
                        // `Untracked`. `holder`'s own contract (see the
                        // parameter doc) reserves `Untracked` for the test entry
                        // points and the read-only fragment probe; this is a
                        // real-flow mint. Minting with `holders == 0` leaves the
                        // mask naming every SIBLING worker and not the owner
                        // (`replicate_session_upsert` excludes the allocating
                        // worker), so the last sibling replica to idle-reap frees
                        // a reverse identity the owner is still forwarding on —
                        // the #6522 mechanism, on the one path that still had it.
                        // The det-PAT arm below has always passed `holder`.
                        match rule.pool_allocator.reserve_address_only(
                            flow,
                            IpAddr::V4(pool_addr),
                            ip_idx,
                            holder,
                        ) {
                            Ok(translated) => {
                                // #8115 R1: see the round-robin arms.
                                // #8597 K09: same correction as the mint above.
                                // The refusal path rolls the record back, and a
                                // rollback keyed on the wrong holder is how a
                                // partial free happens.
                                if let Some(refused) = reject_peer_owned_address_only_identity(
                                    rule,
                                    flow,
                                    translated,
                                    now_ns,
                                    holder,
                                    Some(iface_allocs),
                                ) {
                                    return refused;
                                }
                                return SourceNatLookup::Matched(NatDecision {
                                    rewrite_src: Some(translated.ip),
                                    rewrite_dst: None,
                                    rewrite_src_port: None,
                                    rewrite_dst_port: None,
                                    ..NatDecision::default()
                                });
                            }
                            Err(reason) => {
                                return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                                    rule, reason,
                                ));
                            }
                        }
                    }
                    let translated = match rule.pool_allocator.allocate_deterministic_v4(
                        flow,
                        &rule.pool_addresses_v4,
                        det,
                        src_v4,
                        holder,
                    ) {
                        Ok(translated) => translated,
                        Err(reason) => {
                            return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                                rule, reason,
                            ));
                        }
                    };
                    // #6979 F6: refuse an identity a peer pool over the same
                    // address already owns. The deterministic parameters
                    // (`host address` base, block size) are NOT part of the
                    // allocator key, so two deterministic pools over one
                    // address can map DIFFERENT subscribers onto the same
                    // external block and neither can see it. And a
                    // deterministic block is fixed per subscriber, so there is
                    // nowhere else for the collider to go — which is exactly
                    // why it must fail closed rather than publish a duplicate.
                    if let Some(failure) = reject_peer_owned_identity(
                        rule,
                        flow,
                        translated,
                        now_ns,
                        holder,
                        Some(iface_allocs),
                    ) {
                        return failure;
                    }
                    return SourceNatLookup::Matched(NatDecision {
                        rewrite_src: Some(translated.ip),
                        rewrite_dst: None,
                        rewrite_src_port: Some(translated.port),
                        rewrite_dst_port: None,
                        ..NatDecision::default()
                    });
                }
                if address_only {
                    // #13684: choose the round-robin address here ONLY for paths
                    // that consume it. `reserve_address_only_persistent` picks
                    // its own fresh-lease address via `address_index`, so an
                    // unconditional call here would advance the counter a
                    // second time for every fresh persistent subscriber and
                    // skew/strip-mine the pool distribution.
                    let addr_idx = if rule.persistent_nat && !tuple_unknown {
                        None
                    } else {
                        Some(rule.pool_allocator.address_index(
                            src_ip,
                            0,
                            rule.pool_addresses_v4.len(),
                            rule.address_persistent,
                        ))
                    };
                    let pool_addr = addr_idx.map(|idx| rule.pool_addresses_v4[idx]);
                    if tuple_unknown {
                        // Synthetic address-only wrapper (protocol == 0, never a
                        // framed packet): keep the historical round-robin port for
                        // the non-no-translation case, or preserve (None) for
                        // no-translation. No occupancy token — there is no real
                        // flow / reverse session entry to disambiguate and the
                        // returned port is never written to a frame.
                        let port = if rule.no_translation {
                            None
                        } else {
                            match rule.pool_allocator.try_next_port_for(
                                addr_idx.expect("synthetic address-only path selects an address"),
                                &flow,
                            ) {
                                Ok(port) => Some(port),
                                Err(reason) => {
                                    return SourceNatLookup::Unavailable(
                                        SourceNatFailure::for_rule(rule, reason),
                                    );
                                }
                            }
                        };
                        return SourceNatLookup::Matched(NatDecision {
                            rewrite_src: Some(IpAddr::V4(
                                pool_addr.expect("synthetic address-only path selects an address"),
                            )),
                            rewrite_dst: None,
                            rewrite_src_port: port,
                            rewrite_dst_port: None,
                            ..NatDecision::default()
                        });
                    }
                    // #5269: a REAL address-only flow (`port no-translation` on a
                    // port-bearing protocol, or a port-less protocol). Mint an
                    // occupancy token for the translated reverse identity so a
                    // second flow that would collide on the same public tuple is
                    // DENIED as exhaustion instead of receiving an unowned
                    // duplicate the reverse (1:N) index cannot disambiguate. The
                    // wire packet still keeps its own source port (rewrite_src_port
                    // left None — checksum.rs preserves it; the port-less frame
                    // rewriter is gated on `has_l4_ports`).
                    //
                    // #6041: when the pool also configures `persistent-nat`, pin a
                    // public ADDRESS across the configured permit scope via an
                    // address-only persistent LEASE (the lease picks/reuses the
                    // address itself; the lease path selects a fresh address
                    // with its own single `address_index` call, while a reused
                    // lease consumes no round-robin choice. The per-flow reverse-identity
                    // token is still minted for the #5269 collision guard.
                    let reserved = if rule.persistent_nat {
                        rule.pool_allocator
                            .reserve_address_only_persistent_with_zones(
                                flow,
                                PoolAddressFamily::V4(&rule.pool_addresses_v4),
                                0,
                                rule.address_persistent,
                                rule.persistent_nat_permit,
                                rule.persistent_permit_epoch,
                                rule.persistent_nat_timeout_ns,
                                now_ns,
                                holder,
                                flow_egress_scope,
                                Some(from_zone),
                            )
                    } else {
                        // #6226: probe the WHOLE pool from the round-robin start
                        // (`addr_idx`) so a colliding reverse identity on the
                        // chosen address rotates to a FREE sibling instead of
                        // falsely exhausting. `addr_idx` already advanced the
                        // round-robin counter above; the loop does not advance it
                        // again. `pool_addr` (= pool_addresses_v4[addr_idx]) is
                        // the loop's first probe — identical to the old single
                        // probe when it is free.
                        rule.pool_allocator.reserve_address_only_roundrobin(
                            flow,
                            PoolAddressFamily::V4(&rule.pool_addresses_v4),
                            0,
                            addr_idx.expect("non-persistent path selects round-robin start"),
                            rule.address_persistent,
                            holder,
                        )
                    };
                    match reserved {
                        Ok(translated) => {
                            // #8115 R1: an address-only mint publishes a wire
                            // identity too, so it owes the same peer-pool check
                            // the PAT arms run.
                            if let Some(refused) = reject_peer_owned_address_only_identity(
                                rule,
                                flow,
                                translated,
                                now_ns,
                                holder,
                                Some(iface_allocs),
                            ) {
                                return refused;
                            }
                            return SourceNatLookup::Matched(NatDecision {
                                rewrite_src: Some(translated.ip),
                                rewrite_dst: None,
                                rewrite_src_port: None,
                                rewrite_dst_port: None,
                                ..NatDecision::default()
                            });
                        }
                        Err(reason) => {
                            return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                                rule, reason,
                            ));
                        }
                    }
                }
                // FOLD (#16350 fold-2): peer-owned candidates are
                // excluded DURING the keyed probe (address resolved per
                // candidate index), so a rejection advances the probe
                // instead of re-minting the same deterministic port and
                // rolling back. Post-mint reject stays as the race net.
                let v4_excluded = |addr_idx: usize, port: u16| {
                    let Some(&ip) = rule.pool_addresses_v4.get(addr_idx) else {
                        return false;
                    };
                    pat_identity_excluded(
                        rule,
                        flow,
                        TranslatedTuple {
                            ip: IpAddr::V4(ip),
                            port,
                        },
                        Some(iface_allocs),
                    )
                };
                let translated = match rule.pool_allocator.allocate(&AllocRequest {
                    flow,
                    family_addresses: PoolAddressFamily::V4(&rule.pool_addresses_v4),
                    family_offset: 0,
                    address_persistent: rule.address_persistent,
                    persistent: rule.persistent_nat.then_some(PersistentParams {
                        permit: rule.persistent_nat_permit,
                        epoch: rule.persistent_permit_epoch,
                        timeout_ns: rule.persistent_nat_timeout_ns,
                    }),
                    now_ns,
                    holder,
                    egress_scope: flow_egress_scope,
                    mint_from_zone: Some(from_zone),
                    pcp_scope: Some(PcpOutboundScope {
                        to_zone,
                        rule_set: &rule.rule_set,
                        rule_name: &rule.name,
                    }),
                    excluded: rule_has_pat_exclusions(rule, iface_allocs)
                        .then_some(&v4_excluded as &dyn Fn(usize, u16) -> bool),
                }) {
                    Ok(translated) => translated,
                    Err(reason) => {
                        // FOLD (#16350 fold-2): probe advanced past a
                        // peer-owned candidate into exhaustion => the
                        // overlap is the terminal reason, not generic
                        // exhaustion (single-port overlap cells).
                        let reason = if reason == SourceNatFailureReason::AllocatorExhausted
                            && rule.pool_allocator.probe_excluded_hit()
                        {
                            SourceNatFailureReason::PoolPeerAddressOverlap
                        } else {
                            reason
                        };
                        return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                            rule, reason,
                        ));
                    }
                };
                // #6979 F6: refuse an identity a peer pool over the same
                // address already owns (race net; normally unreachable
                // because the probe already excluded it).
                if let Some(failure) = reject_peer_owned_identity(
                    rule,
                    flow,
                    translated,
                    now_ns,
                    holder,
                    Some(iface_allocs),
                ) {
                    return failure;
                }
                return SourceNatLookup::Matched(NatDecision {
                    rewrite_src: Some(translated.ip),
                    rewrite_dst: None,
                    rewrite_src_port: Some(translated.port),
                    rewrite_dst_port: None,
                    ..NatDecision::default()
                });
            }
            IpAddr::V6(_) if !rule.pool_addresses_v6.is_empty() => {
                let v6_offset = rule.pool_addresses_v4.len();
                if address_only {
                    // #13684: persistent reservation selects its own fresh lease
                    // address. Avoid advancing this family's round-robin counter
                    // before that selection; preserve the chosen index for the
                    // synthetic and non-persistent paths that consume it.
                    let addr_idx = if rule.persistent_nat && !tuple_unknown {
                        None
                    } else {
                        Some(rule.pool_allocator.address_index(
                            src_ip,
                            v6_offset,
                            rule.pool_addresses_v6.len(),
                            rule.address_persistent,
                        ))
                    };
                    let pool_addr = addr_idx.map(|idx| rule.pool_addresses_v6[idx - v6_offset]);
                    if tuple_unknown {
                        // Synthetic address-only wrapper (protocol == 0): historical
                        // round-robin port (non-no-translation) or preserve (None).
                        // No occupancy token — see the v4 branch above (#5269).
                        let port = if rule.no_translation {
                            None
                        } else {
                            match rule.pool_allocator.try_next_port_for(
                                addr_idx.expect("synthetic address-only path selects an address"),
                                &flow,
                            ) {
                                Ok(port) => Some(port),
                                Err(reason) => {
                                    return SourceNatLookup::Unavailable(
                                        SourceNatFailure::for_rule(rule, reason),
                                    );
                                }
                            }
                        };
                        return SourceNatLookup::Matched(NatDecision {
                            rewrite_src: Some(IpAddr::V6(
                                pool_addr.expect("synthetic address-only path selects an address"),
                            )),
                            rewrite_dst: None,
                            rewrite_src_port: port,
                            rewrite_dst_port: None,
                            ..NatDecision::default()
                        });
                    }
                    // #5269: REAL address-only flow — mint a reverse-identity
                    // occupancy token (deny a colliding second flow as exhaustion),
                    // symmetric with the v4 branch above. #6041: route the
                    // `persistent-nat` combination through the address-only
                    // persistent lease so the public address is pinned across the
                    // permit scope (the lease selects the address itself; its
                    // fresh-lease selection owns the sole `address_index` call).
                    let reserved = if rule.persistent_nat {
                        rule.pool_allocator
                            .reserve_address_only_persistent_with_zones(
                                flow,
                                PoolAddressFamily::V6(&rule.pool_addresses_v6),
                                v6_offset,
                                rule.address_persistent,
                                rule.persistent_nat_permit,
                                rule.persistent_permit_epoch,
                                rule.persistent_nat_timeout_ns,
                                now_ns,
                                holder,
                                flow_egress_scope,
                                Some(from_zone),
                            )
                    } else {
                        // #6226: probe the WHOLE pool from the round-robin start
                        // (`addr_idx`, absolute over the combined v4+v6 index
                        // space) so a colliding reverse identity on the chosen
                        // address rotates to a FREE sibling instead of falsely
                        // exhausting. `addr_idx` already advanced the
                        // round-robin counter above; the loop does not advance it
                        // again.
                        rule.pool_allocator.reserve_address_only_roundrobin(
                            flow,
                            PoolAddressFamily::V6(&rule.pool_addresses_v6),
                            v6_offset,
                            addr_idx.expect("non-persistent path selects round-robin start"),
                            rule.address_persistent,
                            holder,
                        )
                    };
                    match reserved {
                        Ok(translated) => {
                            // #8115 R1: an address-only mint publishes a wire
                            // identity too, so it owes the same peer-pool check
                            // the PAT arms run.
                            if let Some(refused) = reject_peer_owned_address_only_identity_zoned(
                                rule,
                                flow,
                                translated,
                                now_ns,
                                holder,
                                Some(iface_allocs),
                                Some(to_zone),
                            ) {
                                return refused;
                            }
                            return SourceNatLookup::Matched(NatDecision {
                                rewrite_src: Some(translated.ip),
                                rewrite_dst: None,
                                rewrite_src_port: None,
                                rewrite_dst_port: None,
                                ..NatDecision::default()
                            });
                        }
                        Err(reason) => {
                            return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                                rule, reason,
                            ));
                        }
                    }
                }
                // FOLD (#16350 fold-2): see the v4 arm — exclusions
                // resolve the candidate address via the absolute index.
                let v6_excluded = |addr_idx: usize, port: u16| {
                    let Some(rel) = addr_idx.checked_sub(v6_offset) else {
                        return false;
                    };
                    let Some(&ip) = rule.pool_addresses_v6.get(rel) else {
                        return false;
                    };
                    pat_identity_excluded_zoned(
                        rule,
                        flow,
                        TranslatedTuple {
                            ip: IpAddr::V6(ip),
                            port,
                        },
                        Some(iface_allocs),
                        to_zone,
                    )
                };
                let translated = match rule.pool_allocator.allocate(&AllocRequest {
                    flow,
                    family_addresses: PoolAddressFamily::V6(&rule.pool_addresses_v6),
                    family_offset: v6_offset,
                    address_persistent: rule.address_persistent,
                    persistent: rule.persistent_nat.then_some(PersistentParams {
                        permit: rule.persistent_nat_permit,
                        epoch: rule.persistent_permit_epoch,
                        timeout_ns: rule.persistent_nat_timeout_ns,
                    }),
                    now_ns,
                    holder,
                    egress_scope: flow_egress_scope,
                    mint_from_zone: Some(from_zone),
                    pcp_scope: Some(PcpOutboundScope {
                        to_zone,
                        rule_set: &rule.rule_set,
                        rule_name: &rule.name,
                    }),
                    excluded: rule_has_pat_exclusions(rule, iface_allocs)
                        .then_some(&v6_excluded as &dyn Fn(usize, u16) -> bool),
                }) {
                    Ok(translated) => translated,
                    Err(reason) => {
                        let reason = if reason == SourceNatFailureReason::AllocatorExhausted
                            && rule.pool_allocator.probe_excluded_hit()
                        {
                            SourceNatFailureReason::PoolPeerAddressOverlap
                        } else {
                            reason
                        };
                        return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                            rule, reason,
                        ));
                    }
                };
                // #6979 F6: refuse an identity a peer pool over the same
                // address already owns (race net).
                if let Some(failure) = reject_peer_owned_identity_zoned(
                    rule,
                    flow,
                    translated,
                    now_ns,
                    holder,
                    Some(iface_allocs),
                    Some(to_zone),
                ) {
                    return failure;
                }
                return SourceNatLookup::Matched(NatDecision {
                    rewrite_src: Some(translated.ip),
                    rewrite_dst: None,
                    rewrite_src_port: Some(translated.port),
                    rewrite_dst_port: None,
                    ..NatDecision::default()
                });
            }
            _ => {
                return SourceNatLookup::Unavailable(SourceNatFailure::for_rule(
                    rule,
                    SourceNatFailureReason::WrongAddressFamily,
                ));
            }
        }
    }
    SourceNatLookup::NoMatch
}

// ---------------------------------------------------------------------------
// #8447: source-NAT rule-match outcome counters.
//
// The admission pair (`persistent_admitted_total` / `persistent_declined_total`)
// answered that `allocate_translation` is never reached with `persistent_nat`
// set. It could not say WHY, and the reading it leaves open is the one that
// matters: "never reached the allocator" is true whether the packet was
// refused before allocation or never arrived at all. Both arms of the cluster
// comparison lose ICMP under a pool, so arrival is not something that run
// could establish.
//
// FOUR QUANTITIES, and the first is the one that settles it:
//
//   * `consulted` — the match path RAN for a packet. Zero means nothing
//     reached source-NAT at all, and then the defect is not in NAT and this
//     issue's title is wrong. Non-zero is what makes every count below
//     readable.
//   * `matched` / `unavailable` / `no_match` — the three arms of
//     `SourceNatLookup`. A rule matched and produced a decision; a rule
//     matched and could not translate; no rule matched.
//
// Counting only `matched` would repeat the mistake the admission pair was
// built to avoid: a lone match counter reading zero cannot separate "no
// packets arrived" from "packets arrived and matched nothing", which are
// exactly the two answers this question is between.
//
// `consulted` is also an internal consistency check on the other three —
// it must equal their sum, and a divergence means a return path escaped the
// wrapper rather than that the dataplane did something surprising.

#[derive(Debug, Default)]
pub(crate) struct SourceNatMatchCounters {
    consulted: AtomicU64,
    matched: AtomicU64,
    unavailable: AtomicU64,
    no_match: AtomicU64,
}

/// A point-in-time read. Tests assert DELTAS across a call rather than
/// absolute values, because the production counters are process-global and a
/// test that pinned an absolute would fail the moment another test in the same
/// binary touched the match path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SourceNatMatchSnapshot {
    pub(crate) consulted: u64,
    pub(crate) matched: u64,
    pub(crate) unavailable: u64,
    pub(crate) no_match: u64,
}

impl SourceNatMatchCounters {
    pub(crate) fn snapshot(&self) -> SourceNatMatchSnapshot {
        SourceNatMatchSnapshot {
            consulted: self.consulted.load(Ordering::Relaxed),
            matched: self.matched.load(Ordering::Relaxed),
            unavailable: self.unavailable.load(Ordering::Relaxed),
            no_match: self.no_match.load(Ordering::Relaxed),
        }
    }

    /// Record one outcome. `consulted` is bumped for EVERY call, including the
    /// ones that fall to `NoMatch`, so it is a count of packets that reached
    /// the match path rather than of packets NAT did something to.
    pub(crate) fn record(&self, out: &SourceNatLookup) {
        self.consulted.fetch_add(1, Ordering::Relaxed);
        let arm = match out {
            SourceNatLookup::Matched(_) => &self.matched,
            SourceNatLookup::Unavailable(_) => &self.unavailable,
            SourceNatLookup::NoMatch => &self.no_match,
        };
        arm.fetch_add(1, Ordering::Relaxed);
    }
}

/// The process sink every production match consults. One per process, like
/// `io_uring_write::process_retained`, because the match path has no per-pool
/// object to hang a counter on and threading one through 17 parameters would
/// change every call site to instrument none of them better.
pub(crate) fn process_source_nat_match_counters() -> &'static Arc<SourceNatMatchCounters> {
    static COUNTERS: std::sync::LazyLock<Arc<SourceNatMatchCounters>> =
        std::sync::LazyLock::new(|| Arc::new(SourceNatMatchCounters::default()));
    &COUNTERS
}

/// Allocate an outbound source-NAT translation directly from `rule`'s pool
/// allocator (used by `#19581` RFC 4787 automatic hairpinning to rewrite the
/// hairpinned request's source IP:port into the same CGNAT/PBA/EIM pool so
/// replies return through the firewall).
/// Allocate an outbound source-NAT translation from a single known pool rule
/// (used by automatic RFC 4787 hairpinning, #19581), honoring deterministic
/// CGNAT blocks, address-only (`port no-translation`), and cross-pool/interface
/// overlap exclusions (M1).
pub(crate) fn match_source_nat_for_single_rule(
    iface_allocs: &InterfaceNatAllocators,
    rule: &SourceNatRule,
    flow: SourceNatFlowKey,
    now_ns: u64,
    worker_id: u32,
) -> Result<NatDecision, SourceNatFailure> {
    if !rule.pool_mode || rule.pool_failure.is_some() {
        return Err(SourceNatFailure::for_rule(
            rule,
            rule.pool_failure
                .unwrap_or(SourceNatFailureReason::MissingPool),
        ));
    }
    let holder = NatHolder::Worker(worker_id);
    let persistent = rule.persistent_nat.then_some(PersistentParams {
        permit: rule.persistent_nat_permit,
        epoch: rule.persistent_permit_epoch,
        timeout_ns: rule.persistent_nat_timeout_ns,
    });
    let egress_scope = persistent_egress_scope_v2(
        &rule.from_zone,
        &rule.to_zone,
        &rule.from_interface,
        &rule.to_interface,
        &rule.from_routing_instance,
        &rule.to_routing_instance,
        &rule.from_zone,
        &rule.to_zone,
    );
    let mint_from_zone = (!rule.from_zone.is_empty()).then_some(rule.from_zone.as_str());
    let has_ports = matches!(flow.protocol, 6 | 17 | 1 | 58);
    let address_only = rule.no_translation || !has_ports;

    match flow.src_ip {
        IpAddr::V4(src_v4) => {
            if rule.pool_addresses_v4.is_empty() {
                return Err(SourceNatFailure::for_rule(
                    rule,
                    SourceNatFailureReason::WrongAddressFamily,
                ));
            }
            if let Some(det) = rule.deterministic_v4 {
                let Some((ip_idx, _blk_idx)) = deterministic_indices_v4(&det, src_v4) else {
                    return Err(SourceNatFailure::for_rule(
                        rule,
                        SourceNatFailureReason::DeterministicSubscriberOutOfRange,
                    ));
                };
                if ip_idx >= rule.pool_addresses_v4.len() {
                    return Err(SourceNatFailure::for_rule(
                        rule,
                        SourceNatFailureReason::AllocatorExhausted,
                    ));
                }
                let pool_ip = IpAddr::V4(rule.pool_addresses_v4[ip_idx]);
                if address_only {
                    let translated = rule
                        .pool_allocator
                        .reserve_address_only(flow, pool_ip, ip_idx, holder)
                        .map_err(|r| SourceNatFailure::for_rule(rule, r))?;
                    if let Some(SourceNatLookup::Unavailable(f)) =
                        reject_peer_owned_address_only_identity(
                            rule,
                            flow,
                            translated,
                            now_ns,
                            holder,
                            Some(iface_allocs),
                        )
                    {
                        return Err(f);
                    }
                    return Ok(NatDecision {
                        rewrite_src: Some(translated.ip),
                        rewrite_src_port: None,
                        ..NatDecision::default()
                    });
                }
                let translated = rule
                    .pool_allocator
                    .allocate_deterministic_v4(flow, &rule.pool_addresses_v4, det, src_v4, holder)
                    .map_err(|r| SourceNatFailure::for_rule(rule, r))?;
                if let Some(SourceNatLookup::Unavailable(f)) = reject_peer_owned_identity(
                    rule,
                    flow,
                    translated,
                    now_ns,
                    holder,
                    Some(iface_allocs),
                ) {
                    return Err(f);
                }
                return Ok(NatDecision {
                    rewrite_src: Some(translated.ip),
                    rewrite_src_port: Some(translated.port),
                    ..NatDecision::default()
                });
            }
            if address_only {
                let addr_idx = rule.pool_allocator.address_index(
                    flow.src_ip,
                    0,
                    rule.pool_addresses_v4.len(),
                    rule.address_persistent,
                );
                let pool_ip = IpAddr::V4(rule.pool_addresses_v4[addr_idx]);
                let translated = rule
                    .pool_allocator
                    .reserve_address_only(flow, pool_ip, addr_idx, holder)
                    .map_err(|r| SourceNatFailure::for_rule(rule, r))?;
                if let Some(SourceNatLookup::Unavailable(f)) =
                    reject_peer_owned_address_only_identity(
                        rule,
                        flow,
                        translated,
                        now_ns,
                        holder,
                        Some(iface_allocs),
                    )
                {
                    return Err(f);
                }
                return Ok(NatDecision {
                    rewrite_src: Some(translated.ip),
                    rewrite_src_port: None,
                    ..NatDecision::default()
                });
            }
            let v4_excluded = |addr_idx: usize, port: u16| {
                let Some(&ip) = rule.pool_addresses_v4.get(addr_idx) else {
                    return false;
                };
                pat_identity_excluded(
                    rule,
                    flow,
                    TranslatedTuple {
                        ip: IpAddr::V4(ip),
                        port,
                    },
                    Some(iface_allocs),
                )
            };
            let translated = rule
                .pool_allocator
                .allocate(&AllocRequest {
                    flow,
                    family_addresses: PoolAddressFamily::V4(&rule.pool_addresses_v4),
                    family_offset: 0,
                    address_persistent: rule.address_persistent,
                    persistent,
                    now_ns,
                    holder,
                    egress_scope,
                    mint_from_zone,
                    pcp_scope: Some(PcpOutboundScope {
                        to_zone: &rule.to_zone,
                        rule_set: &rule.rule_set,
                        rule_name: &rule.name,
                    }),
                    excluded: rule_has_pat_exclusions(rule, iface_allocs)
                        .then_some(&v4_excluded as &dyn Fn(usize, u16) -> bool),
                })
                .map_err(|reason| {
                    let reason = if reason == SourceNatFailureReason::AllocatorExhausted
                        && rule.pool_allocator.probe_excluded_hit()
                    {
                        SourceNatFailureReason::PoolPeerAddressOverlap
                    } else {
                        reason
                    };
                    SourceNatFailure::for_rule(rule, reason)
                })?;
            if let Some(SourceNatLookup::Unavailable(f)) = reject_peer_owned_identity(
                rule,
                flow,
                translated,
                now_ns,
                holder,
                Some(iface_allocs),
            ) {
                return Err(f);
            }
            Ok(NatDecision {
                rewrite_src: Some(translated.ip),
                rewrite_src_port: Some(translated.port),
                ..NatDecision::default()
            })
        }
        IpAddr::V6(_) => {
            if rule.pool_addresses_v6.is_empty() {
                return Err(SourceNatFailure::for_rule(
                    rule,
                    SourceNatFailureReason::WrongAddressFamily,
                ));
            }
            let v6_offset = rule.pool_addresses_v4.len();
            if address_only {
                let addr_idx = rule.pool_allocator.address_index(
                    flow.src_ip,
                    v6_offset,
                    rule.pool_addresses_v6.len(),
                    rule.address_persistent,
                );
                let pool_ip = IpAddr::V6(rule.pool_addresses_v6[addr_idx - v6_offset]);
                let translated = rule
                    .pool_allocator
                    .reserve_address_only(flow, pool_ip, addr_idx, holder)
                    .map_err(|r| SourceNatFailure::for_rule(rule, r))?;
                if let Some(SourceNatLookup::Unavailable(f)) =
                    reject_peer_owned_address_only_identity(
                        rule,
                        flow,
                        translated,
                        now_ns,
                        holder,
                        Some(iface_allocs),
                    )
                {
                    return Err(f);
                }
                return Ok(NatDecision {
                    rewrite_src: Some(translated.ip),
                    rewrite_src_port: None,
                    ..NatDecision::default()
                });
            }
            let v6_excluded = |addr_idx: usize, port: u16| {
                let Some(&ip) = addr_idx
                    .checked_sub(v6_offset)
                    .and_then(|rel| rule.pool_addresses_v6.get(rel))
                else {
                    return false;
                };
                pat_identity_excluded(
                    rule,
                    flow,
                    TranslatedTuple {
                        ip: IpAddr::V6(ip),
                        port,
                    },
                    Some(iface_allocs),
                )
            };
            let translated = rule
                .pool_allocator
                .allocate(&AllocRequest {
                    flow,
                    family_addresses: PoolAddressFamily::V6(&rule.pool_addresses_v6),
                    family_offset: v6_offset,
                    address_persistent: rule.address_persistent,
                    persistent,
                    now_ns,
                    holder,
                    egress_scope,
                    mint_from_zone,
                    pcp_scope: Some(PcpOutboundScope {
                        to_zone: &rule.to_zone,
                        rule_set: &rule.rule_set,
                        rule_name: &rule.name,
                    }),
                    excluded: rule_has_pat_exclusions(rule, iface_allocs)
                        .then_some(&v6_excluded as &dyn Fn(usize, u16) -> bool),
                })
                .map_err(|reason| {
                    let reason = if reason == SourceNatFailureReason::AllocatorExhausted
                        && rule.pool_allocator.probe_excluded_hit()
                    {
                        SourceNatFailureReason::PoolPeerAddressOverlap
                    } else {
                        reason
                    };
                    SourceNatFailure::for_rule(rule, reason)
                })?;
            if let Some(SourceNatLookup::Unavailable(f)) = reject_peer_owned_identity(
                rule,
                flow,
                translated,
                now_ns,
                holder,
                Some(iface_allocs),
            ) {
                return Err(f);
            }
            Ok(NatDecision {
                rewrite_src: Some(translated.ip),
                rewrite_src_port: Some(translated.port),
                ..NatDecision::default()
            })
        }
    }
}
