// #6386 leaf extraction: the NAT64, same-family NAT, and plain-forward
// fragment-association install & consult helpers (#2562/#5146/#5624/#5689/
// #11412) plus the #6122/#10679 fail-closed flowless NAT discriminator, lifted
// out of poll_descriptor/mod.rs.
// The four association helpers keep their #[inline]; flowless_requires_nat_translation
// keeps its deliberate #[cold] #[inline(never)].

use super::nat_exception::source_nat_would_translate_flowless;
use super::prerouting_scope::{prerouting_ingress_scope, prerouting_ingress_scope_ambiguous};
use super::*;

use crate::nat64::Nat64ReverseInfo;
/// #5798: resolve the INGRESS SECURITY AUTHORITY for a fragment, i.e. the
/// domain whose enforcement a cached association is allowed to speak for.
///
/// This is the SSOT both the install and the consult go through, and it is
/// deliberately derived from the SAME ingress inputs the flowless enforcement
/// arm uses — `prerouting_ingress_scope` resolves the logical unit with
/// `resolve_ingress_logical_ifindex` and lets a fabric/tunnel
/// `zone_override` win over the unit's configured zone, so this mirrors it
/// field for field. If the key were derived from different inputs than
/// enforcement, "same key <=> same enforcement domain" would not hold and the
/// fix would leak at the seam.
///
/// `ingress_vlan_id` is carried even though the LOGICAL ifindex normally
/// already encodes the unit: `resolve_ingress_logical_ifindex` falls back to
/// the PHYSICAL ifindex when a unit is unresolvable, and without the VLAN byte
/// two VLAN siblings on one physical port would collapse onto the same
/// authority in exactly that fallback. Keeping it closes that residual.
#[inline]
pub(in crate::afxdp) fn frag_ingress_authority(
    forwarding: &ForwardingState,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
) -> crate::fragment_assoc::FragAuthority {
    frag_ingress_authority_with_nat_scope(forwarding, meta, ingress_zone_override, None)
}

/// #11337: a validated V2 peer stamp contributes the original logical
/// ingress index so first/non-first fragment association keys retain NAT scope.
#[inline]
pub(in crate::afxdp) fn frag_ingress_authority_with_nat_scope(
    forwarding: &ForwardingState,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
) -> crate::fragment_assoc::FragAuthority {
    let physical = meta.ingress_ifindex as i32;
    let logical = fabric_ingress_scope_ifindex.unwrap_or_else(|| {
        resolve_ingress_logical_ifindex(forwarding, physical, meta.ingress_vlan_id)
            .unwrap_or(physical)
    });
    // Zone precedence mirrors prerouting_ingress_scope: a fabric-encoded
    // override wins, else the LOGICAL unit's configured zone (#5802). An
    // unzoned ingress resolves to 0, which is itself a distinct authority —
    // an unzoned interface must not inherit a zoned interface's permit.
    //
    // The override is VALIDATED against zone_id_to_name before it wins (#7050),
    // the same way both sibling consumers of this value do it —
    // prerouting_ingress_scope resolves id->name and falls through on a miss,
    // filter_log_ingress_zone_id applies this exact `contains_key` filter. Taking
    // it raw made the association key and enforcement disagree: enforcement
    // normalizes an unknown id away and uses the logical unit's configured zone,
    // while this stamped the raw id, so two fragments of ONE datagram carrying
    // two DIFFERENT unknown ids built two different keys — an over-scope whose
    // miss is a fail-closed drop — for a datagram enforcement treats as one
    // domain.
    //
    // Not reachable today: the sole production binding of ingress_zone_override
    // comes from parse_zone_encoded_fabric_ingress_from_frame, which already
    // rejects an id absent from zone_id_to_name, and every later shadow can only
    // narrow Some -> None. This closes the gap at the consumer so the three
    // consumers agree by construction rather than by a property of one producer.
    let zone = ingress_zone_override
        .filter(|id| forwarding.zone_id_to_name.contains_key(id))
        .or_else(|| forwarding.ifindex_to_zone_id.get(&logical).copied())
        .unwrap_or(0);
    crate::fragment_assoc::FragAuthority {
        ingress_ifindex: logical as u32,
        ingress_vlan_id: meta.ingress_vlan_id,
        ingress_zone: zone,
        routing_table: meta.routing_table,
    }
}

/// #14321: the ingress zone stamped onto an `OverlapKey`, resolved from
/// exactly the same inputs as `frag_ingress_authority`'s zone (validated
/// fabric override, else the logical unit's configured zone, else 0) so
/// overlap membership/quota and fragment-association authority agree on
/// what "same zone" means by construction.
#[inline]
pub(in crate::afxdp) fn frag_ingress_zone(
    forwarding: &ForwardingState,
    meta: UserspaceDpMeta,
    ingress_zone_override: Option<u32>,
) -> u32 {
    frag_ingress_authority(forwarding, meta, ingress_zone_override).ingress_zone
}

/// #2562: on a FIRST NAT64 fragment that translated and will forward, install
/// the fragment association keyed by `(family, src, dst, ip_id, protocol,
/// authority)` (#5798 widened the original `(family, src, dst, ip_id)`) so its
/// non-first fragments inherit `decision` (see `nat64::FragAssoc`). Gated
/// on a resolved ForwardCandidate — a decision that will NOT forward (no route,
/// missing neighbor) is never cached, so a non-first fragment then misses and
/// drops fail-closed. Only a first fragment (offset 0, MF=1) installs; a
/// non-first fragment can never populate the table.
///
/// #5146: called ONLY at POST-COMMIT sites — the new-flow commit (after `can_admit`
/// passes AND the forward session install succeeds) AND the #9950 session-hit tail
/// (after revocation/TTL/host-inbound/input-filter, owner-only) — NOT at NAT64
/// source-allocation time. Publishing pre-commit left the association LIVE behind
/// every rollback arm (hop-limit ICMP-TE bounce, admission refusal, install-partial),
/// and the rollback releases only the pool port — so a non-first fragment of a
/// rolled-back first fragment inherited a rolled-back verdict AND a now-reusable
/// translation (cross-flow NAT64 fragment ambiguity under port reuse). Moving the
/// install to the commit points makes the association visible ONLY on the outcome the
/// anchor fragment actually authorized. Self-gated on `decision.nat.nat64` so it is
/// safe to call unconditionally at the shared sites next to
/// `same_family_or_plain_install_forward_fragment_assoc`; their NAT64 vs
/// same-family-or-plain gates are mutually exclusive, so at most one fires.
/// v6-side installs on AF_INET6 and carries `Nat64ReverseInfo` for AF_INET reply
/// associations, which the flowless reverse consult returns to the NAT64 builder.
#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn nat64_install_forward_fragment_assoc(
    forwarding: &ForwardingState,
    l3_packet: &[u8],
    addr_family: i32,
    authority: crate::fragment_assoc::FragAuthority,
    decision: &SessionDecision,
    admitting_session: &crate::session::SessionKey,
    admitting_session_id: u64,
    now_ns: u64,
    nat64_reverse: Option<Nat64ReverseInfo>,
) -> bool {
    // same-family NAT / NPTv6 or plain forwarding is installed by
    // `same_family_or_plain_install_forward_fragment_assoc` (which self-gates
    // the other way), so both can be called at one commit site.
    if !decision.nat.nat64 {
        return false;
    }
    if decision.resolution.disposition != ForwardingDisposition::ForwardCandidate
        || decision.resolution.neighbor_mac.is_none()
    {
        return false;
    }
    if let Some(key) = crate::fragment_assoc::first_fragment_key(l3_packet, addr_family, authority)
    {
        let initial_range =
            crate::fragment_assoc::fragment_range(l3_packet, addr_family, authority);
        // #5624: stamp the association with the generation of the forwarding
        // state that admitted this first fragment. `build_generation` advances
        // on every config reload, so an association installed here is rejected
        // once a later commit changes deny/NAT64 rules.
        return forwarding.nat64.frag_assoc.install_with_session_and_range(
            key,
            *decision,
            (addr_family == libc::AF_INET)
                .then_some(nat64_reverse)
                .flatten(),
            admitting_session.clone(),
            admitting_session_id,
            now_ns,
            forwarding.nat64.build_generation,
            crate::afxdp::forwarding::owner_rg_for_resolution(forwarding, decision.resolution),
            initial_range,
        );
    }
    false
}

/// #2562: consult the fragment association for a NON-first NAT64 fragment.
/// On a hit whose cached decision is a NAT64 translation, return the decision
/// plus the optional reverse-info payload needed by an AF_INET reply tail so
/// the flowless request can rebuild IPv6 L3 headers. A miss returns `None` and
/// the caller falls through to the ordinary flowless drop (fail-closed, #4617).
/// #10132 enables both v6 forward and v4 reply association paths; the v4
/// install remains populated only when the session-hit record site supplied
/// `Nat64ReverseInfo`.
#[inline]
pub(super) fn nat64_consult_forward_fragment_assoc(
    forwarding: &ForwardingState,
    l3_packet: &[u8],
    addr_family: i32,
    authority: crate::fragment_assoc::FragAuthority,
    now_ns: u64,
    session_is_live: impl Fn(&crate::session::SessionKey, u64) -> bool,
    // #6857: the runtime-ownership fence needs to ask whether the association's
    // stamped owner RG is STILL forwarding-active locally.
    ha_state: &std::collections::BTreeMap<i32, crate::afxdp::types::HAGroupRuntime>,
    now_secs: u64,
) -> Option<(SessionDecision, Option<Nat64ReverseInfo>)> {
    let key = crate::fragment_assoc::nonfirst_fragment_key(l3_packet, addr_family, authority)?;
    let range = crate::fragment_assoc::fragment_range(l3_packet, addr_family, authority);
    // #5624: consult under the CURRENT forwarding state's generation. An
    // association installed under a prior generation (before a config commit
    // changed deny/NAT64 rules) is treated as a miss + evicted here, so the
    // non-first fragment falls through to the #4617 fail-closed drop instead of
    // inheriting a stale verdict.
    let (decision, reverse) = forwarding.nat64.frag_assoc.lookup_with_session(
        &key,
        now_ns,
        forwarding.nat64.build_generation,
        session_is_live,
        |rg| {
            ha_state
                .get(&rg)
                .is_some_and(|group| group.is_forwarding_active(now_secs))
        },
    )?;
    // Only a genuine NAT64 decision routes to the NAT64 frame builder.
    if !decision.nat.nat64 {
        return None;
    }
    if let Some(range) = range {
        forwarding.nat64.frag_assoc.record_fragment(&key, range);
    }
    Some((decision, reverse))
}

/// #5689/#11412: on a FIRST fragment of an ordinary same-family NAT / NPTv6
/// flow or a plain no-NAT flow that will forward, install a fragment association
/// keyed by `(family, src, dst, ip_id, protocol, authority)` (#5798 widened the
/// original `(family, src, dst, ip_id)`). Non-first fragments inherit the
/// committed decision, so translated fragments receive their address-only L3
/// rewrite and plain fragments retain their first fragment's forwarding verdict.
/// This REUSES the generic `FragAssoc` cache; NAT64 decisions have their own
/// install helper. The shared cache is stamped with `build_generation`, which
/// advances on EVERY config commit, invalidating stale associations.
/// #9950: fires at BOTH the new-flow commit AND the session-hit tail (forward hits
/// of existing flows + reverse replies, owner-only, post-gate). The hit decision for
/// a reply is already the reverse via `NatDecision::reverse`, keyed by the reply's
/// own tuple + authority — the "forward" in the name means "same-tuple".
///
/// Only a first fragment (offset 0, MF=1) carrying either a same-family
/// address rewrite or an exact-default no-NAT decision installs. Forwarded
/// packets require a resolved neighbor; an admitted LocalDelivery can also
/// install because reinjection to the host is its committed delivery decision.
/// NAT64, metadata-only decisions, and other dispositions are never cached.
/// The LocalDelivery entry is session-bound to the admitted first fragment, so
/// an orphan tail or a tail whose head session is gone still misses and is
/// handled by normal flowless host-inbound enforcement.
#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn same_family_or_plain_install_forward_fragment_assoc(
    forwarding: &ForwardingState,
    l3_packet: &[u8],
    addr_family: i32,
    authority: crate::fragment_assoc::FragAuthority,
    decision: &SessionDecision,
    admitting_session: &crate::session::SessionKey,
    admitting_session_id: u64,
    now_ns: u64,
) -> bool {
    // NAT64 has its own install. For this path accept either the prior
    // same-family address-rewrite decisions or an exactly-default no-NAT
    // decision; port-only and other metadata-only decisions are not safe to
    // inherit on a later L3-only fragment.
    let plain = decision.nat == crate::nat::NatDecision::default();
    let same_family_address_rewrite =
        decision.nat.rewrite_src.is_some() || decision.nat.rewrite_dst.is_some();
    if decision.nat.nat64 || (!plain && !same_family_address_rewrite) {
        return false;
    }
    let forward_candidate = decision.resolution.disposition
        == ForwardingDisposition::ForwardCandidate
        && decision.resolution.neighbor_mac.is_some();
    let local_delivery = decision.resolution.disposition == ForwardingDisposition::LocalDelivery;
    if !forward_candidate && !local_delivery {
        return false;
    }
    // LocalDelivery fragment association is specifically for host-bound
    // service datagrams. It inherits no forwarding rewrite; any translation
    // decision must continue through the established NAT fragment paths.
    if local_delivery && !plain {
        return false;
    }
    if let Some(key) = crate::fragment_assoc::first_fragment_key(l3_packet, addr_family, authority)
    {
        let initial_range =
            crate::fragment_assoc::fragment_range(l3_packet, addr_family, authority);
        return forwarding.nat64.frag_assoc.install_with_session_and_range(
            key,
            *decision,
            None,
            admitting_session.clone(),
            admitting_session_id,
            now_ns,
            forwarding.nat64.build_generation,
            crate::afxdp::forwarding::owner_rg_for_resolution(forwarding, decision.resolution),
            initial_range,
        );
    }
    false
}

/// #19322: resolve the HA owner RG for a Stage-11 IPsec-passthrough local
/// destination VIP. Prefers the destination local VIP's owning interface RG
/// (primary address via `owner_rg_for_local_address`, then secondary/connected
/// local host entries in `connected_v4`/`connected_v6`), falling back to the
/// ingress interface RG only when the destination VIP itself has RG 0. This
/// ensures cross-RG / non-RG-ingress / V1-fabric VIPs are fenced immediately
/// when the destination VIP's RG demotes on HA failover.
#[inline]
pub(super) fn ipsec_passthrough_owner_rg(
    forwarding: &ForwardingState,
    dst_ip: IpAddr,
    ingress_ifindex: i32,
) -> i32 {
    let primary = crate::afxdp::forwarding::owner_rg_for_local_address(forwarding, dst_ip);
    if primary > 0 {
        return primary;
    }
    let connected_rg = match dst_ip {
        IpAddr::V4(v4) => forwarding
            .connected_v4
            .iter()
            .filter(|entry| entry.host == v4)
            .filter_map(|entry| {
                let rg = forwarding
                    .egress
                    .get(&entry.ifindex)
                    .map(|iface| iface.redundancy_group.max(0))
                    .unwrap_or(0);
                (rg > 0).then_some((entry.ifindex, rg))
            })
            .min_by_key(|&(ifindex, _)| ifindex)
            .map(|(_, rg)| rg)
            .unwrap_or(0),
        IpAddr::V6(v6) => forwarding
            .connected_v6
            .iter()
            .filter(|entry| entry.host == v6)
            .filter_map(|entry| {
                let rg = forwarding
                    .egress
                    .get(&entry.ifindex)
                    .map(|iface| iface.redundancy_group.max(0))
                    .unwrap_or(0);
                (rg > 0).then_some((entry.ifindex, rg))
            })
            .min_by_key(|&(ifindex, _)| ifindex)
            .map(|(_, rg)| rg)
            .unwrap_or(0),
    };
    if connected_rg > 0 {
        return connected_rg;
    }
    forwarding
        .egress
        .get(&ingress_ifindex)
        .map(|iface| iface.redundancy_group.max(0))
        .unwrap_or(0)
}

/// #19322: on a Stage-11 IPsec-passthrough FIRST fragment (IKE/500 or
/// NAT-T/4500) that passed all host-inbound, input-filter, lo0-filter,
/// junos-host, and overlap gates and was reinjected to the host, install a
/// sessionless LocalDelivery fragment association so non-first tails of that
/// datagram inherit host delivery instead of hitting `HostInboundDeny` on
/// the flowless path. Only offset-0 MF=1 UDP first fragments with plain
/// `LocalDelivery` decisions may install; generation, owner-RG, authority,
/// per-tuple quota, 2s TTL, and completion eviction remain enforced.
#[inline]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn same_family_or_plain_install_ipsec_passthrough_fragment_assoc(
    forwarding: &ForwardingState,
    l3_packet: &[u8],
    addr_family: i32,
    authority: crate::fragment_assoc::FragAuthority,
    decision: &SessionDecision,
    admitting_session: &crate::session::SessionKey,
    owner_rg: i32,
    now_ns: u64,
) -> bool {
    if decision.nat != crate::nat::NatDecision::default()
        || decision.resolution.disposition != ForwardingDisposition::LocalDelivery
    {
        return false;
    }
    if let Some(key) = crate::fragment_assoc::first_fragment_key(l3_packet, addr_family, authority)
    {
        let initial_range =
            crate::fragment_assoc::fragment_range(l3_packet, addr_family, authority);
        return forwarding
            .nat64
            .frag_assoc
            .install_sessionless_local_passthrough_with_range(
                key,
                *decision,
                admitting_session.clone(),
                now_ns,
                forwarding.nat64.build_generation,
                owner_rg,
                initial_range,
            );
    }
    false
}

/// #5689/#11412/#13926: consult the fragment association for a NON-first
/// same-family NAT / NPTv6 fragment or a plain no-NAT fragment (forward, reply,
/// or admitted host-bound LocalDelivery — #9950 installs replies at the
/// session-hit tail, keyed by their own tuple + authority). Same-family
/// address-rewrite decisions retain their existing behavior; an exact-default
/// no-NAT decision is returned only when its reverse metadata is also `None`.
/// NAT64 and port-only/other decisions are rejected. A LocalDelivery hit
/// inherits the admitted first fragment's host delivery decision; a miss falls
/// through to ordinary flowless host-inbound checks, where a port-only admit
/// cannot accept a tail.
/// FAIL-CLOSED MISS (#6122, closing the #5689 residual). On a consult MISS —
/// fragment reorder (non-first before first), TTL straddle (> the ~2s
/// `FragAssoc` TTL between first and non-first), shard-cap eviction under a
/// first-fragment flood, a config-generation bump between first and non-first, or
/// a first fragment that never forwarded (NoRoute → no install) —
/// the caller does NOT blindly forward the fragment untranslated. Instead the
/// flowless arm runs [`flowless_requires_nat_translation`], a read-only
/// NAT'd-miss vs no-NAT-miss discriminator: if a SNAT / static-NAT / DNAT /
/// NPTv6 rule WOULD translate the fragment's L3 identity, the
/// permitted-but-untranslatable fragment is DROPPED fail-closed (counted as
/// `nat_frag_untranslated_dropped`) rather than leaking the internal source
/// (SNAT / NPTv6) or the pre-NAT destination (DNAT); if NO rule matches, the
/// plain fragment forwards exactly as before, so ordinary un-NAT'd fragmented
/// traffic is never blackholed. This brings the same-family arm into line with
/// the NAT64 sibling (whose no-association non-first fragment already drops
/// fail-closed, #4617). The pre-#6122 behavior forwarded the miss UNTRANSLATED
/// (the deliberate fail-OPEN asymmetry #5689 documented as a tracked follow-up);
/// the discriminator is what finally makes the miss fail-closed without
/// over-dropping.
#[inline]
pub(super) fn same_family_or_plain_consult_forward_fragment_assoc(
    forwarding: &ForwardingState,
    l3_packet: &[u8],
    addr_family: i32,
    authority: crate::fragment_assoc::FragAuthority,
    now_ns: u64,
    session_is_live: impl Fn(&crate::session::SessionKey, u64) -> bool,
    // #6857: the runtime-ownership fence needs to ask whether the association's
    // stamped owner RG is STILL forwarding-active locally.
    ha_state: &std::collections::BTreeMap<i32, crate::afxdp::types::HAGroupRuntime>,
    now_secs: u64,
) -> Option<(SessionDecision, bool)> {
    let key = crate::fragment_assoc::nonfirst_fragment_key(l3_packet, addr_family, authority)?;
    let range = crate::fragment_assoc::fragment_range(l3_packet, addr_family, authority);
    let (decision, _reverse, sessionless_local_passthrough) = forwarding
        .nat64
        .frag_assoc
        .lookup_with_session_and_passthrough(
            &key,
            now_ns,
            forwarding.nat64.build_generation,
            session_is_live,
            |rg| {
                ha_state
                    .get(&rg)
                    .is_some_and(|group| group.is_forwarding_active(now_secs))
            },
        )?;
    // NAT64 is handled by `nat64_consult_forward_fragment_assoc`. Accept the
    // existing same-family address rewrites, or exact-default no-NAT only if
    // no NAT64 reverse metadata was stored. This excludes port-only decisions.
    let plain = decision.nat == crate::nat::NatDecision::default() && _reverse.is_none();
    let local_delivery = decision.resolution.disposition == ForwardingDisposition::LocalDelivery;
    if local_delivery && !plain {
        return None;
    }
    let same_family_address_rewrite = !decision.nat.nat64
        && (decision.nat.rewrite_src.is_some() || decision.nat.rewrite_dst.is_some());
    if !plain && !same_family_address_rewrite {
        return None;
    }
    if let Some(range) = range {
        forwarding.nat64.frag_assoc.record_fragment(&key, range);
    }
    Some((decision, sessionless_local_passthrough))
}

/// #13526: a committed first fragment parked for a missing neighbor must
/// resolution and does not revisit the session-install commit site.
#[inline]
pub(super) fn missing_neighbor_install_fragment_assoc(
    forwarding: &ForwardingState,
    l3_packet: &[u8],
    addr_family: i32,
    authority: crate::fragment_assoc::FragAuthority,
    decision: &SessionDecision,
    admitting_session: &crate::session::SessionKey,
    admitting_session_id: u64,
    now_ns: u64,
) -> bool {
    let plain = decision.nat == crate::nat::NatDecision::default();
    let same_family_address_rewrite =
        decision.nat.rewrite_src.is_some() || decision.nat.rewrite_dst.is_some();
    if decision.nat.nat64
        || (!plain && !same_family_address_rewrite)
        || decision.resolution.disposition != ForwardingDisposition::MissingNeighbor
        || decision.resolution.neighbor_mac.is_some()
    {
        return false;
    }
    let Some(key) = crate::fragment_assoc::first_fragment_key(l3_packet, addr_family, authority)
    else {
        return false;
    };
    forwarding.nat64.frag_assoc.install_with_session_and_range(
        key,
        *decision,
        None,
        admitting_session.clone(),
        admitting_session_id,
        now_ns,
        forwarding.nat64.build_generation,
        crate::afxdp::forwarding::owner_rg_for_resolution(forwarding, decision.resolution),
        crate::fragment_assoc::fragment_range(l3_packet, addr_family, authority),
    )
}

#[inline]
pub(in crate::afxdp) fn same_family_nat_configured(forwarding: &ForwardingState) -> bool {
    !forwarding.source_nat_rules.is_empty()
        || !forwarding.static_nat.is_empty()
        || !forwarding.dnat_table.is_empty()
        || !forwarding.nptv6.is_empty()
}

/// The address-only destination-NAT result safe to apply on a flowless packet.
/// An L4-dependent DNAT candidate is terminal: falling back to route/local
/// resolution on its untranslated VIP could bypass the fail-closed NAT fence.
pub(super) enum FlowlessPreRoutingNat {
    None,
    Translated {
        decision: NatDecision,
        counter: Option<std::sync::Arc<crate::nat::NatRuleCounter>>,
    },
    Untranslatable,
    /// #15534: a poisoned DNAT entry (#14947 `lenient_match_dropped`)
    /// claims this flowless packet — drop it instead of forwarding it
    /// untranslated (or NPTv6/NAT64-translated) past the poison.
    Poisoned {
        counter: Option<std::sync::Arc<crate::nat::NatRuleCounter>>,
    },
}
/// Protocol facts recovered from the packet bytes for the selected flowless
/// destination rewrite. `UserspaceDpMeta::protocol == 255` is only an unknown
/// sentinel; it never proves that an unparsed fragment is checksum-safe.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct FlowlessNatWireInfo {
    family: u8,
    protocol: Option<u8>,
    ah_sighted: bool,
    is_fragmented: bool,
    is_non_first_fragment: bool,
    ipv6_fragment_next_header: Option<u8>,
    vrrp_version: Option<u8>,
    /// #15117: ICMPv6 type (133-137) when hop limit is 255, else None.
    ndp_type_hop255: Option<u8>,
}

#[inline]
pub(super) fn flowless_nat_wire_info(frame: &[u8], meta: UserspaceDpMeta) -> FlowlessNatWireInfo {
    let l3 = crate::afxdp::frame::verified_l3_or_stamp(frame, meta.l3_offset, meta.addr_family);
    let Some(packet) = frame.get(l3..) else {
        return FlowlessNatWireInfo::default();
    };
    match meta.addr_family as i32 {
        libc::AF_INET => {
            let protocol = packet.get(9).copied();
            let is_fragmented = crate::afxdp::frame::ipv4_is_any_fragment(packet);
            let is_non_first_fragment = crate::afxdp::frame::ipv4_is_non_first_fragment(packet);
            let vrrp_version = if protocol == Some(crate::ip_proto::PROTO_VRRP) && !is_fragmented {
                crate::afxdp::frame::packet_rel_l4_offset_and_protocol(packet, meta.addr_family)
                    .and_then(|(offset, _)| packet.get(offset))
                    .map(|first| first >> 4)
            } else {
                None
            };
            FlowlessNatWireInfo {
                family: meta.addr_family,
                protocol,
                ah_sighted: protocol == Some(crate::ip_proto::PROTO_AH),
                is_fragmented,
                is_non_first_fragment,
                ipv6_fragment_next_header: None,
                vrrp_version,
                ndp_type_hop255: None,
            }
        }
        libc::AF_INET6 => {
            let walk = crate::afxdp::frame::walk_ipv6_ext_chain(frame, l3);
            let fragment = walk.first_non_atomic_fragment.or(walk.fragment);
            let ipv6_fragment_next_header =
                fragment.and_then(|fragment| fragment.bytes.map(|bytes| bytes[0]));
            let protocol = if walk.non_first_fragment_offset_seen {
                ipv6_fragment_next_header.filter(|protocol| {
                    !crate::afxdp::frame::ipv6_ext_header_is_traversable(*protocol)
                })
            } else {
                match walk.outcome {
                    crate::afxdp::frame::ExtChainOutcome::L4(_, protocol) => Some(protocol),
                    _ => None,
                }
            };
            // #15117 (#17254): on-link NDP (133-137, hop 255) must not
            // be destination-translated. The admission rule lives in one
            // place — `frame::ndp_hop255_type`, reading this walk and the
            // hop byte — so the flowless and session-miss sites cannot
            // diverge on the shim's 255 unknown-sentinel stamp.
            let ndp_type_hop255 = crate::afxdp::frame::ndp_hop255_type(frame, l3, &walk);
            FlowlessNatWireInfo {
                family: meta.addr_family,
                protocol,
                ah_sighted: walk.ah_present
                    || ipv6_fragment_next_header == Some(crate::ip_proto::PROTO_AH),
                is_fragmented: walk.fragment.is_some(),
                is_non_first_fragment: walk.non_first_fragment_offset_seen,
                ipv6_fragment_next_header,
                vrrp_version: None,
                ndp_type_hop255,
            }
        }
        _ => FlowlessNatWireInfo::default(),
    }
}

/// #15117: true for an on-link NDP message (ICMPv6 133-137, hop 255).
#[inline]
pub(super) fn is_ndp_hop255(wire: FlowlessNatWireInfo) -> bool {
    wire.ndp_type_hop255.is_some()
}

#[inline]
fn flowless_destination_rewrite_supported(
    decision: NatDecision,
    wire: FlowlessNatWireInfo,
) -> bool {
    let Some(protocol) = wire.protocol else {
        return false;
    };
    if decision.rewrite_dst.is_none()
        || decision.rewrite_dst_port.is_some()
        || wire.ah_sighted
        || wire.ndp_type_hop255.is_some()
        || protocol == crate::ip_proto::PROTO_ESP
        || (wire.family == libc::AF_INET6 as u8
            && wire.is_non_first_fragment
            && wire
                .ipv6_fragment_next_header
                .is_some_and(crate::afxdp::frame::ipv6_ext_header_is_traversable))
    {
        return false;
    }
    if decision.nptv6 {
        return wire.family == libc::AF_INET6 as u8;
    }
    match wire.family as i32 {
        libc::AF_INET => match protocol {
            crate::ip_proto::PROTO_TCP
            | crate::ip_proto::PROTO_UDP
            | crate::ip_proto::PROTO_ICMP
            | crate::ip_proto::PROTO_GRE
            | crate::ip_proto::PROTO_IPIP
            | crate::ip_proto::PROTO_IPV6 => true,
            crate::ip_proto::PROTO_VRRP => !wire.is_fragmented && wire.vrrp_version == Some(2),
            _ => false,
        },
        libc::AF_INET6 => matches!(
            protocol,
            crate::ip_proto::PROTO_TCP
                | crate::ip_proto::PROTO_UDP
                | crate::ip_proto::PROTO_ICMPV6
                | crate::ip_proto::PROTO_GRE
                | crate::ip_proto::PROTO_IPIP
                | crate::ip_proto::PROTO_IPV6
        ),
        _ => false,
    }
}

#[inline]
fn flowless_pre_routing_translation(
    decision: NatDecision,
    counter: Option<std::sync::Arc<crate::nat::NatRuleCounter>>,
    wire: FlowlessNatWireInfo,
) -> FlowlessPreRoutingNat {
    if decision.rewrite_dst.is_none() && decision.rewrite_dst_port.is_none() {
        return FlowlessPreRoutingNat::None;
    }
    if !flowless_destination_rewrite_supported(decision, wire) {
        return FlowlessPreRoutingNat::Untranslatable;
    }
    FlowlessPreRoutingNat::Translated { decision, counter }
}

/// Resolve address-only static/DNAT/NPTv6 before a flowless route lookup.
/// This mirrors the flow-backed pre-routing order without recovering missing
/// ports or allocating translation state.
#[inline]
pub(super) fn flowless_pre_routing_destination_nat(
    forwarding: &ForwardingState,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    wire: FlowlessNatWireInfo,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
    packet_icmp: Option<(u8, u8)>,
    ambiguous_fabric_arrival: bool,
) -> FlowlessPreRoutingNat {
    if forwarding.static_nat.is_empty()
        && forwarding.dnat_table.is_empty()
        && forwarding.nptv6.is_empty()
    {
        return FlowlessPreRoutingNat::None;
    }

    // #16045 fold: ambiguous provenance is an explicit fabric-arrival
    // state, never an inference from two absent options. Native
    // flowless callers also pass (None, None), and they must retain
    // their local logical identity and scoped NAT behavior.
    let scope = if ambiguous_fabric_arrival {
        prerouting_ingress_scope_ambiguous(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
        )
    } else {
        prerouting_ingress_scope(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            ingress_zone_override,
            fabric_ingress_scope_ifindex,
        )
    };
    let l4_identity_missing = meta.protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4
        || crate::ip_proto::has_l4_ports(meta.protocol)
        || matches!(
            meta.protocol,
            crate::ip_proto::PROTO_ICMP | crate::ip_proto::PROTO_ICMPV6
        );

    if l4_identity_missing
        && forwarding.static_nat.flowless_l4_dnat_translation_possible(
            meta.protocol,
            l3_flow.src_ip,
            l3_flow.dst_ip,
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
        )
    {
        return FlowlessPreRoutingNat::Untranslatable;
    }
    if forwarding
        .static_nat
        .flowless_non_tcp_udp_port_map_possible(
            wire.protocol,
            l3_flow.src_ip,
            l3_flow.dst_ip,
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
        )
    {
        return FlowlessPreRoutingNat::Untranslatable;
    }
    // #16045: under ambiguous provenance a scope-constrained static
    // claim withholds translation.
    let static_match = if scope.ambiguous_provenance {
        forwarding
            .static_nat
            .match_dnat_ambiguous_provenance_scoped(
                l3_flow.dst_ip,
                0,
                Some(l3_flow.src_ip),
                scope.zone_name,
                scope.ifname,
                scope.routing_instance,
            )
    } else {
        forwarding.static_nat.match_dnat_with_counter_scoped(
            l3_flow.dst_ip,
            0,
            Some(l3_flow.src_ip),
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
        )
    };
    if let Some((decision, counter)) = static_match {
        return flowless_pre_routing_translation(decision, counter, wire);
    }

    if forwarding.dnat_table.may_match_destination(l3_flow.dst_ip) {
        // #15534: a poisoned DNAT claim drops before the L4-possible
        // fences below — those fences return Untranslatable (which the
        // caller may still LocalDeliver), and an address-only poisoned
        // rule has no L4 selector for them to see anyway. The Option
        // lookup also maps Poisoned to None and mis-keys port-scoped
        // poison at ports 0/0, so without this the packet fell through
        // to NPTv6 / untranslated forwarding.
        let (poisoned, counter) = forwarding.dnat_table.flowless_poisoned_claim(
            meta.protocol,
            l3_flow.src_ip,
            l3_flow.dst_ip,
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
            packet_icmp,
        );
        if poisoned {
            return FlowlessPreRoutingNat::Poisoned { counter };
        }
        if l4_identity_missing
            && forwarding.dnat_table.flowless_l4_precedence_possible(
                meta.protocol,
                l3_flow.src_ip,
                l3_flow.dst_ip,
                scope.zone_name,
                scope.ifname,
                scope.routing_instance,
                packet_icmp,
            )
        {
            return FlowlessPreRoutingNat::Untranslatable;
        }
        if forwarding
            .dnat_table
            .flowless_non_tcp_udp_port_map_possible(
                wire.protocol,
                l3_flow.src_ip,
                l3_flow.dst_ip,
                scope.zone_name,
                scope.ifname,
                scope.routing_instance,
            )
        {
            return FlowlessPreRoutingNat::Untranslatable;
        }
        // #16045: tri-state form fails closed on constrained matches.
        let dnat_lookup = if scope.ambiguous_provenance {
            forwarding
                .dnat_table
                .lookup_result_ambiguous_provenance_scoped(
                    meta.protocol,
                    l3_flow.src_ip,
                    l3_flow.dst_ip,
                    0,
                    0,
                    scope.zone_name,
                    scope.ifname,
                    scope.routing_instance,
                    packet_icmp,
                )
        } else {
            forwarding.dnat_table.lookup_result_with_counter_scoped(
                meta.protocol,
                l3_flow.src_ip,
                l3_flow.dst_ip,
                0,
                0,
                scope.zone_name,
                scope.ifname,
                scope.routing_instance,
                packet_icmp,
            )
        };
        match dnat_lookup {
            (crate::nat::DnatLookup::Matched(decision), counter) => {
                return flowless_pre_routing_translation(decision, counter, wire);
            }
            (crate::nat::DnatLookup::Poisoned, counter) => {
                return FlowlessPreRoutingNat::Poisoned { counter };
            }
            (crate::nat::DnatLookup::NoMatch, _) => {}
        }
    }

    if let IpAddr::V6(mut dst_v6) = l3_flow.dst_ip {
        // #16045: ambiguous provenance fails closed on a zone-scoped claim.
        let nptv6_result = if scope.ambiguous_provenance {
            forwarding
                .nptv6
                .translate_inbound_ambiguous_provenance_result(&mut dst_v6, scope.zone_name)
        } else {
            forwarding
                .nptv6
                .translate_inbound_result(&mut dst_v6, scope.zone_name)
        };
        match nptv6_result {
            crate::nptv6::Nptv6Translation::Translated => {
                let result = flowless_pre_routing_translation(
                    NatDecision {
                        rewrite_dst: Some(IpAddr::V6(dst_v6)),
                        nptv6: true,
                        ..NatDecision::default()
                    },
                    None,
                    wire,
                );
                if matches!(&result, FlowlessPreRoutingNat::Translated { .. }) {
                    forwarding.nptv6.record_translation(true);
                }
                return result;
            }
            crate::nptv6::Nptv6Translation::NoMatch => {}
            crate::nptv6::Nptv6Translation::Untranslatable => {
                return FlowlessPreRoutingNat::Untranslatable;
            }
        }
    }

    FlowlessPreRoutingNat::None
}

/// #6122/#10679: fail-closed discriminator for a flowless packet whose
/// ordinary same-family NAT / NPTv6 decision is unavailable. Answers "would this
/// flow have been translated?" using ONLY its L3 identity — source / destination
/// / protocol / ingress + egress zones / interface + routing-instance scope.
/// A flowless non-first fragment that missed the association, or an unfragmented
/// flowless packet such as ESP/GRE/AH, has no flow/session carrying the
/// translation decision. When this returns `true` the caller DROPS rather than
/// forwarding with the default no-NAT decision, which would leak the internal
/// source (SNAT / NPTv6) or the pre-NAT destination (DNAT). A plain (no-NAT)
/// flowless packet matches no rule and keeps forwarding.
///
/// This is READ-ONLY / side-effect-free: source NAT is consulted through
/// `source_nat_would_translate_flowless`, which reports pool-mode matches before
/// allocating a mapping. DNAT / static-DNAT lookups and NPTv6 probes (on scratch
/// address copies) allocate no session, BIB, or pool state.
///
/// A flowless packet has no L4 ports. Address-only NAT is checked by the
/// ordinary read-only probes; L4-scoped rules are separately treated as
/// possible when their known scope/address/protocol attributes allow a match.
/// Protocol 255 is the non-first-fragment unknown sentinel, not a reason to
/// inspect packet bytes.
#[inline(never)]
pub(super) fn flowless_requires_nat_translation(
    forwarding: &ForwardingState,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
    from_zone_id: u32,
    to_zone_id: u32,
    egress_ifindex: i32,
    now_ns: u64,
) -> bool {
    // Fast-out keeps the common NAT-free flowless path byte-identical.
    if !same_family_nat_configured(forwarding) {
        return false;
    }
    if flowless_source_nat_requires_translation(
        forwarding,
        l3_flow,
        meta,
        packet_icmp,
        fabric_ingress_scope_ifindex,
        from_zone_id,
        to_zone_id,
        egress_ifindex,
        now_ns,
    ) {
        return true;
    }

    flowless_destination_nat_requires_translation(
        forwarding,
        l3_flow,
        meta,
        packet_icmp,
        ingress_zone_override,
        fabric_ingress_scope_ifindex,
        to_zone_id,
        egress_ifindex,
    )
}

/// Check only source-based translation, allowing a flowless caller that has
/// already applied safe address-only destination NAT to preserve the SNAT fence.
#[inline(never)]
pub(super) fn flowless_source_nat_requires_translation(
    forwarding: &ForwardingState,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    fabric_ingress_scope_ifindex: Option<i32>,
    from_zone_id: u32,
    to_zone_id: u32,
    egress_ifindex: i32,
    now_ns: u64,
) -> bool {
    let from_zone: &str = forwarding
        .zone_id_to_name
        .get(&from_zone_id)
        .map(|s| s.as_str())
        .unwrap_or("");
    let to_zone: &str = forwarding
        .zone_id_to_name
        .get(&to_zone_id)
        .map(|s| s.as_str())
        .unwrap_or("");

    // --- Source-based translation (internal-source leak: NPTv6 outbound /
    //     interface-SNAT / pool-SNAT / static-SNAT). Matched on the source
    //     address + ingress/egress zones + egress scope, all L3-only. ---
    if let IpAddr::V6(src_v6) = l3_flow.src_ip {
        // An Untranslatable NPTv6 result is NAT-relevant too: a flowless
        // packet must not fall through and forward the address unchanged.
        let mut probe = src_v6;
        match forwarding
            .nptv6
            .translate_outbound_result(&mut probe, to_zone)
        {
            crate::nptv6::Nptv6Translation::NoMatch => {}
            crate::nptv6::Nptv6Translation::Translated
            | crate::nptv6::Nptv6Translation::Untranslatable => return true,
        }
    }
    // Interface / pool / static SNAT — the read-only probe reports a match
    // (including a pool-mode match a flowless packet cannot port-map) without
    // minting any pool mapping or recording a source-NAT allocation failure.
    if source_nat_would_translate_flowless(
        forwarding,
        meta.ingress_ifindex as i32,
        // #9956 F-052: the packet's OWN VLAN, used to resolve logical ingress
        // scope for this per-packet NAT decision.
        meta.ingress_vlan_id,
        fabric_ingress_scope_ifindex,
        from_zone,
        to_zone,
        egress_ifindex,
        l3_flow,
        now_ns,
        packet_icmp,
    ) {
        return true;
    }
    flowless_source_nat_rule_possible(
        forwarding,
        l3_flow,
        meta,
        packet_icmp,
        fabric_ingress_scope_ifindex,
        from_zone_id,
        to_zone_id,
        egress_ifindex,
        false,
    )
}

/// #19246: egress-independent destination-side NAT probes (inbound NPTv6,
/// DNAT exact/prefix/proto-255/poisoned/L4-possible, and static DNAT
/// address-only/L4-possible). Hoisted out of the `NoRoute` egress-ifindex loop
/// so destination tables are probed at most once per packet.
fn flowless_ingress_destination_nat_requires_translation(
    forwarding: &ForwardingState,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
) -> bool {
    let scope = prerouting_ingress_scope(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        ingress_zone_override,
        fabric_ingress_scope_ifindex,
    );
    if let IpAddr::V6(dst_v6) = l3_flow.dst_ip {
        let mut probe = dst_v6;
        match forwarding
            .nptv6
            .translate_inbound_result(&mut probe, scope.zone_name)
        {
            crate::nptv6::Nptv6Translation::NoMatch => {}
            crate::nptv6::Nptv6Translation::Translated
            | crate::nptv6::Nptv6Translation::Untranslatable => return true,
        }
    }
    if forwarding.dnat_table.may_match_destination(l3_flow.dst_ip) {
        // The native-fragment 255 protocol is unknown, not a concrete DNAT
        // protocol. Probe the configured concrete-protocol buckets and the
        // protocol-agnostic fallback without attempting protocol recovery.
        let dnat_match = if meta.protocol == crate::session::SHIM_PROTO_FRAGMENT_NO_L4 {
            forwarding
                .dnat_table
                .has_unknown_protocol_translation_match_scoped(
                    l3_flow.src_ip,
                    l3_flow.dst_ip,
                    0,
                    0,
                    scope.zone_name,
                    scope.ifname,
                    scope.routing_instance,
                    packet_icmp,
                )
        } else {
            forwarding
                .dnat_table
                .lookup_with_counter_scoped(
                    meta.protocol,
                    l3_flow.src_ip,
                    l3_flow.dst_ip,
                    0,
                    0,
                    scope.zone_name,
                    scope.ifname,
                    scope.routing_instance,
                    packet_icmp,
                )
                .is_some()
        };
        if dnat_match {
            return true;
        }
        // #15534: a poisoned DNAT claim is also a required drop — the
        // Option probes above map Poisoned to no-translation.
        if forwarding
            .dnat_table
            .flowless_poisoned_claim(
                meta.protocol,
                l3_flow.src_ip,
                l3_flow.dst_ip,
                scope.zone_name,
                scope.ifname,
                scope.routing_instance,
                packet_icmp,
            )
            .0
        {
            return true;
        }
        if forwarding.dnat_table.flowless_l4_translation_possible(
            meta.protocol,
            l3_flow.src_ip,
            l3_flow.dst_ip,
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
            packet_icmp,
        ) {
            return true;
        }
    }
    if forwarding
        .static_nat
        .match_dnat_with_counter_scoped(
            l3_flow.dst_ip,
            0,
            Some(l3_flow.src_ip),
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
        )
        .is_some()
    {
        return true;
    }
    forwarding.static_nat.flowless_l4_dnat_translation_possible(
        meta.protocol,
        l3_flow.src_ip,
        l3_flow.dst_ip,
        scope.zone_name,
        scope.ifname,
        scope.routing_instance,
    )
}

fn flowless_egress_static_l4_snat_possible(
    forwarding: &ForwardingState,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    fabric_ingress_scope_ifindex: Option<i32>,
    to_zone_id: u32,
    egress_ifindex: i32,
) -> bool {
    if forwarding.static_nat.is_empty() {
        return false;
    }
    let nat_scope = crate::afxdp::forwarding::nat_scope_ctx_for_flow(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        fabric_ingress_scope_ifindex,
        egress_ifindex,
        l3_flow.forward_key.routing_domain,
    );
    forwarding.static_nat.flowless_l4_snat_translation_possible(
        meta.protocol,
        l3_flow.src_ip,
        l3_flow.dst_ip,
        forwarding
            .zone_id_to_name
            .get(&to_zone_id)
            .map_or("", String::as_str),
        nat_scope.egress_ifname,
        nat_scope.egress_routing_instance,
    )
}

/// Probe destination-side address translations, including rules whose missing
/// L4 fields are only a possible match. Shared by the flowless forwarding gate
/// and the neighbor-retry NAT reconstruction so those paths cannot disagree.
fn flowless_destination_nat_requires_translation(
    forwarding: &ForwardingState,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
    to_zone_id: u32,
    egress_ifindex: i32,
) -> bool {
    flowless_ingress_destination_nat_requires_translation(
        forwarding,
        l3_flow,
        meta,
        packet_icmp,
        ingress_zone_override,
        fabric_ingress_scope_ifindex,
    ) || flowless_egress_static_l4_snat_possible(
        forwarding,
        l3_flow,
        meta,
        fabric_ingress_scope_ifindex,
        to_zone_id,
        egress_ifindex,
    )
}
/// #10679: a `NoRoute` disposition has no resolved egress, but a permitted
/// flowless frame can still be reinjected to the kernel FIB. Probe every
/// configured egress, since the kernel may resolve the destination to any of
/// them after reinjection; using egress index 0 would make source-NAT matching
/// return `NoMatch` before the rule is examined.
/// #12905: `nat` is the packet's recorded decision. When it already carries
/// the safe address-only destination rewrite, the reinject builder applies it
/// (`extract_l3_packet_with_nat`), so only the SOURCE side is probed — the
/// same split the ForwardCandidate translated fence applies. A default
/// decision keeps the full both-sides probe.
#[cold]
#[inline(never)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn flowless_no_route_requires_nat_translation(
    forwarding: &ForwardingState,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
    from_zone_id: u32,
    now_ns: u64,
    nat: crate::nat::NatDecision,
) -> bool {
    if !same_family_nat_configured(forwarding) {
        return false;
    }
    // A flowless pre-routing decision is default or a destination rewrite
    // only (port maps and unsupported protocols are fenced earlier), so
    // `rewrite_dst` alone distinguishes the translated population.
    let destination_applied = nat.rewrite_dst.is_some();
    // #19246: destination-side NAT probes (inbound NPTv6, DNAT exact/prefix/
    // proto-255/poisoned/L4-possible, and static DNAT) depend only on ingress
    // identity. Run them once before the egress-ifindex loop instead of
    // repeating them across every key in all five maps.
    if !destination_applied
        && flowless_ingress_destination_nat_requires_translation(
            forwarding,
            l3_flow,
            meta,
            packet_icmp,
            ingress_zone_override,
            fabric_ingress_scope_ifindex,
        )
    {
        return true;
    }
    // Remaining checks (source NAT, static SNAT, outbound NPTv6, and the
    // absent-egress fail-closed fallback) depend only on source-side NAT
    // tables. When only DNAT is configured, no egress loop is needed.
    if forwarding.source_nat_rules.is_empty()
        && forwarding.static_nat.is_empty()
        && forwarding.nptv6.is_empty()
    {
        return false;
    }
    // Without an egress row, the kernel may resolve a reinjected packet to an
    // interface NAT cannot match here. Preserve the fail-closed fallback since
    // a source-side NAT table (SNAT / static NAT / NPTv6) is configured.
    if forwarding.egress.is_empty() {
        return true;
    }
    // #19246: hoist static L4 SNAT eligibility out of the egress-ifindex loop
    // so non-L4 protocols and non-static-SNAT sources never invoke
    // `nat_scope_ctx_for_flow` per egress ifindex.
    let static_l4_snat_candidate = !destination_applied
        && !forwarding.static_nat.is_empty()
        && (meta.protocol == u8::MAX || crate::ip_proto::has_l4_ports(meta.protocol))
        && forwarding.static_nat.has_snat_for_src(l3_flow.src_ip);
    let check_egress = |egress_ifindex: i32| {
        let to_zone_id = forwarding.egress_zone_id(egress_ifindex);
        flowless_source_nat_requires_translation(
            forwarding,
            l3_flow,
            meta,
            packet_icmp,
            fabric_ingress_scope_ifindex,
            from_zone_id,
            to_zone_id,
            egress_ifindex,
            now_ns,
        ) || (static_l4_snat_candidate
            && flowless_egress_static_l4_snat_possible(
                forwarding,
                l3_flow,
                meta,
                fabric_ingress_scope_ifindex,
                to_zone_id,
                egress_ifindex,
            ))
    };
    // #19246: deduplicate across the five ifindex maps with zero heap
    // allocation by skipping keys already covered by an earlier map.
    for &egress_ifindex in forwarding.ifindex_to_config_name.keys() {
        if check_egress(egress_ifindex) {
            return true;
        }
    }
    for &egress_ifindex in forwarding.ifindex_to_routing_instance.keys() {
        if !forwarding
            .ifindex_to_config_name
            .contains_key(&egress_ifindex)
            && check_egress(egress_ifindex)
        {
            return true;
        }
    }
    for &egress_ifindex in forwarding.ifindex_to_zone_id.keys() {
        if !forwarding
            .ifindex_to_config_name
            .contains_key(&egress_ifindex)
            && !forwarding
                .ifindex_to_routing_instance
                .contains_key(&egress_ifindex)
            && check_egress(egress_ifindex)
        {
            return true;
        }
    }
    for &egress_ifindex in forwarding.ifindex_unambiguous_zone_id.keys() {
        if !forwarding
            .ifindex_to_config_name
            .contains_key(&egress_ifindex)
            && !forwarding
                .ifindex_to_routing_instance
                .contains_key(&egress_ifindex)
            && !forwarding.ifindex_to_zone_id.contains_key(&egress_ifindex)
            && check_egress(egress_ifindex)
        {
            return true;
        }
    }
    for &egress_ifindex in forwarding.egress.keys() {
        if !forwarding
            .ifindex_to_config_name
            .contains_key(&egress_ifindex)
            && !forwarding
                .ifindex_to_routing_instance
                .contains_key(&egress_ifindex)
            && !forwarding.ifindex_to_zone_id.contains_key(&egress_ifindex)
            && !forwarding
                .ifindex_unambiguous_zone_id
                .contains_key(&egress_ifindex)
            && check_egress(egress_ifindex)
        {
            return true;
        }
    }
    false
}

/// #11066: a flow-backed NoRoute packet may be reinjected only if every NAT
/// direction that has not already been applied is ruled out. Unlike the
/// flowless fence, the L4 tuple is known, so scoped source-NAT rules are probed
/// against the exact protocol and ports without minting allocator state.
#[cold]
#[inline(never)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn flowbacked_no_route_requires_nat_translation(
    forwarding: &ForwardingState,
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
    from_zone_id: u32,
    nat: crate::nat::NatDecision,
) -> bool {
    let source_nat_dst_ip = nat.rewrite_dst.unwrap_or(flow.dst_ip);
    let source_nat_dst_port = nat.rewrite_dst_port.unwrap_or(flow.forward_key.dst_port);
    let source_untranslated =
        !nat.nat64 && nat.rewrite_src.is_none() && nat.rewrite_src_port.is_none();
    let destination_untranslated =
        !nat.nat64 && nat.rewrite_dst.is_none() && nat.rewrite_dst_port.is_none();
    if (!source_untranslated && !destination_untranslated)
        || !same_family_nat_configured(forwarding)
    {
        return false;
    }

    let mut has_egress_identity = false;
    for &egress_ifindex in forwarding
        .ifindex_to_config_name
        .keys()
        .chain(forwarding.ifindex_to_routing_instance.keys())
        .chain(forwarding.ifindex_to_zone_id.keys())
        .chain(forwarding.ifindex_unambiguous_zone_id.keys())
        .chain(forwarding.egress.keys())
    {
        has_egress_identity = true;
        if flowbacked_requires_nat_translation_on_egress(
            forwarding,
            flow,
            source_nat_dst_ip,
            source_nat_dst_port,
            meta,
            packet_icmp,
            ingress_zone_override,
            fabric_ingress_scope_ifindex,
            from_zone_id,
            egress_ifindex,
            source_untranslated,
            destination_untranslated,
        ) {
            return true;
        }
    }

    if !has_egress_identity || forwarding.egress.is_empty() {
        // As in the flowless gate, an absent egress row cannot prove that the
        // kernel's later route won't select an interface-scoped source rule.
        return flowbacked_requires_nat_translation_on_egress(
            forwarding,
            flow,
            source_nat_dst_ip,
            source_nat_dst_port,
            meta,
            packet_icmp,
            ingress_zone_override,
            fabric_ingress_scope_ifindex,
            from_zone_id,
            0,
            source_untranslated,
            destination_untranslated,
        ) || (source_untranslated
            && (!forwarding.source_nat_rules.is_empty()
                || !forwarding.static_nat.is_empty()
                || !forwarding.nptv6.is_empty()));
    }
    false
}

#[cold]
#[inline(never)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn flowbacked_requires_nat_translation_on_egress(
    forwarding: &ForwardingState,
    flow: &SessionFlow,
    source_nat_dst_ip: IpAddr,
    source_nat_dst_port: u16,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
    from_zone_id: u32,
    egress_ifindex: i32,
    source_untranslated: bool,
    destination_untranslated: bool,
) -> bool {
    let from_zone = forwarding
        .zone_id_to_name
        .get(&from_zone_id)
        .map_or("", String::as_str);
    let to_zone_id = forwarding.egress_zone_id(egress_ifindex);
    let to_zone = forwarding
        .zone_id_to_name
        .get(&to_zone_id)
        .map_or("", String::as_str);
    if source_untranslated {
        if let IpAddr::V6(mut src_v6) = flow.src_ip {
            if !matches!(
                forwarding
                    .nptv6
                    .translate_outbound_result(&mut src_v6, to_zone),
                crate::nptv6::Nptv6Translation::NoMatch
            ) {
                return true;
            }
        }
        let nat_scope = crate::afxdp::forwarding::nat_scope_ctx_for_flow(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            fabric_ingress_scope_ifindex,
            egress_ifindex,
            flow.forward_key.routing_domain,
        );
        if forwarding
            .static_nat
            .match_snat_with_counter_scoped(
                flow.src_ip,
                flow.forward_key.src_port,
                Some(flow.forward_key.protocol),
                Some(source_nat_dst_ip),
                to_zone,
                nat_scope.egress_ifname,
                nat_scope.egress_routing_instance,
            )
            .is_some()
            || crate::nat::source_nat_tuple_translation_possible(
                &forwarding.source_nat_rules,
                &nat_scope,
                from_zone,
                to_zone,
                flow.src_ip,
                source_nat_dst_ip,
                meta.protocol,
                flow.forward_key.src_port,
                source_nat_dst_port,
            )
        {
            return true;
        }
    }

    if destination_untranslated {
        let ingress = prerouting_ingress_scope(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
            ingress_zone_override,
            fabric_ingress_scope_ifindex,
        );
        if let IpAddr::V6(mut dst_v6) = flow.dst_ip {
            if !matches!(
                forwarding
                    .nptv6
                    .translate_inbound_result(&mut dst_v6, ingress.zone_name),
                crate::nptv6::Nptv6Translation::NoMatch
            ) {
                return true;
            }
        }
        if forwarding
            .static_nat
            .match_dnat_with_counter_scoped(
                flow.dst_ip,
                flow.forward_key.dst_port,
                Some(flow.src_ip),
                ingress.zone_name,
                ingress.ifname,
                ingress.routing_instance,
            )
            .is_some()
            || forwarding
                .dnat_table
                .lookup_with_counter_scoped(
                    meta.protocol,
                    flow.src_ip,
                    flow.dst_ip,
                    flow.forward_key.src_port,
                    flow.forward_key.dst_port,
                    ingress.zone_name,
                    ingress.ifname,
                    ingress.routing_instance,
                    packet_icmp,
                )
                .is_some()
        {
            return true;
        }
    }
    false
}

/// #10679: Identify same-family NAT rules that could match using only the
/// known L3/scope fields. Protocol 255 is the unknown sentinel, so rule matches
/// are treated as possible and no packet-header protocol recovery is needed.
#[cold]
#[inline(never)]
pub(super) fn flowless_nat_rule_possible(
    forwarding: &ForwardingState,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
    from_zone_id: u32,
    to_zone_id: u32,
    egress_ifindex: i32,
    require_l4_selector: bool,
) -> bool {
    flowless_source_nat_rule_possible(
        forwarding,
        l3_flow,
        meta,
        packet_icmp,
        fabric_ingress_scope_ifindex,
        from_zone_id,
        to_zone_id,
        egress_ifindex,
        require_l4_selector,
    ) || flowless_destination_nat_rule_possible(
        forwarding,
        l3_flow,
        meta,
        packet_icmp,
        ingress_zone_override,
        fabric_ingress_scope_ifindex,
        to_zone_id,
        egress_ifindex,
    )
}

fn flowless_source_nat_rule_possible(
    forwarding: &ForwardingState,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    fabric_ingress_scope_ifindex: Option<i32>,
    from_zone_id: u32,
    to_zone_id: u32,
    egress_ifindex: i32,
    require_l4_selector: bool,
) -> bool {
    let from_zone = forwarding
        .zone_id_to_name
        .get(&from_zone_id)
        .map_or("", String::as_str);
    let to_zone = forwarding
        .zone_id_to_name
        .get(&to_zone_id)
        .map_or("", String::as_str);
    let nat_scope = crate::afxdp::forwarding::nat_scope_ctx_for_flow(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        fabric_ingress_scope_ifindex,
        egress_ifindex,
        l3_flow.forward_key.routing_domain,
    );
    if require_l4_selector {
        forwarding.source_nat_rules.iter().any(|rule| {
            rule.matches_scoped_l4_non_first_fragment(
                &nat_scope,
                from_zone,
                to_zone,
                l3_flow.src_ip,
                l3_flow.dst_ip,
                meta.protocol,
                packet_icmp,
            )
        })
    } else {
        crate::nat::flowless_source_nat_rule_possible(
            &forwarding.source_nat_rules,
            &nat_scope,
            from_zone,
            to_zone,
            l3_flow.src_ip,
            l3_flow.dst_ip,
            meta.protocol,
            packet_icmp,
            false,
        )
    }
}

fn flowless_destination_nat_rule_possible(
    forwarding: &ForwardingState,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    ingress_zone_override: Option<u32>,
    fabric_ingress_scope_ifindex: Option<i32>,
    to_zone_id: u32,
    egress_ifindex: i32,
) -> bool {
    let ingress = prerouting_ingress_scope(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        ingress_zone_override,
        fabric_ingress_scope_ifindex,
    );
    if forwarding.dnat_table.flowless_l4_translation_possible(
        meta.protocol,
        l3_flow.src_ip,
        l3_flow.dst_ip,
        ingress.zone_name,
        ingress.ifname,
        ingress.routing_instance,
        packet_icmp,
    ) {
        return true;
    }
    let nat_scope = crate::afxdp::forwarding::nat_scope_ctx_for_flow(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        fabric_ingress_scope_ifindex,
        egress_ifindex,
        l3_flow.forward_key.routing_domain,
    );
    forwarding.static_nat.flowless_l4_translation_possible(
        meta.protocol,
        l3_flow.src_ip,
        l3_flow.dst_ip,
        ingress.zone_name,
        ingress.ifname,
        ingress.routing_instance,
        forwarding
            .zone_id_to_name
            .get(&to_zone_id)
            .map_or("", String::as_str),
        nat_scope.egress_ifname,
        nat_scope.egress_routing_instance,
    )
}

/// Result of retry-time NAT evaluation for a parked flowless non-first
/// fragment. `Unchanged` is reserved for non-candidates and raw IPsec
/// passthrough; candidates must either receive a concrete source rewrite or
/// fail closed.
pub(in crate::afxdp) enum RetryFlowlessFragmentNat {
    Unchanged,
    Translate {
        decision: crate::nat::NatDecision,
        counter: Option<std::sync::Arc<crate::nat::NatRuleCounter>>,
    },
    Drop,
    /// #19146: `source_nat_decision_for_flow` returned `Err(failure)`. The
    /// caller still fails closed (drops and recycles the fragment) and records
    /// the failure through the same `record_source_nat_failure` chokepoint
    /// (`nat_alloc_fail`, `exception_packets`, and recent-exception ring).
    SourceNatFailure(crate::nat::SourceNatFailure),
}

/// Re-evaluate a parked flowless fragment using the wire protocol recovered
/// from its IP/extension headers. The admission gate deliberately cannot use a
/// blanket rule as proof (raw IPsec tails must park), but after resolution a
/// known UDP tail can receive an address-only SNAT rewrite. Any matching
/// destination-side or otherwise unbuildable translation fails closed.
#[cold]
#[inline(never)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(in crate::afxdp) fn retry_flowless_fragment_nat(
    forwarding: &ForwardingState,
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_icmp: Option<(u8, u8)>,
    fabric_ingress_zone: Option<u32>,
    from_zone_id: u32,
    to_zone_id: u32,
    egress_ifindex: i32,
    now_ns: u64,
    worker_id: u32,
) -> RetryFlowlessFragmentNat {
    if matches!(
        flow.forward_key.protocol,
        crate::ip_proto::PROTO_ESP | crate::ip_proto::PROTO_AH
    ) {
        return RetryFlowlessFragmentNat::Unchanged;
    }
    if !same_family_nat_configured(forwarding) {
        return RetryFlowlessFragmentNat::Unchanged;
    }
    // The stored fabric stamp is raw stage-9 identity, not the owner-RG-gated
    // policy override used at admission. Without HA runtime state in the retry
    // sweep, do not guess a NAT scope: refuse a potentially translated tail.
    if fabric_ingress_zone.is_some() {
        return RetryFlowlessFragmentNat::Drop;
    }
    if !flowless_requires_nat_translation(
        forwarding,
        flow,
        meta,
        packet_icmp,
        None,
        None,
        from_zone_id,
        to_zone_id,
        egress_ifindex,
        now_ns,
    ) {
        return RetryFlowlessFragmentNat::Unchanged;
    }
    if flowless_destination_nat_requires_translation(
        forwarding,
        flow,
        meta,
        packet_icmp,
        None,
        None,
        to_zone_id,
        egress_ifindex,
    ) {
        return RetryFlowlessFragmentNat::Drop;
    }
    // L4-selected source rules can be a possible match with missing fragment
    // ports, but their concrete match cannot be proven from this tail.
    if flowless_source_nat_rule_possible(
        forwarding,
        flow,
        meta,
        packet_icmp,
        None,
        from_zone_id,
        to_zone_id,
        egress_ifindex,
        true,
    ) {
        return RetryFlowlessFragmentNat::Drop;
    }

    let to_zone = forwarding
        .zone_id_to_name
        .get(&to_zone_id)
        .map_or("", String::as_str);
    if let IpAddr::V6(mut src_v6) = flow.src_ip {
        match forwarding
            .nptv6
            .translate_outbound_result(&mut src_v6, to_zone)
        {
            crate::nptv6::Nptv6Translation::Translated => {
                forwarding.nptv6.record_translation(false);
                return RetryFlowlessFragmentNat::Translate {
                    decision: crate::nat::NatDecision {
                        rewrite_src: Some(IpAddr::V6(src_v6)),
                        nptv6: true,
                        ..crate::nat::NatDecision::default()
                    },
                    counter: None,
                };
            }
            crate::nptv6::Nptv6Translation::Untranslatable => {
                forwarding.nptv6.record_untranslatable_drop();
                return RetryFlowlessFragmentNat::Drop;
            }
            crate::nptv6::Nptv6Translation::NoMatch => {}
        }
    }

    let from_zone = forwarding
        .zone_id_to_name
        .get(&from_zone_id)
        .map_or("", String::as_str);
    let mut counter = None;
    let mut matched_static = None;
    match super::nat_exception::source_nat_decision_for_flow(
        forwarding,
        meta.ingress_ifindex as i32,
        meta.ingress_vlan_id,
        None,
        from_zone,
        to_zone,
        egress_ifindex,
        flow,
        now_ns,
        true,
        packet_icmp,
        worker_id,
        &mut counter,
        &mut matched_static,
    ) {
        Ok(decision) if decision.rewrite_src.is_some() => {
            RetryFlowlessFragmentNat::Translate { decision, counter }
        }
        Err(failure) => RetryFlowlessFragmentNat::SourceNatFailure(failure),
        Ok(_) => RetryFlowlessFragmentNat::Drop,
    }
}

/// #10130/#10674: session-gated reverse discriminator for a same-family reply
/// tail that missed its fragment association. Unlike a rules-only reverse arm,
/// this asks the worker's live session table whether a forward NAT session has
/// the same reverse L3 addresses. Real-protocol probes require an exact protocol
/// match; a native shim 255 sentinel is treated as an unknown-protocol wildcard.
/// Plain outbound traffic from a translated target therefore has no matching
/// session and remains forwardable.
#[inline]
pub(in crate::afxdp) fn session_gated_reverse_fragment_requires_nat_translation(
    forwarding: &crate::afxdp::ForwardingState,
    sessions: &crate::session::SessionTable,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    l3_flow: &SessionFlow,
    meta: UserspaceDpMeta,
    now_ns: u64,
) -> bool {
    let reply_key = crate::session::l3_reverse_probe(
        l3_flow.src_ip,
        l3_flow.dst_ip,
        meta.protocol,
        meta.addr_family,
    );
    if sessions.reverse_nat_fragment_requires_translation(
        &reply_key,
        l3_flow.forward_key.routing_domain,
        now_ns,
        |egress_ifindex| {
            crate::afxdp::forwarding::egress_routing_domain(forwarding, egress_ifindex)
        },
    ) {
        return true;
    }
    // #18792: split-RSS non-first reply fragments landing on a worker that has
    // not lazily materialized the peer-synced NAT session fall back to the
    // node-shared sharded L3 reverse-NAT count index so they fail closed instead
    // of leaking untranslated.
    shared_owner_rg_indexes
        .l3_reverse_counts
        .contains_reply(&reply_key)
}

#[cfg(test)]
#[path = "flowless_icmp_nat_tests_11509.rs"]
mod flowless_icmp_nat_tests_11509;

#[cfg(test)]
#[path = "flowless_ndp_nat_tests_15117.rs"]
mod flowless_ndp_nat_tests_15117;

#[cfg(test)]
#[path = "flowless_poison_dnat_tests_15534.rs"]
mod flowless_poison_dnat_tests_15534;

#[cfg(test)]
#[path = "flowless_no_route_dnat_scan_tests_19246.rs"]
mod flowless_no_route_dnat_scan_tests_19246;
