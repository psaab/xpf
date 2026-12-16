//! #8356: re-derive ZONE POLICY on the established-session hit path.
//!
//! # The residual this closes
//!
//! #7323 closed on option B — accept that a peer-synced imported session
//! carries the PEER's zone-policy verdict and the receiver never re-asks its
//! own. Input FILTERS are already re-derived on this path (#7212), so the
//! residual was precisely: *a flow the receiver's newer zone policy would deny,
//! whose input filters permit it, surviving as an imported session until it
//! ends.* This module closes it receiver-locally — no wire field, no
//! negotiation, no `ProtocolVersion` bump, so it also protects against an OLD
//! sender during a rolling upgrade.
//!
//! Scope is EVERY session, not only peer-synced imports. #5858/#7212 already
//! tears down a live, locally-admitted session when a commit narrows an input
//! FILTER; not doing the same when a commit narrows ZONE POLICY is the
//! asymmetry, not a safe default.
//!
//! # Host-bound sessions (#9563)
//!
//! A `LocalDelivery` session is declined. Every local-delivery resolution sets
//! `egress_ifindex` to the LOCAL interface, so a zone-pair re-derivation would ask
//! `from -> the local interface's own zone`. Host-inbound admission never
//! consulted that pair, and the re-derivation revoked the session on its owner's
//! first ACK. Host-bound authority is the host-inbound gate plus `to-zone
//! junos-host` policy, and the established-hit path re-evaluates both on every
//! host-bound packet.
//!
//! # TUN-originated sessions (#10038)
//!
//! A FORWARD whose marker says the firewall itself originated it
//! (`tun_origin_forward`: synced-family origin, no ingress identity, tunnel
//! endpoint set, no admitting policy counter) is declined — on BOTH the
//! forward arm and the #9604 reverse-companion arm. Junos runs no security
//! policy on firewall-self-originated traffic (#6224), so there is no
//! admitting pair to re-derive; judging the tunnel zone pair and revoking on
//! the default deny is the #9563 error shape (a pair admission never
//! consulted). Such sessions live by idle timeout, never by policy
//! revocation — the documented tightening asymmetry (host-bound forward
//! sessions still die on tighten; TUN-origin solicited flows survive).
//! The marker ALSO gates the host-inbound/junos-host exemption on the
//! LocalDelivery HIT arm (`tun_origin_reverse_exempt` below): the two share
//! one predicate so #9604 and the HIT gate can never disagree about what
//! "TUN-originated" means.
//!
//! # Fabric-redirected sessions (#7770, with #9604)
//!
//! A `FabricRedirect` entry is judged on its RECORDED egress zone. Its stored
//! egress names the fabric transport, not the flow's egress, so a live
//! to-zone resolution asks `from -> fabric` — a pair admission never
//! evaluated — and revokes the session on its first post-install hit in
//! either direction. The punt seed is adjudicated on the pre-redirect egress
//! zone and records it, so the recorded zone is the pair the permit came
//! from.
//!
//! # ICMP scope (#8618)
//!
//! #8356 shipped declining ICMP outright, leaving #7323's residual open for
//! that protocol alone. #8618 narrows the decline to the configs where it is
//! actually earned: `packet_icmp` is read in exactly ONE place in policy
//! evaluation — the `icmp_constraints` arm of `CompiledApplications::matches`
//! (#3020, `junos-icmp-ping`) — and the gate arms when an active PERMIT rule carries a
//! type-constrained term.
//!
//! #9386: what the type-blind `None` guarantees within this frame-independent
//! derivation is that it can never MANUFACTURE a false DENY, NOT that the
//! verdict equals a fully-informed one. The `icmp_constraints` arm is
//! action-BLIND, so a type-constrained DENY is skipped here and the walk may
//! fall through to a later, more permissive rule. This derivation therefore
//! cannot use that DENY to revoke the session.
//!
//! That does not leave packet forwarding blind: #11064 adds an owner/foreign
//! session-hit check that evaluates constrained rules with the current packet's
//! type/code and drops a denied packet without confusing its type with the
//! typeless session identity. See `PolicyState::icmp_verdict_may_depend_on_type`
//! for why this separate, frame-independent gate remains permit-only.
//!
//! Where such a permit DOES exist the decline stands, and it must: a type-blind
//! evaluation would fail to match the type-specific permit, manufacture a DENY,
//! and revoke a flow the policy allows. That is strictly worse than the
//! residual. The gating predicate
//! (`PolicyState::icmp_verdict_may_depend_on_type`) is whole-snapshot and so
//! deliberately conservative — one `junos-icmp-ping` permit anywhere declines ICMP
//! box-wide, i.e. exactly #8356 — because a per-zone-pair answer would mean
//! reproducing the five-tier applicability selection at a second site, and a
//! tier missed there fails in the direction that revokes live flows.
//!
//! # THREE things here deliberately do NOT mirror #7212
//!
//! **1. The reverse pair is never independently adjudicated for revocation — but reverse HITS are (#9604).**
//! The filter stamp is per-direction on purpose. The reverse companion's own
//! pair must not be. The reverse companion is built with SWAPPED zones
//! (`afxdp/shared_ops.rs`: `ingress_zone: forward.metadata.egress_zone`,
//! `egress_zone: forward.metadata.ingress_zone`; `poll_descriptor/mod.rs` does
//! the same with `to_zone_id`/`from_zone_id`). This is a STATEFUL firewall — a
//! reply is permitted because the session exists, not because a policy admits
//! (to_zone -> from_zone). Re-deriving on the reverse entry would evaluate the
//! reversed pair, find no rule on any ordinary one-way policy set, hit the
//! default deny, and revoke. Per-direction, that revokes EVERY established
//! session in the box on the first packet after ANY commit. It would also pass
//! a test whose fixture uses a symmetric or allow-all policy, which is why the
//! cell for it uses an asymmetric one.
//!
//! What #9604 adds instead: a stale reverse hit resolves its FORWARD companion
//! (`reverse_session_key` with the reverse entry's own nat — the same hop the
//! teardown uses) and re-asks zone policy for the FORWARD tuple, protocol and
//! zones. The reverse entry contributes nothing to the verdict but its
//! staleness and its nat. A lone reverse (no forward companion) and a
//! companion slot holding another reverse both decline — deriving authority
//! from swapped zones is exactly the trap above. The sibling half of the
//! constraint: the foreign path (`session_hit_authority.rs`,
//! `foreign_hit_verdict`) evaluates a foreign reverse packet AS A PACKET for
//! forward/drop only and can never revoke from it — so no path in the tree
//! tears down a session on the verdict of a reverse pair judged as itself.
//!
//! **2. GENERATION-ONLY stamp.** `FilterRevalidationStamp` is keyed
//! `(generation, logical ingress ifindex)` because an input filter is a
//! per-INTERFACE object. A zone-policy verdict is keyed on the (from, to) zone
//! PAIR, which is a property of the FLOW rather than of any one interface, so
//! the stamp does not vary with the arrival interface. (#9384: the from-zone is
//! now RESOLVED from the arrival interface, which is a different statement —
//! the KEY is still the generation alone, deliberately, because a flow has one
//! zone pair and re-deriving it per arrival interface would let a multi-homed
//! arrival re-ask once per interface.) See
//! `SessionEntry::policy_revalidated_gen`.
//!
//! **3. Side-effect freedom is a property of the CALL, enforced by a test — it
//! is NOT structural (#9385).** This item used to say the opposite, and the
//! reasoning was half right in a way that mattered: `evaluate_policy_result_*`
//! does take `&PolicyState` and does RETURN a counter handle
//! (`policy_counter_idx`) for the caller to bump, and this module never bumps
//! what it is handed. But the EVALUATION counts internally:
//! `apply_frag_deny_override_and_count` calls
//! `matched_rule.hit_counter.add_if` on every match that
//! survives the fragment override.
//! The default path uses `state.default_counter.add_if`; `&PolicyState`
//! cannot prevent either: both counters are ATOMICS behind shared
//! references, so an immutable borrow is not the guarantee the claim
//! rested on. Passing `packet_len = 0` does not help: the zero-length gate in
//! `HitCounter::add` covers BYTES only and the packet increment is
//! unconditional. So every re-derivation recorded a PHANTOM hit on a
//! matched rule or the implicit default — up to one packet per live
//! session per config generation, just as an operator checks for narrowing.
//!
//! The filter needed `NonRoutingCountPolicy::Never` for precisely this reason
//! and this module now needs the same thing: it calls
//! `evaluate_policy_result_without_counting_at` (`PolicyHitCount::Never`), and the
//! freedom is bound by a counter-DELTA assertion with a positive control, not by
//! a type signature. A stated structural guarantee that is not structural is
//! worse than no claim, because it invites the next side effect into this path.
//!
//! # The revoke predicate is PERMIT-or-not, and `reject` tears down SILENTLY (#9381)
//!
//! `PolicyAction` is THREE-valued: `Permit` / `Deny` / `Reject` (`policy.rs`).
//! Admission requires `Permit` and treats `Reject` as terminal non-forwarding,
//! so this arm must too — it tests for `Permit` POSITIVELY rather than for
//! `Deny` negatively. Spelled `!matches!(.., Deny)` (as it was until #9381) the
//! third action silently joined the permit arm and was re-STAMPED, so a commit
//! narrowing `permit` -> `reject` enforced the new verdict on new flows while
//! every established session admitted by that rule kept forwarding until idle
//! timeout — and a later packet of the same generation never re-asked. The
//! positive spelling also fails CLOSED for any fourth action added later.
//!
//! **A revoked-by-reject session is torn down SILENTLY: no ICMP unreachable, no
//! TCP RST, no log, no counter — identical to the `Deny` teardown.** That is a
//! decision, not an omission, for two reasons. First, this derivation is
//! side-effect-free by contract (see item 3 below): minting a reject reply needs
//! the frame, the TX pipeline and the deny-event emitter, which is the whole
//! class of side effect the contract excludes. Second, it is not a loss of
//! operator-visible behaviour: the teardown also evicts both directions'
//! flow-cache slots, so the NEXT packet of that 5-tuple is a session MISS and
//! takes the full admission path, which evaluates `Reject` and emits the
//! reject reply + RT_FLOW deny record from the site that owns them
//! (`reject_reply.rs`). The reject semantics arrive one packet later, from one
//! place, rather than being duplicated here.
//!
//! # The evaluated DESTINATION is the POST-translation one (#9382)
//!
//! Admission evaluates zone policy on the POST-translation destination tuple
//! (#2345/#2358) and this derivation must ask the SAME question, or a session
//! with an inbound destination translation is judged by two different standards.
//! The forward entry is keyed on the WIRE tuple, so reading the destination off
//! `flow` gives the VIP — the address admission REFUSES to match a rule against.
//! Until #9382 that made a permit naming the real server contribute nothing:
//! the derivation matched no rule, fell to the default policy, and revoked a
//! session whose policy had not changed at all. The destination now comes from
//! the entry's `decision.nat` (`rewrite_dst` / `rewrite_dst_port`), which is the
//! same quantity admission folds into `policy_dst_ip` / `policy_dst_port` for
//! DNAT, static-DNAT, NPTv6 and NAT64 alike. The SOURCE stays pre-translation
//! in both places: Junos evaluates after destination NAT and before source NAT.
//!
//! # FIB-stale routing and policy re-judgment
//!
//! #9384: BOTH zones are now read through the LIVE ledger — `to_id` from the
//! egress interface resolved at install/import time, `from_id` from the
//! interface THIS packet arrived on (fabric ingress excepted, see below). So a
//! commit that moves an interface between zones is caught on either side. Until
//! #9384 the from-zone came from the session ENTRY, so the sentence below was
//! true of the EGRESS half only and the claim above it was not qualified:
//! moving an interface OUT of a permitted zone did not tear down its live
//! sessions.
//!
//! #11373: a FIB-stale established hit performs a fresh routing lookup and
//! persists the new resolution. #12074: if that lookup changes the policy
//! egress zone, only that entry's policy stamp is made stale so the ordinary
//! hit path re-derives its (from-zone, to-zone) verdict. A reply-only hit also
//! checks the forward companion's FIB generation: even a Fresh reverse stamp
//! and `LiveEgress` provenance cannot judge the old forward route. It resolves
//! and judges the current forward pair; on permit it persists that route while
//! leaving forward policy stamping unchanged. When a FIB-stale `LiveEgress`
//! companion currently resolves to a non-forwarding disposition, the reply path
//! judges the STORED forward pair instead without persisting the route or
//! stamping either row: Deny/Reject revokes; Permit keeps. Decline and
//! type-dependent ICMP retain only when the reverse row's #10507 fence does
//! not require revocation. The NoLocalEntry arm also preserves the parent's
//! stored-pair verdict for non-Live companions; the Stale arm retains its
//! #10507 non-Live fence. #18637 extends the same stored-pair rule symmetrically
//! to a FIB-stale forward hit observing a proven demotion-window FIB/HA
//! ownership skew (`is_demotion_window_fib_skew_non_forwarding`: stored real
//! locally-forwarding egress whose RG is still forwarding-active in `ha_state`
//! while the live FIB snapshot marks that exact RG `connected_rg_peer_owned`,
//! and the raw FIB lookup yields `ClusterTerminalHAInactive` or `NoRoute` —
//! never an operator `DiscardRoute`, `RejectRoute`, or real forwarding move):
//! the hit does not overwrite the stored resolution, drops the packet on its
//! non-forwarding disposition, and judges the STORED forward pair against live
//! SNAT and live zone policy without stamping either generation. Any SNAT
//! withdrawal, interface readdress, policy deny/reject, or real route/zone move
//! still revokes immediately. A same-zone route move retains its policy verdict,
//! session and NAT. Dormant sessions are not walked eagerly; route refresh and
//! any required policy re-judgment happen on hit.
//!
//! #11075's generation-advance alarm reports live sessions awaiting lazy
//! re-resolution at that observation. A route may remain FIB-stale while a
//! reverse hit judges its stored forward pair, but the metric is not a residual
//! of sessions bypassing zone policy. Every worker watches its validation's
//! fib_generation each tick: on advance with live sessions, it bumps
//! ROUTE_CHANGE_UNREJUDGED_SESSIONS_TOTAL and rate-limits one journal line
//! reporting the count. The trigger is bounded (fires once per generation step
//! per worker) and performs no routing evaluation itself, so #2620 holds.

use super::*;
use crate::nat::NatDecision;
use crate::session::{
    PolicyGateAnswer, PolicyGateCurrent, PolicyRevalidationKind, PolicyRevalidationTarget,
    SessionDecision, SessionKey, SessionMetadata, SessionOrigin, SessionTable,
    SourceNatRevalidationTarget,
};
use std::sync::Arc;

/// A zone-policy re-derivation that came back NON-PERMIT (`Deny` or `Reject`,
/// #9381). Carries the CANONICAL key — the primary-index key, which on the NAT
/// reverse-translated alias path is NOT the wire tuple that found it — AND the
/// judged entry's own triple, so the teardown acts on the session that was
/// actually judged, with the decision, metadata and origin it was judged with.
/// On the forward path these are the hit entry's; on the reverse path (#9604)
/// they are the FORWARD companion's. Key and nat must belong to the SAME
/// direction entry: `delete_terminal_filtered_session` and
/// `collect_revoked_flow_cache_keys` both derive the companion from the
/// carried nat, and a mismatched pairing misses it (see §5.3 of the #9604 plan).
///
/// #10582: `canonical_key` is `None` for a SESSIONLESS revocation — a forward
/// judgment derived with no local entry (the keep_transient peer-synced hit,
/// or a stale primary handle). The caller drops the packet without session
/// teardown or flow-cache eviction: there is no entry, and the teardown would
/// emit a close delta and release NAT state for a flow this node never owned.
/// Mirrors #8114's `revoked_key: None`.
/// #11075: cumulative count of established sessions present when workers
/// observe a FIB-generation advance, before each stale entry is lazily
/// re-resolved on its next hit. #11373 performs that route lookup, and #12074
/// re-judges the forward zone pair when required; this metric counts deferred
/// route work, not sessions bypassing zone policy.
/// Bumped once per worker per generation step with its live session count.
pub(crate) static ROUTE_CHANGE_UNREJUDGED_SESSIONS_TOTAL: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// #11075: minimum interval between route-change alarm lines from one worker.
pub(crate) const ROUTE_CHANGE_ALARM_INTERVAL_NS: u64 = 60_000_000_000;

/// #11075: pure edge predicate for the route-change alarm. Fires when the
/// worker's validation advanced to a new FIB generation while sessions are
/// live, at most once per interval. Unit-testable; the worker tick wires it.
pub(crate) fn should_alarm_route_change(
    last_fib_generation: u32,
    live_fib_generation: u32,
    live_sessions: usize,
    last_alarm_ns: u64,
    now_ns: u64,
) -> bool {
    live_fib_generation != last_fib_generation
        && live_sessions > 0
        && (last_alarm_ns == 0
            || now_ns.saturating_sub(last_alarm_ns) >= ROUTE_CHANGE_ALARM_INTERVAL_NS)
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PolicyRevocationReason {
    ZonePolicy,
    StaleSourceNat,
}

pub(super) struct PolicyRevocation {
    pub(super) canonical_key: Option<SessionKey>,
    pub(super) decision: SessionDecision,
    pub(super) metadata: SessionMetadata,
    pub(super) origin: SessionOrigin,
    pub(super) reason: PolicyRevocationReason,
    /// #19313: true when `InvalidAllocationConflict` triggered this revocation,
    /// so teardown uses conflict-safe shared/BPF/sibling cleanup to protect a
    /// live colliding flow sharing the reverse tuple or a newer incarnation,
    /// while still running mode-checked allocator release so carried-over
    /// cross-domain-conflicting allocations never leak.
    pub(super) allocation_conflict: bool,
}

/// #9604: where the cold judgment reads the FROM-zone from. A
/// locally-authored ingress identity is resolved live through the ledger,
/// exactly as the forward hit path resolves the packet's arrival; a recorded
/// zone (peer-authored or fabric identities, #6928) is used as-is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FromZoneSource {
    /// Live-resolve through the ledger from this ingress identity.
    LiveIfindex { ifindex: i32, vlan: u16 },
    /// Use the judged entry's recorded ingress zone.
    RecordedZone(u32),
    /// #17027: an already-resolved zone id (the foreign packet's live
    /// arrival zone), used as-is by the shared hit-policy builder.
    Resolved(u32),
}

/// #9604: what the cold judgment evaluates — always a FORWARD pair, no matter
/// which direction's packet triggered it. Every evaluated field (tuple, ports,
/// protocol, zones) is sourced from the forward entry; the reverse pair is
/// never adjudicated as its own pair (GATE 1's reason, structural).
pub(super) struct PolicyJudgmentInput {
    /// Its NAT (post-translation dst, #9382) and egress.
    pub(super) decision: SessionDecision,
    /// Its recorded zones (the `RecordedZone` fallback) and fabric flag.
    pub(super) metadata: SessionMetadata,
    /// The JUDGED protocol — the forward key's, never the triggering packet's
    /// (under NAT64 the reply's family differs from the judgment's).
    pub(super) protocol: u8,
    /// Original forward source selectors plus forward-wire destination tuple.
    /// Policy runs after destination NAT and BEFORE source NAT (Junos order,
    /// #9382), so the source is the pre-SNAT original — #12867: never the
    /// translated tuple a forward-wire alias packet carries on the wire.
    pub(super) src_ip: IpAddr,
    pub(super) dst_ip: IpAddr,
    /// Original forward source port; forward-wire destination port.
    pub(super) src_port: u16,
    pub(super) dst_port: u16,
    pub(super) from_source: FromZoneSource,
    pub(super) now_ns: u64,
    /// #20035: optional `(app_id, finalized, observed_host)` from
    /// `SessionTable` / `ShardedSharedSessions` so dynamic-application rules
    /// re-judge established sessions against their known L7 identity and host.
    pub(super) dpi_state: Option<(u16, bool, crate::dpi::InlineHostBuf)>,
}

/// #12867: does this forward arrival carry the decision's own TRANSLATED
/// source tuple? A source-NAT forward-wire alias (the HA/fabric retransmission
/// of a translated flow) arrives with the public translated source on the
/// wire, and zone policy must judge the pre-SNAT original instead. The test
/// mirrors the resolver's own translation check
/// (`shared_ops::shared_source_nat_original_key`): the translated address with
/// either the translated port or no port rewrite. A port-only translation
/// (translated address == original address, translated port != wire port)
/// therefore reads as NOT translated for an original-direction packet, whose
/// wire tuple already IS the original.
#[inline]
fn arrival_carries_translated_source(nat: NatDecision, flow: &SessionFlow) -> bool {
    nat.rewrite_src == Some(flow.forward_key.src_ip)
        && nat
            .rewrite_src_port
            .is_none_or(|port| port == flow.forward_key.src_port)
}

/// Check that a stored destination translation still matches the active
/// pre-routing NAT rule for this flow. DNAT is independent of route identity:
/// a route/config generation change must not keep a withdrawn port-forward
/// alive.
///
/// #14315: no protocol or translation family bypasses this check.
/// - `nat64` stays exempt: NAT64 is prefix-driven (Pref64), not rule-table
///   driven, so there is no withdrawn DNAT/static/persistent rule to consult.
/// - `nptv6` is re-derived from the live `forwarding.nptv6` state (see
///   `nptv6_destination_still_valid` / `nptv6_source_still_valid`).
/// - Non-TCP/UDP protocols (ICMP, GRE, ESP, …) are checked against the same
///   static/DNAT tables: both lookups are address-scoped for port-less
///   protocols (static whole-address entries; DNAT PROTO_ANY / wildcard-port
///   tiers) and never attach a port rewrite to them.
/// - A Persistent-NAT inbound binding (minted by an outbound SNAT flow, with
///   no static/DNAT entry) validates against the live pool allocator via
///   `persistent_inbound_lookup`. Revalidation is read-only there: it never
///   allocates and — like the `*_with_counter_scoped` lookups, which only
///   clone the matched rule's `Arc<NatRuleCounter>` handle that this path
///   discards — never increments a rule hit counter.
/// #15934: DNAT geometry verdict. `ignore_icmp_selector` splits the
/// verdict into its selector-dependent and selector-independent parts:
/// when true, the DNAT lookup falls back to the selector-optional
/// matching mode (the DNAT tier-walk
/// `tier_walk_reproduces_ignoring_icmp_selector_scoped`): tiers
/// decide in normal precedence order with ICMP type/code ignored,
/// and the deciding tier validates only if it reproduces the
/// stored geometry.
/// Rule existence, scope, source, ports, and geometry are all still
/// judged; only the type/code sub-check is non-revoking. It is set only for a reverse ICMP hit with no stored
/// forward selector (DNAT-only provenance gap): such a hit must not
/// be revoked for the selector, but withdrawal, replacement
/// geometry, NPTv6, and NAT64 grounds all still apply.
fn destination_nat_translation_still_valid(
    forwarding: &ForwardingState,
    decision: &SessionDecision,
    metadata: &SessionMetadata,
    forward_key: &SessionKey,
    now_ns: u64,
    packet_icmp: Option<(u8, u8)>,
    ignore_icmp_selector: bool,
) -> bool {
    let nat = decision.nat;
    let Some(translated_dst) = nat.rewrite_dst else {
        return true;
    };
    if nat.nat64 {
        return true;
    }
    if nat.nptv6 {
        return nptv6_destination_still_valid(forwarding, metadata, forward_key, translated_dst);
    }

    // #15176: the recorded NAT scope (or, for a legacy row, the resolved
    // logical unit) — never the empty scope a fabric/identity-less row
    // would rebuild from (0, 0).
    let scope_ifindex = metadata.nat_scope_ifindex;
    let ingress_ifindex = metadata.ingress_ifindex as i32;
    let zone_override =
        (metadata.fabric_ingress || ingress_ifindex == 0).then_some(metadata.ingress_zone);
    let scope = super::prerouting_ingress_scope(
        forwarding,
        ingress_ifindex,
        metadata.ingress_vlan_id,
        zone_override,
        scope_ifindex,
    );
    // #15791: same precedence as session-miss admission
    // (static -> persistent -> dnat, poll_descriptor/mod.rs): persistent
    // is evaluated BEFORE the DNAT table, and the DNAT lookup receives
    // the packet's real ICMP selector instead of the hardcoded None
    // that revoked ICMP-application DNAT sessions on revalidation.
    let expected = forwarding
        .static_nat
        .match_dnat_with_counter_scoped(
            forward_key.dst_ip,
            forward_key.dst_port,
            Some(forward_key.src_ip),
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
        )
        .map(|(decision, _)| decision)
        .or_else(|| {
            // #15133: revalidation knows both of the session's zone ids.
            // The packet pair for the rule fold is (internal zone,
            // arrival zone). This packet arrived on the metadata's
            // ingress side (== scope.zone_name); the internal side of the
            // original outbound flow is the metadata's egress zone for an
            // inbound (reverse) session. An unresolvable id yields "",
            // which the fold tolerates (authored zones win).
            let internal_zone = forwarding
                .zone_id_to_name
                .get(&metadata.egress_zone)
                .map(|s| s.as_str())
                .unwrap_or("");
            persistent_nat_destination(
                forwarding,
                forward_key,
                now_ns,
                scope.zone_name,
                scope.ifname,
                scope.routing_instance,
                internal_zone,
            )
        })
        .or_else(|| {
            forwarding
                .dnat_table
                .lookup_with_counter_scoped(
                    forward_key.protocol,
                    forward_key.src_ip,
                    forward_key.dst_ip,
                    forward_key.src_port,
                    forward_key.dst_port,
                    scope.zone_name,
                    scope.ifname,
                    scope.routing_instance,
                    packet_icmp,
                )
                .map(|(decision, _)| decision)
        });
    // #15934: with the selector waived, validity is ONE tier-walk
    // verdict in normal precedence order (static -> persistent ->
    // DNAT), each tier deciding with selector-relaxed matching:
    // the first tier that decides at all (any relaxed match,
    // including an off/Exempt) owns the verdict — it validates only
    // if its winning/co-winning outcome reproduces the stored
    // geometry. A higher-tier mismatch or off therefore revokes
    // even when a lower tier would reproduce (no resurrection), and
    // a higher Translate wins over an off below.
    if ignore_icmp_selector {
        // Tiers 1-2 reuse the normal computations: `expected` is the
        // static/persistent/DNAT composed winner, but tier OWNERSHIP
        // must be probed explicitly because `expected` collapses
        // them. Static decides first.
        let static_hit = forwarding.static_nat.match_dnat_with_counter_scoped(
            forward_key.dst_ip,
            forward_key.dst_port,
            Some(forward_key.src_ip),
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
        );
        if let Some((current, _)) = static_hit {
            return current.rewrite_dst == Some(translated_dst)
                && current.rewrite_dst_port == nat.rewrite_dst_port;
        }
        let internal_zone = forwarding
            .zone_id_to_name
            .get(&metadata.egress_zone)
            .map(|s| s.as_str())
            .unwrap_or("");
        if let Some(current) = persistent_nat_destination(
            forwarding,
            forward_key,
            now_ns,
            scope.zone_name,
            scope.ifname,
            scope.routing_instance,
            internal_zone,
        ) {
            return current.rewrite_dst == Some(translated_dst)
                && current.rewrite_dst_port == nat.rewrite_dst_port;
        }
        // DNAT tier: single selector-relaxed tier-walk. Some(true)
        // validates; Some(false)/None revoke (off at the deciding
        // tier, geometry mismatch, or no rule at all).
        return forwarding
            .dnat_table
            .tier_walk_reproduces_ignoring_icmp_selector_scoped(
                forward_key.protocol,
                forward_key.src_ip,
                forward_key.dst_ip,
                forward_key.src_port,
                forward_key.dst_port,
                scope.zone_name,
                scope.ifname,
                scope.routing_instance,
                translated_dst,
                nat.rewrite_dst_port,
            )
            .unwrap_or(false);
    }
    expected.is_some_and(|current| {
        current.rewrite_dst == Some(translated_dst)
            && current.rewrite_dst_port == nat.rewrite_dst_port
    })
}

/// #14315: an inbound Persistent-NAT binding has no static/DNAT entry: it was
/// minted by an outbound persistent pool allocation and lives only in a
/// source-NAT rule's allocator. Re-derive it read-only, mirroring the
/// admission loop in `poll_descriptor/mod.rs` (same pool-membership pre-filter,
/// same first-match / conflict-denied semantics). `Miss`/`Denied` and
/// conflicting candidates yield `None` (fail closed); a permitted binding
/// yields the same `NatDecision` shape admission installed.
///
/// #14802/#14322/#15133: thread the same normalized rule scope admission
/// passes — the admitting rule's own scope fields plus the packet's
/// resolved arrival identity (`scope.zone_name` / `ifname` /
/// `routing_instance`, resolved above exactly as admission resolves it).
/// Passing `rule.from_zone` alone would collapse an interface-,
/// routing-instance- or global-scoped rule-set (empty `from_zone`) to
/// UNSCOPED — any grant bucket admits — and re-open the cross-egress
/// grant merge #14322 closed and #15133 extends to non-zone rule-sets.
fn persistent_nat_destination(
    forwarding: &ForwardingState,
    forward_key: &SessionKey,
    now_ns: u64,
    ingress_zone: &str,
    ingress_ifname: &str,
    ingress_routing_instance: &str,
    internal_zone: &str,
) -> Option<NatDecision> {
    let mut persistent_dnat = None;
    for rule in &forwarding.source_nat_rules {
        if !rule.pool_mode || (!rule.persistent_nat && !rule.pool_allocator.has_pcp_pins()) {
            continue;
        }
        let pool_contains_target = match forward_key.dst_ip {
            IpAddr::V4(ip) => rule.pool_index_v4.contains_key(&ip),
            IpAddr::V6(ip) => rule.pool_index_v6.contains_key(&ip),
        };
        if !pool_contains_target {
            continue;
        }
        let arrival_scope = crate::nat::NatScopeCtx {
            ingress_ifname,
            ingress_routing_instance,
            ..crate::nat::NatScopeCtx::default()
        };
        // Packet pair = (internal zone of the original flow, arrival
        // zone). The caller resolves the internal zone from the session
        // metadata; fall back to the rule's authored from_zone when it
        // is unknown ("").
        let packet_from_zone: &str = if !internal_zone.is_empty() {
            internal_zone
        } else if rule.from_zone.is_empty() {
            ingress_zone
        } else {
            &rule.from_zone
        };
        match rule.pool_allocator.persistent_inbound_lookup_for_rule(
            forward_key.protocol,
            forward_key.dst_ip,
            forward_key.dst_port,
            forward_key.src_ip,
            forward_key.src_port,
            now_ns,
            rule,
            ingress_zone,
            packet_from_zone,
            ingress_zone,
            &arrival_scope,
        ) {
            crate::nat::PersistentInbound::Miss => {}
            crate::nat::PersistentInbound::Denied => return None,
            crate::nat::PersistentInbound::Permitted {
                internal_ip,
                internal_port,
                address_only,
                lease_key: _,
            } => {
                let candidate = NatDecision {
                    rewrite_dst: Some(internal_ip),
                    rewrite_dst_port: (!address_only).then_some(internal_port),
                    ..NatDecision::default()
                };
                if persistent_dnat.is_some_and(|previous| previous != candidate) {
                    return None;
                }
                persistent_dnat = Some(candidate);
            }
        }
    }
    persistent_dnat
}

/// #14315: recompute the NPTv6 inbound (external -> internal) destination
/// translation from live state. The stored session carries only the
/// translated result, so validity is: translating the wire destination under
/// the ingress zone reproduces exactly that result. `NoMatch` (rule withdrawn
/// or re-scoped) and `Untranslatable` both fail closed.
fn nptv6_destination_still_valid(
    forwarding: &ForwardingState,
    metadata: &SessionMetadata,
    forward_key: &SessionKey,
    translated_dst: IpAddr,
) -> bool {
    let IpAddr::V6(wire_dst) = forward_key.dst_ip else {
        return false;
    };
    let ingress_ifindex = metadata.ingress_ifindex as i32;
    let zone_override =
        (metadata.fabric_ingress || ingress_ifindex == 0).then_some(metadata.ingress_zone);
    let scope = super::prerouting_ingress_scope(
        forwarding,
        ingress_ifindex,
        metadata.ingress_vlan_id,
        zone_override,
        metadata.nat_scope_ifindex,
    );
    let mut candidate = wire_dst;
    forwarding
        .nptv6
        .translate_inbound_result(&mut candidate, scope.zone_name)
        .is_translated()
        && IpAddr::V6(candidate) == translated_dst
}

/// #14315: recompute the NPTv6 outbound (internal -> external) source
/// translation from live state under the egress zone. Mirrors
/// `nptv6_destination_still_valid` for the source side.
fn nptv6_source_still_valid(
    forwarding: &ForwardingState,
    metadata: &SessionMetadata,
    decision: &SessionDecision,
    forward_key: &SessionKey,
    translated_src: IpAddr,
) -> bool {
    let IpAddr::V6(internal_src) = forward_key.src_ip else {
        return false;
    };
    let egress_ifindex = decision.resolution.egress_ifindex;
    let to_zone = if metadata.fabric_ingress || metadata.ingress_ifindex == 0 {
        forwarding
            .zone_id_to_name
            .get(&metadata.egress_zone)
            .map(|name| name.as_str())
    } else {
        forwarding
            .egress
            .get(&egress_ifindex)
            .and_then(|egress| forwarding.zone_id_to_name.get(&egress.zone_id))
            .map(|name| name.as_str())
    };
    let Some(to_zone) = to_zone else {
        return false;
    };
    let mut candidate = internal_src;
    forwarding
        .nptv6
        .translate_outbound_result(&mut candidate, to_zone)
        .is_translated()
        && IpAddr::V6(candidate) == translated_src
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SourceNatInvalidReason {
    InvalidNoLiveDynamicRules,
    InvalidDynamicTranslationRebound,
    /// #19313: geometry matched a live rule/prefix, but its live allocator or
    /// an overlapping domain refused ownership (another live flow owns the
    /// translated tuple, a newer incumbent exists for this flow, or the port
    /// is quarantined). Must always revoke; never declined.
    InvalidAllocationConflict,
}

/// Check whether a stored forward source translation remains expressible by
/// the same live NAT branch for its original tuple AND verify/re-reserve its
/// ownership in the live generation's allocator (#19313).
/// Static and dynamic SNAT can produce identical tuples, so equality of the
/// translated address alone is not enough to carry authorization across a
/// config generation.
#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn source_nat_translation_still_valid(
    forwarding: &ForwardingState,
    decision: &SessionDecision,
    metadata: &SessionMetadata,
    forward_key: &SessionKey,
    stored_static: Option<bool>,
    now_ns: u64,
    packet_icmp: Option<(u8, u8)>,
    ignore_icmp_selector: bool,
) -> (bool, Option<bool>, Option<SourceNatInvalidReason>) {
    source_nat_translation_still_valid_with_mode(
        forwarding,
        decision,
        metadata,
        forward_key,
        stored_static,
        now_ns,
        packet_icmp,
        ignore_icmp_selector,
        crate::nat::RevalidationReserveMode::CheckOnly,
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
fn source_nat_translation_still_valid_with_mode(
    forwarding: &ForwardingState,
    decision: &SessionDecision,
    metadata: &SessionMetadata,
    forward_key: &SessionKey,
    stored_static: Option<bool>,
    now_ns: u64,
    packet_icmp: Option<(u8, u8)>,
    ignore_icmp_selector: bool,
    mode: crate::nat::RevalidationReserveMode,
) -> (bool, Option<bool>, Option<SourceNatInvalidReason>) {
    let nat = decision.nat;
    let destination_valid = destination_nat_translation_still_valid(
        forwarding,
        decision,
        metadata,
        forward_key,
        now_ns,
        packet_icmp,
        ignore_icmp_selector,
    );
    let Some(translated_src) = nat.rewrite_src else {
        return (destination_valid, None, None);
    };
    let effective_mode = if !destination_valid
        || crate::session::is_forward_wire_alias(forward_key, nat)
    {
        crate::nat::RevalidationReserveMode::Skip
    } else {
        mode
    };
    if nat.nat64 {
        // #15178/#15932: NAT64 source translations are judged against
        // the prefix that ADMITTED the session, not the first
        // destination-only /96. The admitting scope is re-derived from
        // the session's recorded ingress identity exactly as the mint
        // resolved it (`prerouting_ingress_scope` from the recorded
        // ifindex/VLAN/scope stamp, honoring a fabric zone override) —
        // this is the "carry the admitting provenance into
        // revalidation" fix: with two same-/96 rule-sets in different
        // zones/RIs with disjoint pools, a B-zone session is no longer
        // revoked because A (first, deterministic) does not hold its
        // tuple.
        //
        // U1 (#15932, validated): the same scoped re-selection closes
        // the scope-tightening hole. Previously only a POSITIVE
        // deterministic geometry mismatch revoked, so a round-robin
        // (or deterministic) session whose rule stopped matching its
        // source/zone/RI kept its translation forever. Now, when a
        // scope was recorded at admission (`nat_scope_ifindex` present,
        // or a fabric row with a recorded ingress zone), a live scoped
        // re-match that finds NO owner — or an owner that no longer
        // holds the translated tuple — is invalid and revokes. Rows
        // with NO recorded scope (legacy peer / identity-less import)
        // keep the pre-#15932 destination-only deterministic-mismatch
        // exemption, so they are never revoked against an invented
        // empty scope (the #15176 discipline).
        let (from_zone, routing_instance, scope_known) = {
            let ingress_ifindex = metadata.ingress_ifindex as i32;
            let zone_override =
                (metadata.fabric_ingress || ingress_ifindex == 0).then_some(metadata.ingress_zone);
            let scope = super::prerouting_ingress_scope(
                forwarding,
                ingress_ifindex,
                metadata.ingress_vlan_id,
                zone_override,
                metadata.nat_scope_ifindex,
            );
            // A scope is "known" when admission recorded one: an
            // explicit NAT-scope stamp, or a fabric/identity-less row
            // that still carries a real ingress zone id to override
            // with. A plain legacy row (no stamp, ifindex 0, zone 0)
            // has nothing truthful to judge against.
            let known = metadata.nat_scope_ifindex.is_some()
                || (zone_override.is_some() && metadata.ingress_zone != 0);
            (scope.zone_name, scope.routing_instance, known)
        };
        return match (forward_key.src_ip, forward_key.dst_ip, translated_src) {
            (IpAddr::V6(src_v6), IpAddr::V6(dst_v6), IpAddr::V4(translated_v4)) => {
                match forwarding.nat64.nat64_revalidate_and_reserve(
                    forward_key,
                    nat,
                    src_v6,
                    dst_v6,
                    translated_v4,
                    nat.rewrite_src_port,
                    from_zone,
                    routing_instance,
                    scope_known,
                    effective_mode,
                    now_ns,
                ) {
                    crate::nat::SourceNatRevalidationOutcome::Valid => {
                        (destination_valid, None, None)
                    }
                    crate::nat::SourceNatRevalidationOutcome::GeometryMismatch => {
                        (false, None, None)
                    }
                    crate::nat::SourceNatRevalidationOutcome::AllocationConflict => (
                        false,
                        None,
                        Some(SourceNatInvalidReason::InvalidAllocationConflict),
                    ),
                }
            }
            _ => (destination_valid, None, None),
        };
    }
    if nat.nptv6 {
        // #14315: an NPTv6 source rewrite is re-derived from live state.
        // The destination side is only re-derived when the stored decision
        // carries the inbound half as well (composed DNAT+NPTv6); a pure
        // outbound session has `rewrite_dst == None` and `destination_valid`
        // is trivially true, so the conjunction is exactly the source check.
        let valid =
            nptv6_source_still_valid(forwarding, metadata, decision, forward_key, translated_src)
                && destination_valid;
        return (valid, None, None);
    }

    let ingress_ifindex = metadata.ingress_ifindex as i32;
    let egress_ifindex = decision.resolution.egress_ifindex;
    let Some(egress) = forwarding.egress.get(&egress_ifindex) else {
        return (false, None, None);
    };
    let (from_zone_id, to_zone_id) = if metadata.fabric_ingress || ingress_ifindex == 0 {
        (metadata.ingress_zone, metadata.egress_zone)
    } else {
        let logical_ingress_ifindex = crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
            forwarding,
            ingress_ifindex,
            metadata.ingress_vlan_id,
        )
        .unwrap_or(ingress_ifindex);
        crate::afxdp::forwarding::zone_pair_ids_for_flow_with_override(
            forwarding,
            logical_ingress_ifindex,
            None,
            egress_ifindex,
        )
    };
    let Some(from_zone) = forwarding.zone_id_to_name.get(&from_zone_id) else {
        return (false, None, None);
    };
    let Some(to_zone) = forwarding.zone_id_to_name.get(&to_zone_id) else {
        return (false, None, None);
    };
    let scope = crate::afxdp::forwarding::nat_scope_ctx_for_flow(
        forwarding,
        ingress_ifindex,
        metadata.ingress_vlan_id,
        metadata.nat_scope_ifindex,
        egress_ifindex,
        forward_key.routing_domain,
    );
    let source_nat_dst = nat.rewrite_dst.unwrap_or(forward_key.dst_ip);
    let source_nat_dport = nat.rewrite_dst_port.unwrap_or(forward_key.dst_port);

    // Translation provenance is local-only and the wire NAT decision does not
    // distinguish dynamic from static SNAT. If it is unavailable, fail closed:
    // accepting whichever new branch happens to match could launder a dynamic
    // allocation through a same-tuple static rule installed by this commit.
    if stored_static.is_none() {
        return (false, None, None);
    }
    // Static source NAT has independent provenance and precedence over
    // dynamic source NAT. Never let a newly installed static mapping validate
    // a session whose existing translation came from a dynamic pool/interface
    // rule, even if it happens to translate to the same tuple.
    if let Some((static_nat, _)) = forwarding.static_nat.match_snat_with_counter_scoped(
        forward_key.src_ip,
        forward_key.src_port,
        Some(forward_key.protocol),
        Some(source_nat_dst),
        to_zone,
        scope.egress_ifname,
        scope.egress_routing_instance,
    ) {
        let valid = stored_static != Some(false)
            && static_nat.rewrite_src == Some(translated_src)
            && static_nat.rewrite_src_port == nat.rewrite_src_port;
        return (valid && destination_valid, valid.then_some(true), None);
    }
    if stored_static == Some(true) {
        return (false, None, None);
    }

    if destination_valid && stored_static == Some(false) && forwarding.source_nat_rules.is_empty() {
        return (
            false,
            None,
            Some(SourceNatInvalidReason::InvalidNoLiveDynamicRules),
        );
    }

    match crate::nat::revalidate_and_reserve_source_nat_translation(
        &forwarding.iface_nat_allocators,
        &forwarding.source_nat_rules,
        &scope,
        from_zone,
        to_zone,
        forward_key.src_ip,
        source_nat_dst,
        forward_key.protocol,
        forward_key.src_port,
        source_nat_dport,
        forward_key.routing_domain,
        nat.source_nat_icmp,
        translated_src,
        nat.rewrite_src_port,
        egress.primary_v4,
        egress.primary_v6,
        effective_mode,
        now_ns,
    ) {
        crate::nat::SourceNatRevalidationOutcome::Valid => {
            (destination_valid, destination_valid.then_some(false), None)
        }
        crate::nat::SourceNatRevalidationOutcome::AllocationConflict => (
            false,
            None,
            Some(SourceNatInvalidReason::InvalidAllocationConflict),
        ),
        crate::nat::SourceNatRevalidationOutcome::GeometryMismatch => {
            let invalid_reason = (destination_valid
                && stored_static == Some(false)
                && metadata.nat_scope_ifindex.is_some()
                // A forward-wire alias carries the translated tuple, so the matcher
                // cannot use its source as proof that the original SNAT pool rebound.
                && !crate::session::is_forward_wire_alias(forward_key, nat)
                && matches!(
                    forward_key.protocol,
                    protocol if protocol == libc::IPPROTO_TCP as u8
                        || protocol == libc::IPPROTO_UDP as u8
                )
                && !forwarding.source_nat_rules.is_empty())
            .then_some(SourceNatInvalidReason::InvalidDynamicTranslationRebound);
            (false, None, invalid_reason)
        }
    }
}

/// #18691: does the JUDGED forward line name an egress that only this node's
/// split FIB would use, for a destination a peer RG owns?
///
/// All four must hold:
/// - the line is a local `ForwardCandidate` or `MissingNeighbor`;
/// - its egress belongs to an RG that is not forwarding-active here (an
///   egress with no RG, including none and a fabric link, never matches);
/// - the destination's connected owner RG is known and not forwarding-active
///   here (`DestinationOwner::Inactive`);
/// - the egress is not the destination's connected interface.
///
/// That is the gateway-route fallback of a non-owner. A node that does not
/// own an RG withholds that RG's connected prefixes from its FIB, so a WAN
/// destination the peer serves on its connected interface (reth0.80)
/// resolves here to the default via the WAN gateway VLAN (reth0.50). The
/// worker import stores exactly that line for a peer-owned forward row:
/// `handle_upsert_synced` keeps the raw local resolution on a node whose
/// egress RG is inactive, so the row is ready at activation (#326). Judging
/// the translation against it judges a line the owner never uses: for
/// interface SNAT it compares the address minted on reth0.80 with reth0.50's
/// and can only answer "invalid" (#18691, live: the LAN owner of an RG split
/// revoked an idle flow at its first reply); for pool SNAT it reads
/// reth0.50's zone and scope instead of the owner's.
///
/// Translation validity belongs to the node that forwards the destination,
/// the rule the `FabricRedirect | HAInactive` decline already states for
/// lines that say they are foreign. The owner judges on its own egress at
/// its next slow-path hit with a stale stamp, and its Close removes this
/// copy (`split_rg_failback_wan_owner_delete_removes_lan_row_18531`).
///
/// Lines that keep being judged here:
/// - every line on a node with no HA view (`ha == None`, standalone);
/// - any egress whose RG is forwarding-active here, i.e. the owner;
/// - a line on the destination's own connected interface, even when its RG
///   is the peer's (`split_rg_failback_twin_stored_real_egress_invalid_
///   translation_revokes_18531`);
/// - a gateway-routed destination with no connected owner
///   (`DestinationOwner::Unknown`), where the default-route egress IS the
///   owner's egress.
fn judged_line_is_non_owner_gateway_fallback(
    forwarding: &ForwardingState,
    ha: Option<(&BTreeMap<i32, HAGroupRuntime>, u64)>,
    forward_key: &SessionKey,
    judged: &SessionDecision,
) -> bool {
    let Some((ha_state, now_secs)) = ha else {
        return false;
    };
    let resolution = judged.resolution;
    if !matches!(
        resolution.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) {
        return false;
    }
    // An egress with no RG (no egress at all, or a fabric link, which has no
    // egress row) is not a peer-owned line: `owner_rg_for_flow` answers 0.
    let egress_rg = crate::afxdp::forwarding::owner_rg_for_flow(forwarding, resolution.egress_ifindex);
    if egress_rg <= 0
        || ha_state
            .get(&egress_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
    {
        return false;
    }
    let target = judged.nat.rewrite_dst.unwrap_or(forward_key.dst_ip);
    let table = crate::afxdp::session_glue::install_table_name_for_session(forwarding, *judged, target);
    let owner = crate::afxdp::session_glue::DestinationOwner::from_dest_rg(
        crate::afxdp::session_glue::connected_owner_rg_for_target_in_table(forwarding, target, table),
        ha_state,
        now_secs,
    );
    if !matches!(owner, crate::afxdp::session_glue::DestinationOwner::Inactive(_)) {
        return false;
    }
    let connected =
        crate::afxdp::session_glue::connected_ifindex_for_target_in_table(forwarding, target, table);
    connected > 0 && connected != resolution.egress_ifindex
}

/// #19187 Arm 1: does the JUDGED forward line diverge from the peer-reported
/// egress `peer_egress_ifindex` on a node that does NOT own the peer egress's
/// RG (per-node FRR/kernel-learned route asymmetry)?
///
/// Returns `true` (decline SNAT revocation, leaving `source_nat_revalidated`
/// unstamped) iff ALL six hold:
/// 1. `ha` is `Some((ha_state, now_secs))`;
/// 2. `forward_origin.is_cluster_synced_origin()`;
/// 3. `judged.resolution.disposition` is `ForwardCandidate | MissingNeighbor`
///    (with a positive `egress_ifindex`);
/// 4. `forward_metadata.peer_egress_ifindex == Some(p)` with
///    `p.get() != judged.resolution.egress_ifindex`;
/// 5. `peer_egress_rg = owner_rg_for_flow(forwarding, p.get()) > 0` and
///    INACTIVE locally;
/// 6. `is_reverse_hit` OR `judged_egress_rg` is a positive RG that is NOT
///    active locally (so a forward hit attempting to exit locally on an active
///    fallback RG still judges/revokes invalid SNAT).
pub(in crate::afxdp) fn judged_line_is_peer_egress_divergence_non_owner(
    forwarding: &ForwardingState,
    ha: Option<(&BTreeMap<i32, HAGroupRuntime>, u64)>,
    is_reverse_hit: bool,
    forward_origin: SessionOrigin,
    forward_metadata: &SessionMetadata,
    judged: &SessionDecision,
) -> bool {
    let Some((ha_state, now_secs)) = ha else {
        return false;
    };
    if !forward_origin.is_cluster_synced_origin() {
        return false;
    }
    let resolution = judged.resolution;
    if !matches!(
        resolution.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) || resolution.egress_ifindex <= 0
    {
        return false;
    }
    let Some(peer_egress) = forward_metadata.peer_egress_ifindex else {
        return false;
    };
    if peer_egress.get() == resolution.egress_ifindex
        || !crate::afxdp::session_glue::peer_egress_matches_forwarding_zone(
            forwarding,
            peer_egress.get(),
            forward_metadata.egress_zone,
        )
    {
        return false;
    }
    let peer_egress_rg =
        crate::afxdp::forwarding::owner_rg_for_flow(forwarding, peer_egress.get());
    if peer_egress_rg <= 0
        || ha_state
            .get(&peer_egress_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
    {
        return false;
    }
    if is_reverse_hit {
        return true;
    }
    let judged_egress_rg =
        crate::afxdp::forwarding::owner_rg_for_flow(forwarding, resolution.egress_ifindex);
    judged_egress_rg > 0
        && !ha_state
            .get(&judged_egress_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
}

/// #19187 Arm 2: post-activation pre-FRR-relearn window on a reverse hit whose
/// stored forward line still names a fallback egress while the peer-reported
/// egress RG is NOW ACTIVE locally.
///
/// Returns `Some(p)` iff ALL six hold:
/// 1. `ha` is `Some((ha_state, now_secs))` AND `is_reverse_hit`;
/// 2. `forward_origin` is cluster-synced OR promoted/replicated from a
///    pre-FRR synced row (`SharedPromote | WorkerLocalImport`, still excluding
///    locally-created `ForwardFlow`, which never stamps `peer_egress_ifindex`);
/// 3. `judged.resolution.disposition` is `ForwardCandidate | MissingNeighbor`
///    (with a positive `egress_ifindex`);
/// 4. `forward_metadata.peer_egress_ifindex == Some(p)` with
///    `p.get() != judged.resolution.egress_ifindex` and matching `egress_zone`;
/// 5. `peer_egress_rg = owner_rg_for_flow(forwarding, p.get()) > 0` and NOW
///    ACTIVE locally;
/// 6. `fabric_link_ingress` OR the reply arrived on `p` (matching either
///    `resolve_ingress_logical_ifindex(forwarding, arrival_ingress_ifindex,
///    arrival_ingress_vlan_id) == Some(p)` or direct child delivery
///    `arrival_ingress_ifindex == p && forwarding.egress[&p].vlan_id ==
///    arrival_ingress_vlan_id`).
///
/// When `Some(p)` is returned, the caller substitutes `egress_ifindex = p`
/// ONLY on the local copy passed to `source_nat_translation_still_valid_with_mode`
/// and suppresses `mark_source_nat_revalidated` on `Valid`, so invalid or
/// readdressed SNAT revokes immediately while valid SNAT survives FRR
/// reconvergence and remains unstamped until FIB converges to `p`.
#[expect(
    clippy::too_many_arguments,
    reason = "#19187: pure predicate over hit arrival, HA view, and peer egress provenance"
)]
pub(in crate::afxdp) fn post_activation_reverse_peer_egress_override(
    forwarding: &ForwardingState,
    ha: Option<(&BTreeMap<i32, HAGroupRuntime>, u64)>,
    is_reverse_hit: bool,
    forward_origin: SessionOrigin,
    forward_metadata: &SessionMetadata,
    judged: &SessionDecision,
    fabric_link_ingress: bool,
    arrival_ingress_ifindex: u32,
    arrival_ingress_vlan_id: u16,
) -> Option<std::num::NonZeroI32> {
    let (ha_state, now_secs) = ha?;
    let eligible_origin = forward_origin.is_cluster_synced_origin()
        || matches!(
            forward_origin,
            SessionOrigin::SharedPromote | SessionOrigin::WorkerLocalImport
        );
    if !is_reverse_hit || !eligible_origin {
        return None;
    }
    let resolution = judged.resolution;
    if !matches!(
        resolution.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) || resolution.egress_ifindex <= 0
    {
        return None;
    }
    let peer_egress = forward_metadata.peer_egress_ifindex?;
    let p = peer_egress.get();
    if p == resolution.egress_ifindex
        || !crate::afxdp::session_glue::peer_egress_matches_forwarding_zone(
            forwarding,
            p,
            forward_metadata.egress_zone,
        )
    {
        return None;
    }
    let peer_egress_rg = crate::afxdp::forwarding::owner_rg_for_flow(forwarding, p);
    if peer_egress_rg <= 0
        || !ha_state
            .get(&peer_egress_rg)
            .is_some_and(|group| group.is_forwarding_active(now_secs))
    {
        return None;
    }
    let reply_on_peer_egress = fabric_link_ingress
        || crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
            forwarding,
            arrival_ingress_ifindex as i32,
            arrival_ingress_vlan_id,
        ) == Some(p)
        || (arrival_ingress_ifindex as i32 == p
            && forwarding
                .egress
                .get(&p)
                .is_some_and(|egress| egress.vlan_id == arrival_ingress_vlan_id));
    reply_on_peer_egress.then_some(peer_egress)
}

/// Revalidate source NAT before any policy-generation, ICMP, host-delivery, or
/// foreign-hit early exit. A reverse hit is judged through its forward
/// companion; a forward hit with no local entry is checked sessionlessly and
/// drops this packet without claiming ownership of the peer's session.
/// A transient translated alias may use the resolver's identity-checked
/// original tuple; without that proof it remains checked against the wire key.
#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn source_nat_revocation_on_session_hit(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    decision: SessionDecision,
    flow: &SessionFlow,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    source_nat_validation_key: Option<&SessionKey>,
    now_ns: u64,
    packet_icmp: Option<(u8, u8)>,
) -> Option<PolicyRevocation> {
    source_nat_revocation_on_session_hit_with_ingress(
        forwarding,
        sessions,
        session_key,
        metadata,
        metadata.ingress_ifindex,
        metadata.ingress_vlan_id,
        decision,
        flow,
        origin,
        source_nat_static,
        source_nat_validation_key,
        now_ns,
        packet_icmp,
        false,
        None,
        None,
    )
}

/// #15934: the ICMP selector fed to FORWARD-rule revalidation must
/// represent the ORIGINAL forward packet, never the currently arriving
/// packet when that packet travels in the reverse direction. Composition
/// is therefore keyed on HIT DIRECTION, not on which call site or session
/// branch judges the row:
///
/// - forward-direction hit: the live packet IS a forward packet, so its
///   selector is authoritative (`packet.or(stored)`);
/// - reverse-direction hit: the live packet is a REPLY (echo-reply (0,0)
///   for an echo-request (8,0) flow), so the stored forward selector
///   wins (`stored.or(packet)`, #14128 — `NatDecision::reverse`
///   preserves it as forward packet identity).
///
/// A reverse hit whose judged forward decision carries NO stored
/// selector has no forward provenance at all: DNAT-only flows mint none
/// (only a source-NAT rewrite records one), and a reply cannot supply
/// the request's type. Callers decline to revoke on selector grounds
/// there instead of judging the forward rule by the reply's type.
fn forward_selector_for_hit(
    is_reverse_hit: bool,
    packet_icmp: Option<(u8, u8)>,
    stored: Option<(u8, u8)>,
) -> Option<(u8, u8)> {
    if is_reverse_hit {
        stored.or(packet_icmp)
    } else {
        packet_icmp.or(stored)
    }
}

/// #15934: the selector-provenance gap — a reverse ICMP hit judging a
/// translated decision that carries NO stored forward selector
/// (DNAT-only flows mint none). Only the ICMP-selector sub-check is
/// non-revoking for such hits (see
/// `destination_nat_translation_still_valid`); every other ground
/// (withdrawal, geometry, NPTv6, NAT64, source side) still runs.
/// Protocol is ICMP/ICMPv6 only: other protocols never consult the
/// selector, so their selector-independence is already total.
fn selector_provenance_absent(
    is_reverse_hit: bool,
    protocol: u8,
    stored: Option<(u8, u8)>,
    has_translation: bool,
) -> bool {
    is_reverse_hit
        && stored.is_none()
        && has_translation
        && matches!(
            protocol,
            crate::ip_proto::PROTO_ICMP | crate::ip_proto::PROTO_ICMPV6
        )
}

/// The judged forward pair, as `source_nat_revocation_on_session_hit_with_ingress`
/// builds it: key, decision, metadata, origin, the local canonical key to
/// tear down (`None` when there is no local row), stored static provenance,
/// and whether the shared forward row itself satisfies `#16217`
/// `forward_established_with_traffic` semantics.
type JudgedForward = (
    SessionKey,
    SessionDecision,
    crate::session::SessionMetadata,
    SessionOrigin,
    Option<SessionKey>,
    Option<bool>,
    bool,
);

/// #18710 / #18792: the forward companion of a reverse hit that this worker has
/// not materialized locally, taken from the SHARED map.
///
/// Under #18710 (pre-fanout window for freshly created flows) and #18792 (lazy
/// per-worker materialization for both synced/promoted HA flows and local
/// split-RSS flows), a reverse-only worker holds no local forward row:
/// `source_nat_revalidation_target` answers `NoLocalEntry`, and the sessionless
/// arm would fail closed (locally created and HA-synced reverse rows carry no
/// `forward_ingress_vlan_id`) and drop every reverse packet.
/// Judge the shared forward row instead, exactly as a local companion is
/// judged, only when ALL of these hold; otherwise the sessionless arm decides,
/// as before:
/// - it is a FORWARD row (`!metadata.is_reverse`);
/// - it is THIS reply's flow: either its own translation maps back to the
///   reply's wire reverse key (`reverse_session_key(&entry.key, entry.decision.nat)`),
///   OR — ONLY on a fabric-link arrival (`fabric_link_ingress`) for a de-SNAT'd
///   fabric reply synthesized via `install_reverse_session_from_forward_match`
///   during split-RG forwarding (#18792) — it matches the same-domain pre-NAT
///   canonical reverse tuple (`reverse_canonical_key` with
///   `routing_domain == entry.key.routing_domain`), the reverse row's
///   `NatDecision` equals
///   `entry.decision.nat.reverse(entry.key.src_ip, entry.key.dst_ip, entry.key.src_port, entry.key.dst_port)`,
///   its `source_nat_static` provenance equals `entry.source_nat_static`, a
///   concrete non-zero reverse incarnation match exists locally or in
///   `shared_sessions[reverse_key]` (never accepting both absent), AND an
///   atomic lock-order-safe 3-key check (`with_three_keys`) verifies that any
///   `shared_sessions[expected_reverse_wire]` companion also matches this
///   incarnation and has not closed (`tcp_close_class == 0` for the `#16217`
///   open-pair check).
///   A shared row at the original tuple can belong to a newer flow with a
///   different translation (the same client tuple reused); a stale reverse row
///   of the older flow must not be validated by it;
/// - it is THIS reverse row's incarnation: `entry.session_id != 0`, and any
///   shared reverse row at the reply key and any reverse row already held
///   locally must carry the full session ID of this forward. The worker
///   namespace is part of that ID, so distinct workers' same-counter flows
///   cannot alias. A reply with no reverse row yet has no old incarnation to
///   confuse with the shared forward row (for `R_wire`; `R_canonical` strictly
///   requires a concrete non-zero local or shared reverse incarnation). Tuple
///   equality alone would let a new static forward row validate an old dynamic
///   reverse row at the same translated tuple, bypassing the stored-provenance
///   guard in `source_nat_translation_still_valid`;
/// - it is an authoritative transit forward origin: local-create origins
///   (`ForwardFlow`, `MissingNeighborSeed`) or synced/promoted transit origins
///   (`SyncImport`, `SyncLiveness`, `SharedMaterialize`, `WorkerLocalImport`,
///   `SharedPromote`) whose authoritative forward row lives in `shared_sessions`
///   under #18792. Every other origin keeps the sessionless arm:
///   `FabricPuntSeed` is a local note of a flow whose authoritative session
///   is the peer's; `LocalMiss`, `ReverseFlow` and `TunOrigin` are not a
///   transit flow this node translated.
/// There is no local row to tear down, so a failed judgment drops only this
/// packet (`canonical_key: None`).
#[expect(clippy::too_many_arguments, reason = "#18792: threads reverse NAT/provenance/fabric guards into shared companion lookup")]
fn shared_forward_companion_for_reverse_hit(
    shared_sessions: Option<&Arc<crate::afxdp::shared_ops::ShardedSharedSessions>>,
    reverse_key: &SessionKey,
    reverse_nat: crate::nat::NatDecision,
    reverse_source_nat_static: Option<bool>,
    fabric_link_ingress: bool,
    local_reverse_session_id: Option<u64>,
    local_reverse_closing: bool,
    forward_query: &SessionKey,
) -> Option<JudgedForward> {
    let shared_sessions = shared_sessions?;
    let is_authoritative_forward = |entry: &SyncedSessionEntry| {
        !entry.metadata.is_reverse
            && matches!(
                entry.origin,
                SessionOrigin::ForwardFlow
                    | SessionOrigin::MissingNeighborSeed
                    | SessionOrigin::SyncImport
                    | SessionOrigin::SyncLiveness
                    | SessionOrigin::SharedMaterialize
                    | SessionOrigin::WorkerLocalImport
                    | SessionOrigin::SharedPromote
            )
            && entry.session_id != 0
    };
    let canonical_matches = |entry: &SyncedSessionEntry| {
        let mut expected_reverse_canonical =
            crate::session::reverse_canonical_key(&entry.key, entry.decision.nat);
        expected_reverse_canonical.routing_domain = entry.key.routing_domain;
        expected_reverse_canonical == *reverse_key
            && entry.decision.nat.reverse_canonical_matches(
                entry.key.src_ip,
                entry.key.dst_ip,
                entry.key.src_port,
                entry.key.dst_port,
                reverse_nat,
            )
            && reverse_source_nat_static == entry.source_nat_static
    };
    let build_judged = |entry: &SyncedSessionEntry,
                        rev_opt: Option<&SyncedSessionEntry>,
                        wire_rev_opt: Option<&SyncedSessionEntry>|
     -> JudgedForward {
        // #18792 / #16217: mirror `SessionTable::forward_established_with_traffic`
        // strictly for unpromoted cluster-synced forward rows (`is_cluster_synced_origin`)
        // when ALL halves (shared forward, shared reverse, shared wire reverse
        // when distinct, and any local reverse row) are still open. Paired with
        // the structural unmapped-egress guard below so no rule/provenance/NAT64/
        // NPTv6/DNAT/static/rebound/conflict invalidation can ever be masked when
        // `canonical_key.is_none()`.
        let shared_forward_established_with_traffic = entry.origin.is_cluster_synced_origin()
            && !local_reverse_closing
            && entry.tcp_close_class == 0
            && rev_opt.is_none_or(|rev| rev.tcp_close_class == 0)
            && wire_rev_opt.is_none_or(|rev| rev.tcp_close_class == 0)
            && if entry.protocol == crate::ip_proto::PROTO_TCP {
                matches!(
                    crate::session::TcpHandshakeState::from_wire(entry.tcp_handshake_state),
                    Some(crate::session::TcpHandshakeState::Established) | None
                )
            } else {
                entry.metadata.inactivity_timeout_ns.is_none() || entry.rev_packets > 0
            }
            && (entry.fwd_packets.saturating_add(entry.rev_packets) > 0
                || entry.last_served_ns > 0);
        (
            entry.key.clone(),
            entry.decision,
            entry.metadata.clone(),
            entry.origin,
            None,
            entry.source_nat_static,
            shared_forward_established_with_traffic,
        )
    };

    enum TwoKeyOutcome {
        Done(Option<JudgedForward>),
        NeedWireCompanion(SessionKey),
    }

    let first_pass =
        shared_sessions.with_two_keys(forward_query, reverse_key, |fwd_opt, rev_opt| {
            let Some(entry) = fwd_opt else {
                return TwoKeyOutcome::Done(None);
            };
            if !is_authoritative_forward(entry) {
                return TwoKeyOutcome::Done(None);
            }
            let expected_reverse_id = entry.session_id;
            if local_reverse_session_id.is_some_and(|id| id != expected_reverse_id) {
                return TwoKeyOutcome::Done(None);
            }
            if let Some(shared_reverse) = rev_opt
                && (!shared_reverse.metadata.is_reverse
                    || shared_reverse.key != *reverse_key
                    || shared_reverse.session_id != expected_reverse_id)
            {
                return TwoKeyOutcome::Done(None);
            }
            let expected_reverse_wire =
                crate::session::reverse_session_key(&entry.key, entry.decision.nat);
            if expected_reverse_wire == *reverse_key {
                return TwoKeyOutcome::Done(Some(build_judged(entry, rev_opt, None)));
            }
            let has_concrete_incarnation = local_reverse_session_id == Some(expected_reverse_id)
                || rev_opt.is_some_and(|shared_reverse| {
                    shared_reverse.metadata.is_reverse
                        && shared_reverse.key == *reverse_key
                        && shared_reverse.session_id == expected_reverse_id
                });
            if !fabric_link_ingress || !has_concrete_incarnation || !canonical_matches(entry) {
                return TwoKeyOutcome::Done(None);
            }
            TwoKeyOutcome::NeedWireCompanion(expected_reverse_wire)
        });

    let expected_reverse_wire = match first_pass {
        TwoKeyOutcome::Done(res) => return res,
        TwoKeyOutcome::NeedWireCompanion(wire_key) => wire_key,
    };

    shared_sessions.with_three_keys(
        forward_query,
        reverse_key,
        &expected_reverse_wire,
        |fwd_opt, rev_opt, wire_rev_opt| {
            let entry = fwd_opt?;
            if !is_authoritative_forward(entry) {
                return None;
            }
            let expected_reverse_id = entry.session_id;
            if local_reverse_session_id.is_some_and(|id| id != expected_reverse_id) {
                return None;
            }
            if let Some(shared_reverse) = rev_opt
                && (!shared_reverse.metadata.is_reverse
                    || shared_reverse.key != *reverse_key
                    || shared_reverse.session_id != expected_reverse_id)
            {
                return None;
            }
            if crate::session::reverse_session_key(&entry.key, entry.decision.nat)
                != expected_reverse_wire
            {
                return None;
            }
            let has_concrete_incarnation = local_reverse_session_id == Some(expected_reverse_id)
                || rev_opt.is_some_and(|shared_reverse| {
                    shared_reverse.metadata.is_reverse
                        && shared_reverse.key == *reverse_key
                        && shared_reverse.session_id == expected_reverse_id
                });
            if !fabric_link_ingress || !has_concrete_incarnation || !canonical_matches(entry) {
                return None;
            }
            if let Some(shared_wire_reverse) = wire_rev_opt
                && (!shared_wire_reverse.metadata.is_reverse
                    || shared_wire_reverse.key != expected_reverse_wire
                    || shared_wire_reverse.session_id != expected_reverse_id)
            {
                return None;
            }
            Some(build_judged(entry, rev_opt, wire_rev_opt))
        },
    )
}

/// #18637: is a reverse hit's FIB-stale forward companion currently observing a
/// demotion-window FIB/HA ownership skew on its stored egress RG? Used only to
/// withhold `mark_source_nat_revalidated` (never to bypass SNAT validation).
fn reverse_companion_in_demotion_window_skew(
    forwarding: &ForwardingState,
    sessions: &SessionTable,
    ha: Option<(&BTreeMap<i32, HAGroupRuntime>, u64)>,
    forward_key: &SessionKey,
    forward_decision: &SessionDecision,
) -> bool {
    let Some((ha_state, now_secs)) = ha else {
        return false;
    };
    let Some((_, _, _, fwd_generation)) =
        sessions.entry_with_origin_and_forwarding_generation(forward_key)
    else {
        return false;
    };
    if !sessions.forwarding_resolution_is_stale(fwd_generation) {
        return false;
    }
    crate::afxdp::session_glue::resolution_rg_has_demotion_window_skew(
        forwarding,
        ha_state,
        now_secs,
        forward_decision.resolution,
    )
}

#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn source_nat_revocation_on_session_hit_with_ingress(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    arrival_ingress_ifindex: u32,
    arrival_ingress_vlan_id: u16,
    decision: SessionDecision,
    flow: &SessionFlow,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    source_nat_validation_key: Option<&SessionKey>,
    now_ns: u64,
    packet_icmp: Option<(u8, u8)>,
    fabric_link_ingress: bool,
    ha: Option<(&BTreeMap<i32, HAGroupRuntime>, u64)>,
    shared_sessions: Option<&Arc<crate::afxdp::shared_ops::ShardedSharedSessions>>,
) -> Option<PolicyRevocation> {
    source_nat_revocation_on_session_hit_with_demotion_window(
        forwarding,
        sessions,
        session_key,
        metadata,
        arrival_ingress_ifindex,
        arrival_ingress_vlan_id,
        decision,
        flow,
        origin,
        source_nat_static,
        source_nat_validation_key,
        now_ns,
        packet_icmp,
        fabric_link_ingress,
        ha,
        shared_sessions,
        false,
        0,
    )
}

#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#19187: bool wrapper keeping PolicyRevocation private")]
pub(in crate::afxdp) fn source_nat_revokes_on_session_hit_for_test(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    arrival_ingress_ifindex: u32,
    arrival_ingress_vlan_id: u16,
    decision: SessionDecision,
    flow: &SessionFlow,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    source_nat_validation_key: Option<&SessionKey>,
    now_ns: u64,
    packet_icmp: Option<(u8, u8)>,
    fabric_link_ingress: bool,
    ha: Option<(&BTreeMap<i32, HAGroupRuntime>, u64)>,
    shared_sessions: Option<&Arc<crate::afxdp::shared_ops::ShardedSharedSessions>>,
) -> bool {
    source_nat_revocation_on_session_hit_with_ingress(
        forwarding,
        sessions,
        session_key,
        metadata,
        arrival_ingress_ifindex,
        arrival_ingress_vlan_id,
        decision,
        flow,
        origin,
        source_nat_static,
        source_nat_validation_key,
        now_ns,
        packet_icmp,
        fabric_link_ingress,
        ha,
        shared_sessions,
    )
    .is_some()
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn source_nat_revocation_on_session_hit_with_demotion_window(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    arrival_ingress_ifindex: u32,
    arrival_ingress_vlan_id: u16,
    decision: SessionDecision,
    flow: &SessionFlow,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    source_nat_validation_key: Option<&SessionKey>,
    now_ns: u64,
    packet_icmp: Option<(u8, u8)>,
    // #18531: the packet arrived on the fabric link (the poll loop's
    // `fabric_link_ingress`, the same predicate as the keep-transient purge
    // gate in `session_glue/resolve.rs`).
    fabric_link_ingress: bool,
    // #18691: this node's HA view and clock, so a judged line naming an
    // egress this node does not forward can be recognized. `None`
    // (standalone wrappers, unit fixtures) keeps every judgment exactly as
    // before.
    ha: Option<(&BTreeMap<i32, HAGroupRuntime>, u64)>,
    // #18710: the worker's shared session map, consulted only when a reverse
    // hit finds no local forward companion. `None` keeps the sessionless
    // arm exactly as before.
    shared_sessions: Option<&Arc<crate::afxdp::shared_ops::ShardedSharedSessions>>,
    // #18637: true when this forward hit observed a proven demotion-window
    // FIB/HA skew and suppressed deferred route persistence. Full SNAT
    // validation still runs against the stored forward pair; only the
    // valid-case generation stamp is withheld so the row stays stale until
    // FIB and HA converge.
    demotion_window_stored_pair_only: bool,
    // #19313: THIS worker's id, recorded as the holder when lazy revalidation
    // confirms or re-reserves a locally-owned forward session in the live
    // generation's allocator (`ReserveForWorker(worker_id)`). Sessionless /
    // shared-companion judgments without a local forward row (`canonical_key`
    // is `None`) run in strictly non-mutating `CheckOnly` mode so they never
    // mint unowned `holders == 0` reservations that could leak across expiry.
    worker_id: u32,
) -> Option<PolicyRevocation> {
    // Derive the reverse key, forward query, and local target once. Common
    // reverse hits are Fresh/Stale and never consult the shared map; only the
    // NoLocalEntry population may use the first-reply shared-row judgment.
    let reverse_context = if metadata.is_reverse {
        let reverse_key = sessions
            .revalidation_canonical_key(session_key)
            .unwrap_or_else(|| session_key.clone());
        let (reverse_decision, has_local_reverse_entry) =
            if let Some((reverse_decision, _, _)) = sessions.entry_with_origin_quiet(&reverse_key) {
                (reverse_decision, true)
            } else {
                (decision, false)
            };
        let forward_query = crate::session::reverse_session_key(&reverse_key, reverse_decision.nat);
        let target = sessions.source_nat_revalidation_target(&forward_query);
        Some((
            reverse_key,
            reverse_decision,
            has_local_reverse_entry,
            forward_query,
            target,
        ))
    } else {
        None
    };
    let shared_companion = reverse_context.as_ref().and_then(
        |(reverse_key, reverse_decision, has_local_reverse_entry, forward_query, target)| {
            if !matches!(target, SourceNatRevalidationTarget::NoLocalEntry) {
                return None;
            }
            let (local_reverse_session_id, local_reverse_closing) = if *has_local_reverse_entry {
                (
                    Some(sessions.session_id_for(reverse_key)),
                    sessions.close_class_wire_for(reverse_key) != 0,
                )
            } else {
                (None, false)
            };
            shared_forward_companion_for_reverse_hit(
                shared_sessions,
                reverse_key,
                reverse_decision.nat,
                source_nat_static,
                fabric_link_ingress,
                local_reverse_session_id,
                local_reverse_closing,
                forward_query,
            )
        },
    );
    let (
        forward_key,
        forward_decision,
        forward_metadata,
        forward_origin,
        canonical_key,
        stored_static,
        shared_forward_established_with_traffic,
    ) = if let Some(companion) = shared_companion {
        companion
    } else if metadata.is_reverse {
        let (reverse_key, reverse_decision, _, forward_query, target) =
            reverse_context.expect("reverse hit has its revalidation context");
        let (forward_key, static_nat) = match target {
            SourceNatRevalidationTarget::Fresh => return None,
            SourceNatRevalidationTarget::Stale { key, static_nat } => (key, static_nat),
            SourceNatRevalidationTarget::NoLocalEntry => {
                // Reverse hits do not own the forward translation. When the
                // companion is not materialized locally, reconstruct its
                // decision and tuple from the reverse row and run the same
                // sessionless validation as a forward peer-synced hit. A
                // failed check drops this packet but claims no session to
                // tear down; absent NAT provenance deliberately fails closed
                // for translated source-NAT state.
                // Reconstruct the forward view and judge it before returning
                // without claiming a local row.
                {
                    // The reverse decision's egress predicts the original LAN
                    // ingress, while this packet's observed ingress is the
                    // original WAN egress. Reverse metadata intentionally stores
                    // no predicted ingress (see SessionMetadata), so use the
                    // packet observation rather than copying the zero sentinel.
                    // The original forward ingress VLAN is separate provenance
                    // carried by synthesized reverse metadata: the reply may use
                    // an asymmetric VLAN and cannot supply the forward scope.
                    let reverse_ingress_ifindex = arrival_ingress_ifindex as i32;
                    let forward_ingress_ifindex = reverse_decision.resolution.egress_ifindex;
                    // #14128: the packet's observed ingress is the PHYSICAL
                    // arrival ifindex (the original WAN egress's bind parent on
                    // a VLAN trunk). `forwarding.egress` is keyed by LOGICAL
                    // unit ifindex, and interface-SNAT reads the logical unit's
                    // primary address — keying the reconstruction on the raw
                    // parent either misses the egress row entirely (fail-closed
                    // revocation of a live flow) or reads the parent row's
                    // address instead of the VLAN unit's. Resolve
                    // `(physical, arrival VLAN) -> logical` exactly as the
                    // ingress-side sites do; an untagged/physical arrival
                    // resolves to itself.
                    let forward_egress_ifindex =
                        crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
                            forwarding,
                            reverse_ingress_ifindex,
                            metadata.ingress_vlan_id,
                        )
                        .unwrap_or(reverse_ingress_ifindex);
                    let forward_decision = SessionDecision {
                        resolution: crate::afxdp::ForwardingResolution {
                            egress_ifindex: forward_egress_ifindex,
                            ..reverse_decision.resolution
                        },
                        nat: reverse_decision.nat.reverse(
                            reverse_key.src_ip,
                            reverse_key.dst_ip,
                            reverse_key.src_port,
                            reverse_key.dst_port,
                        ),
                        ..reverse_decision
                    };
                    // #14128: `NatDecision::reverse` is port-pair oriented: for
                    // ICMP it puts the translated identifier (carried in the
                    // reverse key's `src_port`, since the identifier is a single
                    // symmetric field — #4074) into `rewrite_src_port` as
                    // `Some(0)` (the reverse key's `dst_port`). The forward
                    // decision's translated identifier is the reverse key's
                    // `src_port`, not 0. Restore it or the validator sees a
                    // bogus translated port of 0 and rejects the mapping.
                    let forward_decision = if matches!(
                        forward_query.protocol,
                        crate::ip_proto::PROTO_ICMP | crate::ip_proto::PROTO_ICMPV6
                    ) && forward_decision.nat.rewrite_src_port == Some(0)
                    {
                        let mut nat = forward_decision.nat;
                        nat.rewrite_src_port = Some(reverse_key.src_port);
                        SessionDecision {
                            nat,
                            ..forward_decision
                        }
                    } else {
                        forward_decision
                    };
                    let mut forward_metadata = metadata.clone();
                    forward_metadata.is_reverse = false;
                    forward_metadata.ingress_ifindex = forward_ingress_ifindex as u32;
                    if forward_decision.nat.rewrite_src.is_none()
                        && forward_decision.nat.rewrite_dst.is_none()
                        && !forward_decision.nat.nat64
                        && !forward_decision.nat.nptv6
                    {
                        return None;
                    }
                    // #15958 fold round 2: a companion-less fabric/synced
                    // reverse row carries no forward VLAN provenance by
                    // construction: reverse synthesis zeroes the companion
                    // ingress identity, and HA sync never carries
                    // `forward_ingress_vlan_id`. That absence is structural,
                    // not staleness evidence — but ONLY for a row positively
                    // proven to be plain dynamic source NAT. Positive proof
                    // is the dynamic provenance marker (`Some(false)`): it
                    // is minted solely by the pool/interface SNAT branch
                    // (`nat_exception.rs`), rides the HA wire
                    // (`source_nat_provenance`), and is stamped at import.
                    // Every other translation class presents differently:
                    // static SNAT is `Some(true)`; NAT64 and NPTv6 mint NO
                    // provenance (`None`) at admission, and NPTv6's type
                    // bit additionally does not survive the HA wire at all
                    // (no BPF flag is stamped for it, the Go V6 sync
                    // request has no field for it, and the import rebuild
                    // leaves `nptv6: false`), so an HA-imported NPTv6 row
                    // is indistinguishable from plain SNAT by its type bit
                    // alone. Unknown/legacy provenance (`None`) therefore
                    // keeps the #13910/#13771 fail-close below, as do rows
                    // carrying a destination rewrite (composed DNAT+SNAT:
                    // destination validity is judged only inside
                    // `source_nat_translation_still_valid`, which an early
                    // decline would skip), rows with an observed identity
                    // or recorded forward VLAN, and — defense in depth for
                    // in-process rows that do carry them — rows with the
                    // NAT64/NPTv6 bits set.
                    if metadata.fabric_ingress
                        && metadata.ingress_ifindex == 0
                        && metadata.forward_ingress_vlan_id.is_none()
                        && forward_decision.nat.rewrite_src.is_some()
                        && forward_decision.nat.rewrite_dst.is_none()
                        && source_nat_static == Some(false)
                        && !(forward_decision.nat.nat64 || forward_decision.nat.nptv6)
                    {
                        return None;
                    }
                    // FZDiag37/#16217 (GLM F2): NO established-guard
                    // here by design: this is the NoLocalEntry arm —
                    // `forward_query` has NO local forward row
                    // (`source_nat_revalidation_target` just answered
                    // NoLocalEntry, and `entry_by_key(forward_query)`
                    // is therefore None), so a guard probing it would
                    // be dead code. An established session whose
                    // forward row IS local takes the companion-present
                    // path below, where the guard actually fires.
                    let Some(forward_ingress_vlan_id) = metadata.forward_ingress_vlan_id else {
                        return Some(PolicyRevocation {
                            canonical_key: None,
                            decision: reverse_decision,
                            metadata: metadata.clone(),
                            origin,
                            reason: PolicyRevocationReason::StaleSourceNat,
                            allocation_conflict: false,
                        });
                    };
                    forward_metadata.ingress_vlan_id = forward_ingress_vlan_id;
                    // #13789/#15176: the reverse row's scope was recorded
                    // against the forward physical ingress; resolve it to
                    // the logical unit for the forward VLAN (the validator
                    // would otherwise re-resolve via the reverse row's
                    // zero ingress and lose the VLAN unit).
                    if forward_metadata.nat_scope_ifindex.is_some() {
                        forward_metadata.nat_scope_ifindex =
                            crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
                                forwarding,
                                forward_ingress_ifindex,
                                forward_ingress_vlan_id,
                            )
                            .or(forward_metadata.nat_scope_ifindex);
                    }
                    // #15176: the synthesized forward row inherits the
                    // reverse row's recorded scope; with none recorded,
                    // decline to revoke on scope grounds (keep).
                    if metadata.nat_scope_ifindex.is_none()
                        && (metadata.fabric_ingress || forward_ingress_ifindex == 0)
                    {
                        return None;
                    }
                    // #15934: only the selector SUB-CHECK is
                    // non-revoking when forward provenance is absent
                    // (selector_provenance_absent); withdrawal,
                    // geometry, NPTv6/NAT64 and source grounds below
                    // still judge the session normally.
                    let stored_forward_icmp = forward_decision.nat.source_nat_icmp;
                    let ignore_selector = selector_provenance_absent(
                        true,
                        forward_query.protocol,
                        stored_forward_icmp,
                        forward_decision.nat.rewrite_dst.is_some()
                            || forward_decision.nat.rewrite_src.is_some(),
                    );
                    std::mem::swap(
                        &mut forward_metadata.ingress_zone,
                        &mut forward_metadata.egress_zone,
                    );
                    let (valid, _, invalid_reason) = source_nat_translation_still_valid_with_mode(
                        forwarding,
                        &forward_decision,
                        &forward_metadata,
                        &forward_query,
                        source_nat_static,
                        now_ns,
                        // #15934: reverse-direction hit — the stored
                        // forward selector wins over the reply's own
                        // type/code (see forward_selector_for_hit).
                        forward_selector_for_hit(true, packet_icmp, stored_forward_icmp),
                        ignore_selector,
                        // #19313: NoLocalEntry has no local forward row on this
                        // worker; run a read-only conflict check and never mint
                        // an unowned `holders == 0` reservation.
                        crate::nat::RevalidationReserveMode::CheckOnly,
                    );
                    // FZDiag37/#16217 (GLM F2): no established-guard
                    // in this arm either — NoLocalEntry means there
                    // is no local forward row to be established, so
                    // the fail-closed verdict stands exactly as
                    // before. Caller contract for the canonical-less
                    // revocation: the session is kept (nothing local
                    // is claimed for teardown) and this packet is
                    // dropped (the caller recycles the descriptor
                    // and never forwards it; pinned by
                    // `declined_reverse_hit_packet_outcomes_16217`).
                    return (!valid).then_some(PolicyRevocation {
                        canonical_key: None,
                        decision: forward_decision,
                        metadata: forward_metadata,
                        origin,
                        reason: PolicyRevocationReason::StaleSourceNat,
                        allocation_conflict: matches!(
                            invalid_reason,
                            Some(SourceNatInvalidReason::InvalidAllocationConflict)
                        ),
                    });
                }
            }
        };
        let (forward_decision, forward_metadata, forward_origin) =
            sessions.entry_with_origin(&forward_key)?;
        (
            forward_key.clone(),
            forward_decision,
            forward_metadata,
            forward_origin,
            Some(forward_key),
            static_nat,
            false,
        )
    } else {
        match sessions.source_nat_revalidation_target(session_key) {
            SourceNatRevalidationTarget::Fresh => return None,
            SourceNatRevalidationTarget::Stale {
                key: canonical_key,
                static_nat,
            } => {
                let (forward_decision, forward_metadata, forward_origin) =
                    sessions.entry_with_origin(&canonical_key)?;
                (
                    canonical_key.clone(),
                    forward_decision,
                    forward_metadata,
                    forward_origin,
                    Some(canonical_key),
                    static_nat,
                    false,
                )
            }
            SourceNatRevalidationTarget::NoLocalEntry => {
                let original_key = source_nat_validation_key
                    .filter(|key| {
                        origin.is_peer_synced()
                            && decision.nat.rewrite_src == Some(flow.forward_key.src_ip)
                            && crate::session::forward_wire_key(key, decision.nat)
                                == flow.forward_key
                            && (session_key == &flow.forward_key || session_key == *key)
                    })
                    .cloned()
                    .unwrap_or_else(|| flow.forward_key.clone());
                (
                    original_key,
                    decision,
                    metadata.clone(),
                    origin,
                    None,
                    source_nat_static,
                    false,
                )
            }
        }
    };

    // #15176/#18927: scope-less rows cannot be judged against a guessed
    // interface/RI identity. Keep an explicit marker instead of returning
    // immediately so the one invariant candidate (explicit dynamic-SNAT
    // provenance + source rewrite + no special NAT type + no live dynamic
    // source-NAT rules) can continue through the ordinary owner/FIB/zone,
    // static-precedence and destination checks below. Empty rules are not a
    // revoke predicate on their own.
    let scope_dependent = (!forward_decision.nat.nat64 && !forward_decision.nat.nptv6
        || !forward_metadata.fabric_ingress)
        && (forward_decision.nat.rewrite_src.is_some()
            || forward_decision.nat.rewrite_dst.is_some());
    let identity_absent = forward_metadata.fabric_ingress || forward_metadata.ingress_ifindex == 0;
    // For a positive tagged ingress, a missing exact `(ifindex, VLAN)`
    // mapping is also unavailable scope: do not let the validator's raw
    // physical-parent fallback stand in for the unknown logical unit.
    let tagged_ingress_unmapped = !identity_absent
        && forward_metadata.ingress_vlan_id > 0
        && crate::afxdp::forwarding::resolve_ingress_logical_ifindex(
            forwarding,
            forward_metadata.ingress_ifindex as i32,
            forward_metadata.ingress_vlan_id,
        )
        .is_none();
    let scope_unavailable = scope_dependent
        && forward_metadata.nat_scope_ifindex.is_none()
        && (identity_absent || tagged_ingress_unmapped);
    let empty_dynamic_candidate = stored_static == Some(false)
        && forward_decision.nat.rewrite_src.is_some()
        && !forward_decision.nat.nat64
        && !forward_decision.nat.nptv6
        && forwarding.source_nat_rules.is_empty();
    if scope_unavailable && !empty_dynamic_candidate {
        return None;
    }
    // #16109: a peer-synced row whose STORED resolution is terminal
    // (egress 0, DiscardRoute / ClusterTerminalHAInactive) carries no
    // local route verdict to judge its translation against: on the
    // standby that terminal outcome encodes "the owner RG is not
    // forwarding here", and on the new owner it persists until the
    // row is refreshed or re-resolved (the refresh and the hit
    // re-resolution both consult the live FIB and egress owner, so
    // forwarding itself is never authorized by this decline). Judging
    // the stored line can only answer `forwarding.egress.get(&0)`
    // miss = invalid = revoke-and-delete both halves, the shared maps
    // and the NAT reservation at the flow's first packet — the
    // permanent blackhole. Decline instead: a genuinely withdrawn
    // SNAT rule still revokes, because a judged row with a REAL
    // egress (live or re-resolved) runs the full geometry check
    // below, and a terminal row whose rule was withdrawn revokes on
    // the first hit after it gains a real resolution. The row's NAT
    // provenance stamp is deliberately left stale so that later hit
    // re-derives once a real resolution exists. Locally-authored rows
    // never carry this shape from admission (a local terminal outcome
    // is not installed as an SNAT session), so the decline is scoped
    // to the peer-synced family.
    let peer_synced_terminal_stored = forward_origin.is_peer_synced()
        && forward_decision.resolution.egress_ifindex <= 0
        && matches!(
            forward_decision.resolution.disposition,
            ForwardingDisposition::DiscardRoute | ForwardingDisposition::ClusterTerminalHAInactive
        );
    // #18714: `build_synced_session_entry` stamps `NoRoute` with
    // `egress_ifindex = 0` when a synced record carries `egress_ifindex == 0`.
    // Decline ONLY when the sole failure would be the missing
    // `forwarding.egress.get(&0)` lookup for plain dynamic SNAT — never for
    // static/unknown SNAT provenance, DNAT/NAT64/NPTv6, empty SNAT rules, or a
    // forward hit that already carries a live forwarding egress (which must be
    // judged against that live egress below).
    let forward_hit_has_live_egress = !metadata.is_reverse
        && decision.resolution.egress_ifindex > 0
        && matches!(
            decision.resolution.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        );
    let peer_synced_no_route_dynamic_snat = forward_origin.is_peer_synced()
        && forward_decision.resolution.egress_ifindex <= 0
        && forward_decision.resolution.disposition == ForwardingDisposition::NoRoute
        && stored_static == Some(false)
        && forward_decision.nat.rewrite_src.is_some()
        && forward_decision.nat.rewrite_dst.is_none()
        && !forward_decision.nat.nat64
        && !forward_decision.nat.nptv6
        && !empty_dynamic_candidate
        && !forwarding.source_nat_rules.is_empty()
        && !forward_hit_has_live_egress;
    if peer_synced_terminal_stored || peer_synced_no_route_dynamic_snat {
        return None;
    }
    // #16215: judge the packet's re-resolved decision, not a stored
    // terminal one — on EVERY node, not only the activating one. A
    // peer-synced row can still carry its standby-side terminal
    // resolution on the hitting worker (a peer worker whose
    // RefreshOwnerRGS has not landed, a row materialized after the
    // refresh, or — the fw0 shape — a locally-authored row demoted to
    // SyncImport by DemoteOwnerRGS whose demote re-resolution demoted
    // the cluster-terminal FIB row to plain DiscardRoute): stored
    // egress 0 with DiscardRoute / ClusterTerminalHAInactive names no
    // egress interface, so the stored line below can only answer
    // `forwarding.egress.get(&0)` miss = invalid = revoke-and-delete —
    // a live session deleted at its first packet after an RG move.
    // Substituting the RESOLUTION (egress identity only; the NAT
    // decision, metadata and key are untouched) makes the validator
    // judge exactly the decision this packet is being forwarded with.
    // FORWARD hits only: on a reverse hit the packet's decision is the
    // REPLY's egress (the LAN side), which must never stand in for the
    // forward row's WAN egress — judging the forward SNAT against the
    // LAN egress reads the wrong zone pair and revokes valid
    // translations. Reverse hits keep the stored forward decision.
    // A genuinely withdrawn rule still revokes: the zone pair is read
    // off the live egress, and the translation geometry must match a
    // live rule. #18531: any origin with a locally-forwarding
    // re-resolution (it was peer-synced only). A locally-authored row
    // whose stored resolution is a FabricRedirect (persisted on the
    // LAN node at a split-RG failback) must be judged against the real
    // egress the moment its RG returns, even at the same generation,
    // where nothing re-stores the row: the packet leaves on that
    // egress. Every other row judges its stored decision exactly as
    // before. Copy-on-write: the caller owns the hit
    // decision by value, so no other row is mutated (the stored row
    // is rewritten by RefreshOwnerRGS, or re-resolved again on the
    // next stale hit — never per-packet on the fast path).
    //
    // The terminal-stored decline above runs first, so this
    // substitution is unreachable while the stored row is terminal:
    // the decline is what keeps a terminal row whose rule was
    // withdrawn alive until it gains a real resolution, and judging
    // the packet's terminal copy of that same row would revoke it
    // here on the egress-0 miss. The substitution therefore covers
    // the non-terminal stored shapes (a real egress whose stored
    // geometry no longer matches the packet's re-resolved egress);
    // revocation stays a FRESH decision's verdict in both arms.
    //
    // #18531 (#18535 item 1): on a FABRIC-LINK arrival the live decision
    // also stands in when it is HAInactive. That is still a real egress,
    // only one whose RG this node does not forward, and the decline below
    // then holds the session. The shape is the RG-taking node's window:
    // the peer has demoted the egress RG and redirects the translated flow
    // here before this node activates it. A keep-transient hit (a
    // translated forward-wire alias on a non-owner) persists nothing, so
    // its stored line is the import-time resolution against the split FIB.
    // For v6, and for both families when the import found no neighbor
    // (MissingNeighbor), that names reth0.50 (egress 13), whose address is
    // not the reth0.80 translation. Judged as stored, it revoked the alias
    // of a live flow.
    //
    // The rule, by arrival link (review N4):
    // - Fabric arrival: the packet is the peer's redirect of a flow whose
    //   egress the peer believes this node owns. This node does not
    //   forward it (dropped, or the adopted candidate under #16217), so it
    //   does not judge the translation; the egress owner does, and its
    //   Close removes this copy (an alias-only owner's Close names the
    //   translated tuple, which this node resolves to its canonical row,
    //   `SessionDomain::delete_synced`).
    // - Direct arrival on a non-owner: not a redirect. Nothing hands the
    //   judgment to a peer, so the stored line is judged here, as before
    //   (#12187: a later same-tuple static SNAT still revokes). Exception
    //   (#18691): a stored split-FIB gateway-fallback line for a peer-owned
    //   destination is declined below
    //   (`judged_line_is_non_owner_gateway_fallback`), whatever the arrival.
    // Both are pinned by the #12187 cell. A live FabricRedirect names the
    // fabric parent, not an egress, so it never stands in.
    let used_live_forward_resolution = !metadata.is_reverse
        && decision.resolution.egress_ifindex > 0
        && (matches!(
            decision.resolution.disposition,
            ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
        ) || (fabric_link_ingress
            && decision.resolution.disposition == ForwardingDisposition::HAInactive))
        && !matches!(
            forward_decision.resolution.disposition,
            ForwardingDisposition::DiscardRoute | ForwardingDisposition::ClusterTerminalHAInactive
        );
    let forward_decision = if used_live_forward_resolution {
        let mut judged = forward_decision;
        judged.resolution = decision.resolution;
        judged
    } else {
        forward_decision
    };
    // #16215 (third shape) / #18531: the JUDGED resolution names no
    // egress this node forwards out of, so there is no local verdict to
    // judge the translation against. Decline (keep the session; the
    // packet takes its HA disposition: redirected to the owner or
    // dropped) and leave the stamp stale, so the first judgment after
    // the egress becomes local runs the full geometry check below.
    //
    // - FabricRedirect names the fabric parent (e.g. 4 for
    //   fab0@ge-0-0-0), which has no EgressInterface row, so the
    //   geometry check can only answer `forwarding.egress.get(&fabric)`
    //   miss = invalid. That is the egress-miss revocation proven live
    //   on fw0 (#16215) and the split-RG failback revocation on the LAN
    //   node (#18531).
    // - HAInactive names a real egress whose RG is not forwarding-active
    //   here. Interface/pool translation validity belongs to the node
    //   that owns that egress. On a split node the route can also be
    //   the wrong interface: the peer-owned WAN connected prefix is
    //   withheld, so the destination falls to the default via the WAN
    //   gateway VLAN. The live failback had reth0.50, egress 13, whose
    //   address is not the reth0.80 translation, on the node taking
    //   RG1. Judging it revoked every imported flow arriving over the
    //   fabric in the window after the peer demoted RG1 and before
    //   this node activated it (#18531, the RG-taking side).
    //
    // Keyed on the resolution, whoever authored the row (#16215 gated the
    // redirect arm on `is_peer_synced()`). Runs after the substitution
    // above, so a forward hit whose live decision forwards locally is
    // judged on that live egress, not declined on a stale stored one.
    // A withdrawn translation is revoked by whichever node owns the
    // egress, on its next slow-path hit with a stale stamp. The Close
    // that emits reaches this node as a peer delete, which can remove a
    // locally-authored redirect row because the row keeps its egress RG
    // (`persisted_owner_rg_for_resolution`). An owner holding only the
    // translated alias closes the translated tuple; this node resolves that
    // peer delete through its forward-wire index to this row
    // (`SessionDomain::delete_synced`).
    // Reverse hits do not substitute (the reply's own resolution is the
    // LAN egress), so a reply that arrives first after the RG returns
    // judges the stored redirect and declines until `RefreshOwnerRGS`
    // rewrites the stored line or a forward slow-path hit judges it.
    if matches!(
        forward_decision.resolution.disposition,
        ForwardingDisposition::FabricRedirect | ForwardingDisposition::HAInactive
    ) {
        return None;
    }
    // #18691: the same rule for a judged line that does not SAY it is
    // foreign. See `judged_line_is_non_owner_gateway_fallback`.
    if judged_line_is_non_owner_gateway_fallback(forwarding, ha, &forward_key, &forward_decision) {
        return None;
    }
    // #19187 Arm 1: per-node FRR/kernel-learned route asymmetry on a non-owner
    // split node whose FIB fell back to another egress while the peer owns
    // `peer_egress_ifindex`.
    if judged_line_is_peer_egress_divergence_non_owner(
        forwarding,
        ha,
        metadata.is_reverse,
        forward_origin,
        &forward_metadata,
        &forward_decision,
    ) {
        return None;
    }
    // #19187 Arm 2: post-activation pre-FRR-relearn window on a reverse hit
    // arriving on `peer_egress_ifindex` (or over fabric) after its RG became
    // active locally. Validate SNAT against `peer_egress_ifindex` on a local
    // copy only, and withhold stamping on `Valid` until FIB converges.
    let peer_egress_override = post_activation_reverse_peer_egress_override(
        forwarding,
        ha,
        metadata.is_reverse,
        forward_origin,
        &forward_metadata,
        &forward_decision,
        fabric_link_ingress,
        arrival_ingress_ifindex,
        arrival_ingress_vlan_id,
    );
    let peer_egress_fallback_judged = peer_egress_override.is_some();
    let snat_validation_decision = if let Some(peer_egress) = peer_egress_override {
        let mut judged = forward_decision;
        judged.resolution.egress_ifindex = peer_egress.get();
        judged
    } else {
        forward_decision
    };
    // #15934: selector priority follows HIT DIRECTION (see
    // forward_selector_for_hit), not session-branch shape: a reverse hit
    // that reaches this arm because its forward companion IS materialized
    // still arrives as a reply, so the stored forward selector wins; a
    // forward hit's live packet selector is authoritative. When forward
    // provenance is absent, only the selector sub-check is waived
    // (ignore_selector); all other grounds still judge.
    let ignore_selector = selector_provenance_absent(
        metadata.is_reverse,
        forward_key.protocol,
        forward_decision.nat.source_nat_icmp,
        forward_decision.nat.rewrite_dst.is_some() || forward_decision.nat.rewrite_src.is_some(),
    );
    let revalidation_mode = if canonical_key.is_some() {
        crate::nat::RevalidationReserveMode::ReserveForWorker(worker_id)
    } else {
        crate::nat::RevalidationReserveMode::CheckOnly
    };
    let (valid, static_nat, invalid_reason) = source_nat_translation_still_valid_with_mode(
        forwarding,
        &snat_validation_decision,
        &forward_metadata,
        &forward_key,
        stored_static,
        now_ns,
        forward_selector_for_hit(
            metadata.is_reverse,
            packet_icmp,
            forward_decision.nat.source_nat_icmp,
        ),
        ignore_selector,
        revalidation_mode,
    );
    if valid {
        if let Some(canonical_key) = canonical_key.as_ref() {
            let skip_stamp = demotion_window_stored_pair_only
                || peer_egress_fallback_judged
                || (metadata.is_reverse
                    && reverse_companion_in_demotion_window_skew(
                        forwarding,
                        sessions,
                        ha,
                        &forward_key,
                        &forward_decision,
                    ));
            if !skip_stamp {
                sessions.mark_source_nat_revalidated(canonical_key, static_nat);
                // #19187: clear `peer_egress_ifindex` on promoted/replicated local
                // rows only when the judged line matched `peer_egress_ifindex` AND
                // was locally FIB-resolved (never on a freshly materialized shared
                // row whose default `forwarding_generation` is un-reresolved).
                if !forward_origin.is_cluster_synced_origin()
                    && forward_metadata
                        .peer_egress_ifindex
                        .is_some_and(|peer| peer.get() == forward_decision.resolution.egress_ifindex)
                {
                    let locally_fib_resolved = used_live_forward_resolution
                        || sessions
                            .entry_with_origin_and_forwarding_generation(canonical_key)
                            .is_some_and(|(_, _, _, fwd_gen)| {
                                fwd_gen.valid && !sessions.forwarding_resolution_is_stale(fwd_gen)
                            });
                    if locally_fib_resolved {
                        sessions.set_peer_egress_ifindex(canonical_key, None);
                    }
                }
            }
        }
        return None;
    }
    // FZDiag37/#16217: an established, traffic-carrying session is
    // NEVER StaleSourceNat-revoked on a reverse/fabric hit whose
    // judged forward row lacks forward VLAN/dynamic-SNAT provenance
    // (companion-less fabric/synced reverse rows synthesize that
    // absence; it is structural, not staleness evidence). Decline:
    // keep session and serve this packet by the session (the caller
    // proceeds past revalidation; only a PolicyRevocation drops).
    // The decline's escape requires either a validator reason
    // (`InvalidNoLiveDynamicRules`, `InvalidDynamicTranslationRebound`, or
    // `InvalidAllocationConflict`), or
    // an actual NAT-binding change: the judged row was revalidated under an
    // OLDER config generation and the live config epoch has advanced past it
    // (`source_nat_revalidated.config_generation` lags the live
    // `forwarding_revalidation_gen.config_generation`) — a withdrawn or
    // re-bound translation under the new epoch still revokes here.
    // Scope note (GLM Final5, no overclaim): this decline is only
    // reachable on a REVERSE hit whose judged forward metadata
    // carries no forward VLAN (`forward_ingress_vlan_id` None). A
    // reverse hit WITH recorded forward VLAN provenance, and every
    // forward hit, are judged normally and never take this decline.
    if metadata.is_reverse && forward_metadata.forward_ingress_vlan_id.is_none() {
        if let Some(local_key) = canonical_key.as_ref() {
            if !matches!(
                invalid_reason,
                Some(
                    SourceNatInvalidReason::InvalidNoLiveDynamicRules
                        | SourceNatInvalidReason::InvalidDynamicTranslationRebound
                        | SourceNatInvalidReason::InvalidAllocationConflict
                )
            ) && sessions.forward_established_with_traffic(local_key)
            {
                // GLM F2 epoch hole, closed by construction: a PEER-IMPORTED
                // row carries `source_nat_revalidated: None` at import
                // (`upsert_synced_with_origin`), so it has NO judged epoch.
                // Mapping that to 0 made `judged(0) >= live` false whenever a
                // live epoch existed, silently disabling the decline for
                // exactly the imported rows it exists for. An unjudged row
                // has never been validated under ANY local epoch, so there
                // is no stale binding to revoke against: decline (keep
                // session, serve packet) until a local judgment stamps an
                // epoch. Only a row judged under an epoch the live config
                // has ADVANCED PAST (binding actually changed) revokes.
                let live_epoch = sessions.forwarding_revalidation_config_generation();
                let judged_epoch = sessions.source_nat_revalidated_config_generation(local_key);
                if live_epoch == 0 || judged_epoch.is_none_or(|judged| judged >= live_epoch) {
                    return None;
                }
            }
        } else if shared_forward_established_with_traffic
            && forward_origin.is_cluster_synced_origin()
            && invalid_reason.is_none()
            && !forwarding
                .egress
                .contains_key(&snat_validation_decision.resolution.egress_ifindex)
            && stored_static == Some(false)
            && !snat_validation_decision.nat.nat64
            && !snat_validation_decision.nat.nptv6
            && snat_validation_decision.nat.rewrite_dst.is_none()
            && !forwarding.source_nat_rules.is_empty()
        {
            // #18792 / #16217: shared-companion reverse hits have no local
            // `judged_epoch`, so NEVER mask rule/provenance/NAT64/NPTv6/DNAT/
            // static/rebound/conflict invalidations. Decline ONLY for an
            // unpromoted cluster-synced established traffic-carrying plain
            // dynamic-SNAT row (live dynamic rules present) whose sole failure
            // is structural unmapped egress during failover (`destination_valid`
            // is guaranteed true whenever `rewrite_dst.is_none()`).
            return None;
        }
    }
    Some(PolicyRevocation {
        canonical_key,
        decision: forward_decision,
        metadata: forward_metadata,
        origin: forward_origin,
        reason: PolicyRevocationReason::StaleSourceNat,
        allocation_conflict: matches!(
            invalid_reason,
            Some(SourceNatInvalidReason::InvalidAllocationConflict)
        ),
    })
}

#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "test wrapper forwarding to source_nat_revocation_on_session_hit_with_demotion_window")]
pub(in crate::afxdp) fn source_nat_revocation_for_test(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    arrival_ingress_ifindex: u32,
    arrival_ingress_vlan_id: u16,
    decision: SessionDecision,
    flow: &SessionFlow,
    origin: SessionOrigin,
    source_nat_static: Option<bool>,
    now_ns: u64,
    fabric_link_ingress: bool,
    ha: Option<(&BTreeMap<i32, HAGroupRuntime>, u64)>,
    shared_sessions: Option<&Arc<crate::afxdp::shared_ops::ShardedSharedSessions>>,
    worker_id: u32,
) -> Option<(Option<SessionKey>, bool)> {
    source_nat_revocation_on_session_hit_with_demotion_window(
        forwarding,
        sessions,
        session_key,
        metadata,
        arrival_ingress_ifindex,
        arrival_ingress_vlan_id,
        decision,
        flow,
        origin,
        source_nat_static,
        None,
        now_ns,
        None,
        fabric_link_ingress,
        ha,
        shared_sessions,
        false,
        worker_id,
    )
    .map(|rev| (rev.canonical_key, rev.allocation_conflict))
}

/// Outcome of the cold judgment. Stamping lives with the caller: PERMIT-only,
/// never on decline or revoke (fail-closed).
pub(super) enum ZonePolicyJudgment {
    /// Still permitted: the caller re-stamps the hit entry.
    Permit,
    /// #20035: matched a dynamic-application rule while the session's L7 DPI is
    /// not yet finalized; caller arms `pending_appid` so DPI finalization runs.
    PendingAppId,
    /// Declined (unresolvable identity, ICMP-type-armed): keep flowing, stamp
    /// nothing.
    Decline,
    /// `Deny` or `Reject` (#9381): the caller revokes via the carried triple.
    Revoke,
}

/// Re-derive zone policy for an established-session HIT, at most once per
/// session per `config_generation`.
///
/// Returns `Some` only when the live policy does NOT PERMIT a flow this node is
/// still forwarding — `Deny` or `Reject`, #9381 — and the caller revokes. `None`
/// is the answer for every packet but one per session per generation.
#[inline]
pub(super) fn resolution_is_locally_forwarding(resolution: ForwardingResolution) -> bool {
    matches!(
        resolution.disposition,
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
    ) && resolution.egress_ifindex != 0
}

#[inline]
fn policy_gate_current_for_resolution(resolution: ForwardingResolution) -> PolicyGateCurrent {
    match resolution.disposition {
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor
            if resolution.egress_ifindex != 0 =>
        {
            PolicyGateCurrent::LocalForwarding
        }
        ForwardingDisposition::ForwardCandidate | ForwardingDisposition::MissingNeighbor => {
            PolicyGateCurrent::LocalForwardingNoEgress
        }
        _ => PolicyGateCurrent::NonLocal,
    }
}

fn revocation_for_hit(
    sessions: &SessionTable,
    session_key: &SessionKey,
) -> Option<PolicyRevocation> {
    let canonical_key = sessions.revalidation_canonical_key(session_key)?;
    let (decision, metadata, origin) = sessions.entry_with_origin(&canonical_key)?;
    Some(PolicyRevocation {
        canonical_key: Some(canonical_key),
        decision,
        metadata,
        origin,
        reason: PolicyRevocationReason::ZonePolicy,
        allocation_conflict: false,
    })
}

#[inline]
pub(super) fn policy_kind_for_resolution(resolution: ForwardingResolution) -> PolicyRevalidationKind {
    if resolution.disposition == ForwardingDisposition::FabricRedirect {
        PolicyRevalidationKind::RecordedEgress
    } else if resolution_is_locally_forwarding(resolution) {
        PolicyRevalidationKind::LiveEgress
    } else {
        PolicyRevalidationKind::Unvalidated
    }
}

#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn revalidate_zone_policy_on_session_hit(
    forwarding: &ForwardingState,
    conntrack_v4_fd: std::os::raw::c_int,
    conntrack_v6_fd: std::os::raw::c_int,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &crate::session::SessionMetadata,
    decision: crate::session::SessionDecision,
    flow: Option<&SessionFlow>,
    meta: UserspaceDpMeta,
    packet_fabric_ingress: bool,
    fabric_link_ingress: bool,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_ns: u64,
    now_secs: u64,
    ingress_ifindex: i32,
    ha_startup_grace_until_secs: u64,
    origin: SessionOrigin,
    policy_source_key: Option<&SessionKey>,
) -> Option<PolicyRevocation> {
    revalidate_zone_policy_on_session_hit_with_demotion_window(
        forwarding,
        conntrack_v4_fd,
        conntrack_v6_fd,
        sessions,
        session_key,
        metadata,
        decision,
        flow,
        meta,
        packet_fabric_ingress,
        fabric_link_ingress,
        ha_state,
        dynamic_neighbors,
        now_ns,
        now_secs,
        ingress_ifindex,
        ha_startup_grace_until_secs,
        origin,
        policy_source_key,
        false,
        None,
    )
}

#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn revalidate_zone_policy_on_session_hit_with_demotion_window(
    forwarding: &ForwardingState,
    conntrack_v4_fd: std::os::raw::c_int,
    conntrack_v6_fd: std::os::raw::c_int,
    sessions: &mut SessionTable,
    // The matched entry's WIRE key (`ResolvedFlowSessionDecision::key`).
    session_key: &SessionKey,
    metadata: &crate::session::SessionMetadata,
    decision: crate::session::SessionDecision,
    flow: Option<&SessionFlow>,
    meta: UserspaceDpMeta,
    // #9384/#10670: owner-only fabric hits use the recorded zone because the
    // fabric link is not the packet's logical arrival interface. Hit authority
    // admits a stamped packet only when its validated zone matches this entry;
    // an unstamped overlay keeps #9519's exemption. A foreign stamp takes the
    // per-packet foreign path before revalidation.
    packet_fabric_ingress: bool,
    fabric_link_ingress: bool,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_ns: u64,
    now_secs: u64,
    ingress_ifindex: i32,
    ha_startup_grace_until_secs: u64,
    // #10582: the resolved hit's origin, carried ONLY for the sessionless
    // revocation (which has no entry to reload one from). The Stale path still
    // reloads the judged entry's own origin below.
    origin: SessionOrigin,
    // #12867: the resolver's identity-checked ORIGINAL tuple for a translated
    // forward-wire alias (`source_nat_validation_key`, #12187). Populated only
    // for a keep-transient hit, whose purge makes the gate NoLocalEntry — so
    // the sessionless arm is its consumer; a Stale entry supplies its own
    // canonical key below.
    policy_source_key: Option<&SessionKey>,
    // #18637: true when this forward hit observed a proven demotion-window
    // FIB/HA skew and suppressed deferred route persistence. Judge the STORED
    // forward pair against live zone policy (so Deny/Reject revokes
    // immediately) without rebinding egress zone or stamping on Permit.
    demotion_window_stored_pair_only: bool,
    shared_sessions: Option<&crate::afxdp::shared_ops::ShardedSharedSessions>,
) -> Option<PolicyRevocation> {
    let flow = flow?;
    // #10507 packet-time provenance fence, single probe. Evaluated before
    // LocalDelivery, reverse dispatch, and ICMP-sensitive exits.
    let gate_current = policy_gate_current_for_resolution(decision.resolution);
    let gate = sessions.policy_revalidation_gate(session_key, gate_current);
    // GATE 1: the reverse companion is never independently policy-adjudicated.
    // #9604: reverse hits judge by the FORWARD companion (same stamp/zones, pair teardown) — never the swapped pair.
    if metadata.is_reverse {
        return reverse_hit_zone_policy(
            conntrack_v4_fd,
            conntrack_v6_fd,
            forwarding,
            sessions,
            shared_sessions,
            session_key,
            gate,
            gate_current,
            packet_fabric_ingress,
            fabric_link_ingress,
            ha_state,
            dynamic_neighbors,
            now_ns,
            now_secs,
            ingress_ifindex,
            ha_startup_grace_until_secs,
            decision,
            meta,
        );
    }
    // GATE 1b: DECLINE for ICMP, but ONLY when the type actually matters.
    //
    // #8356 declined ICMP outright, and the reasoning was right as far as it
    // went: a zone policy can match on ICMP type/code via an application term
    // (`junos-icmp-ping`, #3020), so where such a term exists an ICMP verdict is a
    // property of the PACKET, not of the flow. This derivation is deliberately
    // frame-independent and has no type to offer, so evaluating with `None`
    // would fail to match a type-specific PERMIT and manufacture a DENY for a
    // flow the policy allows — and revoking on that tears down a live,
    // permitted flow. Stamping one packet's type as the flow's verdict would be
    // just as wrong in the other direction.
    //
    // #8618 narrows the decline to the case that reasoning actually describes.
    // `packet_icmp` is read in exactly ONE place in policy evaluation — the
    // `icmp_constraints` arm of `CompiledApplications::matches` — and the
    // predicate arms on a type-constrained PERMIT.
    //
    // #9386 CORRECTS THE CLAIM THAT USED TO BE HERE. This said that with no
    // type-constrained PERMIT, "a type-blind evaluation returns exactly the
    // verdict a fully-informed one would". That is verdict EQUIVALENCE and it is
    // false: the `icmp_constraints` arm is action-BLIND, so a type-constrained
    // term on a DENY rule populates it too and `matches` fails that term closed
    // for `None` just the same. The guarantee is the weaker, sufficient one — a
    // type-blind walk can never MANUFACTURE a false DENY, because skipping a
    // constrained term can only fall through to a later, more permissive rule.
    // Acting on a DENY here is therefore safe; a PERMIT is not a claim that a
    // fully-informed walk would agree.
    //
    // #9386: this frame-independent derivation cannot use a type-constrained
    // DENY to revoke: `packet_icmp = None` skips its application term and may
    // fall through to a broader permit. #11064's packet-scoped owner/foreign
    // check evaluates that message with its actual type/code and enforces the
    // DENY per packet; the permit-only gate here remains necessary to avoid
    // revoking a flow on a false DENY caused by a skipped constrained PERMIT.
    //
    // The predicate is whole-snapshot and therefore conservative (see
    // `PolicyState::icmp_verdict_may_depend_on_type`): one `junos-icmp-ping` permit
    // anywhere declines ICMP box-wide, which is precisely #8356's behaviour.
    // The failure mode of the coarseness is "no worse than before", never "acts
    // on a verdict it could not derive".
    // GATE 2: one probe answers both "which entry does this WIRE tuple name"
    // and "is its policy verdict stale". `Fresh` — the answer for every packet
    // but one per session per generation — costs a single hash and a compare.
    //
    // COST NOTE, because a promise was made about this and then revised: an
    // earlier design threaded the stamp out of `lookup_with_origin` (which
    // already holds both the entry and its canonical key and discards the
    // latter) to make this a bare integer compare with no hash. That is
    // achievable and would be strictly cheaper, but it widens the session
    // lookup's return type through `ResolvedSessionLookup` and both
    // `ResolvedFlowSessionDecision` construction sites — a hot-path refactor
    // whose benefit is unmeasured. It is unmeasured because this code only runs
    // on a flow-cache MISS: a generation bump invalidates every flow-cache entry
    // (`FlowCacheStamp::config_generation`), so the packet that pays here is one
    // already taking the slow path, and steady-state established traffic never
    // reaches this function at all. Pay the hash, keep the diff narrow; the
    // threading is a measured optimisation if a profile ever asks for it.
    // #9563: a host-bound (LocalDelivery) session is not judged by a transit zone
    // pair. Its authority is the host-inbound gate plus `to-zone junos-host` policy,
    // and the established-hit path re-evaluates both on every host-bound packet.
    // Every local-delivery resolution sets `egress_ifindex` to the LOCAL interface,
    // so re-deriving here asked `from -> the local interface's own zone`, a pair
    // host-inbound admission never consulted. The default policy then denied it and
    // the owner's own first ACK revoked the session. Declined before the revalidation
    // lookup, so host-bound hits pay nothing for it. (#10038: TUN-origin
    // reverse hits additionally bypass the host-inbound/junos-host HIT
    // re-checks themselves via the forward-companion exemption — the
    // tightening asymmetry is deliberate and documented above.)
    if decision.resolution.disposition == super::ForwardingDisposition::LocalDelivery {
        return None;
    }
    let canonical_key = match &gate.target {
        PolicyRevalidationTarget::Fresh if gate.force_cold => {
            sessions.revalidation_canonical_key(session_key)?
        }
        // A prior permit can be policy-fresh while its BPF label update is
        // still pending; revisit the permit path so a later hit can retry.
        PolicyRevalidationTarget::Fresh if sessions.app_id_catalog_stale(session_key) => {
            sessions.revalidation_canonical_key(session_key)?
        }
        PolicyRevalidationTarget::Fresh => return None,
        // No entry this tuple may safely name (#2120 transient synced hit, or a
        // reused slab slot). There is nothing to stamp, tear down, or evict:
        // this node has no local session or flow-cache slot for the tuple.
        // The verdict itself is still derivable from the flow and arrival
        // identity (#8114 item 2), so derive it sessionlessly; a DENY drops
        // this packet without touching session state.
        PolicyRevalidationTarget::NoLocalEntry => {
            let from_source = if packet_fabric_ingress {
                FromZoneSource::RecordedZone(metadata.ingress_zone)
            } else {
                FromZoneSource::LiveIfindex {
                    ifindex: meta.ingress_ifindex as i32,
                    vlan: meta.ingress_vlan_id,
                }
            };
            let sessionless_dpi = super::dpi_stage::resolve_session_dpi_state_for_revalidation(
                sessions,
                shared_sessions,
                policy_source_key.unwrap_or(&flow.forward_key),
                Some(session_key),
            );
            return sessionless_zone_policy_verdict(
                forwarding,
                decision,
                metadata,
                flow,
                meta,
                from_source,
                origin,
                now_ns,
                policy_source_key,
                sessionless_dpi,
            );
        }
        PolicyRevalidationTarget::Stale(k) => k.clone(),
    };
    // Stale targets still bypass policy for a firewall-originated TUN forward;
    // this arm cannot fire for a sessionless hit because that branch returned
    // above. Genuine forward packets bypass the worker (WG socket TX, GRE
    // direct enqueue), so this remains a tunnel-side-arrival guard.
    let stored_entry = sessions.entry_with_origin(&canonical_key);
    if let Some((canon_decision, canon_metadata, canon_origin)) = stored_entry.as_ref()
        && tun_origin_forward(canon_decision, canon_metadata, *canon_origin)
    {
        return None;
    }
    // #18637: on a proven demotion-window FIB/HA skew, the packet's fresh
    // resolution is non-forwarding (egress 0) while the stored forward row
    // retains its real locally-forwarding egress. Mirror the reply path's
    // `stored_pair_only` invariant: judge the STORED forward pair against live
    // zone policy so any policy Deny/Reject or interface zone move revokes
    // immediately, and leave the row unstamped on Permit.
    let judged_decision = if demotion_window_stored_pair_only {
        stored_entry
            .as_ref()
            .map(|(canon_decision, _, _)| *canon_decision)
            .unwrap_or(decision)
    } else {
        decision
    };
    // The forward pair, judged as itself: the tuple and protocol use the
    // from-zone derived from its arrival identity (#9384). An Owner fabric
    // arrival keeps the entry's recorded zone because the fabric link's zone
    // is structurally not the flow's, and hit authority has already checked
    // the validated stamp against that zone. A foreign stamp does not reach
    // this revalidation path.
    //
    // #12867: the SOURCE selectors are the canonical key's, never the arriving
    // wire tuple's. A source-NAT forward-wire alias (HA/fabric retransmission
    // of a translated flow) carries the public translated source; the gate has
    // already computed the entry's canonical ORIGINAL key, and policy judges
    // the pre-translation source (Junos order, #9382). For every ordinary hit
    // the canonical key IS the packet's tuple, so this is byte-identical
    // unless the arrival actually carried the translation.
    if arrival_carries_translated_source(judged_decision.nat, flow)
        && canonical_key == flow.forward_key
    {
        // The entry itself is keyed on the translated tuple (a fabric wire
        // seed or a materialized alias replica): this node holds no
        // authenticated original to judge, and the public tuple is not a
        // policy identity. Decline — judge nothing, stamp nothing — and let
        // the next packet resolve through the canonical row (the placeholder
        // bypass in the lookup), where the original selectors are derivable.
        // Declining, not revoking: a revoke would assert a deny no walk
        // derived and churn the seed against its shared canonical row.
        return None;
    }
    let input = PolicyJudgmentInput {
        decision: judged_decision,
        metadata: (*metadata).clone(),
        protocol: meta.protocol,
        src_ip: canonical_key.src_ip,
        dst_ip: flow.dst_ip,
        src_port: canonical_key.src_port,
        dst_port: flow.forward_key.dst_port,
        from_source: if packet_fabric_ingress {
            FromZoneSource::RecordedZone(metadata.ingress_zone)
        } else {
            FromZoneSource::LiveIfindex {
                ifindex: meta.ingress_ifindex as i32,
                vlan: meta.ingress_vlan_id,
            }
        },
        now_ns,
        dpi_state: super::dpi_stage::resolve_session_dpi_state_for_revalidation(
            sessions,
            shared_sessions,
            &canonical_key,
            Some(session_key),
        ),
    };
    // ICMP's packet-scoped policy decline remains unchanged, but obsolete NAT
    // is revoked first because it is independent of the packet type.
    if forwarding
        .policy
        .icmp_verdict_may_depend_on_type(input.protocol)
    {
        return if gate.fail_closed_icmp {
            revocation_for_hit(sessions, session_key)
        } else {
            None
        };
    }
    match zone_policy_deny_on_session_hit(forwarding, &input) {
        ZonePolicyJudgment::PendingAppId => {
            sessions.mark_dpi_pending_appid(&canonical_key);
            None
        }
        ZonePolicyJudgment::Permit => {
            if demotion_window_stored_pair_only {
                return None;
            }
            // #14318/#9384: a permitted re-derivation under a moved egress
            // interface rebinds the pair's egress zone. The judgment already
            // resolved the live to-zone from the stored egress ifindex; use
            // the same resolver (recorded zone for fabric redirects).
            {
                let new_zone = if resolution_is_locally_forwarding(input.decision.resolution)
                    || input.decision.resolution.disposition
                        == ForwardingDisposition::FabricRedirect
                {
                    // #17027: the judged to-zone, via the sole rule.
                    Some(super::hit_policy::hit_egress_zone_for(
                        forwarding,
                        input.metadata.egress_zone,
                        input.decision,
                    ))
                } else {
                    None
                };
                if let Some(new_zone) = new_zone {
                    // Only move zones; resolution/generation already persisted
                    // by the deferred revalidation persist (or unchanged here).
                    let _ = sessions.rebind_forward_egress_zone(&canonical_key, new_zone);
                }
            }
            sessions.mark_policy_revalidated(
                &canonical_key,
                policy_kind_for_resolution(input.decision.resolution),
            );
            // The label epoch is independent of policy freshness: retain this
            // retry after a failed conntrack read/update has made policy fresh.
            if sessions.app_id_catalog_stale(&canonical_key) {
                let app_id = forwarding.app_catalog.lookup_admitted(
                    canonical_key.protocol,
                    canonical_key.src_port,
                    canonical_key.dst_port,
                    input.metadata.is_reverse,
                    input.decision.nat.rewrite_dst_port,
                );
                if crate::afxdp::bpf_map::restamp_bpf_conntrack_app_id(
                    conntrack_v4_fd,
                    conntrack_v6_fd,
                    &canonical_key,
                    app_id,
                ) {
                    sessions.mark_app_id_catalog_current(&canonical_key);
                }
            }
            None
        }
        ZonePolicyJudgment::Decline if gate.fail_closed_decline => {
            // A forced-authority walk (rule-3 Fresh-forced, or rule-4
            // no-egress) cannot retain authority merely because the cold
            // walk lacks an input identity or packet ICMP type.
            revocation_for_hit(sessions, session_key)
        }
        ZonePolicyJudgment::Decline => None,
        ZonePolicyJudgment::Revoke => {
            // The judged entry's OWN origin: reloaded from the entry just judged
            // rather than trusting the threaded hit origin, which on the NAT
            // alias path names a different tuple. A miss means the entry vanished
            // between the probe and the verdict — nothing left to tear down.
            let (_, _, origin) = sessions.entry_with_origin(&canonical_key)?;
            Some(PolicyRevocation {
                canonical_key: Some(canonical_key),
                decision: input.decision,
                metadata: input.metadata,
                origin,
                reason: PolicyRevocationReason::ZonePolicy,
                allocation_conflict: false,
            })
        }
    }
}

/// Test-only seam for exercising re-derivation without the descriptor MAC gate.
#[cfg(test)]
pub(crate) fn revalidate_zone_policy_declines_for_test(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    decision: SessionDecision,
    flow: Option<&SessionFlow>,
    meta: UserspaceDpMeta,
    packet_fabric_ingress: bool,
) -> bool {
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    revalidate_zone_policy_on_session_hit(
        forwarding,
        -1,
        -1,
        sessions,
        session_key,
        metadata,
        decision,
        flow,
        meta,
        packet_fabric_ingress,
        false,
        &ha_state,
        &dynamic_neighbors,
        0,
        0,
        0,
        0,
        SessionOrigin::ForwardFlow,
        None,
    )
    .is_none()
}

/// Test-only seam for proving that a stale local hit is revoked rather than
/// declined. The canonical key is present on this path, unlike the
/// sessionless NoLocalEntry verdict.
#[cfg(test)]
pub(crate) fn revalidate_zone_policy_revokes_for_test(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    decision: SessionDecision,
    flow: Option<&SessionFlow>,
    meta: UserspaceDpMeta,
    packet_fabric_ingress: bool,
) -> bool {
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    revalidate_zone_policy_on_session_hit(
        forwarding,
        -1,
        -1,
        sessions,
        session_key,
        metadata,
        decision,
        flow,
        meta,
        packet_fabric_ingress,
        false,
        &ha_state,
        &dynamic_neighbors,
        0,
        0,
        0,
        0,
        SessionOrigin::ForwardFlow,
        None,
    )
    .is_some_and(|revocation| revocation.canonical_key.is_some())
}
/// Test-only revocation projection for pins that must inspect WHAT M2
/// revoked (not just Some-vs-None): the canonical key plus the judged
/// decision. Keeps `PolicyRevocation` super-private; the projection is
/// plain assertable data. #10507 rule 4 pins the NoEgress struct here.
#[cfg(test)]
pub(crate) fn revalidate_zone_policy_revocation_for_test(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    decision: SessionDecision,
    flow: Option<&SessionFlow>,
    meta: UserspaceDpMeta,
    packet_fabric_ingress: bool,
) -> Option<(SessionKey, SessionDecision)> {
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    revalidate_zone_policy_on_session_hit(
        forwarding,
        -1,
        -1,
        sessions,
        session_key,
        metadata,
        decision,
        flow,
        meta,
        packet_fabric_ingress,
        false,
        &ha_state,
        &dynamic_neighbors,
        0,
        0,
        0,
        0,
        SessionOrigin::ForwardFlow,
        None,
    )
    .and_then(|rev| rev.canonical_key.map(|key| (key, rev.decision)))
}
/// Test-only view of the #10582 sessionless deny arm.
#[cfg(test)]
pub(crate) fn revalidate_zone_policy_sessionless_denies_for_test(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    decision: SessionDecision,
    flow: Option<&SessionFlow>,
    meta: UserspaceDpMeta,
    packet_fabric_ingress: bool,
) -> bool {
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    revalidate_zone_policy_on_session_hit(
        forwarding,
        -1,
        -1,
        sessions,
        session_key,
        metadata,
        decision,
        flow,
        meta,
        packet_fabric_ingress,
        false,
        &ha_state,
        &dynamic_neighbors,
        0,
        0,
        0,
        0,
        SessionOrigin::ForwardFlow,
        None,
    )
    .is_some_and(|revocation| revocation.canonical_key.is_none())
}
/// Test-only view of the canonical key selected by revalidation. Reverse
/// companion denies must carry the forward key so the caller tears down both
/// halves; sessionless forward denies remain keyless.
#[cfg(test)]
pub(crate) fn revalidate_zone_policy_canonical_key_for_test(
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    decision: SessionDecision,
    flow: Option<&SessionFlow>,
    meta: UserspaceDpMeta,
    packet_fabric_ingress: bool,
) -> Option<SessionKey> {
    let ha_state = BTreeMap::new();
    let dynamic_neighbors = Arc::new(ShardedNeighborMap::new());
    revalidate_zone_policy_on_session_hit(
        forwarding,
        -1,
        -1,
        sessions,
        session_key,
        metadata,
        decision,
        flow,
        meta,
        packet_fabric_ingress,
        false,
        &ha_state,
        &dynamic_neighbors,
        0,
        0,
        0,
        0,
        SessionOrigin::ForwardFlow,
        None,
    )
    .and_then(|revocation| revocation.canonical_key)
}

/// #10038: is this FORWARD entry firewall-self-originated (TUN-originated)?
///
/// The single predicate shared by the #9604 decline (Part C, both arms below)
/// and the LocalDelivery HIT exemption (`tun_origin_reverse_exempt`), so the
/// two can never disagree about what "TUN-originated" means.
///
/// Positive provenance (parent-review item 5): the load-bearing conjunct is
/// `origin == TunOrigin`, stamped ONLY by the two local TUN publishers (WG
/// `tun_origin.rs`, GRE `tunnel.rs`) and preserved across materialize /
/// replica. HA imports hardcode `SyncImport` (`session_sync.rs`), so a
/// legacy-peer transit import — zeroed ingress, zeroed counter, tunnel
/// egress, even a preserved admitting PolicyID — can NEVER match, no
/// matter how closely its metadata aliases. The remaining conjuncts are
/// defense-in-depth over the stamped shape (all must hold):
/// - !is_reverse: the marker describes the forward half only.
/// - ingress_ifindex == 0: TUN-origin has no ingress binding to record
///   (#4983's HOST-OUTBOUND population).
/// - tunnel_endpoint_id != 0: the flow egresses a tunnel.
/// - policy_counter_idx == 0: self-originated runs no policy match (#6224).
///
/// Lifecycle notes: TUN-origin never promotes (refused — promotion would
/// re-tag the marker away), and demotion preserves its node-local provenance.
/// Transient local seeds likewise remain local through demotion and refresh;
/// their origin predicates and demotion markers keep them out of HA export.
/// Every other origin — ForwardFlow/ReverseFlow (MISS installs, the spoof-plant
/// shape), SyncImport/SharedMaterialize/WorkerLocalImport/SharedPromote
/// (HA-synced family, incl. the legacy alias), and LocalMiss — follows the
/// normal policy revalidation gates.
pub(super) fn tun_origin_forward(
    decision: &SessionDecision,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
) -> bool {
    origin == SessionOrigin::TunOrigin
        && !metadata.is_reverse
        && metadata.ingress_ifindex == 0
        && decision.resolution.tunnel_endpoint_id != 0
        && metadata.policy_counter_idx == 0
}

/// #10808: the reverse half of #10038 Part C / #10630. A TUN-origin REVERSE
/// hit declines PBR revalidation for the same reason the forward does:
/// self-originated runs no PBR admission, so there is no admitting route
/// identity to re-derive. The builders stamp their tunnel instance's
/// installing-table identity (the registry validates it on each re-resolve)
/// alongside their table-scoped reverse resolution, so a stale
/// forwarding-generation refresh can resolve in the tunnel's instance rather
/// than accidentally falling back to the default table. This does not create
/// an admitting PBR identity; the decline covers both default and VRF pairs.
/// `TunOrigin` is positive provenance (stamped only by the two TUN-origin
/// builders, never a peer wire import), so origin + direction names exactly
/// the synthesized solicited-reply halves — ordinary (non-TUN-origin) reverses
/// revalidate unchanged.
pub(super) fn tun_origin_reverse(metadata: &SessionMetadata, origin: SessionOrigin) -> bool {
    origin == SessionOrigin::TunOrigin && metadata.is_reverse
}

/// #10038 Part B: may this reverse LocalDelivery HIT skip the host-inbound
/// and junos-host NEW-session gates as a solicited reply?
///
/// True iff the hit entry's FORWARD companion exists and is TUN-originated
/// (`tun_origin_forward`) — i.e. the firewall itself sent the request this
/// reply answers. The companion key derivation is byte-identical to #9604's
/// (`reverse_session_key` on the hit key + nat), and the lookup order is
/// local-first (GRE UpsertLocal + pre-installed shapes) then shared
/// (WG shared-only production shape, where the forward never materializes
/// locally). A local hit DECIDES (a non-marker local forward fails closed
/// without consulting shared — local shadows). Lone reverse (no forward
/// anywhere) fails closed, per the #9604 lone-reverse philosophy.
/// Callers keep the lo0 packet filter, TTL, and input-filter gates: only the
/// two NEW-session gates (host-inbound admission, junos-host policy) are
/// skipped, matching Junos (self-originated + solicited replies run no
/// policy). Precedence: revalidation runs BEFORE the HIT arm, so a C-revoke
/// always wins over a B-exempt (fail-closed on any divergence).
pub(super) fn tun_origin_reverse_exempt(
    sessions: &SessionTable,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    rev_key: &SessionKey,
    rev_nat: NatDecision,
) -> bool {
    let fwd_key = crate::session::reverse_session_key(rev_key, rev_nat);
    if fwd_key == *rev_key {
        return false;
    }
    if let Some((decision, metadata, origin)) = sessions.entry_with_origin_quiet(&fwd_key) {
        return tun_origin_forward(&decision, &metadata, origin);
    }
    match crate::afxdp::shared_ops::lookup_shared_session(shared_sessions, &fwd_key) {
        Some(entry) => tun_origin_forward(&entry.decision, &entry.metadata, entry.origin),
        None => false,
    }
}

/// #10582: derive a zone-policy verdict without a local session entry.
///
/// A keep-transient synced hit can deliberately purge both the local and
/// shared rows before the established-hit policy stage runs. The tuple,
/// decision, metadata, and arrival identity still determine the same zone
/// policy verdict as the ordinary forward arm; only stamping and teardown are
/// unavailable. A non-permit verdict therefore returns a revocation with no
/// canonical key, which tells the caller to drop this packet without touching
/// session or NAT state.
#[cold]
#[inline(never)]
fn sessionless_zone_policy_verdict(
    forwarding: &ForwardingState,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    from_source: FromZoneSource,
    origin: SessionOrigin,
    now_ns: u64,
    // #12867: the resolver's identity-checked ORIGINAL tuple for a translated
    // forward-wire alias (`source_nat_validation_key`, #12187). Without it a
    // translated arrival has no policy identity — see below.
    policy_source_key: Option<&SessionKey>,
    dpi_state: Option<(u16, bool, crate::dpi::InlineHostBuf)>,
) -> Option<PolicyRevocation> {
    // The caller supplies authoritative FORWARD data. A reverse hit never
    // reaches this helper with its swapped row; the reverse arm resolves its
    // companion first, preserving #9604's direction invariant.
    if decision.resolution.disposition == super::ForwardingDisposition::LocalDelivery
        || tun_origin_forward(&decision, metadata, origin)
        || forwarding
            .policy
            .icmp_verdict_may_depend_on_type(meta.protocol)
    {
        return None;
    }
    // #12867: zone policy judges the ORIGINAL pre-SNAT source (Junos order,
    // #9382). A sessionless translated alias carries the public translated
    // source on the wire; only the resolver's identity-checked original key —
    // matched through HA session identity and SNAT provenance — may stand in
    // for it. A translated arrival with no authenticated original fails
    // CLOSED: drop the packet rather than judge, permit, or deny against the
    // public tuple, which is not a policy identity.
    let Some(source_key) = policy_source_key.or_else(|| {
        (!arrival_carries_translated_source(decision.nat, flow)).then_some(&flow.forward_key)
    }) else {
        return Some(PolicyRevocation {
            canonical_key: None,
            decision,
            metadata: metadata.clone(),
            origin,
            reason: PolicyRevocationReason::ZonePolicy,
            allocation_conflict: false,
        });
    };
    let input = PolicyJudgmentInput {
        decision,
        metadata: metadata.clone(),
        protocol: meta.protocol,
        src_ip: source_key.src_ip,
        dst_ip: flow.dst_ip,
        src_port: source_key.src_port,
        dst_port: flow.forward_key.dst_port,
        from_source,
        now_ns,
        dpi_state,
    };
    match zone_policy_deny_on_session_hit(forwarding, &input) {
        ZonePolicyJudgment::Permit
        | ZonePolicyJudgment::Decline
        | ZonePolicyJudgment::PendingAppId => None,
        ZonePolicyJudgment::Revoke => Some(PolicyRevocation {
            canonical_key: None,
            decision: input.decision,
            metadata: input.metadata,
            origin,
            reason: PolicyRevocationReason::ZonePolicy,
            allocation_conflict: false,
        }),
    }
}

/// #9604/#10582: from-zone source for a reverse-triggered forward-pair
/// judgment, derived from the FORWARD companion's provenance — never from
/// the triggering reply packet, which arrives on the flow's egress side and
/// whose arrival zone is the wrong answer. The single helper shared by the
/// Stale arm and the #10582 NoLocalEntry arm so the two can never disagree.
///
/// Locally-authored ingress identities resolve live through the ledger;
/// peer-authored or fabric identities (#6928, #7096) use the recorded zone.
/// Returns `None` (decline) only for the impossible `ReverseFlow` companion
/// origin, with loud accounting matching the Stale arm.
fn reverse_companion_from_source(
    sessions: &mut SessionTable,
    fwd_origin: SessionOrigin,
    fwd_metadata: &SessionMetadata,
) -> Option<FromZoneSource> {
    match fwd_origin {
        SessionOrigin::ForwardFlow
        | SessionOrigin::LocalMiss
        | SessionOrigin::MissingNeighborSeed
            if !fwd_metadata.fabric_ingress =>
        {
            Some(FromZoneSource::LiveIfindex {
                ifindex: fwd_metadata.ingress_ifindex as i32,
                vlan: fwd_metadata.ingress_vlan_id,
            })
        }
        SessionOrigin::ForwardFlow
        | SessionOrigin::LocalMiss
        | SessionOrigin::MissingNeighborSeed
        | SessionOrigin::SyncImport
        | SessionOrigin::SyncLiveness
        | SessionOrigin::SharedMaterialize
        | SessionOrigin::SharedPromote
        | SessionOrigin::WorkerLocalImport
        | SessionOrigin::TunOrigin
        | SessionOrigin::FabricPuntSeed => {
            Some(FromZoneSource::RecordedZone(fwd_metadata.ingress_zone))
        }
        SessionOrigin::ReverseFlow => {
            sessions.note_policy_revalidation_loud_decline();
            debug_assert!(false, "9604: forward companion has ReverseFlow origin");
            None
        }
    }
}

/// #9604: the reverse companion's half of GATE 1 — judge the stale reverse hit
/// by its FORWARD companion, never by the reverse pair.
///
/// The reverse entry carries swapped zones and no ingress identity (#4983), so
/// none of its fields may enter the verdict. Everything evaluated comes from
/// the forward companion entry: its wire tuple and protocol, its NAT (the
/// post-translation destination, #9382), its egress, and its from-zone source
/// — the forward entry's recorded ingress zone whenever the entry was admitted
/// off the fabric (its stamped identity is (0, 0), #7096) or carries
/// peer-authored provenance, otherwise the recorded admitting identity
/// live-resolved. Uses nothing from the triggering packet — not its tuple,
/// not its protocol, not its arrival interface (authority already established
/// the packet is the session's owner before this runs).
///
/// Policy stamping is HIT-ONLY: on PERMIT only the hit (reverse) entry is
/// marked. When a stale forward FIB route is resolved and permitted, that
/// route resolution is persisted without stamping the forward policy verdict;
/// the forward half retains its existing policy freshness semantics.
pub(in crate::afxdp) fn resolve_current_forward_companion(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    fwd_key: &SessionKey,
    fwd_decision: SessionDecision,
    fwd_metadata: &SessionMetadata,
    packet_fabric_ingress: bool,
    fabric_link_ingress: bool,
    now_secs: u64,
    ingress_ifindex: i32,
    ha_startup_grace_until_secs: u64,
) -> ForwardingResolution {
    let flow = SessionFlow {
        src_ip: fwd_key.src_ip,
        dst_ip: fwd_key.dst_ip,
        forward_key: fwd_key.clone(),
    };
    let resolution_target = resolution_target_for_session(&flow, fwd_decision);
    let looked_up = lookup_forwarding_resolution_for_session_without_cache(
        forwarding,
        dynamic_neighbors,
        &flow,
        fwd_decision,
    )
    .resolution;
    let looked_up = prefer_local_forward_candidate_for_fabric_ingress_for_flow(
        forwarding,
        ha_state,
        dynamic_neighbors,
        now_secs,
        packet_fabric_ingress,
        Some(&flow.forward_key),
        resolution_target,
        install_table_name_for_session(forwarding, fwd_decision, resolution_target),
        looked_up,
    );
    let enforced = enforce_session_ha_resolution(
        forwarding,
        ha_state,
        now_secs,
        looked_up,
        ingress_ifindex,
        ha_startup_grace_until_secs,
    );
    redirect_session_via_fabric_if_needed(
        forwarding,
        enforced,
        fabric_link_ingress,
        fwd_metadata.ingress_zone,
    )
}

fn reverse_hit_zone_policy(
    conntrack_v4_fd: std::os::raw::c_int,
    conntrack_v6_fd: std::os::raw::c_int,
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    shared_sessions: Option<&crate::afxdp::shared_ops::ShardedSharedSessions>,
    session_key: &SessionKey,
    gate: PolicyGateAnswer,
    reverse_current: PolicyGateCurrent,
    _packet_fabric_ingress: bool,
    _fabric_link_ingress: bool,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    now_ns: u64,
    now_secs: u64,
    _ingress_ifindex: i32,
    ha_startup_grace_until_secs: u64,
    fallback_decision: SessionDecision,
    meta: UserspaceDpMeta,
) -> Option<PolicyRevocation> {
    let PolicyGateAnswer {
        target: rev_target,
        force_cold: rev_force_cold,
        fail_closed_decline: rev_fail_closed_decline,
        fail_closed_icmp: rev_fail_closed_icmp,
        ..
    } = gate;
    let rev_canonical = match &rev_target {
        PolicyRevalidationTarget::Fresh => sessions.revalidation_canonical_key(session_key)?,
        PolicyRevalidationTarget::NoLocalEntry => {
            // A reverse row can only be judged through an authoritative
            // FORWARD companion (#9604). Reconstruct its key with the
            // reverse hit's own NAT decision, then use the companion's actual
            // decision/metadata/origin to build the sessionless input.
            let fwd_key = crate::session::reverse_session_key(session_key, fallback_decision.nat);
            if fwd_key == *session_key {
                sessions.note_policy_revalidation_loud_decline();
                debug_assert!(false, "9604: reverse_session_key inversion is degenerate");
                return None;
            }
            let Some((mut fwd_decision, fwd_metadata, fwd_origin, fwd_generation)) =
                sessions.entry_with_origin_and_forwarding_generation_quiet(&fwd_key)
            else {
                // Lone reverse: no forward egress/NAT/zone context exists.
                // Keep this legitimate #9604 population alive; this accepted
                // residual is pinned by
                // `lone_reverse_companion_reaching_revalidation_is_declined_9604`.
                return None;
            };
            if fwd_metadata.is_reverse {
                sessions.note_policy_revalidation_loud_decline();
                debug_assert!(false, "9604: forward companion slot holds a reverse entry");
                return None;
            }
            if fwd_decision.resolution.disposition == super::ForwardingDisposition::LocalDelivery
                || tun_origin_forward(&fwd_decision, &fwd_metadata, fwd_origin)
            {
                return None;
            }
            let forward_companion_fenced = sessions.policy_revalidation_fenced(&fwd_key);
            let forward_route_stale = sessions.forwarding_resolution_is_stale(fwd_generation);
            let mut stored_pair_only = false;
            let mut forward_companion_unresolvable = false;
            if forward_route_stale {
                let current_fwd_resolution = resolve_current_forward_companion(
                    forwarding,
                    ha_state,
                    dynamic_neighbors,
                    &fwd_key,
                    fwd_decision,
                    &fwd_metadata,
                    fwd_metadata.fabric_ingress,
                    false,
                    now_secs,
                    fwd_metadata.ingress_ifindex as i32,
                    ha_startup_grace_until_secs,
                );
                if resolution_is_locally_forwarding(current_fwd_resolution) {
                    fwd_decision.resolution = current_fwd_resolution;
                } else if current_fwd_resolution.disposition == ForwardingDisposition::LocalDelivery
                {
                    // The prior entry was transit; judge that stored pair
                    // rather than treating today's LocalDelivery route as
                    // policy authority.
                    stored_pair_only = true;
                } else if current_fwd_resolution.disposition
                    == ForwardingDisposition::FabricRedirect
                {
                    // Continue to judge the recorded policy egress below; the
                    // transport route is not the forward flow's policy zone.
                    fwd_decision.resolution = current_fwd_resolution;
                } else {
                    // Judge the stored forward pair when the current route is
                    // non-forwarding. Permit keeps it without persisting this
                    // stale resolution; a non-permit revokes.
                    stored_pair_only = true;
                    forward_companion_unresolvable =
                        current_fwd_resolution.disposition == ForwardingDisposition::NoRoute;
                }
            }
            let reverse_has_intent = !matches!(reverse_current, PolicyGateCurrent::NonLocal);
            if forwarding
                .policy
                .icmp_verdict_may_depend_on_type(fwd_key.protocol)
            {
                return if rev_fail_closed_icmp || (reverse_has_intent && forward_companion_fenced)
                {
                    revocation_for_hit(sessions, &fwd_key)
                } else {
                    None
                };
            }
            let from_source = reverse_companion_from_source(sessions, fwd_origin, &fwd_metadata)?;
            let fwd_flow = SessionFlow {
                src_ip: fwd_key.src_ip,
                dst_ip: fwd_key.dst_ip,
                forward_key: fwd_key.clone(),
            };
            let mut fwd_meta = meta;
            fwd_meta.protocol = fwd_key.protocol;
            let rev_dpi_state = super::dpi_stage::resolve_session_dpi_state_for_revalidation(
                sessions,
                shared_sessions,
                &fwd_key,
                Some(session_key),
            );
            if !forward_route_stale {
                let mut revocation = sessionless_zone_policy_verdict(
                    forwarding,
                    fwd_decision,
                    &fwd_metadata,
                    &fwd_flow,
                    fwd_meta,
                    from_source,
                    fwd_origin,
                    now_ns,
                    // #12867: no identity-checked original is needed here —
                    // `fwd_flow` is built from the companion's own key, so
                    // the translated-arrival predicate below only fires when
                    // the companion row itself is keyed on its translated
                    // tuple, which must fail closed rather than be judged.
                    None,
                    rev_dpi_state,
                )?;
                // The local forward companion is authoritative, so this uses
                // the ordinary pair-revocation shape rather than drop-only.
                revocation.canonical_key = Some(fwd_key);
                return Some(revocation);
            }
            let input = PolicyJudgmentInput {
                decision: fwd_decision,
                metadata: fwd_metadata.clone(),
                protocol: fwd_key.protocol,
                src_ip: fwd_key.src_ip,
                dst_ip: fwd_key.dst_ip,
                src_port: fwd_key.src_port,
                dst_port: fwd_key.dst_port,
                from_source,
                now_ns,
                dpi_state: rev_dpi_state,
            };
            return match zone_policy_deny_on_session_hit(forwarding, &input) {
                ZonePolicyJudgment::PendingAppId => {
                    sessions.mark_dpi_pending_appid(&fwd_key);
                    None
                }
                ZonePolicyJudgment::Permit => {
                    if !stored_pair_only
                        && input.decision.resolution.disposition
                            != ForwardingDisposition::FabricRedirect
                    {
                        let owner_rg_id = crate::afxdp::forwarding::owner_rg_for_resolution(
                            forwarding,
                            input.decision.resolution,
                        );
                        // #14318: the judged resolution is the CURRENT
                        // forward route; its live egress zone is the pair's
                        // new egress (fabric already excluded above).
                        let new_zone =
                            if resolution_is_locally_forwarding(input.decision.resolution) {
                                // #17027: the judged to-zone, via the sole rule
                                // (FabricRedirect already excluded above).
                                Some(super::hit_policy::hit_egress_zone_for(
                                    forwarding,
                                    input.metadata.egress_zone,
                                    input.decision,
                                ))
                            } else {
                                None
                            };
                        sessions.revalidate_forwarding_resolution_with_egress_zone(
                            &fwd_key,
                            input.decision.resolution,
                            Some(owner_rg_id),
                            new_zone,
                        );
                    }
                    None
                }
                ZonePolicyJudgment::Decline
                    if forward_companion_unresolvable && reverse_has_intent =>
                {
                    revocation_for_hit(sessions, &fwd_key)
                }
                ZonePolicyJudgment::Decline => None,
                ZonePolicyJudgment::Revoke => Some(PolicyRevocation {
                    canonical_key: Some(fwd_key),
                    decision: input.decision,
                    metadata: input.metadata,
                    origin: fwd_origin,
                    reason: PolicyRevocationReason::ZonePolicy,
                    allocation_conflict: false,
                }),
            };
        }
        PolicyRevalidationTarget::Stale(k) => k.clone(),
    };
    let (rev_decision, _, _) = sessions.entry_with_origin(&rev_canonical)?;
    let fwd_key = crate::session::reverse_session_key(&rev_canonical, rev_decision.nat);
    let reverse_has_intent = !matches!(reverse_current, PolicyGateCurrent::NonLocal);
    // Whether the reverse row itself needs a cold walk (Fresh-forced, or any
    // stale). Combined with intent for the inconsistent-companion arms below.
    let reverse_row_needs_cold =
        rev_force_cold || matches!(rev_target, PolicyRevalidationTarget::Stale(_));
    // Bound once: the no-companion positions below fence LiveEgress
    // reverses too (a Live row retains a recorded Permit).
    let rev_kind = sessions.policy_revalidation_kind(&rev_canonical);
    // #9604 degenerate inversion (key maps to itself): fail closed iff locally-forwarding + cold-needed — no claim this population is impossible.
    if fwd_key == rev_canonical {
        sessions.note_policy_revalidation_loud_decline();
        debug_assert!(false, "9604: reverse_session_key inversion is degenerate");
        return if reverse_has_intent && reverse_row_needs_cold {
            revocation_for_hit(sessions, session_key)
        } else {
            None
        };
    }
    // A fresh reverse entry is not enough when its forward companion's FIB
    // stamp is stale: the reply must judge the current forward pair.
    // Preserve #10635's provenance fence: stale `Unvalidated` has no recorded
    // Permit and must not manufacture a DENY (#8618).
    let fwd_companion = sessions.entry_with_origin_and_forwarding_generation_quiet(&fwd_key);
    let companion_forwarding_stale = reverse_has_intent
        && fwd_companion.as_ref().is_some_and(|(_, _, _, generation)| {
            sessions.forwarding_resolution_is_stale(*generation)
        });
    // The companion's forwarding generation is checked independently of its
    // policy provenance, including for `LiveEgress`.
    let companion_needs_live = if reverse_has_intent {
        match &fwd_companion {
            Some((fwd_decision, _, _, _)) => {
                fwd_decision.resolution.disposition == ForwardingDisposition::FabricRedirect
                    || sessions.policy_revalidation_fenced(&fwd_key)
            }
            // No forward companion: fence a FENCED or Live reverse row. A
            // never-validated reverse has no recorded Permit to protect.
            None => {
                sessions.policy_revalidation_fenced(&rev_canonical)
                    || matches!(rev_kind, PolicyRevalidationKind::LiveEgress)
            }
        }
    } else {
        false
    };
    let force_reverse_cold = rev_force_cold || companion_needs_live || companion_forwarding_stale;
    // Inconsistent-companion arms fail closed when the reverse packet would
    // locally forward and its own row needs cold, or the companion itself
    // demands live. A FIB-stale LiveEgress companion with a non-forwarding
    // current route instead judges the STORED pair without persisting that
    // route or stamping either row: deny/reject revokes; Permit keeps. A
    // NoRoute companion is the explicit fail-closed exception to soft Decline.
    let reverse_inconsistent_fail_closed =
        (reverse_has_intent && reverse_row_needs_cold) || companion_needs_live;
    // Do not skip a fresh reverse policy entry while its forward AppID label
    // is stale: the earlier conntrack attempt may have failed.
    if matches!(rev_target, PolicyRevalidationTarget::Fresh)
        && !force_reverse_cold
        && !sessions.app_id_catalog_stale(&fwd_key)
    {
        return None;
    }
    let Some((mut fwd_decision, fwd_metadata, fwd_origin, _)) = fwd_companion else {
        // A locally-forwarding reverse hit with no companion is not allowed
        // to retain a recorded Permit or take the old reverse Decline arm.
        // #9604: no tuple synthesis — zones would degrade to recorded-swapped with no live ledger.
        // #10635: ...unless the reverse row itself never earned one.
        let reverse_fenced = sessions.policy_revalidation_fenced(&rev_canonical)
            || matches!(rev_kind, PolicyRevalidationKind::LiveEgress);
        return if reverse_fenced && reverse_inconsistent_fail_closed {
            revocation_for_hit(sessions, session_key)
        } else {
            None
        };
    };
    if fwd_metadata.is_reverse {
        sessions.note_policy_revalidation_loud_decline();
        debug_assert!(false, "9604: forward companion slot holds a reverse entry");
        return if reverse_inconsistent_fail_closed {
            revocation_for_hit(sessions, session_key)
        } else {
            None
        };
    }
    if fwd_decision.resolution.disposition == ForwardingDisposition::LocalDelivery {
        return if reverse_inconsistent_fail_closed {
            revocation_for_hit(sessions, session_key)
        } else {
            None
        };
    }
    if tun_origin_forward(&fwd_decision, &fwd_metadata, fwd_origin) {
        return None;
    }
    // #10507 reverse-first fence: resolve the current forward companion from
    // the local FIB plus HA/lease snapshot when its policy provenance is
    // recorded/non-live OR its cached route generation is stale. This applies
    // to LiveEgress too: reverse-only traffic must not judge an old route and
    // refresh the reverse row while leaving the forward row on the old FIB.
    let stored_fwd_kind = sessions.policy_revalidation_kind(&fwd_key);
    let companion_fib_stale_live = companion_forwarding_stale
        && matches!(stored_fwd_kind, PolicyRevalidationKind::LiveEgress)
        && fwd_decision.resolution.disposition != ForwardingDisposition::FabricRedirect;
    let mut stored_pair_only = false;
    let mut companion_unresolvable = false;
    if reverse_has_intent
        && (fwd_decision.resolution.disposition == ForwardingDisposition::FabricRedirect
            || !matches!(stored_fwd_kind, PolicyRevalidationKind::LiveEgress)
            || companion_forwarding_stale)
    {
        let current_fwd_resolution = resolve_current_forward_companion(
            forwarding,
            ha_state,
            dynamic_neighbors,
            &fwd_key,
            fwd_decision,
            &fwd_metadata,
            fwd_metadata.fabric_ingress,
            false,
            now_secs,
            fwd_metadata.ingress_ifindex as i32,
            ha_startup_grace_until_secs,
        );
        if resolution_is_locally_forwarding(current_fwd_resolution) {
            fwd_decision.resolution = current_fwd_resolution;
        } else if current_fwd_resolution.disposition == ForwardingDisposition::FabricRedirect {
            // Redirect retention (plan §4.2.4/§4.3, any origin): the companion
            // is still peer-owned *for the forward's own recorded context*.
            // Admit without revoking, stamp nothing, authorize no local TX
            // here. Cell 1 phase 1 pins SyncImport retention (#7770).
            return None;
        } else if companion_fib_stale_live {
            // Judge the STORED forward pair, without persisting this
            // non-forwarding resolution or stamping the reverse row.
            companion_unresolvable =
                current_fwd_resolution.disposition == ForwardingDisposition::NoRoute;
            stored_pair_only = true;
        } else {
            // FabricRedirect and non-Live provenance retain the pre-existing
            // fail-closed revoke behavior on an unresolvable current egress.
            return revocation_for_hit(sessions, session_key);
        }
    }
    let from_source = match reverse_companion_from_source(sessions, fwd_origin, &fwd_metadata) {
        Some(from_source) => from_source,
        // Helper returns None only for ReverseFlow origin (exhaustive match:
        // every other origin yields LiveIfindex or RecordedZone). Preserve
        // master's fail-closed hardening for that arm.
        None => {
            return if reverse_inconsistent_fail_closed {
                revocation_for_hit(sessions, session_key)
            } else {
                None
            };
        }
    };
    let input = PolicyJudgmentInput {
        decision: fwd_decision.clone(),
        metadata: fwd_metadata.clone(),
        protocol: fwd_key.protocol,
        src_ip: fwd_key.src_ip,
        dst_ip: fwd_key.dst_ip,
        src_port: fwd_key.src_port,
        dst_port: fwd_key.dst_port,
        from_source,
        now_ns,
        dpi_state: super::dpi_stage::resolve_session_dpi_state_for_revalidation(
            sessions,
            shared_sessions,
            &fwd_key,
            Some(session_key),
        ),
    };
    if forwarding
        .policy
        .icmp_verdict_may_depend_on_type(input.protocol)
    {
        // Type-dependent ICMP cannot be rejudged without packet type. A
        // FIB-stale LiveEgress companion does not exempt the reverse row's
        // own #10507 fence: a fenced reverse (RecordedEgress or
        // fresh-Unvalidated) revokes like the parent.
        return if rev_fail_closed_icmp || companion_needs_live {
            revocation_for_hit(sessions, session_key)
        } else {
            None
        };
    }
    match zone_policy_deny_on_session_hit(forwarding, &input) {
        ZonePolicyJudgment::PendingAppId => {
            sessions.mark_dpi_pending_appid(&fwd_key);
            None
        }
        ZonePolicyJudgment::Permit => {
            if stored_pair_only {
                return None;
            }
            // #10507: reverse evidence does not stamp the forward policy
            // provenance. It does, however, persist a FIB-stale companion's
            // newly resolved route so reply-only streams do not repeat a full
            // route lookup and judgment on every packet.
            if companion_forwarding_stale {
                // #18531: a FabricRedirect keeps the recorded owner RG.
                let owner_rg_id = crate::afxdp::forwarding::persisted_owner_rg_for_resolution(
                    forwarding,
                    input.decision.resolution,
                );
                // #14318: move the pair's egress zone with the persisted
                // route. FabricRedirect keeps its recorded zone (the
                // transport zone is not the flow's); others use live egress.
                let new_zone = if resolution_is_locally_forwarding(input.decision.resolution)
                    || input.decision.resolution.disposition
                        == ForwardingDisposition::FabricRedirect
                {
                    // #17027: the judged to-zone, via the sole rule.
                    Some(super::hit_policy::hit_egress_zone_for(
                        forwarding,
                        fwd_metadata.egress_zone,
                        input.decision,
                    ))
                } else {
                    None
                };
                sessions.revalidate_forwarding_resolution_with_egress_zone(
                    &fwd_key,
                    input.decision.resolution,
                    owner_rg_id,
                    new_zone,
                );
            }
            sessions.mark_policy_revalidated(
                &rev_canonical,
                policy_kind_for_resolution(input.decision.resolution),
            );
            if sessions.app_id_catalog_stale(&fwd_key) {
                // Worker installs publish a FORWARD conntrack row only, so a
                // reverse hit reconciles that forward label once per catalog
                // epoch rather than once per newly stale session.
                let app_id = forwarding.app_catalog.lookup_admitted(
                    fwd_key.protocol,
                    fwd_key.src_port,
                    fwd_key.dst_port,
                    false,
                    fwd_decision.nat.rewrite_dst_port,
                );
                if crate::afxdp::bpf_map::restamp_bpf_conntrack_app_id(
                    conntrack_v4_fd,
                    conntrack_v6_fd,
                    &fwd_key,
                    app_id,
                ) {
                    sessions.mark_app_id_catalog_current(&fwd_key);
                }
            }
            None
        }
        ZonePolicyJudgment::Decline
            if rev_fail_closed_decline || companion_needs_live || companion_unresolvable =>
        {
            revocation_for_hit(sessions, session_key)
        }
        ZonePolicyJudgment::Decline => None,
        ZonePolicyJudgment::Revoke => Some(PolicyRevocation {
            canonical_key: Some(fwd_key),
            decision: fwd_decision,
            metadata: fwd_metadata,
            origin: fwd_origin,
            reason: PolicyRevocationReason::ZonePolicy,
            allocation_conflict: false,
        }),
    }
}

/// The cold half. `#[cold] #[inline(never)]` because it runs at most once per
/// session per config generation: keeping it out of line leaves the caller's
/// common path a compare, a hash and two branches.
///
/// The re-stamp happens on the PERMIT exit ONLY, and that asymmetry is
/// deliberate and identical in spirit to #7212's.
///
/// On PERMIT it is the whole point: the session keeps its entry — including its
/// NAT translation, since a purged-and-recreated permitted SNAT flow reinstalls
/// on a DIFFERENT translated port and breaks — and must not re-derive the same
/// verdict on every later packet of this generation.
///
/// On a non-PERMIT verdict (`Deny` or `Reject`, #9381) the caller REVOKES, so
/// normally there is no entry left to stamp. A stamp would matter only if the
/// teardown did NOT take, and in exactly that case it is a fail-OPEN: the
/// session would read "already judged under the live generation" and be
/// FORWARDED for the rest of the generation under a policy that does not permit
/// it. Unstamped, the next packet re-derives the same verdict and drops. Same
/// failure, fail-CLOSED instead of fail-OPEN.
#[cold]
#[inline(never)]
pub(super) fn zone_policy_deny_on_session_hit(
    forwarding: &ForwardingState,
    input: &PolicyJudgmentInput,
) -> ZonePolicyJudgment {
    let egress_ifindex = input.decision.resolution.egress_ifindex;
    // The FROM-zone comes from the judgment input's explicit source — never from
    // the triggering packet on the reverse path (#9604), where the reply arrives
    // on the flow's egress side and its arrival zone is the wrong answer.
    //
    // `LiveIfindex` resolves a locally-authored ingress identity live through
    // the ledger, symmetric with the to-zone, which has always been resolved
    // live from the stored egress (#9384: a commit that moves an interface
    // BETWEEN ZONES is caught on this arm). Go's commit-time invalidation cannot
    // cover it either: it compares policy match/action text and
    // referenced-object fingerprints and never diffs zone MEMBERSHIP.
    //
    // `RecordedZone` carries a peer-authored or fabric identity whose interface
    // number is meaningless locally (#6928) but whose zone id is
    // cluster-consistent: it is used as-is. Fabric arrivals on the FORWARD path
    // construct this source from the entry's recorded zone for the same reason
    // the old override did — the fabric link's zone is structurally not the
    // flow's.
    //
    // #9383: the live resolution goes through `resolve_ingress_logical_ifindex`.
    // Keying `ifindex_to_zone_id` on the raw physical index would reintroduce the
    // logical-vs-physical defect on a trunk, and this is the site that would make
    // it a revocation rather than a mis-attribution.
    // #9604 meets #7770: a `FabricRedirect` entry's stored egress names the
    // fabric TRANSPORT, not the flow's egress. The punt seed's resolution
    // points at the fabric parent (measured: egress_ifindex 21, ledger zone
    // 0), so the live to-zone is the "unknown" sentinel and the pair falls to
    // the default deny. Admission never evaluated that pair: the seed is
    // adjudicated on the PRE-redirect egress zone
    // (`forwarding/fabric.rs::fabric_punt_seed_metadata`) and records it as
    // `egress_zone`, so the re-derivation judges the recorded zone — the same
    // pair the permit came from. Judging the transport instead revoked the
    // seed on the peer's first RETURN (and would on the next forward packet
    // too): `fabric_punt_seed_admits_the_peers_return_7770` fails with
    // (from lan, to 0). A recorded 0 evaluates exactly as the live 0 it
    // replaces (default policy, #3110), so entries that were never adjudicated
    // keep today's verdict.
    // #17027: the shared query builder applies `hit_policy::hit_egress_zone_for`
    // as the sole to-zone rule. This site resolves its from-zone through the
    // ledger walk below because the Decline arms depend on that walk.
    let (from_id, _live_to_id) = match input.from_source {
        FromZoneSource::LiveIfindex { ifindex, vlan } => {
            let arrival_logical =
                resolve_ingress_logical_ifindex(forwarding, ifindex, vlan).unwrap_or(ifindex);
            if arrival_logical == 0 {
                return ZonePolicyJudgment::Decline;
            }
            zone_pair_ids_for_flow_with_override(forwarding, arrival_logical, None, egress_ifindex)
        }
        FromZoneSource::RecordedZone(z) => {
            zone_pair_ids_for_flow_with_override(forwarding, 0, Some(z), egress_ifindex)
        }
        // #17027: revalidation inputs never carry a pre-resolved zone;
        // the variant exists for the authority verdicts' builder calls.
        FromZoneSource::Resolved(z) => (z, 0),
    };
    // #9513: DECLINE on a LOOKUP FAILURE — an interface this packet has no
    // identity for — and NOT on a zone of 0.
    //
    // This arm used to be `if to_id == 0 || from_id == 0 { return None; }`, and
    // the paragraph justifying it was wrong in every clause after the first. It
    // said `ifindex_unambiguous_zone_id` is filled by `populate_egress` "only for
    // interfaces with a resolvable link-layer address", and that a MAC-less
    // IPsec `xfrmi` is therefore absent from it. Measured at this base:
    //
    //   * the map is filled by `populate_interfaces`
    //     (`forwarding_build/interfaces.rs`, the `egress_zone_claim` loop), which
    //     `populate_egress` only READS;
    //   * the fill is not conditioned on a link-layer address in any way — it
    //     reads `iface.egress_zone` corroborated by `iface.zone`, both pure
    //     config;
    //   * #6722 is the change that made a correctly-zoned xfrmi resolve to its
    //     REAL zone, so the comment restated the PRE-#6722 bug as current
    //     behaviour. It was already wrong when it was written.
    //
    // So a zero zone on a RESOLVED ifindex does not mean "the ledger cannot see
    // this interface". It means the box does not consider that ifindex to be in
    // any zone — an operator de-zone, a #7509 contested ifindex, or an
    // uncorroborated Go claim (`EgressZoneClaim::resolve` -> None). All three are
    // states in which NEW flows already fall to the default policy, so declining
    // to re-judge established ones is the asymmetry #8356 exists to remove: after
    // an operator removes an egress interface from its zone, new flows correctly
    // default-deny while existing ones keep forwarding through it indefinitely.
    //
    // THE FIX IS NOT "REVOKE ON ZERO". Zero has a fourth cause that must keep
    // declining: no egress ifindex at all — a flow with no route, or a
    // peer-synced import for an INACTIVE redundancy group, which
    // `upsert_synced` deliberately leaves at `NoRoute`/0. Revoking there would
    // tear down the whole standby population at exactly the moment of promotion.
    // The two are separable today with no new state: `egress_ifindex == 0` is
    // exactly the lookup failure, and a non-zero ifindex whose zone is 0 is
    // exactly the unzoned case.
    //
    // Past this arm a zero zone is simply EVALUATED. `evaluate_policy_result_*`
    // (#3110) refuses to match any zone-pair OR `junos-global` rule against the 0
    // sentinel and falls through to the default action — which is precisely the
    // verdict a NEW flow on that interface gets. That is why this needs no
    // "revoke" branch of its own, and why it is automatically right under both
    // postures: `default-policy deny` revokes the session, `permit-all` keeps it,
    // and in each case the established flow is treated exactly as a new one would
    // be.
    // LOOKUP-FAILURE declines (#9513), enforced here for both callers. The
    // `LiveIfindex` no-identity case already declined inside the match above; a
    // `RecordedZone` that was never zone-adjudicated (fabric-seeded or synced
    // entries without one) declines here. A nonzero identity resolving to zone 0
    // is NOT this arm — it evaluated under the default policy above.
    if egress_ifindex == 0 || matches!(input.from_source, FromZoneSource::RecordedZone(0)) {
        return ZonePolicyJudgment::Decline;
    }
    // #9382: judge the POST-TRANSLATION destination, the tuple admission judges
    // (#2345/#2358) — NOT the wire tuple the forward session is keyed on.
    //
    // The forward entry is installed on the WIRE key (`flow.forward_key`), so a
    // later forward packet of a DNAT'd flow legitimately carries the VIP. Reading
    // the destination off that key asked a DIFFERENT QUESTION from the one
    // admission answered: admission passes `policy_dst_ip` / `policy_dst_port`
    // (`poll_descriptor/mod.rs`), whose comment states they carry "the correct
    // post-translation tuple for all inbound destination translations
    // (DNAT/static-DNAT/NPTv6/NAT64)". So for every session with an inbound
    // destination translation, a permit naming the REAL server — the only rule
    // admission will match — contributed NOTHING here: the derivation compared
    // the VIP, matched nothing, fell to the default policy and REVOKED, with the
    // policy completely unchanged. That is fail-CLOSED and needs no crafted
    // config. The fail-OPEN direction exists too: a deny narrowed against the
    // real server was missed because the VIP still matched a broader permit.
    //
    // The entry's own `decision.nat` is the right source and is already in hand.
    // Only `.resolution` is re-resolved on a session hit (`session_glue/mod.rs`);
    // `.nat` is the translation the flow was ADMITTED with, which is exactly the
    // quantity admission folded into `policy_dst_ip`:
    //
    //   * DNAT / static-DNAT — `rewrite_dst` / `rewrite_dst_port` ARE the
    //     `pre_routing_dnat` values admission read;
    //   * NPTv6 inbound — `nptv6_nat` carries `rewrite_dst = internal_dst` and no
    //     port rewrite, matching `effective_resolution_target` and the wire port;
    //   * NAT64 — `Nat64State::forward_decision` carries
    //     `rewrite_dst = extracted IPv4 target`, i.e. admission's
    //     `effective_resolution_target`, and no port rewrite.
    //
    // With no destination translation both `unwrap_or` arms collapse to the wire
    // values, so every non-translated session is byte-identical to pre-#9382.
    // The SOURCE deliberately stays pre-translation (`input.src_ip`): Junos
    // evaluates policy after destination NAT and BEFORE source NAT, and admission
    // passes the pre-translation source for the same reason.
    // #17027: the query is built by the single shared builder. This site
    // is frame-INDEPENDENT, like #7212's static walk: no ICMP type/code
    // is supplied (`None`). #8618/#9386: `None` cannot manufacture a
    // false DENY, which is what makes acting on a DENY safe; Gate 1b
    // declines the case where a PERMIT could be missed. The builder is
    // handed the pre-resolved from-zone so the Decline arms above stay
    // the only place that decision is made.
    let query = super::hit_policy::hit_policy_query(
        forwarding,
        &input.metadata,
        input.decision,
        FromZoneSource::Resolved(from_id),
        super::hit_policy::JudgedSource::new(input.src_ip, input.src_port),
        input.dst_ip,
        input.dst_port,
        input.protocol,
        super::hit_policy::QueryDirection::ForwardPostDnat,
        None,
        input.now_ns,
    );
    // #9381 / #20035: check the full PolicyEvaluationResult so a provisional
    // dynamic-application Permit (`pending_appid == true`) is re-adjudicated
    // against a finalized session's known `app_id` instead of stamping fresh.
    let result = crate::policy::evaluate_policy_query(&forwarding.policy, &query);
    if !matches!(result.action, crate::policy::PolicyAction::Permit) {
        return ZonePolicyJudgment::Revoke;
    }
    if result.pending_appid {
        return super::dpi_stage::rejudge_pending_appid_for_revalidation(
            forwarding,
            &query,
            input.dpi_state,
        );
    }
    ZonePolicyJudgment::Permit
}

/// The exact stale-hit verdict exposed to sibling tests without exposing the
/// private production judgment type.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ZonePolicyVerdictForTest {
    Permit,
    Revoke,
    Decline,
}

#[cfg(test)]
pub(super) fn zone_policy_verdict_for_test(
    forwarding: &ForwardingState,
    decision: SessionDecision,
    metadata: &SessionMetadata,
    flow: &SessionFlow,
    from_source: FromZoneSource,
    now_ns: u64,
) -> ZonePolicyVerdictForTest {
    let input = PolicyJudgmentInput {
        decision,
        metadata: metadata.clone(),
        protocol: flow.forward_key.protocol,
        src_ip: flow.forward_key.src_ip,
        dst_ip: flow.dst_ip,
        src_port: flow.forward_key.src_port,
        dst_port: flow.forward_key.dst_port,
        from_source,
        now_ns,
        dpi_state: None,
    };
    match zone_policy_deny_on_session_hit(forwarding, &input) {
        ZonePolicyJudgment::Permit => ZonePolicyVerdictForTest::Permit,
        ZonePolicyJudgment::PendingAppId | ZonePolicyJudgment::Revoke => {
            ZonePolicyVerdictForTest::Revoke
        }
        ZonePolicyJudgment::Decline => ZonePolicyVerdictForTest::Decline,
    }
}

#[cfg(test)]
#[path = "policy_revalidation_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "snat_restore_rereserve_19313_tests.rs"]
mod snat_restore_rereserve_19313_tests;
