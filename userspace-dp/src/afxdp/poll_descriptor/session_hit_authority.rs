//! #9519: INGRESS AUTHORITY on an established-session hit.
//!
//! ## The defect
//!
//! `SessionKey` carries no zone and no logical ingress — the 5-tuple, the
//! tunnel discriminator and the routing domain (#7160), nothing else. The flow
//! cache DOES key on logical ingress (#5139), so a packet from a second zone
//! misses the cache and is handed to the authoritative lookup, which returns the
//! first zone's entry without asking where the packet came from. Everything
//! downstream then treated the packet as the entry's own:
//!
//! * it was FORWARDED under the entry's permit, NAT and egress, and no policy of
//!   the zone it actually arrived in was consulted;
//! * with the entry's policy stamp Fresh, nothing was checked at all;
//! * with the stamp Stale, the packet RE-DERIVED the entry — and since #9384 the
//!   re-derivation judges the pair from the packet's arrival zone. Measured on
//!   `3b24fe26e`: one TCP ACK from a `dmz` interface carrying a live `lan` tuple
//!   revoked the `lan` session (`policy_revoked_sessions = 1`, zero rows left).
//!   A foreign PERMIT re-stamped the owner's entry instead, shielding it from its
//!   own zone's narrowed policy until the next commit;
//! * #7212 had the same shape (a foreign interface's static input filter revoked
//!   the owner's session), and the host-inbound gate judged a host-bound packet
//!   by the OWNER's zone services.
//!
//! ## The rule
//!
//! A packet is the session's OWNER when it arrived in the zone that admitted the
//! session: the packet's LIVE arrival zone, resolved exactly as admission
//! resolves it (`resolve_ingress_logical_ifindex`, then `ifindex_to_zone_id`;
//! #9383), equals `metadata.ingress_zone`. Zone, not ifindex, for the reason
//! #7169's `ReverseIngress` gives: a zone spans interfaces, so a LAG member, an
//! ECMP path or a second unit in the same zone is the same authority. A reverse
//! companion records the zone the forward flow went TO, so a reply is the owner
//! exactly when it comes back from there — #7169's rule for the reverse
//! fallback, now applied to the direct hit too.
//!
//! A decapsulated GRE or WireGuard packet needs no case of its own: decap
//! rebuilds the meta with the TUNNEL's logical ifindex (`logical_ingress.rs`),
//! so it resolves to the tunnel's zone at admission and at every later hit.
//!
//! **Stamped fabric ingress is judged by its validated arrival zone.** A
//! zone-stamped arrival (#6458) names the peer-ingress zone; #10670 treats a
//! matching session zone as the owner case (the same authority as a normal
//! session hit), and a different stamp as foreign (including a peer-miss punt
//! forwarded without any peer policy verdict). An unstamped arrival on the
//! configured overlay has no validated stamp, but its owner-hit ICMP packet is
//! still checked using the session's recorded zone pair and its own ICMP type.
//!
//! An owner is the ONLY packet that re-derives the entry (#8356), which is what
//! makes the generation-only policy stamp sound: every packet that can consult
//! or write it judges from the entry's own zone. An owner-hit ICMP packet whose
//! policy may depend on its type takes a separate packet-informed check before
//! that generation gate; the session remains the owner's and is never relabeled
//! as foreign.
//!
//! ## What a FOREIGN packet gets
//!
//! It is judged by the policy of the zone it ARRIVED in, and the verdict applies
//! to THIS packet:
//!
//! * **permit** — forwarded on the entry;
//! * **deny** — dropped, counted in `foreign_authority_drops`.
//!
//! Either way it does not act on the session: no #7212 revocation, no #8356
//! re-derivation or re-stamp, no host-inbound teardown, no flow-cache seed.
//!
//! With `security flow drop-foreign-session-hits` (#16044) the permit arm
//! is removed: every non-host-bound foreign hit that its own zone permits
//! is dropped and counted in `foreign_authority_drops` (no POLICY_DENY
//! event and no denying-rule credit — no policy denied it). The deny and
//! #9384 re-zone revocation arms are unchanged — the knob never makes a
//! foreign packet act on the session. Host-bound (LocalDelivery) hits are
//! exempt: their authority plane is the arrival zone's host-inbound /
//! `junos-host` gate downstream, so dropping them here would discard
//! traffic that plane may admit under the arrival zone's own rules.
//!
//! One foreign packet MAY revoke: one that arrived on the session's own
//! admitting interface. That interface did not move between zones by itself —
//! a commit moved it — so this is #9384's case, not a spoof, and the session is
//! revoked exactly as #8356 would revoke it for an owner. The admitting
//! interface is the `(ingress_ifindex, ingress_vlan_id)` pair the session was
//! stamped with (#4983), trusted only for origins stamped from THIS node's
//! frame. An import carries the PEER's ifindex (`session_sync.rs`), a promoted
//! or replicated entry keeps that metadata, and a peer's ifindex can equal an
//! unrelated local one. A reverse companion and a fabric-seeded entry record 0
//! (#4983, #7096) and never qualify. A type-constrained ICMP verdict never
//! revokes, for #8618's reason.
//!
//! ## Why not an ordinary MISS
//!
//! The table cannot hold two sessions for one key:
//! `install_with_protocol_with_origin` REPLACES an existing key. A miss that
//! installed would overwrite the owner's entry with the foreign zone's —
//! reallocating NAT under a live flow and syncing the replacement to the peer.
//! That is a hijack, the same class of harm this change closes. Adjudicating in
//! place keeps the policy question and loses the overwrite. It is still not a
//! blanket drop: a flow whose ingress legitimately moves between permitted zones
//! (a multi-homed WAN, an asymmetric path) keeps forwarding.
//!
//! How the question is asked (one builder, `hit_policy::hit_policy_query`):
//!
//! * FORWARD — `(arrival_zone -> live egress zone)` on the
//!   POST-destination-translation tuple, as #8356 asks it (#9382). The
//!   to-zone is the LIVE resolution of the stored egress (#9384/#13924),
//!   not the entry's recorded zone: a commit that moves the egress
//!   interface into a denying zone is judged on the next hit.
//!   `FabricRedirect` is the sole exception — its stored egress names
//!   the fabric transport, so the recorded `metadata.egress_zone`
//!   remains the judged to-zone (#7770).
//! * REVERSE — the reverse pair judges the wire responder source
//!   (`flow.src_ip`), never the authenticated forward alias, and the WIRE
//!   destination. A reply's only destination translation is an un-SNAT, which
//!   admission never applies to a new flow; judging the un-translated client
//!   would let a foreign zone reach an internal host through an unnamed pool
//!   address.
//! * HOST-BOUND (`LocalDelivery`) — passed through here and judged downstream by
//!   the host-inbound gate and `junos-host` policy of the ARRIVAL zone, which is
//!   where host-bound authority lives.
//!
//! ## Residuals
//!
//! * The lookup that found the entry has already refreshed its idle time.
//!   Synced hits are materialized or promoted only after an Owner verdict
//!   (#12644), so a foreign packet cannot change what the session does.
//! * A permitted foreign packet whose entry is HA-inactive here rides the fabric
//!   redirect computed inside the lookup, which carries the entry's zone stamp.
//! * A deny drops without a reject reply, emits a limiter-bounded `POLICY_DENY`
//!   record, and leaves the session untouched.
//! * A session whose admitting interface is moved into another zone that still
//!   PERMITS it is adjudicated per packet, uncached, until it ends.
//! * A packet from a second interface in the owner's OWN zone is an owner, so
//!   #7212's static-filter revocation can still be driven from there. That is a
//!   per-interface filter question, not a zone one.

use super::hit_policy::{JudgedSource, QueryDirection, hit_policy_query, permits};
use super::policy_revalidation::{FromZoneSource, PolicyRevocation, PolicyRevocationReason};
use super::*;
use crate::policy::PolicyEvaluationResult;
use crate::session::{SessionDecision, SessionKey, SessionMetadata, SessionOrigin};

/// Attribution for an established-hit denial. Evaluation intentionally skips
/// hit counters; retain the result for its POLICY_DENY record.
///
/// #17027: `judged_from_zone`/`judged_to_zone` are the pair the shared
/// query actually judged, carried so the deny emitter names the judged
/// zones rather than re-deriving them from the session record (which
/// kept naming the recorded egress after #13924 moved the verdict to
/// the live one).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct HitPolicyDeny {
    pub(super) result: PolicyEvaluationResult,
    pub(super) policy_dst_port: u16,
    pub(super) judged_from_zone: u32,
    pub(super) judged_to_zone: u32,
}

/// Whether THIS packet may act for the session it hit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HitAuthority {
    /// Arrived in the admitting zone, or is unstamped fabric with no arrival
    /// identity (#9519). A stamped fabric arrival is an owner only when its
    /// validated zone equals the entry's admitting zone; a different stamp is
    /// foreign. The ordinary hit path applies unchanged, revalidation included.
    /// An ICMP packet whose policy is type-dependent (forward, or a reverse
    /// non-answer, #10637) is checked separately by [`owner_hit_icmp_verdict`]
    /// without changing this authority.
    Owner,
    /// Arrived in a different zone. `arrival_zone` is the live zone the packet
    /// is judged by (0 when the arrival resolves to none);
    /// `on_admitting_interface` is the #9384 re-zone case, the one foreign
    /// arrival allowed to revoke.
    Foreign {
        arrival_zone: u32,
        on_admitting_interface: bool,
    },
}

#[cfg(test)]
#[inline]
pub(super) fn session_hit_authority(
    forwarding: &ForwardingState,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    meta: UserspaceDpMeta,
    packet_fabric_ingress: bool,
    // #10670: the validated #6458 zone stamp (`ingress_zone_override` at the
    // call site), or `None` for unstamped fabric (overlay) and non-fabric
    // traffic. This is the arrival-zone proof: a stamped punt carries the
    // peer-ingress zone whether or not the peer adjudicated it.
    fabric_arrival_zone: Option<u32>,
) -> HitAuthority {
    session_hit_authority_with_logical(
        forwarding,
        metadata,
        origin,
        meta,
        None,
        packet_fabric_ingress,
        fabric_arrival_zone,
    )
}

/// #20007: QinQ-aware session-hit authority. When the caller has already
/// resolved the stacked QinQ logical unit (`logical_ingress_override`), use it
/// directly instead of re-resolving via the single-tag map (which excludes
/// stacked units and falls back to the contested unzoned parent). Also require
/// exact logical-unit equality on `on_admitting_interface` when both admitting
/// and arriving logical units are known so a sibling QinQ unit sharing the same
/// `(parent, outer_vid)` cannot masquerade as the admitting interface.
#[inline]
pub(super) fn session_hit_authority_with_logical(
    forwarding: &ForwardingState,
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    meta: UserspaceDpMeta,
    logical_ingress_override: Option<i32>,
    packet_fabric_ingress: bool,
    fabric_arrival_zone: Option<u32>,
) -> HitAuthority {
    if packet_fabric_ingress {
        // #10670: a stamped arrival is judged by its stamp, not trusted as
        // adjudicated. A peer-side session HIT was evaluated under the
        // stamp's zone and forwards here with the session's own zone, so it
        // stays Owner; a peer-side session MISS (the sync-lag window of a
        // split-RG pair) is punted unadjudicated, and when its stamp names a
        // foreign zone it is judged as that zone's — the same foreign path a
        // direct arrival takes. `on_admitting_interface` is always false
        // here: the admitting identity is a (peer) ifindex pair unknowable
        // from a zone stamp, and fabric-seeded entries record 0 (#4983).
        match fabric_arrival_zone {
            Some(zone) if zone == metadata.ingress_zone => return HitAuthority::Owner,
            Some(zone) => {
                return HitAuthority::Foreign {
                    arrival_zone: zone,
                    on_admitting_interface: false,
                };
            }
            // Unstamped overlay: no arrival identity to judge. The #9519
            // exemption stands, as at the #7169/#9384 sibling sites.
            None => return HitAuthority::Owner,
        }
    }
    let arrival_logical = logical_ingress_override.unwrap_or_else(|| {
        resolve_ingress_logical_ifindex(
            forwarding,
            meta.ingress_ifindex as i32,
            meta.ingress_vlan_id,
        )
        .unwrap_or(meta.ingress_ifindex as i32)
    });
    let arrival_zone = forwarding
        .ifindex_to_zone_id
        .get(&arrival_logical)
        .copied()
        .unwrap_or(0);
    if arrival_zone == metadata.ingress_zone {
        return HitAuthority::Owner;
    }
    HitAuthority::Foreign {
        arrival_zone,
        on_admitting_interface: arrived_on_the_admitting_interface(
            metadata,
            origin,
            meta,
            arrival_logical,
        ),
    }
}

fn arrived_on_the_admitting_interface(
    metadata: &SessionMetadata,
    origin: SessionOrigin,
    meta: UserspaceDpMeta,
    arrival_logical: i32,
) -> bool {
    let basic_match = matches!(
        origin,
        SessionOrigin::ForwardFlow | SessionOrigin::LocalMiss | SessionOrigin::MissingNeighborSeed
    ) && metadata.ingress_ifindex != 0
        && metadata.ingress_ifindex == meta.ingress_ifindex
        && metadata.ingress_vlan_id == meta.ingress_vlan_id;
    if !basic_match {
        return false;
    }
    // #20007: sibling QinQ units and single-tag units share `(parent_ifindex,
    // outer_vlan_id)`. Whenever the admitting session recorded a specific
    // logical unit (`metadata.nat_scope_ifindex`), require exact equality with
    // the packet's resolved `arrival_logical` (no wildcard when one side is
    // single-tagged and the other is QinQ).
    metadata
        .nat_scope_ifindex
        .is_none_or(|admitting_logical| admitting_logical == arrival_logical)
}

/// What the hit path does with a FOREIGN packet.
pub(super) enum ForeignHitVerdict {
    /// Forward on the entry, acting on nothing.
    Forward,
    /// Drop THIS packet; the session is untouched. Retain the verdict for the
    /// bounded POLICY_DENY event emitted by the descriptor path.
    Drop(HitPolicyDeny),
    /// The session's own admitting interface now sits in a zone that denies the
    /// flow (#9384): revoke it, through the same teardown #8356 uses.
    Revoke(PolicyRevocation),
    /// #16044: `drop_foreign_session_hits` is set, so this foreign packet is
    /// dropped even though its own zone's policy permits it. Counted as a
    /// foreign-authority drop by the descriptor path, with NO policy-deny
    /// event: no policy denied it, and the denying rule must not be credited
    /// for a knob-driven drop (the event helper credits Deny/Reject rules).
    DropForeign,
}

/// What the type-informed OWNER packet check does.
///
/// `None` means this check does not apply: the policy is type-blind, the hit is
/// a reverse companion carrying a query ANSWER (return traffic, which Junos
/// permits because the session exists and GATE 1 judges by the forward
/// companion, #10637), or the resolution is host-bound (whose authority is
/// checked by the host-inbound / `junos-host` path below). `Some` is returned
/// for a forward packet on a type-dependent ICMP policy, and for a reverse
/// companion carrying any NON-answer type — a new query riding the typeless
/// key, judged on the reverse pair with the packet's type. It deliberately
/// does not mutate the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum OwnerHitIcmpVerdict {
    Forward,
    Drop(HitPolicyDeny),
}

/// #17027: `judged_source` is the authenticated pre-SNAT source the caller
/// resolved for a FORWARD hit (the canonical key, or the resolver's
/// `source_nat_validation_key` for a translated alias). Reverse ICMP requests
/// are judged on their wire responder instead, regardless of this alias.
#[cold]
#[inline(never)]
pub(super) fn owner_hit_icmp_verdict(
    forwarding: &ForwardingState,
    metadata: &SessionMetadata,
    decision: SessionDecision,
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_frame: &[u8],
    now_ns: u64,
    judged_source: Option<&SessionKey>,
) -> Option<OwnerHitIcmpVerdict> {
    // Host-bound packets have a different authority plane (`junos-host`).
    // Transit owners are judged by their ingress identity and this packet's ICMP type using the LIVE egress zone. FabricRedirect is the exception: its stored egress is the fabric transport, so its admission zone remains authoritative (#7770).
    if decision.resolution.disposition == ForwardingDisposition::LocalDelivery {
        return None;
    }
    let source = if metadata.is_reverse {
        // #10637/#17027: reverse requests judge the REVERSE pair on wire tuples;
        // the wire source is the responder, never the translated forward alias.
        JudgedSource::new(flow.src_ip, flow.forward_key.src_port)
    } else {
        judged_source_or_wire(judged_source, flow)
    };
    // Reverse ICMP requests are new queries, even when no configured rule
    // constrains the type. The default-deny reverse pair is still policy and
    // must be consulted; only actual reply types coast on the session.
    let packet_icmp = policy_packet_icmp(packet_frame, meta);
    if metadata.is_reverse
        && matches!(
            meta.protocol,
            crate::ip_proto::PROTO_ICMP | crate::ip_proto::PROTO_ICMPV6
        )
    {
        if packet_icmp.is_some_and(|(icmp_type, _)| {
            crate::afxdp::frame::icmp_reply_type(meta.protocol, icmp_type)
        }) {
            return None;
        }
        // #10637: the reverse arm deliberately judges the REVERSE pair on
        // WIRE tuples (`ReverseWire`) — the sole direction exception.
        let query = hit_policy_query(
            forwarding,
            metadata,
            decision,
            FromZoneSource::RecordedZone(metadata.ingress_zone),
            source,
            flow.dst_ip,
            flow.forward_key.dst_port,
            meta.protocol,
            QueryDirection::ReverseWire,
            packet_icmp,
            now_ns,
        );
        return Some(match permits(&query, &forwarding.policy) {
            Ok(()) => OwnerHitIcmpVerdict::Forward,
            Err(result) => OwnerHitIcmpVerdict::Drop(HitPolicyDeny {
                result,
                policy_dst_port: query.dst_port,
                judged_from_zone: query.from_id,
                judged_to_zone: query.to_id,
            }),
        });
    }
    if !forwarding
        .policy
        .icmp_packet_verdict_may_depend_on_type(meta.protocol)
    {
        return None;
    }
    let query = hit_policy_query(
        forwarding,
        metadata,
        decision,
        FromZoneSource::RecordedZone(metadata.ingress_zone),
        source,
        flow.dst_ip,
        flow.forward_key.dst_port,
        meta.protocol,
        QueryDirection::ForwardPostDnat,
        packet_icmp,
        now_ns,
    );
    Some(match permits(&query, &forwarding.policy) {
        Ok(()) => OwnerHitIcmpVerdict::Forward,
        Err(result) => OwnerHitIcmpVerdict::Drop(HitPolicyDeny {
            result,
            policy_dst_port: query.dst_port,
            judged_from_zone: query.from_id,
            judged_to_zone: query.to_id,
        }),
    })
}

/// The source the FORWARD established-hit query judges: the caller's
/// authenticated pre-SNAT key when it supplied one, else the wire flow's own
/// source (no translation to undo). Reverse callers bypass this helper and
/// select the responder's wire source (#17027).
#[inline]
fn judged_source_or_wire(key: Option<&SessionKey>, flow: &SessionFlow) -> JudgedSource {
    match key {
        Some(key) => JudgedSource::new(key.src_ip, key.src_port),
        None => JudgedSource::new(flow.src_ip, flow.forward_key.src_port),
    }
}

/// #17027: `judged_source` is the authenticated pre-SNAT source (see
/// [`owner_hit_icmp_verdict`]); a foreign FORWARD packet on a translated
/// alias is judged by its original, a foreign REVERSE packet by the
/// wire responder.
#[cold]
#[inline(never)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn foreign_hit_verdict(
    forwarding: &ForwardingState,
    sessions: &SessionTable,
    session_key: &SessionKey,
    metadata: &SessionMetadata,
    decision: SessionDecision,
    flow: &SessionFlow,
    meta: UserspaceDpMeta,
    packet_frame: &[u8],
    arrival_zone: u32,
    on_admitting_interface: bool,
    now_ns: u64,
    judged_source: Option<&SessionKey>,
) -> ForeignHitVerdict {
    if decision.resolution.disposition == ForwardingDisposition::LocalDelivery {
        return ForeignHitVerdict::Forward;
    }
    // A reverse foreign packet is a reply: judge the wire pair as itself
    // (#10637 shape). A forward foreign packet judges the post-DNAT pair.
    let direction = if metadata.is_reverse {
        QueryDirection::ReverseWire
    } else {
        QueryDirection::ForwardPostDnat
    };
    let source = if metadata.is_reverse {
        JudgedSource::new(flow.src_ip, flow.forward_key.src_port)
    } else {
        judged_source_or_wire(judged_source, flow)
    };
    let query = hit_policy_query(
        forwarding,
        metadata,
        decision,
        FromZoneSource::Resolved(arrival_zone),
        source,
        flow.dst_ip,
        flow.forward_key.dst_port,
        meta.protocol,
        direction,
        policy_packet_icmp(packet_frame, meta),
        now_ns,
    );
    // #16044: with drop-foreign enabled, a foreign hit that its own zone
    // permits is still dropped — the permit arm is removed. The drop is
    // evaluated AFTER the policy question so a deny keeps its exact prior
    // shape (attributed Drop / #9384 Revoke); only a permit is diverted.
    let result = match permits(&query, &forwarding.policy) {
        Ok(()) => {
            if forwarding.drop_foreign_session_hits {
                return ForeignHitVerdict::DropForeign;
            }
            return ForeignHitVerdict::Forward;
        }
        Err(result) => result,
    };
    let deny = HitPolicyDeny {
        result,
        policy_dst_port: query.dst_port,
        judged_from_zone: query.from_id,
        judged_to_zone: query.to_id,
    };
    if !on_admitting_interface
        || metadata.is_reverse
        || forwarding
            .policy
            .icmp_packet_verdict_may_depend_on_type(meta.protocol)
    {
        return ForeignHitVerdict::Drop(deny);
    }
    let Some(canonical_key) = sessions.revalidation_canonical_key(session_key) else {
        return ForeignHitVerdict::Drop(deny);
    };
    // The revocation carries the judged entry's own triple (see
    // `PolicyRevocation`): reload it from the canonical key rather than
    // trusting the hit's `decision`/`metadata`, which on the NAT alias path
    // name a different tuple. A miss means the entry vanished — nothing left
    // to tear down.
    match sessions.entry_with_origin(&canonical_key) {
        Some((decision, metadata, origin)) => ForeignHitVerdict::Revoke(PolicyRevocation {
            canonical_key: Some(canonical_key),
            decision,
            metadata,
            origin,
            reason: PolicyRevocationReason::ZonePolicy,
            allocation_conflict: false,
            shared_session_id: 0,
        }),
        None => ForeignHitVerdict::Drop(deny),
    }
}

/// #19476/#20007/#20298: apply session-hit authority to a `#16217`
/// fabric-adopted hit. Derives `session_hit_may_revoke`, suppresses flow-cache
/// seeding for non-owner arrivals, gates `#19175` `deferred_owner_replay`
/// strictly on `Owner`, and returns whether the arrival has `Owner` authority.
#[cfg(test)]
#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19476: mirrors poll_descriptor adopted-hit authority state"
)]
pub(in crate::afxdp) fn apply_adopted_hit_authority(
    forwarding: &ForwardingState,
    resolved_key: crate::session::SessionKey,
    resolved_metadata: &crate::session::SessionMetadata,
    resolved_origin: crate::session::SessionOrigin,
    resolved_created: bool,
    resolved_authority_deferred: bool,
    meta: UserspaceDpMeta,
    fabric_ingress_for_session: bool,
    fabric_arrival_zone: Option<u32>,
    session_hit_may_revoke: &mut bool,
    flow_cache_install_failed: &mut bool,
    deferred_owner_replay: &mut Option<super::DeferredOwnerHitReplay>,
) {
    let _ = apply_adopted_hit_authority_with_logical(
        forwarding,
        resolved_key,
        resolved_metadata,
        resolved_origin,
        resolved_created,
        resolved_authority_deferred,
        meta,
        None,
        fabric_ingress_for_session,
        fabric_arrival_zone,
        session_hit_may_revoke,
        flow_cache_install_failed,
        deferred_owner_replay,
    );
}

#[inline]
#[expect(
    clippy::too_many_arguments,
    reason = "#19476/#20007: carries QinQ logical ingress into adopted-hit authority"
)]
pub(super) fn apply_adopted_hit_authority_with_logical(
    forwarding: &ForwardingState,
    resolved_key: crate::session::SessionKey,
    resolved_metadata: &crate::session::SessionMetadata,
    resolved_origin: crate::session::SessionOrigin,
    resolved_created: bool,
    resolved_authority_deferred: bool,
    meta: UserspaceDpMeta,
    logical_ingress_override: Option<i32>,
    fabric_ingress_for_session: bool,
    fabric_arrival_zone: Option<u32>,
    session_hit_may_revoke: &mut bool,
    flow_cache_install_failed: &mut bool,
    deferred_owner_replay: &mut Option<super::DeferredOwnerHitReplay>,
) -> bool {
    let adopted_authority = session_hit_authority_with_logical(
        forwarding,
        resolved_metadata,
        resolved_origin,
        meta,
        logical_ingress_override,
        fabric_ingress_for_session,
        fabric_arrival_zone,
    );
    let is_owner = matches!(adopted_authority, HitAuthority::Owner);
    *session_hit_may_revoke = matches!(
        adopted_authority,
        HitAuthority::Owner
            | HitAuthority::Foreign {
                on_admitting_interface: true,
                ..
            }
    );
    *flow_cache_install_failed |= !is_owner;
    if is_owner && resolved_created && resolved_authority_deferred {
        *deferred_owner_replay = Some(super::DeferredOwnerHitReplay {
            key: resolved_key,
            created: false,
            authority_deferred: true,
            promotion: None,
        });
    }
    is_owner
}

#[cfg(test)]
#[path = "session_hit_authority_tests.rs"]
mod tests;
