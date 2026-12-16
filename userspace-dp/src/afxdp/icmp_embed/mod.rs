//! Embedded ICMP error path: reverse-NAT and forwarding-resolution
//! for ICMP / ICMPv6 error packets (Time-Exceeded, Destination
//! Unreachable, etc.) whose embedded inner header matches an existing
//! session. The 8 `pub(super)` items below are the public surface
//! consumed by `afxdp/mod.rs` and `afxdp/poll_descriptor/mod.rs`.
//!
//! The 269-LOC `try_embedded_icmp_nat_match_from_frame` body has been
//! split by outer address family into private `nat_match_v4` /
//! `nat_match_v6` submodules. The 10-param
//! `embedded_icmp_return_resolution` collapses behind `NatMatchCtx`,
//! a borrow bundle threaded through all four embedded-ICMP NAT
//! match arms.
//!
//! **Return path (#19164).** An ICMP error that quotes a FORWARD packet of a
//! session goes back by the route a REPLY on that session's reverse takes.
//! - The matcher hands the matched reverse to the poll arm
//!   (`EmbeddedIcmpMatch::reply_reverse`, a `ReplyReverse`). It does so from
//!   both forward-quote arms: the forward half matched (then the reverse is
//!   probed by key), and the reverse half matched directly through the reply
//!   key.
//! - The poll arm resolves the return with
//!   `session_glue::reverse_reply_resolution`. That is the function the reply's
//!   session-hit arm calls, so the error gets every stage the reply gets: the
//!   lookup variant (#9951 leak revocation, cache-free on a stale stamp,
//!   synced, cached), the alias handoff (#18531), prefer-local, HA, the fabric
//!   composition, the retain verdict (#15958b/#16524), #19171 Stage A's live HA
//!   judgment over peer-owned connected prefixes and more-specific route
//!   preservation, and #16217.
//! - The error's arrival is mapped onto the reply's
//!   (`poll_descriptor::EmbeddedIcmpArrival`): its fabric-ingress flag, whether
//!   it came in on the fabric link (anti-loop), and the HA startup grace. It is
//!   never `fabric_adopted`: an error is not a packet the #16217 adoption gate
//!   proved.
//! - HA runs once. The reply's verdict is already HA-judged, so it replaces
//!   `finalize_embedded_icmp_resolution_parts` instead of feeding it. The
//!   #16053 owner-RG promotion and the accounting read that verdict.
//! - Everything else still finalizes the matched resolution: a quote of a reply
//!   packet, an outbound-SNAT match, NAT64, and the no-session domain-scoped
//!   fallback.
//!
//! Before #19164 the error used the stored reverse resolution verbatim. After an
//! RG activation an import-time FabricRedirect sent it to the demoted peer, and
//! after a FIB or neighbor change it left by the old route or MAC. Two
//! re-resolutions private to this module (rounds 1 and 2) each missed part of
//! the reply pipeline, so v3 removed the private copy instead of extending it.
//! `tests_icmp_reply_equivalence_19164.rs` drives an error and a reply through
//! the production poll pipeline on each shape and compares where they leave.
//!
//! Wrapper functions in this file delegate directly to children via
//! qualified-path calls (NOT `pub(super) use ...`) — that pattern
//! would trigger E0364 on `pub(super)` child items, as documented
//! in `afxdp/tx/mod.rs:38-42`.

use super::*;
use crate::session::TunnelDiscriminator;

mod builders;
pub(in crate::afxdp) use self::builders::inbound_embedded_icmp_checksum_valid;
mod nat64_match;
mod nat_match_v4;
mod nat_match_v6;
mod parse;
mod return_resolution;
pub(in crate::afxdp) use self::return_resolution::ReplyReverse;
mod session_match;
#[cfg(test)]
mod tests_20198_20316;
// #9901 (F-077): the quoted-L4 floor counter lives in the private `parse`
// submodule; the status vertical (`afxdp/coordinator/status.rs`) reads it
// through this re-export at the same visibility.
pub(in crate::afxdp) use parse::EMBEDDED_QUOTE_SUBMINIMAL_REFUSED_TOTAL;
#[cfg(test)]
pub(in crate::afxdp) use parse::embedded_quote_refused_counter_test_lock;

/// Information returned from an embedded ICMP error session match,
/// including quoted-tuple NAT restoration and the forwarding resolution
/// needed to deliver the error toward its quoted sender.
#[derive(Clone, Debug)]
pub(super) struct EmbeddedIcmpMatch {
    /// The NAT decision for the matched session; builders use it to restore
    /// any translations in the quoted tuple.
    pub(super) nat: NatDecision,
    /// The quoted tuple's source IP after reversal of any source translation.
    /// For a forward quote this is usually the original client; for a reply
    /// quote it is the server.
    pub(super) original_src: IpAddr,
    /// The quoted tuple's source port after any source-port translation.
    pub(super) original_src_port: u16,
    /// The quoted tuple's destination IP after reversal of any destination
    /// translation.
    pub(super) original_dst: IpAddr,
    /// The quoted tuple's destination port after any destination-port
    /// translation.
    pub(super) original_dst_port: u16,
    /// The embedded packet's L4 protocol.
    pub(super) embedded_proto: u8,
    /// Forwarding resolution toward the quoted sender: the client for an
    /// error about a forward packet, or the server for an error about a reply.
    pub(super) resolution: ForwardingResolution,
    /// Session metadata (zones, RG).
    pub(super) metadata: SessionMetadata,
    /// #6474: this match is an OUTBOUND ICMP error through source NAT — the
    /// internal host emitted the error about the session's REPLY packet, so
    /// the quote carries the PRE-NAT tuple. The session-fallback matches
    /// either the FORWARD session via the quote's reply key
    /// (`is_reverse == false`, `rewrite_src` set — #14665: composed
    /// SNAT+DNAT included, the builders restore the wire destination
    /// from `rewrite_dst`) or —
    /// via its translated alias, in which case the match carries the
    /// recovered FORWARD decision. The caller must re-NAT the
    /// outer source and the embedded quote to the session's external
    /// identity (RFC 5508 §4) with the `build_snat_outbound_icmp_error_*`
    /// builders — NOT the #5690 reversal, which would consume the
    /// descriptor with the internal (pre-NAT) source on the wire and an
    /// unassociable quote. `false` on every inbound match.
    pub(super) outbound_snat: bool,
    /// #18174: the quote names the session's REPLY packet (the matchers'
    /// `via_reply_key XOR is_reverse`; always `false` on the forward-NAT
    /// arm, whose quote is the post-NAT forward packet). The RELATED gate
    /// widens NAT'd admission to every path error only for FORWARD quotes
    /// — the traceroute/mtr case, errors from the session's far side about
    /// the client's packets. A NAT'd reply-quote error (an outbound SNAT
    /// error, including its already-re-NAT'd fabric hand-off at the peer,
    /// #13772) keeps #10666's PMTUD-only scope.
    pub(super) quoted_is_reply: bool,
    /// #19164 v3: the matched reverse of a FORWARD quote. The poll arm resolves
    /// the error's return route as the reply's own verdict on it
    /// (`session_glue::reverse_reply_resolution`, HA applied once) instead of
    /// finalizing `resolution`. `None` for a reply quote, an outbound-SNAT
    /// match, NAT64, and the no-session fallback.
    pub(super) reply_reverse: Option<ReplyReverse>,
    /// #10667: the F-077 gating key this match was charged against. The
    /// poll arms refund it via
    /// `SessionTable::refund_icmp_error_not_delivered` on every post-match
    /// non-delivery terminal (TTL-expire, CoS drop, policy-refuse after
    /// `Queued`) so refused errors cannot starve permitted ones.
    /// `NotHandled` after a same-family BUILDER decline also refunds
    /// (#15152, the #14123 NAT64 precedent): the build failure is a
    /// non-delivery of a CHARGED match even though the descriptor then
    /// falls through to flowless enforcement, which re-adjudicates the
    /// original error without consuming this token again. `NotHandled`
    /// from `NoMatch` never charged, so there is nothing to refund there.
    pub(super) budget_key: SessionKey,
    /// #10671: the normalized arrival zone expected for the quoted packet's
    /// direction. A forward quote expects the session's egress zone; a reply
    /// quote expects its ingress zone (`via_reply_key XOR is_reverse`),
    /// including as-is reverse-half hits. The poll-side RELATED gate uses
    /// this for untranslated path errors and same-family NAT'd PMTUD, and
    /// admits only when the actual arrival zone is nonzero and equals this
    /// value. Zero means unresolved and falls through to ordinary
    /// arrival-to-egress policy.
    pub(super) related_expected_zone: u32,
}

/// Borrow bundle threaded through both v4/v6 NAT-match paths and the
/// embedded-ICMP return-resolution helper. ONE struct only — both the NAT
/// lookup path (which needs the shared NAT map and its ambiguity index) and
/// the return-resolution path (which doesn't) share the same `&mut` borrow on
/// `SessionTable`, so two structs holding `&mut sessions` concurrently would
/// be a borrow-checker error.
pub(in crate::afxdp::icmp_embed) struct NatMatchCtx<'a> {
    pub sessions: &'a mut SessionTable,
    pub forwarding: &'a ForwardingState,
    pub dynamic_neighbors: &'a Arc<ShardedNeighborMap>,
    pub shared_sessions: &'a Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    pub shared_nat_sessions: &'a Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    pub shared_owner_rg_indexes: Option<&'a crate::afxdp::types::SharedSessionOwnerRgIndexes>,
    pub shared_forward_wire_sessions: &'a Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    pub ingress_zone_override: Option<u32>,
}

/// #18562: the session-fallback arm's last probe — this NODE's live #7770
/// punt seed for the quoted FORWARD packet, when the error landed on a worker
/// other than the one whose LAN queue minted the seed.
///
/// Reached only after the local table and the node's shared maps BOTH missed
/// the quote in either direction, and only for:
///  * a FABRIC-ingress frame — a punted flow leaves this node over the fabric
///    and its far side is the peer's, so the peer (WAN owner) is the only
///    place an error about its forward packets can come back from; the same
///    quote arriving anywhere else stays unmatched;
///  * the as-is FORWARD key (the quote is the client's packet, already
///    reversed to pre-NAT form by the peer — seeds are NAT-free, #7770), so
///    the match is a forward quote whose RELATED arrival zone is the seed's
///    adjudicated egress zone, exactly as for a same-worker local hit.
///
/// The row is a snapshot of a seed THIS node's own policy permitted for a
/// packet that ingressed on THIS node's non-fabric interface
/// (`should_seed_fabric_punt` / `fabric_punt_seed_metadata`), retired with
/// that seed (`session/punt_seed_directory.rs`). Nothing here creates,
/// refreshes or exports session state; the caller's F-077 budget, #14665
/// outer-destination gate, type scope and zone-validated RELATED rule apply
/// unchanged.
pub(in crate::afxdp::icmp_embed) fn punt_seed_forward_quote_match(
    ctx: &NatMatchCtx<'_>,
    meta: &UserspaceDpMeta,
    forward_key: &SessionKey,
    now_ns: u64,
) -> Option<ResolvedSessionLookup> {
    if (meta.meta_flags & FABRIC_INGRESS_FLAG) == 0 {
        return None;
    }
    let row = ctx.sessions.punt_seed_directory().probe(forward_key, now_ns)?;
    Some(ResolvedSessionLookup::local_query(
        SessionLookup {
            decision: row.decision,
            metadata: row.metadata,
            forwarding_generation: crate::session::ForwardingGenerationStamp::default(),
            aux: crate::session::SessionLookupAux {
                session_id: row.session_id,
                source_nat_static: None,
                leak_incarnation: 0,
            },
        },
        SessionOrigin::FabricPuntSeed,
    ))
}

/// Outcome of an embedded-ICMP match attempt. THREE states, not two: a
/// session that MATCHED but is over its F-077 per-session error budget MUST
/// be distinguishable from a miss. Collapsing the denial to `None` would
/// fall through to ordinary flowless forwarding, which under an
/// ICMP-permitting policy keeps delivering the "suppressed" error (an
/// outbound-SNAT error past exhaustion would forward UNTRANSLATED rather
/// than drop). Callers map `BudgetDenied` to the descriptor-drop arm.
#[derive(Debug)]
pub(super) enum EmbeddedMatchOutcome<T> {
    /// A session matched and the error may be delivered.
    Match(T),
    /// A session matched but the per-session budget refused the error —
    /// the caller MUST drop the descriptor (fail-closed silent drop).
    BudgetDenied,
    /// No session matched — the caller falls through unchanged.
    NoMatch,
}

impl<T> EmbeddedMatchOutcome<T> {
    /// Collapse to `Option` (denial reads as no-match). Test-only: for
    /// cells with provably fresh budgets that assert match-vs-miss.
    /// Production callers must match all three arms.
    #[cfg(test)]
    pub(super) fn into_option(self) -> Option<T> {
        match self {
            EmbeddedMatchOutcome::Match(m) => Some(m),
            EmbeddedMatchOutcome::BudgetDenied | EmbeddedMatchOutcome::NoMatch => None,
        }
    }
}

/// #9901 (F-077): whether the OUTER (error-carrying) packet is atomic
/// (unfragmented) — the gate for the quoted-L4 adequacy floor. Read from the
/// presented frame at the meta L3 offset: v4 checks the frag word
/// (offset==0 && MF==0); v6 requires a NON-ATOMIC Fragment header
/// (`ipv6_is_nonatomically_fragmented`) — an offset-0/M-0 ATOMIC fragment
/// carries the whole datagram, so no later fragment can explain a short
/// quote and the floor stays on. Every `parse_embedded_v4/v6` call site
/// computes this and threads it in.
///
/// "Outer" is the error-carrying packet AS PRESENTED. Past GRE decap (#8271)
/// that is the INNER frame — which is the correct signal: the floor asks
/// whether the packet carrying the quote could legitimately carry a SHORT
/// quote (a first fragment), and that is a property of the presented packet,
/// not of the wire outer. An unreadable outer (short slice, incoherent meta)
/// or unknown family reads ATOMIC, so the floor applies — the quote of a
/// packet we cannot even frame is not adequate. (A declared-but-truncated v6
/// Fragment header is the one exception: its bits are unreadable, so the old
/// declares-fragmented behavior is kept — see the predicate's doc.)
///
/// Raw-stamp residual (#9900 follow-up): `meta.l3_offset` is read UNVERIFIED
/// here, not via `verified_l3_or_stamp`. A wrong stamp mis-slices the outer
/// bytes: short-slice → atomic → floor applies (fail-closed for quote
/// adequacy); a stamp landing on bytes with a set frag word → fragmented →
/// floor off (the residual — a short quote admitted it should have refused).
/// `get()` keeps this panic-free; full stamp verification is the #9900
/// follow-up. `outer_datagram_end` shares this residual (same stamp).
pub(in crate::afxdp::icmp_embed) fn outer_error_atomic(
    frame: &[u8],
    meta: &UserspaceDpMeta,
) -> bool {
    let outer = frame.get(meta.l3_offset as usize..).unwrap_or(&[]);
    let fragmented = match meta.addr_family as i32 {
        libc::AF_INET => crate::afxdp::frame::ipv4_is_any_fragment(outer),
        libc::AF_INET6 => crate::afxdp::frame::ipv6_is_nonatomically_fragmented(outer),
        _ => return true,
    };
    !fragmented
}

/// #9901 (F-077): the containing outer IP datagram's end offset (absolute in
/// `frame`), bounding every quote read. v4: L3 + total-length; v6: L3 + 40 +
/// payload-length. An incoherent or unreadable outer header (v4 total < 20,
/// v6 header truncated, v6 jumbo payload 0, unknown family) falls back to
/// `frame.len()` — pre-fix behavior, bounding only when boundable. WITHOUT
/// this, slack/padding beyond the outer datagram would satisfy the floor's
/// captured leg while the builders (which strip to the outer length,
/// `builders.rs`) ship a shorter quote — a 4-byte quote smuggled past the
/// 8-byte floor. Raw-stamp residual: like `outer_error_atomic` this reads at
/// the raw `meta.l3_offset` — see the disclosure there (#9900 follow-up).
pub(in crate::afxdp::icmp_embed) fn outer_datagram_end(
    frame: &[u8],
    meta: &UserspaceDpMeta,
) -> usize {
    let l3 = meta.l3_offset as usize;
    match meta.addr_family as i32 {
        libc::AF_INET => {
            let total = frame
                .get(l3 + 2..l3 + 4)
                .map(|b| u16::from_be_bytes([b[0], b[1]]) as usize)
                .unwrap_or(0);
            if total >= 20 {
                l3.saturating_add(total)
            } else {
                frame.len()
            }
        }
        libc::AF_INET6 => {
            if frame.len() < l3 + 40 {
                return frame.len();
            }
            let payload = u16::from_be_bytes([frame[l3 + 4], frame[l3 + 5]]) as usize;
            if payload == 0 {
                // Jumbo (or empty): length lives in a HbH option / nowhere —
                // unboundable without a header walk, so pre-fix behavior.
                return frame.len();
            }
            l3.saturating_add(40).saturating_add(payload)
        }
        _ => frame.len(),
    }
}

// ---------------------------------------------------------------
// Public surface — `pub(super)` wrappers delegating to children.
// ---------------------------------------------------------------

/// Parse the embedded IP+L4 headers from an ICMP error payload and
/// look up the corresponding session. Returns the session lookup if
/// found.
#[expect(dead_code, reason = "#17195: dead in every build checked (release and --tests stripped probes in docs/log/17195.md); retained deliberately, so expect fires if a caller appears and the item should then lose this attribute instead of regaining allow(dead_code)")]
pub(super) fn try_embedded_icmp_session_match(
    area: &MmapArea,
    desc: XdpDesc,
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    now_ns: u64,
    routing_domain: u32,
) -> Option<SessionLookup> {
    let frame = area.slice(desc.addr as usize, desc.len as usize)?;
    session_match::try_embedded_icmp_session_match_from_frame(
        frame,
        meta,
        forwarding,
        sessions,
        now_ns,
        routing_domain,
    )
}

/// Core embedded ICMP session match logic operating on a frame slice.
pub(super) fn try_embedded_icmp_session_match_from_frame(
    frame: &[u8],
    meta: UserspaceDpMeta,
    forwarding: &ForwardingState,
    sessions: &mut SessionTable,
    now_ns: u64,
    routing_domain: u32,
) -> Option<SessionLookup> {
    session_match::try_embedded_icmp_session_match_from_frame(
        frame,
        meta,
        forwarding,
        sessions,
        now_ns,
        routing_domain,
    )
}

// #8271: `try_embedded_icmp_nat_match` -- the `(area, desc)` wrapper that
// sliced the UMEM frame at `desc.addr`/`desc.len` and called the `_from_frame`
// twin below -- was DELETED rather than left unused.
//
// It had exactly one behaviour: pair whatever frame `desc` points at with
// whatever `meta` it was handed. On a native-GRE-decapped packet those are
// different packets -- `stage_native_gre_decap` rebinds `meta` to the inner
// frame while `desc` still references the un-decapped outer one -- and its last
// caller (`try_reverse_embedded_icmp_error`) was doing precisely that, parsing
// outer bytes at inner offsets. Two sibling arms of
// `poll_binding_process_descriptor` had already been fixed for the same pairing
// (#1885, #1902); these two had not.
//
// Removing the wrapper removes the ability to make that mistake, which is worth
// more than removing this instance of it: every caller must now name the frame
// it means. Callers that genuinely hold only a descriptor slice it themselves
// and pass the bytes.

/// Core implementation of embedded ICMP NAT match operating on a
/// frame slice. Dispatches to the v4 / v6 outer family branch. Returns
/// `BudgetDenied` when a session matched but the F-077 budget refused it —
/// the poll caller MUST drop the descriptor, never fall through.
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
#[inline]
pub(super) fn try_embedded_icmp_nat_match_from_frame_with_owner_indexes(
    frame: &[u8],
    meta: UserspaceDpMeta,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &crate::afxdp::types::SharedSessionOwnerRgIndexes,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    now_ns: u64,
    ingress_zone_override: Option<u32>,
) -> EmbeddedMatchOutcome<EmbeddedIcmpMatch> {
    try_embedded_icmp_nat_match_from_frame_inner(
        frame,
        meta,
        sessions,
        forwarding,
        dynamic_neighbors,
        shared_sessions,
        shared_nat_sessions,
        Some(shared_owner_rg_indexes),
        shared_forward_wire_sessions,
        now_ns,
        ingress_zone_override,
    )
}

#[cfg(test)]
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn try_embedded_icmp_nat_match_from_frame_without_ingress_zone(
    frame: &[u8],
    meta: UserspaceDpMeta,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &crate::afxdp::types::SharedSessionOwnerRgIndexes,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    now_ns: u64,
) -> EmbeddedMatchOutcome<EmbeddedIcmpMatch> {
    try_embedded_icmp_nat_match_from_frame_inner(
        frame,
        meta,
        sessions,
        forwarding,
        dynamic_neighbors,
        shared_sessions,
        shared_nat_sessions,
        Some(shared_owner_rg_indexes),
        shared_forward_wire_sessions,
        now_ns,
        None,
    )
}

#[cfg(test)]
#[inline]
pub(super) fn try_embedded_icmp_nat_match_from_frame(
    frame: &[u8],
    meta: UserspaceDpMeta,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    _shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    now_ns: u64,
) -> EmbeddedMatchOutcome<EmbeddedIcmpMatch> {
    try_embedded_icmp_nat_match_from_frame_inner(
        frame,
        meta,
        sessions,
        forwarding,
        dynamic_neighbors,
        shared_sessions,
        shared_nat_sessions,
        None,
        shared_forward_wire_sessions,
        now_ns,
        None,
    )
}

#[cfg(test)]
pub(super) fn try_embedded_icmp_nat_match_from_frame_with_ingress_zone(
    frame: &[u8],
    meta: UserspaceDpMeta,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    _shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    now_ns: u64,
    ingress_zone_override: Option<u32>,
) -> EmbeddedMatchOutcome<EmbeddedIcmpMatch> {
    try_embedded_icmp_nat_match_from_frame_inner(
        frame,
        meta,
        sessions,
        forwarding,
        dynamic_neighbors,
        shared_sessions,
        shared_nat_sessions,
        None,
        shared_forward_wire_sessions,
        now_ns,
        ingress_zone_override,
    )
}

#[inline]
fn try_embedded_icmp_nat_match_from_frame_inner(
    frame: &[u8],
    meta: UserspaceDpMeta,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: Option<&crate::afxdp::types::SharedSessionOwnerRgIndexes>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    now_ns: u64,
    ingress_zone_override: Option<u32>,
) -> EmbeddedMatchOutcome<EmbeddedIcmpMatch> {
    let l4 = meta.l4_offset as usize;
    let Some(icmp_type) = frame.get(l4).copied() else {
        return EmbeddedMatchOutcome::NoMatch;
    };
    if !is_icmp_error(meta.protocol, icmp_type) {
        return EmbeddedMatchOutcome::NoMatch;
    }
    let mut ctx = NatMatchCtx {
        sessions,
        forwarding,
        dynamic_neighbors,
        shared_sessions,
        shared_nat_sessions,
        shared_owner_rg_indexes,
        shared_forward_wire_sessions,
        ingress_zone_override,
    };
    match meta.protocol {
        PROTO_ICMP => nat_match_v4::match_outer_v4(frame, meta, &mut ctx, now_ns),
        PROTO_ICMPV6 => nat_match_v6::match_outer_v6(frame, meta, &mut ctx, now_ns),
        _ => EmbeddedMatchOutcome::NoMatch,
    }
}

pub(super) use nat64_match::Nat64IcmpErrorMatch;

/// #6472: NAT64 flowless ICMP-error session match, operating on a frame
/// slice. Builds the `NatMatchCtx` borrow bundle exactly like
/// [`try_embedded_icmp_nat_match_from_frame`] and dispatches to the
/// cross-family matcher; the poll-side caller translates + forwards per the
/// returned direction. `NoMatch` = not a NAT64 session error (the
/// same-family reversal and normal flowless enforcement run unchanged);
/// `BudgetDenied` = a half matched but the F-077 budget refused it (the
/// poll caller MUST drop the descriptor, never translate NOR fall through).
#[expect(clippy::too_many_arguments, reason = "#17200: wide dataplane signature; census in docs/log/17200.md")]
pub(super) fn try_nat64_icmp_error_match_from_frame(
    frame: &[u8],
    meta: UserspaceDpMeta,
    sessions: &mut SessionTable,
    forwarding: &ForwardingState,
    dynamic_neighbors: &Arc<ShardedNeighborMap>,
    shared_sessions: &Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    now_ns: u64,
    ingress_zone_override: Option<u32>,
) -> EmbeddedMatchOutcome<Nat64IcmpErrorMatch> {
    let mut ctx = NatMatchCtx {
        sessions,
        forwarding,
        dynamic_neighbors,
        shared_sessions,
        shared_nat_sessions,
        shared_owner_rg_indexes: Some(shared_owner_rg_indexes),
        shared_forward_wire_sessions,
        ingress_zone_override,
    };
    nat64_match::try_nat64_icmp_error_match(frame, meta, &mut ctx, now_ns)
}

#[cfg(any(test, feature = "fuzz-harness"))]
pub(super) fn build_nat_reversed_icmp_error_v4(
    frame: &[u8],
    meta: UserspaceDpMeta,
    icmp_match: &EmbeddedIcmpMatch,
) -> Option<Vec<u8>> {
    builders::build_nat_reversed_icmp_error_v4(frame, meta, icmp_match)
}

pub(super) fn build_nat_reversed_icmp_error_v4_with_qinq(
    frame: &[u8],
    meta: UserspaceDpMeta,
    icmp_match: &EmbeddedIcmpMatch,
    qinq: Option<crate::afxdp::types::QinqEgressTag>,
) -> Option<Vec<u8>> {
    builders::build_nat_reversed_icmp_error_v4_with_qinq(frame, meta, icmp_match, qinq)
}

/// #6474: OUTBOUND ICMP error through source NAT — rewrite the outer
/// source and the embedded quote to the session's external identity
/// (RFC 5508 §4). See [`builders::build_snat_outbound_icmp_error_v4`].
#[cfg(any(test, feature = "fuzz-harness"))]
pub(super) fn build_snat_outbound_icmp_error_v4(
    frame: &[u8],
    meta: UserspaceDpMeta,
    icmp_match: &EmbeddedIcmpMatch,
) -> Option<Vec<u8>> {
    builders::build_snat_outbound_icmp_error_v4(frame, meta, icmp_match)
}

pub(super) fn build_snat_outbound_icmp_error_v4_with_qinq(
    frame: &[u8],
    meta: UserspaceDpMeta,
    icmp_match: &EmbeddedIcmpMatch,
    qinq: Option<crate::afxdp::types::QinqEgressTag>,
) -> Option<Vec<u8>> {
    builders::build_snat_outbound_icmp_error_v4_with_qinq(frame, meta, icmp_match, qinq)
}

/// #6474: IPv6 twin of [`build_snat_outbound_icmp_error_v4`].
#[cfg(any(test, feature = "fuzz-harness"))]
pub(super) fn build_snat_outbound_icmp_error_v6(
    frame: &[u8],
    meta: UserspaceDpMeta,
    icmp_match: &EmbeddedIcmpMatch,
) -> Option<Vec<u8>> {
    builders::build_snat_outbound_icmp_error_v6(frame, meta, icmp_match)
}

pub(super) fn build_snat_outbound_icmp_error_v6_with_qinq(
    frame: &[u8],
    meta: UserspaceDpMeta,
    icmp_match: &EmbeddedIcmpMatch,
    qinq: Option<crate::afxdp::types::QinqEgressTag>,
) -> Option<Vec<u8>> {
    builders::build_snat_outbound_icmp_error_v6_with_qinq(frame, meta, icmp_match, qinq)
}

#[cfg(any(test, feature = "fuzz-harness"))]
pub(super) fn build_nat_reversed_icmp_error_v6(
    frame: &[u8],
    meta: UserspaceDpMeta,
    icmp_match: &EmbeddedIcmpMatch,
) -> Option<Vec<u8>> {
    builders::build_nat_reversed_icmp_error_v6(frame, meta, icmp_match)
}

pub(super) fn build_nat_reversed_icmp_error_v6_with_qinq(
    frame: &[u8],
    meta: UserspaceDpMeta,
    icmp_match: &EmbeddedIcmpMatch,
    qinq: Option<crate::afxdp::types::QinqEgressTag>,
) -> Option<Vec<u8>> {
    builders::build_nat_reversed_icmp_error_v6_with_qinq(frame, meta, icmp_match, qinq)
}

/// Fuzz entrypoint exercising RFC 5508 embedded ICMPv4/ICMPv6 parsing and
/// NAT-reversal / outbound-SNAT builders against arbitrary untrusted bytes.
#[cfg(any(test, feature = "fuzz-harness"))]
#[cfg_attr(feature = "fuzz-harness", allow(dead_code))]
pub(in crate::afxdp) fn fuzz_embedded_icmp(data: &[u8]) {
    if data.is_empty() {
        return;
    }
    let selector = data[0];
    let frame = &data[1..];
    let outer_atomic = (selector & 0x01) != 0;
    let is_v6 = (selector & 0x02) != 0;
    let vlan_id = if (selector & 0x04) != 0 { 100u16 } else { 0u16 };
    let l3 = frame::frame_l3_offset(frame).unwrap_or(14);
    let af = if is_v6 {
        libc::AF_INET6 as u8
    } else {
        libc::AF_INET as u8
    };
    let l4 = frame::frame_l4_offset(frame, af).unwrap_or(l3.saturating_add(if is_v6 { 40 } else { 20 }));

    let mut meta = UserspaceDpMeta::default();
    meta.l3_offset = l3.min(u16::MAX as usize) as u16;
    meta.l4_offset = l4.min(u16::MAX as usize) as u16;
    meta.pkt_len = frame.len().min(u16::MAX as usize) as u16;
    meta.addr_family = af;
    meta.protocol = if is_v6 { PROTO_ICMPV6 } else { PROTO_ICMP };
    meta.ingress_vlan_id = vlan_id;

    let outer_end = outer_datagram_end(frame, &meta);
    let _ = outer_error_atomic(frame, &meta);

    let embedded_start = l4.saturating_add(8);
    let _ = parse::parse_embedded_v4(frame, embedded_start, outer_atomic, outer_end);
    let _ = parse::parse_embedded_v6(frame, embedded_start, outer_atomic, outer_end);
    if let Some(sub) = frame.get(embedded_start..outer_end.min(frame.len())) {
        let _ = parse::parse_embedded_v6_l4(sub);
    }

    let resolution = ForwardingResolution {
        disposition: ForwardingDisposition::ForwardCandidate,
        local_ifindex: 0,
        egress_ifindex: 2,
        tx_ifindex: 2,
        tunnel_endpoint_id: 0,
        next_hop: None,
        neighbor_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x02]),
        src_mac: Some([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]),
        tx_vlan_id: vlan_id,
        source_ifindex: 0,
        route_mtu: 1500,
        transport_route_mtu: 0,
        outer_egress_ifindex: 0,
    };
    let metadata = SessionMetadata {
        ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 1,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        nat_scope_ifindex: None,
        peer_egress_ifindex: None,
        owner_rg_id: 0,
        fabric_ingress: false,
        is_reverse: false,
        forward_wire_alias_origin: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
    };

    let (orig_src, orig_dst, nat) = if is_v6 {
        let s = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0x10));
        let d = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0x20));
        let mut nat = NatDecision::default();
        nat.rewrite_src = Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 9, 0, 0, 0, 0, 0x99)));
        nat.rewrite_src_port = Some(40001);
        if (selector & 0x08) != 0 {
            nat.rewrite_dst = Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0x30)));
            nat.rewrite_dst_port = Some(8443);
        }
        (s, d, nat)
    } else {
        let s = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 10));
        let d = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20));
        let mut nat = NatDecision::default();
        nat.rewrite_src = Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));
        nat.rewrite_src_port = Some(40001);
        if (selector & 0x08) != 0 {
            nat.rewrite_dst = Some(IpAddr::V4(Ipv4Addr::new(10, 0, 2, 20)));
            nat.rewrite_dst_port = Some(8443);
        }
        (s, d, nat)
    };

    let icmp_match = EmbeddedIcmpMatch {
        nat,
        original_src: orig_src,
        original_src_port: 12345,
        original_dst: orig_dst,
        original_dst_port: 443,
        embedded_proto: if (selector & 0x10) != 0 { PROTO_UDP } else { PROTO_TCP },
        resolution,
        metadata,
        outbound_snat: (selector & 0x20) != 0,
        quoted_is_reply: (selector & 0x40) != 0,
        reply_reverse: None,
        budget_key: SessionKey {
            addr_family: af,
            protocol: PROTO_TCP,
            src_ip: orig_src,
            dst_ip: orig_dst,
            src_port: 12345,
            dst_port: 443,
            discriminator: TunnelDiscriminator::None,
            routing_domain: 0,
        },
        related_expected_zone: 2,
    };

    if is_v6 {
        let _ = build_nat_reversed_icmp_error_v6(frame, meta, &icmp_match);
        let _ = build_snat_outbound_icmp_error_v6(frame, meta, &icmp_match);
    } else {
        let _ = build_nat_reversed_icmp_error_v4(frame, meta, &icmp_match);
        let _ = build_snat_outbound_icmp_error_v4(frame, meta, &icmp_match);
    }
}

pub(super) fn finalize_embedded_icmp_resolution(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    ingress_ifindex: i32,
    icmp_match: &EmbeddedIcmpMatch,
) -> ForwardingResolution {
    builders::finalize_embedded_icmp_resolution(
        forwarding,
        ha_state,
        now_secs,
        ingress_ifindex,
        icmp_match,
    )
}

/// #6472: (resolution, ingress-zone) form of the embedded-ICMP resolution
/// finalizer for the NAT64 flowless arm (its match is not an
/// [`EmbeddedIcmpMatch`]). See
/// [`builders::finalize_embedded_icmp_resolution_parts`].
pub(super) fn finalize_embedded_icmp_resolution_parts(
    forwarding: &ForwardingState,
    ha_state: &BTreeMap<i32, HAGroupRuntime>,
    now_secs: u64,
    ingress_ifindex: i32,
    resolution: ForwardingResolution,
    ingress_zone: u32,
) -> ForwardingResolution {
    builders::finalize_embedded_icmp_resolution_parts(
        forwarding,
        ha_state,
        now_secs,
        ingress_ifindex,
        resolution,
        ingress_zone,
    )
}

/// #9298: resolve a QUOTED PPTP Call ID to the local call handle, so an ICMP
/// error about a PPTP data tunnel can find its session.
///
/// #9031 threaded the quoted GRE discriminator into the embedded lookup keys and
/// closed the RFC 2890 half. It did not close the PPTP half, which that issue's
/// acceptance also named. `gre_transit_discriminator` returns `Unparseable` for
/// every version-1 (PPTP enhanced GRE) header -- correctly, because the 32 bits
/// after the flags word are `Payload Length | Call ID` and reading them with RFC
/// 2890 field order would promote a per-packet-varying length as a stable tunnel
/// identity. `Unparseable` equals no live session's discriminator, so the quote
/// MISSED. Fail-closed, and still a miss: PMTUD and unreachables for PPTP data
/// tunnels stayed unresolved, which is the suppression #9031 fixed for keyed GRE.
///
/// WHY THIS CANNOT BE COPIED FROM THE RFC 2890 HALF. `TunnelDiscriminator::Pptp`
/// carries a LOCALLY DERIVED handle, not the wire value. RFC 2637 s4.1 has each
/// side allocate its own Call ID naming the peer it sends to, so the two
/// directions of one call carry DIFFERENT wire values; a discriminator built
/// from the wire would differ per direction and never equal its reverse
/// companion. The wire id only becomes an identity through the per-worker
/// association table, which is why this is a RESOLVE and not a parse.
///
/// SPLIT SO THE PARSER STAYS PURE. `parse_embedded_v4/v6` extract the quoted
/// call id as bytes -- a pure read, bounded by the quoted datagram's declared
/// end exactly as the discriminator beside it -- and this function does the
/// impure half where `SessionTable` is already in scope. The issue's stated
/// obstacle, that the embedded path "needs access to per-worker state it does
/// not currently take", does not hold: the production arms already take
/// `ctx.sessions`.
///
/// `resolve`, NOT `resolve_and_touch`. The transit path refreshes the
/// association's idle clock because a data packet IS traffic on the call. An
/// ICMP error is traffic ABOUT the call, generated by a third party on the path,
/// and refreshing on it would let errors keep a dead association alive -- the
/// idle timeout means "no traffic", and it bounds reuse of a 16-bit call id.
/// Deliberate divergence from the sibling, not an oversight.
///
/// FAIL-CLOSED IS PRESERVED. Only `Unparseable` is ever upgraded, so a
/// `Keyed`/`Unkeyed`/`None` quote is returned untouched; and an unresolvable
/// call id stays `Unparseable`, which MISSES. A wildcard here would be worse
/// than a miss, because PPTP tunnels between one address pair are distinguished
/// by nothing else.
pub(in crate::afxdp::icmp_embed) fn resolve_quoted_pptp_discriminator(
    sessions: &SessionTable,
    quoted: TunnelDiscriminator,
    quoted_call_id: Option<u16>,
    quoted_src: IpAddr,
    quoted_dst: IpAddr,
) -> TunnelDiscriminator {
    resolve_quoted_pptp_discriminator_in_domain(
        sessions,
        0,
        quoted,
        quoted_call_id,
        quoted_src,
        quoted_dst,
    )
}

pub(in crate::afxdp::icmp_embed) fn resolve_quoted_pptp_discriminator_in_domain(
    sessions: &SessionTable,
    routing_domain: u32,
    quoted: TunnelDiscriminator,
    quoted_call_id: Option<u16>,
    quoted_src: IpAddr,
    quoted_dst: IpAddr,
) -> TunnelDiscriminator {
    if !matches!(quoted, TunnelDiscriminator::Unparseable) {
        return quoted;
    }
    let Some(call_id) = quoted_call_id else {
        return quoted;
    };
    match sessions
        .pptp()
        .resolve_peers_in_domain(routing_domain, quoted_src, quoted_dst, call_id)
    {
        Some(handle) => TunnelDiscriminator::Pptp(handle),
        None => quoted,
    }
}

pub(in crate::afxdp::icmp_embed) fn resolve_quoted_pptp_discriminator_gated(
    sessions: &SessionTable,
    routing_domain: u32,
    quoted: TunnelDiscriminator,
    quoted_call_id: Option<u16>,
    quoted_src: IpAddr,
    quoted_dst: IpAddr,
    pptp_enabled: bool,
) -> TunnelDiscriminator {
    // #15950: a disabled PPTP ALG must not resolve quoted call ids.
    if !pptp_enabled {
        return quoted;
    }
    if !matches!(quoted, TunnelDiscriminator::Unparseable) {
        return quoted;
    }
    let Some(call_id) = quoted_call_id else {
        return quoted;
    };
    // #19304: prefer exact O(1) peer-scoped match; fall back to unique-owner
    // `(domain, dst, call_id)` ONLY on the SNAT-aware path where the quoted
    // source IP is post-SNAT (and the caller immediately authenticates the
    // resulting discriminator against the SNAT session table).
    match sessions
        .pptp()
        .resolve_peers_in_domain(routing_domain, quoted_src, quoted_dst, call_id)
        .or_else(|| {
            sessions
                .pptp()
                .resolve_unique_allocator_in_domain(routing_domain, quoted_dst, call_id)
        }) {
        Some(handle) => TunnelDiscriminator::Pptp(handle),
        None => quoted,
    }
}

// ---------------------------------------------------------------------------
// #9298 - resolving a QUOTED PPTP Call ID so an ICMP error about a PPTP data
// tunnel finds its session.
//
// #9031 closed the RFC 2890 half of the embedded-GRE lookup and left the PPTP
// half, which its own acceptance named. `gre_transit_discriminator` returns
// `Unparseable` for every version-1 header, so a PPTP-quoted ICMP error MISSED:
// fail-closed and correct as far as it goes, and still a miss.
//
// A MISS IS NOT A DROP, which is why this is an improvement and not a stricter
// policy: `try_reverse_embedded_icmp_error` returns `NotHandled` and the caller
// "falls through to normal flowless enforcement, unchanged". So the unresolved
// case is ordinary traffic that keeps being forwarded; what it loses is the NAT
// reversal, i.e. PMTUD and unreachables for the tunnel.
//
// The split: `parse_embedded_v4/v6` extract the quoted call id as BYTES (pure,
// bounded by the quoted datagram's declared end), and
// `resolve_quoted_pptp_discriminator` turns it into a handle where the
// association table is in scope.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod pptp_embedded_9298 {
    use super::*;
    use crate::session::TunnelDiscriminator;
    use std::net::IpAddr;

    const PEER_A: [u8; 4] = [10, 0, 0, 1];
    const PEER_B: [u8; 4] = [10, 0, 0, 2];

    fn install_call(sessions: &mut SessionTable, a_call_id: u16, b_call_id: u16) -> u32 {
        let call = crate::session::pptp::PptpCall::new(
            IpAddr::from(PEER_A),
            a_call_id,
            IpAddr::from(PEER_B),
            b_call_id,
        );
        let control = crate::session::pptp::ControlChannelId::new(
            IpAddr::from(PEER_A),
            49_152,
            IpAddr::from(PEER_B),
            1723,
        );
        sessions
            .pptp_mut()
            .install(call, control, 1_000)
            .expect("fixture: the association must install")
    }

    /// THE RESOLVE. A quoted PPTP data packet must reach the live call's handle.
    ///
    /// FAIL-ON-REVERT: return `quoted` unconditionally and this reds with
    /// `Unparseable`, which equals no live session's discriminator.
    #[test]
    fn a_quoted_pptp_call_id_resolves_to_the_live_handle_9298() {
        let mut sessions = SessionTable::new();
        let handle = install_call(&mut sessions, 100, 200);

        // The quote is of a packet A sent TO B, so it carries the call id B
        // allocated (RFC 2637 s4.1) and its destination is B.
        let got = resolve_quoted_pptp_discriminator(
            &sessions,
            TunnelDiscriminator::Unparseable,
            Some(200),
            IpAddr::from(PEER_A),
            IpAddr::from(PEER_B),
        );
        assert_eq!(
            got,
            TunnelDiscriminator::Pptp(handle),
            "a quoted PPTP Call ID must resolve to the LOCAL handle the live \
             session carries. Left `Unparseable` it equals no session and the \
             ICMP error stays unresolved - the PMTUD suppression #9031 fixed \
             for keyed GRE (#9298)"
        );
    }

    #[test]
    fn a_quoted_pptp_call_id_resolves_only_in_its_routing_domain_13681() {
        let mut sessions = SessionTable::new();
        let call_a = crate::session::pptp::PptpCall::new_in_domain(
            10,
            IpAddr::from(PEER_A),
            100,
            IpAddr::from(PEER_B),
            200,
        );
        let call_b = crate::session::pptp::PptpCall::new_in_domain(
            20,
            IpAddr::from(PEER_A),
            100,
            IpAddr::from(PEER_B),
            200,
        );
        let control_a = crate::session::pptp::ControlChannelId::new_in_domain(
            10,
            IpAddr::from(PEER_A),
            49_152,
            IpAddr::from(PEER_B),
            1723,
        );
        let control_b = crate::session::pptp::ControlChannelId::new_in_domain(
            20,
            IpAddr::from(PEER_A),
            49_152,
            IpAddr::from(PEER_B),
            1723,
        );
        let handle_a = sessions
            .pptp_mut()
            .install(call_a, control_a, 1_000)
            .expect("domain 10 call");
        let handle_b = sessions
            .pptp_mut()
            .install(call_b, control_b, 1_000)
            .expect("domain 20 call");

        for (domain, expected) in [(10, handle_a), (20, handle_b)] {
            assert_eq!(
                resolve_quoted_pptp_discriminator_in_domain(
                    &sessions,
                    domain,
                    TunnelDiscriminator::Unparseable,
                    Some(200),
                    IpAddr::from(PEER_A),
                    IpAddr::from(PEER_B),
                ),
                TunnelDiscriminator::Pptp(expected)
            );
        }
        assert_eq!(
            resolve_quoted_pptp_discriminator_in_domain(
                &sessions,
                30,
                TunnelDiscriminator::Unparseable,
                Some(200),
                IpAddr::from(PEER_A),
                IpAddr::from(PEER_B),
            ),
            TunnelDiscriminator::Unparseable
        );
    }

    /// DIRECTION SYMMETRY - the property that motivated the handle design.
    ///
    /// Each side allocates its OWN Call ID naming the peer it sends to, so the
    /// two directions of one call carry DIFFERENT wire values. A discriminator
    /// built from the wire would differ per direction; the locally-derived
    /// handle must not. This is the cell that would red if anyone "simplified"
    /// the resolve into reading the wire id.
    #[test]
    fn both_directions_of_one_call_resolve_to_the_same_handle_9298() {
        let mut sessions = SessionTable::new();
        let handle = install_call(&mut sessions, 100, 200);

        let a_to_b = resolve_quoted_pptp_discriminator(
            &sessions,
            TunnelDiscriminator::Unparseable,
            Some(200),
            IpAddr::from(PEER_A),
            IpAddr::from(PEER_B),
        );
        let b_to_a = resolve_quoted_pptp_discriminator(
            &sessions,
            TunnelDiscriminator::Unparseable,
            Some(100),
            IpAddr::from(PEER_B),
            IpAddr::from(PEER_A),
        );
        assert_eq!(a_to_b, TunnelDiscriminator::Pptp(handle));
        assert_eq!(
            a_to_b, b_to_a,
            "the two directions of ONE call carry DIFFERENT wire Call IDs (200 \
             vs 100) and must resolve to the SAME handle. If these differ, the \
             reverse companion of a session can never match its forward key \
             (#9298)"
        );
    }

    /// FAIL-CLOSED - an unresolvable Call ID stays a MISS, never a wildcard.
    ///
    /// PPTP tunnels between one address pair are distinguished by nothing else,
    /// so guessing here would cross calls. This is the direction that must NOT
    /// change, and it is the reason the remedy is a resolve rather than a
    /// relaxation of the version-1 refusal.
    #[test]
    fn an_unresolvable_call_id_stays_unparseable_9298() {
        let mut sessions = SessionTable::new();
        install_call(&mut sessions, 100, 200);

        // Right peer, WRONG call id.
        assert_eq!(
            resolve_quoted_pptp_discriminator(
                &sessions,
                TunnelDiscriminator::Unparseable,
                Some(999),
                IpAddr::from(PEER_A),
                IpAddr::from(PEER_B),
            ),
            TunnelDiscriminator::Unparseable,
            "an unknown Call ID must MISS. Resolving it to any live handle \
             would attribute an ICMP error to a call it is not about (#9298)"
        );
        // Right call id, WRONG peer -- the association is keyed on the peer pair.
        assert_eq!(
            resolve_quoted_pptp_discriminator(
                &sessions,
                TunnelDiscriminator::Unparseable,
                Some(200),
                IpAddr::from(PEER_A),
                IpAddr::from([10, 0, 0, 3]),
            ),
            TunnelDiscriminator::Unparseable,
            "a known Call ID against the WRONG destination must MISS: the table \
             is keyed on (dst, src, call_id) and a 16-bit id is scoped per peer pair"
        );
        // Right call id, right destination, WRONG source peer (#19304).
        assert_eq!(
            resolve_quoted_pptp_discriminator(
                &sessions,
                TunnelDiscriminator::Unparseable,
                Some(200),
                IpAddr::from([10, 0, 0, 3]),
                IpAddr::from(PEER_B),
            ),
            TunnelDiscriminator::Unparseable,
            "a known Call ID from a WRONG source peer must MISS (#19304)"
        );
        // No call id at all (a non-PPTP or version-0 quote).
        assert_eq!(
            resolve_quoted_pptp_discriminator(
                &sessions,
                TunnelDiscriminator::Unparseable,
                None,
                IpAddr::from(PEER_A),
                IpAddr::from(PEER_B),
            ),
            TunnelDiscriminator::Unparseable,
        );
    }

    /// ONLY `Unparseable` IS UPGRADED - every other quote is returned untouched.
    ///
    /// Without this the resolve could overwrite a correctly-parsed RFC 2890
    /// identity with a PPTP handle whenever a call id happened to be present,
    /// silently re-attributing keyed-GRE errors. The `Keyed` row is the one that
    /// matters; `None` is here because a non-GRE quote must be inert too.
    #[test]
    fn a_non_unparseable_quote_is_returned_untouched_9298() {
        let mut sessions = SessionTable::new();
        install_call(&mut sessions, 100, 200);

        for quoted in [
            TunnelDiscriminator::Keyed(7),
            TunnelDiscriminator::Unkeyed,
            TunnelDiscriminator::None,
            TunnelDiscriminator::Pptp(1),
        ] {
            assert_eq!(
                resolve_quoted_pptp_discriminator(
                    &sessions,
                    quoted,
                    // A resolvable id, deliberately: the guard must be the
                    // QUOTE'S CLASS, not the absence of a call id.
                    Some(200),
                    IpAddr::from(PEER_A),
                    IpAddr::from(PEER_B),
                ),
                quoted,
                "{quoted:?} must be returned untouched. Only `Unparseable` - the \
                 class a version-1 header produces - may be upgraded, or a \
                 correctly-parsed RFC 2890 identity gets overwritten (#9298)"
            );
        }
    }

    /// THE IDLE CLOCK MUST NOT MOVE.
    ///
    /// The transit path uses `resolve_and_touch`, because a data packet IS
    /// traffic on the call. An ICMP error is traffic ABOUT the call, emitted by
    /// a third party on the path, so refreshing on it would let errors keep a
    /// dead association alive - and that association's lifetime is what bounds
    /// reuse of a 16-bit call id. This cell pins the divergence so a later
    /// "make it consistent with the sibling" edit has to argue with it.
    ///
    /// Observable: the association survives an expiry sweep iff it was touched.
    #[test]
    fn resolving_a_quote_does_not_refresh_the_association_idle_clock_9298() {
        let mut sessions = SessionTable::new();
        let handle = install_call(&mut sessions, 100, 200);
        let timeout = 10_000u64;

        // Resolve a quote far in the future. If this TOUCHED the association,
        // its last_seen would jump to `now` and the sweep below would spare it.
        let now = 1_000 + timeout * 4;
        assert_eq!(
            resolve_quoted_pptp_discriminator(
                &sessions,
                TunnelDiscriminator::Unparseable,
                Some(200),
                IpAddr::from(PEER_A),
                IpAddr::from(PEER_B),
            ),
            TunnelDiscriminator::Pptp(handle),
            "precondition: the quote must resolve, or this cell proves nothing \
             about touching"
        );

        let expired = sessions.pptp_mut().expire_idle(now, timeout);
        assert_eq!(
            expired, 1,
            "the association must still age out on its INSTALL time: an ICMP \
             error is traffic ABOUT the call, not ON it. If the resolve touched \
             the idle clock, errors would keep a dead call alive and hold a \
             16-bit id against reuse (#9298)"
        );
    }

    /// #19304: two clients A and C sharing the same PAC call_id 200 on PEER_B
    /// must each resolve their own quoted ICMP error to their own handle, while
    /// an unrelated third party stays `Unparseable`.
    #[test]
    fn quoted_pptp_resolution_is_peer_scoped_across_clients_sharing_pac_call_id_19304() {
        let mut sessions = SessionTable::new();
        let client_a = IpAddr::from(PEER_A);
        let pac = IpAddr::from(PEER_B);
        let client_v = IpAddr::from([10, 0, 0, 3]);
        let intruder = IpAddr::from([10, 0, 0, 4]);

        let h_a = install_call(&mut sessions, 100, 200);
        let h_v = sessions
            .pptp_mut()
            .install(
                crate::session::pptp::PptpCall::new(client_v, 300, pac, 200),
                crate::session::pptp::ControlChannelId::new(client_v, 49_153, pac, 1723),
                1_000,
            )
            .expect("victim call with shared PAC call_id must install");
        assert_ne!(h_a, h_v);

        assert_eq!(
            resolve_quoted_pptp_discriminator(
                &sessions,
                TunnelDiscriminator::Unparseable,
                Some(200),
                client_a,
                pac,
            ),
            TunnelDiscriminator::Pptp(h_a)
        );
        assert_eq!(
            resolve_quoted_pptp_discriminator(
                &sessions,
                TunnelDiscriminator::Unparseable,
                Some(200),
                client_v,
                pac,
            ),
            TunnelDiscriminator::Pptp(h_v)
        );
        assert_eq!(
            resolve_quoted_pptp_discriminator(
                &sessions,
                TunnelDiscriminator::Unparseable,
                Some(200),
                intruder,
                pac,
            ),
            TunnelDiscriminator::Unparseable
        );
    }

    /// #19304: `resolve_quoted_pptp_discriminator_gated` (the SNAT-aware path)
    /// must resolve a post-SNAT `quoted_src != client_a` via the unique-owner
    /// fallback while a single client owns `(0, pac, 200)` (gated by
    /// `pptp_enabled`), fail closed (`Unparseable`) once a second client shares
    /// `(0, pac, 200)` while exact peer lookups still resolve, and resume
    /// resolving to the remaining owner after the first client tears down.
    #[test]
    fn quoted_pptp_gated_snat_fallback_transitions_one_many_one_19304() {
        let mut sessions = SessionTable::new();
        let client_a = IpAddr::from(PEER_A);
        let pac = IpAddr::from(PEER_B);
        let client_v = IpAddr::from([10, 0, 0, 3]);
        let snat_ip = IpAddr::from([198, 51, 100, 1]);

        let h_a = install_call(&mut sessions, 100, 200);
        assert_eq!(
            resolve_quoted_pptp_discriminator_gated(
                &sessions,
                0,
                TunnelDiscriminator::Unparseable,
                Some(200),
                snat_ip,
                pac,
                true,
            ),
            TunnelDiscriminator::Pptp(h_a),
            "single-owner post-SNAT quote must resolve via unique fallback (#9298/#19304)"
        );
        assert_eq!(
            resolve_quoted_pptp_discriminator_gated(
                &sessions,
                0,
                TunnelDiscriminator::Unparseable,
                Some(200),
                snat_ip,
                pac,
                false,
            ),
            TunnelDiscriminator::Unparseable,
            "disabled PPTP ALG must refuse gated resolution (#15950)"
        );

        let h_v = sessions
            .pptp_mut()
            .install(
                crate::session::pptp::PptpCall::new(client_v, 300, pac, 200),
                crate::session::pptp::ControlChannelId::new(client_v, 49_153, pac, 1723),
                1_000,
            )
            .expect("second client call sharing PAC call_id");
        assert_eq!(
            resolve_quoted_pptp_discriminator_gated(
                &sessions,
                0,
                TunnelDiscriminator::Unparseable,
                Some(200),
                snat_ip,
                pac,
                true,
            ),
            TunnelDiscriminator::Unparseable,
            "post-SNAT fallback must fail closed when two clients share (0, pac, 200) (#19304)"
        );
        assert_eq!(
            resolve_quoted_pptp_discriminator_gated(
                &sessions,
                0,
                TunnelDiscriminator::Unparseable,
                Some(200),
                client_a,
                pac,
                true,
            ),
            TunnelDiscriminator::Pptp(h_a)
        );
        assert_eq!(
            resolve_quoted_pptp_discriminator_gated(
                &sessions,
                0,
                TunnelDiscriminator::Unparseable,
                Some(200),
                client_v,
                pac,
                true,
            ),
            TunnelDiscriminator::Pptp(h_v)
        );

        assert!(sessions.pptp_mut().remove(h_a));
        assert_eq!(
            resolve_quoted_pptp_discriminator_gated(
                &sessions,
                0,
                TunnelDiscriminator::Unparseable,
                Some(200),
                snat_ip,
                pac,
                true,
            ),
            TunnelDiscriminator::Pptp(h_v),
            "after client A teardown, unique fallback must resolve to remaining owner h_v (#19304)"
        );
    }
}

// ---------------------------------------------------------------------------
// #15771: the companion-absent fallback of `embedded_icmp_return_resolution` /
// `embedded_icmp_quoted_reply_resolution` must resolve in the flow's own
// routing domain / installing table, never the default `inet.0`/`inet6.0`.
//
// Fixture shape (report §G36-03): the target prefix exists in BOTH the tenant
// table (egress 11) and the default table (egress 99), with distinct neighbors
// so a cross-table leak is observable as egress/neighbor, not just disposition.
// No companion session is installed, so the probe misses and the fresh
// fallback runs. Pre-fix both helpers called the table-free lookup and
// returned egress 99 (RED); post-fix they return egress 11.
// ---------------------------------------------------------------------------
#[cfg(test)]
mod return_resolution_15771 {
    use super::return_resolution::{
        embedded_icmp_quoted_reply_resolution, embedded_icmp_return_resolution,
    };
    use super::*;
    use crate::prefix::{PrefixV4, PrefixV6};

    const TENANT_EGRESS: i32 = 11;
    const DEFAULT_EGRESS: i32 = 99;
    const TENANT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 11];
    const DEFAULT_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 99];
    const TENANT_SRC_MAC: [u8; 6] = [0x02, 0xaa, 0, 0, 0, 11];
    const DEFAULT_SRC_MAC: [u8; 6] = [0x02, 0xaa, 0, 0, 0, 99];

    fn tenant_identity() -> (u32, u32) {
        crate::session::install_table_identity("tenant-a")
    }

    fn v4_target() -> Ipv4Addr {
        Ipv4Addr::new(10, 99, 1, 50)
    }

    fn v6_target() -> Ipv6Addr {
        "2001:db8:99::50".parse().expect("v6 target")
    }

    fn egress_row(_ifindex: i32, src_mac: [u8; 6]) -> EgressInterface {
        EgressInterface {
            bind_ifindex: 0,
            vlan_id: 0,
            mtu: 1500,
            src_mac,
            zone_id: 0,
            redundancy_group: 0,
            primary_v4: None,
            primary_v6: None,
        }
    }

    /// Tenant table + conflicting default table, both families, plus the
    /// tenant install-table registry row. Egress rows give each route its
    /// source MAC so `populate_egress_resolution` completes the resolution.
    fn vrf_forwarding() -> ForwardingState {
        let (domain, check) = tenant_identity();
        let mut state = ForwardingState::default();
        state.has_routing_domains = true;
        state.install_tables.insert(
            domain,
            InstallTables {
                v4: Some("tenant-a.inet.0".to_string()),
                v6: Some("tenant-a.inet6.0".to_string()),
                h2: check,
            },
        );
        state
            .egress
            .insert(TENANT_EGRESS, egress_row(TENANT_EGRESS, TENANT_SRC_MAC));
        state
            .egress
            .insert(DEFAULT_EGRESS, egress_row(DEFAULT_EGRESS, DEFAULT_SRC_MAC));
        state.routes_v4.insert(
            "tenant-a.inet.0".to_string(),
            vec![RouteEntryV4::single(
                PrefixV4::from_net("10.99.1.0/24".parse().expect("tenant v4 prefix")),
                TENANT_EGRESS,
                0,
                Some(v4_target()),
                false,
                String::new(),
                0,
            )],
        );
        state.routes_v4.insert(
            "inet.0".to_string(),
            vec![RouteEntryV4::single(
                PrefixV4::from_net("10.99.1.0/24".parse().expect("default v4 prefix")),
                DEFAULT_EGRESS,
                0,
                Some(v4_target()),
                false,
                String::new(),
                0,
            )],
        );
        state.routes_v6.insert(
            "tenant-a.inet6.0".to_string(),
            vec![RouteEntryV6::single(
                PrefixV6::from_net("2001:db8:99::/64".parse().expect("tenant v6 prefix")),
                TENANT_EGRESS,
                0,
                Some(v6_target()),
                false,
                String::new(),
                0,
            )],
        );
        state.routes_v6.insert(
            "inet6.0".to_string(),
            vec![RouteEntryV6::single(
                PrefixV6::from_net("2001:db8:99::/64".parse().expect("default v6 prefix")),
                DEFAULT_EGRESS,
                0,
                Some(v6_target()),
                false,
                String::new(),
                0,
            )],
        );
        state
    }

    fn neighbors() -> Arc<ShardedNeighborMap> {
        let neighbors = Arc::new(ShardedNeighborMap::new());
        neighbors.insert(
            (TENANT_EGRESS, IpAddr::V4(v4_target())),
            crate::afxdp::types::NeighborEntry { mac: TENANT_MAC },
        );
        neighbors.insert(
            (DEFAULT_EGRESS, IpAddr::V4(v4_target())),
            crate::afxdp::types::NeighborEntry { mac: DEFAULT_MAC },
        );
        neighbors.insert(
            (TENANT_EGRESS, IpAddr::V6(v6_target())),
            crate::afxdp::types::NeighborEntry { mac: TENANT_MAC },
        );
        neighbors.insert(
            (DEFAULT_EGRESS, IpAddr::V6(v6_target())),
            crate::afxdp::types::NeighborEntry { mac: DEFAULT_MAC },
        );
        neighbors
    }

    struct Harness {
        sessions: SessionTable,
        forwarding: ForwardingState,
        dynamic_neighbors: Arc<ShardedNeighborMap>,
        shared_sessions: Arc<crate::afxdp::shared_ops::ShardedSharedSessions>,
        shared_nat_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
        shared_forward_wire_sessions: Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
        owner_indexes: crate::afxdp::types::SharedSessionOwnerRgIndexes,
    }

    impl Harness {
        fn new() -> Self {
            Self {
                sessions: SessionTable::new(),
                forwarding: vrf_forwarding(),
                dynamic_neighbors: neighbors(),
                shared_sessions: Arc::new(crate::afxdp::shared_ops::ShardedSharedSessions::new()),
                shared_nat_sessions: Arc::new(Mutex::new(FastMap::default())),
                shared_forward_wire_sessions: Arc::new(Mutex::new(FastMap::default())),
                owner_indexes: crate::afxdp::types::SharedSessionOwnerRgIndexes::default(),
            }
        }

        fn ctx(&mut self) -> NatMatchCtx<'_> {
            NatMatchCtx {
                sessions: &mut self.sessions,
                forwarding: &self.forwarding,
                dynamic_neighbors: &self.dynamic_neighbors,
                shared_sessions: &self.shared_sessions,
                shared_nat_sessions: &self.shared_nat_sessions,
                shared_owner_rg_indexes: Some(&self.owner_indexes),
                shared_forward_wire_sessions: &self.shared_forward_wire_sessions,
                ingress_zone_override: None,
            }
        }
    }

    fn forward_key_v4(domain: u32) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: 6,
            src_ip: IpAddr::V4(v4_target()),
            dst_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            src_port: 40_000,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: domain,
        }
    }

    fn forward_key_v6(domain: u32) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: 6,
            src_ip: IpAddr::V6(v6_target()),
            dst_ip: IpAddr::V6("2001:db8:ffff::7".parse().expect("v6 dst")),
            src_port: 40_000,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: domain,
        }
    }

    fn plain_decision() -> SessionDecision {
        SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::NoRoute,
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
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        }
    }

    fn assert_tenant(resolution: &ForwardingResolution, what: &str) {
        assert_eq!(
            resolution.disposition,
            ForwardingDisposition::ForwardCandidate,
            "{what}: tenant route must forward, got {resolution:?}"
        );
        assert_eq!(
            resolution.egress_ifindex, TENANT_EGRESS,
            "{what}: must egress via tenant ifindex {TENANT_EGRESS}, not default {DEFAULT_EGRESS}"
        );
        assert_eq!(
            resolution.neighbor_mac,
            Some(TENANT_MAC),
            "{what}: tenant neighbor"
        );
    }

    #[test]
    fn return_resolution_no_companion_uses_tenant_table_v4_15771() {
        let (domain, _) = tenant_identity();
        let mut h = Harness::new();
        let key = forward_key_v4(domain);
        let resolution = embedded_icmp_return_resolution(
            &mut h.ctx(),
            &key,
            plain_decision(),
            IpAddr::V4(v4_target()),
            1_000,
        )
        .0;
        assert_tenant(&resolution, "return v4");
    }

    #[test]
    fn return_resolution_no_companion_uses_tenant_table_v6_15771() {
        let (domain, _) = tenant_identity();
        let mut h = Harness::new();
        let key = forward_key_v6(domain);
        let resolution = embedded_icmp_return_resolution(
            &mut h.ctx(),
            &key,
            plain_decision(),
            IpAddr::V6(v6_target()),
            1_000,
        )
        .0;
        assert_tenant(&resolution, "return v6");
    }

    #[test]
    fn quoted_reply_resolution_no_companion_uses_tenant_table_v4_15771() {
        let (domain, _) = tenant_identity();
        let mut h = Harness::new();
        let key = forward_key_v4(domain);
        let resolution = embedded_icmp_quoted_reply_resolution(
            &mut h.ctx(),
            &key,
            IpAddr::V4(v4_target()),
            1_000,
        );
        assert_tenant(&resolution, "quoted-reply v4");
    }

    #[test]
    fn quoted_reply_resolution_no_companion_uses_tenant_table_v6_15771() {
        let (domain, _) = tenant_identity();
        let mut h = Harness::new();
        let key = forward_key_v6(domain);
        let resolution = embedded_icmp_quoted_reply_resolution(
            &mut h.ctx(),
            &key,
            IpAddr::V6(v6_target()),
            1_000,
        );
        assert_tenant(&resolution, "quoted-reply v6");
    }

    /// #20198: a directional PBR installing-table stamp on the forward decision
    /// must NOT hijack companion-absent return-to-client resolution onto the
    /// PBR table: the client belongs to its native routing domain (`domain 0` ->
    /// default table), matching `reverse_synth.rs` (#10312). Meanwhile
    /// `domain_scoped_fallback_resolution` still honors the installing stamp
    /// for forward/quoted-reply resolution.
    #[test]
    fn return_resolution_stamped_install_table_scopes_fallback_15771() {
        let (domain, check) = tenant_identity();
        let mut h = Harness::new();
        let key = forward_key_v4(0);
        let mut decision = plain_decision();
        decision.install_table_domain = domain;
        decision.install_table_check = check;
        let resolution = embedded_icmp_return_resolution(
            &mut h.ctx(),
            &key,
            decision,
            IpAddr::V4(v4_target()),
            1_000,
        )
        .0;
        assert_eq!(
            resolution.egress_ifindex, DEFAULT_EGRESS,
            "return-to-client must ignore forward PBR stamp and resolve in native table (#20198)"
        );
        assert_eq!(resolution.neighbor_mac, Some(DEFAULT_MAC));

        // Forward/quoted-reply fallback still honors the stamped installing table.
        let fwd_res = super::return_resolution::domain_scoped_fallback_resolution(
            &h.ctx(),
            &key,
            Some(decision),
            IpAddr::V4(v4_target()),
        );
        assert_tenant(&fwd_res, "stamped quoted-reply v4");
    }

    /// An unresolvable stamp must fail closed, never probe the default table.
    #[test]
    fn return_resolution_unresolvable_stamp_fails_closed_15771() {
        let (domain, check) = tenant_identity();
        let mut h = Harness::new();
        h.forwarding.install_tables.remove(&domain);
        let key = forward_key_v4(domain);
        let mut decision = plain_decision();
        decision.install_table_domain = domain;
        decision.install_table_check = check;
        let resolution = embedded_icmp_return_resolution(
            &mut h.ctx(),
            &key,
            decision,
            IpAddr::V4(v4_target()),
            1_000,
        )
        .0;
        assert_eq!(
            resolution.disposition,
            ForwardingDisposition::TableUnavailable,
            "unresolvable installing table must fail closed, got {resolution:?}"
        );
        assert_eq!(resolution.egress_ifindex, 0);
    }

    /// A nonzero routing domain with no registry row must fail closed.
    #[test]
    fn quoted_reply_unknown_domain_fails_closed_15771() {
        let (domain, _) = tenant_identity();
        let mut h = Harness::new();
        h.forwarding.install_tables.remove(&domain);
        let key = forward_key_v4(domain);
        let resolution = embedded_icmp_quoted_reply_resolution(
            &mut h.ctx(),
            &key,
            IpAddr::V4(v4_target()),
            1_000,
        );
        assert_eq!(
            resolution.disposition,
            ForwardingDisposition::TableUnavailable,
            "unknown routing domain must fail closed, got {resolution:?}"
        );
    }

    /// Control: domain 0 / unstamped keeps the historical default-table path.
    #[test]
    fn return_resolution_default_domain_still_uses_default_table_15771() {
        let mut h = Harness::new();
        let key = forward_key_v4(0);
        let resolution = embedded_icmp_return_resolution(
            &mut h.ctx(),
            &key,
            plain_decision(),
            IpAddr::V4(v4_target()),
            1_000,
        )
        .0;
        assert_eq!(
            resolution.disposition,
            ForwardingDisposition::ForwardCandidate
        );
        assert_eq!(
            resolution.egress_ifindex, DEFAULT_EGRESS,
            "control: default-domain flow must keep resolving in inet.0"
        );
        assert_eq!(resolution.neighbor_mac, Some(DEFAULT_MAC));
    }
}

/// #19164 review (P1-3 & P2): guard `nat_match_v4` / `nat_match_v6` and
/// `embedded_icmp_return_resolution` against:
/// 1. NAT64 fallthrough into same-family reversal (`nat.nat64 == true` or
///    `nat64_reverse.is_some()` must return `NoMatch` without charging F-077
///    and never populate `reply_reverse`);
/// 2. an untranslated reply quote hitting a forward-only session
///    (`is_reverse == false`), which must leave `reply_reverse == None`.
#[cfg(test)]
mod reply_reverse_guards_19164 {
    use super::return_resolution::embedded_icmp_return_resolution;
    use super::*;
    use crate::afxdp::tests_support::{
        build_icmp_te_frame_v4_with_mac, build_icmpv6_te_frame_with_mac,
    };

    fn meta_v4(len: usize) -> UserspaceDpMeta {
        UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            ingress_ifindex: 12,
            l3_offset: 14,
            l4_offset: 34,
            payload_offset: 42,
            pkt_len: len as u16,
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_ICMP,
            ..UserspaceDpMeta::default()
        }
    }

    fn meta_v6(len: usize) -> UserspaceDpMeta {
        UserspaceDpMeta {
            magic: USERSPACE_META_MAGIC,
            version: USERSPACE_META_VERSION,
            length: std::mem::size_of::<UserspaceDpMeta>() as u16,
            ingress_ifindex: 12,
            l3_offset: 14,
            l4_offset: 54,
            payload_offset: 62,
            pkt_len: len as u16,
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_ICMPV6,
            ..UserspaceDpMeta::default()
        }
    }

    /// P1-3: a NAT64 reverse half (v4 wire tuple with `nat.nat64 == true` and
    /// missing neighbor) must return `NoMatch` from `nat_match_v4` without
    /// charging F-077 or populating `reply_reverse`, and a NAT64 v6 forward
    /// half must likewise return `NoMatch` from `nat_match_v6`.
    #[test]
    fn nat64_reverse_half_rejected_by_same_family_icmp_matcher_19164() {
        let forwarding = ForwardingState::default();
        let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
        let shared_sessions = Arc::new(crate::afxdp::shared_ops::ShardedSharedSessions::new());
        let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
        let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
        let owner_indexes = crate::afxdp::types::SharedSessionOwnerRgIndexes::default();

        // --- IPv4 outer quoting NAT64 v4 forward packet (hits NAT64 v4 reverse half via reply key) ---
        let mut sessions = SessionTable::new();
        let router_v4 = Ipv4Addr::new(198, 51, 100, 1);
        let pool_v4 = Ipv4Addr::new(203, 0, 113, 10);
        let server_v4 = Ipv4Addr::new(198, 51, 100, 42);
        let nat64_rev_key = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(server_v4),
            dst_ip: IpAddr::V4(pool_v4),
            src_port: 443,
            dst_port: 40_001,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        assert!(sessions.install_with_protocol_with_origin(
            nat64_rev_key.clone(),
            SessionDecision {
                resolution: ForwardingResolution {
                    disposition: ForwardingDisposition::MissingNeighbor,
                    local_ifindex: 0,
                    egress_ifindex: 24,
                    tx_ifindex: 24,
                    tunnel_endpoint_id: 0,
                    next_hop: Some(IpAddr::V6("2001:db8:1::100".parse().expect("v6 client"))),
                    neighbor_mac: None,
                    src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x01, 0x01]),
                    tx_vlan_id: 0,
                    source_ifindex: 0,
                    route_mtu: 0,
                    transport_route_mtu: 0,
                    outer_egress_ifindex: 0,
                },
                nat: NatDecision {
                    nat64: true,
                    ..NatDecision::default()
                },
                install_table_domain: 0,
                install_table_check: 0,
            },
            SessionMetadata {
                peer_egress_ifindex: None,
                forward_wire_alias_origin: false,
                ingress_zone: 2,
                egress_zone: 1,
                ingress_zone_check: 0,
                egress_zone_check: 0,
                ingress_ifindex: 0,
                ingress_vlan_id: 0,
                forward_ingress_vlan_id: None,
                owner_rg_id: 0,
                fabric_ingress: false,
                is_reverse: true,
                nat64_reverse: Some(crate::nat64::Nat64ReverseInfo {
                    orig_src_v6: "2001:db8:1::100".parse().expect("v6 client"),
                    orig_dst_v6: "64:ff9b::c633:642a".parse().expect("pref64 dst"),
                }),
                log_session_init: false,
                log_session_close: false,
                policy_id: 0,
                inactivity_timeout_ns: None,
                policy_counter_idx: 0,
                policy_counter: None,
                nat_scope_ifindex: None,
            },
            crate::session::SessionOrigin::ReverseFlow,
            1_000,
            PROTO_TCP,
            0x18,
        ));
        let frame_v4 = build_icmp_te_frame_v4_with_mac(
            router_v4,
            pool_v4,
            server_v4,
            40_001,
            443,
            PROTO_TCP,
            [0x02, 0xbf, 0x72, 0x00, 0x80, 0x08],
        );
        let outcome_v4 = try_embedded_icmp_nat_match_from_frame_with_owner_indexes(
            &frame_v4,
            meta_v4(frame_v4.len()),
            &mut sessions,
            &forwarding,
            &dynamic_neighbors,
            &shared_sessions,
            &shared_nat_sessions,
            &owner_indexes,
            &shared_forward_wire_sessions,
            2_000,
            None,
        );
        assert!(
            matches!(outcome_v4, EmbeddedMatchOutcome::NoMatch),
            "NAT64 v4 reverse half must return NoMatch in nat_match_v4, got {outcome_v4:?}"
        );
        // Verify F-077 budget was NOT charged: all 64 burst tokens remain available.
        for i in 0..64 {
            assert!(
                sessions.note_icmp_error_delivered(&nat64_rev_key, 2_000),
                "F-077 token {i} must still be available (NAT64 rejection precedes budget charge)"
            );
        }

        // --- IPv6 outer quoting NAT64 v6 forward packet (hits NAT64 v6 forward half) ---
        let mut sessions_v6 = SessionTable::new();
        let router_v6: Ipv6Addr = "2001:db8:1::1".parse().expect("router v6");
        let client_v6: Ipv6Addr = "2001:db8:1::100".parse().expect("client v6");
        let pref64_dst: Ipv6Addr = "64:ff9b::c633:642a".parse().expect("pref64 dst");
        let nat64_fwd_key = SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6(client_v6),
            dst_ip: IpAddr::V6(pref64_dst),
            src_port: 12345,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        assert!(sessions_v6.install_with_protocol(
            nat64_fwd_key.clone(),
            SessionDecision {
                resolution: ForwardingResolution {
                    disposition: ForwardingDisposition::MissingNeighbor,
                    local_ifindex: 0,
                    egress_ifindex: 12,
                    tx_ifindex: 12,
                    tunnel_endpoint_id: 0,
                    next_hop: Some(IpAddr::V4(server_v4)),
                    neighbor_mac: None,
                    src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
                    tx_vlan_id: 0,
                    source_ifindex: 0,
                    route_mtu: 0,
                    transport_route_mtu: 0,
                    outer_egress_ifindex: 0,
                },
                nat: NatDecision {
                    nat64: true,
                    rewrite_src: Some(IpAddr::V4(pool_v4)),
                    rewrite_dst: Some(IpAddr::V4(server_v4)),
                    rewrite_src_port: Some(40_001),
                    ..NatDecision::default()
                },
                install_table_domain: 0,
                install_table_check: 0,
            },
            SessionMetadata {
                peer_egress_ifindex: None,
                forward_wire_alias_origin: false,
                ingress_zone: 1,
                egress_zone: 2,
                ingress_zone_check: 0,
                egress_zone_check: 0,
                ingress_ifindex: 0,
                ingress_vlan_id: 0,
                forward_ingress_vlan_id: None,
                owner_rg_id: 0,
                fabric_ingress: false,
                is_reverse: false,
                nat64_reverse: None,
                log_session_init: false,
                log_session_close: false,
                policy_id: 0,
                inactivity_timeout_ns: None,
                policy_counter_idx: 0,
                policy_counter: None,
                nat_scope_ifindex: None,
            },
            1_000,
            PROTO_TCP,
            0x18,
        ));
        let frame_v6 = build_icmpv6_te_frame_with_mac(
            router_v6,
            client_v6,
            pref64_dst,
            12345,
            443,
            PROTO_TCP,
            [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
        );
        let outcome_v6 = try_embedded_icmp_nat_match_from_frame_with_owner_indexes(
            &frame_v6,
            meta_v6(frame_v6.len()),
            &mut sessions_v6,
            &forwarding,
            &dynamic_neighbors,
            &shared_sessions,
            &shared_nat_sessions,
            &owner_indexes,
            &shared_forward_wire_sessions,
            2_000,
            None,
        );
        assert!(
            matches!(outcome_v6, EmbeddedMatchOutcome::NoMatch),
            "NAT64 v6 forward half must return NoMatch in nat_match_v6, got {outcome_v6:?}"
        );
        for i in 0..64 {
            assert!(
                sessions_v6.note_icmp_error_delivered(&nat64_fwd_key, 2_000),
                "F-077 token {i} must still be available (NAT64 v6 rejection precedes budget charge)"
            );
        }
    }

    /// P2: an untranslated reply quote hitting a forward-only session
    /// (`is_reverse == false`, no reverse half) must leave
    /// `reply_reverse == None` in both `nat_match_v4` and `nat_match_v6`, and
    /// `embedded_icmp_return_resolution` itself must never wrap a
    /// non-reverse (`is_reverse == false`) lookup in `Some(ReplyReverse)`.
    #[test]
    fn untranslated_reply_quote_on_forward_only_leaves_reply_reverse_none_19164() {
        let forwarding = ForwardingState::default();
        let dynamic_neighbors = Arc::new(ShardedNeighborMap::default());
        let shared_sessions = Arc::new(crate::afxdp::shared_ops::ShardedSharedSessions::new());
        let shared_nat_sessions = Arc::new(Mutex::new(FastMap::default()));
        let shared_forward_wire_sessions = Arc::new(Mutex::new(FastMap::default()));
        let owner_indexes = crate::afxdp::types::SharedSessionOwnerRgIndexes::default();

        // --- IPv4 forward-only untranslated session ---
        let mut sessions_v4 = SessionTable::new();
        let router_v4 = Ipv4Addr::new(10, 0, 61, 1);
        let client_v4 = Ipv4Addr::new(10, 0, 61, 102);
        let server_v4 = Ipv4Addr::new(198, 51, 100, 42);
        let fwd_key_v4 = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(client_v4),
            dst_ip: IpAddr::V4(server_v4),
            src_port: 12345,
            dst_port: 80,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let fwd_decision = SessionDecision {
            resolution: ForwardingResolution {
                disposition: ForwardingDisposition::ForwardCandidate,
                local_ifindex: 0,
                egress_ifindex: 12,
                tx_ifindex: 12,
                tunnel_endpoint_id: 0,
                next_hop: Some(IpAddr::V4(server_v4)),
                neighbor_mac: Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]),
                src_mac: Some([0x02, 0xbf, 0x72, 0x00, 0x80, 0x08]),
                tx_vlan_id: 0,
                source_ifindex: 0,
                route_mtu: 0,
                transport_route_mtu: 0,
                outer_egress_ifindex: 0,
            },
            nat: NatDecision::default(),
            install_table_domain: 0,
            install_table_check: 0,
        };
        let fwd_meta = SessionMetadata {
            peer_egress_ifindex: None,
            forward_wire_alias_origin: false,
            ingress_zone: 1,
            egress_zone: 2,
            ingress_zone_check: 0,
            egress_zone_check: 0,
            ingress_ifindex: 0,
            ingress_vlan_id: 0,
            forward_ingress_vlan_id: None,
            owner_rg_id: 0,
            fabric_ingress: false,
            is_reverse: false,
            nat64_reverse: None,
            log_session_init: false,
            log_session_close: false,
            policy_id: 0,
            inactivity_timeout_ns: None,
            policy_counter_idx: 0,
            policy_counter: None,
            nat_scope_ifindex: None,
        };
        assert!(sessions_v4.install_with_protocol(
            fwd_key_v4.clone(),
            fwd_decision,
            fwd_meta.clone(),
            1_000,
            PROTO_TCP,
            0x18,
        ));
        // Direct check on `embedded_icmp_return_resolution`: querying with the
        // reversed tuple probes `fwd_key_v4` (`is_reverse == false`) and must
        // return `reply_reverse == None`.
        let rev_query_v4 = SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(server_v4),
            dst_ip: IpAddr::V4(client_v4),
            src_port: 80,
            dst_port: 12345,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        let mut ctx = NatMatchCtx {
            sessions: &mut sessions_v4,
            forwarding: &forwarding,
            dynamic_neighbors: &dynamic_neighbors,
            shared_sessions: &shared_sessions,
            shared_nat_sessions: &shared_nat_sessions,
            shared_owner_rg_indexes: Some(&owner_indexes),
            shared_forward_wire_sessions: &shared_forward_wire_sessions,
            ingress_zone_override: None,
        };
        let (_, direct_reply_rev) = embedded_icmp_return_resolution(
            &mut ctx,
            &rev_query_v4,
            fwd_decision,
            IpAddr::V4(server_v4),
            2_000,
        );
        assert!(
            direct_reply_rev.is_none(),
            "embedded_icmp_return_resolution must not return ReplyReverse for is_reverse=false"
        );
        // ICMPv4 error quoting the REPLY packet (server:80 -> client:12345).
        let reply_quote_v4 = build_icmp_te_frame_v4_with_mac(
            router_v4,
            server_v4,
            client_v4,
            80,
            12345,
            PROTO_TCP,
            [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
        );
        match try_embedded_icmp_nat_match_from_frame_with_owner_indexes(
            &reply_quote_v4,
            meta_v4(reply_quote_v4.len()),
            &mut sessions_v4,
            &forwarding,
            &dynamic_neighbors,
            &shared_sessions,
            &shared_nat_sessions,
            &owner_indexes,
            &shared_forward_wire_sessions,
            2_000,
            None,
        ) {
            EmbeddedMatchOutcome::Match(m) => {
                assert!(m.quoted_is_reply, "v4 reply quote must set quoted_is_reply");
                assert!(
                    m.reply_reverse.is_none(),
                    "v4 untranslated reply quote on forward-only session must leave reply_reverse=None"
                );
            }
            other => panic!("expected Match for v4 untranslated reply quote, got {other:?}"),
        }

        // --- IPv6 forward-only untranslated session ---
        let mut sessions_v6 = SessionTable::new();
        let router_v6: Ipv6Addr = "2001:db8:1::1".parse().expect("router v6");
        let client_v6: Ipv6Addr = "2001:db8:1::102".parse().expect("client v6");
        let server_v6: Ipv6Addr = "2001:db8:2::42".parse().expect("server v6");
        let fwd_key_v6 = SessionKey {
            addr_family: libc::AF_INET6 as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V6(client_v6),
            dst_ip: IpAddr::V6(server_v6),
            src_port: 12345,
            dst_port: 80,
            discriminator: Default::default(),
            routing_domain: 0,
        };
        assert!(sessions_v6.install_with_protocol(
            fwd_key_v6,
            fwd_decision,
            fwd_meta,
            1_000,
            PROTO_TCP,
            0x18,
        ));
        let reply_quote_v6 = build_icmpv6_te_frame_with_mac(
            router_v6,
            server_v6,
            client_v6,
            80,
            12345,
            PROTO_TCP,
            [0x02, 0xbf, 0x72, 0x00, 0x01, 0x01],
        );
        match try_embedded_icmp_nat_match_from_frame_with_owner_indexes(
            &reply_quote_v6,
            meta_v6(reply_quote_v6.len()),
            &mut sessions_v6,
            &forwarding,
            &dynamic_neighbors,
            &shared_sessions,
            &shared_nat_sessions,
            &owner_indexes,
            &shared_forward_wire_sessions,
            2_000,
            None,
        ) {
            EmbeddedMatchOutcome::Match(m) => {
                assert!(m.quoted_is_reply, "v6 reply quote must set quoted_is_reply");
                assert!(
                    m.reply_reverse.is_none(),
                    "v6 untranslated reply quote on forward-only session must leave reply_reverse=None"
                );
            }
            other => panic!("expected Match for v6 untranslated reply quote, got {other:?}"),
        }
    }
}
