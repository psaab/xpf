use super::*;

/// #16217: INPUT evidence for the ct-slice collector and the export
/// stamp — reverse service observed for the canonical key anywhere
/// in the shared maps. Fail-closed: only an ACTUAL reverse packet
/// count > 0 read off a row counts (`SyncedSessionEntry::rev_packets`,
/// snapshotted from the serving forward entry's admitted reverse
/// counters at publish/restamp time). Mere existence of a synthesized
/// reverse companion NEVER counts — it is published with
/// `rev_packets = 0`. A shared row's Established WIRE is deliberately
/// NOT read here: shared Established is an OUTPUT of the restamp this
/// evidence feeds, so importing it would be chicken-and-egg. (The
/// import/GC consumers that may trust the wire use
/// `shared_node_served_evidence` instead.)
///
/// Scope (fold B2) + cost (fold B5): O(1) keyed gets only, full
/// `SessionKey` equality. The pre-fold full-map scan compared
/// `bare_tuple()`, so identical 5-tuples in another routing domain
/// (or another tunnel discriminator) leaked reverse counts into
/// this key's evidence — the adoption arm was scoped (Codex
/// cross-VRF) but the ct-slice promotion and bulk-export stamp
/// were not, so a cross-VRF sibling could promote/stamp a pending
/// row Established here. A row vouches when its stored key IS the
/// canonical key, the derived reverse companion, the forward-wire
/// alias, or the NAT'd reverse companion. A reverse row's
/// `rev_packets` IS this pair's reverse count by construction; a
/// forward row stored under the canonical (or wire-alias) key
/// carries the pair's counters too (snapshotted from the serving
/// forward entry).
///
/// Lock order: `shared_sessions` THEN `shared_forward_wire_sessions`
/// — the single node-wide order for the shared maps. Every function
/// that needs both maps takes them in this order and never holds
/// them in reverse (`restamp_shared_forward_wire_established` takes
/// only `shared_forward_wire_sessions` for in-place updates, #19473).
fn collect_shared_completion_evidence_primary(
    shared_sessions: &ShardedSharedSessions,
    key: &SessionKey,
    nat: crate::nat::NatDecision,
    ev: &mut crate::session::NodeServedEvidence,
) {
    let reverse_key = crate::session::reverse_session_key(key, nat);
    let wire_key = crate::session::forward_wire_key(key, nat);
    let rev_wire_key = crate::session::forward_wire_key(&reverse_key, nat);
    for k in [key, &reverse_key, &wire_key, &rev_wire_key] {
        shared_sessions.with_entry(k, |entry| {
            if let Some(entry) = entry
                && entry.rev_packets > 0
                && (entry.metadata.is_reverse || *k == *key || *k == wire_key)
            {
                ev.rev_packets_any = ev.rev_packets_any.max(entry.rev_packets);
            }
        });
    }
}

fn collect_shared_completion_evidence_wires(
    wires: &FastMap<SessionKey, SyncedSessionEntry>,
    key: &SessionKey,
    nat: crate::nat::NatDecision,
    ev: &mut crate::session::NodeServedEvidence,
) {
    let reverse_key = crate::session::reverse_session_key(key, nat);
    let wire_key = crate::session::forward_wire_key(key, nat);
    let rev_wire_key = crate::session::forward_wire_key(&reverse_key, nat);
    for k in [key, &reverse_key, &wire_key, &rev_wire_key] {
        if let Some(entry) = wires.get(k)
            && entry.rev_packets > 0
            && (entry.metadata.is_reverse || *k == *key || *k == wire_key)
        {
            ev.rev_packets_any = ev.rev_packets_any.max(entry.rev_packets);
        }
    }
}

/// Whether a live primary row still derives the exact, routing-scoped alias
/// being probed. Canonical reverse keys normally zero the domain for shared
/// reverse-match admission; evidence must restore the owner's scope.
fn shared_node_served_entry_claims_alias(
    entry: &SyncedSessionEntry,
    key: &SessionKey,
) -> bool {
    if entry.key.routing_domain != key.routing_domain {
        return false;
    }
    if entry.metadata.is_reverse {
        // A reverse NAT row derives both the canonical forward tuple and
        // its plain-reverse wire alias (used by an Opening promoted row).
        crate::session::reverse_session_key(&entry.key, entry.decision.nat) == *key
            || crate::session::reverse_session_key(
                &entry.key,
                crate::nat::NatDecision::default(),
            ) == *key
    } else {
        let mut canonical =
            crate::session::reverse_canonical_key(&entry.key, entry.decision.nat);
        canonical.routing_domain = entry.key.routing_domain;
        crate::session::reverse_session_key(&entry.key, entry.decision.nat) == *key
            || canonical == *key
    }
}

#[cfg(test)]
pub(in crate::afxdp) fn shared_completion_evidence(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    key: &SessionKey,
) -> crate::session::NodeServedEvidence {
    let mut ev = crate::session::NodeServedEvidence::default();
    let primary_nat = shared_sessions.with_entry(key, |e| e.map(|e| e.decision.nat));
    if let Some(nat) = primary_nat {
        collect_shared_completion_evidence_primary(shared_sessions, key, nat, &mut ev);
        let wires = lock_shared_recover(shared_forward_wire_sessions);
        collect_shared_completion_evidence_wires(&wires, key, nat, &mut ev);
    } else {
        let nat = {
            let wires = lock_shared_recover(shared_forward_wire_sessions);
            let nat = wires.get(key).map(|e| e.decision.nat).unwrap_or_default();
            collect_shared_completion_evidence_wires(&wires, key, nat, &mut ev);
            nat
        };
        collect_shared_completion_evidence_primary(shared_sessions, key, nat, &mut ev);
    }
    ev
}

/// #18662 / #18792: compute every pending worker row's evidence using sharded
/// primary probes plus ONE `shared_forward_wire_sessions` lock per worker slice
/// (zero shard-to-wire lock nesting). Strict local completions are left untouched.
pub(in crate::afxdp) fn shared_completion_evidence_batch(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    candidates: &mut [crate::session::NodeServedForwardCandidate],
) {
    if !candidates.iter().any(|candidate| candidate.needs_shared) {
        return;
    }
    let mut primary_nats: Vec<Option<crate::nat::NatDecision>> = Vec::with_capacity(candidates.len());
    for candidate in candidates.iter_mut() {
        if !candidate.needs_shared {
            primary_nats.push(None);
            continue;
        }
        let mut ev = crate::session::NodeServedEvidence::default();
        let primary_nat = shared_sessions.with_entry(&candidate.key, |e| e.map(|e| e.decision.nat));
        if let Some(nat) = primary_nat {
            collect_shared_completion_evidence_primary(shared_sessions, &candidate.key, nat, &mut ev);
        }
        candidate.shared = ev;
        primary_nats.push(primary_nat);
    }
    let mut wire_only_fallbacks: Vec<(usize, crate::nat::NatDecision)> = Vec::new();
    {
        let wires = lock_shared_recover(shared_forward_wire_sessions);
        #[cfg(test)]
        {
            SHARED_COMPLETION_EVIDENCE_BATCH_LOCK_PAIRS_18662
                .with(|count| count.set(count.get() + 1));
            let pending_rows = candidates
                .iter()
                .filter(|candidate| candidate.needs_shared)
                .count() as u64;
            SHARED_COMPLETION_EVIDENCE_BATCH_PENDING_ROWS_18662
                .with(|count| count.set(count.get() + pending_rows));
        }
        for (idx, candidate) in candidates.iter_mut().enumerate() {
            if !candidate.needs_shared {
                continue;
            }
            let nat = match primary_nats[idx] {
                Some(nat) => nat,
                None => {
                    let nat = wires
                        .get(&candidate.key)
                        .map(|e| e.decision.nat)
                        .unwrap_or_default();
                    wire_only_fallbacks.push((idx, nat));
                    nat
                }
            };
            collect_shared_completion_evidence_wires(
                &wires,
                &candidate.key,
                nat,
                &mut candidate.shared,
            );
        }
    }
    for (idx, nat) in wire_only_fallbacks {
        let candidate = &mut candidates[idx];
        collect_shared_completion_evidence_primary(
            shared_sessions,
            &candidate.key,
            nat,
            &mut candidate.shared,
        );
    }
}

#[cfg(test)]
thread_local! {
    pub(in crate::afxdp) static SHARED_COMPLETION_EVIDENCE_BATCH_LOCK_PAIRS_18662: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
    pub(in crate::afxdp) static SHARED_COMPLETION_EVIDENCE_BATCH_PENDING_ROWS_18662: std::cell::Cell<u64> =
        const { std::cell::Cell::new(0) };
}

/// #16223: node-level served-handshake evidence for `key` (either half of
/// the pair), with #18722/#18742's counts, incarnation and recency proof.
/// #18663: every branch is a keyed primary or alias lookup. Direct and plain
/// reverse keys retain precedence; translated aliases resolve through the
/// live alias-owner index maintained with `shared_sessions` under the same
/// lock. Alias collisions fail closed, and the resolved primary is checked
/// again while that lock remains held.
pub(in crate::afxdp) fn shared_node_served_evidence(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    key: &SessionKey,
) -> crate::session::NodeServedEvidence {
    let established = crate::session::TcpHandshakeState::Established.to_wire();
    let mut evidence = crate::session::NodeServedEvidence::default();
    #[cfg(test)]
    let work = std::cell::Cell::new(0u64);
    let mut record = |entry: &SyncedSessionEntry| {
        let entry_established = entry.tcp_handshake_state == established;
        if !entry_established && key.protocol == crate::ip_proto::PROTO_TCP {
            return false;
        }
        let canonical_owned;
        let canonical = if entry.metadata.is_reverse {
            #[cfg(test)]
            {
                work.set(work.get() + 1);
            }
            let forward = crate::session::reverse_session_key(&entry.key, entry.decision.nat);
            if let Some(fwd_entry) = shared_sessions.get_cloned(&forward) {
                canonical_owned = fwd_entry;
                &canonical_owned
            } else {
                entry
            }
        } else {
            entry
        };
        let is_established =
            entry_established || canonical.tcp_handshake_state == established;
        if !is_established {
            // #20057: an unestablished one-way non-TCP row (e.g. UDP with an
            // application inactivity-timeout moved by RX-ring balancer) never
            // sets `tcp_handshake_state == Established`, yet its serving
            // sibling still stamps `sibling_last_seen_ns`. Surface the exact
            // incarnation + sibling packet timestamp while keeping
            // `shared_established == false` so the old owner keeps it alive
            // without promoting it to bidirectionally established.
            if canonical.sibling_last_seen_ns != 0 {
                evidence.shared_incarnation = Some((canonical.session_id, canonical.generation));
                evidence.shared_sibling_last_seen_ns = Some(canonical.sibling_last_seen_ns);
                return true;
            }
            return false;
        }
        evidence.handshake_wire = if entry_established {
            entry.tcp_handshake_state
        } else {
            canonical.tcp_handshake_state
        };
        evidence.shared_established = true;
        evidence.shared_served =
            Some(canonical.fwd_packets.saturating_add(canonical.rev_packets));
        evidence.shared_incarnation = Some((canonical.session_id, canonical.generation));
        evidence.shared_sibling_last_seen_ns = (canonical.sibling_last_seen_ns != 0)
            .then_some(canonical.sibling_last_seen_ns);
        true
    };

    #[cfg(test)]
    {
        work.set(work.get() + 1);
    }
    let mut found = false;
    if let Some(entry) = shared_sessions.get_cloned(key) {
        found = record(&entry);
    }
    if !found {
        let reverse =
            crate::session::reverse_session_key(key, crate::nat::NatDecision::default());
        #[cfg(test)]
        {
            work.set(work.get() + 1);
        }
        let verified = {
            let shard = shared_sessions.lock_shard_for(&reverse);
            if let Some(entry) = shard.get(&reverse) {
                #[cfg(test)]
                {
                    work.set(work.get() + 1);
                }
                let owner = lock_shared_recover(&shared_owner_rg_indexes.served_aliases)
                    .unique_owner(key)
                    .cloned();
                (owner.as_ref() == Some(&entry.key)
                    && shared_node_served_entry_claims_alias(entry, key))
                .then(|| entry.clone())
            } else {
                None
            }
        };
        if let Some(entry) = verified {
            found = record(&entry);
        }
    }
    if !found {
        #[cfg(test)]
        {
            work.set(work.get() + 1);
        }
        // Read candidate owner from `served_aliases`, drop it, then re-verify
        // under canonical `shard -> served_aliases` order (#18663/#18792).
        let owner = lock_shared_recover(&shared_owner_rg_indexes.served_aliases)
            .unique_owner(key)
            .cloned();
        if let Some(owner) = owner {
            #[cfg(test)]
            {
                work.set(work.get() + 1);
            }
            let verified = {
                let shard = shared_sessions.lock_shard_for(&owner);
                let still_unique = lock_shared_recover(&shared_owner_rg_indexes.served_aliases)
                    .unique_owner(key)
                    == Some(&owner);
                if still_unique {
                    shard
                        .get(&owner)
                        .filter(|entry| shared_node_served_entry_claims_alias(entry, key))
                        .cloned()
                } else {
                    None
                }
            };
            if let Some(entry) = verified {
                let _ = record(&entry);
            }
        }
    }
    #[cfg(test)]
    NODE_SERVED_WORK_18663.with(|stats| {
        let (calls, total_work) = stats.get();
        stats.set((calls + 1, total_work + work.get()));
    });
    evidence
}

// #18663: the proof counter measures actual keyed lookup work, not table rows.
#[cfg(test)]
thread_local! {
    pub(in crate::afxdp) static NODE_SERVED_WORK_18663: std::cell::Cell<(u64, u64)> =
        const { std::cell::Cell::new((0, 0)) };
}
#[inline]
fn incarnation_fenced(source_session_id: u64, entry_session_id: u64) -> bool {
    source_session_id != 0 && entry_session_id != 0 && entry_session_id != source_session_id
}

/// #16223 / #20309: restamp the shared synced entries for `forward_key` (and
/// its derived reverse companion) to the Established handshake wire
/// once a serving worker completes the pair, fenced on `source_session_id` so
/// a stale incarnation S1 can never promote a replacement S2 sitting at the
/// same 5-tuple.
pub(in crate::afxdp) fn restamp_shared_handshake_established_for_incarnation(
    shared_sessions: &Arc<ShardedSharedSessions>,
    forward_key: &SessionKey,
    nat: crate::nat::NatDecision,
    source_session_id: u64,
) {
    let established = crate::session::TcpHandshakeState::Established.to_wire();
    let mut stale_incarnation = false;
    let mut canonical_nat = nat;
    shared_sessions.with_entry_mut(forward_key, |entry| {
        if let Some(entry) = entry {
            if incarnation_fenced(source_session_id, entry.session_id) {
                stale_incarnation = true;
                return;
            }
            if !entry.metadata.is_reverse
                && source_session_id != 0
                && entry.session_id == source_session_id
            {
                canonical_nat = entry.decision.nat;
            }
            if entry.tcp_handshake_state != established {
                entry.tcp_handshake_state = established;
                // #19992: SYN install stamped the 20 s opening timeout; clear
                // it on promotion to Established (when not already closing) so
                // `SharedSessionSweeper` derives the established idle window.
                if entry.protocol == crate::ip_proto::PROTO_TCP && entry.tcp_close_class == 0 {
                    entry.expires_after_ns = 0;
                }
            }
        }
    });
    if stale_incarnation {
        return;
    }
    let reverse_key = crate::session::reverse_session_key(forward_key, canonical_nat);
    if reverse_key != *forward_key {
        shared_sessions.with_entry_mut(&reverse_key, |entry| {
            if let Some(entry) = entry
                && !incarnation_fenced(source_session_id, entry.session_id)
                && entry.tcp_handshake_state != established
            {
                entry.tcp_handshake_state = established;
                if entry.protocol == crate::ip_proto::PROTO_TCP && entry.tcp_close_class == 0 {
                    entry.expires_after_ns = 0;
                }
            }
        });
    }
}

/// #20309: incarnation-fenced reverse-packet evidence restamp. Mirrors the
/// Phase 2 fence in `restamp_shared_packet_counts` so a stale worker retaining
/// S1 cannot stamp `rev_packets` onto a replacement S2 on the same tuple.
pub(in crate::afxdp) fn restamp_shared_rev_packets_for_incarnation(
    shared_sessions: &Arc<ShardedSharedSessions>,
    forward_key: &SessionKey,
    nat: crate::nat::NatDecision,
    source_session_id: u64,
    rev_packets: u64,
) {
    if rev_packets == 0 {
        return;
    }
    let mut stale_incarnation = false;
    let mut canonical_nat = nat;
    shared_sessions.with_entry_mut(forward_key, |entry| {
        if let Some(entry) = entry {
            if incarnation_fenced(source_session_id, entry.session_id) {
                stale_incarnation = true;
                return;
            }
            if !entry.metadata.is_reverse
                && source_session_id != 0
                && entry.session_id == source_session_id
            {
                canonical_nat = entry.decision.nat;
            }
            entry.rev_packets = entry.rev_packets.max(rev_packets);
        }
    });
    if stale_incarnation {
        return;
    }
    let reverse_key = crate::session::reverse_session_key(forward_key, canonical_nat);
    if reverse_key != *forward_key {
        shared_sessions.with_entry_mut(&reverse_key, |entry| {
            if let Some(entry) = entry
                && !incarnation_fenced(source_session_id, entry.session_id)
            {
                entry.rev_packets = entry.rev_packets.max(rev_packets);
            }
        });
    }
}

#[cfg(test)]
pub(in crate::afxdp) fn restamp_shared_rev_packets(
    shared_sessions: &Arc<ShardedSharedSessions>,
    forward_key: &SessionKey,
    nat: crate::nat::NatDecision,
    rev_packets: u64,
) {
    restamp_shared_rev_packets_for_incarnation(shared_sessions, forward_key, nat, 0, rev_packets);
}

/// #19175 fold 1 (Codex P2-1): publish an Owner replay's TCP close to the
/// shared maps. Before this, no close a worker applied ever reached them:
/// the replay and the cross-worker relay consumer mutate worker tables
/// only, and a promotion in the same packet publishes the pre-replay row.
/// So a shared row stayed open after its flow closed, and two readers act
/// on that class:
/// - a same-tuple SYN on a worker without the local closed row takes the
///   closing-incarnation path only for a shared class != 0
///   (`probe_closing_syn_candidate`); otherwise it resolves and reuses the
///   old incarnation's session and NAT;
/// - a materialize installs the shared class (`upsert_synced_with_origin`).
///
/// Each publication raises its row's class in `shared_sessions` and, for a
/// forward row, the clones `publish_shared_session` keeps under its NAT
/// aliases (`shared_nat_sessions`: the reply wire tuple and the canonical
/// reply tuple) and its forward-wire alias (`shared_forward_wire_sessions`).
///
/// Incarnation-safe: a row is written only when it is this publication's
/// incarnation, by the strict rule (`raise_shared_close_class`): its own
/// key (an alias whose slot another forward row took is skipped), the same
/// NAT decision, and the same NONZERO session id. A zero shared id is the
/// unknown/legacy sentinel and proves nothing (#19063's rule, stricter than
/// `promote::same_synced_incarnation`), so such a row keeps its class. A
/// newer incarnation that replaced the row between the close and this call
/// is therefore never closed by the old one. Monotonic: the class only
/// rises (`TcpCloseClass::wire_rank`), so a late call cannot lower a class
/// a peer import or another worker raised.
///
/// Lock order: each map is taken alone, in turn, and released before the
/// next (`shared_sessions`, `shared_nat_sessions`,
/// `shared_forward_wire_sessions`); none is nested and no install permit is
/// held, so it adds no edge to the node-wide order. Cost: runs only on a
/// close transition, at most three lock acquisitions and six keyed gets.
/// Returns how many rows it raised.
pub(in crate::afxdp) fn restamp_shared_close_classes(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_nat_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    publications: &[crate::session::SharedClosePublication],
) -> usize {
    let mut raised = 0;
    for publication in publications {
        shared_sessions.with_entry_mut(&publication.key, |entry| {
            if let Some(entry) = entry {
                raised += usize::from(raise_shared_close_class(entry, publication));
            }
        });
    }
    if !publications.iter().any(|publication| !publication.is_reverse) {
        return raised;
    }
    {
        let mut nat_sessions = lock_shared_recover(shared_nat_sessions);
        for publication in publications.iter().filter(|publication| !publication.is_reverse) {
            let wire = crate::session::reverse_session_key(&publication.key, publication.nat);
            let canonical = crate::session::reverse_canonical_key(&publication.key, publication.nat);
            if let Some(entry) = nat_sessions.get_mut(&wire) {
                raised += usize::from(raise_shared_close_class(entry, publication));
            }
            if canonical != wire
                && let Some(entry) = nat_sessions.get_mut(&canonical)
            {
                raised += usize::from(raise_shared_close_class(entry, publication));
            }
        }
    }
    // #19175 fold 2 (P3): skip the global `shared_forward_wire_sessions` mutex
    // completely when no forward publication has a distinct wire alias (all
    // non-NAT closes).
    if publications.iter().any(|publication| {
        !publication.is_reverse
            && crate::session::forward_wire_key(&publication.key, publication.nat)
                != publication.key
    }) {
        let mut wire_sessions = lock_shared_recover(shared_forward_wire_sessions);
        for publication in publications.iter().filter(|publication| !publication.is_reverse) {
            let wire_key = crate::session::forward_wire_key(&publication.key, publication.nat);
            if wire_key != publication.key
                && let Some(entry) = wire_sessions.get_mut(&wire_key)
            {
                raised += usize::from(raise_shared_close_class(entry, publication));
            }
        }
    }
    raised
}

/// #19175 fold 1: raise one shared row (canonical or alias clone) to the
/// publication's close class, only when it is the publication's
/// incarnation (see [`restamp_shared_close_classes`]) and the class rises.
#[inline]
fn raise_shared_close_class(
    entry: &mut SyncedSessionEntry,
    publication: &crate::session::SharedClosePublication,
) -> bool {
    let rank = crate::session::TcpCloseClass::wire_rank;
    let nat_matches = if !entry.metadata.is_reverse && !publication.is_reverse {
        entry.decision.nat.semantically_eq_forward(
            publication.nat,
            entry.key.src_port,
            entry.key.dst_port,
        )
    } else {
        entry.decision.nat == publication.nat
    };
    let same_incarnation = entry.key == publication.key
        && nat_matches
        && entry.session_id != 0
        && entry.session_id == publication.session_id;
    if !same_incarnation || rank(publication.close_class) <= rank(entry.tcp_close_class) {
        return false;
    }
    entry.tcp_close_class = publication.close_class;
    // #19992: clear any stale pre-close timeout (e.g. 1800 s established HA
    // import timeout) so `effective_expires_after_ns` derives the short TCP
    // close window matching `publication.close_class`.
    entry.expires_after_ns = 0;
    true
}
/// #19063: the restore fence's node-level serving evidence, bound to the
/// incarnation. A restamp raises `last_served_ns` only on a row that carries
/// the SOURCE copy's session id: the forward row, or its reverse companion,
/// which adopts the forward's id (#18718). Without that fence, a delayed
/// restamp of an old incarnation A (another worker's copy, still in its
/// table) would stamp A's service onto its replacement B under the same key
/// and keep idle B copies alive. Counters and `sibling_last_seen_ns` keep
/// their #18742 semantics, untouched here.
#[inline]
fn stamp_last_served(entry: &mut SyncedSessionEntry, source_session_id: u64, packet_seen_ns: u64) {
    if source_session_id != 0 && entry.session_id == source_session_id {
        entry.last_served_ns = entry.last_served_ns.max(packet_seen_ns);
        entry.last_activity_ns = entry.last_activity_ns.max(packet_seen_ns);
    }
}

pub(in crate::afxdp) fn restamp_shared_last_served_batch(
    shared_sessions: &Arc<ShardedSharedSessions>,
    items: &[(SessionKey, crate::nat::NatDecision, u64, u64)],
) {
    if items.is_empty() {
        return;
    }
    for (forward_key, _nat, packet_seen_ns, session_id) in items {
        shared_sessions.with_entry_mut(forward_key, |entry| {
            if let Some(entry) = entry {
                stamp_last_served(entry, *session_id, *packet_seen_ns);
            }
        });
    }
}

pub(in crate::afxdp) fn shared_row_identity(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    key: &SessionKey,
) -> Option<crate::session::SharedRowIdentity> {
    shared_sessions.with_entry(key, |entry| {
        entry.map(|entry| {
            let live_served_ns = shared_owner_rg_indexes
                .live_served_clocks
                .read_for_incarnation(key, entry.session_id);
            crate::session::SharedRowIdentity {
                session_id: entry.session_id,
                packets: entry.fwd_packets.saturating_add(entry.rev_packets),
                last_served_ns: entry.last_served_ns.max(live_served_ns),
            }
        })
    })
}

pub(in crate::afxdp) fn restamp_shared_packet_counts(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    forward_key: &SessionKey,
    nat: crate::nat::NatDecision,
    source_namespace: u16,
    source_session_id: u64,
    source_packet_seen_ns: u64,
    fwd_packets: u64,
    rev_packets: u64,
) {
    if fwd_packets == 0 && rev_packets == 0 {
        return;
    }
    let mut stale_incarnation = false;
    let mut canonical_nat = nat;
    shared_sessions.with_entry_mut(forward_key, |entry| {
        if let Some(entry) = entry {
            if source_session_id != 0
                && entry.session_id != 0
                && entry.session_id != source_session_id
            {
                stale_incarnation = true;
                return;
            }
            if !entry.metadata.is_reverse
                && source_session_id != 0
                && entry.session_id == source_session_id
            {
                canonical_nat = entry.decision.nat;
            }
            entry.fwd_packets = entry.fwd_packets.max(fwd_packets);
            entry.rev_packets = entry.rev_packets.max(rev_packets);
            if source_packet_seen_ns != 0 {
                entry.last_activity_ns = entry.last_activity_ns.max(source_packet_seen_ns);
            }
            stamp_last_served(entry, source_session_id, source_packet_seen_ns);
            if entry.session_id != 0 && source_namespace != (entry.session_id >> 48) as u16 {
                entry.sibling_last_seen_ns =
                    entry.sibling_last_seen_ns.max(source_packet_seen_ns);
            }
        }
    });
    if stale_incarnation {
        return;
    }
    let reverse_key = crate::session::reverse_session_key(forward_key, canonical_nat);
    if reverse_key != *forward_key {
        shared_sessions.with_entry_mut(&reverse_key, |entry| {
            if let Some(entry) = entry {
                if source_session_id != 0
                    && entry.session_id != 0
                    && entry.session_id != source_session_id
                {
                    return;
                }
                entry.fwd_packets = entry.fwd_packets.max(fwd_packets);
                entry.rev_packets = entry.rev_packets.max(rev_packets);
                if source_packet_seen_ns != 0 {
                    entry.last_activity_ns = entry.last_activity_ns.max(source_packet_seen_ns);
                }
                stamp_last_served(entry, source_session_id, source_packet_seen_ns);
                if entry.session_id != 0
                    && source_namespace != (entry.session_id >> 48) as u16
                {
                    entry.sibling_last_seen_ns =
                        entry.sibling_last_seen_ns.max(source_packet_seen_ns);
                }
            }
        });
    }
    let wire_key = crate::session::forward_wire_key(forward_key, canonical_nat);
    if wire_key != *forward_key {
        let mut wires = lock_shared_recover(shared_forward_wire_sessions);
        if let Some(entry) = wires.get_mut(&wire_key) {
            if source_session_id == 0
                || entry.session_id == 0
                || entry.session_id == source_session_id
            {
                entry.fwd_packets = entry.fwd_packets.max(fwd_packets);
                entry.rev_packets = entry.rev_packets.max(rev_packets);
            }
        }
    }
}

pub(in crate::afxdp) fn restamp_shared_packet_counts_batch(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    source_namespace: u16,
    pairs: &[(SessionKey, crate::nat::NatDecision, u64, u64, u64, u64)],
) {
    if pairs.iter().all(|(_, _, fwd, rev, _, _)| *fwd == 0 && *rev == 0) {
        return;
    }
    let mut wire_updates: Vec<(SessionKey, u64, u64, u64)> = Vec::new();
    for (forward_key, nat, fwd_packets, rev_packets, source_packet_seen_ns, source_session_id) in
        pairs
    {
        if *fwd_packets == 0 && *rev_packets == 0 {
            continue;
        }
        // #18792 Phase 2: stamp `forward_key` first, gating on incarnation when
        // both source and shared carry nonzero session IDs so a stale delayed
        // restamp never pollutes a replacement incarnation. Read canonical
        // forward `entry.decision.nat` when matching.
        let mut stale_incarnation = false;
        let mut canonical_nat = *nat;
        shared_sessions.with_entry_mut(forward_key, |entry| {
            if let Some(entry) = entry {
                if *source_session_id != 0
                    && entry.session_id != 0
                    && entry.session_id != *source_session_id
                {
                    stale_incarnation = true;
                    return;
                }
                if !entry.metadata.is_reverse
                    && *source_session_id != 0
                    && entry.session_id == *source_session_id
                {
                    canonical_nat = entry.decision.nat;
                }
                entry.fwd_packets = entry.fwd_packets.max(*fwd_packets);
                entry.rev_packets = entry.rev_packets.max(*rev_packets);
                if *source_packet_seen_ns != 0 {
                    entry.last_activity_ns = entry.last_activity_ns.max(*source_packet_seen_ns);
                }
                stamp_last_served(entry, *source_session_id, *source_packet_seen_ns);
                if entry.session_id != 0
                    && source_namespace != (entry.session_id >> 48) as u16
                {
                    entry.sibling_last_seen_ns =
                        entry.sibling_last_seen_ns.max(*source_packet_seen_ns);
                }
            }
        });
        if stale_incarnation {
            continue;
        }
        let reverse_key = crate::session::reverse_session_key(forward_key, canonical_nat);
        if reverse_key != *forward_key {
            shared_sessions.with_entry_mut(&reverse_key, |entry| {
                if let Some(entry) = entry {
                    if *source_session_id != 0
                        && entry.session_id != 0
                        && entry.session_id != *source_session_id
                    {
                        return;
                    }
                    entry.fwd_packets = entry.fwd_packets.max(*fwd_packets);
                    entry.rev_packets = entry.rev_packets.max(*rev_packets);
                    if *source_packet_seen_ns != 0 {
                        entry.last_activity_ns =
                            entry.last_activity_ns.max(*source_packet_seen_ns);
                    }
                    stamp_last_served(entry, *source_session_id, *source_packet_seen_ns);
                    if entry.session_id != 0
                        && source_namespace != (entry.session_id >> 48) as u16
                    {
                        entry.sibling_last_seen_ns =
                            entry.sibling_last_seen_ns.max(*source_packet_seen_ns);
                    }
                }
            });
        }
        let wire_key = crate::session::forward_wire_key(forward_key, canonical_nat);
        if wire_key != *forward_key {
            wire_updates.push((wire_key, *source_session_id, *fwd_packets, *rev_packets));
        }
    }
    if !wire_updates.is_empty() {
        let mut wires = lock_shared_recover(shared_forward_wire_sessions);
        for (wire_key, source_session_id, fwd_packets, rev_packets) in wire_updates {
            if let Some(entry) = wires.get_mut(&wire_key) {
                if source_session_id != 0
                    && entry.session_id != 0
                    && entry.session_id != source_session_id
                {
                    continue;
                }
                entry.fwd_packets = entry.fwd_packets.max(fwd_packets);
                entry.rev_packets = entry.rev_packets.max(rev_packets);
            }
        }
    }
}

/// #18655: which output slot(s) a shared row with a given `entry.key`
/// contributes to. The bool is `wire_only`: a reverse or forward match
/// (`F`, `R`) vouches in BOTH maps, while a wire-key match (`W`) vouches
/// only in the forward-wire map. These are the #16217 vouching rules,
/// keyed by the row's own `entry.key` and NOT by its map key.
pub(super) type StageCountsWanted = FastMap<SessionKey, Vec<(usize, bool)>>;

/// #18662: at most this many shared rows are fetched during any one
/// stage/count mutex hold, independent of table size.
pub(in crate::afxdp) const STAGE_COUNTS_LOCK_CHUNK_18662: usize = 128;

/// A captured matching row. Its session ID fences retained aliases to the
/// requested output's incarnation while the fold resumes after map unlocks.
struct StageCountsEvidence {
    key: SessionKey,
    session_id: u64,
    is_wire: bool,
    is_reverse: bool,
    stage: u8,
    fwd_packets: u64,
    rev_packets: u64,
}

struct PendingStageCountsFold {
    row: StageCountsEvidence,
    next_slot: usize,
}

/// One incremental traversal for an emit set. The cursor, alias position,
/// pending row folds, output identities, and accumulated results survive each
/// worker-loop return.
pub(in crate::afxdp) struct StageCountsTraversal {
    output_keys: Vec<(SessionKey, crate::nat::NatDecision)>,
    output_identities: Vec<Option<(u64, crate::nat::NatDecision)>>,
    filter_forward_alias_identity: bool,
    wanted: StageCountsWanted,
    requested: Vec<SessionKey>,
    out: Vec<(u8, u64, u64)>,
    key_cursor: usize,
    alias_cursor: usize,
    folds: [Option<PendingStageCountsFold>; STAGE_COUNTS_LOCK_CHUNK_18662],
    folds_len: usize,
    folds_cursor: usize,
}

/// The whole stage/count leg gets a fixed allowance per run_ct_slice call.
/// Each individual map-lock hold remains capped by `STAGE_COUNTS_LOCK_CHUNK_18662`.
pub(in crate::afxdp) const STAGE_COUNTS_INVOCATION_BUDGET_18662: usize = 16_384;

fn stage_counts_evidence(
    entry: &SyncedSessionEntry,
    is_wire: bool,
    wanted: &StageCountsWanted,
) -> Option<PendingStageCountsFold> {
    wanted.get(&entry.key)?;
    Some(PendingStageCountsFold {
        row: StageCountsEvidence {
            key: entry.key.clone(),
            session_id: entry.session_id,
            is_wire,
            is_reverse: entry.metadata.is_reverse,
            stage: entry.tcp_handshake_state,
            fwd_packets: entry.fwd_packets,
            rev_packets: entry.rev_packets,
        },
        next_slot: 0,
    })
}

/// Fold output slots outside locks, charging every slot check to the same
/// invocation budget used for lookup candidates.
fn fold_stage_count_row(
    pending: &mut PendingStageCountsFold,
    wanted: &StageCountsWanted,
    out: &mut [(u8, u64, u64)],
    work: &mut usize,
    work_budget: usize,
    output_identities: &[Option<(u64, crate::nat::NatDecision)>],
    filter_forward_alias_identity: bool,
) {
    let slots = wanted
        .get(&pending.row.key)
        .expect("captured stage-count key remains requested");
    while pending.next_slot < slots.len() && *work < work_budget {
        let (index, wire_only) = slots[pending.next_slot];
        pending.next_slot += 1;
        *work += 1;
        if wire_only && !pending.row.is_wire {
            continue;
        }
        let is_forward_wire_alias = pending.row.is_wire && !pending.row.is_reverse;
        // Reverse companions have independent IDs and remain eligible.
        // Forward rows in the wire map must belong to this output incarnation;
        // this covers the translated wire key and any reverse-key collision.
        if filter_forward_alias_identity
            && is_forward_wire_alias
            && output_identities
                .get(index)
                .and_then(|identity| *identity)
                .map(|(session_id, _)| session_id)
                != Some(pending.row.session_id)
        {
            continue;
        }
        let slot = &mut out[index];
        if !pending.row.is_reverse {
            slot.0 = slot.0.max(pending.row.stage);
        }
        slot.1 = slot.1.max(pending.row.fwd_packets);
        slot.2 = slot.2.max(pending.row.rev_packets);
    }
}

impl StageCountsTraversal {
    fn from_output_keys(
        output_keys: Vec<(SessionKey, crate::nat::NatDecision)>,
        output_identities: Vec<Option<(u64, crate::nat::NatDecision)>>,
        filter_forward_alias_identity: bool,
    ) -> Self {
        debug_assert_eq!(output_keys.len(), output_identities.len());
        let mut wanted: StageCountsWanted = FastMap::default();
        for (index, (forward_key, nat)) in output_keys.iter().enumerate() {
            let reverse_key = crate::session::reverse_session_key(forward_key, *nat);
            let wire_key = crate::session::forward_wire_key(forward_key, *nat);
            wanted.entry(forward_key.clone()).or_default().push((index, false));
            wanted.entry(reverse_key).or_default().push((index, false));
            wanted.entry(wire_key).or_default().push((index, true));
        }
        let requested = wanted.keys().cloned().collect();
        let out = vec![(0u8, 0u64, 0u64); output_keys.len()];
        Self {
            output_keys,
            output_identities,
            filter_forward_alias_identity,
            wanted,
            requested,
            out,
            key_cursor: 0,
            alias_cursor: 0,
            folds: std::array::from_fn(|_| None),
            folds_len: 0,
            folds_cursor: 0,
        }
    }

    /// Fence forward-wire aliases to the output's owner session ID; reverse
    /// companions retain their independently assigned session IDs.
    pub(in crate::afxdp) fn new_with_identities(
        output_keys: Vec<(SessionKey, crate::nat::NatDecision)>,
        output_identities: Vec<Option<(u64, crate::nat::NatDecision)>>,
    ) -> Self {
        Self::from_output_keys(output_keys, output_identities, true)
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn new(
        output_keys: Vec<(SessionKey, crate::nat::NatDecision)>,
    ) -> Self {
        let output_identities = vec![None; output_keys.len()];
        Self::from_output_keys(output_keys, output_identities, false)
    }

    #[cfg(test)]
    fn from_parts(
        wanted: &StageCountsWanted,
        requested: &[SessionKey],
        out: &[(u8, u64, u64)],
    ) -> Self {
        Self {
            output_keys: Vec::new(),
            output_identities: vec![None; out.len()],
            filter_forward_alias_identity: false,
            wanted: wanted.clone(),
            requested: requested.to_vec(),
            out: out.to_vec(),
            key_cursor: 0,
            alias_cursor: 0,
            folds: std::array::from_fn(|_| None),
            folds_len: 0,
            folds_cursor: 0,
        }
    }

    pub(in crate::afxdp) fn output_count(&self) -> usize {
        self.output_keys.len()
    }

    /// Advance by at most `work_budget` total lookup-plus-fold operations.
    /// Returns completion, rows visited, maximum rows in a map-lock hold,
    /// and work charged in this invocation.
    pub(in crate::afxdp) fn advance(
        &mut self,
        shared_sessions: &Arc<ShardedSharedSessions>,
        shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
        wire_index: &Arc<Mutex<SharedEntryKeyIndex>>,
        work_budget: usize,
    ) -> (bool, usize, usize, usize) {
        let budget = work_budget.min(STAGE_COUNTS_INVOCATION_BUDGET_18662);
        let mut work = 0usize;
        let mut total_visited = 0usize;
        let mut max_hold = 0usize;
        let mut primary_probe_indices = [0usize; STAGE_COUNTS_LOCK_CHUNK_18662];
        while work < budget {
            if self.folds_cursor < self.folds_len {
                let pending = self.folds[self.folds_cursor]
                    .as_mut()
                    .expect("pending stage-count fold slot populated");
                fold_stage_count_row(
                    pending,
                    &self.wanted,
                    &mut self.out,
                    &mut work,
                    budget,
                    &self.output_identities,
                    self.filter_forward_alias_identity,
                );
                let slots_len = self
                    .wanted
                    .get(&pending.row.key)
                    .expect("captured stage-count key remains requested")
                    .len();
                if pending.next_slot == slots_len {
                    self.folds[self.folds_cursor] = None;
                    self.folds_cursor += 1;
                }
                continue;
            }
            if self.key_cursor >= self.requested.len() {
                break;
            }
            self.folds_cursor = 0;
            self.folds_len = 0;
            let hold_start_work = work;
            let mut hold_visited = 0usize;
            let mut primary_probes_len = 0usize;
            {
                let wires = lock_shared_recover(shared_forward_wire_sessions);
                let wire_index = lock_shared_recover(wire_index);
                while self.key_cursor < self.requested.len() && work < budget {
                    let key_idx = self.key_cursor;
                    let key = &self.requested[key_idx];
                    if self.alias_cursor == 0 {
                        if work + 2 > budget
                            || work - hold_start_work + 2 > STAGE_COUNTS_LOCK_CHUNK_18662
                        {
                            break;
                        }
                        primary_probe_indices[primary_probes_len] = key_idx;
                        primary_probes_len += 1;
                        if let Some(entry) = wires.get(key) {
                            hold_visited += 1;
                            if let Some(row) = stage_counts_evidence(entry, true, &self.wanted) {
                                debug_assert!(self.folds_len < STAGE_COUNTS_LOCK_CHUNK_18662);
                                self.folds[self.folds_len] = Some(row);
                                self.folds_len += 1;
                            }
                        }
                        work += 2;
                    }
                    let Some(map_keys) = wire_index.get(key) else {
                        self.key_cursor += 1;
                        self.alias_cursor = 0;
                        continue;
                    };
                    self.alias_cursor = self.alias_cursor.min(map_keys.len());
                    while self.alias_cursor < map_keys.len()
                        && work < budget
                        && work - hold_start_work < STAGE_COUNTS_LOCK_CHUNK_18662
                    {
                        let slot = self.alias_cursor;
                        self.alias_cursor += 1;
                        work += 1;
                        let alias = &map_keys[slot];
                        if !alias.live || self.wanted.contains_key(&alias.map_key) {
                            continue;
                        }
                        if let Some(entry) = wires.get(&alias.map_key) {
                            hold_visited += 1;
                            if entry.key == *key
                                && let Some(row) =
                                    stage_counts_evidence(entry, true, &self.wanted)
                            {
                                debug_assert!(self.folds_len < STAGE_COUNTS_LOCK_CHUNK_18662);
                                self.folds[self.folds_len] = Some(row);
                                self.folds_len += 1;
                            }
                        }
                    }
                    if self.alias_cursor == map_keys.len() {
                        self.key_cursor += 1;
                        self.alias_cursor = 0;
                    } else {
                        break;
                    }
                }
                drop(wire_index);
                drop(wires);
            }
            // #18792: probe `shared_sessions` shards AFTER dropping `wires` +
            // `wire_index` so there is zero shard-to-wire lock nesting.
            for &key_idx in &primary_probe_indices[..primary_probes_len] {
                let key = &self.requested[key_idx];
                shared_sessions.with_entry(key, |entry| {
                    if let Some(entry) = entry {
                        hold_visited += 1;
                        if entry.key == *key
                            && let Some(row) = stage_counts_evidence(entry, false, &self.wanted)
                        {
                            debug_assert!(self.folds_len < STAGE_COUNTS_LOCK_CHUNK_18662);
                            self.folds[self.folds_len] = Some(row);
                            self.folds_len += 1;
                        }
                    }
                });
            }
            total_visited += hold_visited;
            max_hold = max_hold.max(hold_visited);
            self.folds_cursor = 0;
            if work == hold_start_work && self.folds_len == 0 {
                break;
            }
        }
        let complete =
            self.key_cursor >= self.requested.len() && self.folds_cursor >= self.folds_len;
        (complete, total_visited, max_hold, work)
    }

    pub(in crate::afxdp) fn finish(
        self,
    ) -> (
        Vec<(SessionKey, crate::nat::NatDecision)>,
        Vec<Option<(u64, crate::nat::NatDecision)>>,
        Vec<(u8, u64, u64)>,
    ) {
        debug_assert!(self.key_cursor >= self.requested.len());
        debug_assert!(self.folds_cursor >= self.folds_len);
        (self.output_keys, self.output_identities, self.out)
    }
}



pub(in crate::afxdp) fn record_stage_counts_work(
    visited: usize,
    max_hold: usize,
    max_work: usize,
    requested: usize,
) {
    #[cfg(test)]
    STAGE_COUNTS_WORK_18655.with(|work| {
        let (calls, rows, previous_max, previous_work, previous_requested) = work.get();
        work.set((
            calls + 1,
            rows + visited as u64,
            previous_max.max(max_hold as u64),
            previous_work.max(max_work as u64),
            previous_requested + requested as u64,
        ));
    });
    #[cfg(not(test))]
    let _ = (visited, max_hold, max_work, requested);
}

/// Test-only synchronous adapter for direct stage/count checks. The worker
/// loop uses `StageCountsTraversal` directly so bounded work resumes across
/// invocations.
#[cfg(test)]
pub(super) fn stage_and_counts_pass(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    wire_index: &Arc<Mutex<SharedEntryKeyIndex>>,
    wanted: &StageCountsWanted,
    out: &mut [(u8, u64, u64)],
    requested: &[SessionKey],
) -> (usize, usize, usize) {
    stage_and_counts_pass_with_hook(
        shared_sessions,
        shared_forward_wire_sessions,
        wire_index,
        wanted,
        out,
        requested,
        || {},
    )
}

#[cfg(test)]
pub(super) fn stage_and_counts_pass_with_hook<F>(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    wire_index: &Arc<Mutex<SharedEntryKeyIndex>>,
    wanted: &StageCountsWanted,
    out: &mut [(u8, u64, u64)],
    requested: &[SessionKey],
    mut after_chunk: F,
) -> (usize, usize, usize)
where
    F: FnMut(),
{
    let mut traversal = StageCountsTraversal::from_parts(wanted, requested, out);
    let mut total_visited = 0usize;
    let mut max_hold = 0usize;
    let mut max_work = 0usize;
    loop {
        let (complete, visited, hold, work) = traversal.advance(
            shared_sessions,
            shared_forward_wire_sessions,
            wire_index,
            STAGE_COUNTS_LOCK_CHUNK_18662,
        );
        total_visited += visited;
        max_hold = max_hold.max(hold);
        max_work = max_work.max(work);
        after_chunk();
        if complete {
            break;
        }
    }
    out.copy_from_slice(&traversal.out);
    (total_visited, max_hold, max_work)
}



// #18655/#18662: per-thread `(calls, rows fetched, max rows in one mutex
// hold, max lookup-plus-slot-fold work in one invocation, requested worker
// keys)`. The fold contribution makes fan-out work visible in the budget.
#[cfg(test)]
thread_local! {
    pub(in crate::afxdp) static STAGE_COUNTS_WORK_18655: std::cell::Cell<(u64, u64, u64, u64, u64)> =
        const { std::cell::Cell::new((0, 0, 0, 0, 0)) };
}


/// #16217 (ct-slice HA emit), batched by #18655. For each canonical forward
/// key in `keys`, snapshot `(stage_wire, fwd, rev)` from the shared maps
/// (canonical row, derived reverse, forward-wire alias; max counts, max
/// stage over the forward rows). The ct-slice feeds these to
/// `SessionTable::emit_ct_slice_state_update`, so the emitted Update
/// carries the shared row's evidence and not a stale local wire.
///
/// Semantics are those of the pre-#18655 single-key helper, which matched
/// rows by their own `entry.key`:
/// - in `shared_sessions`, rows whose key is the forward key `F` or the
///   reverse key `R`;
/// - in `shared_forward_wire_sessions`, rows whose key is `F`, `R` or the
///   wire key `W`.
///
/// Why not keyed `get()` alone: aliases can remain under a caller-NAT or a
/// displaced key while their row retains a different `entry.key`. The
/// `SharedSessionOwnerRgIndexes` forward-wire directory maps each stable
/// `entry.key` to every live map slot.
/// `StageCountsTraversal` resumes at most `STAGE_COUNTS_INVOCATION_BUDGET_18662`
/// lookup-plus-fold operations per invocation, releasing all map locks before
/// folds and between alias chunks. Each map-lock hold visits at most
/// `STAGE_COUNTS_LOCK_CHUNK_18662` rows or candidates.
///
/// Lock order is `shared_sessions` THEN `shared_forward_wire_sessions`,
/// followed by the wire alias index. This adapter drains bounded chunks
/// synchronously for focused reference tests; production retains its cursor.
#[cfg(test)]
pub(in crate::afxdp) fn shared_rows_stage_and_counts(
    shared_sessions: &Arc<ShardedSharedSessions>,
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    shared_owner_rg_indexes: &SharedSessionOwnerRgIndexes,
    keys: &[(SessionKey, crate::nat::NatDecision)],
) -> Vec<(u8, u64, u64)> {
    let mut out = vec![(0u8, 0u64, 0u64); keys.len()];
    if keys.is_empty() {
        return out;
    }
    let mut wanted: StageCountsWanted = FastMap::default();
    for (index, (forward_key, nat)) in keys.iter().enumerate() {
        let reverse_key = crate::session::reverse_session_key(forward_key, *nat);
        let wire_key = crate::session::forward_wire_key(forward_key, *nat);
        wanted.entry(forward_key.clone()).or_default().push((index, false));
        wanted.entry(reverse_key).or_default().push((index, false));
        wanted.entry(wire_key).or_default().push((index, true));
    }
    let requested: Vec<SessionKey> = wanted.keys().cloned().collect();
    let (visited, max_hold, max_work) = stage_and_counts_pass(
        shared_sessions,
        shared_forward_wire_sessions,
        &shared_owner_rg_indexes.stage_counts_forward_wire_sessions,
        &wanted,
        &mut out,
        &requested,
    );
    record_stage_counts_work(visited, max_hold, max_work, keys.len());
    out
}


/// #16223 / #20309: periodic maintenance with per-entry incarnation fencing.
/// Advances shared forward and reverse entries to Established only when
/// `source_session_id` matches (or either side is 0).
pub(in crate::afxdp) fn restamp_shared_handshakes_established_for_incarnations(
    shared_sessions: &Arc<ShardedSharedSessions>,
    established_keys: &[(SessionKey, crate::nat::NatDecision, u64)],
) -> Vec<(SessionKey, crate::nat::NatDecision)> {
    let mut transitioned = Vec::new();
    if established_keys.is_empty() {
        return transitioned;
    }
    let established = crate::session::TcpHandshakeState::Established.to_wire();
    for (forward_key, nat, source_session_id) in established_keys {
        let mut stale_incarnation = false;
        let mut canonical_nat = *nat;
        let mut advanced = false;
        shared_sessions.with_entry_mut(forward_key, |entry| {
            if let Some(entry) = entry {
                if incarnation_fenced(*source_session_id, entry.session_id) {
                    stale_incarnation = true;
                    return;
                }
                if !entry.metadata.is_reverse
                    && *source_session_id != 0
                    && entry.session_id == *source_session_id
                {
                    canonical_nat = entry.decision.nat;
                }
                if entry.tcp_handshake_state != established {
                    entry.tcp_handshake_state = established;
                    // #19992: clear the stale opening-stage timeout on promotion
                    // so post-rebuild idle sweeps use the established window
                    // (while preserving closing windows when tcp_close_class != 0).
                    if entry.protocol == crate::ip_proto::PROTO_TCP && entry.tcp_close_class == 0 {
                        entry.expires_after_ns = 0;
                    }
                    advanced = true;
                }
            }
        });
        if stale_incarnation {
            continue;
        }
        let reverse_key = crate::session::reverse_session_key(forward_key, canonical_nat);
        if reverse_key != *forward_key {
            shared_sessions.with_entry_mut(&reverse_key, |entry| {
                if let Some(entry) = entry
                    && !incarnation_fenced(*source_session_id, entry.session_id)
                    && entry.tcp_handshake_state != established
                {
                    entry.tcp_handshake_state = established;
                    if entry.protocol == crate::ip_proto::PROTO_TCP && entry.tcp_close_class == 0 {
                        entry.expires_after_ns = 0;
                    }
                    advanced = true;
                }
            });
        }
        if advanced {
            transitioned.push((forward_key.clone(), *nat));
        }
    }
    transitioned
}

#[cfg(test)]
pub(in crate::afxdp) fn restamp_shared_handshakes_established(
    shared_sessions: &Arc<ShardedSharedSessions>,
    established_keys: &[(SessionKey, crate::nat::NatDecision)],
) -> Vec<(SessionKey, crate::nat::NatDecision)> {
    let with_ids: Vec<(SessionKey, crate::nat::NatDecision, u64)> = established_keys
        .iter()
        .map(|(k, nat)| (k.clone(), *nat, 0))
        .collect();
    restamp_shared_handshakes_established_for_incarnations(shared_sessions, &with_ids)
}

/// #16217 / #19473 / #20309: advance existing forward-wire KEY ALIAS slots
/// (`forward_wire_key(key, decision.nat)`) in `shared_forward_wire_sessions`
/// to Established in-place, fenced on `(key, !is_reverse, nat, session_id)`.
pub(in crate::afxdp) fn restamp_shared_forward_wire_established_for_incarnations(
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    established_keys: &[(SessionKey, crate::nat::NatDecision, u64)],
) -> Vec<(SessionKey, crate::nat::NatDecision)> {
    if !established_keys.iter().any(|(forward_key, nat, _)| {
        crate::session::forward_wire_key(forward_key, *nat) != *forward_key
    }) {
        return Vec::new();
    }
    #[cfg(test)]
    {
        let pairs: Vec<(SessionKey, crate::nat::NatDecision)> = established_keys
            .iter()
            .map(|(k, nat, _)| (k.clone(), *nat))
            .collect();
        super::restamp_wire_alias_19473_tests::before_wire_lock(&pairs);
    }
    let established = crate::session::TcpHandshakeState::Established.to_wire();
    let mut wire_sessions = lock_shared_recover(shared_forward_wire_sessions);
    let mut transitioned = Vec::new();
    for (forward_key, nat, source_session_id) in established_keys {
        let wire_key = crate::session::forward_wire_key(forward_key, *nat);
        if wire_key == *forward_key {
            continue;
        }
        if let Some(entry) = wire_sessions.get_mut(&wire_key)
            && entry.key == *forward_key
            && !entry.metadata.is_reverse
            && entry.decision.nat == *nat
            && !incarnation_fenced(*source_session_id, entry.session_id)
            && entry.tcp_handshake_state != established
        {
            entry.tcp_handshake_state = established;
            // #19992: keep forward-wire alias timeout consistent with canonical row.
            if entry.protocol == crate::ip_proto::PROTO_TCP && entry.tcp_close_class == 0 {
                entry.expires_after_ns = 0;
            }
            transitioned.push((forward_key.clone(), *nat));
        }
    }
    transitioned
}

#[cfg(test)]
pub(in crate::afxdp) fn restamp_shared_forward_wire_established(
    shared_forward_wire_sessions: &Arc<Mutex<FastMap<SessionKey, SyncedSessionEntry>>>,
    established_keys: &[(SessionKey, crate::nat::NatDecision)],
) -> Vec<(SessionKey, crate::nat::NatDecision)> {
    let with_ids: Vec<(SessionKey, crate::nat::NatDecision, u64)> = established_keys
        .iter()
        .map(|(k, nat)| (k.clone(), *nat, 0))
        .collect();
    restamp_shared_forward_wire_established_for_incarnations(
        shared_forward_wire_sessions,
        &with_ids,
    )
}
