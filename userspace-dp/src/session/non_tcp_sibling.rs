//! #19300: cross-worker sibling keepalive for locally-owned non-TCP sessions.
//!
//! Separated from `expire.rs` so the expiry wheel stays below the modularity
//! refactor floor while keeping `SessionTable`'s private field access inside
//! the `session` module.

use super::wheel::WHEEL_TICK_NS;
use super::*;

/// Outcome of the `#19300` cross-worker sibling keepalive check for a
/// locally-owned non-TCP row.
pub(super) enum NonTcpSiblingAction {
    /// Kept alive and re-bucketed from a real sibling packet timestamp within
    /// `effective_expires_after_ns`.
    KeepAlive,
    /// Short-window cadence bridge: defer expiry strictly until `until_ns`
    /// (`sibling_last_seen_ns + shared_evidence_freshness_ns`), without
    /// manufacturing `last_seen_ns = now_ns`.
    Defer {
        until_ns: u64,
        companion: Option<SessionKey>,
    },
    /// No fresh matching sibling evidence; fall through to reap.
    Reap,
}

impl SessionTable {
    /// #19300: cross-worker sibling keepalive for a locally-owned non-TCP row
    /// (`ForwardFlow` / `ReverseFlow` / `LocalMiss` / `MissingNeighborSeed`).
    ///
    /// Strict bounds:
    /// - Requires exact canonical incarnation `(expected_session_id, 0)` and
    ///   nonzero `shared_sibling_last_seen_ns` (real packet timestamp from a
    ///   different worker namespace).
    /// - #20057: keeps an unestablished one-way flow with an application
    ///   inactivity-timeout alive from fresh sibling packet evidence WITHOUT
    ///   promoting `established = true` until `shared_established` confirms
    ///   bidirectional reply evidence.
    /// - Promotes unestablished app-timeout rows (`inactivity_timeout_ns`)
    ///   only once `shared_established` confirms establishment so `T > global`
    ///   survives pauses and `T < global` is not held for the global window.
    /// - Re-stamps from `last_seen_ns.max(sibling_last_seen_ns)` when
    ///   `sibling_age_ns <= effective_expires_after_ns` (`#4380` exact idle
    ///   semantics), or defers strictly until
    ///   `sibling_last_seen_ns + shared_evidence_freshness_ns` without
    ///   manufacturing `now_ns` or double-deferring.
    /// - Aligns only a verified reciprocal companion matching
    ///   `(direction, NAT inverse, session_id)` and excluding `SharedPromote`.
    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; internal expiry helper"
    )]
    pub(super) fn non_tcp_sibling_keeps_alive(
        &mut self,
        key: &SessionKey,
        entry_nat: NatDecision,
        entry_is_reverse: bool,
        expected_session_id: u64,
        now_ns: u64,
        shared: NodeServedEvidence,
        hint_still_queued: bool,
    ) -> NonTcpSiblingAction {
        if expected_session_id == 0
            || shared.shared_incarnation != Some((expected_session_id, 0))
        {
            return NonTcpSiblingAction::Reap;
        }
        let Some(sibling_last_seen_ns) = shared.shared_sibling_last_seen_ns.filter(|&ts| ts != 0)
        else {
            return NonTcpSiblingAction::Reap;
        };
        let Some((cur_last_seen_ns, cur_expires_after_ns, needs_app_promote, app_timeout_ns)) =
            self.entry_by_key(key).and_then(|entry| {
                if key.protocol == PROTO_TCP
                    || entry.closing
                    || entry.origin == SessionOrigin::SharedPromote
                    || entry.session_id != expected_session_id
                {
                    return None;
                }
                let app_timeout_ns = entry.metadata.inactivity_timeout_ns;
                // #19300 / #20057: require `shared_established` unless the local
                // owner itself is an unestablished application-timeout non-TCP
                // flow (a one-way moved flow whose shared row legitimately stays
                // `!established` until a real reply arrives).
                if !shared.shared_established && (entry.established || app_timeout_ns.is_none()) {
                    return None;
                }
                Some((
                    entry.effective_last_seen_ns(),
                    entry.expires_after_ns,
                    // #20057: only promote an unestablished app-timeout row to
                    // established when `shared_established` proves reply traffic;
                    // a one-way moved flow stays unestablished on its current window.
                    shared.shared_established && !entry.established && app_timeout_ns.is_some(),
                    app_timeout_ns,
                ))
            })
        else {
            return NonTcpSiblingAction::Reap;
        };
        let effective_expires_after_ns = if needs_app_promote {
            session_timeout_ns(key.protocol, 0, true, &self.timeouts, app_timeout_ns, None)
        } else {
            cur_expires_after_ns
        };
        let shared_evidence_freshness_ns = shared
            .shared_evidence_max_cadence_ns
            .unwrap_or(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS)
            .saturating_add(SESSION_GC_INTERVAL_NS)
            .saturating_add(WHEEL_TICK_NS);
        let sibling_age_ns = now_ns.saturating_sub(sibling_last_seen_ns);
        let within_window = sibling_age_ns <= effective_expires_after_ns;
        let within_cadence = !within_window && sibling_age_ns <= shared_evidence_freshness_ns;
        if !within_window && !within_cadence {
            return NonTcpSiblingAction::Reap;
        }
        let companion_key = reverse_session_key(key, entry_nat);
        let verified_companion = (companion_key != *key).then_some(companion_key).filter(|ck| {
            self.entry_by_key(ck).is_some_and(|cm| {
                !cm.closing
                    && cm.metadata.is_reverse != entry_is_reverse
                    && cm.origin != SessionOrigin::SharedPromote
                    && cm.session_id == expected_session_id
                    && reverse_session_key(ck, cm.decision.nat) == *key
            })
        });
        let timeouts = self.timeouts;
        let Some(em) = self.entry_by_key_mut(key) else {
            return NonTcpSiblingAction::Reap;
        };
        if needs_app_promote {
            em.established = true;
            em.expires_after_ns = effective_expires_after_ns;
        }
        if within_window {
            let kept_last_seen_ns = cur_last_seen_ns.max(sibling_last_seen_ns);
            em.last_seen_ns = kept_last_seen_ns;
            self.rebucket_alive_entry(key, now_ns, hint_still_queued);
            if let Some(ck) = verified_companion {
                let mut rebucket = false;
                if let Some(cm) = self.entry_by_key_mut(&ck) {
                    if shared.shared_established
                        && !cm.established
                        && cm.metadata.inactivity_timeout_ns.is_some()
                    {
                        cm.established = true;
                        cm.expires_after_ns = session_timeout_ns(
                            ck.protocol,
                            0,
                            true,
                            &timeouts,
                            cm.metadata.inactivity_timeout_ns,
                            None,
                        );
                        rebucket = true;
                    }
                    if cm.last_seen_ns < kept_last_seen_ns {
                        cm.last_seen_ns = kept_last_seen_ns;
                        rebucket = true;
                    }
                }
                if rebucket {
                    self.rebucket_alive_entry(&ck, now_ns, true);
                }
            }
            return NonTcpSiblingAction::KeepAlive;
        }
        if shared.shared_established
            && let Some(ref ck) = verified_companion
            && let Some(cm) = self.entry_by_key_mut(ck)
            && !cm.established
            && cm.metadata.inactivity_timeout_ns.is_some()
        {
            cm.established = true;
            cm.expires_after_ns = session_timeout_ns(
                ck.protocol,
                0,
                true,
                &timeouts,
                cm.metadata.inactivity_timeout_ns,
                None,
            );
        }
        NonTcpSiblingAction::Defer {
            until_ns: sibling_last_seen_ns.saturating_add(shared_evidence_freshness_ns),
            companion: verified_companion,
        }
    }
}
