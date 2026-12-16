// Timer-wheel sweeps + eviction (#2005 pure code-motion split of
// session/mod.rs). The bucketed-wheel GC (#965) machinery — wheel
// cursor initialization, the throttled per-entry wheel scheduling, and
// the per-tick bucket drain / lazy-delete expiry pass — lives here.
// Bodies are byte-for-byte identical to the prior in-`mod.rs` form;
// `push_to_wheel` was widened from a module-private `fn` to
// `pub(in crate::session)` because the in-place-refresh contract that
// stays in `mod.rs` (and the install/lookup submodules) call it across
// the submodule boundary into `expire`.
// The `SessionWheel` machinery itself remains in
// `wheel.rs`; this file holds the `SessionTable` methods that drive it.

use super::wheel::{
    FAR_FUTURE_OFFSET, WHEEL_TICK_NS, WheelEntry, bucket_for_tick, target_tick_for,
};
use super::*;

// Recheck held sessions at the far edge of the wheel window, anchored to
// their first HOLD observation. Re-arms therefore do not create a per-tick
// scan cadence or slide the stale-synced ceiling.
pub(super) const HELD_RECHECK_HORIZON_NS: u64 = FAR_FUTURE_OFFSET * WHEEL_TICK_NS;

impl SessionTable {
    /// #965: stats from the most-recent `expire_stale_entries` call.
    /// Used by tests to validate K-bounds and entry classification.
    #[cfg(test)]
    pub(crate) fn last_pop_stats(&self) -> WheelPopStats {
        self.last_pop_stats
    }
    /// Cumulative GC/HA classifications since this table was created.
    pub(crate) fn cumulative_pop_stats(&self) -> WheelPopStats {
        self.cumulative_pop_stats
    }

    /// #18780: the last expiry call stopped at its per-call budget with due
    /// work left; the next call resumes the cursor without waiting for the
    /// `SESSION_GC_INTERVAL_NS` gate.
    #[inline]
    pub(crate) fn expiry_backlog(&self) -> bool {
        self.expiry_backlog
    }

    /// True when `expire_stale_entries_ha(now_ns, ..)` has work to do
    /// (continuation backlog, uninitialized GC clock, or `SESSION_GC_INTERVAL_NS`
    /// elapsed). Allows the worker loop to skip building `ExpireHaContext` and
    /// walking the HA map on idle ticks.
    #[inline]
    pub(crate) fn expiry_due(&self, now_ns: u64) -> bool {
        self.expiry_backlog
            || self.last_gc_ns == 0
            || now_ns.saturating_sub(self.last_gc_ns) >= SESSION_GC_INTERVAL_NS
    }

    /// #965: lazily initialize the wheel cursor to the first observed
    /// `now_ns`. SessionTable::new() does not have a `now_ns`, so we
    /// must initialize on the first call to any method that takes one.
    /// Without this, `now_tick = now_ns / TICK_NS` can be billions
    /// (monotonic time) and the pop loop would walk billions of empty
    /// buckets on the first GC.
    #[inline]
    fn wheel_observe(&mut self, now_ns: u64) {
        if !self.wheel.initialized {
            self.wheel.cursor_tick = now_ns / WHEEL_TICK_NS;
            self.wheel.initialized = true;
        }
    }
    /// #10309: enqueue an expiry Close only when the bounded incremental
    /// ring has room. A full ring is not a loss signal here: the caller
    /// retains the exact Close on the returned `ExpiredSession` and the
    /// worker flushes that suffix immediately in fixed-size chunks. Other
    /// producers continue using `push_delta`, whose overflow remains the
    /// #2442 loss-of-sync path.
    #[inline]
    fn push_expiry_close_delta(&mut self, delta: SessionDelta) -> bool {
        if self.deltas.len() >= MAX_SESSION_DELTAS {
            return false;
        }
        self.push_delta_entry(delta);
        true
    }

    /// #965: schedule (or re-schedule) `key` for an expiration check
    /// at the tick implied by its idle deadline. Throttled: only pushes
    /// when the canonical wheel tick changes, so per-second touches within
    /// the same tick produce zero new wheel entries.
    ///
    /// A held row preserves its pending horizon recheck across same-id
    /// snapshot imports only while its schedule inputs are unchanged.
    /// Timeout/close changes and liveness anchor renewals enqueue the new idle
    /// deadline; the next HA HOLD pass re-arms against that context's ceiling.
    ///
    /// MUST be called only AFTER `last_seen_ns` / `expires_after_ns`
    /// have been written and the `&mut` borrow on `self.entries` has
    /// dropped — otherwise the borrow checker will reject the
    /// wheel queue push because it aliases `self` through entries and wheel.
    #[inline]
    pub(in crate::session) fn push_to_wheel(&mut self, key: &SessionKey, now_ns: u64) {
        self.wheel_observe(now_ns);
        let cursor_tick = self.wheel.cursor_tick;
        let new_tick = match self.entry_by_key_mut(key) {
            Some(entry) => {
                let effective_last_seen = entry.effective_last_seen_ns();
                if entry.first_held_ns != 0 && entry.held_wheel_tick != 0 {
                    let schedule_inputs_unchanged = entry.held_wheel_last_seen_ns
                        == effective_last_seen
                        && entry.held_wheel_expires_after_ns == entry.expires_after_ns
                        && entry.held_wheel_first_held_ns == entry.first_held_ns;
                    if schedule_inputs_unchanged && entry.wheel_tick >= cursor_tick {
                        None
                    } else {
                        // A same-id snapshot preserves the pending held hint
                        // only while its idle deadline, timeout, and HOLD
                        // anchor are unchanged. A timeout/close update or
                        // primary-liveness renewal invalidates the horizon
                        // entry and gets an ordinary check at its new idle
                        // deadline; that pass re-arms HOLD with the current
                        // HA ceiling context.
                        entry.held_wheel_tick = 0;
                        entry.held_wheel_last_seen_ns = 0;
                        entry.held_wheel_expires_after_ns = 0;
                        entry.held_wheel_first_held_ns = 0;
                        let expiration_ns =
                            effective_last_seen.saturating_add(entry.expires_after_ns);
                        let tick = target_tick_for(now_ns, expiration_ns);
                        entry.wheel_tick = tick;
                        Some(tick)
                    }
                } else {
                    entry.held_wheel_tick = 0;
                    entry.held_wheel_last_seen_ns = 0;
                    entry.held_wheel_expires_after_ns = 0;
                    entry.held_wheel_first_held_ns = 0;
                    let expiration_ns = effective_last_seen.saturating_add(entry.expires_after_ns);
                    let tick = target_tick_for(now_ns, expiration_ns);
                    if tick != entry.wheel_tick {
                        entry.wheel_tick = tick;
                        Some(tick)
                    } else {
                        None
                    }
                }
            }
            None => return,
        };
        if let Some(tick) = new_tick {
            let bucket = bucket_for_tick(tick);
            self.wheel.buckets[bucket].push_back(WheelEntry {
                key: key.clone(),
                scheduled_tick: tick,
            });
        }
    }

    /// #965: GC pass over the timer wheel.
    ///
    /// Replaces the prior O(N) scan over all sessions with a wheel
    /// pop. For each tick that has elapsed since the last call (up to
    /// `now_ns / WHEEL_TICK_NS`), drain the bucket at the current
    /// cursor and process its entries via the lazy-delete discriminator:
    ///
    ///   1. Entry gone (HashMap miss) → drop.
    ///   2. Stale duplicate (`wheel_tick != scheduled_tick`) → drop.
    ///   3. Expired (`now > last_seen + expires_after`) → remove,
    ///      emit delta + ExpiredSession.
    ///   4. Still alive → re-bucket at the new absolute target tick.
    ///
    /// See docs/pr/965-session-gc-timer-wheel/plan.md for the full
    /// algorithm and complexity analysis.
    pub fn expire_stale_entries(&mut self, now_ns: u64) -> Vec<ExpiredSession> {
        self.expire_stale_entries_ha(now_ns, None)
    }

    /// #2120: HA-aware expiry pass. The standby must NOT age peer-synced
    /// sessions for an RG it does not currently forward — otherwise it
    /// silently reaps long-lived flows and breaks them on failover (#131
    /// reintroduced by the eBPF→userspace migration that moved expiry
    /// into this Rust wheel with no standby gate).
    ///
    /// When `ha` is `Some`, the Case-3 (idle-crossed) arm makes a
    /// three-way SELF-HEAL / HOLD / AGE decision before `remove_entry`:
    ///
    /// 1. **SELF-HEAL** (edge): the entry is peer-synced (or a `SharedPromote`
    ///    copy that was actually held while off-RG, `first_held_ns != 0`,
    ///    #19065), this node now FORWARDS its RG, but the entry's recorded
    ///    epoch predates the activation (`RefreshOwnerRGS` may not have landed
    ///    yet) — fires once, re-stamps `last_seen_ns`, re-buckets, records the
    ///    new epoch. `first_held_ns` is left UNTOUCHED so a flapping RG cannot
    ///    reset the leak ceiling. Unheld `SharedPromote` copies
    ///    (`first_held_ns == 0`) never self-heal on initial activation.
    /// 2. **HOLD**: this node does NOT forward the session (standby /
    ///    demotion window) and it is peer-synced, `SharedPromote` (#19065:
    ///    cluster-only, synced-derived), or this node forwards something
    ///    (`peer_synced || is_shared_promote || node_active`, the "in a
    ///    cluster" guard that excludes standalone). Only peer-synced
    ///    `fabric_ingress` entries skip HOLD (`fabric_ingress && peer_synced`,
    ///    #19065). Held unless it has been held past the stale-synced ceiling,
    ///    in which case `ReapStaleSynced` reaps it locally without emitting
    ///    HA or RT_FLOW Close deltas (bounded lost-delete leak).
    /// 3. **AGE**: normal `remove_entry` (active-node-owned, standalone,
    ///    peer-synced `fabric_ingress`, or ceiling-exceeded held entry).
    ///
    /// When `ha` is `None` (standalone / tests), behavior is identical to
    /// the pre-#2120 unconditional wheel: every idle-crossed entry ages.
    ///
    /// #18780 / #19037: one call is BOUNDED — it pops at most `EXPIRY_PASS_MAX_POPS`
    /// wheel hints (future-hint rotations included) and stops once it has
    /// reaped `EXPIRY_PASS_MAX_REAPS` rows. Before returning (whether cut by
    /// the budget or after draining through `now_tick`), it visits through the
    /// same classification any idle-crossed companion of a row this call reaped
    /// whose canonical hint has `wheel_tick <= now_tick`
    /// (`owed_pair_companions`), so neither a budget cut (#18780) nor a pair
    /// whose deadlines straddle a GC tick (#19037) splits a dead pair across
    /// passes, and one call reaps at most `2 * EXPIRY_PASS_MAX_REAPS` rows. A
    /// cut call sets `expiry_backlog`; the next call skips the 1 s interval
    /// gate and resumes at the same cursor/bucket position. The worker loop
    /// calls this once per iteration, so a cohort of C rows whose drain pops P
    /// hints (stale, gone, rotated or reaped) finishes within
    /// `floor(C / EXPIRY_PASS_MAX_REAPS) + floor(P / EXPIRY_PASS_MAX_POPS) + 1`
    /// consecutive iterations: a call cut by the reap cap reaped at least
    /// `EXPIRY_PASS_MAX_REAPS` of the C rows, one cut by the pop cap popped
    /// `EXPIRY_PASS_MAX_POPS` of the P hints. That delay is ADDED to the up-to-1 s gate wait
    /// before the tick is first processed, and each iteration also pays the
    /// caller's per-call reap teardown and replica fence. The interval gate,
    /// `last_gc_ns` and the PPTP association sweep advance only on a fresh
    /// (non-continuation) pass, so the 1 s cadence is unchanged when there is
    /// no backlog. If due work arrives faster than one budget per iteration,
    /// every call is a continuation: the cursor lags, and `last_gc_ns` and the
    /// PPTP sweep do not advance until it catches up.
    pub fn expire_stale_entries_ha(
        &mut self,
        now_ns: u64,
        ha: Option<&ExpireHaContext<'_>>,
    ) -> Vec<ExpiredSession> {
        // Reset per-call stats BEFORE the gc-interval gate so that a
        // gated no-op call returns zeroed stats rather than leftovers
        // from a prior call (Codex impl-review round-2 non-blocking note).
        self.last_pop_stats = WheelPopStats::default();
        // #18780: a budget-cut pass left due work; resume it now rather than
        // after the next interval (a continuation is not a fresh pass).
        let continuation = self.expiry_backlog;
        if !continuation
            && self.last_gc_ns != 0
            && now_ns.saturating_sub(self.last_gc_ns) < SESSION_GC_INTERVAL_NS
        {
            return Vec::new();
        }
        self.expiry_backlog = false;
        if !continuation {
            self.last_gc_ns = now_ns;
            // #7699: age out PPTP call associations in the same sweep the
            // sessions use, because the hazard they carry is on the same clock.
            //
            // The association must expire whether or not a Call-Disconnect-Notify
            // ever arrives: a lost notify, a restarted peer or a control channel
            // torn down mid-call otherwise leaves an association that re-pairs a
            // REUSED 16-bit call id onto a dead handle. That is a MIS-ATTRIBUTION —
            // call B's traffic resolving to call A's session — not a memory leak.
            //
            // PLACEMENT IS LOAD-BEARING and it was wrong when this landed: this sat
            // ABOVE the gc-interval gate, so it ran on EVERY call rather than once
            // per interval. `expire_stale_entries_ha` is called from the worker poll
            // loop and the gate is what makes it periodic — above it, this scanned
            // the whole association map at poll frequency, which is precisely the
            // per-poll work this tree exists to avoid. Below the gate it runs once
            // per `SESSION_GC_INTERVAL_NS` like the session expiry it rides on.
            // #18780: likewise only on a FRESH pass — a budget continuation
            // bypasses the gate, and must not turn this into per-poll work.
            self.pptp
                .expire_idle(now_ns, crate::session::pptp::ASSOCIATION_IDLE_TIMEOUT_NS);
        }
        self.wheel_observe(now_ns);
        let now_tick = now_ns / WHEEL_TICK_NS;
        let mut expired_entries = Vec::new();
        // #19037: keys popped from `'ticks` and deferred back into `<= now_tick`
        // (e.g. a #18742 floor ending later inside `now_tick`), skipped by
        // `owed_pair_companions` so the same call never classifies/probes them
        // twice. Zero-alloc when empty.
        let mut deferred_to_now_tick: std::collections::HashSet<SessionKey, HotPathSeededState> =
            std::collections::HashSet::default();
        // #19300: canonical forward keys of locally-owned non-TCP pairs that
        // already probed dead in this sweep (avoids double-probing A_r + A_f).
        let mut non_tcp_dead_probed: std::collections::HashSet<SessionKey, HotPathSeededState> =
            std::collections::HashSet::default();
        let mut pops_left = EXPIRY_PASS_MAX_POPS;
        'ticks: while self.wheel.cursor_tick < now_tick {
            let bucket_idx = bucket_for_tick(self.wheel.cursor_tick);
            // #18780: a continuation resumes the snapshot its cut pass took
            // (`resume_due`), never the bucket's current length — that would
            // re-count the future hints rotated/appended behind the snapshot.
            let bucket_len = self.wheel.buckets[bucket_idx].len();
            let mut due_count = self
                .wheel
                .resume_due
                .take()
                .map_or(bucket_len, |left| left.min(bucket_len));
            while due_count > 0 {
                // #18780: stop BEFORE popping once either cap is spent.
                // The cursor stays on this tick and the unvisited snapshot
                // hints stay at the front of its bucket, so the next call
                // resumes exactly here — after pair completion below.
                if pops_left == 0 || expired_entries.len() >= EXPIRY_PASS_MAX_REAPS {
                    self.last_pop_stats.budget_cuts += 1;
                    self.wheel.resume_due = Some(due_count);
                    self.expiry_backlog = true;
                    break 'ticks;
                }
                // #18780: every pop spends the budget, a rotation included
                // (R7 F2): refunding it would let one call rotate an
                // unbounded number of long-timeout hints.
                pops_left -= 1;
                due_count -= 1;
                // The modulo bucket can be visited before a future absolute
                // tick when this call catches up after a long GC pause. Keep
                // that hint queued until the cursor reaches its scheduled tick.
                if self.wheel.buckets[bucket_idx]
                    .front()
                    .is_some_and(|entry| entry.scheduled_tick > self.wheel.cursor_tick)
                {
                    let future = self.wheel.buckets[bucket_idx]
                        .pop_front()
                        .expect("bucket length snapshot bounds the iteration");
                    self.wheel.buckets[bucket_idx].push_back(future);
                    self.last_pop_stats.rotated_future += 1;
                    continue;
                }
                let WheelEntry {
                    key,
                    scheduled_tick,
                } = self.wheel.buckets[bucket_idx]
                    .pop_front()
                    .expect("bucket length snapshot bounds the iteration");
                self.last_pop_stats.scanned += 1;
                self.classify_expiry_hint(
                    key,
                    scheduled_tick,
                    now_ns,
                    now_tick,
                    ha,
                    &mut expired_entries,
                    false,
                    Some(&mut deferred_to_now_tick),
                    &mut non_tcp_dead_probed,
                );
            }
            self.wheel.cursor_tick = self.wheel.cursor_tick.saturating_add(1);
        }
        // #18780 (R7 F1) / #19037: pair completion. Run after `'ticks` on BOTH
        // uncut passes (catching straddling pairs whose companion is already
        // idle-crossed in `now_tick`) and budget-cut passes (catching both
        // unvisited due companions in `< now_tick` and straddling companions in
        // `now_tick`). Each owed companion goes through the SAME classification
        // (`classify_expiry_hint`: HA gate, retention arms, #18742 floor,
        // #19063 restore fence, reap and Close) as in wheel order. Its wheel
        // hint stays queued (`hint_still_queued = true`) and drops lazily as
        // gone/stale when later visited, or stays as the single canonical hint
        // if deferred back into the same tick.
        if !expired_entries.is_empty() {
            let owed = self.owed_pair_companions(
                &expired_entries,
                now_ns,
                now_tick,
                &deferred_to_now_tick,
            );
            for (key, scheduled_tick) in owed {
                self.last_pop_stats.pair_completions += 1;
                self.classify_expiry_hint(
                    key,
                    scheduled_tick,
                    now_ns,
                    now_tick,
                    ha,
                    &mut expired_entries,
                    true,
                    None,
                    &mut non_tcp_dead_probed,
                );
            }
        }
        let expired = expired_entries.len() as u64;
        self.expired = self.expired.saturating_add(expired);
        self.cumulative_pop_stats.accumulate(self.last_pop_stats);
        expired_entries
    }

    /// Classify one wheel hint (or owed pair-completion companion) at `now_ns`:
    /// Case 1 (gone) / Case 2 (stale) / Case 3 (idle-crossed: HA standby gate,
    /// companion retention, #18742 floor, #16223/#18722/#18742 node evidence,
    /// #19063 restore fence, reap + Close) / Case 4 (still alive: re-bucket).
    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; internal expiry helper"
    )]
    fn classify_expiry_hint(
        &mut self,
        key: SessionKey,
        scheduled_tick: u64,
        now_ns: u64,
        now_tick: u64,
        ha: Option<&ExpireHaContext<'_>>,
        expired_entries: &mut Vec<ExpiredSession>,
        hint_still_queued: bool,
        mut deferred_to_now_tick: Option<
            &mut std::collections::HashSet<SessionKey, HotPathSeededState>,
        >,
        non_tcp_dead_probed: &mut std::collections::HashSet<SessionKey, HotPathSeededState>,
    ) {
        // Case 1: entry already removed elsewhere — drop hint.
        let Some(entry) = self.entry_by_key(&key) else {
            self.last_pop_stats.dropped_gone += 1;
            return;
        };
        if entry.wheel_tick != scheduled_tick
            || (entry.held_wheel_tick != 0 && entry.held_wheel_tick != scheduled_tick)
        {
            self.last_pop_stats.dropped_stale += 1;
            return;
        }
        // Case 3 vs 4: canonical entry. Match today's strict `>`
        // expiration semantics against the effective packet activity clock
        // (#19301) so cache hits inside the T/4 throttle window re-bucket to
        // `last_packet_seen_ns + expires_after_ns` instead of reaping early.
        let e_effective_last_seen_ns = entry.effective_last_seen_ns();
        if now_ns.saturating_sub(e_effective_last_seen_ns) > entry.expires_after_ns {
            // #2120: the standby retention gate. Decide SELF-HEAL /
            // HOLD / AGE before remove_entry. Snapshot the Copy
            // fields we need so the immutable `entry` borrow can be
            // dropped before any `&mut self` mutation below.
            let e_origin = entry.origin;
            let e_owner_rg = entry.metadata.owner_rg_id;
            let e_is_reverse = entry.metadata.is_reverse;
            let e_fabric_ingress = entry.metadata.fabric_ingress;
            let e_last_seen_ns = e_effective_last_seen_ns;
            let e_expires_after_ns = entry.expires_after_ns;
            let e_first_held_ns = entry.first_held_ns;
            let e_seen_rg_epoch = entry.seen_rg_epoch;
            // #4380: the entry's OWN nat decision recovers its
            // forward↔reverse companion key (`reverse_session_key`,
            // its own inverse) for the idle-companion retention check
            // just below. Snapshot it (Copy) before the immutable
            // `entry` borrow is dropped.
            let e_nat = entry.decision.nat;
            let e_own_session_id = entry.session_id;
            let e_session_id = if e_is_reverse {
                let forward = reverse_session_key(&key, e_nat);
                self.entry_by_key(&forward)
                    .map(|forward_entry| forward_entry.session_id)
                    .unwrap_or(0)
            } else {
                entry.session_id
            };
            let e_seen_shared_session_id = entry.node_served_seen_shared_session_id;
            let e_seen_shared_generation = entry.node_served_seen_shared_generation;
            let e_reset = entry.reset;
            let e_closing = entry.closing;
            let e_fin_own = entry.fin_own;
            let e_fin_peer = entry.fin_peer;
            let e_is_opening = key.protocol == PROTO_TCP
                && !entry.closing
                && (!entry.established || entry.handshake_pending);
            // #4380: the companion idle-retention probe applies ONLY to
            // the owner-side idle-expiry path — the `Age` HA decision or
            // the `ha == None` standalone path (both start eligible). The
            // two DELIBERATE-reap HA arms below (ReapStaleSynced,
            // AgedOwnerRgZeroActiveNode) clear this: they are bounded
            // reaps (the stale-synced lost-primary-delete leak ceiling,
            // and the known active/active owner_rg<=0 residual) whose
            // stats are ALSO already bumped in-arm, so letting the probe
            // keep the entry there would both override the ceiling and
            // miscount. On the standby the HOLD arm already retains BOTH
            // halves (it `continue`s before this point), so the probe is
            // redundant there regardless.
            let mut companion_eligible = true;
            let mut emit_expiry_close = true;
            if let Some(ha) = ha {
                match self.standby_gate_decision(
                    ha,
                    now_ns,
                    e_origin,
                    e_owner_rg,
                    e_is_reverse,
                    e_is_opening,
                    e_fabric_ingress,
                    e_last_seen_ns,
                    e_expires_after_ns,
                    e_first_held_ns,
                    e_seen_rg_epoch,
                ) {
                    StandbyGateDecision::SelfHeal { new_epoch } => {
                        // Re-stamp last_seen so the entry ages from a
                        // full timeout now that this node forwards it,
                        // record the new epoch (edge consumed), and
                        // re-bucket. first_held_ns is deliberately NOT
                        // cleared here — only a genuine departure from
                        // the held world (real-traffic / promotion
                        // refresh, re-import) clears it, so a flapping
                        // RG cannot reset the ceiling.
                        //
                        // The entry was just read by key immediately
                        // above (Case 3) with no intervening mutation,
                        // so the matching mutable lookup is a hard
                        // invariant — `expect` (matching the Case-4 /
                        // AGE arm) so an invariant violation surfaces
                        // loudly instead of silently skipping the
                        // re-stamp and leaving the entry mis-counted.
                        let em = self
                                    .entry_by_key_mut(&key)
                                    .expect("SELF-HEAL: entry was just read via entry_by_key in Case 3; no concurrent mutation");
                        em.last_seen_ns = now_ns;
                        em.seen_rg_epoch = new_epoch;
                        self.last_pop_stats.healed_on_promote += 1;
                        self.rebucket_alive_entry(&key, now_ns, hint_still_queued);
                        return;
                    }
                    StandbyGateDecision::Hold => {
                        // Same hard invariant as the SELF-HEAL /
                        // Case-4 arms: the entry was just read by key
                        // in Case 3 with no intervening mutation, so
                        // `expect` (not `if let Some`) makes an
                        // invariant break loud instead of silently
                        // skipping the hold-clock stamp and the
                        // re-bucket.
                        let first_held_ns = {
                            let em = self
                                        .entry_by_key_mut(&key)
                                        .expect("HOLD: entry was just read via entry_by_key in Case 3; no concurrent mutation");
                            if em.first_held_ns == 0 {
                                em.first_held_ns = now_ns;
                            }
                            em.first_held_ns
                        };
                        // seen_rg_epoch here. The worker reads the
                        // HA map (loop_body:491) and the rg_epochs
                        // counter (epoch_of) separately, so a HOLD
                        // can observe an OLD map (forwards_here =
                        // false) together with a NEW (already
                        // bumped) epoch. Stamping that new epoch
                        // would make the NEXT pass — which sees the
                        // new ACTIVE map — find current_epoch ==
                        // seen_rg_epoch and SKIP the self-heal,
                        // aging the very synced session this gate
                        // exists to preserve. Leaving seen_rg_epoch
                        // at its install/refresh value guarantees
                        // the first forwarding pass after ANY
                        // activation that bumped the epoch fires the
                        // self-heal (current != seen); the self-heal
                        // arm then records the epoch so it does not
                        // re-fire perpetually.
                        self.last_pop_stats.held_standby += 1;
                        self.schedule_held_recheck(
                            &key,
                            now_ns,
                            first_held_ns,
                            ha.stale_ceiling_ns(e_expires_after_ns),
                        );
                        return;
                    }
                    StandbyGateDecision::ReapStaleSynced => {
                        self.last_pop_stats.reaped_stale_synced += 1;
                        // #4380: a deliberate bounded reap (leak
                        // ceiling) — the companion probe must NOT keep
                        // this entry alive past the ceiling.
                        companion_eligible = false;
                        // #19065: a non-forwarding node reaping a held
                        // standby entry at its stale ceiling (e.g. a
                        // `SharedPromote` or pre-demote local copy
                        // whose RG moved to the peer) has no Close
                        // authority for the RG — reap locally without
                        // emitting HA or RT_FLOW Close deltas.
                        emit_expiry_close = false;
                        // fall through to remove_entry below
                    }
                    StandbyGateDecision::AgedOwnerRgZeroActiveNode => {
                        self.last_pop_stats.aged_owner_rg_zero_active_node += 1;
                        // #4380: a deliberate reap of the known
                        // active/active owner_rg<=0 residual — the
                        // companion probe must NOT override it.
                        companion_eligible = false;
                        // fall through to remove_entry below
                    }
                    StandbyGateDecision::Age => {
                        // fall through to remove_entry below
                    }
                }
            }
            // #4380: Junos single-session idle semantics. Forward and
            // reverse are two independent entries that age
            // independently — the read path re-stamps `last_seen_ns`
            // only on the ONE entry a packet's wire tuple resolves
            // (touch/probe_hit_inner/lookup), while packet accounting folds
            // both directions' COUNTERS onto the forward entry without
            // touching either `last_seen_ns`. So a flow active on only
            // one direction (a one-way UDP feed, or a download whose
            // forward ACKs have gone quiet) would reap its quiet half
            // mid-flow — leaving a half-open session and, under NAT, a
            // later packet re-creating a session with a DIFFERENT
            // translation while the surviving half still maps the old
            // one. Before reaping this idle-crossed half, probe its
            // companion: if the companion is itself still within its
            // idle window (the whole flow is active), re-stamp THIS
            // half from the companion and keep both alive, so the HA
            // Close delta + RT_FLOW harvest fire only when the WHOLE
            // flow goes idle. Off the hot path: one extra
            // `key_to_handle` probe per idle-crossed entry, in the GC
            // pass only. Gated to the owner-side Age / no-HA path
            // (`companion_eligible`): the deliberate stale-synced /
            // aged-owner reaps do not consult it.
            // #14937 belt-and-braces: a CLOSING (single-FIN,
            // non-RST) entry whose canonical forward counters
            // advanced since the closing baseline (#16489) must
            // not be reaped as idle even if every hit path missed
            // payload progress (unstamped offset, shared-scope
            // materialize, deferred replay). See
            // `closing_counters_keep_alive` for the
            // change-detection bound; TIME_WAIT/RST keep
            // their fixed fuse.
            let e_terminal = e_reset || (e_fin_own && e_fin_peer);
            if companion_eligible
                && e_closing
                && !e_terminal
                && self.closing_counters_keep_alive(&key, e_nat, now_ns, hint_still_queued)
            {
                self.last_pop_stats.kept_alive_by_companion += 1;
                return;
            }
            if companion_eligible
                && self.companion_keeps_alive(&key, e_nat, e_terminal, now_ns, hint_still_queued)
            {
                self.last_pop_stats.kept_alive_by_companion += 1;
                return;
            }
            // #18742/#18739: a short configured timeout must not
            // physically erase an eligible row before its exact
            // Established sibling can publish the next packet-evidence
            // pass. Completed local rows stay strictly on
            // `(e_session_id, 0)`; peer-synced replicas carry their
            // HA `generation` in `node_served_seen_shared_generation`
            // (and lone reverse replicas fall back to
            // `node_served_seen_shared_session_id` when forward is
            // absent), so short-window `SyncImport` rows with
            // `generation > 0` keep the same cadence floor. This floor
            // affects wheel retention only; lookup liveness continues
            // to use the configured `expires_after_ns`.
            let mut shared_node_evidence = None;
            let floor_expected_id = if e_session_id != 0 {
                e_session_id
            } else if e_origin.is_peer_synced() {
                e_seen_shared_session_id
            } else {
                0
            };
            let floor_expected_gen = if e_origin.is_peer_synced() {
                e_seen_shared_generation
            } else {
                0
            };
            if companion_eligible
                && key.protocol == PROTO_TCP
                && !e_closing
                && floor_expected_id != 0
                && let Some(ha) = ha
            {
                let shared = (ha.node_served)(&key);
                shared_node_evidence = Some(shared);
                if shared.shared_established
                    && shared.shared_incarnation == Some((floor_expected_id, floor_expected_gen))
                {
                    let cadence_ns = shared
                        .shared_evidence_max_cadence_ns
                        .unwrap_or(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS);
                    let retention_floor_ns =
                        e_expires_after_ns.max(cadence_ns.saturating_add(SESSION_GC_INTERVAL_NS));
                    if now_ns.saturating_sub(e_last_seen_ns) < retention_floor_ns {
                        let deferred_tick = self.defer_expiry_until(
                            &key,
                            now_ns,
                            e_last_seen_ns.saturating_add(retention_floor_ns),
                            hint_still_queued,
                        );
                        if deferred_tick <= now_tick
                            && let Some(deferred) = deferred_to_now_tick.as_deref_mut()
                        {
                            deferred.insert(key);
                        }
                        return;
                    }
                }
            }
            // #16223: node-level evidence is consulted BEFORE
            // the local refusals inside
            // `opening_companion_keeps_alive`: the HA context's
            // shared-map/serving probe for this tuple, merged
            // with this table's own serving stamps. A replica
            // whose node-level serving pair has promoted and
            // served reverse traffic is retained even when its
            // local flags are Opening / syn_ack_first.
            //
            // #18780 / #19300: the TCP node-level arm below runs only for
            // companion-eligible, non-closing TCP rows. Peer-synced non-TCP
            // cohorts (`SyncImport` / `WorkerLocalImport`) and deliberate
            // reaps never probe `node_served`; locally-owned non-TCP rows
            // probe their canonical forward key directly (at most once per
            // pair per sweep) in the `#19300` arm below.
            if companion_eligible && key.protocol == PROTO_TCP && !e_closing {
                let node_evidence = {
                    let mut ev = self.node_served_evidence(&key);
                    if let Some(ha) = ha {
                        let shared = shared_node_evidence.unwrap_or_else(|| (ha.node_served)(&key));
                        if shared.handshake_wire == TcpHandshakeState::Established.to_wire() {
                            ev.handshake_wire = shared.handshake_wire;
                        }
                        ev.shared_established |= shared.shared_established;
                        ev.rev_packets = ev.rev_packets.max(shared.rev_packets);
                        // #18722/#18742: keep count, source identity,
                        // sibling packet recency separate.
                        ev.shared_served = shared.shared_served;
                        ev.shared_incarnation = shared.shared_incarnation;
                        ev.shared_sibling_last_seen_ns = shared.shared_sibling_last_seen_ns;
                        ev.shared_evidence_max_cadence_ns = shared.shared_evidence_max_cadence_ns;
                    }
                    ev
                };
                if self.opening_companion_keeps_alive(
                    &key,
                    e_nat,
                    now_ns,
                    node_evidence,
                    hint_still_queued,
                ) {
                    self.last_pop_stats.kept_alive_by_companion += 1;
                    return;
                }
            } else if companion_eligible
                && key.protocol != PROTO_TCP
                && !e_closing
                && !e_origin.is_peer_synced()
                && !e_origin.is_local_tun_origin()
                && e_origin != SessionOrigin::FabricPuntSeed
                && e_origin != SessionOrigin::SharedPromote
                && e_session_id != 0
                && e_own_session_id == e_session_id
                && let Some(ha) = ha
                && (ha.forwards_rg)(e_owner_rg)
            {
                // #19300: locally-owned non-TCP rows probe their canonical
                // forward key directly (O(1) primary hit, zero `served_aliases`
                // locks) and skip a repeat probe in the same sweep once a pair
                // already probed dead. `SharedPromote` (both directions) stays
                // on the `#19063`/`#19046` restore fence; peer-synced replicas
                // stay excluded (`#18722`/`#18780`).
                let rev_probe_key;
                let probe_key: &SessionKey = if e_is_reverse {
                    rev_probe_key = reverse_session_key(&key, e_nat);
                    &rev_probe_key
                } else {
                    &key
                };
                if non_tcp_dead_probed.is_empty() || !non_tcp_dead_probed.contains(probe_key) {
                    let shared = (ha.node_served)(probe_key);
                    match self.non_tcp_sibling_keeps_alive(
                        &key,
                        e_nat,
                        e_is_reverse,
                        e_session_id,
                        now_ns,
                        shared,
                        hint_still_queued,
                    ) {
                        NonTcpSiblingAction::KeepAlive => {
                            self.last_pop_stats.kept_alive_by_companion += 1;
                            return;
                        }
                        NonTcpSiblingAction::Defer {
                            until_ns,
                            companion,
                        } => {
                            let deferred_tick = self.defer_expiry_until(
                                &key,
                                now_ns,
                                until_ns,
                                hint_still_queued,
                            );
                            if deferred_tick <= now_tick
                                && let Some(deferred) = deferred_to_now_tick.as_deref_mut()
                            {
                                deferred.insert(key);
                            }
                            if let Some(companion_key) = companion {
                                let comp_tick = self.defer_expiry_until(
                                    &companion_key,
                                    now_ns,
                                    until_ns,
                                    true,
                                );
                                if comp_tick <= now_tick
                                    && let Some(deferred) = deferred_to_now_tick.as_deref_mut()
                                {
                                    deferred.insert(companion_key);
                                }
                            }
                            return;
                        }
                        NonTcpSiblingAction::Reap => {
                            non_tcp_dead_probed.insert(probe_key.clone());
                        }
                    }
                }
            }
            // #19063: the restore fence, after every keep-alive arm
            // above (unchanged) and before the removal. A restored
            // copy of a session this node still serves is kept,
            // re-stamped to the newest packet time; an idle-looking
            // copy is held for one evidence cadence. Only `Close`
            // falls through, to master's ordinary AGE + Close.
            // A copy that saw RST or both FINs observed the terminal
            // event itself, so its Close is the legitimate one: it
            // keeps the #10885/#14935 FIXED fuse and skips the fence
            // (fold cycle 2, R14 S2 on 695c270b4d: the hold delayed
            // a RST Close from 2 s to 18 s).
            if companion_eligible
                && let Some(ha) = ha
                && e_origin == SessionOrigin::SharedPromote
                && !e_is_reverse
                && !e_reset
                && !(e_fin_own && e_fin_peer)
                && (ha.forwards_rg)(e_owner_rg)
            {
                // This copy's own service in EITHER direction: the
                // same pair max its ct-slice restamp publishes.
                let (_, _, own_packet_seen_ns) = self.packet_counts_and_last_packet_seen_for(&key);
                match self.promote_fence_step(
                    ha,
                    &key,
                    e_session_id,
                    e_last_seen_ns,
                    own_packet_seen_ns,
                    e_expires_after_ns,
                    now_ns,
                ) {
                    PromoteFence::KeepAlive { last_seen_ns } => {
                        let em = self.entry_by_key_mut(&key).expect(
                            "fence keep-alive: entry was just read via entry_by_key in Case 3",
                        );
                        em.last_seen_ns = em.last_seen_ns.max(last_seen_ns);
                        self.last_pop_stats.kept_alive_by_companion += 1;
                        self.rebucket_alive_entry(&key, now_ns, hint_still_queued);
                        return;
                    }
                    PromoteFence::Defer { until_ns } => {
                        let deferred_tick =
                            self.defer_expiry_until(&key, now_ns, until_ns, hint_still_queued);
                        if deferred_tick <= now_tick
                            && let Some(deferred) = deferred_to_now_tick.as_deref_mut()
                        {
                            deferred.insert(key);
                        }
                        return;
                    }
                    PromoteFence::Close => {}
                }
            }
            let removed_dpi_app_id = self
                .entry_by_key(&key)
                .map(|e| self.dpi_app_id_for_session_id(e.session_id))
                .unwrap_or(0);
            if let Some((removed_handle, removed)) = self
                .remove_entry_with_handle_and_counter_disposition(
                    &key,
                    RemovalKind::Terminal,
                    emit_expiry_close,
                )
            {
                self.last_pop_stats.expired += 1;
                let decision = removed.decision;
                let close_class = removed.tcp_close_class_wire();
                let removed_last_seen_ns = removed.effective_last_seen_ns();
                let metadata = removed.metadata;
                if key.protocol == PROTO_TCP {
                    debug_log!(
                        "SESS_EXPIRE: proto=TCP {}:{} -> {}:{} closing={} age_ns={} timeout_ns={} rev={} origin={} nat=({:?},{:?})",
                        key.src_ip,
                        key.src_port,
                        key.dst_ip,
                        key.dst_port,
                        removed.closing,
                        now_ns.saturating_sub(removed_last_seen_ns),
                        removed.expires_after_ns,
                        metadata.is_reverse,
                        removed.origin.as_str(),
                        decision.nat.rewrite_src,
                        decision.nat.rewrite_dst,
                    );
                }
                // #13974: a MissingNeighborSeed is local-only for HA,
                // but must produce the close delta consumed by RT_FLOW
                // and flow export. Fabric punt and TUN origins stay silent.
                // #19065: `ReapStaleSynced` clears `emit_expiry_close`
                // so a non-forwarding node never emits HA or RT_FLOW
                // Close deltas when reclaiming a held standby entry.
                let overflow_close = if emit_expiry_close
                    && !metadata.is_reverse
                    && !removed.origin.is_peer_synced()
                    && !removed.origin.is_local_tun_origin()
                    && removed.origin != crate::session::SessionOrigin::FabricPuntSeed
                {
                    let mut merged_counters = removed.counters;
                    let mut merged_tcp_flags = removed.observed_tcp_flags;
                    // #19318: merge sibling-worker volume and responder TCP
                    // flags (both already-retired replicas and still-live
                    // sibling slots) before emitting the sole Close delta.
                    let sibling = self.harvest_sibling_counters_excluding_handle(
                        &key,
                        removed.session_id,
                        Some(removed_handle),
                    );
                    sibling.merge_into_counters(&mut merged_counters);
                    merged_tcp_flags |= sibling.observed_tcp_flags;
                    let close = SessionDelta {
                        provenance: crate::session::ExportProvenance::Incremental,
                        kind: SessionDeltaKind::Close,
                        key: key.clone(),
                        decision,
                        metadata: metadata.clone(),
                        policy_generation: removed.policy_generation,
                        origin: removed.origin,
                        fabric_redirect_sync: false,
                        // #2465: carry the real creation/last-seen
                        // instants from the expiring entry so the
                        // RT_FLOW close frame reports a true StartTime.
                        created_ns: removed.created_ns,
                        last_seen_ns: removed_last_seen_ns,
                        // #2501/#19318: harvest the per-direction byte/packet
                        // counters off the entry plus sibling workers BEFORE
                        // it is dropped. These populate the reserved volume
                        // slots on the SESSION_CLOSE RT_FLOW frame so
                        // NetFlow/IPFIX reports real biflow volume.
                        counters: merged_counters,
                        // #2749/#19318: harvest the observed forward ToS +
                        // cumulative TCP control bits (merged with sibling
                        // responder flags) so SESSION_CLOSE carries real
                        // NetFlow/IPFIX class-of-service and TCP-flags values.
                        observed_tos: removed.observed_tos,
                        observed_tcp_flags: merged_tcp_flags,
                        // #4915: harvest the stable session id off the
                        // expiring entry so the SESSION_CLOSE RT_FLOW
                        // frame carries the SAME id this session's
                        // SESSION_CREATE did — the correlatable key.
                        session_id: removed.session_id,
                        bulk_resync: false,
                        is_admission: false,
                        // #13971: preserve the TCP terminal class for the
                        // RT_FLOW close-reason projection.
                        tcp_close_class: close_class,
                        tcp_handshake_state: 0,
                        pptp_call_ids: self.pptp_call_ids_wire_for(&key),
                        purge_retirement: false,
                        source_nat_static: None,
                        app_id: removed_dpi_app_id,
                    };
                    (!self.push_expiry_close_delta(close.clone())).then_some(close)
                } else {
                    None
                };
                expired_entries.push(ExpiredSession {
                    key,
                    decision,
                    metadata,
                    persistent_lease_hold: removed.persistent_lease_hold,
                    origin: removed.origin,
                    session_id: removed.session_id,
                    close_class,
                    install_epoch: removed.install_epoch,
                    overflow_close,
                });
            }
        } else {
            // Case 4: still alive — long-timeout (>= 256s) case
            // or a session re-scheduled to exactly this tick.
            // Re-bucket at the new absolute target tick. The
            // entry was just read by key immediately above with
            // no intervening mutation, so the matching mutable
            // lookup is a hard invariant — use
            // `expect` instead of `if let Some` so an invariant
            // violation surfaces loudly instead of silently
            // pushing a stale-tick wheel entry (Copilot review).
            let new_target_tick = target_tick_for(
                now_ns,
                e_effective_last_seen_ns.saturating_add(entry.expires_after_ns),
            );
            let new_bucket = bucket_for_tick(new_target_tick);
            let entry_mut = self
                .entry_by_key_mut(&key)
                .expect("entry was just read via entry_by_key; no concurrent mutation");
            if entry_mut.last_seen_ns < e_effective_last_seen_ns {
                entry_mut.last_seen_ns = e_effective_last_seen_ns;
            }
            let already_queued = hint_still_queued
                && new_target_tick == entry_mut.wheel_tick
                && entry_mut.held_wheel_tick == 0;
            entry_mut.wheel_tick = new_target_tick;
            entry_mut.held_wheel_tick = 0;
            entry_mut.held_wheel_last_seen_ns = 0;
            entry_mut.held_wheel_expires_after_ns = 0;
            entry_mut.held_wheel_first_held_ns = 0;
            if !already_queued {
                self.wheel.buckets[new_bucket].push_back(WheelEntry {
                    key,
                    scheduled_tick: new_target_tick,
                });
                self.last_pop_stats.re_bucketed += 1;
            }
        }
    }

    #[cfg(test)]
    pub fn expire_stale(&mut self, now_ns: u64) -> u64 {
        self.expire_stale_entries(now_ns).len() as u64
    }

    /// #18550: re-stamp a peer-synced row that is ALREADY past its idle
    /// deadline, exactly as the SELF-HEAL arm above does: `last_seen_ns = now`,
    /// record the current activation epoch in `seen_rg_epoch` (via the
    /// worker's `rg_epoch_reader`), re-bucket; `first_held_ns` untouched.
    /// Recording the epoch spends the activation edge, so when the revived row
    /// lapses again the wheel AGEs it instead of self-healing it a second
    /// time (the install that preceded this call reset `seen_rg_epoch` to 0).
    ///
    /// A crossed row is fail-closed at lookup (`SessionExpiryProbe::IdleCrossed`
    /// does not fall back to the shared row), and a same-incarnation re-import
    /// keeps its anchor (#16043), so on the node that forwards the owner RG a
    /// late peer import could install the row, publish its steering rows and
    /// still leave every lookup missing until the wheel's next visit, which
    /// for a row coming out of HOLD can be up to `HELD_RECHECK_HORIZON_NS` away.
    /// The caller (`handle_upsert_synced`) gates this on the node forwarding the
    /// RG (`!allow_replace_local`: the owner RG is locally forwarding-active, or
    /// the owner RG is 0 and any RG is forwarding-active here). A row still within its window is left
    /// alone: re-imports must not extend a live row (#16043). A LOCAL row is
    /// never touched: an expired local session must not be resurrected by a
    /// replica (`SessionExpiryProbe::IdleCrossed` contract).
    pub(crate) fn restamp_lapsed_peer_synced(&mut self, key: &SessionKey, now_ns: u64) -> bool {
        let Some(entry) = self.entry_by_key(key) else {
            return false;
        };
        if !entry.origin.is_peer_synced() || !entry.is_idle_crossed(now_ns) {
            return false;
        }
        let epoch = self.current_rg_epoch(entry.metadata.owner_rg_id);
        let Some(entry_mut) = self.entry_by_key_mut(key) else {
            return false;
        };
        entry_mut.last_seen_ns = now_ns;
        if let Some(epoch) = epoch {
            entry_mut.seen_rg_epoch = epoch;
        }
        self.rebucket_alive_entry(key, now_ns, false);
        true
    }

    /// #18780 (R7 F1) / #19037: the idle-crossed companions this pass owes
    /// before returning, as `(key, canonical hint tick)`.
    ///
    /// Forward and reverse halves are separate rows with separate wheel hints,
    /// in an arbitrary order inside a bucket and potentially in adjacent ticks
    /// when their last touches straddle a 1 s wheel boundary (`target_tick_for`
    /// floors deadlines, and `'ticks` visits only ticks `< now_tick`). A
    /// reverse row owes no Close: its shared copy and steering rows are retired
    /// only by the FORWARD's Close (`session_delta.rs`), flushed before the
    /// worker polls another packet (#10419). Leaving the reverse reaped while
    /// its idle-crossed forward stays unvisited — either across a #18780 budget
    /// cut (`tick < now_tick`) or across a #19037 tick straddle
    /// (`tick == now_tick`) — lets a reply miss locally as `Absent` instead of
    /// `IdleCrossed` and resolve through the still-published shared copy.
    ///
    /// Owed: the companion of every row this call reaped, deduplicated by key,
    /// if it is still in the table, carries a canonical hint, is already
    /// idle-crossed at `now_ns`, has `wheel_tick <= now_tick`, was not already
    /// deferred into `now_tick` during this call's `'ticks` loop, and does not
    /// carry an active `#19063` restore-fence hold (`now_ns < hold.until_ns`).
    /// - `idle_crossed` leaves still-live companions untouched (mixed per-zone
    ///   windows or a deadline later inside `now_tick`).
    /// - `tick <= now_tick` covers both due-this-pass budget cuts (`< now_tick`)
    ///   and straddling-tick deadlines (`== now_tick`) — for every
    ///   non-deferred, non-held idle-crossed entry, `target_tick_for`
    ///   guarantees `wheel_tick <= now_tick` — while skipping companions
    ///   already explicitly deferred or held to a future tick `> now_tick`
    ///   (#18742 retention floor, #19063 restore fence, #2120 standby HOLD) so
    ///   they are not spuriously re-probed or double-deferred.
    /// - Skipping active `#19063` holds whose `until_ns` ends later inside
    ///   `now_tick` avoids a premature `(ha.shared_row)(key)` read before hold
    ///   end; skipping `deferred_to_now_tick` avoids re-probing a companion
    ///   that `'ticks` already classified and deferred in this same pass.
    /// - Deduplicating companion keys ensures two reaped rows deriving the same
    ///   companion key never classify or probe it twice.
    ///
    /// At most one companion per reaped row, so a call reaps at most
    /// `2 * EXPIRY_PASS_MAX_REAPS` rows.
    fn owed_pair_companions(
        &self,
        reaped: &[ExpiredSession],
        now_ns: u64,
        now_tick: u64,
        deferred_to_now_tick: &std::collections::HashSet<SessionKey, HotPathSeededState>,
    ) -> Vec<(SessionKey, u64)> {
        let mut owed = Vec::new();
        let mut seen: std::collections::HashSet<SessionKey, HotPathSeededState> =
            std::collections::HashSet::default();
        for row in reaped {
            // The same derivation the retention probe uses: a row's own NAT
            // decision recovers its companion in both directions.
            let companion = reverse_session_key(&row.key, row.decision.nat);
            if !deferred_to_now_tick.is_empty() && deferred_to_now_tick.contains(&companion) {
                continue;
            }
            let Some(entry) = self.entry_by_key(&companion) else {
                continue;
            };
            let tick = entry.wheel_tick;
            let canonical = entry.held_wheel_tick == 0 || entry.held_wheel_tick == tick;
            let idle_crossed = entry.is_idle_crossed(now_ns);
            if !(canonical && idle_crossed && tick <= now_tick) {
                continue;
            }
            // #19063: a forward `SharedPromote` row with an armed restore-fence
            // hold whose `until_ns` ends later inside `now_tick` must wait for
            // its queued tick-`now_tick` hint rather than taking a premature
            // `(ha.shared_row)(key)` read before hold end.
            let active_promote_fence_hold = entry.origin == SessionOrigin::SharedPromote
                && !entry.metadata.is_reverse
                && !entry.reset
                && !(entry.fin_own && entry.fin_peer)
                && !self.promote_fence_holds.is_empty()
                && self
                    .promote_fence_holds
                    .get(&companion)
                    .is_some_and(|hold| {
                        hold.armed_last_seen_ns == entry.effective_last_seen_ns()
                            && now_ns < hold.until_ns
                    });
            if active_promote_fence_hold {
                continue;
            }
            if seen.insert(companion.clone()) {
                owed.push((companion, tick));
            }
        }
        owed
    }

    /// Re-bucket an entry whose `last_seen_ns` was refreshed by real
    /// activity, a companion keepalive, or SELF-HEAL. Leaving the held world
    /// clears its horizon marker; ordinary AGE/Close deadlines use the main
    /// timer-wheel target.
    pub(super) fn rebucket_alive_entry(&mut self, key: &SessionKey, now_ns: u64, hint_still_queued: bool) {
        let Some(entry) = self.entry_by_key(key) else {
            return;
        };
        let natural_expiration = entry
            .effective_last_seen_ns()
            .saturating_add(entry.expires_after_ns);
        let expiration_for_schedule = natural_expiration.max(now_ns);
        let new_target_tick = target_tick_for(now_ns, expiration_for_schedule);
        let new_bucket = bucket_for_tick(new_target_tick);
        let Some(entry_mut) = self.entry_by_key_mut(key) else {
            return;
        };
        let already_queued = hint_still_queued
            && new_target_tick == entry_mut.wheel_tick
            && entry_mut.held_wheel_tick == 0;
        entry_mut.wheel_tick = new_target_tick;
        entry_mut.held_wheel_tick = 0;
        entry_mut.held_wheel_last_seen_ns = 0;
        entry_mut.held_wheel_expires_after_ns = 0;
        entry_mut.held_wheel_first_held_ns = 0;
        if !already_queued {
            self.wheel.buckets[new_bucket].push_back(WheelEntry {
                key: key.clone(),
                scheduled_tick: new_target_tick,
            });
            self.last_pop_stats.re_bucketed += 1;
        }
    }

    /// Recheck an idle-crossed row at a retention-only deadline. Unlike
    /// `rebucket_alive_entry`, this leaves the configured idle window and
    /// packet-activity anchor unchanged. Returns the scheduled wheel tick.
    fn defer_expiry_until(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        deadline_ns: u64,
        hint_still_queued: bool,
    ) -> u64 {
        let scheduled_tick = target_tick_for(now_ns, deadline_ns);
        let bucket = bucket_for_tick(scheduled_tick);
        let entry = self
            .entry_by_key_mut(key)
            .expect("retention defer: entry was just read from the expiry wheel");
        let already_queued =
            hint_still_queued && scheduled_tick == entry.wheel_tick && entry.held_wheel_tick == 0;
        entry.wheel_tick = scheduled_tick;
        entry.held_wheel_tick = 0;
        entry.held_wheel_last_seen_ns = 0;
        entry.held_wheel_expires_after_ns = 0;
        entry.held_wheel_first_held_ns = 0;
        if !already_queued {
            self.wheel.buckets[bucket].push_back(WheelEntry {
                key: key.clone(),
                scheduled_tick,
            });
            self.last_pop_stats.re_bucketed += 1;
        }
        scheduled_tick
    }

    fn schedule_held_recheck(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        first_held_ns: u64,
        stale_ceiling_ns: u64,
    ) {
        let scheduled_tick = Self::held_recheck_tick(now_ns, first_held_ns, stale_ceiling_ns);
        let entry_mut = self
            .entry_by_key_mut(key)
            .expect("HOLD: entry was just read via entry_by_key; no concurrent mutation");
        entry_mut.wheel_tick = scheduled_tick;
        entry_mut.held_wheel_tick = scheduled_tick;
        entry_mut.held_wheel_last_seen_ns = entry_mut.effective_last_seen_ns();
        entry_mut.held_wheel_expires_after_ns = entry_mut.expires_after_ns;
        entry_mut.held_wheel_first_held_ns = first_held_ns;
        let bucket = bucket_for_tick(scheduled_tick);
        self.wheel.buckets[bucket].push_back(WheelEntry {
            key: key.clone(),
            scheduled_tick,
        });
        self.last_pop_stats.re_bucketed += 1;
    }

    #[inline]
    fn held_recheck_tick(now_ns: u64, first_held_ns: u64, stale_ceiling_ns: u64) -> u64 {
        let deadline_ns = first_held_ns.saturating_add(stale_ceiling_ns);
        // The wheel processes the target tick on the next GC call, so its
        // existing strict-`>` gate crosses the ceiling at deadline + one tick.
        let horizon_index = now_ns.saturating_sub(first_held_ns) / HELD_RECHECK_HORIZON_NS;
        let horizon_index = horizon_index.saturating_add(1);
        let next_horizon_ns =
            first_held_ns.saturating_add(horizon_index.saturating_mul(HELD_RECHECK_HORIZON_NS));
        let next_tick = target_tick_for(now_ns, next_horizon_ns.min(deadline_ns));
        next_tick.max(now_ns / WHEEL_TICK_NS + 1)
    }

    /// #14937: keep a CLOSING entry alive when its forward counters
    /// ADVANCED since the pair first became CLOSING (or since the
    /// last retention check — see `closing_counters_seen`). `account_packet`
    /// folds both directions onto the canonical FORWARD entry, so resolve
    /// that entry (self if forward, companion if reverse) and compare
    /// its packet total against `closing_counters_seen`.
    /// Change — not historic level — is the signal: counters advancing
    /// after the CLOSING baseline prove activity after the close
    /// began, so re-stamping this half to `now_ns` is bounded by that
    /// proof, and a quiet flow (static counters since CLOSING) reaps
    /// on its first crossed expiry pass. The baseline is seeded at the
    /// closing transition (`seed_closing_counters_baseline`, #16489):
    /// without it the zero initial value made the pre-FIN / FIN packet
    /// totals themselves read as "advanced" on the first check,
    /// manufacturing freshness for a silent pair and granting one
    /// extra close window.
    /// TIME_WAIT/RST never reach here (gated by the caller).
    fn closing_counters_keep_alive(
        &mut self,
        key: &SessionKey,
        entry_nat: NatDecision,
        now_ns: u64,
        hint_still_queued: bool,
    ) -> bool {
        let companion_key = reverse_session_key(key, entry_nat);
        let forward_key = {
            let Some(this) = self.entry_by_key(key) else {
                return false;
            };
            if this.metadata.is_reverse {
                companion_key.clone()
            } else {
                key.clone()
            }
        };
        let total = {
            let Some(forward) = self.entry_by_key(&forward_key) else {
                return false;
            };
            forward
                .counters
                .fwd_packets
                .saturating_add(forward.counters.rev_packets)
        };
        if total == 0 {
            return false;
        }
        let advanced = {
            let Some(forward) = self.entry_by_key_mut(&forward_key) else {
                return false;
            };
            if forward.closing_counters_seen == total {
                false
            } else {
                forward.closing_counters_seen = total;
                true
            }
        };
        if !advanced {
            return false;
        }
        let Some(em) = self.entry_by_key_mut(key) else {
            return false;
        };
        em.last_seen_ns = now_ns;
        self.rebucket_alive_entry(key, now_ns, hint_still_queued);
        true
    }

    /// #16489: seed `closing_counters_seen` on the canonical forward
    /// entry with the packet total current when the pair FIRST becomes
    /// CLOSING. `matched_key` is the entry the closing packet resolved
    /// (either half); the forward entry is resolved exactly as in
    /// `closing_counters_keep_alive`. Callers invoke this only on the
    /// transition into CLOSING (the first close stamp, from any stamping
    /// path), never on a re-stamp of an already-closing pair — a later
    /// call would erase genuine post-FIN advances the next expiry check
    /// must still see. A missing forward entry (single-half flow) is a
    /// no-op: that half's own expiry check resolves the same missing
    /// forward and returns false.
    pub(in crate::session) fn seed_closing_counters_baseline(
        &mut self,
        matched_key: &SessionKey,
        matched_nat: NatDecision,
    ) {
        let companion_key = reverse_session_key(matched_key, matched_nat);
        let forward_key = {
            let Some(this) = self.entry_by_key(matched_key) else {
                return;
            };
            if this.metadata.is_reverse {
                companion_key
            } else {
                matched_key.clone()
            }
        };
        if let Some(forward) = self.entry_by_key_mut(&forward_key) {
            forward.closing_counters_seen = forward
                .counters
                .fwd_packets
                .saturating_add(forward.counters.rev_packets);
        }
    }

    /// #4380: keep an idle-crossed entry alive if its forward↔reverse
    /// companion is still active, implementing Junos single-session idle
    /// semantics (idle time is measured from the last activity in EITHER
    /// direction). Returns `true` when the entry was kept (re-stamped +
    /// re-bucketed); the caller then skips `remove_entry`.
    ///
    /// The companion key is recovered exactly as `account_packet` and
    /// `propagate_tcp_state_to_companion` hop reverse↔forward:
    /// `reverse_session_key(key, entry_nat)` where `key` is the entry's OWN
    /// canonical key and `entry_nat` its OWN nat decision (the transform is
    /// its own inverse given the reversed decision, so it works from either
    /// half). "Still active" uses the SAME predicate the wheel applies for
    /// expiry (`now - last_seen <= expires_after`, the exact complement of the
    /// Case-3 strict-`>` expiry test) so a genuinely idle session — both halves
    /// quiet past the timeout — still reaps: when this half crosses, the
    /// companion has crossed too, the probe fails, and the caller removes.
    ///
    /// This only DELAYS a reap; it never manufactures freshness. The re-stamp
    /// copies the companion's REAL `last_seen_ns` (not `now_ns`), so once the
    /// companion also stops receiving packets both halves' timestamps freeze,
    /// both cross the timeout, and the flow reaps within one timeout window of
    /// its last activity in either direction (bounded, terminating).
    ///
    /// #10885 / #19086: close state constrains which direction can keep its
    /// peer alive. A terminal expiring entry (RST or TIME_WAIT / both FINs)
    /// always keeps its fixed fuse regardless of its companion's state (e.g. a
    /// delayed pre-close import supplying a mixed-state ESTABLISHED reverse),
    /// and a reset or FIN-owning companion cannot refresh its peer. A
    /// non-FINed companion may still keep a single-FIN half-closed peer alive.
    fn companion_keeps_alive(
        &mut self,
        key: &SessionKey,
        entry_nat: NatDecision,
        entry_terminal: bool,
        now_ns: u64,
        hint_still_queued: bool,
    ) -> bool {
        if entry_terminal {
            return false;
        }
        let companion_key = reverse_session_key(key, entry_nat);
        let companion_last_seen = match self.entry_by_key(&companion_key) {
            Some(companion) => {
                // #6752: do not extend a half whose companion is waiting on
                // the handshake-completing segment. The effective-class
                // change in `lookup` keeps the reverse half short, and this
                // check prevents the probe from undoing it: a SYN-ACK the
                // client never ACKed must not hold both halves for ~300s by
                // re-stamping the forward half from the reverse half.
                //
                // Checking the COMPANION alone is sufficient because the bit is
                // set and cleared on both halves together
                // (`promote_from_reverse` plus
                // `propagate_tcp_state_to_companion`).
                // #13679 (D12-04): a companion that was never established —
                // a bare-SYN install seeds both halves
                // `established=false, handshake_pending=false`, and a UDP
                // pair with no reply has the same shape — has seen no reply
                // traffic at all, so its freshness must not hold its peer
                // alive. Retain #6752's refusal of a SYN-ACK half still
                // waiting for the completing segment.
                if !companion.established || companion.handshake_pending {
                    return false;
                }
                // #10885: a reset or a FIN-owning companion cannot provide
                // refresh for this entry. A non-FINed companion remains eligible
                // to keep a single-FIN half-closed peer alive.
                if companion.reset || (companion.closing && companion.fin_own) {
                    return false;
                }
                // Companion still within ITS idle window (complement of the
                // Case-3 `> expires_after` expiry test) → the whole flow is
                // active; keep this half. Otherwise fall through: both halves
                // are idle, this one reaps normally.
                let companion_last_seen = companion.effective_last_seen_ns();
                if now_ns.saturating_sub(companion_last_seen) > companion.expires_after_ns {
                    return false;
                }
                companion_last_seen
            }
            // No companion (single-entry flow, e.g. a FabricRedirect half with
            // no local reverse, or a half already independently reaped) → no
            // retention; reap normally. Same fail-open posture as
            // `account_packet`'s reverse hop.
            None => return false,
        };
        // Re-stamp THIS half from the companion's real last activity so the
        // whole session ages from the last packet in either direction (and the
        // HA session-sync of `last_seen_ns` carries the true idle to the peer),
        // then re-bucket so the GC re-examines it at the companion-derived tick.
        let Some(em) = self.entry_by_key_mut(key) else {
            return false;
        };
        em.last_seen_ns = companion_last_seen;
        self.rebucket_alive_entry(key, now_ns, hint_still_queued);
        true
    }

    /// #16223: GC retention for a never-established (Opening /
    /// handshake-pending) half. `companion_keeps_alive` refuses these
    /// pairs by design (#6752/#13679: a SYN-ACK the client never ACKed
    /// must not hold the pair), but in split posture the completing
    /// segment is consumed on the fabric peer / sibling workers, so
    /// the local pair stays Opening/pending while BOTH nodes serve it
    /// continuously — and the replica rows are never re-stamped
    /// (`last_seen == created` at expiry in the live capture). The
    /// retention therefore keys on the same served-evidence proof as
    /// the hit paths (`cache_hit_handshake_progress`: promoted
    /// companion, refreshed half, or nonzero reverse counters folded
    /// only on admitted hits) PLUS the companion being within its own
    /// idle window right now. A handshake that never completes (no
    /// reverse service at all) fails the proof and still reaps on
    /// the opening window; a flow that goes quiet fails the window
    /// check once the companion crosses, so both halves then reap
    /// within one window of last activity (bounded, terminating).
    ///
    /// #18722/#18742: two evidence paths bound retention.
    /// - A completed row authored/promoted here normally ages on its own
    ///   packet timestamp. After RSS moves service to a sibling, it can use
    ///   the node-level arm only when the exact canonical shared identity has
    ///   a recent sibling packet timestamp. The shared count may stay frozen
    ///   below or at this node's max; it is not the sibling's recency proof.
    ///   Peer-synced replicas still use node evidence because they may serve
    ///   neither direction locally.
    /// - Opening rows and replicas need RECENT service, not cumulative proof
    ///   alone: a present local/shared count or shared incarnation change is
    ///   activity; an unchanged shared count is bounded by the computed
    ///   evidence cadence. A recent sibling packet timestamp also keeps a
    ///   row when max-only counts do not advance. Per contributor, not
    ///   summed: a dead flow's companion reaped first removes the local
    ///   contributor (absent is not a change, so no extra window), and a live
    ///   source replaced by a new incarnation moves that contributor (a
    ///   change, so no false reap).
    /// Before #18722 both were missing, so an idle established flow that
    /// had ever been answered re-stamped to `now_ns` on every pass and
    /// never reaped (no Close, no RT_FLOW close, session and NAT binding
    /// held for ever).
    fn opening_companion_keeps_alive(
        &mut self,
        key: &SessionKey,
        entry_nat: NatDecision,
        now_ns: u64,
        node_evidence: NodeServedEvidence,
        hint_still_queued: bool,
    ) -> bool {
        let Some(entry) = self.entry_by_key(key) else {
            return false;
        };
        if key.protocol != PROTO_TCP || entry.closing {
            return false;
        }
        // #18722: completed rows this node authored/promoted normally age on
        // their own packet timestamps. #18742 Cycle 3 admits the node-level
        // arm only for an exact shared incarnation with a fresh packet
        // timestamp observed from a different worker namespace. Cumulative
        // counters are max-only and cannot detect a serving sibling whose
        // totals trail the owning worker's prior high-water mark.
        let completed_local_row =
            entry.established && !entry.handshake_pending && !entry.origin.is_peer_synced();
        let shared_evidence_max_cadence_ns = node_evidence
            .shared_evidence_max_cadence_ns
            .unwrap_or(NODE_SERVED_EVIDENCE_DEFAULT_CADENCE_NS);
        // The expiry wheel and shared-evidence cycle are asynchronous. The
        // GC interval covers pass ordering; one wheel tick covers quantized
        // scheduling when the retention deadline falls between tick edges.
        let shared_evidence_freshness_ns = shared_evidence_max_cadence_ns
            .saturating_add(SESSION_GC_INTERVAL_NS)
            .saturating_add(WHEEL_TICK_NS);
        let expected_session_id = if entry.metadata.is_reverse {
            let forward = reverse_session_key(key, entry_nat);
            self.entry_by_key(&forward)
                .map(|forward_entry| forward_entry.session_id)
                .unwrap_or(0)
        } else {
            entry.session_id
        };
        let matching_local_shared_activity = if completed_local_row {
            expected_session_id != 0
                && node_evidence.shared_established
                && node_evidence.shared_incarnation == Some((expected_session_id, 0))
                && node_evidence
                    .shared_sibling_last_seen_ns
                    .is_some_and(|sibling_last_seen_ns| {
                        now_ns.saturating_sub(sibling_last_seen_ns) <= shared_evidence_freshness_ns
                    })
        } else {
            false
        };
        if completed_local_row && !matching_local_shared_activity {
            return false;
        }
        // #16223 (node-level first): a promoted serving companion for
        // this tuple on this node (shared-map Established +
        // admitted reverse counters) retains the replica/opening row
        // BEFORE the local `syn_ack_first` / `handshake_pending`
        // refusals below — the live fw1 row is `syn_ack_first=true`
        // with no local companion, and the fw0 replicas are pure
        // Opening.
        //
        // #18722: the shared sibling timestamp is a packet timestamp, not a
        // restamp timestamp. #18742 gives exact established identities a
        // retention-only wheel floor through the current evidence cadence;
        // the configured idle timeout still governs packet lookups. Once the
        // evidence cycle has run, a frozen timestamp ages out. Completed local
        // rows still require the exact shared incarnation and recent packet
        // timestamp, so owner-only mirror counts cannot renew them.
        if node_evidence.promoted_and_served() {
            let Some(em) = self.entry_by_key_mut(key) else {
                return false;
            };
            let mut advanced = false;
            let mut shared_advanced = false;
            if let Some(local) = node_evidence.local_served {
                advanced |= local != em.node_served_seen_local;
                em.node_served_seen_local = local;
            }
            if let Some(shared) = node_evidence.shared_served {
                let incarnation_changed =
                    node_evidence
                        .shared_incarnation
                        .is_some_and(|(session_id, generation)| {
                            (session_id != 0 || generation != 0)
                                && (session_id != em.node_served_seen_shared_session_id
                                    || generation != em.node_served_seen_shared_generation)
                        });
                let shared_changed = shared != em.node_served_seen_shared || incarnation_changed;
                advanced |= shared_changed;
                shared_advanced |= shared_changed;
                em.node_served_seen_shared = shared;
                if let Some((session_id, generation)) = node_evidence.shared_incarnation
                    && (session_id != 0 || generation != 0)
                {
                    em.node_served_seen_shared_session_id = session_id;
                    em.node_served_seen_shared_generation = generation;
                }
            }
            if if completed_local_row {
                shared_advanced
            } else {
                advanced
            } {
                em.node_served_last_change_ns = now_ns;
            }
            let shared_evidence_recent = node_evidence.shared_served.is_some()
                && em.node_served_last_change_ns != 0
                && now_ns.saturating_sub(em.node_served_last_change_ns)
                    <= shared_evidence_freshness_ns;
            let sibling_evidence_recent =
                node_evidence
                    .shared_sibling_last_seen_ns
                    .is_some_and(|last_seen_ns| {
                        now_ns.saturating_sub(last_seen_ns) <= shared_evidence_freshness_ns
                    });
            if advanced || shared_evidence_recent || sibling_evidence_recent {
                em.last_seen_ns = now_ns;
                self.rebucket_alive_entry(key, now_ns, hint_still_queued);
                self.align_node_kept_companion(key, entry_nat, now_ns);
                return true;
            }
        }
        let Some(entry) = self.entry_by_key(key) else {
            return false;
        };
        // Classic arm: only SYN-ACK-observed pending halves whose
        // completing segment was consumed elsewhere. Pure Opening and
        // SYN-ACK-first pairs keep the #6752/#13679/#4109 refusals.
        if entry.syn_ack_first || !entry.handshake_pending {
            return false;
        }
        let companion_key = reverse_session_key(key, entry_nat);
        let Some(companion) = self.entry_by_key(&companion_key) else {
            return false;
        };
        if companion.closing || companion.syn_ack_first {
            return false;
        }
        let companion_last_seen = companion.effective_last_seen_ns();
        if now_ns.saturating_sub(companion_last_seen) > companion.expires_after_ns {
            return false;
        }
        if self.cache_hit_handshake_progress(key, 0, None).is_none() {
            return false;
        }
        let fwd = if companion.metadata.is_reverse {
            self.entry_by_key(key)
        } else {
            Some(companion)
        };
        let served_reverse = fwd.is_some_and(|f| f.counters.rev_packets > 0);
        if !served_reverse {
            return false;
        }
        let Some(em) = self.entry_by_key_mut(key) else {
            return false;
        };
        em.last_seen_ns = companion_last_seen;
        self.rebucket_alive_entry(key, now_ns, hint_still_queued);
        true
    }
    /// #18722 (#18742 review): the node-level arm decides for the TUPLE, so
    /// a keep applies to the pair. The companion is re-stamped with this
    /// half and takes the same contributor baselines, so the two halves age
    /// together from here. Without this, two artefacts appear:
    /// - `companion_keeps_alive` read this half's `now_ns` re-stamp as
    ///   companion activity and kept the other half on manufactured
    ///   freshness, without updating its baselines.
    /// - A companion crossing later re-read the same evidence as a change
    ///   against its zero baseline.
    /// Either way a dead flow's second half got a third window.
    ///
    /// A CLOSING companion is not aligned: it keeps its own close fuse
    /// (#10885/#14630). A completed companion this node serves is aligned
    /// like any other: it never takes the node-level arm itself (the gate
    /// above), so its baselines are never read, and when it crosses,
    /// `companion_keeps_alive` keeps it from this half's re-stamp anyway (the
    /// whole-flow rule).
    fn align_node_kept_companion(&mut self, key: &SessionKey, entry_nat: NatDecision, now_ns: u64) {
        let companion_key = reverse_session_key(key, entry_nat);
        if companion_key == *key {
            return;
        }
        let Some((
            seen_local,
            seen_shared,
            seen_shared_session_id,
            seen_shared_generation,
            last_change_ns,
        )) = self.entry_by_key(key).map(|entry| {
            (
                entry.node_served_seen_local,
                entry.node_served_seen_shared,
                entry.node_served_seen_shared_session_id,
                entry.node_served_seen_shared_generation,
                entry.node_served_last_change_ns,
            )
        })
        else {
            return;
        };
        let Some(cm) = self.entry_by_key_mut(&companion_key) else {
            return;
        };
        if cm.closing {
            return;
        }
        cm.node_served_seen_local = seen_local;
        cm.node_served_seen_shared = seen_shared;
        cm.node_served_seen_shared_session_id = seen_shared_session_id;
        cm.node_served_seen_shared_generation = seen_shared_generation;
        cm.node_served_last_change_ns = last_change_ns;
        if cm.last_seen_ns < now_ns {
            cm.last_seen_ns = now_ns;
            self.rebucket_alive_entry(&companion_key, now_ns, true);
        }
    }

    /// #2120: the standby retention decision for an idle-crossed entry.
    /// Pure (reads only the passed snapshot + the HA context closures),
    /// so it can be unit-tested in isolation and called from the expire
    /// pass while the entry borrow is already dropped.
    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
    )]
    fn standby_gate_decision(
        &self,
        ha: &ExpireHaContext<'_>,
        now_ns: u64,
        origin: SessionOrigin,
        owner_rg_id: i32,
        is_reverse: bool,
        is_opening: bool,
        fabric_ingress: bool,
        _last_seen_ns: u64,
        expires_after_ns: u64,
        first_held_ns: u64,
        seen_rg_epoch: u32,
    ) -> StandbyGateDecision {
        let peer_synced = origin.is_peer_synced();
        let is_shared_promote = origin == SessionOrigin::SharedPromote;
        // Peer-synced fabric-ingress sessions age normally — they are not held
        // standby state (matches the existing fabric-skip convention) and emit
        // no Close deltas. Non-peer-synced rows (`SharedPromote` promoted by a
        // fabric hit, or pre-demote `ForwardFlow` / local rows with
        // `fabric_ingress = true`, #19065) DO emit Close deltas on expiry, so
        // they must NOT skip the standby hold on a non-forwarding node.
        if fabric_ingress && peer_synced {
            return StandbyGateDecision::Age;
        }
        // #10888/#16218: an opening import has only its original opening
        // deadline. Once that deadline is crossed, a missing primary Close
        // must not grant a second stale-ceiling interval based on its app
        // timeout (86400s in the #10888 fixture). It must NOT, however, be
        // reaped instantly at the deadline: at an RG failover the promoted
        // copy can still be opening/handshake-pending on this node (its
        // hits may have crossed the fabric or the flow cache without
        // completing the local handshake state), and an instant reap at
        // the first post-move GC pass deletes the live flow on BOTH nodes
        // within seconds (#16218). Route opening rows through the same
        // bounded HOLD ceiling as established rows instead: the ceiling is
        // min(MULT x expires_after_ns, ABS) measured from first_held_ns, so
        // a lost-Close opening still reaps at <=3x its opening window
        // (60s at the 20s default), never at its app timeout. When this
        // node now forwards the RG, the SelfHeal arm below re-stamps the
        // row instead of holding it. The reap therefore only fires via
        // the Hold arm's ceiling check; there is no separate instant arm.
        // Opening rows take the same SelfHeal/Hold path as established
        // rows (#16218); `is_opening` no longer selects a separate arm.
        let _ = is_opening;
        // forwards_here: does THIS node forward this session right now?
        // (rg > 0 → per-RG predicate; rg <= 0 → node-level.)
        let forwards_here = (ha.forwards_rg)(owner_rg_id);
        let current_epoch = (ha.epoch_of)(owner_rg_id);

        // (1) SELF-HEAL edge: peer-synced (or a `SharedPromote` copy that was
        //     actually held while off-RG, #19065), this node now forwards the
        //     RG, but the recorded epoch predates the activation. Fire once;
        //     the re-stamp + epoch record make the next pass AGE-eligible.
        //     Unheld `SharedPromote` copies (`first_held_ns == 0`) do NOT
        //     self-heal on initial activation so idle restored copies still
        //     age after one window (+ #19063 restore fence).
        if (peer_synced || (is_shared_promote && first_held_ns != 0))
            && forwards_here
            && current_epoch != seen_rg_epoch
        {
            return StandbyGateDecision::SelfHeal {
                new_epoch: current_epoch,
            };
        }

        // (2) HOLD: this node does not forward the session, and it is
        //     peer-synced, `SharedPromote` (#19065: synced-derived, only
        //     exists in an HA cluster — never standalone, so a whole-node
        //     standby holds it instead of aging and emitting a live Close),
        //     OR this node forwards something (the "real cluster node"
        //     guard — a standalone node forwards nothing and holds
        //     nothing). Reverse-flow synced entries are held too; they back
        //     the same flow as their forward partner and must survive to
        //     failover identically.
        if !forwards_here && (peer_synced || is_shared_promote || ha.node_active) {
            // owner_rg_id <= 0 active/active residual: a node-level
            // standby entry (owner_rg_id == 0) on a node that IS active
            // for some other RG is AGED (node_active true ⇒ forwards_here
            // true ⇒ this branch is not reached). The case that lands here
            // for owner_rg_id <= 0 is a whole-node-standby (node_active
            // false) — held. So an aged owner_rg_id<=0-on-active-node is
            // observed separately below, not here.
            let _ = is_reverse;
            // Measure the hold duration from when the entry FIRST entered
            // the held state. On the very first hold observation
            // `first_held_ns` is still 0 (the HOLD branch below stamps it
            // to `now_ns`), so the held duration is 0 — a long-idle synced
            // session that has only just crossed its idle timeout is held,
            // NOT instantly reaped from its stale `last_seen_ns`.
            let held_since = if first_held_ns != 0 {
                first_held_ns
            } else {
                now_ns
            };
            let held_ns = now_ns.saturating_sub(held_since);
            if held_ns > ha.stale_ceiling_ns(expires_after_ns) {
                return StandbyGateDecision::ReapStaleSynced;
            }
            // NOTE: Hold deliberately carries NO epoch — the caller must
            // NOT stamp seen_rg_epoch on a hold (see the Hold arm + the
            // Codex old-map/new-epoch race note there).
            return StandbyGateDecision::Hold;
        }

        // (3) AGE. Distinguish the known active/active owner_rg_id<=0
        //     under-retention residual (peer-synced node-level entry on an
        //     otherwise-active node) so it is observable, not silent.
        if peer_synced && owner_rg_id <= 0 && ha.node_active {
            return StandbyGateDecision::AgedOwnerRgZeroActiveNode;
        }
        StandbyGateDecision::Age
    }
}

/// #19063: what the restore fence does with one expiring restored copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PromoteFence {
    /// The session is served on this node (by this copy in either
    /// direction, or by any worker): keep the copy, re-stamped to that
    /// packet time.
    KeepAlive { last_seen_ns: u64 },
    /// Keep the row; revisit at `until_ns` (the evidence hold).
    Defer { until_ns: u64 },
    /// Ordinary AGE with its expiry Close (master's path).
    Close,
}

impl SessionTable {
    /// #19063: the restore fence for an expiring forward `SharedPromote` copy
    /// on a node that forwards its owner RG. At RG activation the prewarm
    /// restores the session on EVERY worker, but only the worker its packets
    /// land on refreshes its copy. Before #19063 every idle copy closed at
    /// its own deadline, and a Close's key-keyed shared removal and sibling
    /// `DeleteSynced` fan-out tore down the serving worker's live row.
    ///
    /// 1. This copy served inside the window, in either direction
    ///    (`own_packet_seen_ns`): KeepAlive. First, so no shared-row state
    ///    can override local service.
    /// 2. No shared primary row for this key, or it names another id: there
    ///    is no node evidence to wait for. Close (master's path).
    /// 3. Any worker of this node served this incarnation inside the window
    ///    (the shared row's `last_served_ns`): KeepAlive.
    /// 4. Otherwise hold for `fence_evidence_cadence_ns` + one GC interval,
    ///    remembering the evidence. A hold is valid only while the row still
    ///    carries the `last_seen_ns` it was armed under; any re-stamp voids
    ///    it, and the next crossing arms a full one.
    /// 5. At hold end: the evidence is unchanged, so Close. It changed (a
    ///    restamp landed) without service inside the window, so hold again.
    ///
    /// No Silent outcome, no claim: every copy that reaches Close emits, as
    /// on master. `#19046` ties `shared.last_served_ns` directly to packet
    /// admission via per-incarnation live clocks (`session/live_served.rs`),
    /// while keeping the hold (>= `SESSION_GC_INTERVAL_NS` > 250 ms throttle)
    /// so throttled writes never expose a false-close window.
    #[expect(
        clippy::too_many_arguments,
        reason = "#17200: wide dataplane signature; census in docs/log/17200.md"
    )]
    pub(crate) fn promote_fence_step(
        &mut self,
        ha: &ExpireHaContext<'_>,
        key: &SessionKey,
        session_id: u64,
        last_seen_ns: u64,
        own_packet_seen_ns: u64,
        expires_after_ns: u64,
        now_ns: u64,
    ) -> PromoteFence {
        let served_within =
            |served_ns: u64| served_ns != 0 && now_ns.saturating_sub(served_ns) <= expires_after_ns;
        if served_within(own_packet_seen_ns) {
            self.promote_fence_holds.remove(key);
            return PromoteFence::KeepAlive {
                last_seen_ns: own_packet_seen_ns,
            };
        }
        #[cfg(test)]
        {
            self.promote_fence_shared_reads += 1;
        }
        let Some(shared) = (ha.shared_row)(key).filter(|shared| shared.session_id == session_id)
        else {
            self.promote_fence_holds.remove(key);
            return PromoteFence::Close;
        };
        if served_within(shared.last_served_ns) {
            self.promote_fence_holds.remove(key);
            return PromoteFence::KeepAlive {
                last_seen_ns: shared.last_served_ns,
            };
        }
        if let Some(hold) = self.promote_fence_holds.get(key).copied()
            && hold.armed_last_seen_ns == last_seen_ns
        {
            if now_ns < hold.until_ns {
                return PromoteFence::Defer {
                    until_ns: hold.until_ns,
                };
            }
            if hold.seen == shared {
                self.promote_fence_holds.remove(key);
                return PromoteFence::Close;
            }
        }
        let until_ns = now_ns
            .saturating_add(ha.fence_evidence_cadence_ns)
            .saturating_add(SESSION_GC_INTERVAL_NS);
        self.promote_fence_holds.insert(
            key.clone(),
            PromoteFenceHold {
                armed_last_seen_ns: last_seen_ns,
                until_ns,
                seen: shared,
            },
        );
        PromoteFence::Defer { until_ns }
    }

    /// #19063 cell seam: the fence hold armed for `key`, if any.
    #[cfg(test)]
    pub(crate) fn promote_fence_hold_for(&self, key: &SessionKey) -> Option<PromoteFenceHold> {
        self.promote_fence_holds.get(key).copied()
    }

    /// #19063 cell seam: shared-row reads the fence has made.
    #[cfg(test)]
    pub(crate) fn promote_fence_shared_reads_for_test(&self) -> u64 {
        self.promote_fence_shared_reads
    }
}

/// #2120: outcome of the standby retention gate for one idle-crossed
/// entry. See `SessionTable::standby_gate_decision`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StandbyGateDecision {
    /// Keep alive, re-stamp `last_seen_ns`, record `new_epoch`; this node
    /// has just started forwarding the RG (promotion self-heal edge).
    SelfHeal { new_epoch: u32 },
    /// Keep alive without re-stamping `last_seen_ns`; this node does not
    /// forward the session. Arms `first_held_ns`. Deliberately carries NO
    /// epoch: stamping `seen_rg_epoch` on a hold would poison the
    /// self-heal edge under the old-map/new-epoch read skew (Codex MAJOR).
    Hold,
    /// Reap a held entry that crossed the stale-synced ceiling (bounded
    /// lost-primary-delete leak).
    ReapStaleSynced,
    /// Reap the known active/active `owner_rg_id <= 0` residual on an
    /// otherwise-active node (observability-tagged AGE).
    AgedOwnerRgZeroActiveNode,
    /// Normal expiry (active-node-owned, standalone, or fabric-ingress).
    Age,
}
