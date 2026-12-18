//! #20075: authority-gated, direction-scoped stale TCP sequence-tracker resync
//! when a flow direction returns to a worker after another worker served
//! `> seq_max_jump` bytes in that SAME direction.
//!
//! Zero cost on the in-window hot path (no extra atomic loads/stores on packet
//! admission): invoked ONLY on a cold `tcp_seq_range_check` refusal, a cold
//! `note_tcp_seq_cache_hit` refusal, or a cold `tcp_closing_seq_verdict` invalid
//! FIN. Because sibling proof is strictly scoped by `(forward_key, session_id,
//! is_reverse)`:
//! - Normal split-RSS (Worker A forward, Worker B reverse) NEVER allows reverse
//!   packets on Worker B to authorize an out-of-window forward segment or blind
//!   FIN on Worker A;
//! - Bidirectional return authorizes forward and reverse independently without
//!   one direction consuming the other's resync watermark;
//! - Unrelated blind large-jump and half-space probes on a single-worker flow
//!   remain 100% fail-closed.

use super::*;

/// Cooldown (2 ms) between repeated shard-mutex resync probes for a flow that
/// already resynced once (`current_sibling_pkts > 0`) when the shard's
/// directional generation has not changed. Zero-packet negative probes skip the
/// shard mutex unconditionally via `resync_neg_gen_by_handle` until
/// `shard_dir_gen` advances.
const TCP_SEQ_RESYNC_NEG_COOLDOWN_NS: u64 = 2_000_000;

impl SessionTable {
    /// Observable test counter of cold-path stale TCP tracker resyncs (#20075).
    #[cfg(test)]
    #[inline]
    pub fn tcp_seq_stale_resyncs(&self) -> u64 {
        self.tcp_seq_stale_resyncs
    }

    #[inline]
    fn directional_resync_watermark(
        &self,
        forward_key: &SessionKey,
        is_reverse: bool,
        session_id: u64,
    ) -> u64 {
        self.last_resync_sibling_packets
            .get(&(forward_key.clone(), is_reverse))
            .filter(|(stored_sid, _)| *stored_sid == session_id)
            .map(|(_, pkts)| *pkts)
            .unwrap_or(0)
    }

    /// Cold-path read-only predicate: true iff another worker table on this
    /// node has served packets in `entry`'s OWN direction (`!is_reverse =>
    /// fwd_packets`, `is_reverse => rev_packets`) for this exact
    /// `(forward_key, session_id)` incarnation since this worker's last resync.
    pub(super) fn entry_tcp_seq_stale_from_sibling(
        &self,
        canonical_key: &SessionKey,
        entry: &SessionEntry,
    ) -> bool {
        if entry.session_id == 0 {
            return false;
        }
        let Some(registry) = self.shared_counters.as_ref() else {
            return false;
        };
        let is_reverse = entry.metadata.is_reverse;
        let forward_key = if is_reverse {
            reverse_session_key(canonical_key, entry.decision.nat)
        } else {
            canonical_key.clone()
        };
        let current_sibling_pkts = registry.sibling_packet_total_excluding(
            &forward_key,
            entry.session_id,
            self.counter_table_id,
            is_reverse,
        );
        if current_sibling_pkts == 0 {
            return false;
        }
        let prev = self.directional_resync_watermark(&forward_key, is_reverse, entry.session_id);
        current_sibling_pkts > prev
    }

    /// Cold-path resync gate: when `entry` rejected a TCP segment due to an
    /// out-of-range sequence number, verify cross-worker service occurred in
    /// THAT SAME direction for this exact incarnation, consume the directional
    /// authorization watermark (re-arming fail-closed jump protection
    /// immediately), reset `entry`'s stale tracker state, and — if the local
    /// companion ALSO has independent directional sibling advance — re-anchor
    /// the companion as well so stale `peer_bounds` cannot lock out the
    /// returning flow.
    pub(super) fn try_resync_stale_tcp_seq_for_handle(
        &mut self,
        handle: usize,
        now_ns: u64,
    ) -> bool {
        let Some(registry) = self.shared_counters.as_ref() else {
            return false;
        };
        if !registry.has_any() {
            return false;
        }
        let Some(record) = self.entries.get(handle) else {
            return false;
        };
        let entry = &record.entry;
        if !entry.tcp_seq_seen
            || !entry.established
            || entry.handshake_pending
            || entry.session_id == 0
        {
            return false;
        }
        let session_id = entry.session_id;
        let is_reverse = entry.metadata.is_reverse;
        // Sample the lock-free per-shard directional generation BEFORE probing
        // the shard mutex (`Acquire` pairs with sibling `Release` bumps on
        // first packet / retirement). Check the handle-indexed sidecar FIRST:
        // zero `SessionKey` clone, zero `reverse_session_key`, zero HashMap
        // lookup, zero shard `Mutex::lock()` on steady-state split-RSS flows.
        let cur_gen = registry.dir_generation(session_id, is_reverse);
        if self.resync_neg_gen_by_handle.get(handle) == Some(&(session_id, cur_gen)) {
            return false;
        }
        let record_key = record.key.clone();
        let nat = entry.decision.nat;
        let forward_key = if is_reverse {
            reverse_session_key(&record_key, nat)
        } else {
            record_key.clone()
        };
        let dir_key = (forward_key.clone(), is_reverse);
        if let Some(&(stored_sid, stored_gen, failed_at_ns, zero_pkts)) =
            self.last_resync_negative_probe.get(&dir_key)
            && stored_sid == session_id
            && stored_gen == cur_gen
        {
            if zero_pkts {
                self.set_resync_neg_gen(handle, session_id, cur_gen);
                return false;
            }
            if now_ns != 0
                && failed_at_ns != 0
                && now_ns.saturating_sub(failed_at_ns) < TCP_SEQ_RESYNC_NEG_COOLDOWN_NS
            {
                return false;
            }
        }
        let current_sibling_pkts = registry.sibling_packet_total_excluding(
            &forward_key,
            session_id,
            self.counter_table_id,
            is_reverse,
        );
        let prev = self.directional_resync_watermark(&forward_key, is_reverse, session_id);
        if current_sibling_pkts <= prev {
            if current_sibling_pkts == 0 {
                self.set_resync_neg_gen(handle, session_id, cur_gen);
            }
            let effective_failed_at_ns = if now_ns != 0 {
                now_ns
            } else {
                self.last_resync_negative_probe
                    .get(&dir_key)
                    .filter(|(stored_sid, _, _, _)| *stored_sid == session_id)
                    .map(|(_, _, prev_ts, _)| *prev_ts)
                    .unwrap_or(0)
            };
            self.last_resync_negative_probe.insert(
                dir_key,
                (
                    session_id,
                    cur_gen,
                    effective_failed_at_ns,
                    current_sibling_pkts == 0,
                ),
            );
            return false;
        }
        // Check whether the opposite direction ALSO saw independent sibling
        // service while the flow was away (bidirectional bounce) BEFORE
        // releasing the registry borrow.
        let companion_key = reverse_session_key(&record_key, nat);
        let companion_resync_wm = if companion_key != record_key
            && self.entry_by_key_quiet(&companion_key).is_some_and(|c| {
                c.tcp_seq_seen
                    && c.established
                    && !c.handshake_pending
                    && c.session_id == session_id
                    && c.metadata.is_reverse != is_reverse
            }) {
            let comp_pkts = registry.sibling_packet_total_excluding(
                &forward_key,
                session_id,
                self.counter_table_id,
                !is_reverse,
            );
            let comp_prev =
                self.directional_resync_watermark(&forward_key, !is_reverse, session_id);
            (comp_pkts > comp_prev).then_some(comp_pkts)
        } else {
            None
        };

        self.clear_resync_neg_gen(handle);
        self.last_resync_negative_probe.remove(&dir_key);
        self.last_resync_sibling_packets
            .insert(dir_key, (session_id, current_sibling_pkts));
        if let Some(record) = self.entries.get_mut(handle) {
            record.entry.reset_tcp_seq_for_resync();
        }
        if let Some(comp_wm) = companion_resync_wm {
            let comp_handle = self.handle_for_key(&companion_key).map(|h| h as usize);
            let mut reset_comp = false;
            if let Some(companion) = self.entry_by_key_mut_quiet(&companion_key)
                && companion.session_id == session_id
            {
                companion.reset_tcp_seq_for_resync();
                reset_comp = true;
            }
            if reset_comp {
                if let Some(ch) = comp_handle {
                    self.clear_resync_neg_gen(ch);
                }
                let comp_dir_key = (forward_key, !is_reverse);
                self.last_resync_negative_probe.remove(&comp_dir_key);
                self.last_resync_sibling_packets
                    .insert(comp_dir_key, (session_id, comp_wm));
            }
        }
        #[cfg(test)]
        {
            self.tcp_seq_stale_resyncs = self.tcp_seq_stale_resyncs.saturating_add(1);
        }
        true
    }
}
