// Forward/reverse tuple match logic (#2005 pure code-motion split of
// session/mod.rs). The read-path conntrack lookups that resolve a wire
// or translated tuple back to an installed session live here: the
// primary/alias `lookup` family, the NAT/wire reverse-match finders, the
// single-entry/owner-RG/iteration read accessors, and `take_synced_local`
// (the HA local-take, which is a lookup that consumes on hit). Bodies are
// byte-for-byte identical to the prior in-`mod.rs` form; this file only
// changes the module boundary. All methods retain their original `pub`
// visibility (they hang off the `pub(crate)` SessionTable type and are
// callable crate-wide). No visibility was widened here: the private
// helpers these methods call (`entry_by_key`, `remove_entry`,
// `session_timeout_ns`, the wire-key transforms) live in ancestor
// modules and are visible to this descendant.

use super::*;
use crate::tcp_flags::{has_ack, has_syn};

/// #15753: result of sequence validation for a closing segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeqVerdict {
    Valid,
    Invalid,
    Unknown,
}

/// #16129: which hit mutations a session lookup defers until the caller has
/// decided the packet's authority (#9519). Replaces the `(defer_close,
/// defer_all)` bool pair. Two live modes remain: ordinary inline mutation
/// and the fully read-only authority probe. The former close-only mode
/// (#10636) lost its last production caller in #13938, which replaced it
/// with the `Defer::All` probe plus a `Defer::None` Owner replay
/// (`apply_deferred_owner_hit`); it was removed in #17092.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Defer {
    /// Apply every hit mutation inline (ordinary packet lookup).
    None,
    /// Defer every hit mutation (#13938); the caller replays a
    /// `Defer::None` lookup after an Owner verdict.
    All,
}

impl Defer {
    #[inline]
    pub(crate) fn all(self) -> bool {
        matches!(self, Self::All)
    }
}

/// #16129: query for one session lookup. Borrows the key (`&SessionKey`, no
/// clone) so the packet path pays no copy; `defer` selects the mutation
/// mode. Thin wrappers below remain the permanent public constructors —
/// they build this struct and delegate to `lookup_with_origin_query`, so
/// existing callers and the query path cannot diverge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionQuery<'a> {
    pub(crate) key: &'a SessionKey,
    pub(crate) now_ns: u64,
    pub(crate) tcp_flags: u8,
    pub(crate) defer: Defer,
    pub(crate) payload_len: u32,
    /// #16042: TCP ack number of the segment driving this lookup, when the
    /// caller parsed a frame. `None` (the constructors below) means the
    /// caller has no parsed ack; session-table unit callers that drive a
    /// handshake gate set it explicitly. A segment whose ack is known but
    /// does not equal the companion SYN ack end must not promote/complete.
    pub(crate) ack: Option<u32>,
}

impl<'a> SessionQuery<'a> {
    /// Ordinary lookup — the `lookup_with_origin_with_payload` mode.
    pub(crate) fn new(key: &'a SessionKey, now_ns: u64, tcp_flags: u8, payload_len: u32) -> Self {
        Self {
            key,
            now_ns,
            tcp_flags,
            defer: Defer::None,
            payload_len,
            ack: None,
        }
    }

    /// #16042: ordinary lookup carrying the parsed segment ack so the
    /// SYN-ACK / completing-ACK gates can validate it.
    pub(crate) fn with_ack(key: &'a SessionKey, now_ns: u64, tcp_flags: u8, payload_len: u32, ack: Option<u32>) -> Self {
        Self { ack, ..Self::new(key, now_ns, tcp_flags, payload_len) }
    }


    /// #16042: authority-deferring lookup carrying the parsed segment ack.
    /// The probe itself mutates nothing (`Defer::All`); the ack rides along
    /// so the Owner replay can validate the completing segment.
    pub(crate) fn deferring_authority_with_ack(
        key: &'a SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
        ack: Option<u32>,
    ) -> Self {
        Self { ack, ..Self::deferring_authority(key, now_ns, tcp_flags, payload_len) }
    }

    /// Authority-deferring lookup — the
    /// `lookup_with_origin_deferring_authority_with_payload` mode.
    pub(crate) fn deferring_authority(
        key: &'a SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
    ) -> Self {
        Self {
            key,
            now_ns,
            tcp_flags,
            defer: Defer::All,
            payload_len,
            ack: None,
        }
    }
}

impl SessionTable {
    /// #17080: the ONE snapshot constructor for a matched record.
    /// `aux` is the matched entry's snapshot (session_id,
    /// source_nat_static, leak_incarnation) per entry.rs's contract —
    /// every finder/lookup MUST build its result here so a field added
    /// to `SessionLookupAux` cannot be silently zeroed by one producer
    /// (the #13771 residual: six local finders used a zeroed aux, so a
    /// reverse companion installed from a local forward row lost its
    /// SNAT provenance).
    fn lookup_snapshot_from(&self, record: &SessionRecord) -> SessionLookup {
        SessionLookup {
            decision: record.entry.decision,
            metadata: record.entry.metadata.clone_without_policy_counter(),
            forwarding_generation: record.entry.forwarding_generation,
            aux: SessionLookupAux {
                session_id: record.entry.session_id,
                source_nat_static: record.entry.source_nat_static,
                leak_incarnation: self
                    .leak_incarnations
                    .get(&record.key)
                    .copied()
                    .unwrap_or(0),
            },
        }
    }

    /// #17080: forward-match twin of `lookup_snapshot_from`. Takes the
    /// full (policy-counter-carrying) metadata clone the finders have
    /// always returned; only the aux snapshot is unified.
    fn forward_match_from(&self, record: &SessionRecord) -> ForwardSessionMatch {
        ForwardSessionMatch {
            key: record.key.clone(),
            decision: record.entry.decision,
            metadata: record.entry.metadata.clone(),
            forwarding_generation: record.entry.forwarding_generation,
            aux: self.lookup_snapshot_from(record).aux,
            synced_synthesis: false,
        }
    }

    /// Note seq/window for the entry matching `key` (this packet's direction).
    pub fn note_tcp_seq(&mut self, key: &SessionKey, seq: u32, ack: u32, window: u16, payload_len: u32, tcp_flags: u8, max_window: u32) {
        self.note_tcp_seq_scaled(key, seq, ack, window, None, payload_len, tcp_flags, max_window);
    }
    /// #15947 (H29-02) / #19325: note with the WSOPT scale parsed from a SYN.
    ///
    /// Security invariants (#19325):
    /// 1. On an already-Established session (`established && !handshake_pending`),
    ///    a SYN-bearing segment NEVER re-anchors `tcp_rcv_nxt`, `tcp_rcv_wnd`,
    ///    `tcp_window_scale`, `tcp_ws_negotiated`, `tcp_ack_high`,
    ///    `tcp_peer_ack_*`, or `companion.tcp_peer_rcv_nxt`.
    /// 2. During pure `Opening` (`!established && !handshake_pending`), non-SYN
    ///    segments on either half and bare `SYN` (zero ACK entropy) on `reverse`
    ///    are refused so an off-path sender cannot anchor `tcp_rcv_nxt` or wedge
    ///    the real server's `SYN|ACK`; mid-stream pickups install as
    ///    `established = true` and are unaffected.
    /// 3. During any incomplete handshake (`!established || handshake_pending`),
    ///    bad-ack `SYN|ACK`, forward `SYN|ACK` on SYN-first pairs, any `SYN` on
    ///    `syn_ack_first && is_reverse`, different-ISN duplicate `SYN`/`SYN|ACK`,
    ///    and bad-ack completing-direction `ACK` are refused before mutating
    ///    entry or companion state.
    /// 4. Once `tcp_seq_seen` is initialized, out-of-window `seq`/`end` segments
    ///    exceeding `seq_max_jump` (clamped to <= 64 MiB) are refused atomically;
    ///    `ack` validation is decoupled from `tcp_rcv_nxt` so `!tcp_ws_negotiated`
    ///    `#18520` split-RSS / HA-failover flows never freeze `tcp_rcv_nxt` across
    ///    >128 KiB uploads or reordered old ACKs, while `seed_tcp_window_scale`,
    ///    companion `tcp_peer_rcv_nxt`, and `queue_synack_promotion_relay` run
    ///    only for accepted updates.
    pub fn note_tcp_seq_scaled(&mut self, key: &SessionKey, seq: u32, ack: u32, window: u16, window_scale: Option<u8>, payload_len: u32, tcp_flags: u8, max_window: u32) {
        let is_syn = crate::tcp_flags::has_syn(tcp_flags);
        let has_ack_flag = crate::tcp_flags::has_ack(tcp_flags);
        let Some((
            canonical_key,
            nat,
            is_reverse,
            established,
            handshake_pending,
            syn_ack_first,
            entry_syn_seen,
            entry_ack_range,
        )) = self.record_by_key_quiet(key).map(|r| {
            (
                r.key.clone(),
                r.entry.decision.nat,
                r.entry.metadata.is_reverse,
                r.entry.established,
                r.entry.handshake_pending,
                r.entry.syn_ack_first,
                r.entry.tcp_syn_seen(),
                r.entry.tcp_peer_ack_range(),
            )
        }) else {
            return;
        };

        // #19325: an already-Established TCP session must never let a forged
        // (or late retransmitted) SYN / SYN|ACK re-anchor sequence or window
        // state. Legitimate closing-session bare-SYN reuse (#10886) takes the
        // new-flow miss path, never this session-hit note.
        if is_syn && established && !handshake_pending {
            return;
        }

        // #19325 fold (Seats 1/2/3): during pure `Opening` (`!established &&
        // !handshake_pending`), refuse non-SYN segments on both halves (no
        // server SYN|ACK has been validated yet; mid-stream pickups install as
        // `established = true`) and refuse bare `SYN` (`!has_ack_flag`, zero
        // ACK entropy) on `reverse` so an off-path sender cannot anchor
        // `reverse` or lock out the real server's ACK-validated `SYN|ACK`.
        if !established && !handshake_pending {
            if !is_syn || (is_reverse && !has_ack_flag) {
                return;
            }
        }

        let companion_key = reverse_session_key(&canonical_key, nat);
        let companion_info = if companion_key != canonical_key {
            self.entry_by_key_quiet(&companion_key).map(|c| {
                (
                    c.tcp_seq_seen,
                    c.tcp_rcv_nxt,
                    c.tcp_rcv_wnd,
                    c.tcp_ws_max(),
                    c.tcp_syn_seen(),
                    c.tcp_peer_ack_range(),
                )
            })
        } else {
            None
        };

        // #19325: during an incomplete handshake (`!established || handshake_pending`),
        // validate handshake ACK/ISN evidence BEFORE mutating any sequence,
        // window, WSOPT, or companion state.
        if !established || handshake_pending {
            if is_syn {
                if syn_ack_first {
                    // #19325 fold (Seats 1/2/3): on a `syn_ack_first` pickup,
                    // `reverse` is the client completing side (expects non-SYN
                    // ACK, never SYN or SYN|ACK) and `forward` is the server
                    // SYN|ACK side (retransmits carry ACK and the same ISN).
                    if is_reverse || !has_ack_flag {
                        return;
                    }
                } else if is_reverse {
                    // On a SYN-first pair, `reverse` accepts only an
                    // ACK-validated `SYN|ACK` (never a bare `SYN` with zero
                    // ACK entropy).
                    if !has_ack_flag {
                        return;
                    }
                    let expected_ack = companion_info.and_then(|(_, _, _, _, _, r)| r);
                    if !Self::handshake_ack_valid(expected_ack, Some(ack)) {
                        return;
                    }
                } else if has_ack_flag {
                    // On a SYN-first pair, `forward` sends a bare `SYN` (or
                    // retransmit); a forward `SYN|ACK` is only valid in
                    // simultaneous open once `reverse` has recorded an
                    // ACK-validated SYN range.
                    let Some((_, _, _, _, c_syn_seen, c_range)) = companion_info else {
                        return;
                    };
                    if !c_syn_seen || !Self::handshake_ack_valid(c_range, Some(ack)) {
                        return;
                    }
                }
                // Refuse a different-ISN SYN on a direction that already
                // recorded its own SYN (or forward's install-time seed). A
                // reverse entry's first real SYN-ACK (`!entry_syn_seen &&
                // is_reverse`) legitimately replaces the client's install-time
                // seed (#19228).
                if let Some(existing_range) = entry_ack_range
                    && (entry_syn_seen || !is_reverse)
                    && seq.wrapping_add(1) != existing_range.start
                {
                    return;
                }
            } else if handshake_pending && !crate::tcp_flags::is_closing(tcp_flags) {
                let is_completing_dir = if syn_ack_first { is_reverse } else { !is_reverse };
                if is_completing_dir {
                    if !has_ack_flag {
                        return;
                    }
                    if let Some((c_seq_seen, c_rcv_nxt, _, _, _, Some(range))) = companion_info {
                        let upper_dist = if c_seq_seen {
                            let send_dist = c_rcv_nxt.wrapping_sub(range.start);
                            if send_dist < 0x8000_0000 {
                                send_dist.max(u32::from(range.span))
                            } else {
                                u32::from(range.span)
                            }
                        } else {
                            u32::from(range.span)
                        };
                        if ack.wrapping_sub(range.start) > upper_dist {
                            return;
                        }
                    }
                }
            }
        }

        let peer_bounds = match companion_info {
            Some((c_seq_seen, c_rcv_nxt, c_rcv_wnd, c_ws_max, _, _)) => TcpSeqPeerBounds {
                peer_wnd: if c_seq_seen { c_rcv_wnd } else { 0 },
                peer_ws_max: c_ws_max,
                companion_sent: c_seq_seen.then_some(c_rcv_nxt),
            },
            None => TcpSeqPeerBounds::default(),
        };

        // #19228: note the entry BEFORE `seed_tcp_window_scale` so the entry's
        // pre-note `tcp_syn_seen()` distinguishes a reverse entry's first real
        // SYN-ACK from a retransmit (avoiding inheriting the client's
        // install-time SYN span when `SERVER_ISN == CLIENT_ISN` on a WSOPT
        // SYN-ACK). RFC 7323 §2.3 forces `shift = 0` on SYN segments, so
        // establishing bilateral `tcp_ws_negotiated` immediately after does
        // not affect SYN window accounting.
        let (mut seq_applied, mut ack_mirror) =
            if let Some(entry) = self.entry_by_key_mut(&canonical_key) {
                entry.note_tcp_seq_scaled(
                    seq,
                    ack,
                    window,
                    window_scale,
                    payload_len,
                    tcp_flags,
                    max_window,
                    peer_bounds,
                )
            } else {
                return;
            };
        // #20075: cold-path stale-tracker recovery when a worker regains a TCP
        // flow after another worker served > `seq_max_jump` bytes in this same
        // direction. Re-read companion `peer_bounds` after resync so a
        // concurrently re-anchored companion never leaves stale `companion_sent`.
        if !seq_applied
            && !is_syn
            && let Some(h) = self.handle_for_key(&canonical_key)
            && self.try_resync_stale_tcp_seq_for_handle(h as usize, 0)
        {
            let refreshed_peer_bounds = if companion_key != canonical_key {
                self.entry_by_key_quiet(&companion_key)
                    .map(|c| TcpSeqPeerBounds {
                        peer_wnd: if c.tcp_seq_seen { c.tcp_rcv_wnd } else { 0 },
                        peer_ws_max: c.tcp_ws_max(),
                        companion_sent: c.tcp_seq_seen.then_some(c.tcp_rcv_nxt),
                    })
                    .unwrap_or_default()
            } else {
                TcpSeqPeerBounds::default()
            };
            if let Some(entry) = self.entry_by_key_mut(&canonical_key) {
                (seq_applied, ack_mirror) = entry.note_tcp_seq_scaled(
                    seq,
                    ack,
                    window,
                    window_scale,
                    payload_len,
                    tcp_flags,
                    max_window,
                    refreshed_peer_bounds,
                );
            }
        }
        if !seq_applied {
            return;
        }
        // Bilateral negotiation: when a SYN carrying WSOPT is noted and
        // the companion entry already offered WSOPT on its SYN, both
        // directions become negotiated before either later window scales.
        if is_syn && window_scale.is_some() {
            self.seed_tcp_window_scale(&canonical_key, window_scale);
        }
        // #16040 fold + #19211 fold + #19325 fold: mirror this packet's
        // accepted ACK directly onto `companion.tcp_peer_rcv_nxt` using the
        // `(tcp_ack_high_seen, tcp_ack_high)` returned by `entry` (no extra
        // canonical-key re-lookup), never advancing past what `companion` sent.
        if let Some((ack_high_seen, ack_high)) = ack_mirror
            && companion_info.is_some()
            && let Some(companion) = self.entry_by_key_mut_quiet(&companion_key)
        {
            let target_ack = if ack_high_seen { ack_high } else { ack };
            let within_sent =
                !companion.tcp_seq_seen || !tcp_seq_after(target_ack, companion.tcp_rcv_nxt);
            if within_sent {
                if ack_high_seen {
                    companion.tcp_peer_rcv_nxt = target_ack;
                    companion.set_tcp_peer_rcv_nxt_seen(true);
                } else if !companion.tcp_peer_rcv_nxt_seen()
                    || tcp_seq_after(target_ack, companion.tcp_peer_rcv_nxt)
                {
                    companion.tcp_peer_rcv_nxt = target_ack;
                    companion.set_tcp_peer_rcv_nxt_seen(true);
                }
            }
        }
        // #18520: an admitted SYN-ACK that promoted a replica pair (the SYN
        // was installed on another worker) is relayed to the siblings with
        // its ack and seq, so the authoritative table can validate and
        // promote too. This note runs only for Owner-admitted segments that
        // passed the input filter, after the Owner replay promoted the pair.
        // Non-SYN-ACK segments return on the first flag test.
        self.queue_synack_promotion_relay(&canonical_key, seq, ack, payload_len, tcp_flags);
    }
    /// Seed only the RFC 7323 scale from an admitted initial SYN.
    ///
    /// The ordinary miss path installs a fresh entry before it has a
    /// session-hit lookup on which `note_tcp_seq_scaled` can run. Calling
    /// this immediately after that install makes the first SYN's WSOPT —
    /// not merely a later hit packet — establish the entry's scale, while
    /// leaving sequence/window state untouched until real segments arrive.
    /// It also records bilateral negotiation when the companion already
    /// offered WSOPT, so the shift is never applied unilaterally.
    pub fn seed_tcp_window_scale(&mut self, key: &SessionKey, window_scale: Option<u8>) {
        let Some(scale) = window_scale else { return };
        let nat = self.entry_by_key_quiet(key).map(|entry| entry.decision.nat);
        if let Some(entry) = self.entry_by_key_mut(key) {
            if entry.tcp_window_scale.is_none() {
                entry.tcp_window_scale = Some(scale.min(14));
            }
            entry.set_tcp_syn_seen(true);
        }
        if let Some(nat) = nat {
            let companion_key = reverse_session_key(key, nat);
            let companion_offered = self
                .entry_by_key_quiet(&companion_key)
                .is_some_and(|entry| entry.tcp_syn_seen() && entry.tcp_window_scale.is_some());
            if companion_offered {
                if let Some(entry) = self.entry_by_key_mut(key) {
                    entry.tcp_ws_negotiated = true;
                }
                if let Some(entry) = self.entry_by_key_mut_quiet(&companion_key) {
                    entry.tcp_ws_negotiated = true;
                }
            }
        }
    }
    /// #16042 / #19228: seed the trigger packet's SYN ACK interval
    /// `[seq + 1, seq + 1 + payload_len]` onto BOTH halves at install. The
    /// poll install path installs before any hit can `note_tcp_seq`, so
    /// without this seed the first handshake segment (the SYN-ACK reply, or
    /// the completing ACK of a SYN-ACK-first pickup) would have no expected
    /// ack interval to validate against. Under RFC 7413 §4.2, a SYN carrying
    /// payload may be acknowledged at either `seq + 1` (TFO fallback: server
    /// dropped SYN data) or up through `seq + 1 + payload_len` (TFO accepted);
    /// a bare SYN (`payload_len == 0`) collapses the interval to exact
    /// `seq + 1`. For a SYN-ACK install that interval is what the peer must
    /// ack. For a client SYN both copies start at the client's interval: the
    /// forward copy is what a reverse SYN-ACK's ack is validated against, and
    /// the reverse copy is overwritten by the real SYN-ACK range when that
    /// segment is noted. No-op for non-SYN packets.
    /// NAT: the companion is resolved through `reverse_session_key`, so
    /// translated (SNAT/DNAT/NAT64) pairs seed the alias companion too.
    pub fn seed_tcp_isn(&mut self, key: &SessionKey, seq: u32, payload_len: u32, tcp_flags: u8) {
        if !crate::tcp_flags::has_syn(tcp_flags) {
            return;
        }
        let range = HandshakeAckRange::from_syn(seq, payload_len);
        let Some(record) = self.revalidation_record(key) else { return };
        let nat = record.entry.decision.nat;
        let canonical = record.key.clone();
        if let Some(entry) = self.entry_by_key_mut(&canonical) {
            entry.set_tcp_peer_ack_range(Some(range));
        }
        let companion_key = reverse_session_key(&canonical, nat);
        if companion_key != canonical
            && let Some(entry) = self.entry_by_key_mut_quiet(&companion_key)
        {
            entry.set_tcp_peer_ack_range(Some(range));
        }
    }
    /// #16042 / #19228: the inclusive ACK interval a handshake segment
    /// arriving on `key` must fall within: the companion direction's SYN ACK
    /// range `[ISN + 1, ISN + 1 + payload]`.
    /// Callers resolve this ONLY for handshake-INCOMPLETE pairs
    /// (`!established || handshake_pending`: OPENING needs it for the
    /// SYN-ACK promotion, pending needs it for completion) — established
    /// flows return `None` here WITHOUT the companion probe, so the
    /// steady-state hot path pays no companion resolution. `None` also
    /// when the matched entry or its companion is unknown, or the
    /// companion range was never observed/seeded — mid-stream pickups
    /// and HA imports — in which case the gate fails open (flags-only)
    /// and the pair stays bounded by the opening window.
    pub(crate) fn handshake_expected_ack_range(&self, key: &SessionKey) -> Option<HandshakeAckRange> {
        #[cfg(test)]
        self.probe_cost_probes
            .expected_ack
            .fetch_add(1, AtomicOrdering::Relaxed);
        let record = self.revalidation_record(key)?;
        if record.entry.established && !record.entry.handshake_pending {
            return None;
        }
        let companion_key = reverse_session_key(&record.key, record.entry.decision.nat);
        if companion_key == record.key {
            return None;
        }
        // Non-counting resolver: a companion probe must never perturb
        // the #7919 lookup-miss counters on an ordinary hit.
        self.revalidation_record(&companion_key)
            .and_then(|companion| companion.entry.tcp_peer_ack_range())
    }
    /// #16042: upper edge (`ISN + 1 + payload`) of `handshake_expected_ack_range`.
    /// For a bare SYN (`payload == 0`), this is the exact expected ACK (`ISN + 1`).
    #[cfg(test)]
    pub(crate) fn handshake_expected_ack(&self, key: &SessionKey) -> Option<u32> {
        self.handshake_expected_ack_range(key)
            .map(HandshakeAckRange::end)
    }
    /// #16042 / #19228: a SYN-ACK or completing-ACK segment promotes/completes
    /// only when its parsed ack falls inside the known SYN ACK interval
    /// `[ISN + 1, ISN + 1 + payload]`. For a bare SYN (`span == 0`) this
    /// reduces to exact equality `ack == ISN + 1`. Unknown expectation or
    /// unparsed ack fails open (see above).
    #[inline]
    pub(crate) fn handshake_ack_valid(
        expected: Option<HandshakeAckRange>,
        ack: Option<u32>,
    ) -> bool {
        match (expected, ack) {
            (Some(expected), Some(ack)) => expected.contains(ack),
            _ => true,
        }
    }
    /// Validate RST/FIN seq against the RECEIVER's advertised window.
    ///
    /// #15947 (H29-02): the pre-fix verdict discarded the companion key
    /// (`let _ = companion_key;`) and checked the sender's seq against
    /// the SENDER entry's own advertised window — direction-confused.
    /// The receiver for a packet on `key` is the companion entry: its
    /// `tcp_rcv_wnd` is the window the receiver advertised (for traffic
    /// toward the sender), and the sender entry's `tcp_rcv_nxt` is the
    /// next seq the receiver expects.
    ///
    /// #16040 (S2-03 leg2): an RST segment requires exact seq against
    /// the endpoint's receive-next (RFC 9293 §3.5.3 / RFC 5961 §3.2: a
    /// non-matching RST is answered with a challenge ACK, never a
    /// close). The pre-fix in-window arm let any of ~window blind
    /// guesses stamp teardown. Fold: the exact target is the tracked
    /// endpoint rcv_nxt (`tcp_peer_rcv_nxt`, from the companion
    /// direction's ACK field), NOT this entry's observed send-end
    /// (`tcp_rcv_nxt`, which counts downstream-lost bytes). FIN
    /// deliberately keeps in-window validity against the send-end:
    /// a FIN consumes one sequence number at the stream position
    /// the sender transmitted, so [rcv_nxt - receiver_wnd, rcv_nxt]
    /// validity is retained for FIN. RST|FIN is driven by the RST
    /// bit (exact required). Unknown when no sequence state is
    /// tracked, and for RST also until an endpoint ACK is observed.
    pub fn tcp_closing_seq_verdict(&self, key: &SessionKey, seq: u32, tcp_flags: u8) -> SeqVerdict {
        let Some(record) = self.record_by_key(key) else {
            return SeqVerdict::Unknown;
        };
        let entry = &record.entry;
        if !entry.tcp_seq_seen {
            return SeqVerdict::Unknown;
        }
        let nat = entry.decision.nat;
        let companion_key = reverse_session_key(&record.key, nat);
        if crate::tcp_flags::has_rst(tcp_flags) {
            // #16040 fold (Opus) + #19211 fold (Seat 1 MAJOR #1 + #2): compare
            // against the endpoint's tracked receive-next, not the observed
            // send-end (`tcp_rcv_nxt`). Forward flow-cache hits record their
            // high-water ACK locally on `companion.tcp_ack_high` so the hot
            // path pays zero companion lookup (#18533), leaving
            // `entry.tcp_peer_rcv_nxt` frozen until a slow-path packet arrives.
            // Treat `companion.tcp_ack_high` as strictly authoritative whenever
            // present (avoiding 2 GiB wraparound inversion against a frozen
            // `entry.tcp_peer_rcv_nxt`), while ignoring any ACK that exceeds
            // what this direction actually sent (`entry.tcp_rcv_nxt`).
            let (peer_rcv_nxt_seen, peer_rcv_nxt) = if companion_key != record.key
                && let Some(companion) = self.entry_by_key_quiet(&companion_key)
                && companion.tcp_ack_high_seen
            {
                if !entry.tcp_seq_seen || !tcp_seq_after(companion.tcp_ack_high, entry.tcp_rcv_nxt)
                {
                    (true, companion.tcp_ack_high)
                } else if entry.tcp_peer_rcv_nxt_seen()
                    && !tcp_seq_after(entry.tcp_peer_rcv_nxt, entry.tcp_rcv_nxt)
                {
                    (true, entry.tcp_peer_rcv_nxt)
                } else {
                    (false, 0)
                }
            } else if entry.tcp_peer_rcv_nxt_seen()
                && (!entry.tcp_seq_seen
                    || !tcp_seq_after(entry.tcp_peer_rcv_nxt, entry.tcp_rcv_nxt))
            {
                (true, entry.tcp_peer_rcv_nxt)
            } else {
                (false, 0)
            };
            if !peer_rcv_nxt_seen {
                return SeqVerdict::Unknown;
            }
            return if seq == peer_rcv_nxt {
                SeqVerdict::Valid
            } else {
                SeqVerdict::Invalid
            };
        }
        // The companion entry advertises the receive window governing
        // this direction. When no companion is tracked (half-open or
        // already reaped), fall back to the sender entry's own window —
        // the pre-fix behaviour — rather than failing open.
        let receiver_wnd = self
            .entry_by_key_quiet(&companion_key)
            .filter(|companion| companion.tcp_seq_seen)
            .map(|companion| companion.tcp_rcv_wnd)
            .unwrap_or(entry.tcp_rcv_wnd);
        let wnd = receiver_wnd.max(1);
        let behind = entry.tcp_rcv_nxt.wrapping_sub(seq);
        if behind < wnd || seq == entry.tcp_rcv_nxt {
            SeqVerdict::Valid
        } else if self.entry_tcp_seq_stale_from_sibling(&record.key, entry) {
            // #20075: another worker served this direction of the incarnation
            // since this worker's last resync, so `tcp_rcv_nxt` is provably
            // stale; fail open to `Unknown` for this returning FIN (same as
            // fresh HA/SharedPromote) so the real FIN is not silently dropped.
            SeqVerdict::Unknown
        } else {
            SeqVerdict::Invalid
        }
    }

    /// #16037: validate a data (non-closing) segment's seq for PPTP
    /// control teaching against PRE-NOTE sequence state. The segment
    /// occupies [seq, seq+payload_len). It is teachable when it lies
    /// inside the receiver's window: its start is at most
    /// `receiver_wnd` behind `tcp_rcv_nxt` (retransmissions
    /// included), or it starts inside the window ahead of
    /// `tcp_rcv_nxt` and ends by `rcv_nxt + receiver_wnd`.
    /// `tcp_rcv_nxt` on the `key` entry is the receiver's
    /// next-expected seq as advanced by accepted PRIOR segments in
    /// this direction; the window comes from the companion entry —
    /// the same pairing `tcp_closing_seq_verdict` uses.
    ///
    /// `Unknown` when the entry is missing or has no sequence state
    /// yet; callers must learn nothing. That covers the HA-synced
    /// shape (`tcp_seq_seen=false` on import) and a session whose
    /// handshake SYNs were not observed here: the first payload
    /// segment cannot be bound to a tracked stream, so it teaches
    /// nothing either. Once any accepted segment has been noted,
    /// every later segment is fully window-checked against the
    /// pre-note state.
    pub fn tcp_data_seq_verdict(&self, key: &SessionKey, seq: u32, payload_len: u32) -> SeqVerdict {
        let Some(entry) = self.entry_by_key(key) else {
            return SeqVerdict::Unknown;
        };
        if !entry.tcp_seq_seen {
            return SeqVerdict::Unknown;
        }
        let nat = entry.decision.nat;
        let companion_key = reverse_session_key(key, nat);
        let receiver_wnd = self
            .entry_by_key_quiet(&companion_key)
            .filter(|companion| companion.tcp_seq_seen)
            .map(|companion| companion.tcp_rcv_wnd)
            .unwrap_or(entry.tcp_rcv_wnd);
        let wnd = receiver_wnd.max(1);
        // Wrapping TCP-sequence arithmetic: the distance `rcv_nxt`
        // lies ahead of the segment start.
        let ahead = entry.tcp_rcv_nxt.wrapping_sub(seq);
        if ahead <= wnd {
            return SeqVerdict::Valid;
        }
        let behind = seq.wrapping_sub(entry.tcp_rcv_nxt);
        if behind < wnd
            && u64::from(behind) + u64::from(payload_len) <= u64::from(wnd)
        {
            SeqVerdict::Valid
        } else {
            SeqVerdict::Invalid
        }
    }
}

/// #4109: the TCP close / handshake-promotion state a `lookup_with_origin`
/// mutation must mirror onto the matched entry's forward↔reverse companion.
/// Captured inside the `&mut self.entries` borrow (which pins the matched
/// entry) and applied via `propagate_tcp_state_to_companion` after that borrow
/// ends, since touching the companion needs a fresh `&mut self` probe.
pub(in crate::session) struct TcpStatePropagation {
    /// The matched entry's own NAT decision — feeds `reverse_session_key` to
    /// recover the companion's key from the matched canonical key.
    pub(in crate::session) nat: NatDecision,
    /// A FIN/RST advanced the matched entry into the close window (F17): stamp
    /// the same close/reset onto the companion and pull it onto the short
    /// window so both halves reap together.
    pub(in crate::session) close: bool,
    /// The close carried RST (short 2s window), not a graceful FIN.
    pub(in crate::session) reset: bool,
    /// #7342: the matched entry's own direction carried a FIN, so the companion
    /// learns that ITS peer has closed. Distinct from `close`, which is FIN or
    /// RST: only a FIN advances the close handshake toward TIME_WAIT.
    pub(in crate::session) fin: bool,
    /// A reverse SYN-ACK after a SYN-first install, or a reverse ACK after a
    /// SYN-ACK-first install, promotes the matched half and its companion.
    pub(in crate::session) established: bool,
    /// #6752: the companion's `handshake_pending` must clear with this half's,
    /// or the companion probe keeps refusing to extend a flow that IS complete.
    pub(in crate::session) handshake_completed: bool,
}

/// The local records a policy-admitted bare SYN would replace. Keep canonical
/// removal order separate from flow direction because reverse-side hits must
/// preserve the existing teardown ordering.
struct ClosingTcpPairKeys {
    canonical: SessionKey,
    companion: SessionKey,
    forward: SessionKey,
    reverse: SessionKey,
}

/// #9856: outcome of one budgeted export-walk slice.
///
/// `ResumeAt(next)` continues the cycle at slot `next` — including a
/// callback-requested stop AT the failed slot (even slot 0: the enum has no
/// bare-0 ambiguity, so stop-at-0 never reads as completion). `Complete`
/// means the walk wrapped past the high watermark with every callback
/// accepting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportWalkOutcome {
    ResumeAt(usize),
    Complete,
}

/// Result of resolving an untagged reply against the bounded native/IPsec
/// alias set. Ambiguity is distinct from a miss so callers can emit E9.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IpsecReplyAliasLookup {
    NativeMiss,
    Unique(ForwardSessionMatch),
    Ambiguous,
    PMechBlocked(PMechDirectoryProbe),
}

/// #16014: tri-state result of the ordinary reverse-NAT matchers, extending
/// #14374's cross-domain ambiguity to same-domain distinct candidates.
/// `Ambiguous` is terminal: callers MUST NOT fall through to a shared/alias
/// fallback that could mint a reverse session from another scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ForwardNatMatchLookup {
    NoMatch,
    Ambiguous,
    Unique(ForwardSessionMatch),
}

impl SessionTable {
    #[inline]
    pub(super) fn resolve_lookup_handle(&self, key: &SessionKey) -> Option<(u32, bool)> {
        #[cfg(test)]
        self.expiry_key_index_probes
            .fetch_add(1, AtomicOrdering::Relaxed);
        match self.key_to_handle.get(key) {
            Some(handle) => Some((*handle, false)),
            None => self
                .resolve_reverse_translated_handle(key)
                .map(|handle| (handle, true)),
        }
    }

    #[inline]
    pub(super) fn lookup_record_matches_key(
        record: &SessionRecord,
        key: &SessionKey,
        via_alias: bool,
    ) -> bool {
        if !via_alias {
            record.key == *key
        } else {
            record.entry.metadata.is_reverse
                && translated_session_key(&record.key, record.entry.decision.nat) == *key
        }
    }

    #[inline]
    fn probe_record_with_origin(&self, key: &SessionKey) -> Option<&SessionRecord> {
        let (handle, via_alias) = self.resolve_lookup_handle(key)?;
        let record = self.entries.get(handle as usize)?;
        Self::lookup_record_matches_key(record, key, via_alias).then_some(record)
    }

    /// A non-allocating counterpart to the local packet-hit probes, used by
    /// pre-lookup gates that must decide whether a packet would mutate an
    /// existing session. It mirrors the direct/alias then forward-wire order
    /// and the strict idle deadline of `lookup_session_across_scopes`.
    ///
    /// An exact direct/alias entry that is idle-crossed is terminal for this
    /// worker, just as it is in the normal resolver; do not fall through to a
    /// colliding forward-wire candidate.
    pub(crate) fn has_session_hit_at(&self, key: &SessionKey, now_ns: u64) -> bool {
        if let Some(record) = self.probe_record_with_origin(key) {
            return !record.entry.is_idle_crossed(now_ns);
        }

        let Some(bucket) = self.forward_wire_index.get(key) else {
            return false;
        };
        for &handle in bucket.iter() {
            let Some(record) = self.entries.get(handle as usize) else {
                continue;
            };
            let entry = &record.entry;
            if entry.metadata.is_reverse
                || forward_wire_key(&record.key, entry.decision.nat) != *key
                || entry.is_idle_crossed(now_ns)
            {
                continue;
            }
            return true;
        }
        false
    }

    /// #16479: read-only pre-handshake state for the strict-syn-check
    /// hit gate. Returns `(established, handshake_pending, syn_ack_first,
    /// closing)` of the entry `key` resolves to (direct, NAT alias, or a
    /// live forward-wire candidate), or `None` when there is no live
    /// entry at `now_ns` (a miss, not a hit — the MISS gate owns it).
    /// Mirrors `has_session_hit_at`'s resolution order and idle deadline
    /// so the gate judges exactly the entry the hit path will consume.
    /// Never mutates: a dropped pre-handshake segment must not refresh,
    /// promote, or complete the session it was dropped for.
    pub(crate) fn strict_pre_handshake_state(
        &self,
        key: &SessionKey,
        now_ns: u64,
    ) -> Option<(bool, bool, bool, bool)> {
        let live = |entry: &SessionEntry| {
            (!entry.is_idle_crossed(now_ns)).then_some((
                entry.established,
                entry.handshake_pending,
                entry.syn_ack_first,
                entry.closing,
            ))
        };
        if let Some(record) = self.probe_record_with_origin(key) {
            return live(&record.entry);
        }
        let bucket = self.forward_wire_index.get(key)?;
        for &handle in bucket.iter() {
            let Some(record) = self.entries.get(handle as usize) else {
                continue;
            };
            let entry = &record.entry;
            if entry.metadata.is_reverse
                || forward_wire_key(&record.key, entry.decision.nat) != *key
            {
                continue;
            }
            if let Some(state) = live(entry) {
                return Some(state);
            }
        }
        None
    }

    pub fn lookup(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
    ) -> Option<SessionLookup> {
        self.lookup_with_payload(key, now_ns, tcp_flags, 0)
    }

    /// #14935: [`Self::lookup`] with the TCP payload length of this
    /// segment (0 when unknown / non-TCP). A data-bearing segment
    /// re-stamps a CLOSING (single-FIN) entry even from the FIN-owning
    /// direction; bare ACKs keep the #10885 fixed fuse, and TIME_WAIT /
    /// RST entries never slide on payload.
    pub fn lookup_with_payload(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
    ) -> Option<SessionLookup> {
        self.lookup_with_origin_with_payload(key, now_ns, tcp_flags, payload_len)
            .map(|(lookup, _origin)| lookup)
    }

    /// Read-only counterpart to [`Self::lookup_with_origin`] for pre-decision
    /// ownership inspection. Unlike packet lookup, this method deliberately
    /// does not apply the idle gate: the #9048 delete guard must see the same
    /// installed entry that the old lookup saw before deciding whether to
    /// refuse a peer delete. It still performs the same stale-index and alias
    /// validation, and cannot mutate the table by construction.
    pub fn probe_with_origin(&self, key: &SessionKey) -> Option<(SessionLookup, SessionOrigin)> {
        let record = self.probe_record_with_origin(key)?;
        Some((self.lookup_snapshot_from(record), record.entry.origin))
    }

    /// Read-only, expiry-aware probe for quoted traffic that is not itself
    /// admitted as session activity. An idle-crossed local entry is a miss,
    /// while the HA shared-map fallback remains map-owned and is not aged here.
    pub fn probe_with_origin_at(
        &self,
        key: &SessionKey,
        now_ns: u64,
    ) -> Option<(SessionLookup, SessionOrigin)> {
        let record = self.probe_record_with_origin(key)?;
        if record.entry.is_idle_crossed(now_ns) {
            return None;
        }
        Some((self.lookup_snapshot_from(record), record.entry.origin))
    }
    /// Expiry-aware lookup that distinguishes an idle-crossed indexed record
    /// from an absent key without probing `key_to_handle` a second time.
    pub(crate) fn probe_with_origin_expiry(
        &self,
        key: &SessionKey,
        now_ns: u64,
    ) -> SessionExpiryProbe<(SessionLookup, SessionOrigin)> {
        let Some(record) = self.probe_record_with_origin(key) else {
            return SessionExpiryProbe::Absent;
        };
        if record.entry.is_idle_crossed(now_ns) {
            return SessionExpiryProbe::IdleCrossed;
        }
        SessionExpiryProbe::Live((self.lookup_snapshot_from(record), record.entry.origin))
    }
    /// #14628: expiry-aware probe that also returns the entry's CANONICAL
    /// key. `probe_with_origin_at` cannot name it: an alias hit (the
    /// reverse half's translated key) validates against the canonical
    /// record internally but returns only the lookup, so a caller holding
    /// the alias cannot recover the companion key. The embedded-ICMP
    /// outbound classifier needs the canonical reverse key to derive the
    /// forward companion (`reverse_session_key` is its own inverse).
    pub(crate) fn probe_canonical_with_origin_at(
        &self,
        key: &SessionKey,
        now_ns: u64,
    ) -> SessionExpiryProbe<(SessionKey, SessionLookup, SessionOrigin)> {
        let Some(record) = self.probe_record_with_origin(key) else {
            return SessionExpiryProbe::Absent;
        };
        if record.entry.is_idle_crossed(now_ns) {
            return SessionExpiryProbe::IdleCrossed;
        }
        SessionExpiryProbe::Live((
            record.key.clone(),
            self.lookup_snapshot_from(record),
            record.entry.origin,
        ))
    }

    /// Expiry-aware forward-wire match with stale/local-miss distinction from
    /// the same candidate walk.
    pub(crate) fn find_forward_wire_match_expiry(
        &self,
        wire_key: &SessionKey,
        now_ns: u64,
    ) -> SessionExpiryProbe<(ForwardSessionMatch, SessionOrigin)> {
        // #18656 (review): the same candidate selection as
        // `find_forward_wire_match_inner` and the flow-cache probe, so the
        // three cannot drift apart. #14382: a second live validated candidate
        // is ambiguous and fails closed as Absent (the candidates are live,
        // so IdleCrossed would be wrong).
        match self.forward_wire_candidate_expiry(wire_key, Some(now_ns)) {
            SessionExpiryProbe::Live(handle) => match self.entries.get(handle as usize) {
                Some(record) => {
                    SessionExpiryProbe::Live((self.forward_match_from(record), record.entry.origin))
                }
                None => SessionExpiryProbe::Absent,
            },
            SessionExpiryProbe::IdleCrossed => SessionExpiryProbe::IdleCrossed,
            SessionExpiryProbe::Absent => SessionExpiryProbe::Absent,
        }
    }


    /// #16217 (local adoption evidence): does this worker's table hold a
    /// local SERVING row for the canonical key behind `wire_key` that is
    /// fully Established? Serving origins are exactly the local serving
    /// set the evidence collectors use: `WorkerLocalImport` and
    /// `SharedPromote` (plus other locally-authored origins such as
    /// ForwardFlow). NOTE: `WorkerLocalImport::is_peer_synced()` is true
    /// (it participates in peer-synced control gates), so the serving
    /// test must NOT be `!is_peer_synced()` — that would exclude the very
    /// fw1 rows this arm exists for. The peer-synced REPLICAS that must
    /// never qualify are `SyncImport`/`SharedMaterialize` (imports of
    /// the peer's authoritative row). Pending (`handshake_pending`,
    /// incl. syn_ack_first) and closing rows fail closed. The canonical
    /// key is derived two ways, mirroring the resolver's own probes:
    /// (1) forward-wire alias — `find_forward_wire_match_with_origin_at`
    /// validates `forward_wire_key(canonical, nat) == wire_key` and
    /// fails closed on ambiguity; (2) direct probe of `wire_key` itself
    /// (the no-NAT / wire-keyed local row). Read-only and expiry-aware:
    /// an idle-crossed row never adopts. Returns the canonical key so
    /// the caller can re-resolve through the ordinary session-hit path.
    pub(crate) fn local_established_for_wire_at(
        &self,
        wire_key: &SessionKey,
        now_ns: u64,
    ) -> Option<SessionKey> {
        // (1) Forward-wire alias: canonical (pre-NAT) row whose wire
        // form is this packet's tuple. Ambiguity fails closed inside
        // `find_forward_wire_match_with_origin_at`.
        if let Some((matched, origin)) =
            self.find_forward_wire_match_with_origin_at(wire_key, now_ns)
            && !matches!(origin, SessionOrigin::SyncImport | SessionOrigin::SharedMaterialize)
            && !matched.metadata.is_reverse
        {
            if let Some(entry) = self.entry_by_key(&matched.key)
                && !entry.metadata.is_reverse
                && !entry.closing
                && entry.established
                && !entry.handshake_pending
            {
                return Some(matched.key);
            }
        }
        // (2) Direct probe: local row stored under the wire key itself
        // (no-NAT, or a wire-keyed serving row). The alias arm of
        // `probe_record_with_origin` returns reverse records, rejected
        // by the non-reverse checks.
        if let Some(record) = self.probe_record_with_origin(wire_key)
            && !record.entry.is_idle_crossed(now_ns)
            && !matches!(record.entry.origin, SessionOrigin::SyncImport | SessionOrigin::SharedMaterialize)
            && !record.entry.metadata.is_reverse
            && !record.entry.closing
            && record.entry.established
            && !record.entry.handshake_pending
        {
            return Some(record.key.clone());
        }
        None
    }

    pub fn lookup_with_origin(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
    ) -> Option<(SessionLookup, SessionOrigin)> {
        self.lookup_with_origin_with_payload(key, now_ns, tcp_flags, 0)
    }

    /// #16042: [`Self::lookup_with_origin_with_payload`] carrying the
    /// parsed segment ack so the SYN-ACK / completing-ACK gates validate it.
    /// #19175 fold 1: test-only. Its one production caller, the Owner replay
    /// (`apply_deferred_owner_hit_with_ack`), now calls the lookup core
    /// directly to learn whether it completed a handshake or made close progress.
    #[cfg(test)]
    pub fn lookup_with_origin_with_ack(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
        ack: Option<u32>,
    ) -> Option<(SessionLookup, SessionOrigin)> {
        match self.lookup_with_origin_query(&SessionQuery::with_ack(key, now_ns, tcp_flags, payload_len, ack)) {
            SessionExpiryProbe::Live(hit) => Some(hit),
            SessionExpiryProbe::IdleCrossed | SessionExpiryProbe::Absent => None,
        }
    }

    /// #14935: [`Self::lookup_with_origin`] with TCP payload progress.
    pub fn lookup_with_origin_with_payload(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
    ) -> Option<(SessionLookup, SessionOrigin)> {
        match self.lookup_with_origin_query(&SessionQuery::new(key, now_ns, tcp_flags, payload_len)) {
            SessionExpiryProbe::Live(hit) => Some(hit),
            SessionExpiryProbe::IdleCrossed | SessionExpiryProbe::Absent => None,
        }
    }


    /// #14935: deferring-authority lookup carrying TCP payload progress so
    /// the Owner replay can re-stamp a CLOSING entry on data.
    pub fn lookup_with_origin_deferring_authority_with_payload(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
    ) -> SessionExpiryProbe<(SessionLookup, SessionOrigin)> {
        self.lookup_with_origin_query(&SessionQuery::deferring_authority(
            key, now_ns, tcp_flags, payload_len,
        ))
    }

    /// #16042: deferring-authority lookup carrying the parsed segment ack.
    pub fn lookup_with_origin_deferring_authority_with_ack(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
        ack: Option<u32>,
    ) -> SessionExpiryProbe<(SessionLookup, SessionOrigin)> {
        self.lookup_with_origin_query(&SessionQuery::deferring_authority_with_ack(
            key, now_ns, tcp_flags, payload_len, ack,
        ))
    }

    /// #16129: execute one [`SessionQuery`].
    pub(crate) fn lookup_with_origin_query(
        &mut self,
        query: &SessionQuery<'_>,
    ) -> SessionExpiryProbe<(SessionLookup, SessionOrigin)> {
        self.lookup_with_origin_inner(query, None)
    }

    /// `outcome`: #18530 / #19175. When `Some`, records the one-shot handshake
    /// completion forward key (for the BPF conntrack timeout restamp) and/or
    /// the matched row's canonical key when this lookup made TCP close
    /// progress (`stamp_tcp_close`, so the Owner replay can publish that close
    /// to the shared maps). Written only inside state-transition blocks, never
    /// per packet.
    fn lookup_with_origin_inner(
        &mut self,
        query: &SessionQuery<'_>,
        mut outcome: Option<&mut OwnerReplayOutcome>,
    ) -> SessionExpiryProbe<(SessionLookup, SessionOrigin)> {
        let key = query.key;
        let now_ns = query.now_ns;
        let tcp_flags = query.tcp_flags;
        let defer_all = query.defer.all();
        let payload_len = query.payload_len;
        // #964 Step 1: resolve handle from key. Direct-primary path
        // looks up via key_to_handle; alias path (NAT-translated
        // reverse key) goes via reverse_translated_index.
        // #4438: reverse_translated_index is a 1:N multimap — walk the bucket
        // and pick the reverse entry whose translated tuple matches THIS key
        // (validate-on-lookup) so a translated-key collision no longer resolves
        // to a displaced/wrong session. The in-borrow alias check below
        // re-validates the same predicate as a stale-index guard.
        let Some((handle, via_alias)) = self.resolve_lookup_handle(key) else {
            return SessionExpiryProbe::Absent;
        };
        // Pre-compute the timeout before borrowing &mut self.entries
        // so the inner block doesn't need to access self.timeouts.
        let timeouts = self.timeouts;
        // #3527: resolve the per-zone half-open override the same way, by
        // peeking the entry's ingress zone before the &mut borrow. Only
        // consulted on the OPENING branch (a SYN retransmit on a still
        // half-open session); ignored once the session is established.
        let opening_override_ns = self
            .entries
            .get(handle as usize)
            .map(|r| r.entry.metadata.ingress_zone)
            .and_then(|zone| self.opening_override_for(zone));
        // #16042 / #19228: expected ack range resolved ONLY for
        // handshake-incomplete pairs — `handshake_expected_ack_range` returns
        // None without the companion probe when the matched entry is
        // established and not pending, so established hot-path hits pay no
        // companion resolution.
        let expected_ack = self.handshake_expected_ack_range(key);
        // Scope the &mut self.entries borrow so it ends BEFORE we
        // touch self.wheel via push_to_wheel. Without this scoping
        // the &mut record would conflict with the second &mut self
        // via self.wheel.
        // #9412: the matched entry's close class BEFORE this packet (wire form),
        // captured inside the borrow below so a TRANSITION can be announced to
        // the peer once the borrow has ended.
        let (result, actual_key, propagate, close_class_before, handshake_state_before, progress_key, became_closing) = {
            let Some(record) = self.entries.get_mut(handle as usize) else {
                return SessionExpiryProbe::Absent;
            };
            // #964 Step 1: path-specific validation defends against
            // a stale secondary index pointing at a slab slot that
            // was reused by a different session (release-mode guard,
            // not just debug). Direct-primary checks record.key ==
            // *key; alias path verifies the NAT-translation roundtrip.
            if !Self::lookup_record_matches_key(record, key, via_alias) {
                return SessionExpiryProbe::Absent;
            }
            // A hit is usable only before its strict idle deadline. The wheel
            // remains the owner of physical removal (and HA HOLD/SELF-HEAL
            // retention), but an idle-crossed entry cannot be re-admitted by
            // traffic before that sweep runs.
            if record.entry.is_idle_crossed(now_ns) {
                return SessionExpiryProbe::IdleCrossed;
            }
            let is_tcp = matches!(key.protocol, PROTO_TCP);
            let entry = &mut record.entry;
            // #18520: an admitted (non-deferred) hit on this table, stored
            // only on change (see the flow-cache probe).
            if !defer_all && !entry.served_here {
                entry.served_here = true;
                #[cfg(test)]
                super::SERVED_HERE_STORES_FOR_TEST.with(|count| count.set(count.get() + 1));
            }
            let close_class_before = entry.tcp_close_class_wire();
            let handshake_state_before = entry.tcp_handshake_state_wire(key.protocol);
            // #10885: only close progress or traffic from the non-FINed
            // direction refreshes a closing entry. A RST-aborted entry and
            // both TIME_WAIT halves therefore keep a fixed deadline.
            let was_closing = entry.closing;
            let do_close = !defer_all && is_tcp && is_closing(tcp_flags);
            let close_progress = if do_close {
                Self::stamp_tcp_close(entry, key, tcp_flags)
            } else {
                false
            };
            // #3152/#4109/#10891: SYN-first TCP flows require a reverse
            // SYN-ACK; SYN-ACK-first pickups instead require a reverse ACK.
            // A bare reverse ACK cannot bypass the normal opening reap.
            // #10889: a non-TCP entry with an application override promotes
            // only on the first packet observed on its reverse half.
            // #16042 / #19228: a TCP SYN-ACK / completing-ACK segment whose
            // parsed ack falls outside the companion SYN ack interval
            // `[ISN + 1, ISN + 1 + payload]` must not promote or complete.
            // Unknown expectation/ack fails open (bounded by the opening
            // window). Computed before the borrow from the canonical record so
            // NAT alias hits validate the same pair.
            let ack_valid = Self::handshake_ack_valid(expected_ack, query.ack);
            let promote_from_reverse = !defer_all
                && !entry.closing
                && ack_valid
                && if is_tcp {
                    is_syn_ack(tcp_flags)
                        && entry.metadata.is_reverse
                        && (!entry.established || entry.handshake_pending)
                } else {
                    !entry.established
                        && entry.metadata.is_reverse
                        && entry.metadata.inactivity_timeout_ns.is_some()
                };
            if promote_from_reverse {
                entry.established = true;
                if is_tcp {
                    // #6752: the SYN-ACK is not handshake completion, so both
                    // halves remain on the opening window until the final ACK.
                    entry.handshake_pending = true;
                }
            }
            let promote_from_asymmetric_ack = !defer_all
                && !entry.closing
                && ack_valid
                && is_tcp
                && entry.syn_ack_first
                && entry.handshake_pending
                && entry.metadata.is_reverse
                && has_ack(tcp_flags)
                && !has_syn(tcp_flags)
                && !is_closing(tcp_flags);
            // A normal SYN-first handshake completes on the forward segment
            // following its reverse SYN-ACK (data implies completion too).
            // With SYN-ACK-first pickup, only a reverse non-SYN, non-closing
            // ACK completes; retransmitted SYN-ACKs and closing ACKs remain
            // OPENING.
            // #14630: a closing (FIN/RST-stamped) entry never completes —
            // `stamp_tcp_close` leaves `handshake_pending` set, so without
            // the `!entry.closing` gate a bare ACK crossing a RST would
            // clear pending here and re-arm the companion (below) onto
            // the established window, orphaning the reverse half past
            // the reset reap. The Reset contract (#3046) is sticky: no
            // later segment promotes a closing entry to a longer window.
            let handshake_completed = !defer_all
                && !entry.closing
                && ack_valid
                && if entry.syn_ack_first {
                    promote_from_asymmetric_ack
                } else {
                    is_tcp
                        && entry.handshake_pending
                        && !entry.metadata.is_reverse
                        && has_ack(tcp_flags)
                        && !has_syn(tcp_flags)
                        && !is_closing(tcp_flags)
                };
            if handshake_completed {
                entry.established = true;
                entry.handshake_pending = false;
                entry.syn_ack_first = false;
            }
            // #13682/#17092: with the close-only deferral gone, the only
            // pre-verdict probe is fully read-only (`Defer::All`), so a
            // foreign FIN/RST cannot slide an already-closing entry here;
            // an Owner replay (`Defer::None`) applies actual close progress
            // after the verdict. Ordinary hits from the non-FINed half
            // still refresh the half-close window.
            //
            // #14935: a data-bearing segment (payload progress) re-stamps a
            // CLOSING (single-FIN) entry from EITHER direction — the FINed
            // side may still be draining its send buffer, and the peer may
            // still be delivering the bulk of the transfer. Bare ACKs keep
            // the #10885 fixed fuse. The fixed fuse is retained ONLY for
            // TIME_WAIT (both FINs) and RST: `entry.reset` and the
            // both-FINs class check below exclude payload refresh there.
            let deferred_close_segment = defer_all && is_tcp && is_closing(tcp_flags);
            let payload_progress = is_tcp
                && crate::tcp_flags::has_payload_progress(tcp_flags, payload_len)
                && entry.closing
                && !entry.reset
                && !(entry.fin_own && entry.fin_peer);
            let refresh = !defer_all
                && (!was_closing
                    || close_progress
                    || payload_progress
                    || (!do_close && !deferred_close_segment && !entry.reset && !entry.fin_own));
            // #16223: split-path rows can stay Opening/pending on the
            // serving worker while the SYN-ACK / completing ACK were
            // consumed on the fabric peer or a sibling worker. Payload
            // (or a SYN-ACK) on a non-established/pending row is
            // handshake-progress evidence — defer the verdict to the
            // companion-aware check after the borrow, exactly as the
            // cache-hit paths do. Never for a closing entry (#14630).
            let progress_evidence = !defer_all
                && !entry.closing
                && is_tcp
                && !is_closing(tcp_flags)
                && (!entry.established || entry.handshake_pending)
                && crate::tcp_flags::has_payload_progress(tcp_flags, payload_len);
            if refresh {
                entry.last_seen_ns = now_ns;
                entry.expires_after_ns = if is_tcp && entry.closing {
                    // #7342: CLOSING vs TIME_WAIT is decided by the FIN-direction
                    // pair this entry has accumulated, through the one shared
                    // formula.
                    tcp_close_window_for_entry(entry, &timeouts)
                } else {
                    // #3227/#10889: re-apply the per-app idle timeout on every
                    // refresh only after the protocol's promotion gate opens.
                    // TCP half-opens and unreplied app-managed datagrams use their
                    // short/global window instead.
                    session_timeout_ns(
                        key.protocol,
                        tcp_flags,
                        // #6752: the EFFECTIVE established class. A flow promoted by
                        // the SYN-ACK but not yet completed stays on the opening
                        // window, so a handshake the client never finishes reaps at
                        // ~20s instead of holding 300s.
                        entry.established && !entry.handshake_pending,
                        &timeouts,
                        entry.metadata.inactivity_timeout_ns,
                        // #3527: per-zone half-open override resolved above.
                        opening_override_ns,
                    )
                };
            }
            let propagate = TcpStatePropagation {
                nat: entry.decision.nat,
                close: close_progress,
                reset: is_tcp && has_rst(tcp_flags),
                fin: is_tcp && has_fin(tcp_flags),
                established: promote_from_reverse || promote_from_asymmetric_ack,
                handshake_completed,
            };
            // #16489: first transition into CLOSING on this hit.
            let became_closing = !was_closing && entry.closing;
            let progress_key = progress_evidence.then(|| record.key.clone());
            (
                (
                    SessionLookup {
                        decision: entry.decision,
                        // #5445: strip the bound `policy_counter` Arc from the
                        // per-packet lookup return. `entry.metadata.clone()`
                        // bumped the SHARED `Arc<PolicyRuleCounter>` refcount
                        // (a `LOCK XADD`) on EVERY established-session lookup —
                        // the #919 hot-path atomic. The counter stays owned by
                        // this `SessionEntry`; hot-path consumers re-source it
                        // by borrow via `bound_policy_counter_for`.
                        metadata: entry.metadata.clone_without_policy_counter(),
                        forwarding_generation: entry.forwarding_generation,
                        aux: SessionLookupAux {
                            session_id: entry.session_id,
                            source_nat_static: entry.source_nat_static,
                            leak_incarnation: self
                                .leak_incarnations
                                .get(&record.key)
                                .copied()
                                .unwrap_or(0),
                        },
                    },
                    entry.origin,
                ),
                record.key.clone(),
                propagate,
                close_class_before,
                handshake_state_before,
                progress_key,
                became_closing,
            )
        }; // <-- &mut self.entries borrow ends here
        // #16489: seed the counter baseline on the pair's first
        // transition into CLOSING, before any post-close packet is
        // accounted, so historic volume cannot manufacture freshness.
        if became_closing {
            self.seed_closing_counters_baseline(&actual_key, propagate.nat);
        }
        // #4109: mirror the close (F17) / handshake promotion (F16) onto the
        // forward↔reverse companion now that the matched entry's &mut borrow has
        // ended (touching the companion needs a fresh &mut self probe). Resolved
        // from the matched CANONICAL key (`actual_key`, not the alias lookup
        // `key`) + its own nat, exactly as `account_packet` hops reverse→forward.
        // Skipped entirely when there is nothing to propagate.
        let state_transition = !defer_all
            && (propagate.close || propagate.established || propagate.handshake_completed);
        if state_transition {
            if propagate.established || propagate.handshake_completed {
                self.bump_handshake_evidence_epoch();
            }
            let is_reverse_matched = self
                .entry_by_key(&actual_key)
                .is_some_and(|e| e.metadata.is_reverse);
            let transition_forward_key = if is_reverse_matched {
                reverse_session_key(&actual_key, propagate.nat)
            } else {
                actual_key.clone()
            };
            // Only a COMPLETED handshake stamps node proof; a mere
            // promotion (SYN-ACK seen, still pending) is the #6752
            // half-open shape and must stamp nothing.
            let stamp_proof = if propagate.handshake_completed {
                let rev = self
                    .entry_by_key_quiet(&transition_forward_key)
                    .map(|fwd| fwd.counters.rev_packets)
                    .unwrap_or(0);
                Some((transition_forward_key.clone(), rev.max(1)))
            } else {
                None
            };
            let close_progress = propagate.close;
            let promoted_only = propagate.established && !propagate.handshake_completed;
            let non_tcp_promoted = actual_key.protocol != PROTO_TCP && propagate.established;
            self.propagate_tcp_state_to_companion(&actual_key, now_ns, propagate);
            if non_tcp_promoted {
                self.queue_non_tcp_promotion_relay(&actual_key);
            }
            self.emit_session_state_update(&actual_key, close_class_before, handshake_state_before);
            if close_progress {
                if let Some(out) = outcome.as_deref_mut() {
                    out.closed_key = Some(actual_key.clone());
                    out.closed_forward_key = Some(transition_forward_key.clone());
                }
            }
            if promoted_only {
                if let Some(out) = outcome.as_deref_mut() {
                    out.promoted_forward_key = Some(transition_forward_key);
                }
            }
            // #16223: a serving completion/promotion here is the
            // node-level proof sibling replicas key on — stamp it so
            // replica tables on other workers (and this table's GC)
            // complete/retain instead of reaping at 20 s.
            if let Some((fwd_key, rev)) = stamp_proof {
                self.note_node_served_handshake(
                    &fwd_key,
                    TcpHandshakeState::Established.to_wire(),
                    rev,
                );
                if let Some(out) = outcome.as_deref_mut() {
                    out.completed_forward_key = Some(fwd_key);
                }
            }
        }
        // #16223: companion-aware completion when this hit carried
        // progress evidence but the classic arms did not fire (the
        // completing segment was consumed on another worker/node).
        // Skipped when a classic transition already ran: the helper's
        // guards refuse an already-established pair anyway, and the
        // classic HA Update above already announced the transition.
        if !state_transition {
            if let Some(progress_key) = &progress_key {
                if let Some((matched_key, nat)) =
                    self.cache_hit_handshake_progress(progress_key, tcp_flags, query.ack)
                {
                    let matched_present = if let Some(entry) = self.entry_by_key_mut(&matched_key) {
                        entry.established = true;
                        entry.handshake_pending = false;
                        entry.syn_ack_first = false;
                        entry.last_seen_ns = now_ns;
                        entry.expires_after_ns = session_timeout_ns(
                            matched_key.protocol,
                            tcp_flags,
                            true,
                            &timeouts,
                            entry.metadata.inactivity_timeout_ns,
                            opening_override_ns,
                        );
                        true
                    } else {
                        false
                    };
                    if matched_present {
                        self.bump_handshake_evidence_epoch();
                        self.propagate_tcp_state_to_companion(
                            &matched_key,
                            now_ns,
                            TcpStatePropagation {
                                nat,
                                close: false,
                                reset: false,
                                fin: false,
                                established: false,
                                handshake_completed: true,
                            },
                        );
                        self.emit_session_state_update(
                            &matched_key,
                            close_class_before,
                            handshake_state_before,
                        );
                        self.push_to_wheel(&matched_key, now_ns);
                    }
                    // #18530 (B2): when a reverse-only SNAT entry triggers the
                    // #16223 companion-progress arm with no local forward
                    // companion, `matched_key` is absent and `nat` is the
                    // reverse entry's `NatDecision` (so companion propagation
                    // from `matched_key` would compute a mismatched key and
                    // leave `actual_key` pending). Update `actual_key` directly
                    // to Established so `handshake_pending` clears and the
                    // completion stays strictly one-shot.
                    if (!matched_present || actual_key != matched_key)
                        && let Some(entry) = self.entry_by_key_mut(&actual_key)
                        && !entry.closing
                        && (!entry.established || entry.handshake_pending)
                    {
                        entry.established = true;
                        entry.handshake_pending = false;
                        entry.syn_ack_first = false;
                        entry.last_seen_ns = now_ns;
                        entry.expires_after_ns = session_timeout_ns(
                            actual_key.protocol,
                            tcp_flags,
                            true,
                            &timeouts,
                            entry.metadata.inactivity_timeout_ns,
                            opening_override_ns,
                        );
                        self.bump_handshake_evidence_epoch();
                    }
                    let fwd_key2 = if self
                        .entry_by_key(&matched_key)
                        .is_some_and(|e| e.metadata.is_reverse)
                    {
                        reverse_session_key(&matched_key, nat)
                    } else {
                        matched_key.clone()
                    };
                    let rev2 = self
                        .entry_by_key_quiet(&fwd_key2)
                        .map(|fwd| fwd.counters.rev_packets)
                        .unwrap_or(0);
                    self.note_node_served_handshake(
                        &fwd_key2,
                        TcpHandshakeState::Established.to_wire(),
                        rev2.max(1),
                    );
                    if let Some(out) = outcome.as_deref_mut() {
                        out.completed_forward_key = Some(fwd_key2);
                    }
                }
            }
        }
        // Push the canonical key (NOT the alias lookup `key`) into
        // the wheel. push_to_wheel re-reads the record to compute
        // the throttled target_tick — that matches the model in the
        // plan (~100 ns per FxHashMap lookup on the slow path).
        if !defer_all {
            self.push_to_wheel(&actual_key, now_ns);
        }
        SessionExpiryProbe::Live(result)
    }

    /// #10636: stamp the sticky close bits for an inline close.
    /// Returns true only when the first RST or a FIN in a previously un-FINed
    /// direction advances the close state; repeated FIN/RST packets do not
    /// refresh the close window.
    fn stamp_tcp_close(entry: &mut SessionEntry, key: &SessionKey, tcp_flags: u8) -> bool {
        let progressed =
            !entry.reset && (has_rst(tcp_flags) || (has_fin(tcp_flags) && !entry.fin_own));
        if !entry.closing {
            debug_log!(
                "SESS_CLOSING: {} proto=TCP {}:{} -> {}:{} rev={} tcp_flags=0x{:02x}",
                if has_rst(tcp_flags) { "RST" } else { "FIN" },
                key.src_ip,
                key.src_port,
                key.dst_ip,
                key.dst_port,
                entry.metadata.is_reverse,
                tcp_flags,
            );
            let _ = key;
        }
        entry.closing = true;
        entry.reset |= has_rst(tcp_flags);
        entry.fin_own |= has_fin(tcp_flags);
        progressed
    }

    /// #13938: replay the complete local hit state machine after packet
    /// authority has accepted the session owner. The original lookup was
    /// read-only; this second lookup preserves normal owner refresh,
    /// handshake/close behavior, companion propagation, HA updates, and wheel
    /// scheduling while foreign hits never reach it.
    pub fn apply_deferred_owner_hit(&mut self, key: &SessionKey, now_ns: u64, tcp_flags: u8) {
        self.apply_deferred_owner_hit_with_payload(key, now_ns, tcp_flags, 0);
    }

    /// #14935: Owner replay carrying TCP payload progress.
    pub fn apply_deferred_owner_hit_with_payload(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
    ) {
        let _ = self.apply_deferred_owner_hit_with_ack(key, now_ns, tcp_flags, payload_len, None);
    }

    /// #16042: Owner replay carrying the parsed segment ack.
    ///
    /// #18530 / #19175: returns an [`OwnerReplayOutcome`] carrying:
    /// - `completed_forward_key`: the canonical forward key when this replay
    ///   transitions a TCP handshake into `Established`, so the slow path can
    ///   refresh the forward BPF conntrack mirror timeout on that one-shot
    ///   edge; and
    /// - `closed_key`: the canonical key of the matched row when this replay
    ///   made TCP close progress (the first RST, or a FIN in a direction not
    ///   yet FINed), so `session_glue::replay_owner_hit` can publish that close
    ///   to the shared maps.
    pub fn apply_deferred_owner_hit_with_ack(
        &mut self,
        key: &SessionKey,
        now_ns: u64,
        tcp_flags: u8,
        payload_len: u32,
        ack: Option<u32>,
    ) -> OwnerReplayOutcome {
        let mut outcome = OwnerReplayOutcome::default();
        let probe = self.lookup_with_origin_inner(
            &SessionQuery::with_ack(key, now_ns, tcp_flags, payload_len, ack),
            Some(&mut outcome),
        );
        match probe {
            SessionExpiryProbe::Live(_) => outcome,
            SessionExpiryProbe::IdleCrossed | SessionExpiryProbe::Absent => {
                OwnerReplayOutcome::default()
            }
        }
    }


    fn closing_tcp_pair_keys_for_syn(
        &self,
        key: &SessionKey,
        tcp_flags: u8,
    ) -> Option<ClosingTcpPairKeys> {
        if !matches!(key.protocol, PROTO_TCP) || !is_initial_syn(tcp_flags) || is_closing(tcp_flags)
        {
            return None;
        }
        let (handle, via_alias) = self.resolve_lookup_handle(key)?;
        let record = self.entries.get(handle as usize)?;
        // #20219: only a COMPLETED close (both FINs -> TimeWait, or RST -> Reset)
        // releases the 5-tuple for bare-SYN reuse. A 1-FIN half-close (`Closing`)
        // is still live for the peer's remaining data and must survive a bare SYN.
        if !Self::lookup_record_matches_key(record, key, via_alias)
            || !record.entry.closing
            || !matches!(
                record.entry.tcp_close_class(),
                TcpCloseClass::TimeWait | TcpCloseClass::Reset
            )
        {
            return None;
        }
        let canonical = record.key.clone();
        let companion = reverse_session_key(&canonical, record.entry.decision.nat);
        let (forward, reverse) = if record.entry.metadata.is_reverse {
            (companion.clone(), canonical.clone())
        } else {
            (canonical.clone(), companion.clone())
        };
        Some(ClosingTcpPairKeys {
            canonical,
            companion,
            forward,
            reverse,
        })
    }

    /// Read-only half of #10886's authorized TCP tuple-reuse path. A bare SYN
    /// may bypass the old closing session only after authority is checked; the
    /// pair is removed after policy and install admission both succeed.
    pub(crate) fn is_closing_tcp_pair_for_syn(&self, key: &SessionKey, tcp_flags: u8) -> bool {
        self.closing_tcp_pair_keys_for_syn(key, tcp_flags).is_some()
    }

    /// #10886: account for the exact local rows a closing-pair replacement
    /// will reclaim without mutating the table before policy and tuple-gate
    /// admission. Shared-only candidates reclaim no local slots.
    pub(crate) fn can_admit_after_closing_tcp_pair_for_syn(
        &self,
        needed: usize,
        key: &SessionKey,
        tcp_flags: u8,
    ) -> bool {
        let Some(pair) = self.closing_tcp_pair_keys_for_syn(key, tcp_flags) else {
            return self.can_admit(needed);
        };
        let mut reclaimed = 0;
        if self.key_to_handle.contains_key(&pair.forward) {
            reclaimed += 1;
        }
        if pair.reverse != pair.forward && self.key_to_handle.contains_key(&pair.reverse) {
            reclaimed += 1;
        }
        // #14126: match can_admit / raw install, which charge
        // reserved_session_slots (outstanding IPsec install plans).
        // Crediting reclaimed closing rows without charging the
        // reservation would admit, evict the old pair, then fail the
        // replacement install against slots already promised elsewhere.
        self.len()
            .saturating_sub(reclaimed)
            .saturating_add(self.reserved_session_slots)
            .saturating_add(needed)
            <= self.max_sessions
    }

    /// #10287/#10886: evict a live closing TCP incarnation after an authorized
    /// bare SYN has passed the owner's new-flow policy and install admission.
    ///
    /// Reusing the old entry would preserve its sticky close/reset/FIN bits and
    /// short reap window, so the admitted replacement would be reaped while its
    /// endpoints still consider it established. Remove both local halves and
    /// let the normal miss path install a fresh pair (new ids, OPENING timeout,
    /// and the ordinary handshake promotion).
    ///
    /// This is deliberately limited to an initial bare SYN. A SYN-ACK is a
    /// retransmission of the old handshake and all non-SYN packets retain the
    /// existing close/TIME-WAIT behavior. On success, returns the exact
    /// `(forward_key, reverse_key)` pair so the caller can retire shared copies.
    pub(crate) fn evict_closing_tcp_pair_for_syn(
        &mut self,
        key: &SessionKey,
        tcp_flags: u8,
    ) -> Option<(SessionKey, SessionKey)> {
        let pair = self.closing_tcp_pair_keys_for_syn(key, tcp_flags)?;
        let _ = self.remove_entry(&pair.canonical, RemovalKind::Replace);
        if pair.companion != pair.canonical {
            let _ = self.remove_entry(&pair.companion, RemovalKind::Replace);
        }
        Some((pair.forward, pair.reverse))
    }

    /// S9.4 cross-discriminator reverse probe for an untagged reply.
    ///
    /// Native forward candidates come from `nat_reverse_index`; IPsec
    /// candidates come from the bounded alias index. Validate both against
    /// the complete reverse tuple, expiry, and existing routing-domain rules.
    /// Ambiguity is fail-closed and remains distinct from a true miss so the
    /// packet path can emit E9 instead of selecting an arbitrary owner.
    pub(crate) fn lookup_ipsec_reply_alias_at<F>(
        &self,
        reply_key: &SessionKey,
        now_ns: u64,
        egress_routing_domain: F,
    ) -> IpsecReplyAliasLookup
    where
        F: Fn(i32) -> u32,
    {
        if !matches!(reply_key.discriminator, TunnelDiscriminator::None) {
            return IpsecReplyAliasLookup::NativeMiss;
        }
        let pmech_probe = PMechSessionDirectory::global().probe_packet_key(reply_key);
        if !pmech_probe.is_fallthrough() {
            return IpsecReplyAliasLookup::PMechBlocked(pmech_probe);
        }
        let probe = normalized_reply_alias_key(reply_key);
        let native_bucket = self.nat_reverse_index.get(&probe);
        let ipsec_bucket = self.reply_alias_index.get(&probe);
        let mut candidate = None;
        for bucket in [native_bucket, ipsec_bucket].into_iter().flatten() {
            for &handle in bucket {
                let Some(record) = self.entries.get(handle as usize) else {
                    continue;
                };
                let entry = &record.entry;
                let is_ipsec = matches!(record.key.discriminator, TunnelDiscriminator::Ipsec(if_id) if if_id != 0);
                if entry.metadata.is_reverse
                    || !(matches!(record.key.discriminator, TunnelDiscriminator::None) || is_ipsec)
                    || !ipsec_reply_alias_keys(&record.key, entry.decision.nat)
                        .iter()
                        .any(|alias| alias == &probe)
                    || entry.is_idle_crossed(now_ns)
                {
                    continue;
                }
                let forward_domain = record.key.routing_domain;
                if (crate::session::is_quarantined_routing_domain(forward_domain)
                    || crate::session::is_quarantined_routing_domain(reply_key.routing_domain))
                    && forward_domain != reply_key.routing_domain
                {
                    continue;
                }
                if !crate::session::is_quarantined_routing_domain(forward_domain)
                    && !crate::session::is_quarantined_routing_domain(reply_key.routing_domain)
                    && egress_routing_domain(entry.decision.resolution.egress_ifindex)
                        != reply_key.routing_domain
                {
                    continue;
                }
                if candidate.is_some() {
                    return IpsecReplyAliasLookup::Ambiguous;
                }
                candidate = Some(record);
            }
        }
        let Some(record) = candidate else {
            return IpsecReplyAliasLookup::NativeMiss;
        };
        IpsecReplyAliasLookup::Unique(self.forward_match_from(record))
    }

    pub fn find_forward_nat_match<F>(
        &self,
        reply_key: &SessionKey,
        egress_routing_domain: F,
    ) -> Option<ForwardSessionMatch>
    where
        F: Fn(i32) -> u32,
    {
        match self.find_forward_nat_match_inner(reply_key, None, &egress_routing_domain) {
            ForwardNatMatchLookup::Unique(m) => Some(m),
            ForwardNatMatchLookup::NoMatch | ForwardNatMatchLookup::Ambiguous => None,
        }
    }

    /// Expiry-aware reverse-NAT probe used by packet admission and embedded
    /// quote paths.
    pub fn find_forward_nat_match_at<F>(
        &self,
        reply_key: &SessionKey,
        now_ns: u64,
        egress_routing_domain: F,
    ) -> Option<ForwardSessionMatch>
    where
        F: Fn(i32) -> u32,
    {
        match self.find_forward_nat_match_inner(reply_key, Some(now_ns), &egress_routing_domain) {
            ForwardNatMatchLookup::Unique(m) => Some(m),
            ForwardNatMatchLookup::NoMatch | ForwardNatMatchLookup::Ambiguous => None,
        }
    }

    /// #16014: tri-state probe for callers layering a shared fallback on a
    /// local miss; `Ambiguous` must propagate as terminal.
    pub(crate) fn find_forward_nat_match_lookup<F>(
        &self,
        reply_key: &SessionKey,
        egress_routing_domain: &F,
    ) -> ForwardNatMatchLookup
    where
        F: Fn(i32) -> u32,
    {
        self.find_forward_nat_match_inner(reply_key, None, egress_routing_domain)
    }

    /// #16014: expiry-aware tri-state variant.
    pub(crate) fn find_forward_nat_match_lookup_at<F>(
        &self,
        reply_key: &SessionKey,
        now_ns: u64,
        egress_routing_domain: &F,
    ) -> ForwardNatMatchLookup
    where
        F: Fn(i32) -> u32,
    {
        self.find_forward_nat_match_inner(reply_key, Some(now_ns), egress_routing_domain)
    }
    /// Expiry-aware NAT lookup that records stale candidates during the same
    /// reverse-index walk used to select a live candidate.
    pub(crate) fn find_forward_nat_match_expiry<F>(
        &self,
        reply_key: &SessionKey,
        now_ns: u64,
        egress_routing_domain: F,
    ) -> ForwardNatExpiryProbe
    where
        F: Fn(i32) -> u32,
    {
        let zeroed;
        let probe: &SessionKey = if reply_key.routing_domain == 0 {
            reply_key
        } else {
            zeroed = reverse_match_key(reply_key);
            &zeroed
        };
        let Some(bucket) = self.nat_reverse_index.get(probe) else {
            return ForwardNatExpiryProbe::Absent;
        };
        let mut idle_crossed = false;
        let mut first: Option<ForwardSessionMatch> = None;
        for &handle in bucket.iter() {
            let Some(record) = self.entries.get(handle as usize) else {
                continue;
            };
            let entry = &record.entry;
            if entry.metadata.is_reverse
                || !reply_matches_forward_session(&record.key, entry.decision.nat, probe)
            {
                continue;
            }
            let forward_domain = record.key.routing_domain;
            if (crate::session::is_quarantined_routing_domain(forward_domain)
                || crate::session::is_quarantined_routing_domain(reply_key.routing_domain))
                && forward_domain != reply_key.routing_domain
            {
                continue;
            }
            if !crate::session::is_quarantined_routing_domain(forward_domain)
                && !crate::session::is_quarantined_routing_domain(reply_key.routing_domain)
                && egress_routing_domain(entry.decision.resolution.egress_ifindex)
                    != reply_key.routing_domain
            {
                continue;
            }
            if entry.is_idle_crossed(now_ns) {
                idle_crossed = true;
                continue;
            }
            let m = self.forward_match_from(record);
            if let Some(prev) = &first {
                // #16014 (extends #14374): any second passing candidate with
                // a different forward key or NAT decision is ambiguous,
                // including same-domain DNAT twins sharing one backend.
                // A repeat of the SAME key/decision is not ambiguity.
                if prev.key != m.key || prev.decision.nat != m.decision.nat {
                    crate::session::NAT_REVERSE_AMBIGUOUS_TOTAL
                        .fetch_add(1, AtomicOrdering::Relaxed);
                    return ForwardNatExpiryProbe::Ambiguous;
                }
                continue;
            }
            first = Some(m);
        }
        if let Some(m) = first {
            return ForwardNatExpiryProbe::Live(m);
        }
        if idle_crossed {
            ForwardNatExpiryProbe::IdleCrossed
        } else {
            ForwardNatExpiryProbe::Absent
        }
    }

    /// Find a live forward NAT candidate for an embedded quote without
    /// applying reverse-session egress admission. Unlike ordinary reverse
    /// admission, a quote may come from an off-path routing domain; if the
    /// tuple is owned by more than one distinct forward session, its
    /// owner is ambiguous.
    pub(crate) fn find_forward_nat_quote_match_at(
        &self,
        reply_key: &SessionKey,
        now_ns: u64,
    ) -> ForwardNatQuoteLookup {
        let zeroed;
        let probe: &SessionKey = if reply_key.routing_domain == 0 {
            reply_key
        } else {
            zeroed = reverse_match_key(reply_key);
            &zeroed
        };
        let Some(bucket) = self.nat_reverse_index.get(probe) else {
            return ForwardNatQuoteLookup::NoMatch;
        };
        let mut candidate: Option<&SessionRecord> = None;
        for &handle in bucket.iter() {
            let Some(record) = self.entries.get(handle as usize) else {
                continue;
            };
            let entry = &record.entry;
            if entry.metadata.is_reverse
                || !reply_matches_forward_session(&record.key, entry.decision.nat, probe)
            {
                continue;
            }
            let forward_domain = record.key.routing_domain;
            if (crate::session::is_quarantined_routing_domain(forward_domain)
                || crate::session::is_quarantined_routing_domain(reply_key.routing_domain))
                && forward_domain != reply_key.routing_domain
            {
                continue;
            }
            if entry.is_idle_crossed(now_ns) {
                continue;
            }
            if let Some(previous) = candidate {
                // #14375: any second passing candidate with a different
                // forward key (or NAT decision) is ambiguous: the quote
                // names only the post-NAT tuple, so a same-domain DNAT
                // twin sharing the backend is indistinguishable from the
                // first. Cross-domain twins are subsumed (different
                // domains imply different forward keys). A repeat handle
                // for the SAME forward key/decision is not ambiguity.
                if previous.key != record.key || previous.entry.decision.nat != entry.decision.nat {
                    // #16014 fold: quote ambiguity counts too.
                    crate::session::NAT_REVERSE_AMBIGUOUS_TOTAL
                        .fetch_add(1, AtomicOrdering::Relaxed);
                    return ForwardNatQuoteLookup::Ambiguous;
                }
            } else {
                candidate = Some(record);
            }
        }
        if let Some(record) = candidate {
            ForwardNatQuoteLookup::Unique(self.forward_match_from(record))
        } else {
            ForwardNatQuoteLookup::NoMatch
        }
    }

    /// Find the sole live, established forward session whose reverse tuple
    /// matches an unstamped fabric reply. Unlike the ordinary reverse-NAT
    /// matcher, this refuses a multi-candidate bucket: there is no ingress
    /// zone with which to choose among otherwise-valid tenant sessions.
    pub(crate) fn find_unique_established_forward_nat_match_at(
        &self,
        reply_key: &SessionKey,
        now_ns: u64,
    ) -> Option<ForwardSessionMatch> {
        if reply_key.routing_domain != 0 {
            return None;
        }
        let bucket = self.nat_reverse_index.get(reply_key)?;
        let mut candidate = None;
        for &handle in bucket.iter() {
            let Some(record) = self.entries.get(handle as usize) else {
                continue;
            };
            let entry = &record.entry;
            if entry.metadata.is_reverse
                || !entry.established
                || entry.handshake_pending
                || crate::session::is_quarantined_routing_domain(record.key.routing_domain)
                || !reply_matches_forward_session(&record.key, entry.decision.nat, reply_key)
                || entry.is_idle_crossed(now_ns)
            {
                continue;
            }
            if candidate.is_some() {
                return None;
            }
            candidate = Some(record);
        }
        let record = candidate?;
        Some(self.forward_match_from(record))
    }

    fn find_forward_nat_match_inner<F>(
        &self,
        reply_key: &SessionKey,
        now_ns: Option<u64>,
        egress_routing_domain: &F,
    ) -> ForwardNatMatchLookup
    where
        F: Fn(i32) -> u32,
    {
        // `nat_reverse_index` is a 1:N multimap — interface-mode SNAT,
        // DNAT-to-shared-backend, NAT64, and non-bijective static NAT can all
        // place multiple forward handles in one reverse-key bucket. Validate
        // the tuple and routing identity for every candidate before selecting
        // it; rejecting a candidate must not hide a later valid collision.
        //
        // The reverse index is domain-agnostic because transit route lookup is
        // not VRF-isolated. The reply's domain must therefore match the
        // forward session's EGRESS interface domain, not its ingress/key
        // domain. Domain 0 is an ordinary domain in this comparison, not a
        // wildcard. Quarantined fabric domains retain their exact-key-only
        // behavior and cannot borrow another session through the shared bucket.
        //
        // Borrow, do not clone, in the domain-0 case — `reverse_match_key`
        // returns the key unchanged there, avoiding a per-packet key copy.
        let zeroed;
        let probe: &SessionKey = if reply_key.routing_domain == 0 {
            reply_key
        } else {
            zeroed = reverse_match_key(reply_key);
            &zeroed
        };
        let Some(bucket) = self.nat_reverse_index.get(probe) else {
            return ForwardNatMatchLookup::NoMatch;
        };
        let mut first: Option<ForwardSessionMatch> = None;
        for &handle in bucket.iter() {
            let Some(record) = self.entries.get(handle as usize) else {
                continue;
            };
            let entry = &record.entry;
            if entry.metadata.is_reverse
                || !reply_matches_forward_session(&record.key, entry.decision.nat, probe)
                || now_ns.is_some_and(|now| entry.is_idle_crossed(now))
            {
                continue;
            }
            let forward_key_domain = record.key.routing_domain;
            if (crate::session::is_quarantined_routing_domain(forward_key_domain)
                || crate::session::is_quarantined_routing_domain(reply_key.routing_domain))
                && forward_key_domain != reply_key.routing_domain
            {
                // Synthetic/quarantined identities may match their exact
                // forward key, but must never borrow a mixed-domain session.
                continue;
            }
            if !crate::session::is_quarantined_routing_domain(forward_key_domain)
                && !crate::session::is_quarantined_routing_domain(reply_key.routing_domain)
                && egress_routing_domain(entry.decision.resolution.egress_ifindex)
                    != reply_key.routing_domain
            {
                continue;
            }
            let m = self.forward_match_from(record);
            if let Some(prev) = &first {
                // #16014 (extends #14374): any second passing candidate with
                // a different forward key or NAT decision is ambiguous,
                // including same-domain DNAT twins sharing one backend.
                // A repeat of the SAME key/decision is not ambiguity.
                if prev.key != m.key || prev.decision.nat != m.decision.nat {
                    crate::session::NAT_REVERSE_AMBIGUOUS_TOTAL
                        .fetch_add(1, AtomicOrdering::Relaxed);
                    return ForwardNatMatchLookup::Ambiguous;
                }
                continue;
            }
            first = Some(m);
        }
        match first {
            Some(m) => ForwardNatMatchLookup::Unique(m),
            None => ForwardNatMatchLookup::NoMatch,
        }
    }

    /// #10130/#10674: session-gated discriminator for a flowless reply fragment.
    ///
    /// The L3 reverse index is keyed by `(family, src, dst)` rather than protocol
    /// so the shim's `SHIM_PROTO_FRAGMENT_NO_L4` value 255 can select NAT sessions
    /// without a global scan. A real-protocol probe still requires an exact
    /// protocol match; 255 is an explicit unknown-protocol wildcard and matches
    /// any real protocol. Candidates remain validated against live forward
    /// records and expiry. A live tuple candidate remains fail-closed even when
    /// its egress domain differs, because a missing fragment association cannot
    /// safely carry out the required translation.
    ///
    /// #15087 (A62-01): the verdict needs only PRESENCE of one live,
    /// protocol-matching member, so it is decided from the bucket's
    /// per-protocol counts plus a bounded verification walk — never a scan
    /// whose length grows with the same-destination session count. The
    /// walk re-derives at most `L3_PROBE_SCAN_BUDGET` members from their
    /// live slab records (same-domain returns TRUE at once, a live
    /// cross-domain member sets the fail-closed flag, expired/reverse/
    /// wrong-protocol members are skipped — exactly the pre-#15087 scan's
    /// per-member rules). If the walk visits every member, its verdict is
    /// exact. If members remain unvisited and the counts claim matching
    /// members among them, the answer is TRUE: every live-matching outcome
    /// (same-domain, cross-domain fail-closed, quarantined) is TRUE, so
    /// presence alone decides and no domain probing is needed. If the
    /// counts say no matching member exists, the answer is FALSE without
    /// walking. Expired members still occupy the bucket until GC removes
    /// them; a bucket whose members are ALL expired is visited in full
    /// when it fits the budget (exact FALSE), and a larger all-expired
    /// bucket returns the fail-closed TRUE until GC drains it — bounded
    /// over-drop of fragment tails for already-dead sessions, never a
    /// fail-open. See `probe_l3_reverse_bucket`.
    pub fn reverse_nat_fragment_requires_translation<F>(
        &self,
        reply_key: &L3ReverseKey,
        reply_routing_domain: u32,
        now_ns: u64,
        egress_routing_domain: F,
    ) -> bool
    where
        F: Fn(i32) -> u32,
    {
        let index_key = l3_reverse_fragment_index_key(*reply_key);
        let Some(bucket) = self.l3_reverse_index.get(&index_key) else {
            return false;
        };
        probe_l3_reverse_bucket(
            bucket,
            &index_key,
            reply_key,
            reply_routing_domain,
            now_ns,
            |handle| self.entries.get(handle as usize),
            egress_routing_domain,
        )
    }

    pub fn find_forward_wire_match(&self, wire_key: &SessionKey) -> Option<ForwardSessionMatch> {
        self.find_forward_wire_match_inner(wire_key, None)
            .map(|(matched, _origin)| matched)
    }

    pub fn find_forward_wire_match_with_origin(
        &self,
        wire_key: &SessionKey,
    ) -> Option<(ForwardSessionMatch, SessionOrigin)> {
        self.find_forward_wire_match_inner(wire_key, None)
    }

    /// Expiry-aware wire-index probe used by session hit resolution. The
    /// legacy no-timestamp accessor above remains an inspection API, while
    /// packet paths must not bypass the strict idle deadline after the primary
    /// lookup has rejected an idle-crossed entry.
    pub fn find_forward_wire_match_with_origin_at(
        &self,
        wire_key: &SessionKey,
        now_ns: u64,
    ) -> Option<(ForwardSessionMatch, SessionOrigin)> {
        self.find_forward_wire_match_inner(wire_key, Some(now_ns))
    }

    fn find_forward_wire_match_inner(
        &self,
        wire_key: &SessionKey,
        now_ns: Option<u64>,
    ) -> Option<(ForwardSessionMatch, SessionOrigin)> {
        // #4438: `forward_wire_index` is a 1:N multimap — a forward-wire key
        // collision (interface-mode SNAT with no port translation and the other
        // non-bijective NAT classes; interface SNAT collapses both the reverse-
        // wire AND the forward-wire tuples) parks BOTH colliding forward handles
        // in one bucket. Walk the candidates and validate each against THIS
        // wire key (validate-on-lookup): the pre-#4438 single-value map
        // returned only the last-installed handle, so a displaced session's
        // wire lookup was mis-delivered (hijacked). The common (bijective /
        // non-colliding) case is a len-1 bucket — one validate, zero heap
        // (SmallVec inline) — so the pool-mode-SNAT fast path is unchanged.
        //
        // #14382: validation is per-candidate, but selection must not be
        // first-wins when TWO live candidates validate. DNAT-to-shared-
        // backend (C -> VIP1 and C -> VIP2 both DNAT to B), NAT64, and
        // non-bijective static NAT survive admission (#6751) and share
        // W = C -> B; the packet may belong to either VIP's flow, with
        // different zones/policy counter/session identity. Returning the
        // first would admit it as established under the wrong flow, so a
        // second live validated candidate fails closed to the miss/policy
        // path — mirroring lookup_ipsec_reply_alias_at (Ambiguous) and
        // find_unique_established_forward_nat_match_at (None). Expired
        // candidates are skipped by the same idle check, so one live plus
        // one idle-crossed candidate still resolves to the live survivor.
        let handle = self.forward_wire_candidate_handle(wire_key, now_ns)?;
        let record = self.entries.get(handle as usize)?;
        Some((self.forward_match_from(record), record.entry.origin))
    }

    /// #18656: the forward-wire candidate SELECTION of
    /// [`Self::find_forward_wire_match_inner`] (and so of the slow path's
    /// `probe_local_wire_at`), as a slab handle and without cloning the
    /// match. One validated, non-reverse candidate (live at `now_ns` when
    /// given) is selected; a second one fails closed (#14382). The
    /// flow-cache hit probe resolves a post-NAT forward tuple through this
    /// so it serves exactly the record the slow path resolved and seeded
    /// the cache entry from.
    pub(super) fn forward_wire_candidate_handle(
        &self,
        wire_key: &SessionKey,
        now_ns: Option<u64>,
    ) -> Option<u32> {
        match self.forward_wire_candidate_expiry(wire_key, now_ns) {
            SessionExpiryProbe::Live(handle) => Some(handle),
            SessionExpiryProbe::IdleCrossed | SessionExpiryProbe::Absent => None,
        }
    }

    /// #18656: the forward-wire candidate walk itself, with the expiry
    /// classification `find_forward_wire_match_expiry` reports: `Live` for
    /// exactly one validated, non-reverse, live candidate; `IdleCrossed` when
    /// validated candidates exist but none is live; `Absent` otherwise,
    /// including two live candidates (#14382 ambiguity fails closed).
    /// `now_ns = None` treats every validated candidate as live (the
    /// inspection-only accessors).
    fn forward_wire_candidate_expiry(
        &self,
        wire_key: &SessionKey,
        now_ns: Option<u64>,
    ) -> SessionExpiryProbe<u32> {
        let Some(bucket) = self.forward_wire_index.get(wire_key) else {
            return SessionExpiryProbe::Absent;
        };
        let mut idle_crossed = false;
        let mut first: Option<u32> = None;
        for &handle in bucket.iter() {
            let Some(record) = self.entries.get(handle as usize) else {
                continue;
            };
            let entry = &record.entry;
            if entry.metadata.is_reverse
                || forward_wire_key(&record.key, entry.decision.nat) != *wire_key
            {
                continue;
            }
            if now_ns.is_some_and(|now| entry.is_idle_crossed(now)) {
                idle_crossed = true;
                continue;
            }
            if first.is_some() {
                return SessionExpiryProbe::Absent;
            }
            first = Some(handle);
        }
        match first {
            Some(handle) => SessionExpiryProbe::Live(handle),
            None if idle_crossed => SessionExpiryProbe::IdleCrossed,
            None => SessionExpiryProbe::Absent,
        }
    }

    /// #4438: resolve the reverse entry whose translated (alias) tuple equals
    /// `key` from the 1:N `reverse_translated_index` bucket. A translated-key
    /// collision (non-bijective NAT: DNAT-to-shared-backend / NAT64 /
    /// interface-mode SNAT) parks multiple reverse handles under one translated
    /// key; the pre-#4438 single-value map returned only the last-installed, so
    /// a displaced reverse session's inbound alias lookup mis-resolved. Validate
    /// each candidate against the full tuple AND its `is_reverse` flag — the
    /// same check `lookup_with_origin` re-applies inside its `&mut` borrow as a
    /// stale-index guard. The common non-colliding case is a len-1 bucket (one
    /// validate, zero heap), so the fast path is unchanged. Returns the matching
    /// handle, or `None` when no live reverse entry aliases to `key`.
    pub(super) fn resolve_reverse_translated_handle(&self, key: &SessionKey) -> Option<u32> {
        let bucket = self.reverse_translated_index.get(key)?;
        for &handle in bucket.iter() {
            let Some(record) = self.entries.get(handle as usize) else {
                continue;
            };
            let entry = &record.entry;
            if entry.metadata.is_reverse
                && translated_session_key(&record.key, entry.decision.nat) == *key
            {
                return Some(handle);
            }
        }
        None
    }

    /// #5445: borrow the admitting rule's bound hit-counter handle (`#3322`)
    /// directly from this worker's session-table entry, WITHOUT cloning the
    /// `Arc`. The per-packet established-session lookup (`lookup_with_origin`)
    /// no longer carries the bound `Arc<PolicyRuleCounter>` on its returned
    /// `SessionLookup.metadata` — cloning it there bumped the shared refcount (a
    /// `LOCK XADD`) on the packet-forwarding hot path, reintroducing the #919
    /// hot-path-atomic problem. The counter itself is still owned by the
    /// `SessionEntry` (lifetime-guaranteed to outlive the packet's processing
    /// on this per-worker table), so the fast path re-sources it BY BORROW here
    /// for the per-packet policy hit-count and, once per flow, clones it into
    /// the flow-cache entry.
    ///
    /// Resolution mirrors `lookup_with_origin` — the direct primary key, then
    /// the reverse-translated (NAT alias) index — the exact two paths whose
    /// `SessionLookup` return is now counter-stripped. The `forward_wire` finder
    /// path is not mirrored: it returns a `ForwardSessionMatch` that still
    /// carries the `Arc`, so the production resolver already threads the
    /// bound handle for that (rarer, interface-mode-SNAT) case and never falls
    /// back to this accessor. Returns `None` for a miss or an entry with no
    /// bound counter (idx-0 / peer-synced entries carrying only the wire idx),
    /// which the caller resolves via the positional `policy_counter_idx`
    /// fallback exactly as `resolve_session_hit_counter(None, idx)` did before.
    pub fn bound_policy_counter_for(
        &self,
        key: &SessionKey,
    ) -> Option<&std::sync::Arc<crate::policy::PolicyRuleCounter>> {
        if let Some(entry) = self.entry_by_key(key) {
            return entry.metadata.policy_counter.as_ref();
        }
        let handle = self.resolve_reverse_translated_handle(key)?;
        let record = self.entries.get(handle as usize)?;
        record.entry.metadata.policy_counter.as_ref()
    }

    /// #10670: validate a stamped fabric cache candidate without cloning its
    /// session metadata. `None` means absent or idle-expired; `Some(false)`
    /// means live in another zone; `Some(true)` means live in `arrival_zone`.
    ///
    /// #18656: a key with no direct/alias record resolves through the
    /// forward-wire scope ([`Self::forward_wire_candidate_handle`]), the
    /// same record the flow-cache probe serves for a post-NAT fabric
    /// arrival. Without it a wire-keyed hit would skip this zone fence
    /// (`None` lets the lookup proceed) once the probe can serve it.
    #[inline]
    pub(crate) fn live_ingress_zone_matches_at(
        &self,
        key: &SessionKey,
        now_ns: u64,
        arrival_zone: u32,
    ) -> Option<bool> {
        // #18792: probe the direct index quietly before falling back to
        // `forward_wire_candidate_handle` so post-NAT fabric arrivals keyed by
        // their forward-wire alias never bump `lookup_miss_no_handle` (or pay
        // its atomic `fetch_add`) on the flow-cache hot path.
        let entry = match self.entry_by_key_quiet(key) {
            Some(entry) => entry,
            None => {
                let handle = self.forward_wire_candidate_handle(key, Some(now_ns))?;
                &self.entries.get(handle as usize)?.entry
            }
        };
        if entry.is_idle_crossed(now_ns) {
            return None;
        }
        Some(entry.metadata.ingress_zone == arrival_zone)
    }
    /// #16217 (fabric adoption): is the row behind `wire_key` marked
    /// fabric-established (adopted via the fabric path)? The canonical key is
    /// derived exactly as the adoption gate derives it — forward-wire alias
    /// (ambiguity fails closed) or a direct probe of the wire key — and only
    /// a marked, non-reverse, non-closing, Established, pending-cleared,
    /// non-idle-crossed row qualifies. Anything else is `false`, so
    /// non-adopted flows keep the fail-closed HA terminal bit-identically.
    /// NOTE (Wire18): the raw mark alone no longer exempts anything — the
    /// poll session-hit site reads the marked row's decision via
    /// `fabric_established_decision_for_wire_at` and re-validates its egress
    /// RG against CURRENT ownership on every hit.
    pub(crate) fn fabric_established_for_wire_at(&self, wire_key: &SessionKey, now_ns: u64) -> bool {
        if let Some((matched, _origin)) =
            self.find_forward_wire_match_with_origin_at(wire_key, now_ns)
            && let Some(entry) = self.entry_by_key(&matched.key)
            && entry.fabric_established
            && !entry.metadata.is_reverse
            && !entry.closing
            && entry.established
            && !entry.handshake_pending
        {
            return true;
        }
        if let Some(record) = self.probe_record_with_origin(wire_key)
            && !record.entry.is_idle_crossed(now_ns)
            && record.entry.fabric_established
            && !record.entry.metadata.is_reverse
            && !record.entry.closing
            && record.entry.established
            && !record.entry.handshake_pending
        {
            return true;
        }
        false
    }

    /// #16217 (Wire18, B2): the stored decision behind the marked row for
    /// `wire_key`, when the row still qualifies as adopted (same qualifying
    /// shape as `fabric_established_for_wire_at`: marked, non-reverse,
    /// non-closing, Established, pending-cleared, non-idle-crossed, alias
    /// ambiguity fails closed). The poll session-hit site re-validates this
    /// decision's egress RG against CURRENT ownership on every hit: the
    /// adoption proof is stale once that RG leaves this node again, so the
    /// session-hit adopted context must lapse with it (failback converts
    /// again) instead of exempting the re-resolve forever. `None` when no
    /// marked qualifying row exists.
    pub(crate) fn fabric_established_decision_for_wire_at(
        &self,
        wire_key: &SessionKey,
        now_ns: u64,
    ) -> Option<crate::session::SessionDecision> {
        if let Some((matched, _origin)) =
            self.find_forward_wire_match_with_origin_at(wire_key, now_ns)
            && let Some(entry) = self.entry_by_key(&matched.key)
            && entry.fabric_established
            && !entry.metadata.is_reverse
            && !entry.closing
            && entry.established
            && !entry.handshake_pending
        {
            return Some(entry.decision);
        }
        if let Some(record) = self.probe_record_with_origin(wire_key)
            && !record.entry.is_idle_crossed(now_ns)
            && record.entry.fabric_established
            && !record.entry.metadata.is_reverse
            && !record.entry.closing
            && record.entry.established
            && !record.entry.handshake_pending
        {
            return Some(record.entry.decision);
        }
        None
    }

    /// #16217 (fabric adoption): mark the row(s) behind `wire_key` as
    /// fabric-established. Called ONLY from the poll adoption site after the
    /// gate proved the tuple Established (and, at the poll site, this
    /// node as forwarding-active owner of the egress RG) and the
    /// adopted resolve yielded a local `ForwardCandidate`. Marks the local
    /// serving row the gate qualified (canonical key via the wire alias, or
    /// the wire-keyed row itself); a no-op when no such row exists yet — the
    /// resolve that follows materializes it and the adoption site marks again
    /// on the resolved key.
    pub(crate) fn mark_fabric_established_for_wire(&mut self, wire_key: &SessionKey, now_ns: u64) {
        if let Some(canonical) = self.local_established_for_wire_at(wire_key, now_ns)
            && let Some(entry) = self.entry_by_key_mut(&canonical)
        {
            entry.fabric_established = true;
        }
        if let Some(record_key) = self.probe_record_with_origin(wire_key).map(|r| r.key.clone())
            && let Some(entry) = self.entry_by_key_mut(&record_key)
            && !entry.metadata.is_reverse
        {
            entry.fabric_established = true;
        }
    }

    /// #16217 (serving context): does a SHARED synced row for `wire_key`
    /// (either map, canonical/reverse/wire orientation) carry the Established
    /// handshake wire? This is the post-failover serving proof for a flow the
    /// peer established and this node now owns: the session-hit re-resolve of
    /// such a tuple runs with the adopted exemption even when no local row
    /// was marked (the local row may live on another worker). Scope-exact:
    /// full `SessionKey` equality (incl. routing domain) against the row's
    /// key, its reverse companion, or its NAT'd wire key — never `bare_tuple`.
    pub(crate) fn shared_established_for_wire_at(
        &self,
        shared_sessions: &std::sync::Arc<crate::afxdp::ShardedSharedSessions>,
        shared_forward_wire_sessions: &std::sync::Arc<
            std::sync::Mutex<
                std::collections::HashMap<
                    SessionKey,
                    crate::afxdp::SyncedSessionEntry,
                    HotPathSeededState,
                >,
            >,
        >,
        wire_key: &SessionKey,
    ) -> bool {
        let established = crate::session::TcpHandshakeState::Established.to_wire();
        // Probe `shared_sessions` one shard at a time (zero shard-to-shard nesting).
        let shared_direct = shared_sessions.with_entry(wire_key, |entry| {
            entry.map(|e| (e.tcp_handshake_state == established, e.key.clone(), e.decision.nat))
        });
        if let Some((is_est, canonical, nat)) = shared_direct {
            if is_est {
                return true;
            }
            if canonical != *wire_key
                && shared_sessions
                    .with_entry(&canonical, |e| e.is_some_and(|e| e.tcp_handshake_state == established))
            {
                return true;
            }
            let reverse_key = crate::session::reverse_session_key(&canonical, nat);
            if shared_sessions
                .with_entry(&reverse_key, |e| e.is_some_and(|e| e.tcp_handshake_state == established))
            {
                return true;
            }
        }
        // Probe `shared_forward_wire_sessions` under its own brief lock.
        let guard = crate::sync_util::lock_tolerant(shared_forward_wire_sessions);
        let direct = guard.get(wire_key);
        if let Some(entry) = direct
            && entry.tcp_handshake_state == established
        {
            return true;
        }
        if let Some(probe) = direct {
            let canonical = probe.key.clone();
            let nat = probe.decision.nat;
            if let Some(entry) = guard.get(&canonical)
                && entry.tcp_handshake_state == established
            {
                return true;
            }
            let reverse_key = crate::session::reverse_session_key(&canonical, nat);
            if let Some(entry) = guard.get(&reverse_key)
                && entry.tcp_handshake_state == established
            {
                return true;
            }
        }
        false
    }

    /// #16217: test-only read of the fabric-established mark.
    #[cfg(test)]
    pub(crate) fn fabric_established_for_test(&self, key: &SessionKey) -> bool {
        self.entry_by_key(key)
            .map(|entry| entry.fabric_established)
            .unwrap_or(false)
    }

    pub fn entry_with_origin(
        &self,
        key: &SessionKey,
    ) -> Option<(SessionDecision, SessionMetadata, SessionOrigin)> {
        self.entry_by_key(key)
            .map(|entry| (entry.decision, entry.metadata.clone(), entry.origin))
    }

    pub(crate) fn entry_with_origin_quiet(
        &self,
        key: &SessionKey,
    ) -> Option<(SessionDecision, SessionMetadata, SessionOrigin)> {
        self.entry_by_key_quiet(key)
            .map(|entry| (entry.decision, entry.metadata.clone(), entry.origin))
    }

    /// Zero-clone `(origin, closing, conntrack_state, session_id, handle)` query
    /// for conntrack refresh slices (#18530 / #19372 / #19318).
    #[inline]
    pub(crate) fn conntrack_refresh_info_for(
        &self,
        key: &SessionKey,
    ) -> Option<(SessionOrigin, bool, u8, u64, usize)> {
        let handle = *self.key_to_handle.get(key)? as usize;
        let record = self.entries.get(handle)?;
        if record.key != *key {
            return None;
        }
        let entry = &record.entry;
        Some((
            entry.origin,
            entry.closing,
            entry.conntrack_state(key.protocol),
            entry.session_id,
            handle,
        ))
    }

    /// The reverse policy path needs the forward companion's route provenance
    /// as well as its verdict and origin: a fresh reply stamp cannot make a
    /// FIB-stale forward decision current.
    pub(crate) fn entry_with_origin_and_forwarding_generation(
        &self,
        key: &SessionKey,
    ) -> Option<(
        SessionDecision,
        SessionMetadata,
        SessionOrigin,
        ForwardingGenerationStamp,
    )> {
        self.entry_by_key(key).map(|entry| {
            (
                entry.decision,
                entry.metadata.clone(),
                entry.origin,
                entry.forwarding_generation,
            )
        })
    }

    pub(crate) fn entry_with_origin_and_forwarding_generation_quiet(
        &self,
        key: &SessionKey,
    ) -> Option<(
        SessionDecision,
        SessionMetadata,
        SessionOrigin,
        ForwardingGenerationStamp,
    )> {
        self.entry_by_key_quiet(key).map(|entry| {
            (
                entry.decision,
                entry.metadata.clone(),
                entry.origin,
                entry.forwarding_generation,
            )
        })
    }

    /// #7919: read this key's live per-direction counters and whether the
    /// entry is a replica, without touching the table.
    ///
    /// The pair is returned together on purpose. "This worker holds the session
    /// and it carries no traffic" and "this worker does not hold it" are
    /// different facts, and the diagnostic that reads this exists precisely to
    /// tell them apart — `None` means the second, `Some((zeroed, _))` the first.
    /// Returning bare counters would collapse them into one zero.
    pub fn counters_with_replica_flag(&self, key: &SessionKey) -> Option<(SessionCounters, bool)> {
        self.entry_by_key(key)
            .map(|entry| (entry.counters, entry.origin.is_peer_synced()))
    }

    /// #9990: test-only lifetime snapshot for cross-module regression tests.
    /// Keep `SessionEntry` private while exposing the exact state that
    /// pre-decision probes and packet lookups must leave untouched.
    #[cfg(test)]
    pub(crate) fn lifetime_state_for(&self, key: &SessionKey) -> Option<(u64, bool, u64)> {
        self.entry_by_key(key).map(|entry| {
            (
                entry.last_seen_ns,
                entry.handshake_pending,
                entry.expires_after_ns,
            )
        })
    }

    /// #16223: collect this table's completed forward pairs for periodic
    /// shared-wire maintenance: canonical forward keys that are fully
    /// established (pending cleared, not closing) and served reverse traffic.
    /// The caller commits this bounded slot cursor across paced ct-slices
    /// only after the associated shared-evidence stage/count outputs complete;
    /// a pending indexed traversal retains the cursor until its folds finish.
    /// The cursor resets at the end of the table; no full-table first-slice walk.
    /// Serving state only — replica rows in this table are
    /// reported too when they themselves completed, which is correct:
    /// their completion is equally node-level proof.
    pub(crate) fn established_forward_slice(
        &self,
        cursor: usize,
        budget: usize,
        out: &mut Vec<(SessionKey, crate::nat::NatDecision)>,
    ) -> usize {
        let cap = self.slot_high_watermark.min(self.entries.capacity());
        if cap == 0 || budget == 0 {
            return 0;
        }
        let start = if cursor >= cap { 0 } else { cursor };
        let end = start.saturating_add(budget).min(cap);
        for idx in start..end {
            if let Some(record) = self.entries.get(idx) {
                let entry = &record.entry;
                if !entry.metadata.is_reverse
                    && entry.established
                    && !entry.handshake_pending
                    && !entry.closing
                    && entry.counters.rev_packets > 0
                {
                    out.push((record.key.clone(), entry.decision.nat));
                }
            }
        }
        if end >= cap { 0 } else { end }
    }
    /// #16217: like `established_forward_slice`, but assembling
    /// completion evidence NODE-WIDE for split-path rows no single
    /// worker table can satisfy alone. A forward entry whose origin
    /// is a local serving row — locally-authored origins,
    /// `SharedPromote`, or `WorkerLocalImport` (a replica of a
    /// session authored by THIS node's other worker, i.e. a local
    /// serving row, not a peer replica) — is collected when it is
    /// already locally Established, or when the aggregated evidence
    /// proves the tuple completed: (a) any worker's local row
    /// Established (`served_and_completed` via the shared-map
    /// aggregator), (b) reverse traffic observed for the canonical
    /// key in the shared synced/replica maps (`rev_packets>0`
    /// across the forward/reverse counters of both maps), or (c)
    /// the #16223 `cache_hit_handshake_progress` completion stamp.
    /// No chicken-and-egg: inputs are counters/completion observed
    /// anywhere node-local; a shared row's Established wire is
    /// OUTPUT only (the restamp this feeds), never an input here.
    /// The initial completion-evidence batch is one bounded worker-slot walk
    /// per chunk. Pending stage/count output resumes separately without
    /// repeating that table scan.
    ///
    /// #16217 (backup arm): a HA-peer replica row (`SyncImport` /
    /// `SharedMaterialize`) is ALSO collected — into the SHARED
    /// canonical+alias promotion only; its LOCAL stage never moves
    /// from its own flags — when the evidence arm proves completion
    /// (`rev_packets>0` via the shared-map counters the counter
    /// carriage now stamps at import, or a local reverse-served
    /// sibling). Pre-fix the serving-origin gate dropped every peer
    /// replica, so on the BACKUP node — whose canonical rows are
    /// `SyncImport` imports carrying the imported `rev>0` counters
    /// and whose serving sibling is only a `WorkerLocalImport`
    /// reverse row in a sibling worker table — nothing qualified:
    /// the shared maps read Opening/Pending the whole pre-failover
    /// age and aged flows blackholed from FO+1s. The promotion
    /// target is unchanged (the ct-slice restamps shared canonical
    /// + forward-wire alias only); the local pending row stays
    /// pending until it itself serves/completes or the
    /// post-failover gate adopts from the now-Established wire.
    /// #16217 (fw1 rev=0 leg): every non-reverse, non-closing forward
    /// pair this table holds, regardless of origin or stage. The
    /// ct-slice stamps each such pair's OWN live counters (folded by
    /// `account_packet_at` on slow paths and `probe_hit_inner` on cache hits,
    /// including onto `SyncImport` replicas that serve reverse traffic on the
    /// backup) and its latest admitted packet timestamp onto shared rows before
    /// the evidence read.
    /// The timestamp distinguishes a live sibling with a lower counter total
    /// from an idle owner row whose shared count is already at its max.
    /// Cursor-bounded by slot count so #18662 can spread this maintenance
    /// across ct-slices; the caller commits the returned cursor only when the
    /// associated indexed stage/count output completes. Returns the next slot
    /// cursor (zero at the end).
    pub(crate) fn ct_slice_forward_pairs(
        &self,
        cursor: usize,
        budget: usize,
        out: &mut Vec<(SessionKey, crate::nat::NatDecision, u64, u64, u64, u64)>,
    ) -> usize {
        let cap = self.slot_high_watermark.min(self.entries.capacity());
        if cap == 0 || budget == 0 {
            return 0;
        }
        let start = if cursor >= cap { 0 } else { cursor };
        let end = start.saturating_add(budget).min(cap);
        for idx in start..end {
            if let Some(record) = self.entries.get(idx) {
                if !record.entry.metadata.is_reverse && !record.entry.closing {
                    let packet_seen_ns = self.pair_last_packet_seen_ns(&record.key, &record.entry);
                    out.push((
                        record.key.clone(),
                        record.entry.decision.nat,
                        record.entry.counters.fwd_packets,
                        record.entry.counters.rev_packets,
                        packet_seen_ns,
                        // #19063: the source incarnation, so a restamp can
                        // bind its serving evidence to this session id.
                        record.entry.session_id,
                    ));
                } else if record.entry.metadata.is_reverse
                    && !record.entry.closing
                    && record.entry.counters.rev_packets > 0
                {
                    // #18792 Phase 2: on split-RSS flows without eager worker
                    // fan-out, a worker serving replies holds only the reverse
                    // row. Export its reverse counter & packet timestamp keyed
                    // by the canonical forward tuple, reconstructing the
                    // canonical forward `NatDecision` (incl. ICMP/SNAT/DNAT/NAT64)
                    // directly from `(reverse_key, reverse_nat)`.
                    let forward_key = reverse_session_key(&record.key, record.entry.decision.nat);
                    if forward_key != record.key && self.entry_by_key_quiet(&forward_key).is_none()
                    {
                        let mut forward_nat = record.entry.decision.nat.reverse(
                            record.key.src_ip,
                            record.key.dst_ip,
                            record.key.src_port,
                            record.key.dst_port,
                        );
                        if matches!(record.key.protocol, PROTO_ICMP | PROTO_ICMPV6) {
                            forward_nat.rewrite_src_port = record
                                .entry
                                .decision
                                .nat
                                .rewrite_dst_port
                                .map(|_| record.key.src_port);
                            forward_nat.rewrite_dst_port = record
                                .entry
                                .decision
                                .nat
                                .rewrite_src_port
                                .map(|_| record.key.dst_port);
                        }
                        out.push((
                            forward_key,
                            forward_nat,
                            0,
                            record.entry.counters.rev_packets,
                            record.entry.last_packet_seen_ns,
                            record.entry.session_id,
                        ));
                    }
                }
            }
        }
        if end >= cap { 0 } else { end }
    }
    /// #19063: the newest admitted packet time of a forward row `K` and its
    /// reverse COMPANION. The row at K's derived reverse key `R` counts only
    /// when it is a reverse half whose OWN forward key, derived from its own
    /// NAT decision, is `K` (fold cycle 2: R7's key-consistency rule,
    /// replacing cycle 1's id-or-install-order rule).
    ///
    /// Why the key, not the id or the install order: `R` is the complete
    /// post-NAT 5-tuple of K's replies. A reverse row at `R` whose own forward
    /// is `K` forwards exactly those replies; session ids and incarnations
    /// never appear on the wire. `account_packet` already credits a reverse
    /// hit to `reverse_session_key(R, nat)` by key alone. Install order was a
    /// proxy: a same-id re-import re-takes the epoch (`upsert_synced_with_origin`),
    /// and a fresh-id import companion has a different id.
    ///
    /// Excluded: a reverse row at `R` whose own forward key is another
    /// session's (NAT tuple reuse: `reverse_session_key(R, its nat) != K`).
    /// Its replies belong to that other flow.
    fn pair_last_packet_seen_ns(&self, key: &SessionKey, forward: &SessionEntry) -> u64 {
        let reverse_key = reverse_session_key(key, forward.decision.nat);
        self.entry_by_key(&reverse_key)
            .filter(|reverse| {
                reverse.metadata.is_reverse
                    && reverse_session_key(&reverse_key, reverse.decision.nat) == *key
            })
            .map_or(forward.last_packet_seen_ns, |reverse| {
                reverse.last_packet_seen_ns.max(forward.last_packet_seen_ns)
            })
    }

    /// #19063: serving evidence `ct_slice_forward_pairs` does not carry, over
    /// the SAME slot range, as (forward key, nat, packet time, session id),
    /// for `last_served_ns` only. Counters, stages and the #18742 sibling
    /// recency are untouched, so neither the handshake promotion nor the
    /// RST/TIME_WAIT refresh policy widens.
    /// - A CLOSING forward row in a single-FIN half-close (not RST, not both
    ///   FINs). Its packets are live service: `lookup` admits payload and
    ///   refreshes the non-FINed direction (Codex review of 9a599d0900, P1).
    /// - A REVERSE row whose forward half is not in this table. Its id is the
    ///   forward's (#18718), so the writer binds it to the shared forward row
    ///   (R7 review of 9a599d0900, F1). The same terminal filter applies: a
    ///   reverse row that saw RST or both FINs publishes nothing (fold cycle
    ///   2: Codex F2 / R7-2 / R14 S1 on 695c270b4d). The forward probe is
    ///   quiet: an absent forward is expected here, not a packet-path lookup
    ///   miss (#7919; Codex F3 / R7-3).
    pub(crate) fn ct_slice_last_served_extras(
        &self,
        cursor: usize,
        budget: usize,
        out: &mut Vec<(SessionKey, crate::nat::NatDecision, u64, u64)>,
    ) {
        let cap = self.slot_high_watermark.min(self.entries.capacity());
        if cap == 0 || budget == 0 {
            return;
        }
        let start = if cursor >= cap { 0 } else { cursor };
        let end = start.saturating_add(budget).min(cap);
        for idx in start..end {
            let Some(record) = self.entries.get(idx) else {
                continue;
            };
            let entry = &record.entry;
            if entry.session_id == 0 {
                continue;
            }
            if !entry.metadata.is_reverse {
                if entry.closing && !entry.reset && !(entry.fin_own && entry.fin_peer) {
                    out.push((
                        record.key.clone(),
                        entry.decision.nat,
                        self.pair_last_packet_seen_ns(&record.key, entry),
                        entry.session_id,
                    ));
                }
                continue;
            }
            if entry.reset || (entry.fin_own && entry.fin_peer) {
                continue;
            }
            let forward_key = reverse_session_key(&record.key, entry.decision.nat);
            if self.entry_by_key_quiet(&forward_key).is_none() && entry.last_packet_seen_ns != 0 {
                out.push((
                    forward_key,
                    entry.decision.nat,
                    entry.last_packet_seen_ns,
                    entry.session_id,
                ));
            }
        }
    }

    /// Return forward-pair counters and the newest admitted packet timestamp
    /// from either half. Directional lookup stamps its own row, while ct-slice
    /// publishes one canonical forward-row record.
    pub(crate) fn packet_counts_and_last_packet_seen_for(
        &self,
        key: &SessionKey,
    ) -> (u64, u64, u64) {
        let Some(entry) = self.entry_by_key(key) else {
            return (0, 0, 0);
        };
        let packet_seen_ns = self.pair_last_packet_seen_ns(key, entry);
        (
            entry.counters.fwd_packets,
            entry.counters.rev_packets,
            packet_seen_ns,
        )
    }
    pub(crate) fn node_served_forward_slice(
        &self,
        cursor: usize,
        budget: usize,
        shared_evidence: &dyn Fn(&mut [NodeServedForwardCandidate]),
        out: &mut Vec<(SessionKey, crate::nat::NatDecision)>,
    ) -> usize {
        let cap = self.slot_high_watermark.min(self.entries.capacity());
        if cap == 0 || budget == 0 {
            return 0;
        }
        let start = if cursor >= cap { 0 } else { cursor };
        let end = start.saturating_add(budget).min(cap);
        let mut candidates: SmallVec<[NodeServedForwardCandidate; 16]> = SmallVec::new();
        for idx in start..end {
            if let Some(record) = self.entries.get(idx) {
                let entry = &record.entry;
                if entry.metadata.is_reverse || entry.closing {
                    continue;
                }
                // Serving rows: locally-authored origins,
                // `SharedPromote`, or `WorkerLocalImport` (this
                // node's own session replicated across its workers —
                // a local serving row, not a peer replica). A serving
                // row's Established status is node-local proof on
                // the BACKUP node too — excluding it left fw1's
                // heavy canonical rows unpublished (#16217 Wire8).
                // A pure HA-peer replica's own flags are NOT
                // node-level proof (its completion is announced via
                // the HA Update carve-out instead); it qualifies
                // only through the evidence arm below.
                let serving_origin = !entry.origin.is_peer_synced()
                    || entry.origin == SessionOrigin::SharedPromote
                    || entry.origin == SessionOrigin::WorkerLocalImport;
                let locally_established =
                    serving_origin && entry.established && !entry.handshake_pending;
                if locally_established {
                    // Already locally complete: the strict slice
                    // covers it when it also served reverse traffic;
                    // include it here too so the shared wire advances
                    // even before the first reverse packet is folded.
                    // Peer replicas never take this arm: their own
                    // flags are not node-level proof (their
                    // completion is announced via the HA Update
                    // carve-out).
                    candidates.push(NodeServedForwardCandidate {
                        key: record.key.clone(),
                        nat: entry.decision.nat,
                        local: NodeServedEvidence::default(),
                        shared: NodeServedEvidence::default(),
                        needs_shared: false,
                    });
                    continue;
                }
                // Evidence arm (serving rows AND peer replicas):
                // the aggregated node-wide evidence — (b) reverse
                // traffic observed for the canonical key in the
                // shared synced/replica maps (`rev_packets>0` on
                // the wire counters the #16217 counter carriage now
                // stamps at import, surfaced through the batched
                // shared evidence below), a local reverse-served
                // sibling in THIS table, or (a)/(c) — proves the
                // tuple completed. For a pure HA-peer replica
                // (`SyncImport` / `SharedMaterialize`) this is the
                // ONLY qualifying arm: its own flags never publish,
                // and it requires actual counted reverse service
                // (fail-closed: a zero-count import never publishes).
                // Promotion target is the shared canonical+alias
                // stage only; the local row's stage is unchanged.
                let local = self.node_served_evidence(&record.key);
                candidates.push(NodeServedForwardCandidate {
                    key: record.key.clone(),
                    nat: entry.decision.nat,
                    local,
                    shared: NodeServedEvidence::default(),
                    needs_shared: true,
                });
            }
        }
        if candidates.iter().any(|candidate| candidate.needs_shared) {
            shared_evidence(&mut candidates);
        }
        for candidate in candidates {
            let mut evidence = candidate.local;
            evidence.rev_packets_any = evidence
                .rev_packets_any
                .max(evidence.rev_packets)
                .max(candidate.shared.rev_packets_any);
            evidence.served_completed |= candidate.shared.served_completed;
            if !candidate.needs_shared || evidence.served_and_completed() {
                out.push((candidate.key, candidate.nat));
            }
        }
        if end >= cap { 0 } else { end }
    }
    /// #5152: test-only read of an entry's `first_held_ns` — the standby
    /// bounded-leak HOLD clock (§6.4). Lets the session_glue activation-scan
    /// test assert the clock is PRESERVED for a session that re-resolves to
    /// `HAInactive` (skipped) and CLEARED for one that genuinely forwards
    /// (refreshed) without reaching into the private `SessionEntry` layout.
    #[cfg(test)]
    pub(crate) fn first_held_ns_for(&self, key: &SessionKey) -> Option<u64> {
        self.entry_by_key(key).map(|entry| entry.first_held_ns)
    }

    /// #16881: test-only read of a pending HOLD recheck tick.
    #[cfg(test)]
    pub(crate) fn held_wheel_tick_for(&self, key: &SessionKey) -> Option<u64> {
        self.entry_by_key(key).map(|entry| entry.held_wheel_tick)
    }

    /// #2442: every owner-RG id that currently indexes at least one session in
    /// this worker's table. Used by the loss-of-sync resync path to export ALL
    /// owned forward sessions (the same RG set
    /// `export_forward_sessions_for_owner_rgs` would walk) without needing the
    /// coordinator's RG runtime view — the table's own `owner_rg_sessions`
    /// index is the ground truth for what this worker owns. Empty sets are
    /// skipped (an owner RG can transiently hold a now-empty index entry).
    pub fn all_owner_rg_ids(&self) -> Vec<i32> {
        self.owner_rg_sessions
            .iter()
            .filter(|(_, set)| !set.is_empty())
            .map(|(rg, _)| *rg)
            .collect()
    }

    pub fn owner_rg_session_keys(&self, owner_rgs: &[i32]) -> Vec<SessionKey> {
        // #964 Step 1: handles → keys via the slab. Each session is
        // in at most one owner-RG set, so total iteration is
        // O(owner-sessions), same complexity as today's key-based
        // index returned.
        let mut handles: FxHashSet<u32> = FxHashSet::default();
        for owner_rg_id in owner_rgs {
            if let Some(set) = self.owner_rg_sessions.get(owner_rg_id) {
                handles.extend(set.iter().copied());
            }
        }
        handles
            .into_iter()
            .filter_map(|h| self.entries.get(h as usize).map(|r| r.key.clone()))
            .collect()
    }

    pub fn take_synced_local(&mut self, key: &SessionKey) -> Option<SessionLookup> {
        let entry = self.entry_by_key(key)?;
        if !entry.origin.is_peer_synced()
            || entry.metadata.is_reverse
            || entry.decision.resolution.disposition != ForwardingDisposition::LocalDelivery
        {
            return None;
        }
        // #17080: capture the aux snapshot BEFORE remove_entry (it drops
        // the leak incarnation); the removed entry alone cannot rebuild it.
        let aux = self.lookup_aux_info(key);
        self.remove_entry(key, RemovalKind::Transfer)
            .map(|entry| SessionLookup {
                decision: entry.decision,
                metadata: entry.metadata,
                forwarding_generation: entry.forwarding_generation,
                aux,
            })
    }

    pub fn iter_with_origin(
        &self,
        mut f: impl FnMut(&SessionKey, SessionDecision, &SessionMetadata, SessionOrigin),
    ) {
        // Walk via key_to_handle (the primary index) so any orphan
        // slab record without a forward-key mapping is skipped —
        // matches the plan's "primary index is authoritative" model.
        for (key, handle) in &self.key_to_handle {
            if let Some(record) = self.entries.get(*handle as usize) {
                f(
                    key,
                    record.entry.decision,
                    &record.entry.metadata,
                    record.entry.origin,
                );
            }
        }
    }

    /// Iterate over table rows with the identity and monotonic creation stamp
    /// needed by the policy invalidation READ. Unlike `iter_with_origin`, this
    /// deliberately exposes no mutable state and still walks the authoritative
    /// primary-key index.
    pub fn iter_with_identity(
        &self,
        mut f: impl FnMut(&SessionKey, SessionDecision, &SessionMetadata, SessionOrigin, u64, u64),
    ) {
        for (key, handle) in &self.key_to_handle {
            if let Some(record) = self.entries.get(*handle as usize) {
                let entry = &record.entry;
                f(
                    key,
                    entry.decision,
                    &entry.metadata,
                    entry.origin,
                    entry.created_ns,
                    entry.session_id,
                );
            }
        }
    }

    /// Return the exact reverse companion for a policy READ row. The helper
    /// owns the NAT-aware transform; callers must not reconstruct a bare
    /// five-tuple or assume a companion exists.
    pub fn policy_companion(
        &self,
        key: &SessionKey,
        nat: NatDecision,
    ) -> Option<(SessionKey, SessionMetadata, u64)> {
        let companion_key = reverse_session_key(key, nat);
        let record = self.entry_by_key(&companion_key)?;
        Some((companion_key, record.metadata.clone(), record.session_id))
    }

    /// Iterate over ALL session entries in one pass with idle time (in
    /// nanoseconds) and, since #2501, the per-direction byte/packet counters.
    ///
    /// #5287: the production `refresh_bpf_conntrack_last_seen` no longer uses
    /// this unbounded full-table walk — it drives `iter_with_idle_budgeted`
    /// (below) so no single packet-loop tick scans the whole table. This method
    /// is retained as the simple full-walk primitive used by the idle-time unit
    /// tests; hence it is test-only in non-`test` builds.
    #[cfg(test)]
    pub fn iter_with_idle(
        &self,
        now_ns: u64,
        mut f: impl FnMut(&SessionKey, SessionDecision, &SessionMetadata, u64, SessionCounters),
    ) {
        for (key, handle) in &self.key_to_handle {
            if let Some(record) = self.entries.get(*handle as usize) {
                let entry = &record.entry;
                let idle_ns = now_ns.saturating_sub(entry.effective_last_seen_ns());
                f(
                    key,
                    entry.decision,
                    &entry.metadata,
                    idle_ns,
                    entry.counters,
                );
            }
        }
    }

    /// #5287: budgeted, resumable variant of `iter_with_idle`.
    ///
    /// `iter_with_idle` walks the ENTIRE table in one uninterrupted pass. Its
    /// sole caller `refresh_bpf_conntrack_last_seen` does a BPF lookup + update
    /// per forward entry, so near the 131072-entry cap that pass is tens of
    /// thousands of synchronous kernel crossings executed between two RX/TX
    /// polls — a deterministic per-interval latency spike on a low-latency core
    /// (issue #5287).
    ///
    /// This variant bounds the work per call. It walks the `entries` slab by
    /// its STABLE integer handle (the slab index is stable across
    /// insert/remove — a removed slot goes vacant and is reused, it does not
    /// renumber live handles), starting at `cursor` and examining at most
    /// `budget` slots. `cursor` is therefore a persistent iterator position:
    /// the caller passes back the returned value on the next slice and the walk
    /// resumes exactly where it stopped, spreading a full-table pass across many
    /// packet-loop ticks.
    ///
    /// Returns the next cursor to resume from. It returns 0 once the walk
    /// reaches the end of the LIVE EXTENT, i.e. a full-table cycle just
    /// completed — the caller uses that edge to pace the next cycle. A `cursor`
    /// past the current end (the live extent shrank since the last slice)
    /// restarts the cycle from 0.
    ///
    /// #6297: the cycle end is `slot_high_watermark` (`1 + the highest slot
    /// index the slab has ever handed out`), NOT `entries.capacity()`. The slab
    /// never shrinks, so after a session-count spike drains, `capacity()` stays
    /// at the doubled peak; walking to `capacity()` would re-scan tens of
    /// thousands of now-vacant slots every cycle. The watermark tracks the true
    /// live extent (always <= `capacity()`) and is >= 1 + every occupied slot
    /// index, so a shorter walk still visits every live session.
    ///
    /// The budget counts examined slab SLOTS (occupied or vacant), not just
    /// forward entries, so both the index scan and the per-entry callback cost
    /// are hard-bounded by `budget` regardless of the occupied/vacant mix.
    /// `f` is invoked only for occupied slots (at most `budget` times). No
    /// allocation, no atomics — a bounded index walk plus one `saturating_sub`
    /// per occupied slot.
    /// `iter_with_origin`, BUDGETED and RESUMABLE — the same cursor/budget
    /// contract as [`Self::iter_with_idle_budgeted`], for the same reason
    /// (#9327).
    ///
    /// The unbudgeted `iter_with_origin` walks the whole table and its caller
    /// then clones every peer-synced key into a `Vec`. Measured on this tree at
    /// `DEFAULT_MAX_SESSIONS/2`:
    ///
    /// ```text
    /// n=16384 finds-nothing  1.745 ms
    /// n=60000 finds-nothing  6.466 ms
    /// n=60000 all-stale     39.148 ms
    /// ```
    ///
    /// against the standard this crate sets for itself: `WORKER_COMMAND_DRAIN_BUDGET`
    /// is 256 and is justified against a ~1.97 ms RX-ring fill at 25 Gbps. The
    /// finds-nothing case is already at that fill time by 16k sessions, and the
    /// table bound is 131072. The epoch gate upstream bounds how OFTEN the
    /// sweep runs, not what one run costs, and a single refused cross-worker
    /// `DeleteSynced` — ordinary RG-activation churn — arms it.
    ///
    /// Budget counts examined slab SLOTS, occupied or vacant, so the walk is
    /// hard-bounded regardless of the occupied/vacant mix. Returns the next
    /// cursor, wrapping to 0 on cycle completion so the caller can detect
    /// "table fully walked".
    ///
    /// RESUMPTION IS APPROXIMATE, deliberately. Slots freed during a cycle can
    /// be reused below the cursor and are then not revisited until the next
    /// cycle. That is acceptable here and would not be for an expiry walk: this
    /// sweep is a convergence step whose miss is re-armed by the next epoch
    /// bump, and a session wrongly retained for one more cycle is the same
    /// state the pre-#9327 code held for the whole interval between bumps.
    pub fn iter_with_origin_budgeted(
        &self,
        cursor: usize,
        budget: usize,
        mut f: impl FnMut(&SessionKey, SessionOrigin),
    ) -> usize {
        let cap = self.slot_high_watermark.min(self.entries.capacity());
        if cap == 0 || budget == 0 {
            return 0;
        }
        let start = if cursor >= cap { 0 } else { cursor };
        let end = start.saturating_add(budget).min(cap);
        for idx in start..end {
            if let Some(record) = self.entries.get(idx) {
                f(&record.key, record.entry.origin);
            }
        }
        if end >= cap { 0 } else { end }
    }

    /// Exclusive upper bound on live slab slot indices for budgeted table walks
    /// (#6297, #19027). No occupied slot ever sits at or above this index.
    #[inline]
    pub fn slot_walk_bound(&self) -> usize {
        self.slot_high_watermark.min(self.entries.capacity())
    }

    /// Borrow one slab slot's session record by raw slot index without copying
    /// or allocating a table-sized scratch vector (#19027). Returns `None` for
    /// vacant or out-of-range slots.
    #[inline]
    pub fn slot_entry_with_origin(
        &self,
        slot: usize,
    ) -> Option<(&SessionKey, SessionDecision, &SessionMetadata, SessionOrigin)> {
        self.entries.get(slot).map(|record| {
            (
                &record.key,
                record.entry.decision,
                &record.entry.metadata,
                record.entry.origin,
            )
        })
    }

    pub fn iter_with_idle_budgeted(
        &self,
        cursor: usize,
        budget: usize,
        now_ns: u64,
        mut f: impl FnMut(&SessionKey, SessionDecision, &SessionMetadata, u64, SessionCounters, u64),
    ) -> usize {
        // #6297: bound the round-robin walk to the live-extent
        // high-watermark, NOT the monotonic `entries.capacity()`. The slab
        // never shrinks, so after a session-count spike drains, `capacity()`
        // stays at the doubled peak and this walk would re-visit tens of
        // thousands of now-vacant slots every 10s cycle. `slot_high_watermark`
        // is `1 + the highest slot the slab has ever handed out` (bumped on
        // every insert via `insert_record`, never shrunk on removal) and is
        // always <= `capacity()`, so the `min` is defensive. Because the
        // watermark is >= 1 + every OCCUPIED slot index, no live session is
        // ever above `cap` — a shorter walk can never skip an entry's
        // last_seen refresh (which would look idle and expire early).
        let cap = self.slot_high_watermark.min(self.entries.capacity());
        // Empty slab (no slot ever handed out) or a degenerate zero budget: no
        // progress, restart at 0 so the caller never gets wedged at a stale
        // non-zero cursor.
        if cap == 0 || budget == 0 {
            return 0;
        }
        // A cursor past the end (the live extent shrank below a saved cursor,
        // or a stale save) restarts the cycle from the top rather than
        // skipping the whole table.
        let start = if cursor >= cap { 0 } else { cursor };
        let end = start.saturating_add(budget).min(cap);
        for idx in start..end {
            if let Some(record) = self.entries.get(idx) {
                let entry = &record.entry;
                let idle_ns = now_ns.saturating_sub(entry.effective_last_seen_ns());
                // #8125: the entry's OWN window, so the refresh can correct the
                // `Timeout:` column the publisher stamped with a constant. Read
                // here rather than looked up again by the callback: the walk
                // already holds the entry, and a second lookup by key could
                // observe a different entry than the one being refreshed.
                f(
                    &record.key,
                    entry.decision,
                    &entry.metadata,
                    idle_ns,
                    entry.counters,
                    entry.expires_after_ns,
                );
            }
        }
        // Wrap to 0 on cycle completion so the caller can detect "table fully
        // walked" and pace the next cycle to the freshness window.
        if end >= cap { 0 } else { end }
    }

    /// #9856: budgeted, resumable owner-RG export walk with the kick-epoch
    /// predicate — same cursor/budget contract as
    /// [`Self::iter_with_idle_budgeted`]: `budget` counts examined slab
    /// SLOTS (occupied or vacant), the callback fires only for entries
    /// satisfying the export predicate below. The callback returns false to
    /// stop at the current slot (backpressure: the failed slot becomes the
    /// next cursor); the walk returns [`ExportWalkOutcome`] (`ResumeAt` or
    /// `Complete`), so stop-at-0 never reads as completion.
    ///
    /// The predicate is `forward_export_candidates_for_owner_rgs` evaluated
    /// per entry plus `install_epoch <= kick_epoch`: owner-RG membership
    /// (via `metadata.owner_rg_id`, which the index key always equals —
    /// every index mutation pairs with the metadata write: install,
    /// update/refresh reindex, remove; demote touches neither), forward,
    /// locally-held, non-seed, non-worker-replica, non-TUN-origin,
    /// disposition in {ForwardCandidate, FabricRedirect, NoRoute,
    /// MissingNeighbor}.
    /// Unlike the refresh/sweep precedents, resumption is EXACT for the
    /// stated set, not deliberately approximate: a slot reused below the
    /// cursor holds a new incarnation with a higher epoch, so the epoch
    /// conjunct skips it by construction (post-M1 epochs are write-once).
    /// The contract is "every session that existed at the kick", evaluated
    /// with visit-time attributes (§3e(b)).
    pub fn iter_export_budgeted(
        &self,
        cursor: usize,
        budget: usize,
        kick_epoch: u64,
        owner_rgs: &[i32],
        mut f: impl FnMut(&SessionKey, SessionDecision, &SessionMetadata, SessionOrigin) -> bool,
    ) -> ExportWalkOutcome {
        use self::ExportWalkOutcome::*;
        let cap = self.slot_high_watermark.min(self.entries.capacity());
        if cap == 0 || budget == 0 {
            return Complete;
        }
        let start = if cursor >= cap { 0 } else { cursor };
        let end = start.saturating_add(budget).min(cap);
        for idx in start..end {
            if let Some(record) = self.entries.get(idx) {
                let entry = &record.entry;
                if entry.install_epoch > kick_epoch {
                    continue;
                }
                if !owner_rgs.contains(&entry.metadata.owner_rg_id) {
                    continue;
                }
                if self.demoted_owner_rgs.contains(&entry.metadata.owner_rg_id) {
                    continue;
                }
                if entry.metadata.is_reverse
                    || entry.origin == SessionOrigin::WorkerLocalImport
                    || entry.origin.is_transient_local_seed()
                    || entry.origin.is_local_tun_origin()
                {
                    continue;
                }
                if !matches!(
                    entry.decision.resolution.disposition,
                    ForwardingDisposition::ForwardCandidate
                        | ForwardingDisposition::FabricRedirect
                        | ForwardingDisposition::NoRoute
                        | ForwardingDisposition::MissingNeighbor
                ) {
                    continue;
                }
                if !f(&record.key, entry.decision, &entry.metadata, entry.origin) {
                    return ResumeAt(idx);
                }
            }
        }
        if end >= cap { Complete } else { ResumeAt(end) }
    }
}

/// #15087: upper bound on slab records one fragment probe re-derives before
/// deferring to the bucket's per-protocol counts. Any constant works for
/// correctness (the counts decide); 8 keeps the common live-member case to
/// a handful of slab reads while making the worst case independent of the
/// same-destination session count.
const L3_PROBE_SCAN_BUDGET: usize = 8;

/// #15087: O(1) fragment-gate probe over one L3 bucket. See
/// `reverse_nat_fragment_requires_translation` for the contract. Split out
/// as a free function over a record-accessor closure so the count/drift
/// logic is unit-testable without a full `SessionTable`.
///
/// `get_record(handle)` must return the CURRENT slab record for `handle`
/// (or `None` for a stale handle). The probe never trusts a stored bucket
/// identity: every visited member's reverse key is re-derived from its
/// live record, exactly as the pre-#15087 full scan did.
pub(super) fn probe_l3_reverse_bucket<'a, G, F>(
    bucket: &L3ReverseBucket,
    index_key: &L3ReverseKey,
    reply_key: &L3ReverseKey,
    reply_routing_domain: u32,
    now_ns: u64,
    mut get_record: G,
    egress_routing_domain: F,
) -> bool
where
    G: FnMut(u32) -> Option<&'a SessionRecord>,
    F: Fn(i32) -> u32,
{
    let exact = reply_key.protocol != SHIM_PROTO_FRAGMENT_NO_L4;
    let counted = if exact {
        bucket.count_for(reply_key.protocol)
    } else {
        bucket.total()
    };
    if counted == 0 {
        return false;
    }
    let mut live_candidate = false;
    let mut visited: u32 = 0;
    let mut counted_visited: u32 = 0;
    for &handle in bucket.handles.iter().take(L3_PROBE_SCAN_BUDGET) {
        visited += 1;
        let Some(record) = get_record(handle) else {
            continue;
        };
        let entry = &record.entry;
        let Some(forward_reply_key) = l3_reverse_key_for_forward(&record.key, entry.decision.nat)
        else {
            continue;
        };
        // #20522: in exact-protocol mode `counted` is `bucket.count_for(proto)`,
        // so `counted_visited` must only count visited forward members matching
        // that protocol. Counting all protocols let an over-budget mixed bucket
        // (e.g. 9 TCP + 1 unvisited live UDP) saturate `counted_visited >= counted`
        // and fail open with `false` while the live UDP member sat unvisited.
        if !entry.metadata.is_reverse
            && l3_reverse_fragment_index_key(forward_reply_key) == *index_key
            && (!exact || forward_reply_key.protocol == reply_key.protocol)
        {
            counted_visited += 1;
        }
        if entry.metadata.is_reverse
            || l3_reverse_fragment_index_key(forward_reply_key) != *index_key
            || (exact && forward_reply_key.protocol != reply_key.protocol)
            || entry.is_idle_crossed(now_ns)
        {
            continue;
        }
        live_candidate = true;
        if egress_routing_domain(entry.decision.resolution.egress_ifindex) == reply_routing_domain {
            return true;
        }
        // NOTE (#11061 R3): no quarantine skip here on purpose, exactly as
        // the pre-#15087 scan: a quarantined-domain tail takes the same
        // live-candidate path (TRUE via `live_candidate` below).
    }
    if live_candidate {
        return true;
    }
    // Presence fallback: counts claim matching members the bounded walk did
    // not prove live. Answer TRUE (fail closed) ONLY when the walk is
    // consistent with counts — every visited member re-derived into this
    // bucket, so `counted_visited <= counted` must hold with equality iff
    // the walk visited every counted member. If the walk visited ALL
    // members (`visited == bucket size`) and found none live, counts are
    // proven complete and the answer is exactly FALSE. If unvisited
    // members remain, at least one counted member is unexamined; it may
    // be live (sessions only leave the bucket via GC-timed removal, and
    // expiry is a per-record deadline the counts cannot see), so the
    // fail-closed answer is TRUE. Count DRIFT (visited members re-deriving
    // OUTSIDE this bucket, i.e. `counted_visited` under-counting visited
    // members that no longer belong here) means the counts describe a
    // stale membership; unvisited members are then just as suspect, and
    // TRUE remains the fail-closed answer.
    let visited_all = visited as usize >= bucket.handles.len();
    if visited_all && counted_visited >= counted {
        // Walk examined every member the counts can describe and found
        // none live-matching: exact FALSE.
        return false;
    }
    if counted > counted_visited {
        // Unvisited counted members remain (or counts drifted upward):
        // presence of a possibly-live matching member -> fail closed.
        return true;
    }
    false
}

#[cfg(test)]
mod export_unresolved_sessions_10790_tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn key(src_port: u16) -> SessionKey {
        SessionKey {
            addr_family: libc::AF_INET as u8,
            protocol: PROTO_TCP,
            src_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            dst_ip: IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            src_port,
            dst_port: 443,
            discriminator: Default::default(),
            routing_domain: 0,
        }
    }

    fn metadata() -> SessionMetadata {
        SessionMetadata { peer_egress_ifindex: None, forward_wire_alias_origin: false, ingress_zone: 1,
        egress_zone: 2,
        ingress_zone_check: 0,
        egress_zone_check: 0,
        ingress_ifindex: 0,
        ingress_vlan_id: 0,
        forward_ingress_vlan_id: None,
        owner_rg_id: 1,
        fabric_ingress: false,
        is_reverse: false,
        nat64_reverse: None,
        log_session_init: false,
        log_session_close: false,
        policy_id: 0,
        inactivity_timeout_ns: None,
        policy_counter_idx: 0,
        policy_counter: None,
        nat_scope_ifindex: None, }
    }

    fn decision(disposition: ForwardingDisposition, egress_ifindex: i32) -> SessionDecision {
        let forwardable = egress_ifindex > 0;
        SessionDecision {
            resolution: ForwardingResolution {
                disposition,
                local_ifindex: 0,
                egress_ifindex,
                tx_ifindex: egress_ifindex,
                tunnel_endpoint_id: 0,
                next_hop: forwardable.then_some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
                neighbor_mac: (disposition == ForwardingDisposition::ForwardCandidate)
                    .then_some([0, 1, 2, 3, 4, 5]),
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

    #[test]
    fn owner_export_retains_imported_noroute_and_missing_neighbor_sessions_10790() {
        let mut sessions = SessionTable::new();
        let key_forward = key(41001);
        let key_no_route = key(41002);
        let key_missing_neighbor = key(41003);
        let key_policy_denied = key(41004);
        for (key, resolution) in [
            (
                key_forward.clone(),
                decision(ForwardingDisposition::ForwardCandidate, 12),
            ),
            (
                key_no_route.clone(),
                decision(ForwardingDisposition::NoRoute, 0),
            ),
            (
                key_missing_neighbor.clone(),
                decision(ForwardingDisposition::MissingNeighbor, 12),
            ),
            (
                key_policy_denied.clone(),
                decision(ForwardingDisposition::PolicyDenied, 0),
            ),
        ] {
            assert!(sessions.install_with_protocol_with_origin(
                key,
                resolution,
                metadata(),
                SessionOrigin::SyncImport,
                1_000,
                PROTO_TCP,
                0,
            ));
        }

        let mut exported = Vec::new();
        assert_eq!(
            sessions.iter_export_budgeted(0, 16, u64::MAX, &[1], |key, _, _, _| {
                exported.push(key.clone());
                true
            },),
            ExportWalkOutcome::Complete
        );
        assert!(
            exported.contains(&key_forward),
            "forwardable imports remain exported"
        );
        assert!(
            exported.contains(&key_no_route),
            "NoRoute import is authoritative shared state and must survive BulkEnd"
        );
        assert!(
            exported.contains(&key_missing_neighbor),
            "MissingNeighbor import must be re-exported while neighbor resolution is pending"
        );
        assert!(
            !exported.contains(&key_policy_denied),
            "terminal policy denials are not authoritative forwarding sessions"
        );
    }

    // #13683: the bulk export admits NoRoute/MissingNeighbor rows, so a
    // terminal removal inside the export window must harvest a tombstone
    // for them too; otherwise the peer keeps a zombie. `remove_entry`
    // previously admitted only ForwardCandidate/FabricRedirect.
    #[test]
    fn terminal_removal_harvests_tombstones_for_exportable_dispositions_13683() {
        for disposition in [
            ForwardingDisposition::ForwardCandidate,
            ForwardingDisposition::FabricRedirect,
            ForwardingDisposition::NoRoute,
            ForwardingDisposition::MissingNeighbor,
        ] {
            let mut sessions = SessionTable::new();
            let egress = if disposition == ForwardingDisposition::NoRoute {
                0
            } else {
                12
            };
            let key = key(42001);
            assert!(sessions.install_with_protocol_with_origin(
                key.clone(),
                decision(disposition, egress),
                metadata(),
                SessionOrigin::SyncImport,
                1_000,
                PROTO_TCP,
                0,
            ));
            let kick_epoch = sessions.current_epoch();
            sessions.delete(&key);
            let mut harvested = Vec::new();
            assert!(
                sessions.take_tombstones_for_export(kick_epoch, &[1], |tombstone| {
                    harvested.push((
                        tombstone.key.clone(),
                        tombstone.decision.resolution.disposition,
                    ));
                    true
                })
            );
            assert_eq!(
                harvested,
                vec![(key, disposition)],
                "terminal removal of a {disposition:?} export row must yield its tombstone"
            );
            // Drain-once: a second take must see nothing (no double-close).
            let mut again = Vec::new();
            assert!(
                sessions.take_tombstones_for_export(kick_epoch, &[1], |tombstone| {
                    again.push(tombstone.key.clone());
                    true
                })
            );
            assert!(again.is_empty(), "tombstone must drain exactly once");
        }
    }

    #[test]
    fn terminal_removal_of_policy_denied_harvests_no_tombstone_13683() {
        let mut sessions = SessionTable::new();
        let key = key(42002);
        assert!(sessions.install_with_protocol_with_origin(
            key.clone(),
            decision(ForwardingDisposition::PolicyDenied, 0),
            metadata(),
            SessionOrigin::SyncImport,
            1_000,
            PROTO_TCP,
            0,
        ));
        let kick_epoch = sessions.current_epoch();
        sessions.delete(&key);
        let mut harvested = Vec::new();
        assert!(
            sessions.take_tombstones_for_export(kick_epoch, &[1], |tombstone| {
                harvested.push(tombstone.key.clone());
                true
            })
        );
        assert!(
            harvested.is_empty(),
            "PolicyDenied is not export-visible and must not tombstone"
        );
    }
}
