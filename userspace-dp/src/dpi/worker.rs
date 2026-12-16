//! Per-worker lock-free DPI flow tracker (`DpiWorkerState`).
//!
//! Ownership invariant: each worker thread owns its own `DpiWorkerState`
//! exclusively. No mutex, no `RwLock`, and no cross-worker atomics exist on
//! the packet inspection path. Memory is pre-allocated into a fixed-size
//! power-of-two table so inspecting packets performs ZERO heap allocations.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use super::dissectors::{DissectResult, extract_quic_initial_crypto_frames};
use super::reassembly::{
    HandshakeReasmPool, NO_REASM_SLOT, ReasmMode, TlsStreamOutcome, dissect_quic_crypto_stream,
    dissect_tls_stream, is_tls_record_prefix,
};
use super::{
    DpiCatalog, DpiClassificationState, DpiVerdict, DpiWorkerStats, InlineHostBuf, L7Proto,
    inspect_l4_payload,
};

const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;

/// Cold-path (~1 Hz) per-worker DPI telemetry hub read by `Coordinator::dpi_status`.
/// Never touched on the packet fast path; workers publish a copy of their local
/// plain `u64` counters on the periodic housekeeping/telemetry tick.
static WORKER_DPI_TELEMETRY: OnceLock<Mutex<BTreeMap<u32, DpiWorkerStats>>> = OnceLock::new();

/// Cold-path counter of sessions imported via HA session sync with a peer-resolved
/// `app_id != 0`. Incremented only on the control/sync socket path (never on the
/// packet fast path).
static HA_SYNCED_DPI_SEEDS_TOTAL: AtomicU64 = AtomicU64::new(0);

pub(crate) fn note_ha_synced_dpi_seed() {
    HA_SYNCED_DPI_SEEDS_TOTAL.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn publish_worker_stats(worker_id: u32, stats: &DpiWorkerStats) {
    let hub = WORKER_DPI_TELEMETRY.get_or_init(|| Mutex::new(BTreeMap::new()));
    let mut guard = hub.lock().unwrap_or_else(|e| e.into_inner());
    guard.insert(worker_id, *stats);
}

pub(crate) fn aggregate_worker_stats() -> DpiWorkerStats {
    let mut total = DpiWorkerStats::default();
    if let Some(hub) = WORKER_DPI_TELEMETRY.get() {
        let guard = hub.lock().unwrap_or_else(|e| e.into_inner());
        for stats in guard.values() {
            total.accumulate(stats);
        }
    }
    total.flows_seeded_from_ha_sync = total
        .flows_seeded_from_ha_sync
        .saturating_add(HA_SYNCED_DPI_SEEDS_TOTAL.load(Ordering::Relaxed));
    total
}

/// Default per-worker DPI flow slot capacity (power of two).
/// 4096 slots * 296 bytes = ~1.16 MiB per worker — fixed slab, zero hot-path allocs.
pub(crate) const DEFAULT_DPI_WORKER_SLOTS: usize = 4096;
const MAX_PROBE_DIST: usize = 8;

/// Compact per-flow DPI state stored inline in the owning worker's slab.
#[derive(Clone, Copy, Debug)]
struct DpiFlowSlot {
    /// Session identifier (`0` = empty slot).
    session_id: u64,
    /// Monotonic touch sequence for LRU-style slot reclamation within a probe bucket.
    last_touch: u64,
    bytes_inspected: u32,
    reasm_gen: u32,
    app_id: u16,
    category_id: u16,
    /// Index into `DpiWorkerState::reasm` (`NO_REASM_SLOT` = none, #19976).
    reasm_idx: u16,
    packets_inspected: u8,
    state: DpiClassificationState,
    proto: L7Proto,
    /// True when the flow was provisionally admitted pending L7 AppID resolution
    /// for a `dynamic-application` / `application-category` policy.
    pending_appid: bool,
    host: InlineHostBuf,
}

const _: () = assert!(std::mem::align_of::<DpiFlowSlot>() == 8);
const _: () = assert!(std::mem::size_of::<DpiFlowSlot>() <= 296);

impl Default for DpiFlowSlot {
    fn default() -> Self {
        Self {
            session_id: 0,
            last_touch: 0,
            bytes_inspected: 0,
            reasm_gen: 0,
            app_id: 0,
            category_id: 0,
            reasm_idx: NO_REASM_SLOT,
            packets_inspected: 0,
            state: DpiClassificationState::None,
            proto: L7Proto::Unknown,
            pending_appid: false,
            host: InlineHostBuf::empty(),
        }
    }
}

/// Outcome returned by [`DpiWorkerState::inspect_packet`] on the fast path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DpiPacketOutcome {
    /// DPI is disabled in the active snapshot (single predicted branch).
    Disabled,
    /// Session already finalized (classified or budget exhausted) — payload
    /// inspection was skipped completely.
    AlreadyFinalized {
        app_id: u16,
        category_id: u16,
        proto: L7Proto,
        host: InlineHostBuf,
    },
    /// Still within inspection budget; no final L7 verdict yet.
    StillPending {
        packets_inspected: u8,
        pending_appid: bool,
    },
    /// Classification just finalized on THIS packet (either L7 identified or
    /// inspection budget exhausted -> `Unknown`). Caller must perform atomic
    /// late-binding policy/CoS/PBR re-evaluation and restamp conntrack / HA sync.
    FinalizedNow {
        verdict: DpiVerdict,
        was_pending_appid: bool,
    },
}

/// Per-worker lock-free DPI tracker.
pub(crate) struct DpiWorkerState {
    slots: Vec<DpiFlowSlot>,
    mask: usize,
    touch_seq: u64,
    reasm: HandshakeReasmPool,
    /// #20167: admitted non-dynamic security-policy CoS overrides bound by
    /// `session_id` at admission (immune to positional `policy_counter_idx`
    /// churn across commits and dynamic-app CoS theft).
    policy_cos_overrides: rustc_hash::FxHashMap<u64, (Option<u8>, Option<u8>)>,
    /// #20177: one-shot HA-synced CoS rehydration cache (including `(None, None)`
    /// misses) keyed by `session_id` so non-CoS finalized flows never re-walk
    /// policy per packet or emit duplicate HA deltas.
    rehydrated_cos_overrides: rustc_hash::FxHashMap<u64, (Option<u8>, Option<u8>)>,
    /// #20035: observed SNI / HTTP Host retained per `session_id` (only when
    /// non-empty) so config-commit revalidation accurately preserves or revokes
    /// `sni:`/`host:`-permitted flows.
    observed_hosts: rustc_hash::FxHashMap<u64, InlineHostBuf>,
    pub(crate) stats: DpiWorkerStats,
}

impl Default for DpiWorkerState {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_DPI_WORKER_SLOTS)
    }
}

impl DpiWorkerState {
    pub(crate) fn with_capacity(requested: usize) -> Self {
        let cap = requested.max(16).next_power_of_two();
        let reasm_cap = (cap / 32).clamp(8, 64);
        Self {
            slots: vec![DpiFlowSlot::default(); cap],
            mask: cap - 1,
            touch_seq: 0,
            reasm: HandshakeReasmPool::with_capacity(reasm_cap),
            policy_cos_overrides: rustc_hash::FxHashMap::default(),
            rehydrated_cos_overrides: rustc_hash::FxHashMap::default(),
            observed_hosts: rustc_hash::FxHashMap::default(),
            stats: DpiWorkerStats::default(),
        }
    }

    #[inline]
    fn hash_slot(&self, session_id: u64) -> usize {
        // Fibonacci hash mix for well-distributed bucket starts.
        let mixed = session_id.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        ((mixed >> 32) as usize) & self.mask
    }

    /// Look up existing slot index for `session_id`.
    #[inline]
    fn find_slot(&self, session_id: u64) -> Option<usize> {
        let start = self.hash_slot(session_id);
        for d in 0..MAX_PROBE_DIST {
            let idx = (start + d) & self.mask;
            let sid = self.slots[idx].session_id;
            if sid == session_id {
                return Some(idx);
            }
            if sid == 0 {
                return None;
            }
        }
        None
    }

    /// Find or claim a slot for `session_id` without heap allocation.
    /// Evicts a finalized or oldest slot in the probe window when full.
    fn find_or_alloc_slot(&mut self, session_id: u64) -> Option<usize> {
        let start = self.hash_slot(session_id);
        let mut empty_idx: Option<usize> = None;
        let mut oldest_final_idx: Option<(usize, u64)> = None;
        let mut oldest_any_idx: Option<(usize, u64)> = None;

        for d in 0..MAX_PROBE_DIST {
            let idx = (start + d) & self.mask;
            let slot = &self.slots[idx];
            if slot.session_id == session_id {
                return Some(idx);
            }
            if slot.session_id == 0 {
                if empty_idx.is_none() {
                    empty_idx = Some(idx);
                }
                break;
            }
            if slot.state.is_finalized() {
                if oldest_final_idx.is_none_or(|(_, t)| slot.last_touch < t) {
                    oldest_final_idx = Some((idx, slot.last_touch));
                }
            }
            if oldest_any_idx.is_none_or(|(_, t)| slot.last_touch < t) {
                oldest_any_idx = Some((idx, slot.last_touch));
            }
        }

        let target = empty_idx
            .or_else(|| oldest_final_idx.map(|(i, _)| i))
            .or_else(|| oldest_any_idx.map(|(i, _)| i));
        let Some(idx) = target else {
            self.stats.table_capacity_skips = self.stats.table_capacity_skips.saturating_add(1);
            return None;
        };
        // Release any handshake reassembly buffer held by an evicted slot.
        let prev = self.slots[idx];
        if prev.session_id != 0 && prev.reasm_idx != NO_REASM_SLOT {
            self.reasm
                .release(prev.reasm_idx, prev.reasm_gen, prev.session_id);
        }
        self.touch_seq = self.touch_seq.wrapping_add(1);
        self.slots[idx] = DpiFlowSlot {
            session_id,
            last_touch: self.touch_seq,
            bytes_inspected: 0,
            reasm_gen: 0,
            app_id: 0,
            category_id: 0,
            reasm_idx: NO_REASM_SLOT,
            packets_inspected: 0,
            state: DpiClassificationState::Pending,
            proto: L7Proto::Unknown,
            pending_appid: false,
            host: InlineHostBuf::empty(),
        };
        Some(idx)
    }

    /// Clear a slot when its session closes/expires using backward-shift deletion
    /// so open-addressing probe chains for displaced entries remain intact.
    pub(crate) fn remove_session(&mut self, session_id: u64) {
        if session_id == 0 {
            return;
        }
        if !self.policy_cos_overrides.is_empty() {
            self.policy_cos_overrides.remove(&session_id);
        }
        if !self.rehydrated_cos_overrides.is_empty() {
            self.rehydrated_cos_overrides.remove(&session_id);
        }
        if !self.observed_hosts.is_empty() {
            self.observed_hosts.remove(&session_id);
        }
        let Some(mut hole) = self.find_slot(session_id) else {
            return;
        };
        let removed = self.slots[hole];
        if removed.reasm_idx != NO_REASM_SLOT {
            self.reasm
                .release(removed.reasm_idx, removed.reasm_gen, removed.session_id);
        }
        self.slots[hole] = DpiFlowSlot::default();
        let mut scan = (hole + 1) & self.mask;
        for _ in 0..self.slots.len() {
            let cand_sid = self.slots[scan].session_id;
            if cand_sid == 0 {
                break;
            }
            let home = self.hash_slot(cand_sid);
            let dist_cand = scan.wrapping_sub(home) & self.mask;
            let dist_hole = hole.wrapping_sub(home) & self.mask;
            if dist_hole < dist_cand {
                self.slots[hole] = self.slots[scan];
                self.slots[scan] = DpiFlowSlot::default();
                hole = scan;
            }
            scan = (scan + 1) & self.mask;
        }
    }

    /// #20167: persist an admitted non-dynamic security-policy CoS override.
    #[inline]
    pub(crate) fn set_policy_cos_override(
        &mut self,
        session_id: u64,
        cos: (Option<u8>, Option<u8>),
    ) {
        if session_id != 0 && (cos.0.is_some() || cos.1.is_some()) {
            self.policy_cos_overrides.insert(session_id, cos);
        }
    }

    /// #20167: read an admitted non-dynamic security-policy CoS override.
    #[inline]
    pub(crate) fn policy_cos_override(&self, session_id: u64) -> Option<(Option<u8>, Option<u8>)> {
        if self.policy_cos_overrides.is_empty() || session_id == 0 {
            return None;
        }
        self.policy_cos_overrides.get(&session_id).copied()
    }

    /// #20177: record the one-shot HA CoS rehydration outcome (including `(None, None)`).
    #[inline]
    pub(crate) fn set_rehydrated_cos_override(
        &mut self,
        session_id: u64,
        cos: (Option<u8>, Option<u8>),
    ) {
        if session_id != 0 {
            self.rehydrated_cos_overrides.insert(session_id, cos);
        }
    }

    /// #20177: check whether HA CoS rehydration already ran for `session_id`.
    #[inline]
    pub(crate) fn rehydrated_cos_override(
        &self,
        session_id: u64,
    ) -> Option<(Option<u8>, Option<u8>)> {
        if self.rehydrated_cos_overrides.is_empty() || session_id == 0 {
            return None;
        }
        self.rehydrated_cos_overrides.get(&session_id).copied()
    }

    /// #20035: retain the observed SNI / HTTP Host for `session_id`.
    #[inline]
    pub(crate) fn set_observed_host(&mut self, session_id: u64, host: InlineHostBuf) {
        if session_id != 0 && !host.is_empty() {
            self.observed_hosts.insert(session_id, host);
        }
    }

    /// #20035: recover the observed SNI / HTTP Host for `session_id`, if any.
    #[inline]
    pub(crate) fn observed_host(&self, session_id: u64) -> InlineHostBuf {
        if !self.observed_hosts.is_empty() && session_id != 0 {
            if let Some(h) = self.observed_hosts.get(&session_id) {
                return *h;
            }
        }
        if session_id != 0 {
            if let Some(idx) = self.find_slot(session_id) {
                return self.slots[idx].host;
            }
        }
        InlineHostBuf::empty()
    }

    /// Look up the resolved L7 `(app_id, category_id, proto, host)` for a session.
    #[cfg(test)]
    #[inline]
    pub(crate) fn flow_classification(
        &self,
        session_id: u64,
    ) -> Option<(u16, u16, L7Proto, InlineHostBuf, DpiClassificationState)> {
        let idx = self.find_slot(session_id)?;
        let slot = &self.slots[idx];
        Some((
            slot.app_id,
            slot.category_id,
            slot.proto,
            slot.host,
            slot.state,
        ))
    }

    /// Fast-path packet inspection entry point (standalone wrapper assuming no
    /// pre-existing `SessionEntry` finalized state).
    #[cfg(test)]
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn inspect_packet(
        &mut self,
        catalog: &DpiCatalog,
        session_id: u64,
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        l4_payload: &[u8],
        pending_appid: bool,
    ) -> DpiPacketOutcome {
        self.inspect_packet_with_session_state(
            catalog,
            session_id,
            0,
            false,
            ip_proto,
            src_port,
            dst_port,
            l4_payload,
            pending_appid,
        )
    }

    /// Fast-path packet inspection entry point backed by authoritative per-session
    /// DPI state stored directly on `SessionEntry` (zero global locks, survives
    /// worker-cache eviction and split-RSS/HA failover cleanly).
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn inspect_packet_with_session_state(
        &mut self,
        catalog: &DpiCatalog,
        session_id: u64,
        session_app_id: u16,
        session_dpi_finalized: bool,
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        l4_payload: &[u8],
        pending_appid: bool,
    ) -> DpiPacketOutcome {
        // Single predicted-not-taken branch when DPI is disabled.
        if !catalog.enabled {
            return DpiPacketOutcome::Disabled;
        }
        // Authoritative SessionEntry bypass: if the session is already finalized
        // (locally classified, budget-exhausted, or HA-synced with a peer app_id),
        // skip payload inspection immediately with ZERO global locks — even after
        // >4096-slot worker cache eviction or cross-worker RSS movement.
        if session_dpi_finalized || session_app_id != 0 {
            self.stats.flows_bypassed_finalized =
                self.stats.flows_bypassed_finalized.saturating_add(1);
            return DpiPacketOutcome::AlreadyFinalized {
                app_id: session_app_id,
                category_id: catalog.category_id_for_app(session_app_id),
                proto: L7Proto::Unknown,
                host: InlineHostBuf::empty(),
            };
        }
        if session_id == 0 {
            return DpiPacketOutcome::StillPending {
                packets_inspected: 0,
                pending_appid,
            };
        }

        // Fast check for already-finalized elephant flows (zero payload work).
        if let Some(idx) = self.find_slot(session_id) {
            let slot = &mut self.slots[idx];
            if slot.state.is_finalized() {
                self.touch_seq = self.touch_seq.wrapping_add(1);
                slot.last_touch = self.touch_seq;
                self.stats.flows_bypassed_finalized =
                    self.stats.flows_bypassed_finalized.saturating_add(1);
                return DpiPacketOutcome::AlreadyFinalized {
                    app_id: slot.app_id,
                    category_id: slot.category_id,
                    proto: slot.proto,
                    host: slot.host,
                };
            }
            if pending_appid {
                slot.pending_appid = true;
            }
            // #19979: Payload-less packets (bare TCP SYN/SYN-ACK/ACK/window-update)
            // must NOT refresh `last_touch` (preventing bare-ACK tricklers from
            // pinning slots forever) and must NOT consume `packets_inspected`.
            if l4_payload.is_empty() {
                return DpiPacketOutcome::StillPending {
                    packets_inspected: slot.packets_inspected,
                    pending_appid: slot.pending_appid,
                };
            }
            self.touch_seq = self.touch_seq.wrapping_add(1);
            slot.last_touch = self.touch_seq;
            return self.inspect_slot(catalog, idx, ip_proto, src_port, dst_port, l4_payload);
        }

        // #19979: Never allocate a `DpiFlowSlot` on payload-less packets — even
        // when `pending_appid == true` (`SessionEntry` already persists
        // `pending_appid`), preventing bare TCP SYN floods from churning the
        // 4096-slot table and evicting `HandshakeReasmPool` buffers.
        if l4_payload.is_empty() {
            return DpiPacketOutcome::StillPending {
                packets_inspected: 0,
                pending_appid,
            };
        }

        let Some(idx) = self.find_or_alloc_slot(session_id) else {
            return DpiPacketOutcome::StillPending {
                packets_inspected: 0,
                pending_appid,
            };
        };
        self.slots[idx].pending_appid = pending_appid;
        self.inspect_slot(catalog, idx, ip_proto, src_port, dst_port, l4_payload)
    }

    fn inspect_slot(
        &mut self,
        catalog: &DpiCatalog,
        idx: usize,
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        l4_payload: &[u8],
    ) -> DpiPacketOutcome {
        if l4_payload.is_empty() {
            let slot = &self.slots[idx];
            return DpiPacketOutcome::StillPending {
                packets_inspected: slot.packets_inspected,
                pending_appid: slot.pending_appid,
            };
        }

        // #19636: Clamp the submitted payload slice to the remaining per-flow
        // byte budget BEFORE accounting and dissection so neither counters nor
        // dissectors exceed catalog.max_bytes.
        let remaining_bytes = catalog
            .max_bytes
            .saturating_sub(self.slots[idx].bytes_inspected) as usize;
        let inspect_slice = if l4_payload.len() > remaining_bytes {
            &l4_payload[..remaining_bytes]
        } else {
            l4_payload
        };
        let payload_len = inspect_slice.len() as u32;
        self.slots[idx].packets_inspected = self.slots[idx].packets_inspected.saturating_add(1);
        self.slots[idx].bytes_inspected =
            self.slots[idx].bytes_inspected.saturating_add(payload_len);

        self.stats.packets_inspected = self.stats.packets_inspected.saturating_add(1);
        self.stats.bytes_inspected = self
            .stats
            .bytes_inspected
            .saturating_add(u64::from(payload_len));

        // Run payload dissectors (with bounded zero-alloc TLS/QUIC ClientHello
        // reassembly for split handshakes, #19976).
        let verdict = if !inspect_slice.is_empty() {
            self.dissect_and_resolve(catalog, idx, ip_proto, src_port, dst_port, inspect_slice)
        } else {
            DpiVerdict::default()
        };

        let slot = &mut self.slots[idx];
        if !verdict.host.is_empty() {
            slot.host = verdict.host;
        }
        if verdict.app_id != 0 {
            slot.app_id = verdict.app_id;
            slot.category_id = verdict.category_id;
            slot.proto = verdict.proto;
        }

        let budget_exhausted = slot.packets_inspected >= catalog.max_packets
            || slot.bytes_inspected >= catalog.max_bytes;

        if verdict.finalized || budget_exhausted {
            let reasm_idx = slot.reasm_idx;
            let reasm_gen = slot.reasm_gen;
            let sid = slot.session_id;
            slot.reasm_idx = NO_REASM_SLOT;
            slot.reasm_gen = 0;
            let was_pending_appid = slot.pending_appid;
            slot.pending_appid = false;
            if slot.app_id != 0 {
                slot.state = DpiClassificationState::Classified;
                self.stats.flows_classified = self.stats.flows_classified.saturating_add(1);
                if verdict.custom_match {
                    self.stats.custom_signature_hits =
                        self.stats.custom_signature_hits.saturating_add(1);
                }
                let p_idx = slot.proto.index();
                if p_idx < L7Proto::COUNT {
                    self.stats.per_proto_flows[p_idx] =
                        self.stats.per_proto_flows[p_idx].saturating_add(1);
                }
            } else {
                slot.state = DpiClassificationState::FinalizedUnknown;
                self.stats.flows_unknown_final = self.stats.flows_unknown_final.saturating_add(1);
                if budget_exhausted {
                    self.stats.flows_budget_exhausted =
                        self.stats.flows_budget_exhausted.saturating_add(1);
                }
            }
            let out_verdict = DpiVerdict {
                proto: slot.proto,
                app_id: slot.app_id,
                category_id: slot.category_id,
                finalized: true,
                custom_match: verdict.custom_match,
                host: slot.host,
            };
            if reasm_idx != NO_REASM_SLOT {
                self.reasm.release(reasm_idx, reasm_gen, sid);
            }
            return DpiPacketOutcome::FinalizedNow {
                verdict: out_verdict,
                was_pending_appid,
            };
        }

        DpiPacketOutcome::StillPending {
            packets_inspected: slot.packets_inspected,
            pending_appid: slot.pending_appid,
        }
    }

    fn dissect_and_resolve(
        &mut self,
        catalog: &DpiCatalog,
        idx: usize,
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        inspect_slice: &[u8],
    ) -> DpiVerdict {
        let sid = self.slots[idx].session_id;
        let reasm_idx = self.slots[idx].reasm_idx;
        let reasm_gen = self.slots[idx].reasm_gen;
        let touch = self.slots[idx].last_touch;

        // 1. Continue in-progress handshake reassembly when already active (#19976).
        if reasm_idx != NO_REASM_SLOT {
            if let Some(rslot) = self.reasm.get_mut(reasm_idx, reasm_gen, sid, touch) {
                match (ip_proto, rslot.mode) {
                    (PROTO_TCP, ReasmMode::TlsStream) => {
                        let stream = rslot.append_tls(inspect_slice);
                        match dissect_tls_stream(stream) {
                            TlsStreamOutcome::Complete(res) => {
                                let verdict =
                                    catalog.resolve_verdict(&res, ip_proto, dst_port, stream);
                                self.slots[idx].reasm_idx = NO_REASM_SLOT;
                                self.slots[idx].reasm_gen = 0;
                                self.reasm.release(reasm_idx, reasm_gen, sid);
                                return verdict;
                            }
                            TlsStreamOutcome::NeedMore => {
                                let pending = DissectResult {
                                    proto: L7Proto::Tls,
                                    host: InlineHostBuf::empty(),
                                    final_confidence: false,
                                };
                                return catalog.resolve_verdict(
                                    &pending, ip_proto, dst_port, inspect_slice,
                                );
                            }
                            TlsStreamOutcome::NotTls => {
                                // False-positive 0x16 prefix: fall back on accumulated bytes.
                                let dissected =
                                    inspect_l4_payload(ip_proto, src_port, dst_port, stream);
                                let verdict =
                                    catalog.resolve_verdict(&dissected, ip_proto, dst_port, stream);
                                self.slots[idx].reasm_idx = NO_REASM_SLOT;
                                self.slots[idx].reasm_gen = 0;
                                self.reasm.release(reasm_idx, reasm_gen, sid);
                                return verdict;
                            }
                        }
                    }
                    (PROTO_UDP, ReasmMode::QuicCrypto) => {
                        let _ = extract_quic_initial_crypto_frames(inspect_slice, |off, data| {
                            rslot.insert_quic_crypto(off, data);
                        });
                        if let Some(res) = dissect_quic_crypto_stream(rslot.quic_contiguous_prefix())
                        {
                            let verdict =
                                catalog.resolve_verdict(&res, ip_proto, dst_port, inspect_slice);
                            self.slots[idx].reasm_idx = NO_REASM_SLOT;
                            self.slots[idx].reasm_gen = 0;
                            self.reasm.release(reasm_idx, reasm_gen, sid);
                            return verdict;
                        }
                        let pending = DissectResult {
                            proto: L7Proto::Quic,
                            host: InlineHostBuf::empty(),
                            final_confidence: false,
                        };
                        return catalog.resolve_verdict(&pending, ip_proto, dst_port, inspect_slice);
                    }
                    _ => {}
                }
            } else {
                // Reassembly slot was reclaimed by pool pressure; detach stale ref.
                self.slots[idx].reasm_idx = NO_REASM_SLOT;
                self.slots[idx].reasm_gen = 0;
            }
        }

        // 2. Single-packet fast path (zero reassembly overhead for complete handshakes).
        let dissected = inspect_l4_payload(ip_proto, src_port, dst_port, inspect_slice);

        // 3. Initiate bounded TLS ClientHello reassembly on truncated or short-prefix record.
        if ip_proto == PROTO_TCP
            && ((dissected.proto == L7Proto::Tls && !dissected.final_confidence)
                || (dissected.proto == L7Proto::Unknown
                    && self.slots[idx].packets_inspected == 1
                    && is_tls_record_prefix(inspect_slice)))
        {
            if let Some((ridx, rgen)) = self.reasm.claim(sid, ReasmMode::TlsStream, touch) {
                self.slots[idx].reasm_idx = ridx;
                self.slots[idx].reasm_gen = rgen;
                if let Some(rslot) = self.reasm.get_mut(ridx, rgen, sid, touch) {
                    let stream = rslot.append_tls(inspect_slice);
                    match dissect_tls_stream(stream) {
                        TlsStreamOutcome::Complete(res) => {
                            let verdict =
                                catalog.resolve_verdict(&res, ip_proto, dst_port, stream);
                            self.slots[idx].reasm_idx = NO_REASM_SLOT;
                            self.slots[idx].reasm_gen = 0;
                            self.reasm.release(ridx, rgen, sid);
                            return verdict;
                        }
                        TlsStreamOutcome::NotTls => {
                            self.slots[idx].reasm_idx = NO_REASM_SLOT;
                            self.slots[idx].reasm_gen = 0;
                            self.reasm.release(ridx, rgen, sid);
                            return catalog.resolve_verdict(
                                &dissected, ip_proto, dst_port, inspect_slice,
                            );
                        }
                        TlsStreamOutcome::NeedMore => {}
                    }
                }
            }
            let pending = DissectResult {
                proto: L7Proto::Tls,
                host: InlineHostBuf::empty(),
                final_confidence: false,
            };
            return catalog.resolve_verdict(&pending, ip_proto, dst_port, inspect_slice);
        }

        // 4. Initiate bounded QUIC Initial CRYPTO reassembly when Initial CRYPTO is split/offset.
        if ip_proto == PROTO_UDP && dissected.proto == L7Proto::Quic && !dissected.final_confidence
        {
            if let Some((ridx, rgen)) = self.reasm.claim(sid, ReasmMode::QuicCrypto, touch) {
                self.slots[idx].reasm_idx = ridx;
                self.slots[idx].reasm_gen = rgen;
                if let Some(rslot) = self.reasm.get_mut(ridx, rgen, sid, touch) {
                    let _ = extract_quic_initial_crypto_frames(inspect_slice, |off, data| {
                        rslot.insert_quic_crypto(off, data);
                    });
                    if let Some(res) = dissect_quic_crypto_stream(rslot.quic_contiguous_prefix()) {
                        let verdict =
                            catalog.resolve_verdict(&res, ip_proto, dst_port, inspect_slice);
                        self.slots[idx].reasm_idx = NO_REASM_SLOT;
                        self.slots[idx].reasm_gen = 0;
                        self.reasm.release(ridx, rgen, sid);
                        return verdict;
                    }
                }
            }
            return catalog.resolve_verdict(&dissected, ip_proto, dst_port, inspect_slice);
        }

        catalog.resolve_verdict(&dissected, ip_proto, dst_port, inspect_slice)
    }
}
