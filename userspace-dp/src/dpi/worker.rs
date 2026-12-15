//! Per-worker lock-free DPI flow tracker (`DpiWorkerState`).
//!
//! Ownership invariant: each worker thread owns its own `DpiWorkerState`
//! exclusively. No mutex, no `RwLock`, and no cross-worker atomics exist on
//! the packet inspection path. Memory is pre-allocated into a fixed-size
//! power-of-two table so inspecting packets performs ZERO heap allocations.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use super::{
    DpiCatalog, DpiClassificationState, DpiVerdict, DpiWorkerStats, InlineHostBuf, L7Proto,
    inspect_l4_payload,
};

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
/// 4096 slots * ~96 bytes = ~384 KiB per worker — fits comfortably in L2/L3.
pub(crate) const DEFAULT_DPI_WORKER_SLOTS: usize = 4096;
const MAX_PROBE_DIST: usize = 8;

/// Compact per-flow DPI state stored inline in the owning worker's slab.
#[derive(Clone, Copy, Debug, Default)]
struct DpiFlowSlot {
    /// Session identifier (`0` = empty slot).
    session_id: u64,
    /// Monotonic touch sequence for LRU-style slot reclamation within a probe bucket.
    last_touch: u64,
    bytes_inspected: u32,
    app_id: u16,
    category_id: u16,
    packets_inspected: u8,
    state: DpiClassificationState,
    proto: L7Proto,
    /// True when the flow was provisionally admitted pending L7 AppID resolution
    /// for a `dynamic-application` / `application-category` policy.
    pending_appid: bool,
    host: InlineHostBuf,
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
        Self {
            slots: vec![DpiFlowSlot::default(); cap],
            mask: cap - 1,
            touch_seq: 0,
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
        self.touch_seq = self.touch_seq.wrapping_add(1);
        self.slots[idx] = DpiFlowSlot {
            session_id,
            last_touch: self.touch_seq,
            bytes_inspected: 0,
            app_id: 0,
            category_id: 0,
            packets_inspected: 0,
            state: DpiClassificationState::Pending,
            proto: L7Proto::Unknown,
            pending_appid: false,
            host: InlineHostBuf::empty(),
        };
        Some(idx)
    }

    /// Mark a newly-created session as awaiting late-binding AppID resolution.
    pub(crate) fn mark_pending_appid(&mut self, session_id: u64) {
        if session_id == 0 {
            return;
        }
        if let Some(idx) = self.find_or_alloc_slot(session_id) {
            self.slots[idx].pending_appid = true;
            if self.slots[idx].state == DpiClassificationState::None {
                self.slots[idx].state = DpiClassificationState::Pending;
            }
        }
    }

    /// Pre-seed a session imported via HA session sync with its peer-resolved
    /// `app_id` so post-failover mid-stream packets bypass DPI completely.
    pub(crate) fn seed_synced_app_id(
        &mut self,
        session_id: u64,
        app_id: u16,
        catalog: &DpiCatalog,
    ) {
        if session_id == 0 || app_id == 0 {
            return;
        }
        if let Some(idx) = self.find_or_alloc_slot(session_id) {
            let slot = &mut self.slots[idx];
            slot.app_id = app_id;
            slot.category_id = catalog.category_id_for_app(app_id);
            slot.state = DpiClassificationState::Classified;
            slot.pending_appid = false;
        }
    }

    /// Clear a slot when its session closes/expires using backward-shift deletion
    /// so open-addressing probe chains for displaced entries remain intact.
    pub(crate) fn remove_session(&mut self, session_id: u64) {
        if session_id == 0 {
            return;
        }
        let Some(mut hole) = self.find_slot(session_id) else {
            return;
        };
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

    /// Look up the resolved L7 `(app_id, category_id, proto, host)` for a session.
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
            self.touch_seq = self.touch_seq.wrapping_add(1);
            slot.last_touch = self.touch_seq;
            if slot.state.is_finalized() {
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
            return self.inspect_slot(catalog, idx, ip_proto, src_port, dst_port, l4_payload);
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

        // Only run payload dissectors when there is actual L4 payload (skip bare TCP SYN/ACK).
        let verdict = if !inspect_slice.is_empty() {
            let dissected = inspect_l4_payload(ip_proto, src_port, dst_port, inspect_slice);
            catalog.resolve_verdict(&dissected, ip_proto, dst_port, inspect_slice)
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
            return DpiPacketOutcome::FinalizedNow {
                verdict: DpiVerdict {
                    proto: slot.proto,
                    app_id: slot.app_id,
                    category_id: slot.category_id,
                    finalized: true,
                    custom_match: verdict.custom_match,
                    host: slot.host,
                },
                was_pending_appid,
            };
        }

        DpiPacketOutcome::StillPending {
            packets_inspected: slot.packets_inspected,
            pending_appid: slot.pending_appid,
        }
    }
}
