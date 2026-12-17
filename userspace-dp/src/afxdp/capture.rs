//! In-dataplane AF_XDP packet capture (`#19586`).
//!
//! Captures live RX, TX, and tunnel-inner (post-decap / pre-encap) packets
//! directly inside the AF_XDP userspace workers where kernel `AF_PACKET` /
//! `tcpdump` is blind.
//!
//! Hot-path invariants:
//! - When disarmed, workers execute a single relaxed atomic load
//!   (`is_armed()`), predicted not-taken — zero measurable overhead on
//!   line-rate forwarding benchmarks.
//! - Zero heap allocations and zero locks on worker threads: per-worker
//!   bounded SPSC rings are pre-allocated by the control thread before arming
//!   and written with relaxed 64-bit word stores + Release head publication.
//! - Auto-disarm on packet budget exhaustion, wall-clock timeout, or missing
//!   drainer heartbeat (client disconnect lease), so forgotten captures never
//!   linger.

use arc_swap::ArcSwap;
use std::sync::Arc;
use std::sync::atomic::{
    AtomicI32, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum bytes captured per packet (padded to 8-byte words).
pub(crate) const MAX_CAPTURE_SNAPLEN: usize = 2048;
const MAX_CAPTURE_WORDS: usize = MAX_CAPTURE_SNAPLEN / 8;

/// Default snaplen when caller leaves snaplen unset (0).
pub(crate) const DEFAULT_CAPTURE_SNAPLEN: u16 = 256;

/// Minimum snaplen to preserve L2+L3+L4 headers.
pub(crate) const MIN_CAPTURE_SNAPLEN: u16 = 64;

/// Default bounded per-worker SPSC ring depth (power of two).
pub(crate) const DEFAULT_CAPTURE_RING_CAPACITY: usize = 256;

/// Hard upper bound on capture timeout (seconds) so captures always auto-disarm.
pub(crate) const MAX_CAPTURE_TIMEOUT_SECS: u64 = 600;
pub(crate) const DEFAULT_CAPTURE_TIMEOUT_SECS: u64 = 30;

/// Auto-disarm if no drain/poll arrives within this idle lease window (client
/// disconnect or crashed caller safety net).
pub(crate) const DEFAULT_CAPTURE_LEASE_TIMEOUT_NS: u64 = 5_000_000_000;

/// Maximum number of explicit interface ifindexes matched in a single capture.
pub(crate) const MAX_CAPTURE_IFINDEXES: usize = 8;

/// PCAP/PCAPNG link-layer header types.
pub(crate) const LINKTYPE_ETHERNET: u16 = 1;
pub(crate) const LINKTYPE_RAW: u16 = 101;

/// Capture direction bitmask flags.
pub(crate) const CAP_DIR_RX: u8 = 1 << 0;
pub(crate) const CAP_DIR_TX: u8 = 1 << 1;
pub(crate) const CAP_DIR_TUNNEL_IN: u8 = 1 << 2;
pub(crate) const CAP_DIR_TUNNEL_OUT: u8 = 1 << 3;
pub(crate) const CAP_DIR_BOTH: u8 = CAP_DIR_RX | CAP_DIR_TX;
pub(crate) const CAP_DIR_TUNNEL_INNER: u8 = CAP_DIR_TUNNEL_IN | CAP_DIR_TUNNEL_OUT;
pub(crate) const CAP_DIR_ALL: u8 = CAP_DIR_BOTH | CAP_DIR_TUNNEL_INNER;

/// Parse a CLI/API direction string into a capture direction bitmask.
pub(crate) fn parse_capture_direction(dir: &str) -> Result<u8, String> {
    match dir.trim().to_ascii_lowercase().as_str() {
        "" | "both" => Ok(CAP_DIR_BOTH),
        "rx" | "in" | "ingress" => Ok(CAP_DIR_RX),
        "tx" | "out" | "egress" => Ok(CAP_DIR_TX),
        "tunnel-inner" | "tunnel" => Ok(CAP_DIR_TUNNEL_INNER),
        "tunnel-in" | "decap" => Ok(CAP_DIR_TUNNEL_IN),
        "tunnel-out" | "encap" => Ok(CAP_DIR_TUNNEL_OUT),
        "all" => Ok(CAP_DIR_ALL),
        other => Err(format!(
            "unsupported capture direction {other:?} (expected rx|tx|both|tunnel-inner|tunnel-in|tunnel-out|all)"
        )),
    }
}

/// Human-readable direction label for PCAPNG comments and API payloads.
pub(crate) fn direction_label(dir_bit: u8) -> &'static str {
    match dir_bit {
        CAP_DIR_RX => "rx",
        CAP_DIR_TX => "tx",
        CAP_DIR_TUNNEL_IN => "tunnel-in",
        CAP_DIR_TUNNEL_OUT => "tunnel-out",
        _ => "unknown",
    }
}

/// PCAPNG `epb_flags` direction bits (1 = inbound, 2 = outbound).
#[cfg(test)]
pub(crate) fn epb_direction_flags(dir_bit: u8) -> u32 {
    match dir_bit {
        CAP_DIR_RX | CAP_DIR_TUNNEL_IN => 1,
        CAP_DIR_TX | CAP_DIR_TUNNEL_OUT => 2,
        _ => 0,
    }
}

#[path = "capture_filter.rs"]
mod filter;
pub(crate) use filter::{CaptureFilter, CapturePrefixFilter, CaptureVlanFilter};

/// Configuration for one armed capture session.
#[derive(Clone, Debug)]
pub(crate) struct CaptureSessionConfig {
    pub filter: CaptureFilter,
    pub snaplen: u16,
    pub max_packets: u64,
    pub timeout_secs: u64,
    pub ring_capacity: usize,
    pub lease_timeout_ns: u64,
}

impl Default for CaptureSessionConfig {
    fn default() -> Self {
        Self {
            filter: CaptureFilter::default(),
            snaplen: DEFAULT_CAPTURE_SNAPLEN,
            max_packets: 1000,
            timeout_secs: DEFAULT_CAPTURE_TIMEOUT_SECS,
            ring_capacity: DEFAULT_CAPTURE_RING_CAPACITY,
            lease_timeout_ns: DEFAULT_CAPTURE_LEASE_TIMEOUT_NS,
        }
    }
}

/// One drained captured packet, owned by the control/exporter thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CapturedPacket {
    pub ts_sec: u64,
    pub ts_nsec: u32,
    pub ifindex: i32,
    pub queue_id: u32,
    pub direction: u8,
    pub link_type: u16,
    pub orig_len: u16,
    pub data: Vec<u8>,
}

/// Cache-line-isolated atomic u64 to prevent producer/consumer false sharing.
#[repr(C, align(64))]
struct PaddedAtomicU64(AtomicU64);

impl PaddedAtomicU64 {
    fn new(v: u64) -> Self {
        Self(AtomicU64::new(v))
    }
}

/// Single pre-allocated slot in a per-worker lock-free SPSC capture ring.
/// Written only by the owning worker (before `head` Release store) and read
/// only by the control/exporter drainer (after `head` Acquire load and before
/// `tail` Release store) — zero locks and zero `unsafe`.
struct CaptureSlot {
    ts_sec: AtomicU64,
    ts_nsec: AtomicU32,
    ifindex: AtomicI32,
    queue_id: AtomicU32,
    orig_len: AtomicU16,
    cap_len: AtomicU16,
    direction: AtomicU8,
    link_type: AtomicU16,
    words: [AtomicU64; MAX_CAPTURE_WORDS],
}

impl CaptureSlot {
    fn new() -> Self {
        Self {
            ts_sec: AtomicU64::new(0),
            ts_nsec: AtomicU32::new(0),
            ifindex: AtomicI32::new(0),
            queue_id: AtomicU32::new(0),
            orig_len: AtomicU16::new(0),
            cap_len: AtomicU16::new(0),
            direction: AtomicU8::new(0),
            link_type: AtomicU16::new(LINKTYPE_ETHERNET),
            words: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    #[inline]
    fn write_packet(
        &self,
        ts_sec: u64,
        ts_nsec: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        orig_len: u16,
        slice: &[u8],
    ) {
        let cap_len = slice.len().min(MAX_CAPTURE_SNAPLEN);
        self.ts_sec.store(ts_sec, Ordering::Relaxed);
        self.ts_nsec.store(ts_nsec, Ordering::Relaxed);
        self.ifindex.store(ifindex, Ordering::Relaxed);
        self.queue_id.store(queue_id, Ordering::Relaxed);
        self.orig_len.store(orig_len, Ordering::Relaxed);
        self.cap_len.store(cap_len as u16, Ordering::Relaxed);
        self.direction.store(direction, Ordering::Relaxed);
        self.link_type.store(link_type, Ordering::Relaxed);

        let full_words = cap_len / 8;
        for i in 0..full_words {
            let base = i * 8;
            let word = u64::from_ne_bytes([
                slice[base],
                slice[base + 1],
                slice[base + 2],
                slice[base + 3],
                slice[base + 4],
                slice[base + 5],
                slice[base + 6],
                slice[base + 7],
            ]);
            self.words[i].store(word, Ordering::Relaxed);
        }
        let rem = cap_len % 8;
        if rem > 0 {
            let mut tail_bytes = [0u8; 8];
            tail_bytes[..rem].copy_from_slice(&slice[full_words * 8..cap_len]);
            self.words[full_words].store(u64::from_ne_bytes(tail_bytes), Ordering::Relaxed);
        }
    }

    fn read_packet(&self) -> CapturedPacket {
        let cap_len = (self.cap_len.load(Ordering::Relaxed) as usize).min(MAX_CAPTURE_SNAPLEN);
        let mut data = Vec::with_capacity(cap_len);
        let full_words = cap_len / 8;
        for i in 0..full_words {
            let word = self.words[i].load(Ordering::Relaxed);
            data.extend_from_slice(&word.to_ne_bytes());
        }
        let rem = cap_len % 8;
        if rem > 0 {
            let word = self.words[full_words].load(Ordering::Relaxed);
            data.extend_from_slice(&word.to_ne_bytes()[..rem]);
        }
        CapturedPacket {
            ts_sec: self.ts_sec.load(Ordering::Relaxed),
            ts_nsec: self.ts_nsec.load(Ordering::Relaxed),
            ifindex: self.ifindex.load(Ordering::Relaxed),
            queue_id: self.queue_id.load(Ordering::Relaxed),
            direction: self.direction.load(Ordering::Relaxed),
            link_type: self.link_type.load(Ordering::Relaxed),
            orig_len: self.orig_len.load(Ordering::Relaxed),
            data,
        }
    }
}

/// Bounded lock-free SPSC ring owned by one worker producer and drained by one
/// control/exporter consumer.
pub(crate) struct CaptureWorkerRing {
    mask: usize,
    head: PaddedAtomicU64,
    tail: PaddedAtomicU64,
    dropped: PaddedAtomicU64,
    slots: Box<[CaptureSlot]>,
}

impl CaptureWorkerRing {
    pub(crate) fn new(capacity: usize) -> Self {
        let cap = capacity.max(8).next_power_of_two().min(4096);
        let mut slots = Vec::with_capacity(cap);
        for _ in 0..cap {
            slots.push(CaptureSlot::new());
        }
        Self {
            mask: cap - 1,
            head: PaddedAtomicU64::new(0),
            tail: PaddedAtomicU64::new(0),
            dropped: PaddedAtomicU64::new(0),
            slots: slots.into_boxed_slice(),
        }
    }

    #[inline]
    pub(crate) fn capacity(&self) -> usize {
        self.mask + 1
    }

    /// Producer push (called ONLY from the owning worker thread).
    /// Returns `true` if enqueued, `false` if ring was full (packet counted as dropped).
    #[cfg(test)]
    #[inline]
    pub(crate) fn push(
        &self,
        ts_sec: u64,
        ts_nsec: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        orig_len: u16,
        slice: &[u8],
    ) -> bool {
        self.push_with_pre_head_hook(
            ts_sec,
            ts_nsec,
            ifindex,
            queue_id,
            direction,
            link_type,
            orig_len,
            slice,
            || {},
        )
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn push_with_pre_head_hook<F: FnOnce()>(
        &self,
        ts_sec: u64,
        ts_nsec: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        orig_len: u16,
        slice: &[u8],
        before_head_publish: F,
    ) -> bool {
        let head = self.head.0.load(Ordering::Relaxed);
        let tail = self.tail.0.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= self.capacity() as u64 {
            self.dropped.0.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let slot = &self.slots[(head as usize) & self.mask];
        slot.write_packet(
            ts_sec, ts_nsec, ifindex, queue_id, direction, link_type, orig_len, slice,
        );
        before_head_publish();
        self.head.0.store(head.wrapping_add(1), Ordering::Release);
        true
    }

    /// Consumer drain (called ONLY from the control/exporter thread).
    pub(crate) fn drain_into(&self, out: &mut Vec<CapturedPacket>, max_packets: usize) -> usize {
        if max_packets == 0 {
            return 0;
        }
        let tail = self.tail.0.load(Ordering::Relaxed);
        let head = self.head.0.load(Ordering::Acquire);
        let avail = head.wrapping_sub(tail) as usize;
        let to_read = avail.min(max_packets);
        for i in 0..to_read {
            let slot = &self.slots[(tail.wrapping_add(i as u64) as usize) & self.mask];
            out.push(slot.read_packet());
        }
        if to_read > 0 {
            self.tail
                .0
                .store(tail.wrapping_add(to_read as u64), Ordering::Release);
        }
        to_read
    }

    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.0.load(Ordering::Relaxed)
    }

    pub(crate) fn pending(&self) -> usize {
        let head = self.head.0.load(Ordering::Acquire);
        let tail = self.tail.0.load(Ordering::Relaxed);
        head.wrapping_sub(tail) as usize
    }
}

/// Bit 63 of `ActiveCapture::admission_state`: no new writers may enter once set (#20698).
const CAPTURE_ADMISSION_CLOSED_BIT: u64 = 1u64 << 63;
const CAPTURE_ADMISSION_COUNT_MASK: u64 = !CAPTURE_ADMISSION_CLOSED_BIT;

/// RAII guard tracking one admitted in-flight packet publication (#20698).
struct CaptureWriteGuard<'a>(&'a ActiveCapture);

impl Drop for CaptureWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.admission_state.fetch_sub(1, Ordering::Release);
    }
}

/// Active capture state published atomically on `arm()`.
pub(crate) struct ActiveCapture {
    pub session_id: u64,
    pub filter: CaptureFilter,
    pub snaplen: u16,
    pub max_packets: u64,
    pub started_ns: u64,
    pub deadline_ns: u64,
    pub lease_timeout_ns: u64,
    pub last_poll_ns: AtomicU64,
    /// #20829: atomic budget reservation counter (distinct from published `captured_total`).
    reserved_total: AtomicU64,
    pub captured_total: AtomicU64,
    pub dropped_unmapped: AtomicU64,
    pub drain_cursor: AtomicUsize,
    /// #20698: packed `(closed_bit << 63) | in_flight_writer_count`.
    admission_state: AtomicU64,
    pub rings: Vec<Arc<CaptureWorkerRing>>,
}

impl ActiveCapture {
    #[inline]
    fn close_admissions(&self) {
        self.admission_state
            .fetch_or(CAPTURE_ADMISSION_CLOSED_BIT, Ordering::SeqCst);
    }

    #[inline]
    fn in_flight_writers(&self) -> u64 {
        self.admission_state.load(Ordering::Acquire) & CAPTURE_ADMISSION_COUNT_MASK
    }

    #[inline]
    fn try_enter_write(&self) -> Option<CaptureWriteGuard<'_>> {
        let mut cur = self.admission_state.load(Ordering::Acquire);
        loop {
            if (cur & CAPTURE_ADMISSION_CLOSED_BIT) != 0 {
                return None;
            }
            match self.admission_state.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(CaptureWriteGuard(self)),
                Err(observed) => cur = observed,
            }
        }
    }
}

/// Drain result returned to the control socket handler.
#[derive(Clone, Debug, Default)]
pub(crate) struct CaptureDrainResult {
    pub session_id: u64,
    pub armed: bool,
    pub captured_total: u64,
    pub dropped_total: u64,
    pub pending_packets: u64,
    pub remaining_ms: u64,
    pub packets: Vec<CapturedPacket>,
}

/// Status summary for the capture hub.
#[derive(Clone, Debug, Default)]
pub(crate) struct CaptureStatusSnapshot {
    pub session_id: u64,
    pub armed: bool,
    pub captured_total: u64,
    pub dropped_total: u64,
    pub pending_packets: u64,
    pub max_packets: u64,
    pub snaplen: u16,
    pub remaining_ms: u64,
}

/// Linearizably synchronize a single bit in `ObservabilityHub::any_armed` with
/// `armed_session != 0`. Called ONLY on rare arm/disarm cold-path transitions,
/// guaranteeing an expiring worker from session N can never leave session N+1's
/// mask bit cleared.
pub(in crate::afxdp) fn sync_observability_mask_bit(
    armed_session: &AtomicU64,
    mask: Option<&AtomicU8>,
    bit: u8,
) {
    let Some(mask) = mask else {
        return;
    };
    loop {
        let is_armed = armed_session.load(Ordering::SeqCst) != 0;
        if is_armed {
            mask.fetch_or(bit, Ordering::SeqCst);
        } else {
            mask.fetch_and(!bit, Ordering::SeqCst);
        }
        if (armed_session.load(Ordering::SeqCst) != 0) == is_armed {
            break;
        }
    }
}

/// Immutable tombstone for the most recently completed (idle-released) capture
/// session so trailing session-scoped drains return an idempotent terminal
/// response and stale preempted callers can never overwrite newer sessions
/// backward (#19680).
#[derive(Clone, Copy)]
struct CompletedCaptureSummary {
    session_id: u64,
    captured_total: u64,
    dropped_total: u64,
}

/// Linearizable capture lifecycle state stored in a single `ArcSwap` so the
/// `Active -> Completed` transition is atomic with zero `Empty` race window
/// and stale preempted callers can never clobber a newer capture (#19680).
enum CaptureState {
    Empty,
    Active(Arc<ActiveCapture>),
    Completed(CompletedCaptureSummary),
}

/// Shared coordinator-owned packet capture hub.
#[repr(C, align(64))]
pub(crate) struct CaptureHub {
    /// `0` when disarmed; active `session_id` (> 0) when armed.
    armed_session: AtomicU64,
    generation: AtomicU64,
    state: ArcSwap<CaptureState>,
}

impl std::fmt::Debug for CaptureHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureHub")
            .field("armed_session", &self.armed_session.load(Ordering::Relaxed))
            .field("generation", &self.generation.load(Ordering::Relaxed))
            .finish()
    }
}

impl CaptureHub {
    pub(crate) fn new() -> Self {
        Self {
            armed_session: AtomicU64::new(0),
            generation: AtomicU64::new(0),
            state: ArcSwap::from_pointee(CaptureState::Empty),
        }
    }

    #[inline]
    fn load_active(&self) -> Option<Arc<ActiveCapture>> {
        match self.state.load().as_ref() {
            CaptureState::Active(active) => Some(Arc::clone(active)),
            CaptureState::Empty | CaptureState::Completed(_) => None,
        }
    }

    #[cfg(test)]
    #[inline]
    pub(crate) fn is_armed(&self) -> bool {
        self.armed_session.load(Ordering::Relaxed) != 0
    }

    #[inline]
    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Relaxed)
    }

    #[inline]
    fn disarm_if_session(&self, expected_sid: u64, shared_mask: Option<&AtomicU8>) -> bool {
        if expected_sid == 0 {
            return false;
        }
        let won = self
            .armed_session
            .compare_exchange(expected_sid, 0, Ordering::SeqCst, Ordering::Acquire)
            .is_ok();
        if won {
            sync_observability_mask_bit(
                &self.armed_session,
                shared_mask,
                super::stage_profile::OBS_BIT_CAPTURE,
            );
        }
        won
    }

    /// Atomically transition `Active(expected)` -> `Completed(summary)` (or
    /// `Empty` when `force_if_disarmed`) via a single `ArcSwap::rcu` once
    /// disarmed and idle so multi-MB rings are freed with zero `Empty` gap and
    /// stale preempted workers can never clobber a newer capture (#19680).
    fn release_active_if_idle(&self, expected: &Arc<ActiveCapture>, force_if_disarmed: bool) {
        if self.armed_session.load(Ordering::Acquire) != 0 {
            return;
        }
        // #20698: close new writer admissions before observing in-flight count
        // and ring pending counts so an admitted producer mid-copy can never be
        // orphaned onto a retired Arc while `Completed` reports empty/done.
        expected.close_admissions();
        if !force_if_disarmed
            && (expected.in_flight_writers() > 0
                || expected.rings.iter().any(|r| r.pending() > 0))
        {
            return;
        }
        let next = if force_if_disarmed {
            Arc::new(CaptureState::Empty)
        } else {
            let mut dropped_total = expected.dropped_unmapped.load(Ordering::Relaxed);
            for ring in &expected.rings {
                dropped_total = dropped_total.saturating_add(ring.dropped());
            }
            Arc::new(CaptureState::Completed(CompletedCaptureSummary {
                session_id: expected.session_id,
                captured_total: expected.captured_total.load(Ordering::Acquire),
                dropped_total,
            }))
        };
        self.state.rcu(|cur| match cur.as_ref() {
            CaptureState::Active(a) if Arc::ptr_eq(a, expected) => Arc::clone(&next),
            _ => Arc::clone(cur),
        });
    }

    /// Arm a new capture session, pre-allocating one bounded SPSC ring per worker.
    /// Rejects concurrent arm attempts while an unexpired capture is active.
    /// Runs ONLY on the control thread — never on worker threads.
    pub(crate) fn arm_with_mask(
        &self,
        cfg: CaptureSessionConfig,
        worker_count: usize,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> Result<u64, String> {
        if self.check_expiry_with_mask(now_ns, shared_mask) {
            return Err(
                "capture session already active; stop the active capture before starting another"
                    .to_string(),
            );
        }
        let max_workers = crate::nat::MAX_NAT_HOLDER_WORKERS as usize;
        let workers = worker_count.clamp(1, max_workers);
        let snaplen = if cfg.snaplen == 0 {
            DEFAULT_CAPTURE_SNAPLEN
        } else {
            cfg.snaplen
                .clamp(MIN_CAPTURE_SNAPLEN, MAX_CAPTURE_SNAPLEN as u16)
        };
        let timeout_secs = if cfg.timeout_secs == 0 {
            DEFAULT_CAPTURE_TIMEOUT_SECS
        } else {
            cfg.timeout_secs.min(MAX_CAPTURE_TIMEOUT_SECS)
        };
        let lease_timeout_ns = if cfg.lease_timeout_ns == 0 {
            DEFAULT_CAPTURE_LEASE_TIMEOUT_NS
        } else {
            cfg.lease_timeout_ns
        };
        let ring_capacity = if cfg.ring_capacity == 0 {
            DEFAULT_CAPTURE_RING_CAPACITY
        } else {
            cfg.ring_capacity
        };
        let mut rings = Vec::with_capacity(workers);
        for _ in 0..workers {
            rings.push(Arc::new(CaptureWorkerRing::new(ring_capacity)));
        }
        let mut session_id = self
            .generation
            .fetch_add(1, Ordering::AcqRel)
            .wrapping_add(1);
        if session_id == 0 {
            session_id = self
                .generation
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
        }
        let active = Arc::new(ActiveCapture {
            session_id,
            filter: cfg.filter,
            snaplen,
            max_packets: cfg.max_packets,
            started_ns: now_ns,
            deadline_ns: now_ns.saturating_add(timeout_secs.saturating_mul(1_000_000_000)),
            lease_timeout_ns,
            last_poll_ns: AtomicU64::new(now_ns),
            reserved_total: AtomicU64::new(0),
            captured_total: AtomicU64::new(0),
            dropped_unmapped: AtomicU64::new(0),
            drain_cursor: AtomicUsize::new(0),
            admission_state: AtomicU64::new(0),
            rings,
        });
        self.state.store(Arc::new(CaptureState::Active(active)));
        self.armed_session.store(session_id, Ordering::SeqCst);
        sync_observability_mask_bit(
            &self.armed_session,
            shared_mask,
            super::stage_profile::OBS_BIT_CAPTURE,
        );
        Ok(session_id)
    }

    #[cfg(test)]
    pub(crate) fn arm(
        &self,
        cfg: CaptureSessionConfig,
        worker_count: usize,
        now_ns: u64,
    ) -> Result<u64, String> {
        self.arm_with_mask(cfg, worker_count, now_ns, None)
    }

    /// Disarm capture immediately (optionally scoped to a specific session_id)
    /// and release the active ring buffers once stopped.
    pub(crate) fn disarm_with_mask(
        &self,
        session_id: Option<u64>,
        shared_mask: Option<&AtomicU8>,
    ) -> bool {
        let cur = self.armed_session.load(Ordering::Acquire);
        if let Some(expected) = session_id {
            if cur != 0 && cur != expected {
                return false;
            }
            if let Some(active) = self.load_active()
                && active.session_id == expected
            {
                active.close_admissions();
                if cur == expected {
                    self.disarm_if_session(expected, shared_mask);
                }
                self.release_active_if_idle(&active, true);
            } else if cur == expected {
                self.disarm_if_session(expected, shared_mask);
            }
            return true;
        }
        let active = self.load_active();
        if let Some(ref active) = active {
            active.close_admissions();
        }
        if cur != 0 {
            self.disarm_if_session(cur, shared_mask);
        }
        if let Some(active) = active {
            self.release_active_if_idle(&active, true);
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn disarm(&self, session_id: Option<u64>) -> bool {
        self.disarm_with_mask(session_id, None)
    }

    /// Check wall-clock timeout and client poll-lease expiry; auto-disarm if expired.
    #[inline]
    pub(crate) fn check_expiry_with_mask(
        &self,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> bool {
        let sid = self.armed_session.load(Ordering::Acquire);
        if sid == 0 {
            return false;
        }
        let Some(active) = self.load_active() else {
            self.disarm_if_session(sid, shared_mask);
            return false;
        };
        if active.session_id != sid {
            return false;
        }
        let last_poll = active.last_poll_ns.load(Ordering::Relaxed);
        let timed_out = now_ns >= active.deadline_ns;
        let lease_expired = now_ns.saturating_sub(last_poll) >= active.lease_timeout_ns;
        let budget_exhausted = active.max_packets > 0
            && active.captured_total.load(Ordering::Acquire) >= active.max_packets;
        if timed_out || lease_expired || budget_exhausted {
            active.close_admissions();
            self.disarm_if_session(sid, shared_mask);
            if lease_expired || timed_out {
                self.release_active_if_idle(&active, false);
            }
            return false;
        }
        true
    }

    /// Hot-path worker capture hook. Caller SHOULD guard with
    /// `obs.any_armed_mask() & OBS_BIT_CAPTURE != 0` so the disarmed case
    /// executes only a single relaxed byte load on cache line 0.
    #[inline]
    pub(crate) fn capture_packet_with_mask(
        &self,
        worker_id: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        data: &[u8],
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> bool {
        self.capture_packet_with_hooks(
            worker_id,
            ifindex,
            queue_id,
            direction,
            link_type,
            data,
            now_ns,
            shared_mask,
            || {},
            || {},
        )
    }

    #[inline(always)]
    #[allow(clippy::too_many_arguments)]
    fn capture_packet_with_hooks<FBeforeReserve, FBeforeHead>(
        &self,
        worker_id: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        data: &[u8],
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
        before_reserve: FBeforeReserve,
        before_head_publish: FBeforeHead,
    ) -> bool
    where
        FBeforeReserve: FnOnce(),
        FBeforeHead: FnOnce(),
    {
        let sid = self.armed_session.load(Ordering::Acquire);
        if sid == 0 {
            return false;
        }
        let guard = self.state.load();
        let CaptureState::Active(active) = guard.as_ref() else {
            self.disarm_if_session(sid, shared_mask);
            return false;
        };
        if active.session_id != sid {
            return false;
        }
        if now_ns >= active.deadline_ns {
            active.close_admissions();
            self.disarm_if_session(sid, shared_mask);
            return false;
        }
        let last_poll = active.last_poll_ns.load(Ordering::Acquire);
        if now_ns.saturating_sub(last_poll) >= active.lease_timeout_ns {
            active.close_admissions();
            self.disarm_if_session(sid, shared_mask);
            return false;
        }
        if (active.filter.direction_mask & direction) == 0 {
            return false;
        }
        if !active.filter.matches_ifindex(ifindex) {
            return false;
        }
        let matched = if link_type == LINKTYPE_RAW {
            active.filter.matches_inner_ip(data)
        } else {
            active.filter.matches_l2(data)
        };
        if !matched {
            return false;
        }
        // #20698: register this in-flight publication before reserving budget
        // or writing into the ring; if the session closed concurrently, refuse.
        let Some(_write_guard) = active.try_enter_write() else {
            return false;
        };

        // Fail closed on out-of-range worker_id rather than aliasing onto another
        // worker's SPSC ring with modulo.
        let Some(ring) = active.rings.get(worker_id as usize) else {
            active.dropped_unmapped.fetch_add(1, Ordering::Relaxed);
            return false;
        };

        before_reserve();

        // #20829: atomically reserve one credit from the session-wide packet
        // budget BEFORE pushing to the worker SPSC ring so two concurrent
        // workers can never both claim the final credit. Release on push fail.
        if active.max_packets > 0 {
            let mut cur = active.reserved_total.load(Ordering::Acquire);
            loop {
                if cur >= active.max_packets {
                    // #20829: do NOT close/disarm here — another worker holding
                    // the final reserved credit may fail on a full SPSC ring and
                    // release its credit back to `reserved_total`. Disarm happens
                    // deterministically once `captured_total` reaches `max_packets`.
                    return false;
                }
                match active.reserved_total.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(observed) => cur = observed,
                }
            }
        }

        let snap = (active.snaplen as usize)
            .min(data.len())
            .min(MAX_CAPTURE_SNAPLEN);
        let (ts_sec, ts_nsec) = wall_clock_unix_ns();
        let orig_len = data.len().min(u16::MAX as usize) as u16;
        // Push to the SPSC ring FIRST; increment captured_total and disarm ONLY
        // after publication so drain() never misses the final packet.
        if !ring.push_with_pre_head_hook(
            ts_sec,
            ts_nsec,
            ifindex,
            queue_id,
            direction,
            link_type,
            orig_len,
            &data[..snap],
            before_head_publish,
        ) {
            if active.max_packets > 0 {
                active.reserved_total.fetch_sub(1, Ordering::AcqRel);
            }
            return false;
        }
        let prev = active.captured_total.fetch_add(1, Ordering::AcqRel);
        if active.max_packets > 0 && prev + 1 >= active.max_packets {
            active.close_admissions();
            self.disarm_if_session(sid, shared_mask);
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn capture_packet(
        &self,
        worker_id: u32,
        ifindex: i32,
        queue_id: u32,
        direction: u8,
        link_type: u16,
        data: &[u8],
        now_ns: u64,
    ) -> bool {
        self.capture_packet_with_mask(
            worker_id, ifindex, queue_id, direction, link_type, data, now_ns, None,
        )
    }

    /// Drain captured packets fairly (round-robin across worker SPSC rings) on
    /// the control thread. Verifies `expected_session_id` when non-zero,
    /// refreshes the client lease while armed, and frees rings once disarmed
    /// and empty.
    pub(crate) fn drain_with_mask(
        &self,
        expected_session_id: Option<u64>,
        max_packets: usize,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> Result<CaptureDrainResult, String> {
        let active = match self.state.load().as_ref() {
            CaptureState::Active(active) => Arc::clone(active),
            CaptureState::Completed(done) => {
                if let Some(exp) = expected_session_id
                    && exp != 0
                {
                    if done.session_id == exp {
                        return Ok(CaptureDrainResult {
                            session_id: exp,
                            armed: false,
                            captured_total: done.captured_total,
                            dropped_total: done.dropped_total,
                            pending_packets: 0,
                            remaining_ms: 0,
                            packets: Vec::new(),
                        });
                    }
                    return Err(format!(
                        "capture session {exp} is not active or has already been released"
                    ));
                }
                return Ok(CaptureDrainResult::default());
            }
            CaptureState::Empty => {
                if let Some(exp) = expected_session_id
                    && exp != 0
                {
                    return Err(format!(
                        "capture session {exp} is not active or has already been released"
                    ));
                }
                return Ok(CaptureDrainResult::default());
            }
        };
        if let Some(exp) = expected_session_id
            && exp != 0
            && active.session_id != exp
        {
            return Err(format!(
                "capture session mismatch: requested {exp}, active {}",
                active.session_id
            ));
        }
        // #20836: evaluate the PREVIOUS lease and absolute deadline BEFORE
        // storing a renewal timestamp so a late poll after lease expiry
        // disarms the session rather than reviving it, while still draining
        // already-published packets below.
        if self.armed_session.load(Ordering::Acquire) == active.session_id {
            let prev_poll = active.last_poll_ns.load(Ordering::Acquire);
            let timed_out = now_ns >= active.deadline_ns;
            let lease_expired = now_ns.saturating_sub(prev_poll) >= active.lease_timeout_ns;
            if timed_out || lease_expired {
                active.close_admissions();
                self.disarm_if_session(active.session_id, shared_mask);
            } else {
                active.last_poll_ns.store(now_ns, Ordering::Release);
            }
        }
        let limit = max_packets.clamp(1, 4096);
        let mut packets = Vec::with_capacity(limit.min(256));
        let n_rings = active.rings.len();
        if n_rings > 0 {
            let start = active.drain_cursor.fetch_add(1, Ordering::Relaxed) % n_rings;
            let fair_quota = (limit / n_rings).max(1);
            // Pass 1: fair round-robin slice per worker ring so worker 0 cannot
            // starve workers 1..N under heavy load.
            for offset in 0..n_rings {
                if packets.len() >= limit {
                    break;
                }
                let ring = &active.rings[(start + offset) % n_rings];
                let want = fair_quota.min(limit - packets.len());
                ring.drain_into(&mut packets, want);
            }
            // Pass 2: fill any remaining caller budget from rings with backlog.
            for offset in 0..n_rings {
                if packets.len() >= limit {
                    break;
                }
                let ring = &active.rings[(start + offset) % n_rings];
                let want = limit - packets.len();
                ring.drain_into(&mut packets, want);
            }
        }
        // Check expiry/disarm BEFORE summing pending_packets so any packet
        // pushed by a worker just before disarm is observed in pending_packets
        // rather than raced past and lost on idle ring release (#19680).
        let armed = self.check_expiry_with_mask(now_ns, shared_mask);
        if !armed {
            active.close_admissions();
        }
        // #20698: sample `in_flight_writers` BEFORE summing `ring.pending()`
        // (mirroring producer order `ring.head.store(Release)` ->
        // `admission_state.fetch_sub(1, Release)`), so observing `in_flight == 0`
        // guarantees every finished writer's ring head is visible below.
        let in_flight = active.in_flight_writers();
        let mut dropped_total = active.dropped_unmapped.load(Ordering::Relaxed);
        let mut pending_packets = in_flight;
        for ring in &active.rings {
            dropped_total = dropped_total.saturating_add(ring.dropped());
            pending_packets = pending_packets.saturating_add(ring.pending() as u64);
        }
        // Sort across workers by nanosecond capture timestamp for clean PCAPNG order.
        packets.sort_unstable_by_key(|p| (p.ts_sec, p.ts_nsec));
        let remaining_ms = if armed {
            active.deadline_ns.saturating_sub(now_ns) / 1_000_000
        } else {
            0
        };
        let captured_total = active.captured_total.load(Ordering::Acquire);
        let session_id = active.session_id;
        if !armed && pending_packets == 0 {
            self.release_active_if_idle(&active, false);
        }
        Ok(CaptureDrainResult {
            session_id,
            armed,
            captured_total,
            dropped_total,
            pending_packets,
            remaining_ms,
            packets,
        })
    }

    #[cfg(test)]
    pub(crate) fn drain(&self, max_packets: usize, now_ns: u64) -> CaptureDrainResult {
        self.drain_with_mask(None, max_packets, now_ns, None)
            .unwrap_or_default()
    }

    /// Snapshot current capture status without draining packets.
    pub(crate) fn status_with_mask(
        &self,
        now_ns: u64,
        shared_mask: Option<&AtomicU8>,
    ) -> CaptureStatusSnapshot {
        let Some(active) = self.load_active() else {
            return CaptureStatusSnapshot::default();
        };
        let armed = self.check_expiry_with_mask(now_ns, shared_mask);
        if !armed {
            active.close_admissions();
        }
        // #20698: sample `in_flight_writers` BEFORE summing `ring.pending()`.
        let in_flight = active.in_flight_writers();
        let mut dropped_total = active.dropped_unmapped.load(Ordering::Relaxed);
        let mut pending = in_flight;
        for ring in &active.rings {
            dropped_total = dropped_total.saturating_add(ring.dropped());
            pending = pending.saturating_add(ring.pending() as u64);
        }
        CaptureStatusSnapshot {
            session_id: active.session_id,
            armed,
            captured_total: active.captured_total.load(Ordering::Acquire),
            dropped_total,
            pending_packets: pending,
            max_packets: active.max_packets,
            snaplen: active.snaplen,
            remaining_ms: if armed {
                active.deadline_ns.saturating_sub(now_ns) / 1_000_000
            } else {
                0
            },
        }
    }
}

#[inline]
fn wall_clock_unix_ns() -> (u64, u32) {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

#[path = "capture_encode.rs"]
mod encode;

pub(in crate::afxdp) use encode::{
    capture_bvi_in, capture_bvi_out, capture_tunnel_inner_out, capture_tx_exact_local_batch,
    capture_tx_exact_prepared_batch, capture_tx_local_batch, capture_tx_prepared_batch,
};
#[allow(unused_imports)]
pub(crate) use encode::{format_ip_bytes, parse_proto_filter};
#[cfg(test)]
#[allow(unused_imports)]
pub(crate) use encode::{encode_pcap, encode_pcapng};

#[cfg(test)]
#[path = "capture_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "capture_bvi_19812_tests.rs"]
mod bvi_19812_tests;
