//! #9506 P-MECH D11: dedicated per-worker ingress transport for IPsec-inner frames.
//!
//! Rust-internal transport only: pool-slot descriptors move over per-worker
//! bounded MPSC queues from the socket server to the owning worker, and verdicts
//! return over a bounded verdict queue. Nothing here touches a socket, q0, or
//! NFQUEUE: V1 posts DENY+reason or WOULD_PERMIT verdicts only, and completions
//! carry them back to Go (outcome code 7 denied / 10 would_permit, never code 1
//! written in V1).
//!
//! Invariants (r5 §4.3 contract, D11):
//! - Slab pool, hard cap [`IPSEC_INNER_SLAB_CAP`]: socket recv writes directly
//!   into an acquired slab; no hot-path allocation once warm.
//! - Per-worker ingress queue, hard cap [`IPSEC_INNER_QUEUE_DEPTH`]: full then
//!   DROP-and-count E23; the producer never blocks on the per-worker queue.
//! - #16495: E23 (`WORKER_QUEUE_FULL`) moves only at genuine capacity —
//!   per-worker queue depth ([`IPSEC_INNER_QUEUE_DEPTH`]) or the per-flow
//!   in-flight bound ([`IPSEC_INNER_MAX_INFLIGHT_PER_FLOW`]) — never on lock
//!   contention. Router in-flight, worker-set authority and tombstone
//!   admission take blocking locks whose holds are bounded (O(1) map entry,
//!   short CONTROL set operation, O(cap) tombstone scan), so contention
//!   delays admission briefly instead of refusing an admissible frame as
//!   FULL / SHUTDOWN (`EVALUATOR_UNAVAILABLE`) / BAD_LEASE (`LEASE_EPOCH`).
//! - Per-flow in-flight descriptors bounded at
//!   [`IPSEC_INNER_MAX_INFLIGHT_PER_FLOW`]: refusals count E23, never grow an
//!   unbounded list.
//! - Bounded poll budget [`IPSEC_INNER_DRAIN_BUDGET`] per pass (same discipline
//!   as `WORKER_COMMAND_DRAIN_BUDGET`).
//! - Result tombstone + slab refcount: a late result is discarded by the
//!   tombstone CAS and cannot cause a second accounting event or early pool
//!   reuse (exactly-once terminal accounting).
//! - Dead workers are reaped explicitly: the generation is retired, the queue
//!   drained, and every orphan descriptor terminalized exactly once (E34).

use super::bounded_inbox::{BoundedInbox, Refused};
use crate::sync_util::lock_tolerant;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Initial S7 sizing: 512 pooled descriptors. Final value S7/T22-owned.
pub(crate) const IPSEC_INNER_SLAB_CAP: usize = 512;
/// Per-worker ingress queue depth. Final value S7/T22-owned.
pub(crate) const IPSEC_INNER_QUEUE_DEPTH: usize = 128;
/// Max descriptors one worker drains per poll pass (named bounded fraction of
/// the AF_XDP poll budget; priced by T22/S7).
pub(crate) const IPSEC_INNER_DRAIN_BUDGET: usize = 64;
/// Bounded verdict queue depth (worker -> ReinjectCore). Never silent: full
/// counts E24.
pub(crate) const IPSEC_INNER_VERDICT_QUEUE_DEPTH: usize = 256;
/// Per-flow in-flight descriptor bound. Exceeding it refuses the new frame.
pub(crate) const IPSEC_INNER_MAX_INFLIGHT_PER_FLOW: u32 = 128;
/// Slab payload capacity: must hold the largest admissible submit frame.
pub(crate) const IPSEC_INNER_SLAB_BYTES: usize = 65_535;
/// Maximum copied STN bytes retained in an immutable D11 descriptor.
pub(crate) const IPSEC_INNER_STN_MAX: usize = 64;

/// Canonical §4.1 closed u8 reason map (32-60 + legacy 5/6). Single source of
/// truth for every Rust emitter, the admit-refusal wire value, and the event
/// codec. Unknown bytes are never emitted and never decoded into a label.
pub(crate) mod reason {
    pub(crate) const LEGACY_POLICY_DENY: u8 = 5;
    pub(crate) const LEGACY_HOST_INBOUND_DENY: u8 = 6;
    pub(crate) const ZONE_UNZONED: u8 = 32;
    pub(crate) const ZONE_AMBIGUOUS: u8 = 33;
    pub(crate) const IFID_UNDERIVABLE: u8 = 34;
    pub(crate) const STALE_GENERATION: u8 = 35;
    pub(crate) const MISSING_GENERATION: u8 = 36;
    pub(crate) const ZONE_ADVISORY_MISMATCH: u8 = 37;
    pub(crate) const SCREEN_DENY: u8 = 38;
    pub(crate) const PARSE_ECN: u8 = 39;
    pub(crate) const SESSION_ALIAS: u8 = 40;
    pub(crate) const INSTALL_ROLLBACK: u8 = 41;
    pub(crate) const TCP_RST_SUPPRESSED: u8 = 42;
    pub(crate) const NAT_STAGE: u8 = 43;
    pub(crate) const HOOK_ROUTE_MISMATCH: u8 = 44;
    pub(crate) const DOMAIN_OVERLAP: u8 = 45;
    pub(crate) const OTHER_DOMAIN: u8 = 46;
    pub(crate) const WORKER_QUEUE_FULL: u8 = 47;
    // #15151 (B12-03): distinct retryable-busy refusal. Deliberately
    // OUTSIDE the closed §4.1 wire set {5,6} ∪ {32..=60}: it is never
    // emitted on the wire / to Go (admit maps it to its ordinary
    // fail-closed drop), only returned Rust-internally so callers and
    // tests can distinguish contention from genuine depth exhaustion.
    pub(crate) const WORKER_QUEUE_BUSY: u8 = 61;
    pub(crate) const VERDICT_UNCERTAIN: u8 = 48;
    pub(crate) const SLAB_EXHAUSTED: u8 = 49;
    pub(crate) const LEASE_EPOCH: u8 = 50;
    pub(crate) const SUBMIT_UNAVAILABLE: u8 = 51;
    pub(crate) const EVALUATOR_UNAVAILABLE: u8 = 52;
    pub(crate) const EGRESS_RESOURCE: u8 = 53;
    pub(crate) const FRAGMENT_REFUSED: u8 = 54;
    pub(crate) const PROVENANCE: u8 = 55;
    pub(crate) const UNSUPPORTED_HOOK: u8 = 56;
    pub(crate) const VERSION_SKEW: u8 = 57;
    pub(crate) const WORKER_ORPHAN_HA: u8 = 58;
    pub(crate) const INPUT_BOUNDARY: u8 = 59;
    pub(crate) const NO_ROUTE: u8 = 60;

    /// Closed validity predicate: exactly {5, 6} ∪ {32..=60}. Anything else is
    /// a decode error (E33), never a label.
    #[inline]
    pub(crate) fn is_valid_reason_byte(b: u8) -> bool {
        b == LEGACY_POLICY_DENY || b == LEGACY_HOST_INBOUND_DENY || (32..=60).contains(&b)
    }

    /// E-row (1-37) to §4.1 reason byte. `None` for unmapped rows: every
    /// terminal emission must resolve here (K-P1 audit).
    pub(crate) fn reason_for_erow(erow: u8) -> Option<u8> {
        Some(match erow {
            1 => ZONE_UNZONED,
            2 => ZONE_AMBIGUOUS,
            3 => IFID_UNDERIVABLE,
            4 => STALE_GENERATION,
            5 => MISSING_GENERATION,
            6 => ZONE_ADVISORY_MISMATCH,
            7 => SCREEN_DENY,
            8 => PARSE_ECN,
            9 => SESSION_ALIAS,
            10 => INSTALL_ROLLBACK,
            11 | 12 | 14 => LEGACY_POLICY_DENY,
            13 => TCP_RST_SUPPRESSED,
            15 => LEGACY_HOST_INBOUND_DENY,
            16 | 17 | 18 | 36 => NAT_STAGE,
            19 => NO_ROUTE,
            20 => HOOK_ROUTE_MISMATCH,
            21 => DOMAIN_OVERLAP,
            22 => OTHER_DOMAIN,
            23 => WORKER_QUEUE_FULL,
            24 => VERDICT_UNCERTAIN,
            25 => SLAB_EXHAUSTED,
            26 => LEASE_EPOCH,
            27 => SUBMIT_UNAVAILABLE,
            28 => EVALUATOR_UNAVAILABLE,
            29 => EGRESS_RESOURCE,
            30 => FRAGMENT_REFUSED,
            31 => PROVENANCE,
            32 => UNSUPPORTED_HOOK,
            33 => VERSION_SKEW,
            34 => WORKER_ORPHAN_HA,
            35 | 37 => INPUT_BOUNDARY,
            _ => return None,
        })
    }
}

// §4.3 transport/lifecycle-owned counters (all u64). Worker-detected causes
// increment ONLY here, never in Go.
pub(crate) static IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL: AtomicU64 = AtomicU64::new(0);
// #15151 (B12-03): lock contention is BUSY, never FULL. Counted apart so
// operators can distinguish a momentary mutex race (retryable, queue may
// be empty) from genuine depth exhaustion (E23 drop).
pub(crate) static IPSEC_INNER_WORKER_QUEUE_BUSY_TOTAL: AtomicU64 = AtomicU64::new(0);
/// #17291 (R4-Q10-02): per-worker ingress inbox poison recoveries (once per
/// poison event via `BoundedInbox`).
pub(crate) static IPSEC_INNER_WORKER_QUEUE_POISON_RECOVERIES_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static IPSEC_INNER_VERDICT_QUEUE_FULL_TOTAL: AtomicU64 = AtomicU64::new(0);
/// #17291 (R4-Q10-02): verdict inbox poison recoveries (once per poison event
/// via `BoundedInbox`).
pub(crate) static IPSEC_INNER_VERDICT_QUEUE_POISON_RECOVERIES_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static IPSEC_INNER_SLAB_EXHAUSTED_TOTAL: AtomicU64 = AtomicU64::new(0);
/// #17286 (R4-Q10-01): slab buffer mutex poison recoveries across all slab
/// accessors and release paths. Incremented once per poison event (`clear_poison`
/// restores the unpoisoned fast path).
pub(crate) static IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static IPSEC_INNER_WORKER_RETIRED_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL: AtomicU64 = AtomicU64::new(0);
pub(crate) static IPSEC_INNER_ORPHAN_PROVISIONAL_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Test-only serializer for tests that assert exact deltas on the process-global
/// [`IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL`] counter across parallel `cargo test`
/// threads.
#[cfg(test)]
pub(crate) static IPSEC_INNER_ORPHAN_REAP_TEST_LOCK: Mutex<()> = Mutex::new(());

/// D11 pool-slot descriptor (Rust-internal, never on a socket). Immutable once
/// enqueued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IpsecInnerDescriptor {
    pub slab_id: u32,
    pub len: u32,
    pub tunnel_if_id: u32,
    pub stn_ifindex: u32,
    pub stn: [u8; IPSEC_INNER_STN_MAX],
    pub stn_len: u8,
    pub inner_family: u8,
    pub inner_eth_proto: u16,
    pub protocol: u8,
    pub rel_l4_offset: u16,
    pub payload_offset: u16,
    pub logical_ifindex: i32,
    pub rx_queue_index: u32,
    pub flow_tag: u64,
    pub advisory_zone_id: u32,
    pub advisory_if_id: u32,
    /// Expected route domain (`D_usp1` = kernel main table, non-VRF).
    pub expected_routing_domain: u32,
    pub expected_fib_table: u32,
    pub permit_epoch: u64,
    pub queue_number: u16,
    pub queue_epoch: u64,
    pub snapshot_generation: u64,
    pub config_generation: u64,
    pub fib_generation: u32,
    pub pmech_inventory_generation: u64,
    pub pmech_inventory_fib_generation: u32,
    pub pmech_policy_identity: [u8; 32],
    pub phase_epoch: u64,
    pub worker_set_generation: u64,
    pub request_id: u64,
    pub connection_id: u64,
    pub flags: u8,
    /// Go-stamped absolute CLOCK_MONOTONIC acknowledgement deadline.
    pub deadline_mono_ns: u64,
    /// Enqueue instant (monotonic ns) retained for non-P2 relative accounting.
    pub enqueue_ns: u64,
}

/// Worker verdict posted to the D11 verdict queue. V1 carries Deny or
/// WouldPermit only; WouldPermit is a VERDICT, not a counter (Go owns the
/// suppression counter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IpsecInnerVerdict {
    Deny {
        request_id: u64,
        connection_id: u64,
        stage: &'static str,
        reason: u8,
        policy_id: u32,
    },
    WouldPermit {
        request_id: u64,
        connection_id: u64,
    },
}

impl IpsecInnerVerdict {
    pub(crate) fn request_id(&self) -> u64 {
        match self {
            Self::Deny { request_id, .. } | Self::WouldPermit { request_id, .. } => *request_id,
        }
    }

    pub(crate) fn connection_id(&self) -> u64 {
        match self {
            Self::Deny { connection_id, .. } | Self::WouldPermit { connection_id, .. } => {
                *connection_id
            }
            }
        }
}

/// Slab slot lifecycle states.
const SLOT_FREE: u8 = 0;
const SLOT_ENQUEUED: u8 = 1;
const SLOT_WORKER_OWNED: u8 = 2;
const SLOT_VERDICT_POSTED: u8 = 3;
/// A timeout/reaper may revoke accounting while the worker still holds a
/// hazard reference.  REAP_PENDING is deliberately not FREE: the bytes stay
/// pinned until the worker's late completion/ACK drops the last reference.
const SLOT_REAP_PENDING: u8 = 4;

struct SlabSlot {
    buf: Mutex<Vec<u8>>,
    state: AtomicU8,
    /// Hazard/refcount: bytes stay alive while a worker may still read them.
    refs: AtomicU32,
}

/// #17286 (R4-Q10-01): unified blocking poison recovery for [`SlabSlot::buf`].
/// Recovers the committed buffer, clears poison so subsequent locks take the
/// fast path, and counts once per poison event.
#[inline]
fn slab_lock_recover(buf: &Mutex<Vec<u8>>) -> std::sync::MutexGuard<'_, Vec<u8>> {
    crate::sync_util::lock_tolerant_counted(buf, Some(&IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL))
}

/// #17286 (R4-Q10-01): unified non-blocking poison recovery for
/// [`SlabSlot::buf`]. Returns `None` only on genuine contention (`WouldBlock`);
/// a poisoned mutex is recovered, cleared, and counted once.
#[inline]
fn slab_try_lock_recover(buf: &Mutex<Vec<u8>>) -> Option<std::sync::MutexGuard<'_, Vec<u8>>> {
    match buf.try_lock() {
        Ok(guard) => Some(guard),
        Err(std::sync::TryLockError::WouldBlock) => None,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => {
            buf.clear_poison();
            IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL.fetch_add(1, Ordering::Relaxed);
            Some(poisoned.into_inner())
        }
    }
}

/// Rust-side slab pool with a hard cap. Sockets write directly into an
/// acquired slab; free slots are recycled without allocation.
pub(crate) struct IpsecInnerSlabPool {
    slots: Vec<SlabSlot>,
}

impl IpsecInnerSlabPool {
    pub(crate) fn new() -> Self {
        let mut slots = Vec::with_capacity(IPSEC_INNER_SLAB_CAP);
        for _ in 0..IPSEC_INNER_SLAB_CAP {
            slots.push(SlabSlot {
                buf: Mutex::new(Vec::with_capacity(IPSEC_INNER_SLAB_BYTES)),
                state: AtomicU8::new(SLOT_FREE),
                refs: AtomicU32::new(0),
            });
        }
        Self { slots }
    }

    /// Acquire a free slot into ENQUEUED (refs=1). `None` on exhaustion (E25).
    pub(crate) fn acquire(&self) -> Option<u32> {
        for (id, slot) in self.slots.iter().enumerate() {
            if slot
                .state
                .compare_exchange(SLOT_FREE, SLOT_ENQUEUED, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                slot.refs.store(1, Ordering::Release);
                return Some(id as u32);
            }
        }
        IPSEC_INNER_SLAB_EXHAUSTED_TOTAL.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Mutable access to an acquired slot's buffer (socket recv target).
    /// #17286: recovers uniformly from mutex poison (`clear_poison` + counter)
    /// so a contained worker panic never leaves a recycled slot unusable.
    pub(crate) fn buffer(&self, slab_id: u32) -> Option<std::sync::MutexGuard<'_, Vec<u8>>> {
        self.slots
            .get(slab_id as usize)
            .map(|s| slab_lock_recover(&s.buf))
    }

    /// Nonblocking mutable access for the socket/submit producer. Contention
    /// (`WouldBlock`) is treated as a slab refusal so no producer path waits on
    /// a worker-held buffer lock; mutex poison is recovered uniformly with
    /// [`Self::buffer`] and the release paths (#17286).
    pub(crate) fn try_buffer(&self, slab_id: u32) -> Option<std::sync::MutexGuard<'_, Vec<u8>>> {
        slab_try_lock_recover(&self.slots.get(slab_id as usize)?.buf)
    }

    /// Worker takes ownership at dequeue (ENQUEUED -> WORKER_OWNED).  The
    /// acquired reference is transferred to the worker; it is not dropped by
    /// the reaper while this state is live.
    pub(crate) fn mark_worker_owned(&self, slab_id: u32) -> bool {
        self.slots
            .get(slab_id as usize)
            .map(|s| {
                s.state
                    .compare_exchange(
                        SLOT_ENQUEUED,
                        SLOT_WORKER_OWNED,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            })
            .unwrap_or(false)
    }

    pub(crate) fn mark_verdict_posted(&self, slab_id: u32) -> bool {
        self.slots
            .get(slab_id as usize)
            .map(|s| {
                s.state
                    .compare_exchange(
                        SLOT_WORKER_OWNED,
                        SLOT_VERDICT_POSTED,
                        Ordering::AcqRel,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            })
            .unwrap_or(false)
    }

    /// Completion ACK: drop one ref; the slot returns to FREE only when refs
    /// reach zero. Late/duplicate ACKs are discarded (`false`), never
    /// double-freed (no early pool reuse). A REAP_PENDING slot follows the
    /// same path: the reaper has won terminal accounting, but the worker's
    /// hazard still owns the bytes.
    pub(crate) fn ack_release(&self, slab_id: u32) -> bool {
        let Some(slot) = self.slots.get(slab_id as usize) else {
            return false;
        };
        let state = slot.state.load(Ordering::Acquire);
        // Only an acquired/worker/terminal slot may release; a FREE slot ACK
        // is a late duplicate. REAP_PENDING is explicitly accepted so a late
        // worker ACK is what finally permits reuse.
        if state == SLOT_FREE {
            return false;
        }
        let prev = slot.refs.fetch_sub(1, Ordering::AcqRel);
        if prev == 0 {
            slot.refs.store(0, Ordering::Release);
            return false;
        }
        if prev == 1 {
            // Last hazard/reference: reclaim. A concurrent acquire cannot
            // observe FREE before this store, so reuse is strictly post-ACK.
            // #17286: recover poison and clear buffer before publishing FREE.
            slab_lock_recover(&slot.buf).clear();
            slot.state.store(SLOT_FREE, Ordering::Release);
            return true;
        }
        false
    }

    /// Reaper path for a slot whose descriptor is terminalized before a
    /// worker takes ownership. ENQUEUED can be reclaimed immediately, but
    /// reclamation first enters REAP_PENDING and clears/reset refs while the
    /// slot is unavailable. Only then is FREE published; this closes the
    /// acquire-vs-clear race where a producer could otherwise reuse bytes
    /// between a FREE store and the reaper's reset.
    ///
    /// If a worker owns the slot, mark REAP_PENDING and retain its hazard ref;
    /// `ack_release` must run before the slot can become FREE.
    pub(crate) fn force_release(&self, slab_id: u32) -> bool {
        let Some(slot) = self.slots.get(slab_id as usize) else {
            return false;
        };
        let state = slot.state.load(Ordering::Acquire);
        if state == SLOT_ENQUEUED {
            if slot
                .state
                .compare_exchange(
                    SLOT_ENQUEUED,
                    SLOT_REAP_PENDING,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_err()
            {
                return false;
            }
            // The slot is not FREE while reset runs, so acquire() cannot
            // race this clear or observe a half-reset buffer.
            // #17286: recover poison and clear buffer before publishing FREE.
            slot.refs.store(0, Ordering::Release);
            slab_lock_recover(&slot.buf).clear();
            slot.state.store(SLOT_FREE, Ordering::Release);
            return true;
        }
        if state == SLOT_WORKER_OWNED
            && slot
                .state
                .compare_exchange(
                    SLOT_WORKER_OWNED,
                    SLOT_REAP_PENDING,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            return false;
        }
        if state == SLOT_VERDICT_POSTED
            && slot
                .state
                .compare_exchange(
                    SLOT_VERDICT_POSTED,
                    SLOT_REAP_PENDING,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            return false;
        }
        false
    }
    /// Reclaim a slot after the owning worker has terminated and its join/
    /// quiescence witness proves no late ACK can touch the bytes. Unlike
    /// `force_release`, this may clear WORKER_OWNED/VERDICT_POSTED directly;
    /// callers MUST NOT invoke it while the worker can still run.
    pub(crate) fn reclaim_after_worker_death(&self, slab_id: u32) -> bool {
        let Some(slot) = self.slots.get(slab_id as usize) else {
            return false;
        };
        let state = slot.state.load(Ordering::Acquire);
        if state == SLOT_ENQUEUED {
            return self.force_release(slab_id);
        }
        if !matches!(state, SLOT_WORKER_OWNED | SLOT_VERDICT_POSTED | SLOT_REAP_PENDING) {
            return false;
        }
        if state != SLOT_REAP_PENDING
            && slot
                .state
                .compare_exchange(
                    state,
                    SLOT_REAP_PENDING,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                )
                .is_err()
        {
            return false;
        }
        slot.refs.store(0, Ordering::Release);
        // #17286: recover poison and clear buffer before publishing FREE.
        slab_lock_recover(&slot.buf).clear();
        slot.state.store(SLOT_FREE, Ordering::Release);
        true
    }

    #[cfg(test)]
    pub(crate) fn free_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.state.load(Ordering::Relaxed) == SLOT_FREE)
            .count()
    }
}

impl Default for IpsecInnerSlabPool {
    fn default() -> Self {
        Self::new()
    }
}

/// #15151 (B12-03): why an enqueue was refused. `Busy` is lock
/// contention (retryable, queue may be empty); `Full` is genuine
/// depth exhaustion or a retired (closed) queue. Only `Full` counts
/// E23 / `WORKER_QUEUE_FULL`; `Busy` counts the separate BUSY counter.
#[derive(Debug)]
pub(crate) enum IpsecInnerEnqueueError {
    Busy(IpsecInnerDescriptor),
    Full(IpsecInnerDescriptor),
}

impl IpsecInnerEnqueueError {
    pub(crate) fn into_desc(self) -> IpsecInnerDescriptor {
        match self {
            Self::Busy(d) | Self::Full(d) => d,
        }
    }
    pub(crate) fn is_busy(&self) -> bool {
        matches!(self, Self::Busy(_))
    }
}

/// Per-worker bounded MPSC ingress queue carrying pool-slot descriptors.
/// #17291: thin newtype over the shared [`BoundedInbox`].
pub(crate) struct IpsecInnerIngressQueue {
    worker_id: u32,
    inbox: BoundedInbox<IpsecInnerDescriptor, IPSEC_INNER_QUEUE_DEPTH>,
}

impl IpsecInnerIngressQueue {
    pub(crate) fn new(worker_id: u32) -> Self {
        Self {
            worker_id,
            inbox: BoundedInbox::new(&IPSEC_INNER_WORKER_QUEUE_POISON_RECOVERIES_TOTAL),
        }
    }

    pub(crate) fn worker_id(&self) -> u32 {
        self.worker_id
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.inbox.is_closed()
    }

    /// #15151: lock-free exact pending depth (maintained under the lock).
    pub(crate) fn pending_len(&self) -> usize {
        self.inbox.pending_len()
    }

    /// #15151: lock-free emptiness gate for the worker poll path.
    pub(crate) fn has_pending(&self) -> bool {
        self.inbox.has_pending()
    }

    /// Try-or-drop enqueue. The producer never waits on a worker-owned
    /// queue. #15151: contention is `Busy` (BUSY counter, retryable),
    /// never E23 FULL; only genuine depth exhaustion / closed counts FULL.
    pub(crate) fn try_enqueue(
        &self,
        desc: IpsecInnerDescriptor,
    ) -> Result<(), IpsecInnerEnqueueError> {
        match self.inbox.try_push(desc) {
            Ok(()) => Ok(()),
            Err(Refused::Busy(desc)) => {
                IPSEC_INNER_WORKER_QUEUE_BUSY_TOTAL.fetch_add(1, Ordering::Relaxed);
                Err(IpsecInnerEnqueueError::Busy(desc))
            }
            Err(Refused::Full(desc) | Refused::Closed(desc)) => {
                IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.fetch_add(1, Ordering::Relaxed);
                Err(IpsecInnerEnqueueError::Full(desc))
            }
        }
    }

    /// Atomically close the queue and drain everything. Retirement/reaper path
    /// only; allocation is outside the worker poll hot path. Idempotent: a
    /// second call drains stragglers (normally none, since `try_enqueue`
    /// rejects after close) without reopening.
    pub(crate) fn close_and_drain(&self) -> Vec<IpsecInnerDescriptor> {
        self.inbox.close_and_drain()
    }

    /// Drain up to `budget` descriptors into a caller-owned, preallocated
    /// batch (prefix, FIFO preserved). The worker owns two such batches and
    /// alternates them; this path performs no per-poll allocation.
    /// #15151: an empty queue returns without taking the lock.
    pub(crate) fn drain_into(
        &self,
        scratch: &mut Vec<IpsecInnerDescriptor>,
        budget: usize,
    ) -> bool {
        debug_assert!(
            scratch.capacity() >= budget.min(IPSEC_INNER_DRAIN_BUDGET),
            "D11 worker scratch must be preallocated for its poll budget"
        );
        self.inbox.drain_into(scratch, budget)
    }

    /// Compatibility helper for cold tests/reaper paths. Production workers
    /// MUST use [`Self::drain_into`] or [`IpsecInnerDoubleBatch`].
    #[cfg(test)]
    pub(crate) fn drain_budget(&self, budget: usize) -> Vec<IpsecInnerDescriptor> {
        let mut scratch = Vec::with_capacity(budget.min(IPSEC_INNER_DRAIN_BUDGET));
        self.drain_into(&mut scratch, budget);
        scratch
    }

    /// Drain everything (retirement/reaper path only; allocation is outside
    /// the worker poll hot path).
    #[cfg(test)]
    pub(crate) fn drain_all(&self) -> Vec<IpsecInnerDescriptor> {
        let mut drained = Vec::new();
        self.inbox.drain_into(&mut drained, usize::MAX);
        drained
    }

    #[cfg(test)]
    pub(crate) fn lock_for_test(
        &self,
    ) -> std::sync::MutexGuard<'_, VecDeque<IpsecInnerDescriptor>> {
        self.inbox.lock_for_test()
    }

    #[cfg(test)]
    pub(crate) fn is_poisoned(&self) -> bool {
        self.inbox.is_poisoned()
    }

    pub(crate) fn len(&self) -> usize {
        self.pending_len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        !self.has_pending()
    }
}

/// Two-batch double buffer for the worker poll body. Batches are allocated
/// once at worker construction and alternated; a producer never borrows a
/// worker-owned batch, so queue drain and adjudication can be pipelined without
/// a copy or hot-loop allocation.
pub(crate) struct IpsecInnerDoubleBatch {
    batches: [Vec<IpsecInnerDescriptor>; 2],
    next: usize,
    last: usize,
}

impl IpsecInnerDoubleBatch {
    pub(crate) fn new() -> Self {
        Self {
            batches: [
                Vec::with_capacity(IPSEC_INNER_DRAIN_BUDGET),
                Vec::with_capacity(IPSEC_INNER_DRAIN_BUDGET),
            ],
            next: 0,
            last: 0,
        }
    }

    /// Fill and return the next batch. The returned slice remains valid until
    /// the next call (callers must finish adjudication before then).
    pub(crate) fn drain_next(
        &mut self,
        queue: &IpsecInnerIngressQueue,
    ) -> &[IpsecInnerDescriptor] {
        let idx = self.next;
        self.next ^= 1;
        self.last = idx;
        queue.drain_into(&mut self.batches[idx], IPSEC_INNER_DRAIN_BUDGET);
        &self.batches[idx]
    }

    pub(crate) fn current(&self) -> &[IpsecInnerDescriptor] {
        &self.batches[self.last]
    }
}

impl Default for IpsecInnerDoubleBatch {
    fn default() -> Self {
        Self::new()
    }
}
/// Bounded verdict queue (worker -> ReinjectCore). A verdict post never
/// converts contention into a verdict change: `post` waits on the mutex
/// (#15150) and only a true-full queue at depth refuses, counting E24.
/// #17291: thin newtype over the shared [`BoundedInbox`].
pub(crate) struct IpsecInnerVerdictQueue {
    inbox: BoundedInbox<IpsecInnerVerdict, IPSEC_INNER_VERDICT_QUEUE_DEPTH>,
}

impl IpsecInnerVerdictQueue {
    pub(crate) fn new() -> Self {
        Self {
            inbox: BoundedInbox::new(&IPSEC_INNER_VERDICT_QUEUE_POISON_RECOVERIES_TOTAL),
        }
    }

    pub(crate) fn pending_len(&self) -> usize {
        self.inbox.pending_len()
    }

    pub(crate) fn has_pending(&self) -> bool {
        self.inbox.has_pending()
    }

    /// Blocking post: the producer waits for the queue mutex rather than
    /// turning a momentary hold (the consumer drains every worker tick)
    /// into a lost verdict. Only a true-full queue refuses (#15150).
    pub(crate) fn post(&self, verdict: IpsecInnerVerdict) -> Result<(), IpsecInnerVerdict> {
        match self.inbox.push(verdict) {
            Ok(()) => Ok(()),
            Err(Refused::Full(v) | Refused::Closed(v) | Refused::Busy(v)) => {
                IPSEC_INNER_VERDICT_QUEUE_FULL_TOTAL.fetch_add(1, Ordering::Relaxed);
                Err(v)
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn drain_budget(&self, budget: usize) -> Vec<IpsecInnerVerdict> {
        let mut out = Vec::with_capacity(budget.min(IPSEC_INNER_VERDICT_QUEUE_DEPTH));
        self.inbox.drain_into(&mut out, budget);
        out
    }

    #[cfg(test)]
    pub(crate) fn lock_for_test(&self) -> std::sync::MutexGuard<'_, VecDeque<IpsecInnerVerdict>> {
        self.inbox.lock_for_test()
    }

    #[cfg(test)]
    pub(crate) fn is_poisoned(&self) -> bool {
        self.inbox.is_poisoned()
    }

    pub(crate) fn len(&self) -> usize {
        self.pending_len()
    }

    /// #15151: an empty queue returns without taking the lock.
    pub(crate) fn drain_into(&self, scratch: &mut Vec<IpsecInnerVerdict>, budget: usize) -> bool {
        self.inbox.drain_into(scratch, budget)
    }
}

impl Default for IpsecInnerVerdictQueue {
    fn default() -> Self {
        Self::new()
    }
}

/// Result tombstone states for exactly-once terminal accounting.
const TOMBSTONE_PENDING: u8 = 0;
const TOMBSTONE_COMPLETED: u8 = 1;
const TOMBSTONE_ACCOUNTED: u8 = 2;

/// Per-request terminal-accounting record. The COMPLETED->ACCOUNTED CAS wins
/// the outcome exactly once; late results observe ACCOUNTED and are discarded.
pub(crate) struct RequestTombstone {
    state: AtomicU8,
    pub request_id: u64,
    pub worker_set_generation: u64,
}

impl RequestTombstone {
    pub(crate) fn new(request_id: u64, worker_set_generation: u64) -> Self {
        Self {
            state: AtomicU8::new(TOMBSTONE_PENDING),
            request_id,
            worker_set_generation,
        }
    }

    /// Record the worker decision. `false` if already completed (stale drain
    /// won first).
    pub(crate) fn complete(&self) -> bool {
        self.state
            .compare_exchange(
                TOMBSTONE_PENDING,
                TOMBSTONE_COMPLETED,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
    }

    /// Claim terminal accounting. `true` exactly once per request; late
    /// completions get `false` and must not emit a second event/counter.
    pub(crate) fn claim_accounting(&self) -> bool {
        self.state
            .compare_exchange(
                TOMBSTONE_COMPLETED,
                TOMBSTONE_ACCOUNTED,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
    }

    /// Stale-drain path claims directly from PENDING (worker never decided).
    pub(crate) fn claim_stale(&self) -> bool {
        if self
            .state
            .compare_exchange(
                TOMBSTONE_PENDING,
                TOMBSTONE_COMPLETED,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return false;
        }
        self.claim_accounting()
    }

    #[cfg(test)]
    pub(crate) fn is_accounted(&self) -> bool {
        self.state.load(Ordering::Acquire) == TOMBSTONE_ACCOUNTED
    }
}

/// Provisional-handle phases (D11 journal). `Committing`/`RollingBack` are
/// nonterminal recovery tracks: the record carries a stored writer result plus
/// idempotent progress bits so a reaper resumes exactly the missing effects
/// after owner death. `UncertainDenied` is the fail-closed terminal for
/// unknown/possible emission; it is neither `Committed` nor `RolledBack`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProvisionalPhase {
    Prepared,
    WriteStarted,
    Committing,
    RollingBack,
    Committed,
    RolledBack,
    UncertainDenied,
}

impl ProvisionalPhase {
    pub(crate) fn is_terminal(self) -> bool {
        matches!(
            self,
            ProvisionalPhase::Committed
                | ProvisionalPhase::RolledBack
                | ProvisionalPhase::UncertainDenied
        )
    }
}

/// Typed writer result stored durably in the journal (F.1). `None` on the
/// record means no result was observed yet. Written is authoritative only when
/// `output_bytes` matches the stored proof's expected length
/// (`ProvisionalRecord::written_proof_valid`); anything else is fail-closed
/// uncertain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProvisionalWriteResult {
    /// All `output_bytes` reached the device; commit track only.
    Written { output_bytes: u32 },
    /// Definitive pre- or post-write no-emission; rollback track only.
    NothingWritten,
    /// Bytes are (or may be) on the device; never commit, never roll back.
    Transferred,
    /// Writer outcome unknown (partial/timeout/lost); never commit or roll back.
    Uncertain,
}

/// Token-adjacent commit proof: output slab handle, expected transformed
/// length, and the bound request. Types mirror the D11 descriptor
/// (`IpsecInnerDescriptor::{slab_id, len, request_id}`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProvisionalOutputProof {
    pub slab_id: u32,
    pub expected_output_bytes: u32,
    pub request_id: u64,
}

/// Why a record entered the rollback track. Distinguishes the pre-write
/// cancel (fence refused before q0) from a definitive post-write no-emission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProvisionalRollbackCause {
    PreWriteCancel,
    DefinitiveNoWrite,
}

/// Idempotent commit/rollback progress bits (F.1). A bit is set only after
/// its effect is visible; every effect is idempotent by transaction
/// token/session id, so a reaper replays exactly the missing bits after death.
/// Commit bits live in the low half, rollback bits in the high half; the sets
/// are disjoint by construction.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ProvisionalProgress(u64);

impl ProvisionalProgress {
    /// Writer result persisted in the journal (shared by both tracks).
    pub(crate) const WRITE_RESULT_STORED: u64 = 1 << 0;
    /// Commit track: local pair rows committed.
    pub(crate) const LOCAL_PAIR_COMMITTED: u64 = 1 << 1;
    /// Commit track: NAT holder rows committed.
    pub(crate) const NAT_HOLDER_COMMITTED: u64 = 1 << 2;
    /// Commit track: shared forward-row committed.
    pub(crate) const SHARED_FORWARD_COMMITTED: u64 = 1 << 3;
    /// Commit track: shared reverse-row committed.
    pub(crate) const SHARED_REVERSE_COMMITTED: u64 = 1 << 4;
    /// Commit track: shared NAT-row committed.
    pub(crate) const SHARED_NAT_COMMITTED: u64 = 1 << 5;
    /// Commit track: shared forward-wire row committed.
    pub(crate) const SHARED_FORWARD_WIRE_COMMITTED: u64 = 1 << 6;
    /// Commit track: shared index row committed.
    pub(crate) const SHARED_INDEX_COMMITTED: u64 = 1 << 7;
    /// Commit track: directory published Live (last primary effect).
    pub(crate) const DIRECTORY_LIVE: u64 = 1 << 8;
    /// Commit track: reverse waiters woken.
    pub(crate) const REVERSE_WAKE_COMPLETE: u64 = 1 << 9;
    /// Commit track: Written completion queued (after primary effects).
    pub(crate) const GO_COMPLETION_QUEUED: u64 = 1 << 10;
    /// Commit track: D11 ACK observed and slab released.
    pub(crate) const D11_ACKED_AND_SLAB_RELEASED: u64 = 1 << 11;
    /// Rollback track: local capacity released.
    pub(crate) const LOCAL_CAPACITY_RELEASED: u64 = 1 << 32;
    /// Rollback track: local key released.
    pub(crate) const LOCAL_KEY_RELEASED: u64 = 1 << 33;
    /// Rollback track: local alias released.
    pub(crate) const LOCAL_ALIAS_RELEASED: u64 = 1 << 34;
    /// Rollback track: NAT reservation released.
    pub(crate) const NAT_RESERVATION_RELEASED: u64 = 1 << 35;
    /// Rollback track: NAT retained pin released.
    pub(crate) const NAT_PIN_RELEASED: u64 = 1 << 36;
    /// Rollback track: shared forward reservation released.
    pub(crate) const SHARED_FORWARD_RELEASED: u64 = 1 << 37;
    /// Rollback track: shared reverse reservation released.
    pub(crate) const SHARED_REVERSE_RELEASED: u64 = 1 << 38;
    /// Rollback track: shared NAT reservation released.
    pub(crate) const SHARED_NAT_RELEASED: u64 = 1 << 39;
    /// Rollback track: shared forward-wire reservation released.
    pub(crate) const SHARED_FORWARD_WIRE_RELEASED: u64 = 1 << 40;
    /// Rollback track: shared index reservation released.
    pub(crate) const SHARED_INDEX_RELEASED: u64 = 1 << 41;
    /// Rollback track: directory Pending claim removed.
    pub(crate) const DIRECTORY_PENDING_REMOVED: u64 = 1 << 42;
    /// Rollback track: waiters refused/recycled.
    pub(crate) const WAITERS_REFUSED: u64 = 1 << 43;
    /// Rollback track: denial/refusal completion queued (exactly once).
    pub(crate) const ROLLBACK_GO_COMPLETION_QUEUED: u64 = 1 << 44;
    /// Rollback track: D11 ACK observed and slab released.
    pub(crate) const ROLLBACK_D11_ACKED_AND_SLAB_RELEASED: u64 = 1 << 45;
    /// Uncertain track: possible-use claims marked denied.
    pub(crate) const UNCERTAIN_DIRECTORY_DENIED: u64 = 1 << 46;
    /// Uncertain track: reverse waiters refused/recycled.
    pub(crate) const UNCERTAIN_WAITERS_REFUSED: u64 = 1 << 47;
    /// Uncertain track: one uncertain completion queued.
    pub(crate) const UNCERTAIN_GO_COMPLETION_QUEUED: u64 = 1 << 48;
    /// Uncertain track: D11 ACK observed and slab released.
    pub(crate) const UNCERTAIN_D11_ACKED_AND_SLAB_RELEASED: u64 = 1 << 49;


    fn set(&mut self, bit: u64) {
        self.0 |= bit;
    }


    pub(crate) fn has(self, bit: u64) -> bool {
        self.0 & bit != 0
    }

    pub(crate) fn bits(self) -> u64 {
        self.0
    }
    fn commit_effects_complete(self) -> bool {
        [
            Self::WRITE_RESULT_STORED,
            Self::LOCAL_PAIR_COMMITTED,
            Self::NAT_HOLDER_COMMITTED,
            Self::SHARED_FORWARD_COMMITTED,
            Self::SHARED_REVERSE_COMMITTED,
            Self::SHARED_NAT_COMMITTED,
            Self::SHARED_FORWARD_WIRE_COMMITTED,
            Self::SHARED_INDEX_COMMITTED,
            Self::DIRECTORY_LIVE,
            Self::REVERSE_WAKE_COMPLETE,
            Self::GO_COMPLETION_QUEUED,
            Self::D11_ACKED_AND_SLAB_RELEASED,
        ]
        .into_iter()
        .all(|bit| self.has(bit))
    }

    fn rollback_effects_complete(self) -> bool {
        [
            Self::WRITE_RESULT_STORED,
            Self::LOCAL_CAPACITY_RELEASED,
            Self::LOCAL_KEY_RELEASED,
            Self::LOCAL_ALIAS_RELEASED,
            Self::NAT_RESERVATION_RELEASED,
            Self::NAT_PIN_RELEASED,
            Self::SHARED_FORWARD_RELEASED,
            Self::SHARED_REVERSE_RELEASED,
            Self::SHARED_NAT_RELEASED,
            Self::SHARED_FORWARD_WIRE_RELEASED,
            Self::SHARED_INDEX_RELEASED,
            Self::DIRECTORY_PENDING_REMOVED,
            Self::WAITERS_REFUSED,
            Self::ROLLBACK_GO_COMPLETION_QUEUED,
            Self::ROLLBACK_D11_ACKED_AND_SLAB_RELEASED,
        ]
        .into_iter()
        .all(|bit| self.has(bit))
    }

    fn uncertain_effects_complete(self) -> bool {
        [
            Self::UNCERTAIN_DIRECTORY_DENIED,
            Self::UNCERTAIN_WAITERS_REFUSED,
            Self::UNCERTAIN_GO_COMPLETION_QUEUED,
            Self::UNCERTAIN_D11_ACKED_AND_SLAB_RELEASED,
        ]
        .into_iter()
        .all(|bit| self.has(bit))
    }

    fn record_can_close(record: &ProvisionalRecord) -> bool {
        match record.phase {
            ProvisionalPhase::Committed => record.progress.commit_effects_complete(),
            ProvisionalPhase::RolledBack => record.progress.rollback_effects_complete(),
            ProvisionalPhase::UncertainDenied => record.progress.uncertain_effects_complete(),
            ProvisionalPhase::Prepared
            | ProvisionalPhase::WriteStarted
            | ProvisionalPhase::Committing
            | ProvisionalPhase::RollingBack => false,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ProvisionalRecord {
    pub owner_worker: u32,
    pub owner_generation: u64,
    pub phase: ProvisionalPhase,
    pub request_ids: Vec<u64>,
    pub generation: u64,
    /// Commit proof (slab handle, expected length, bound request).
    pub proof: Option<ProvisionalOutputProof>,
    /// Durably stored writer result; `None` means unobserved.
    pub result: Option<ProvisionalWriteResult>,
    /// Why rollback started; `None` outside the rollback track.
    pub rollback_cause: Option<ProvisionalRollbackCause>,
    /// Idempotent commit/rollback progress; reaper replays missing bits.
    pub progress: ProvisionalProgress,
    /// Normal plan expiry (monotonic ns, protocol/session-timeout derived);
    /// retained claims/pins live until this point.
    pub plan_expiry_ns: Option<u64>,
}

impl ProvisionalRecord {
    /// Stored `Written` result whose byte count matches the stored proof.
    /// This is the ONLY evidence that authorizes the commit track; a missing
    /// proof, a byte mismatch, or any other result fails closed.
    fn proof_is_bound(&self) -> bool {
        self.proof.is_some_and(|proof| {
            proof.slab_id < IPSEC_INNER_SLAB_CAP as u32
                && proof.expected_output_bytes > 0
                && proof.expected_output_bytes <= IPSEC_INNER_SLAB_BYTES as u32
                && self.request_ids.contains(&proof.request_id)
        })
    }

    /// Stored `Written` result whose byte count matches the stored, request-
    /// bound D11 slab proof. This is the ONLY evidence that authorizes the
    /// commit track; a missing proof, invalid slab/request, byte mismatch, or
    /// any other result fails closed.
    pub(crate) fn written_proof_valid(&self) -> bool {
        self.proof_is_bound()
            && matches!(
                (self.result, self.proof),
                (
                    Some(ProvisionalWriteResult::Written { output_bytes }),
                    Some(proof)
                ) if output_bytes == proof.expected_output_bytes
            )
    }

    /// Definitive no-emission: a stored `NothingWritten` result, or no result
    /// at all in Prepared / RollingBack with a pre-write-cancel cause. A
    /// pre-write cause is not authority once WriteStarted was reached. Any
    /// observed Written/Transferred/Uncertain result defeats this.
    pub(crate) fn definitive_no_write(&self) -> bool {
        match self.result {
            Some(ProvisionalWriteResult::NothingWritten) => true,
            None => match self.phase {
                ProvisionalPhase::Prepared => {
                    self.rollback_cause != Some(ProvisionalRollbackCause::DefinitiveNoWrite)
                }
                ProvisionalPhase::RollingBack => {
                    self.rollback_cause == Some(ProvisionalRollbackCause::PreWriteCancel)
                }
                _ => false,
            },
            Some(_) => false,
        }
    }

    fn can_transition_to(&self, next: ProvisionalPhase) -> bool {
        if self.phase == next {
            return true;
        }
        if self.phase.is_terminal() {
            return false;
        }
        match (self.phase, next) {
            (ProvisionalPhase::Prepared, ProvisionalPhase::WriteStarted) => {
                self.proof_is_bound()
                    && self.plan_expiry_ns.is_some_and(|expiry| expiry > 0)
                    && self.result.is_none()
                    && self.rollback_cause.is_none()
            }
            (ProvisionalPhase::WriteStarted, ProvisionalPhase::Committing) => {
                self.written_proof_valid()
                    && self.progress.has(ProvisionalProgress::WRITE_RESULT_STORED)
            }
            (ProvisionalPhase::Prepared, ProvisionalPhase::RollingBack) => {
                self.definitive_no_write()
            }
            (ProvisionalPhase::WriteStarted, ProvisionalPhase::RollingBack) => {
                self.result == Some(ProvisionalWriteResult::NothingWritten)
                    && self.progress.has(ProvisionalProgress::WRITE_RESULT_STORED)
            }
            (ProvisionalPhase::Committing, ProvisionalPhase::Committed) => {
                self.progress.commit_effects_complete()
            }
            (ProvisionalPhase::RollingBack, ProvisionalPhase::RolledBack) => {
                self.progress.rollback_effects_complete()
            }
            (_, ProvisionalPhase::UncertainDenied) => true,
            _ => false,
        }
    }

    fn can_mark_progress(&self, bit: u64) -> bool {
        use ProvisionalProgress as P;
        let has = |required| self.progress.has(required);
        let prerequisite_present = match bit {
            P::WRITE_RESULT_STORED => self.result.is_some(),
            P::LOCAL_PAIR_COMMITTED => true,
            P::NAT_HOLDER_COMMITTED => has(P::LOCAL_PAIR_COMMITTED),
            P::SHARED_FORWARD_COMMITTED => has(P::NAT_HOLDER_COMMITTED),
            P::SHARED_REVERSE_COMMITTED => has(P::SHARED_FORWARD_COMMITTED),
            P::SHARED_NAT_COMMITTED => has(P::SHARED_REVERSE_COMMITTED),
            P::SHARED_FORWARD_WIRE_COMMITTED => has(P::SHARED_NAT_COMMITTED),
            P::SHARED_INDEX_COMMITTED => has(P::SHARED_FORWARD_WIRE_COMMITTED),
            P::DIRECTORY_LIVE => has(P::SHARED_INDEX_COMMITTED),
            P::REVERSE_WAKE_COMPLETE => has(P::DIRECTORY_LIVE),
            P::GO_COMPLETION_QUEUED => has(P::REVERSE_WAKE_COMPLETE),
            P::D11_ACKED_AND_SLAB_RELEASED => has(P::GO_COMPLETION_QUEUED),
            P::LOCAL_CAPACITY_RELEASED => true,
            P::LOCAL_KEY_RELEASED => has(P::LOCAL_CAPACITY_RELEASED),
            P::LOCAL_ALIAS_RELEASED => has(P::LOCAL_KEY_RELEASED),
            P::NAT_RESERVATION_RELEASED => has(P::LOCAL_ALIAS_RELEASED),
            P::NAT_PIN_RELEASED => has(P::NAT_RESERVATION_RELEASED),
            P::SHARED_FORWARD_RELEASED => has(P::NAT_PIN_RELEASED),
            P::SHARED_REVERSE_RELEASED => has(P::SHARED_FORWARD_RELEASED),
            P::SHARED_NAT_RELEASED => has(P::SHARED_REVERSE_RELEASED),
            P::SHARED_FORWARD_WIRE_RELEASED => has(P::SHARED_NAT_RELEASED),
            P::SHARED_INDEX_RELEASED => has(P::SHARED_FORWARD_WIRE_RELEASED),
            P::DIRECTORY_PENDING_REMOVED => has(P::SHARED_INDEX_RELEASED),
            P::WAITERS_REFUSED => has(P::DIRECTORY_PENDING_REMOVED),
            P::ROLLBACK_GO_COMPLETION_QUEUED => has(P::WAITERS_REFUSED),
            P::ROLLBACK_D11_ACKED_AND_SLAB_RELEASED => {
                has(P::ROLLBACK_GO_COMPLETION_QUEUED)
            }
            P::UNCERTAIN_DIRECTORY_DENIED => true,
            P::UNCERTAIN_WAITERS_REFUSED => has(P::UNCERTAIN_DIRECTORY_DENIED),
            P::UNCERTAIN_GO_COMPLETION_QUEUED => has(P::UNCERTAIN_WAITERS_REFUSED),
            P::UNCERTAIN_D11_ACKED_AND_SLAB_RELEASED => {
                has(P::UNCERTAIN_GO_COMPLETION_QUEUED)
            }
            _ => return false,
        };
        let phase_and_proof_valid = match bit {
            P::WRITE_RESULT_STORED => true,
            P::LOCAL_PAIR_COMMITTED
            | P::NAT_HOLDER_COMMITTED
            | P::SHARED_FORWARD_COMMITTED
            | P::SHARED_REVERSE_COMMITTED
            | P::SHARED_NAT_COMMITTED
            | P::SHARED_FORWARD_WIRE_COMMITTED
            | P::SHARED_INDEX_COMMITTED
            | P::DIRECTORY_LIVE
            | P::REVERSE_WAKE_COMPLETE
            | P::GO_COMPLETION_QUEUED
            | P::D11_ACKED_AND_SLAB_RELEASED => {
                self.phase == ProvisionalPhase::Committing && self.written_proof_valid()
            }
            P::LOCAL_CAPACITY_RELEASED
            | P::LOCAL_KEY_RELEASED
            | P::LOCAL_ALIAS_RELEASED
            | P::NAT_RESERVATION_RELEASED
            | P::NAT_PIN_RELEASED
            | P::SHARED_FORWARD_RELEASED
            | P::SHARED_REVERSE_RELEASED
            | P::SHARED_NAT_RELEASED
            | P::SHARED_FORWARD_WIRE_RELEASED
            | P::SHARED_INDEX_RELEASED
            | P::DIRECTORY_PENDING_REMOVED
            | P::WAITERS_REFUSED
            | P::ROLLBACK_GO_COMPLETION_QUEUED
            | P::ROLLBACK_D11_ACKED_AND_SLAB_RELEASED => {
                self.phase == ProvisionalPhase::RollingBack && self.definitive_no_write()
            }
            P::UNCERTAIN_DIRECTORY_DENIED
            | P::UNCERTAIN_WAITERS_REFUSED
            | P::UNCERTAIN_GO_COMPLETION_QUEUED
            | P::UNCERTAIN_D11_ACKED_AND_SLAB_RELEASED => {
                self.phase == ProvisionalPhase::UncertainDenied
            }
            _ => false,
        };
        prerequisite_present && phase_and_proof_valid
    }
}

/// Bounded shared journal for verdict-issued handles. Bounded by the
/// slab/descriptor cap; never a best-effort log. V1 carries no permits, so
/// production verdicts never register here; the journal exists for the reaper
/// contract and fault-injection cells (S9.5-removal: permit paths register on
/// the S9.5 join).
pub(crate) struct ProvisionalJournal {
    records: Mutex<HashMap<u64, ProvisionalRecord>>,
    next_token: AtomicU64,
}

impl ProvisionalJournal {
    pub(crate) fn new() -> Self {
        Self {
            records: Mutex::new(HashMap::new()),
            next_token: AtomicU64::new(1),
        }
    }

    pub(crate) fn register(&self, record: ProvisionalRecord) -> Option<u64> {
        let mut records = lock_tolerant(&self.records);
        if records.len() >= IPSEC_INNER_SLAB_CAP {
            return None;
        }
        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        records.insert(token, record);
        Some(token)
    }

    /// Owner-only, proof-checked phase transition; `false` on wrong
    /// owner/generation, unknown token, illegal skip, or insufficient proof.
    /// Terminal state is immutable; repeating the current phase is idempotent.
    pub(crate) fn transition(
        &self,
        token: u64,
        owner_worker: u32,
        owner_generation: u64,
        phase: ProvisionalPhase,
    ) -> bool {
        self.update_owned(token, owner_worker, owner_generation, |rec| {
            if !rec.can_transition_to(phase) {
                return false;
            }
            if rec.phase == phase {
                return true;
            }
            if phase == ProvisionalPhase::RollingBack {
                let cause = rec.rollback_cause.unwrap_or_else(|| {
                    if rec.result == Some(ProvisionalWriteResult::NothingWritten) {
                        ProvisionalRollbackCause::DefinitiveNoWrite
                    } else {
                        ProvisionalRollbackCause::PreWriteCancel
                    }
                });
                if rec.rollback_cause.is_some_and(|existing| existing != cause) {
                    return false;
                }
                if rec.result.is_none() {
                    rec.result = Some(ProvisionalWriteResult::NothingWritten);
                    rec.progress.set(ProvisionalProgress::WRITE_RESULT_STORED);
                }
                rec.rollback_cause = Some(cause);
            }
            rec.phase = phase;
            true
        })
    }

    fn update_owned(
        &self,
        token: u64,
        owner_worker: u32,
        owner_generation: u64,
        update: impl FnOnce(&mut ProvisionalRecord) -> bool,
    ) -> bool {
        let mut records = lock_tolerant(&self.records);
        match records.get_mut(&token) {
            Some(rec)
                if rec.owner_worker == owner_worker && rec.owner_generation == owner_generation =>
            {
                update(rec)
            }
            _ => false,
        }
    }

    /// Store the exact D11 output slab proof once. Repeating the same proof is
    /// idempotent; a conflicting proof or wrong owner/generation is refused.
    pub(crate) fn store_proof(
        &self,
        token: u64,
        owner_worker: u32,
        owner_generation: u64,
        proof: ProvisionalOutputProof,
    ) -> bool {
        self.update_owned(token, owner_worker, owner_generation, |rec| {
            if rec.proof == Some(proof) {
                return true;
            }
            if rec.phase != ProvisionalPhase::Prepared || rec.proof.is_some() {
                return false;
            }
            rec.proof = Some(proof);
            if rec.proof_is_bound() {
                true
            } else {
                rec.proof = None;
                false
            }
        })
    }

    /// Store the writer disposition once; a conflicting second result is
    /// rejected. The progress bit follows the visible result write.
    pub(crate) fn store_write_result(
        &self,
        token: u64,
        owner_worker: u32,
        owner_generation: u64,
        result: ProvisionalWriteResult,
    ) -> bool {
        self.update_owned(token, owner_worker, owner_generation, |rec| {
            if rec.result == Some(result) {
                rec.progress.set(ProvisionalProgress::WRITE_RESULT_STORED);
                return true;
            }
            if rec.result.is_some()
                || rec.phase != ProvisionalPhase::WriteStarted
                || rec.phase.is_terminal()
            {
                return false;
            }
            rec.result = Some(result);
            rec.progress.set(ProvisionalProgress::WRITE_RESULT_STORED);
            true
        })
    }

    /// Record a pre-write cancellation or definitive writer no-write result.
    /// Pre-write cancellation persists a typed NothingWritten disposition so
    /// the rollback progress record is independently recoverable.
    pub(crate) fn store_rollback_cause(
        &self,
        token: u64,
        owner_worker: u32,
        owner_generation: u64,
        cause: ProvisionalRollbackCause,
    ) -> bool {
        self.update_owned(token, owner_worker, owner_generation, |rec| {
            if rec.rollback_cause == Some(cause) {
                return true;
            }
            if rec.rollback_cause.is_some() {
                return false;
            }
            match (rec.phase, cause, rec.result) {
                (
                    ProvisionalPhase::Prepared,
                    ProvisionalRollbackCause::PreWriteCancel,
                    None | Some(ProvisionalWriteResult::NothingWritten),
                ) => {
                    rec.result = Some(ProvisionalWriteResult::NothingWritten);
                    rec.progress.set(ProvisionalProgress::WRITE_RESULT_STORED);
                    rec.rollback_cause = Some(cause);
                    true
                }
                (
                    ProvisionalPhase::WriteStarted,
                    ProvisionalRollbackCause::DefinitiveNoWrite,
                    Some(ProvisionalWriteResult::NothingWritten),
                )
                | (
                    ProvisionalPhase::RollingBack,
                    ProvisionalRollbackCause::DefinitiveNoWrite,
                    Some(ProvisionalWriteResult::NothingWritten),
                ) => {
                    rec.rollback_cause = Some(cause);
                    true
                }
                _ => false,
            }
        })
    }

    /// Set one effect bit after that effect is externally visible. The phase,
    /// proof/result, and predecessor bit are checked; repeating an already-set
    /// bit is idempotent.
    pub(crate) fn mark_progress(
        &self,
        token: u64,
        owner_worker: u32,
        owner_generation: u64,
        bit: u64,
    ) -> bool {
        self.update_owned(token, owner_worker, owner_generation, |rec| {
            if rec.progress.has(bit) {
                return true;
            }
            if !rec.can_mark_progress(bit) {
                return false;
            }
            rec.progress.set(bit);
            true
        })
    }

    /// Save the normal plan-expiry instant before q0. Zero is rejected rather
    /// than being an ambiguous sentinel; only the same value may be replayed.
    pub(crate) fn set_plan_expiry(
        &self,
        token: u64,
        owner_worker: u32,
        owner_generation: u64,
        expiry_ns: u64,
    ) -> bool {
        self.update_owned(token, owner_worker, owner_generation, |rec| {
            if rec.plan_expiry_ns == Some(expiry_ns) {
                return true;
            }
            if rec.phase != ProvisionalPhase::Prepared
                || rec.plan_expiry_ns.is_some()
                || expiry_ns == 0
            {
                return false;
            }
            rec.plan_expiry_ns = Some(expiry_ns);
            true
        })
    }

    /// Close only after terminal effects and D11 slab ownership are accounted.
    /// Nonterminal recovery tracks remain available to their owner/reaper.
    pub(crate) fn close(&self, token: u64) -> Option<ProvisionalRecord> {
        let mut records = lock_tolerant(&self.records);
        if !records
            .get(&token)
            .is_some_and(ProvisionalProgress::record_can_close)
        {
            return None;
        }
        records.remove(&token)
    }

    pub(crate) fn get(&self, token: u64, owner_worker: u32, owner_generation: u64) -> Option<ProvisionalRecord> {
        let records = lock_tolerant(&self.records);
        records.get(&token).filter(|rec| {
            rec.owner_worker == owner_worker && rec.owner_generation == owner_generation
        }).cloned()
    }

    pub(crate) fn len(&self) -> usize {
        lock_tolerant(&self.records).len()
    }
}

impl Default for ProvisionalJournal {
    fn default() -> Self {
        Self::new()
    }
}

/// CONTROL-published worker-set authority (D9/D16 Rust side). A descriptor for
/// a retired set is stale (E4), never misrouted. Nil/unavailable authoritative
/// set is E28 (enforcing).
pub(crate) struct WorkerSetAuthority {
    generation: AtomicU64,
    live: Mutex<BTreeSet<u32>>,
    published: AtomicU8,
}

impl WorkerSetAuthority {
    pub(crate) fn new() -> Self {
        Self {
            generation: AtomicU64::new(0),
            live: Mutex::new(BTreeSet::new()),
            published: AtomicU8::new(0),
        }
    }

    /// CONTROL-plane publication: new generation + live set. Only CONTROL
    /// variants publish (D12: no packet-bearing WorkerCommand).
    pub(crate) fn publish(&self, live: BTreeSet<u32>) {
        *lock_tolerant(&self.live) = live;
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.published.store(1, Ordering::Release);
    }

    /// CONTROL-plane startup publication for a worker joining the shared set.
    /// Idempotent for retries; packet producers only observe the resulting
    /// generation through `authoritative_route`.
    pub(crate) fn add_worker(&self, worker: u32) {
        let mut live = lock_tolerant(&self.live);
        if live.insert(worker) {
            self.generation.fetch_add(1, Ordering::AcqRel);
        }
        self.published.store(1, Ordering::Release);
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// #16495: blocking authoritative route for admission. Returns
    /// `None` only when no set is published or the live set is empty
    /// (genuine E28); lock contention waits out the bounded CONTROL
    /// hold (a `BTreeSet` replace/insert/contains) instead of refusing
    /// an admissible frame as EVALUATOR_UNAVAILABLE.
    pub(crate) fn authoritative_route(&self, flow_tag: u64) -> Option<u32> {
        if self.published.load(Ordering::Acquire) == 0 {
            return None;
        }
        let live = lock_tolerant(&self.live);
        if live.is_empty() {
            return None;
        }
        let idx = (flow_tag % live.len() as u64) as usize;
        live.iter().nth(idx).copied()
    }

    pub(crate) fn is_authoritative(&self) -> bool {
        self.published.load(Ordering::Acquire) != 0 && !lock_tolerant(&self.live).is_empty()
    }

    pub(crate) fn route(&self, flow_tag: u64) -> Option<u32> {
        let live = lock_tolerant(&self.live);
        if live.is_empty() {
            return None;
        }
        let idx = (flow_tag % live.len() as u64) as usize;
        live.iter().nth(idx).copied()
    }
    pub(crate) fn is_live(&self, worker: u32, generation: u64) -> bool {
        generation == self.generation() && lock_tolerant(&self.live).contains(&worker)
    }

    /// Retire one worker: remove from the live set and bump the generation so
    /// in-flight descriptors for the old set read stale. Returns the retired
    /// generation the reaper must drain.
    pub(crate) fn retire_worker(&self, worker: u32) -> Option<u64> {
        let mut live = lock_tolerant(&self.live);
        if !live.remove(&worker) {
            return None;
        }
        IPSEC_INNER_WORKER_RETIRED_TOTAL.fetch_add(1, Ordering::Relaxed);
        let retired = self.generation.load(Ordering::Acquire);
        self.generation.fetch_add(1, Ordering::AcqRel);
        Some(retired)
    }

    #[cfg(test)]
    pub(crate) fn live_count(&self) -> usize {
        lock_tolerant(&self.live).len()
    }
}

impl Default for WorkerSetAuthority {
    fn default() -> Self {
        Self::new()
    }
}

/// Ingress router: per-flow in-flight bound + owner routing + stale-set fence.
pub(crate) struct IpsecInnerRouter {
    inflight_by_flow: Mutex<HashMap<u64, u32>>,
}

impl IpsecInnerRouter {
    pub(crate) fn new() -> Self {
        Self {
            inflight_by_flow: Mutex::new(HashMap::new()),
        }
    }

    /// #16495: admit one frame for routing. Authority and in-flight
    /// contention wait out bounded holds instead of refusing: the
    /// authority hold is a short CONTROL `BTreeSet` operation, and the
    /// in-flight hold is an O(1) entry update in `admit`/`release`.
    /// Only genuine reasons refuse: no published/live worker
    /// (EVALUATOR_UNAVAILABLE) or the per-flow in-flight bound
    /// (WORKER_QUEUE_FULL, the sole E23 increment in `admit`).
    /// Callers must release the acquired slab when this returns `Err`.
    pub(crate) fn admit(
        &self,
        authority: &WorkerSetAuthority,
        flow_tag: u64,
    ) -> Result<u32, u8> {
        let Some(worker) = authority.authoritative_route(flow_tag) else {
            return Err(reason::EVALUATOR_UNAVAILABLE);
        };
        let mut inflight = lock_tolerant(&self.inflight_by_flow);
        let count = inflight.entry(flow_tag).or_insert(0);
        if *count >= IPSEC_INNER_MAX_INFLIGHT_PER_FLOW {
            IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.fetch_add(1, Ordering::Relaxed);
            return Err(reason::WORKER_QUEUE_FULL);
        }
        *count += 1;
        Ok(worker)
    }

    pub(crate) fn release(&self, flow_tag: u64) {
        let mut inflight = lock_tolerant(&self.inflight_by_flow);
        self.release_locked(&mut inflight, flow_tag);
    }


    fn release_locked(&self, inflight: &mut HashMap<u64, u32>, flow_tag: u64) {
        match inflight.get_mut(&flow_tag) {
            Some(count) if *count > 1 => *count -= 1,
            Some(_) => {
                inflight.remove(&flow_tag);
            }
            None => {}
        }
    }
    /// Generation fence: a descriptor stamped with any other worker-set
    /// generation than the live one is stale (E4 DROP), never evaluated.
    pub(crate) fn check_generation(
        authority: &WorkerSetAuthority,
        worker: u32,
        worker_set_generation: u64,
    ) -> Result<(), u8> {
        if authority.is_live(worker, worker_set_generation) {
            Ok(())
        } else {
            Err(reason::STALE_GENERATION)
        }
    }
}

impl Default for IpsecInnerRouter {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone)]
struct ActiveIpsecDescriptor {
    worker_id: u32,
    desc: IpsecInnerDescriptor,
    posted: bool,
}

/// Fixed-capacity tombstone table shared by the socket producer, worker
/// completion drain, and worker-death reaper. Its backing Vec is allocated at
/// construction and never grows on the hot path. #16495: admission takes a
/// blocking lock; competing `complete`/`claim_stale` holds are bounded
/// O(cap) scans, so contention must not refuse as LEASE_EPOCH.
struct IpsecInnerTombstones {
    entries: Mutex<Vec<(u64, RequestTombstone)>>,
}

impl IpsecInnerTombstones {
    fn new() -> Self {
        Self {
            entries: Mutex::new(Vec::with_capacity(IPSEC_INNER_SLAB_CAP)),
        }
    }

    fn insert(&self, request_id: u64, generation: u64) -> bool {
        let mut entries = lock_tolerant(&self.entries);
        if request_id == 0
            || entries.iter().any(|(existing, _)| *existing == request_id)
            || entries.len() == IPSEC_INNER_SLAB_CAP
        {
            return false;
        }
        entries.push((request_id, RequestTombstone::new(request_id, generation)));
        true
    }

    fn remove(&self, request_id: u64) {
        let mut entries = lock_tolerant(&self.entries);
        if let Some(index) = entries.iter().position(|(id, _)| *id == request_id) {
            entries.swap_remove(index);
        }
    }

    fn claim_stale(&self, request_id: u64) -> bool {
        let mut entries = lock_tolerant(&self.entries);
        let Some(index) = entries.iter().position(|(id, _)| *id == request_id) else {
            return false;
        };
        if !entries[index].1.claim_stale() {
            return false;
        }
        entries.swap_remove(index);
        true
    }

    fn complete(&self, request_id: u64) -> bool {
        let mut entries = lock_tolerant(&self.entries);
        let Some(index) = entries.iter().position(|(id, _)| *id == request_id) else {
            return false;
        };
        let tombstone = &entries[index].1;
        if !tombstone.complete() || !tombstone.claim_accounting() {
            return false;
        }
        entries.swap_remove(index);
        true
    }
}

/// D11 worker/verdict join. This is the only owner of per-worker queue
/// selection and descriptor lifecycle after the socket has admitted a frame.
/// `retire_worker` drains descriptors that never reached a worker; the
/// separate `join_worker_after_termination` call is the quiescence witness
/// that permits reclaiming worker-owned slabs.
///
/// #15151 (B12-03): the queue/active/uncertain tables are `ArcSwap`
/// snapshots, not mutexes. The worker poll path loads them lock-free and
/// skips the D11 block on atomic pending counters when idle; lifecycle
/// mutation (prepare/publish/retire/join) is cold and publishes a fresh
/// snapshot. Per-worker queue `Arc`s survive snapshots, so a producer
/// holding a queue `Arc` keeps the exact object (closed queues stay
/// closed; worker-ID reuse installs a fresh `Arc`).
pub(crate) struct IpsecInnerWorkerTransport {
    pool: Arc<IpsecInnerSlabPool>,
    queues: Arc<arc_swap::ArcSwap<BTreeMap<u32, Arc<IpsecInnerIngressQueue>>>>,
    verdicts: Arc<IpsecInnerVerdictQueue>,
    /// Fallback verdicts retain E24 results when the primary bounded queue is
    /// contended/full. Capacity matches the slab cap, so an active descriptor
    /// always has one bounded terminal handoff slot.
    uncertain: Arc<arc_swap::ArcSwap<VecDeque<IpsecInnerVerdict>>>,
    /// #15151: exact `uncertain` depth (mutated only under `lifecycle_lock`).
    uncertain_count: std::sync::atomic::AtomicUsize,
    authority: Arc<WorkerSetAuthority>,
    router: Arc<IpsecInnerRouter>,
    tombstones: IpsecInnerTombstones,
    active: Arc<arc_swap::ArcSwap<Vec<ActiveIpsecDescriptor>>>,
    /// #15151: exact active-descriptor count (maintained under
    /// `lifecycle_lock` alongside every `active` publish). The verdict
    /// drain gates its `active` lock-free load on verdict pending counts,
    /// so this is observational; the drain still re-checks under the
    /// lifecycle lock before mutating.
    active_count: std::sync::atomic::AtomicUsize,
    retired: Mutex<BTreeMap<u32, Option<Arc<IpsecInnerIngressQueue>>>>,
    /// #15149: terminal Deny verdicts for descriptors reaped by
    /// `retire_worker` / `join_worker_after_termination`. The reaper has
    /// already claimed the request tombstones, so these bypass the active-
    /// entry verdict drain; the coordinator sweep drains them to the
    /// Go-facing completion core.
    reaped_verdicts: Mutex<Vec<IpsecInnerVerdict>>,
    reaped_count: std::sync::atomic::AtomicUsize,
    /// #16497: exact `reaped_verdicts` depth (mutated alongside every push /
    /// take of that Vec). The worker poll gate reads it with an atomic load
    /// only, so an undelivered reaped/stale terminal can never be hidden
    /// behind the idle gate, and the gate stays lock-free when empty.
    /// #15151: serializes every ArcSwap read-modify-write publish
    /// (queues/active/uncertain) plus `retired`. Never held across
    /// adjudication; the idle poll path never takes it.
    lifecycle_lock: Mutex<()>,
}

impl IpsecInnerWorkerTransport {
    pub(crate) fn new(worker_ids: impl IntoIterator<Item = u32>) -> Self {
        let mut queues = BTreeMap::new();
        let mut live = BTreeSet::new();
        for worker_id in worker_ids {
            if queues
                .insert(
                    worker_id,
                    Arc::new(IpsecInnerIngressQueue::new(worker_id)),
                )
                .is_none()
            {
                live.insert(worker_id);
            }
        }
        let authority = Arc::new(WorkerSetAuthority::new());
        authority.publish(live);
        Self {
            pool: Arc::new(IpsecInnerSlabPool::new()),
            queues: Arc::new(arc_swap::ArcSwap::from_pointee(queues)),
            verdicts: Arc::new(IpsecInnerVerdictQueue::new()),
            uncertain: Arc::new(arc_swap::ArcSwap::from_pointee(VecDeque::with_capacity(
                IPSEC_INNER_SLAB_CAP,
            ))),
            uncertain_count: std::sync::atomic::AtomicUsize::new(0),
            authority,
            router: Arc::new(IpsecInnerRouter::new()),
            tombstones: IpsecInnerTombstones::new(),
            active: Arc::new(arc_swap::ArcSwap::from_pointee(Vec::with_capacity(
                IPSEC_INNER_SLAB_CAP,
            ))),
            active_count: std::sync::atomic::AtomicUsize::new(0),
            retired: Mutex::new(BTreeMap::new()),
            reaped_verdicts: Mutex::new(Vec::new()),
            reaped_count: std::sync::atomic::AtomicUsize::new(0),
            lifecycle_lock: Mutex::new(()),
        }
    }

    fn lock_lifecycle(&self) -> std::sync::MutexGuard<'_, ()> {
        lock_tolerant(&self.lifecycle_lock)
    }

    fn queue_for(&self, worker_id: u32) -> Option<Arc<IpsecInnerIngressQueue>> {
        self.queues.load().get(&worker_id).cloned()
    }

    /// #15151: lock-free pending depth for one worker (`None` = no such
    /// queue in the current snapshot).
    pub(crate) fn worker_pending(&self, worker_id: u32) -> Option<usize> {
        self.queue_for(worker_id).map(|q| q.pending_len())
    }

    /// #15151: lock-free "any D11 work pending" gate for the worker poll
    /// path: this worker's ingress queue, the shared verdict queue, or
    /// the uncertain fallback. All three are atomic loads; an idle
    /// iteration takes zero shared locks.
    pub(crate) fn has_pending_work(&self, worker_id: u32) -> bool {
        self.worker_pending(worker_id).unwrap_or(0) != 0
            || self.verdicts.has_pending()
            || self.uncertain_count.load(Ordering::Acquire) != 0
            || self.reaped_count.load(Ordering::Acquire) != 0
    }

    /// #16497: lock-free check for an undelivered reaped/stale terminal.
    pub(crate) fn has_reaped_verdicts(&self) -> bool {
        self.reaped_count.load(Ordering::Acquire) != 0
    }

    fn push_reaped_verdict(&self, verdict: IpsecInnerVerdict) {
        lock_tolerant(&self.reaped_verdicts).push(verdict);
        self.reaped_count.fetch_add(1, Ordering::Release);
    }


    /// Prepare a queue before its worker is spawned. Preparation never
    /// publishes the worker-set authority; the complete live set is published
    /// only after the bring-up readiness barrier succeeds.
    pub(crate) fn prepare_worker(&self, worker_id: u32) {
        let _guard = self.lock_lifecycle();
        let mut queues = (*self.queues.load_full()).clone();
        let replace = queues
            .get(&worker_id)
            .map(|queue| queue.is_closed())
            .unwrap_or(true);
        if replace {
            queues.insert(
                worker_id,
                Arc::new(IpsecInnerIngressQueue::new(worker_id)),
            );
            self.queues.store(Arc::new(queues));
        }
    }

    /// Publish the complete worker set after every worker reports readiness.
    /// This is the sole startup authority publication path.
    pub(crate) fn publish_workers(&self, worker_ids: impl IntoIterator<Item = u32>) {
        let live = worker_ids.into_iter().collect::<BTreeSet<_>>();
        {
            let _guard = self.lock_lifecycle();
            let mut queues = (*self.queues.load_full()).clone();
            let mut changed = false;
            for worker_id in &live {
                let replace = queues
                    .get(worker_id)
                    .map(|queue| queue.is_closed())
                    .unwrap_or(true);
                if replace {
                    queues.insert(
                        *worker_id,
                        Arc::new(IpsecInnerIngressQueue::new(*worker_id)),
                    );
                    changed = true;
                }
            }
            if changed {
                self.queues.store(Arc::new(queues));
            }
        }
        self.authority.publish(live);
    }

    pub(crate) fn pool(&self) -> &Arc<IpsecInnerSlabPool> {
        &self.pool
    }

    pub(crate) fn authority(&self) -> &Arc<WorkerSetAuthority> {
        &self.authority
    }

    pub(crate) fn verdict_queue(&self) -> &Arc<IpsecInnerVerdictQueue> {
        &self.verdicts
    }

    /// Admit a descriptor after its socket bytes have been written to
    /// `slab_id`. All refusal paths return the slot to the pool and roll back
    /// the per-flow reservation. #15151: a missing queue in the lock-free
    /// snapshot or per-queue lock contention is BUSY (distinct retryable
    /// reason, BUSY counter), never WORKER_QUEUE_FULL; only genuine depth
    /// exhaustion / closed queues count FULL. #16495: router, worker-set
    /// authority and tombstone contention no longer refuse at all (blocking
    /// bounded holds); LEASE_EPOCH now means only a genuine duplicate /
    /// zero / at-cap tombstone insert.
    pub(crate) fn admit_descriptor(&self, desc: IpsecInnerDescriptor) -> Result<u32, u8> {
        let generation = self.authority.generation();
        if generation == 0 {
            self.pool.force_release(desc.slab_id);
            return Err(reason::EVALUATOR_UNAVAILABLE);
        }
        if desc.worker_set_generation != generation {
            self.pool.force_release(desc.slab_id);
            return Err(reason::STALE_GENERATION);
        }
        let worker = match self.router.admit(&self.authority, desc.flow_tag) {
            Ok(worker) => worker,
            Err(erow) => {
                self.pool.force_release(desc.slab_id);
                return Err(erow);
            }
        };
        if !self
            .tombstones
            .insert(desc.request_id, desc.worker_set_generation)
        {
            self.router.release(desc.flow_tag);
            self.pool.force_release(desc.slab_id);
            return Err(reason::LEASE_EPOCH);
        }
        let slab_id = desc.slab_id;
        let flow_tag = desc.flow_tag;
        let request_id = desc.request_id;
        // #15151: lock-free snapshot load replaces queues.try_lock();
        // contention can no longer masquerade as a full queue.
        let Some(queue) = self.queue_for(worker) else {
            IPSEC_INNER_WORKER_QUEUE_BUSY_TOTAL.fetch_add(1, Ordering::Relaxed);
            self.tombstones.remove(request_id);
            self.router.release(flow_tag);
            self.pool.force_release(slab_id);
            return Err(reason::WORKER_QUEUE_BUSY);
        };
        if desc.worker_set_generation != self.authority.generation() {
            self.tombstones.remove(request_id);
            self.router.release(flow_tag);
            self.pool.force_release(slab_id);
            return Err(reason::STALE_GENERATION);
        }
        match queue.try_enqueue(desc) {
            Ok(()) => Ok(worker),
            Err(err) => {
                let busy = err.is_busy();
                self.tombstones.remove(request_id);
                self.router.release(flow_tag);
                // The queue owns no reference after a failed enqueue.
                self.pool.force_release(slab_id);
                Err(if busy {
                    reason::WORKER_QUEUE_BUSY
                } else {
                    reason::WORKER_QUEUE_FULL
                })
            }
        }
    }
    /// Drain one worker's bounded ingress prefix into its reusable double
    /// batch and transfer each descriptor's hazard from ENQUEUED to
    /// WORKER_OWNED. This is the worker-side join point.
    /// #15151: when the worker's queue is empty (atomic gate), return
    /// without touching any shared lock/snapshot.
    pub(crate) fn drain_worker(
        &self,
        worker_id: u32,
        batch: &mut IpsecInnerDoubleBatch,
    ) -> usize {
        let Some(queue) = self.queue_for(worker_id) else {
            return 0;
        };
        if !queue.has_pending() {
            // Keep the double-batch cursor consistent for current().
            batch.batches[batch.next].clear();
            batch.last = batch.next;
            batch.next ^= 1;
            return 0;
        }
        let _ = batch.drain_next(&queue);
        let batch_index = batch.last;
        let batch_len = batch.batches[batch_index].len();
        if batch_len == 0 {
            return 0;
        }
        let _guard = self.lock_lifecycle();
        let mut active = (*self.active.load_full()).clone();
        let mut taken = 0;
        for read_index in 0..batch_len {
            let desc = batch.batches[batch_index][read_index].clone();
            // The worker-set generation may rotate after admission but before
            // this poll. Such a descriptor is stale E4 and must never reach
            // D13/D14. #16497: when the tombstone claim wins (the descriptor
            // was not already terminalized by a worker verdict), record the
            // same terminal Deny the reaper records, so the worker loop can
            // deliver it on this same pass instead of leaving the Go-facing
            // request to complete only by ack timeout. A survivor stays live,
            // so no coordinator sweep will ever drain these on its behalf.
            if IpsecInnerRouter::check_generation(
                &self.authority,
                worker_id,
                desc.worker_set_generation,
            )
            .is_err()
                || !self.pool.mark_worker_owned(desc.slab_id)
            {
                // Distinguish the two arms: a descriptor whose slab was
                // already taken (mark_worker_owned loses) keeps the
                // pre-#16497 silent-drop shape only when its request was not
                // terminalized here; the generation-stale arm is the one
                // whose request is still Queued in the completion core.
                let claimed = self.tombstones.claim_stale(desc.request_id);
                self.pool.force_release(desc.slab_id);
                self.router.release(desc.flow_tag);
                if claimed {
                    self.push_reaped_verdict(IpsecInnerVerdict::Deny {
                        request_id: desc.request_id,
                        connection_id: desc.connection_id,
                        stage: "d11_stale_generation",
                        reason: reason::STALE_GENERATION,
                        policy_id: 0,
                    });
                }
                continue;
            }
            if taken != read_index {
                batch.batches[batch_index][taken] = desc.clone();
            }
            active.push(ActiveIpsecDescriptor {
                worker_id,
                desc,
                posted: false,
            });
            taken += 1;
        }
        batch.batches[batch_index].truncate(taken);
        self.active_count.store(active.len(), Ordering::Release);
        self.active.store(Arc::new(active));
        taken
    }
    pub(crate) fn post_worker_verdict(
        &self,
        worker_id: u32,
        verdict: IpsecInnerVerdict,
    ) -> Result<(), IpsecInnerVerdict> {
        let _guard = self.lock_lifecycle();
        let mut active = (*self.active.load_full()).clone();
        let Some(entry) = active.iter_mut().find(|entry| {
            entry.worker_id == worker_id
                && entry.desc.request_id == verdict.request_id()
                && entry.desc.connection_id == verdict.connection_id()
        }) else {
            return Err(verdict);
        };
        let _ = self.pool.mark_verdict_posted(entry.desc.slab_id);
        if self.verdicts.post(verdict.clone()).is_err() {
            // True-full queue (E24 already counted by `post`). A WouldPermit
            // whose write was armed must stay armed: converting it to an
            // Uncertain deny would terminalize the Queued ReinjectCore entry
            // and cancel the permitted write (#15150). Retain the original
            // verdict in the bounded fallback instead; Deny verdicts keep
            // the fail-closed Uncertain terminal.
            let fallback = if matches!(verdict, IpsecInnerVerdict::WouldPermit { .. }) {
                verdict.clone()
            } else {
                IpsecInnerVerdict::Deny {
                    request_id: verdict.request_id(),
                    connection_id: verdict.connection_id(),
                    stage: "d11_verdict_queue_full",
                    reason: reason::VERDICT_UNCERTAIN,
                    policy_id: 0,
                }
            };
            let mut uncertain = (*self.uncertain.load_full()).clone();
            debug_assert!(uncertain.len() < IPSEC_INNER_SLAB_CAP);
            uncertain.push_back(fallback);
            self.uncertain_count
                .store(uncertain.len(), Ordering::Release);
            self.uncertain.store(Arc::new(uncertain));
        }
        entry.posted = true;
        self.active_count.store(active.len(), Ordering::Release);
        self.active.store(Arc::new(active));
        Ok(())
    }

    /// Retry a worker-post failure through the guaranteed bounded E24
    /// handoff. The active descriptor is retained until the verdict drain
    /// terminalizes the matching request, so an admitted Go frame cannot
    /// remain pending after a primary-queue refusal. A retained WouldPermit
    /// stays a WouldPermit (#15150): only Deny verdicts map to the
    /// fail-closed Uncertain terminal.
    pub(crate) fn requeue_worker_verdict(
        &self,
        worker_id: u32,
        verdict: IpsecInnerVerdict,
    ) -> bool {
        let _guard = self.lock_lifecycle();
        let mut active = (*self.active.load_full()).clone();
        let Some(entry) = active.iter_mut().find(|entry| {
            entry.worker_id == worker_id
                && entry.desc.request_id == verdict.request_id()
                && entry.desc.connection_id == verdict.connection_id()
        }) else {
            return false;
        };
        let mut uncertain = (*self.uncertain.load_full()).clone();
        if uncertain.len() == IPSEC_INNER_SLAB_CAP {
            return false;
        }
        let fallback = if matches!(verdict, IpsecInnerVerdict::WouldPermit { .. }) {
            verdict
        } else {
            IpsecInnerVerdict::Deny {
                request_id: verdict.request_id(),
                connection_id: verdict.connection_id(),
                stage: "d11_verdict_queue_full",
                reason: reason::VERDICT_UNCERTAIN,
                policy_id: 0,
            }
        };
        uncertain.push_back(fallback);
        self.uncertain_count
            .store(uncertain.len(), Ordering::Release);
        self.uncertain.store(Arc::new(uncertain));
        entry.posted = true;
        self.active_count.store(active.len(), Ordering::Release);
        self.active.store(Arc::new(active));
        true
    }
    /// Drain bounded worker results into a caller-owned completion scratch.
    /// Stale verdicts from a joined worker are discarded by the tombstone and
    /// cannot release a reused slab.
    /// #15151: when both verdict sources are empty (atomic gates), return
    /// without touching any shared lock/snapshot.
    pub(crate) fn drain_verdicts_into(
        &self,
        queue_scratch: &mut Vec<IpsecInnerVerdict>,
        out: &mut Vec<IpsecInnerVerdict>,
        budget: usize,
    ) {
        if !self.verdicts.has_pending()
            && self.uncertain_count.load(Ordering::Acquire) == 0
        {
            queue_scratch.clear();
            return;
        }
        self.verdicts.drain_into(queue_scratch, budget);
        let _guard = self.lock_lifecycle();
        if queue_scratch.len() < budget
            && self.uncertain_count.load(Ordering::Acquire) != 0
        {
            let mut uncertain = (*self.uncertain.load_full()).clone();
            let room = budget - queue_scratch.len();
            for _ in 0..room {
                let Some(verdict) = uncertain.pop_front() else {
                    break;
                };
                queue_scratch.push(verdict);
            }
            self.uncertain_count
                .store(uncertain.len(), Ordering::Release);
            self.uncertain.store(Arc::new(uncertain));
        }
        if queue_scratch.is_empty() {
            return;
        }
        let mut active = (*self.active.load_full()).clone();
        let mut changed = false;
        for verdict in queue_scratch.drain(..) {
            let Some(index) = active.iter().position(|entry| {
                entry.desc.request_id == verdict.request_id()
                    && entry.desc.connection_id == verdict.connection_id()
            }) else {
                continue;
            };
            let entry = active.swap_remove(index);
            changed = true;
            self.pool.ack_release(entry.desc.slab_id);
            self.router.release(entry.desc.flow_tag);
            if self.tombstones.complete(verdict.request_id()) {
                out.push(verdict);
            }
        }
        if changed {
            self.active_count.store(active.len(), Ordering::Release);
            self.active.store(Arc::new(active));
        }
    }

    /// #17295 (R4-Q10-03): single post-mortem orphan terminalizer shared by
    /// both live dead-worker reaper loops (`reap_closed_queue` and the
    /// `active`-list loop in `join_worker_after_termination`). Claims the
    /// request tombstone exactly once, advances
    /// [`IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL`], reclaims the slab under the
    /// worker-death witness, releases the per-flow router reservation, and
    /// records the `#15149` terminal Deny verdict.
    fn terminalize_orphan(&self, desc: &IpsecInnerDescriptor) -> bool {
        if !self.tombstones.claim_stale(desc.request_id) {
            return false;
        }
        IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL.fetch_add(1, Ordering::Relaxed);
        self.pool.reclaim_after_worker_death(desc.slab_id);
        self.router.release(desc.flow_tag);
        // #15149: the Go-facing request must complete as Denied, not by ack
        // timeout. Recorded here because this reap is the terminalization
        // point; the coordinator sweep drains these via
        // `take_reaped_terminal_verdicts`.
        self.push_reaped_verdict(IpsecInnerVerdict::Deny {
            request_id: desc.request_id,
            connection_id: desc.connection_id,
            stage: "d11_worker_dead",
            reason: reason::SUBMIT_UNAVAILABLE,
            policy_id: 0,
        });
        true
    }

    fn reap_closed_queue(&self, queue: &IpsecInnerIngressQueue) -> usize {
        let mut reaped = 0;
        for desc in queue.close_and_drain() {
            if self.terminalize_orphan(&desc) {
                reaped += 1;
            }
        }
        reaped
    }

    /// Retire a worker generation and terminalize every descriptor still
    /// ENQUEUED. Closing the exact queue Arc under its pending mutex
    /// linearizes retirement against `try_enqueue`; old producer clones are
    /// rejected forever, while worker-ID reuse installs a fresh queue Arc.
    /// WORKER_OWNED/VERDICT_POSTED descriptors remain pinned until
    /// `join_worker_after_termination` proves that no late worker ACK exists.
    pub(crate) fn retire_worker(&self, worker_id: u32) -> Option<usize> {
        self.authority.retire_worker(worker_id)?;
        let queue = self.queue_for(worker_id);
        let reaped = queue
            .as_ref()
            .map(|queue| self.reap_closed_queue(queue))
            .unwrap_or(0);
        let _guard = self.lock_lifecycle();
        lock_tolerant(&self.retired).insert(worker_id, queue);
        Some(reaped)
    }

    /// Final worker-death join witness. Only after this call may slabs owned
    /// by the dead worker be cleared and returned to the pool. The retired
    /// queue is retained by Arc so a replacement queue for the same worker ID
    /// cannot be accidentally drained here.
    pub(crate) fn join_worker_after_termination(&self, worker_id: u32) -> usize {
        let retired_queue = {
            let _guard = self.lock_lifecycle();
            lock_tolerant(&self.retired).remove(&worker_id)
        };
        let Some(retired_queue) = retired_queue else {
            return 0;
        };
        let mut reaped = 0;
        {
            let _guard = self.lock_lifecycle();
            let mut active = (*self.active.load_full()).clone();
            let mut index = 0;
            let mut changed = false;
            while index < active.len() {
                if active[index].worker_id != worker_id {
                    index += 1;
                    continue;
                }
                let entry = active.swap_remove(index);
                changed = true;
                if self.terminalize_orphan(&entry.desc) {
                    reaped += 1;
                }
            }
            if changed {
                self.active_count.store(active.len(), Ordering::Release);
                self.active.store(Arc::new(active));
            }
        }
        if let Some(queue) = retired_queue {
            reaped += self.reap_closed_queue(&queue);
        }
        reaped
    }

    /// #15149: take the terminal Deny verdicts recorded for every descriptor
    /// reaped by `retire_worker` + `join_worker_after_termination`. The
    /// coordinator sweep that invokes the pair (the worker has exited) drains
    /// these so Go-facing requests complete as Denied instead of by ack
    /// timeout. Tombstone exactly-once accounting already happened in the
    /// reap, so these verdicts bypass `drain_verdicts_into` (which would
    /// discard them for lack of an active entry). Returns the count taken.
    pub(crate) fn take_reaped_terminal_verdicts(
        &self,
        out: &mut Vec<IpsecInnerVerdict>,
    ) -> usize {
        let mut reaped = lock_tolerant(&self.reaped_verdicts);
        let taken = reaped.len();
        out.extend(reaped.drain(..));
        drop(reaped);
        self.reaped_count.store(0, Ordering::Release);
        taken
    }
}

/// Reaper classification of one journal record left by a dead worker.
/// `WriteStarted` without a stored definitive result is possible emission and
/// MUST fail closed as `UncertainDenied`, never be guessed committed or safe
/// to roll back. Commit requires byte-matched `Written` proof; rollback
/// requires definitive no-write/pre-write-cancel evidence.
pub(crate) fn reap_provisional_record(record: &ProvisionalRecord) -> ProvisionalPhase {
    IPSEC_INNER_ORPHAN_PROVISIONAL_TOTAL.fetch_add(1, Ordering::Relaxed);
    if record.phase.is_terminal() {
        return record.phase;
    }
    match record.phase {
        ProvisionalPhase::Prepared => match record.result {
            None | Some(ProvisionalWriteResult::NothingWritten)
                if record.definitive_no_write() =>
            {
                ProvisionalPhase::RollingBack
            }
            _ => ProvisionalPhase::UncertainDenied,
        },
        ProvisionalPhase::WriteStarted => match record.result {
            Some(ProvisionalWriteResult::Written { .. }) if record.written_proof_valid() => {
                ProvisionalPhase::Committing
            }
            Some(ProvisionalWriteResult::NothingWritten) => ProvisionalPhase::RollingBack,
            Some(ProvisionalWriteResult::Written { .. })
            | Some(ProvisionalWriteResult::Transferred)
            | Some(ProvisionalWriteResult::Uncertain)
            | None => ProvisionalPhase::UncertainDenied,
        },
        ProvisionalPhase::Committing => {
            if record.written_proof_valid() {
                ProvisionalPhase::Committing
            } else {
                ProvisionalPhase::UncertainDenied
            }
        }
        ProvisionalPhase::RollingBack => {
            if record.definitive_no_write() {
                ProvisionalPhase::RollingBack
            } else {
                ProvisionalPhase::UncertainDenied
            }
        }
        ProvisionalPhase::Committed
        | ProvisionalPhase::RolledBack
        | ProvisionalPhase::UncertainDenied => record.phase,
    }
}

/// Drain non-P2 descriptors whose relative acknowledgement interval elapsed.
#[cfg(test)]
pub(crate) fn drain_timed_out(
    queue: &IpsecInnerIngressQueue,
    pool: &IpsecInnerSlabPool,
    tombstones: &BTreeMap<u64, RequestTombstone>,
    now_ns: u64,
    ack_deadline_ns: u64,
) -> Vec<u64> {
    drain_expired(queue, pool, tombstones, |desc| {
        now_ns.saturating_sub(desc.enqueue_ns) > ack_deadline_ns
    })
}

/// Drain P2 descriptors by their Go-stamped absolute CLOCK_MONOTONIC point.
/// Queue transit consumes the original budget; it is never restarted here.
#[cfg(test)]
pub(crate) fn drain_p2_timed_out(
    queue: &IpsecInnerIngressQueue,
    pool: &IpsecInnerSlabPool,
    tombstones: &BTreeMap<u64, RequestTombstone>,
    now_ns: u64,
) -> Vec<u64> {
    drain_expired(queue, pool, tombstones, |desc| {
        desc.deadline_mono_ns <= now_ns
    })
}

#[cfg(test)]
fn drain_expired<F>(
    queue: &IpsecInnerIngressQueue,
    pool: &IpsecInnerSlabPool,
    tombstones: &BTreeMap<u64, RequestTombstone>,
    is_expired: F,
) -> Vec<u64>
where
    F: Fn(&IpsecInnerDescriptor) -> bool,
{
    // Timeout/reaper runs off the poll hot path. Keep the production worker
    // drain allocation-free; this helper's bounded cold-path result is small.
    let mut batch = Vec::with_capacity(IPSEC_INNER_DRAIN_BUDGET);
    queue.drain_into(&mut batch, IPSEC_INNER_DRAIN_BUDGET);
    let mut timed_out = Vec::new();
    let mut keep = Vec::with_capacity(batch.len());
    for desc in batch {
        if !is_expired(&desc) {
            keep.push(desc);
            continue;
        }
        let claimed = tombstones
            .get(&desc.request_id)
            .map(|t| t.claim_stale())
            .unwrap_or(true);
        if claimed {
            pool.force_release(desc.slab_id);
            timed_out.push(desc.request_id);
        } else {
            keep.push(desc);
        }
    }
    // Re-queue survivors at the FRONT in order (bounded: they came from here).
    queue.inbox.requeue_front(keep);
    timed_out
}

#[cfg(test)]
mod tests {
    use super::reason::*;
    use super::*;
    use std::sync::atomic::Ordering;

    fn test_desc(request_id: u64, slab_id: u32) -> IpsecInnerDescriptor {
        IpsecInnerDescriptor {
            slab_id,
            len: 64,
            tunnel_if_id: 1,
            stn_ifindex: 42,
            stn: [0; IPSEC_INNER_STN_MAX],
            stn_len: 0,
            inner_family: 2,
            inner_eth_proto: 0x0800,
            protocol: 6,
            rel_l4_offset: 20,
            payload_offset: 20,
            logical_ifindex: 42,
            rx_queue_index: 0,
            flow_tag: 99,
            advisory_zone_id: 2,
            advisory_if_id: 1,
            expected_routing_domain: 0,
            expected_fib_table: 254,
            permit_epoch: 9,
            queue_number: 1,
            queue_epoch: 11,
            snapshot_generation: 3,
            config_generation: 3,
            fib_generation: 3,
            pmech_inventory_generation: 4,
            pmech_inventory_fib_generation: 3,
            pmech_policy_identity: [0x6a; 32],
            phase_epoch: 1,
            worker_set_generation: 1,
            request_id,
            connection_id: 0,
            deadline_mono_ns: 0,
            enqueue_ns: 0,
            flags: 0,
        }
    }

    #[test]
    fn reason_map_is_closed_32_to_60_plus_legacy() {
        for b in 0u8..=255 {
            let valid = is_valid_reason_byte(b);
            let expect = b == 5 || b == 6 || (32..=60).contains(&b);
            assert_eq!(valid, expect, "byte {b}");
        }
        // Every E-row 1-37 resolves to exactly one reason byte (K-P1).
        for erow in 1u8..=37 {
            assert!(reason_for_erow(erow).is_some(), "E{erow} unmapped");
        }
        assert_eq!(reason_for_erow(0), None);
        assert_eq!(reason_for_erow(38), None);
        // Spot pins (S9.5-removal: E29 fires only via fault injection in V1).
        assert_eq!(reason_for_erow(21), Some(DOMAIN_OVERLAP));
        assert_eq!(reason_for_erow(22), Some(OTHER_DOMAIN));
        assert_eq!(reason_for_erow(28), Some(EVALUATOR_UNAVAILABLE));
        assert_eq!(reason_for_erow(35), Some(INPUT_BOUNDARY));
        assert_eq!(reason_for_erow(37), Some(INPUT_BOUNDARY));
        assert_eq!(reason_for_erow(19), Some(NO_ROUTE));
        // #9506 S9.4: ambiguity/alias refusal, install rollback, and validated
        // fragment refusal retain their closed E-row reason bytes.
        assert_eq!(reason_for_erow(9), Some(SESSION_ALIAS));
        assert_eq!(reason_for_erow(10), Some(INSTALL_ROLLBACK));
        assert_eq!(reason_for_erow(30), Some(FRAGMENT_REFUSED));
    }

    #[test]
    fn contended_try_enqueue_refuses_without_waiting() {
        // #15151: contention is Busy, so FULL must not move.
        let before = IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
        let before_busy = IPSEC_INNER_WORKER_QUEUE_BUSY_TOTAL.load(Ordering::Relaxed);
        let queue = IpsecInnerIngressQueue::new(0);
        let guard = queue.lock_for_test();
        assert!(matches!(
            queue.try_enqueue(test_desc(81, 0)),
            Err(IpsecInnerEnqueueError::Busy(_))
        ));
        drop(guard);
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - before,
            0
        );
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_BUSY_TOTAL.load(Ordering::Relaxed) - before_busy,
            1
        );
    }

    #[test]
    fn contended_post_waits_and_delivers_would_permit_15150() {
        let queue = std::sync::Arc::new(IpsecInnerVerdictQueue::new());
        let guard = queue.lock_for_test();
        let poster = {
            let queue = queue.clone();
            std::thread::spawn(move || {
                queue.post(IpsecInnerVerdict::WouldPermit {
                    request_id: 82,
                    connection_id: 0,
                })
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert!(!poster.is_finished(), "post must wait out contention");
        drop(guard);
        assert!(poster.join().expect("poster thread").is_ok());
        assert_eq!(queue.len(), 1);
        assert_eq!(
            queue.drain_budget(1),
            vec![IpsecInnerVerdict::WouldPermit {
                request_id: 82,
                connection_id: 0,
            }]
        );
    }
    // #15151 (B12-03): per-queue lock contention at admit must be
    // counted as BUSY, never as WORKER_QUEUE_FULL, even though the
    // shared queues table itself is now lock-free. Pre-fix, the
    // queues.try_lock() leg returned WORKER_QUEUE_FULL with an empty
    // ingress queue; the surviving contention leg (per-queue pending
    // mutex) is exercised here by holding that mutex.
    #[test]
    fn contended_queues_map_admits_as_busy_not_full() {
        let transport = IpsecInnerWorkerTransport::new([0]);
        let pool = transport.pool().clone();
        let generation = transport.authority().generation();
        let before_full = IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
        let before_busy = IPSEC_INNER_WORKER_QUEUE_BUSY_TOTAL.load(Ordering::Relaxed);
        let queue = transport.queue_for(0).expect("worker queue");
        let slab_id = pool.acquire().expect("slab");
        let mut desc = test_desc(151_510, slab_id);
        desc.worker_set_generation = generation;
        let guard = queue.lock_for_test();
        let result = transport.admit_descriptor(desc);
        drop(guard);
        assert_eq!(result, Err(reason::WORKER_QUEUE_BUSY));
        assert_ne!(result, Err(reason::WORKER_QUEUE_FULL));
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - before_full,
            0,
            "contention must not count as queue-full"
        );
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_BUSY_TOTAL.load(Ordering::Relaxed) - before_busy,
            1,
            "contention must count exactly once as busy"
        );
        // Rollback complete: slab returned, tombstone + inflight released.
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
        assert!(
            !transport
                .tombstones
                .entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|(id, _)| *id == 151_510)
        );
        // After the lock is released the same flow admits normally
        // (control: legitimate traffic through the same path stays green).
        let slab_id = pool.acquire().expect("slab2");
        let mut desc = test_desc(151_511, slab_id);
        desc.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(desc), Ok(0));
    }

    // #15151: an idle D11 pass must take zero shared locks: when the
    // worker queue and both verdict sources are empty, drain_worker /
    // drain_verdicts_into return on atomic gates alone. Holding every
    // lock the pre-fix drains took (per-queue + verdict pending,
    // lifecycle) must not block or alter the idle result.
    #[test]
    fn idle_drain_skips_shared_locks_when_empty() {
        let transport = IpsecInnerWorkerTransport::new([0]);
        let queue = transport.queue_for(0).expect("worker queue");
        let _queue_guard = queue.lock_for_test();
        let _verdicts_guard = transport.verdicts.lock_for_test();
        let _lifecycle_guard = transport.lock_lifecycle();
        let mut batch = IpsecInnerDoubleBatch::new();
        assert_eq!(transport.drain_worker(0, &mut batch), 0);
        let mut scratch = Vec::with_capacity(IPSEC_INNER_DRAIN_BUDGET);
        let mut out = Vec::with_capacity(IPSEC_INNER_DRAIN_BUDGET);
        transport.drain_verdicts_into(&mut scratch, &mut out, IPSEC_INNER_DRAIN_BUDGET);
        assert!(out.is_empty());
        assert_eq!(transport.worker_pending(0), Some(0));
        assert!(!transport.has_pending_work(0));
    }

    // #15151: contended per-queue try_enqueue is BUSY, not FULL.
    #[test]
    fn contended_try_enqueue_counts_busy_not_full() {
        let before_full = IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
        let before_busy = IPSEC_INNER_WORKER_QUEUE_BUSY_TOTAL.load(Ordering::Relaxed);
        let queue = IpsecInnerIngressQueue::new(0);
        let guard = queue.lock_for_test();
        let refused = queue.try_enqueue(test_desc(151_512, 0));
        drop(guard);
        assert!(matches!(refused, Err(IpsecInnerEnqueueError::Busy(_))));
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - before_full,
            0
        );
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_BUSY_TOTAL.load(Ordering::Relaxed) - before_busy,
            1
        );
        // Uncontended enqueue still succeeds and pending is exact.
        queue.try_enqueue(test_desc(151_513, 0)).expect("fits");
        assert_eq!(queue.pending_len(), 1);
        assert!(queue.has_pending());
    }

    #[test]
    fn ingress_queue_full_refuses_and_counts_once() {
        let before = IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
        let queue = IpsecInnerIngressQueue::new(0);
        for i in 0..IPSEC_INNER_QUEUE_DEPTH {
            queue.try_enqueue(test_desc(i as u64 + 1, 0)).expect("fits");
        }
        let refused = match queue.try_enqueue(test_desc(9999, 0)) {
            Ok(()) => panic!("full queue must refuse"),
            Err(IpsecInnerEnqueueError::Full(d)) => d,
            Err(other) => panic!("full queue must refuse Full, got {other:?}"),
        };
        assert_eq!(refused.request_id, 9999);
        assert_eq!(queue.len(), IPSEC_INNER_QUEUE_DEPTH);
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - before,
            1
        );
    }

    #[test]
    fn admission_queue_full_rolls_back_flow_and_tombstone() {
        let transport = IpsecInnerWorkerTransport::new([0]);
        let pool = transport.pool().clone();
        let generation = transport.authority().generation();
        for request_id in 1..=IPSEC_INNER_QUEUE_DEPTH as u64 {
            let slab_id = pool.acquire().expect("admission slab");
            let mut desc = test_desc(request_id, slab_id);
            desc.flow_tag = request_id;
            desc.worker_set_generation = generation;
            assert_eq!(transport.admit_descriptor(desc), Ok(0));
        }

        let refused_id = IPSEC_INNER_QUEUE_DEPTH as u64 + 1;
        let refused_flow = 900_000;
        let slab_id = pool.acquire().expect("refused admission slab");
        let mut refused = test_desc(refused_id, slab_id);
        refused.flow_tag = refused_flow;
        refused.worker_set_generation = generation;
        assert_eq!(
            transport.admit_descriptor(refused),
            Err(reason::WORKER_QUEUE_FULL)
        );
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP - IPSEC_INNER_QUEUE_DEPTH);
        assert!(
            !transport
                .tombstones
                .entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .any(|(request_id, _)| *request_id == refused_id)
        );
        assert!(
            !transport
                .router
                .inflight_by_flow
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&refused_flow)
        );
    }

    #[test]
    fn verdict_queue_full_counts_e24_never_silent() {
        let before = IPSEC_INNER_VERDICT_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
        let queue = IpsecInnerVerdictQueue::new();
        for i in 0..IPSEC_INNER_VERDICT_QUEUE_DEPTH {
            queue
                .post(IpsecInnerVerdict::Deny {
                    request_id: i as u64 + 1,
                    connection_id: 0,
                    stage: "test",
                    reason: ZONE_UNZONED,
                    policy_id: 0,
                })
                .expect("fits");
        }
        assert!(queue
            .post(IpsecInnerVerdict::WouldPermit {
                request_id: 9999,
                connection_id: 0,
            })
            .is_err());
        assert_eq!(
            IPSEC_INNER_VERDICT_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - before,
            1
        );
    }

    #[test]
    fn contended_worker_would_permit_stays_would_permit_15150() {
        // The verdict mutex is held by a helper thread across the post: the
        // exact B12-02 contention state, without deadlocking the blocking
        // producer. The verdict must survive as WouldPermit; the E24 delta
        // is checked by the single-threaded queue cells (global counters
        // race with sibling tests here).
        let transport = std::sync::Arc::new(IpsecInnerWorkerTransport::new([3]));
        let pool = transport.pool().clone();
        let id = pool.acquire().expect("slot");
        let generation = transport.authority().generation();
        let mut desc = test_desc(83, id);
        desc.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(desc), Ok(3));
        let mut batch = IpsecInnerDoubleBatch::new();
        assert_eq!(transport.drain_worker(3, &mut batch), 1);
        let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let transport = transport.clone();
            std::thread::spawn(move || {
                let _guard = transport.verdicts.lock_for_test();
                let _ = held_tx.send(());
                std::thread::sleep(std::time::Duration::from_millis(50));
            })
        };
        held_rx.recv().expect("holder holds the verdict mutex");
        assert!(transport
            .post_worker_verdict(
                3,
                IpsecInnerVerdict::WouldPermit {
                    request_id: 83,
                    connection_id: 0,
                },
            )
            .is_ok());
        holder.join().expect("holder thread");
        let mut queue_scratch = Vec::with_capacity(IPSEC_INNER_VERDICT_QUEUE_DEPTH);
        let mut out = Vec::with_capacity(IPSEC_INNER_VERDICT_QUEUE_DEPTH);
        transport.drain_verdicts_into(
            &mut queue_scratch,
            &mut out,
            IPSEC_INNER_DRAIN_BUDGET,
        );
        assert_eq!(
            out,
            vec![IpsecInnerVerdict::WouldPermit {
                request_id: 83,
                connection_id: 0,
            }],
            "a contended WouldPermit must not become an Uncertain deny"
        );
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
    }

    #[test]
    fn full_queue_worker_would_permit_stays_armed_15150() {
        let full_before = IPSEC_INNER_VERDICT_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
        let transport = IpsecInnerWorkerTransport::new([3]);
        let pool = transport.pool().clone();
        let id = pool.acquire().expect("slot");
        let generation = transport.authority().generation();
        let mut desc = test_desc(84, id);
        desc.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(desc), Ok(3));
        let mut batch = IpsecInnerDoubleBatch::new();
        assert_eq!(transport.drain_worker(3, &mut batch), 1);
        for i in 0..IPSEC_INNER_VERDICT_QUEUE_DEPTH {
            transport
                .verdicts
                .post(IpsecInnerVerdict::Deny {
                    request_id: 10_000 + i as u64,
                    connection_id: 0,
                    stage: "test",
                    reason: ZONE_UNZONED,
                    policy_id: 0,
                })
                .expect("fits");
        }
        assert!(transport
            .post_worker_verdict(
                3,
                IpsecInnerVerdict::WouldPermit {
                    request_id: 84,
                    connection_id: 0,
                },
            )
            .is_ok());
        assert!(
            IPSEC_INNER_VERDICT_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - full_before >= 1,
            "E24 moves at true depth (sibling tests may add their own)"
        );
        let mut queue_scratch = Vec::with_capacity(IPSEC_INNER_VERDICT_QUEUE_DEPTH);
        let mut out = Vec::with_capacity(IPSEC_INNER_VERDICT_QUEUE_DEPTH);
        for _ in 0..5 {
            transport.drain_verdicts_into(
                &mut queue_scratch,
                &mut out,
                IPSEC_INNER_DRAIN_BUDGET,
            );
            if !out.is_empty() {
                break;
            }
        }
        assert_eq!(
            out,
            vec![IpsecInnerVerdict::WouldPermit {
                request_id: 84,
                connection_id: 0,
            }],
            "a true-full WouldPermit must be retained, not Uncertain-denied"
        );
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
    }

    #[test]
    fn full_queue_worker_deny_stays_uncertain_15150() {
        let transport = IpsecInnerWorkerTransport::new([3]);
        let pool = transport.pool().clone();
        let id = pool.acquire().expect("slot");
        let generation = transport.authority().generation();
        let mut desc = test_desc(85, id);
        desc.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(desc), Ok(3));
        let mut batch = IpsecInnerDoubleBatch::new();
        assert_eq!(transport.drain_worker(3, &mut batch), 1);
        for i in 0..IPSEC_INNER_VERDICT_QUEUE_DEPTH {
            transport
                .verdicts
                .post(IpsecInnerVerdict::Deny {
                    request_id: 20_000 + i as u64,
                    connection_id: 0,
                    stage: "test",
                    reason: ZONE_UNZONED,
                    policy_id: 0,
                })
                .expect("fits");
        }
        assert!(transport
            .post_worker_verdict(
                3,
                IpsecInnerVerdict::Deny {
                    request_id: 85,
                    connection_id: 0,
                    stage: "d14_test",
                    reason: ZONE_UNZONED,
                    policy_id: 0,
                },
            )
            .is_ok());
        let mut queue_scratch = Vec::with_capacity(IPSEC_INNER_VERDICT_QUEUE_DEPTH);
        let mut out = Vec::with_capacity(IPSEC_INNER_VERDICT_QUEUE_DEPTH);
        for _ in 0..5 {
            transport.drain_verdicts_into(
                &mut queue_scratch,
                &mut out,
                IPSEC_INNER_DRAIN_BUDGET,
            );
            if !out.is_empty() {
                break;
            }
        }
        assert_eq!(
            out,
            vec![IpsecInnerVerdict::Deny {
                request_id: 85,
                connection_id: 0,
                stage: "d11_verdict_queue_full",
                reason: reason::VERDICT_UNCERTAIN,
                policy_id: 0,
            }],
            "a Deny keeps the fail-closed Uncertain terminal at true-full"
        );
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
    }

    #[test]
    fn slab_exhaustion_counts_e25_and_recycles_without_alloc() {
        let before = IPSEC_INNER_SLAB_EXHAUSTED_TOTAL.load(Ordering::Relaxed);
        let pool = IpsecInnerSlabPool::new();
        let mut ids = Vec::new();
        for _ in 0..IPSEC_INNER_SLAB_CAP {
            ids.push(pool.acquire().expect("slab"));
        }
        assert_eq!(pool.free_count(), 0);
        assert!(pool.acquire().is_none());
        assert_eq!(
            IPSEC_INNER_SLAB_EXHAUSTED_TOTAL.load(Ordering::Relaxed) - before,
            1
        );
        // Full lifecycle: worker-owned -> verdict -> ack recycles the slot.
        let id = ids[0];
        assert!(pool.mark_worker_owned(id));
        assert!(pool.mark_verdict_posted(id));
        assert!(pool.ack_release(id));
        assert_eq!(pool.free_count(), 1);
        // Late/duplicate ACK is discarded, never double-freed.
        assert!(!pool.ack_release(id));
        assert_eq!(pool.free_count(), 1);
        // Re-acquire recycles without allocation.
        assert_eq!(pool.acquire(), Some(id));
    }

    #[test]
    fn tombstone_gives_exactly_once_accounting() {
        let t = RequestTombstone::new(1, 1);
        assert!(t.complete());
        assert!(!t.complete(), "second decision loses the CAS");
        assert!(t.claim_accounting());
        assert!(!t.claim_accounting(), "late result discarded, no double count");
        assert!(t.is_accounted());
        // Stale path claims directly from pending exactly once.
        let stale = RequestTombstone::new(2, 1);
        assert!(stale.claim_stale());
        assert!(!stale.claim_stale());
        assert!(!stale.complete());
    }

    #[test]
    fn late_completion_cannot_cause_early_pool_reuse() {
        let pool = IpsecInnerSlabPool::new();
        let id = pool.acquire().unwrap();
        let t = RequestTombstone::new(1, 1);
        assert!(pool.mark_worker_owned(id));
        // Stale drain wins while the worker still holds its hazard reference.
        assert!(t.claim_stale());
        assert!(!pool.force_release(id));
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP - 1);
        // Late worker completion loses accounting but releases the hazard;
        // only now may the pool publish FREE and permit reuse.
        assert!(!t.complete());
        assert!(!t.claim_accounting());
        assert!(pool.ack_release(id));
        assert!(!pool.ack_release(id));
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
        assert_eq!(pool.acquire(), Some(id));
    }

    #[test]
    fn worker_death_reaps_orphans_exactly_once() {
        // #17295 (R4-Q10-03): drive the real production retire_worker +
        // join_worker_after_termination path across BOTH live reaper loops
        // (queued orphan in `reap_closed_queue` and worker-owned active orphan
        // in `join_worker_after_termination`) and verify
        // `IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL` advances by the exact
        // reaped count without double-counting on repeat reaps.
        let _serial = lock_tolerant(&IPSEC_INNER_ORPHAN_REAP_TEST_LOCK);
        let before = IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL.load(Ordering::Relaxed);
        let transport = IpsecInnerWorkerTransport::new([3, 4]);
        let pool = transport.pool().clone();
        let generation = transport.authority().generation();

        // Pick a flow_tag that routes to worker 3 (index 0 in sorted [3, 4]).
        let flow_tag = (0u64..16)
            .find(|&tag| transport.authority().route(tag) == Some(3))
            .expect("flow routed to worker 3");

        // Descriptor A: admitted and drained by worker 3 (WORKER_OWNED / active).
        let slab_active = pool.acquire().expect("active slab");
        let mut desc_active = test_desc(101, slab_active);
        desc_active.flow_tag = flow_tag;
        desc_active.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(desc_active.clone()), Ok(3));
        let mut batch = IpsecInnerDoubleBatch::new();
        assert_eq!(transport.drain_worker(3, &mut batch), 1);

        // Descriptor B: admitted and left ENQUEUED in worker 3's ingress queue.
        let slab_queued = pool.acquire().expect("queued slab");
        let mut desc_queued = test_desc(102, slab_queued);
        desc_queued.flow_tag = flow_tag;
        desc_queued.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(desc_queued.clone()), Ok(3));
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP - 2);

        // Step 1: retire_worker reaps the queued orphan via reap_closed_queue
        // -> terminalize_orphan; worker-owned active slab remains pinned until
        // join witness.
        assert_eq!(transport.retire_worker(3), Some(1));
        assert_eq!(
            IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL.load(Ordering::Relaxed) - before,
            1,
            "retire_worker must bump IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL for queued orphans"
        );
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP - 1);
        // No new descriptor routes to the retired worker.
        assert_eq!(transport.authority().route(7), Some(4));

        // Step 2: join_worker_after_termination reaps the active orphan via
        // terminalize_orphan and reclaims its slab.
        assert_eq!(transport.join_worker_after_termination(3), 1);
        assert_eq!(
            IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL.load(Ordering::Relaxed) - before,
            2,
            "join_worker_after_termination must bump IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL for active orphans"
        );
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);

        // Step 3: double-reap (retire, join, or direct terminalize_orphan)
        // must be a no-op and must not double-count.
        assert_eq!(transport.retire_worker(3), None);
        assert_eq!(transport.join_worker_after_termination(3), 0);
        assert!(!transport.terminalize_orphan(&desc_queued));
        assert!(!transport.terminalize_orphan(&desc_active));
        assert_eq!(
            IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL.load(Ordering::Relaxed) - before,
            2,
            "double-reap must not double-count IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL"
        );

        // Both orphans produced #15149 terminal Deny verdicts, taken once.
        let mut verdicts = Vec::new();
        assert_eq!(transport.take_reaped_terminal_verdicts(&mut verdicts), 2);
        assert_eq!(
            verdicts,
            vec![
                IpsecInnerVerdict::Deny {
                    request_id: 102,
                    connection_id: 0,
                    stage: "d11_worker_dead",
                    reason: reason::SUBMIT_UNAVAILABLE,
                    policy_id: 0,
                },
                IpsecInnerVerdict::Deny {
                    request_id: 101,
                    connection_id: 0,
                    stage: "d11_worker_dead",
                    reason: reason::SUBMIT_UNAVAILABLE,
                    policy_id: 0,
                },
            ]
        );
        assert_eq!(transport.take_reaped_terminal_verdicts(&mut verdicts), 0);
        // Router per-flow reservations for both orphans were released.
        assert!(
            !lock_tolerant(&transport.router.inflight_by_flow).contains_key(&flow_tag),
            "reaped orphans must release per-flow router reservations"
        );
    }

    #[test]
    fn worker_death_reclaims_owned_slot_after_join_witness() {
        let _serial = lock_tolerant(&IPSEC_INNER_ORPHAN_REAP_TEST_LOCK);
        let before = IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL.load(Ordering::Relaxed);
        let transport = IpsecInnerWorkerTransport::new([3]);
        let pool = transport.pool().clone();
        let generation = transport.authority().generation();
        let id = pool.acquire().expect("slot");
        let mut desc = test_desc(91, id);
        desc.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(desc), Ok(3));
        let mut batch = IpsecInnerDoubleBatch::new();
        assert_eq!(transport.drain_worker(3, &mut batch), 1);

        // Retire alone cannot reclaim a WORKER_OWNED slot.
        assert_eq!(transport.retire_worker(3), Some(0));
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP - 1);
        assert_eq!(
            IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL.load(Ordering::Relaxed) - before,
            0
        );

        // Join witness reclaims the owned slot, bumps counter, and emits Deny.
        assert_eq!(transport.join_worker_after_termination(3), 1);
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
        assert_eq!(
            IPSEC_INNER_WORKER_ORPHAN_REAPED_TOTAL.load(Ordering::Relaxed) - before,
            1
        );
        let mut verdicts = Vec::new();
        assert_eq!(transport.take_reaped_terminal_verdicts(&mut verdicts), 1);
        assert_eq!(
            verdicts,
            vec![IpsecInnerVerdict::Deny {
                request_id: 91,
                connection_id: 0,
                stage: "d11_worker_dead",
                reason: reason::SUBMIT_UNAVAILABLE,
                policy_id: 0,
            }]
        );
    }

    #[test]
    fn retired_set_descriptor_is_stale_never_misrouted() {
        let authority = WorkerSetAuthority::new();
        authority.publish(BTreeSet::from([0]));
        let worker_set_generation = authority.generation();
        assert!(
            IpsecInnerRouter::check_generation(&authority, 0, worker_set_generation).is_ok()
        );
        authority.retire_worker(0);
        assert_eq!(
            IpsecInnerRouter::check_generation(&authority, 0, worker_set_generation),
            Err(STALE_GENERATION)
        );
        // Unpublished / empty authority is E28, not E4.
        let empty = WorkerSetAuthority::new();
        assert!(!empty.is_authoritative());
        let router = IpsecInnerRouter::new();
        assert_eq!(
            router.admit(&empty, 7),
            Err(EVALUATOR_UNAVAILABLE)
        );
    }

    #[test]
    fn per_flow_inflight_bound_refuses_e23() {
        let before = IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
        let authority = WorkerSetAuthority::new();
        authority.publish(BTreeSet::from([0]));
        let router = IpsecInnerRouter::new();
        for _ in 0..IPSEC_INNER_MAX_INFLIGHT_PER_FLOW {
            router.admit(&authority, 7).expect("fits");
        }
        assert_eq!(router.admit(&authority, 7), Err(WORKER_QUEUE_FULL));
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - before,
            1
        );
        router.release(7);
        router.admit(&authority, 7).expect("slot freed");
    }

    #[test]
    fn worker_transport_verdict_join_releases_slab_once() {
        let transport = IpsecInnerWorkerTransport::new([3]);
        let pool = transport.pool().clone();
        let id = pool.acquire().expect("slot");
        let generation = transport.authority().generation();
        let mut desc = test_desc(31, id);
        desc.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(desc), Ok(3));

        let mut batch = IpsecInnerDoubleBatch::new();
        assert_eq!(transport.drain_worker(3, &mut batch), 1);
        let mut queue_scratch = Vec::with_capacity(IPSEC_INNER_VERDICT_QUEUE_DEPTH);
        let mut out = Vec::with_capacity(IPSEC_INNER_VERDICT_QUEUE_DEPTH);
        transport
            .verdicts
            .post(IpsecInnerVerdict::WouldPermit {
                request_id: 31,
                connection_id: 99,
            })
            .expect("queue stale owner verdict");
        transport.drain_verdicts_into(
            &mut queue_scratch,
            &mut out,
            IPSEC_INNER_DRAIN_BUDGET,
        );
        assert!(out.is_empty(), "stale owner verdict must not be exposed");
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP - 1);

        assert!(transport
            .post_worker_verdict(
                3,
                IpsecInnerVerdict::WouldPermit {
                    request_id: 31,
                    connection_id: 0,
                },
            )
            .is_ok());
        transport.drain_verdicts_into(
            &mut queue_scratch,
            &mut out,
            IPSEC_INNER_DRAIN_BUDGET,
        );
        assert_eq!(
            out,
            vec![IpsecInnerVerdict::WouldPermit {
                request_id: 31,
                connection_id: 0,
            }]
        );
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
    }

    #[test]
    fn worker_transport_join_reclaims_only_after_retirement() {
        let _serial = lock_tolerant(&IPSEC_INNER_ORPHAN_REAP_TEST_LOCK);
        let transport = IpsecInnerWorkerTransport::new([4]);
        let pool = transport.pool().clone();
        let id = pool.acquire().expect("slot");
        let generation = transport.authority().generation();
        let mut desc = test_desc(32, id);
        desc.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(desc), Ok(4));
        let mut batch = IpsecInnerDoubleBatch::new();
        assert_eq!(transport.drain_worker(4, &mut batch), 1);
        assert_eq!(transport.retire_worker(4), Some(0));
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP - 1);
        assert_eq!(transport.join_worker_after_termination(4), 1);
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
        assert_eq!(transport.join_worker_after_termination(4), 0);
    }

    #[test]
    fn worker_transport_retirement_closes_old_queue_before_reuse() {
        let _serial = lock_tolerant(&IPSEC_INNER_ORPHAN_REAP_TEST_LOCK);
        let transport = IpsecInnerWorkerTransport::new([7]);
        let pool = transport.pool().clone();
        let old_queue = transport.queue_for(7).expect("old queue");
        let old_generation = transport.authority().generation();
        let id = pool.acquire().expect("old slab");
        let mut desc = test_desc(70, id);
        desc.worker_set_generation = old_generation;
        assert_eq!(transport.admit_descriptor(desc), Ok(7));

        assert_eq!(transport.retire_worker(7), Some(1));
        assert!(old_queue.is_closed());
        assert_eq!(transport.join_worker_after_termination(7), 0);

        let late_id = pool.acquire().expect("late slab");
        let mut late = test_desc(71, late_id);
        late.worker_set_generation = old_generation;
        assert!(
            old_queue.try_enqueue(late).is_err(),
            "a producer holding the pre-retirement Arc must be rejected"
        );
        assert!(pool.force_release(late_id));

        transport.prepare_worker(7);
        transport.publish_workers([7]);
        let new_queue = transport.queue_for(7).expect("new queue");
        assert!(!new_queue.is_closed());
        assert!(!std::sync::Arc::ptr_eq(&old_queue, &new_queue));
        let stale_id = pool.acquire().expect("stale slab");
        let mut stale = test_desc(73, stale_id);
        stale.worker_set_generation = old_generation;
        assert_eq!(
            transport.admit_descriptor(stale),
            Err(reason::STALE_GENERATION)
        );
        assert_eq!(new_queue.len(), 0);
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
        let new_generation = transport.authority().generation();
        let new_id = pool.acquire().expect("new slab");
        let mut next = test_desc(72, new_id);
        next.worker_set_generation = new_generation;
        assert_eq!(transport.admit_descriptor(next), Ok(7));
        assert_eq!(new_queue.len(), 1);
    }

    #[test]
    fn worker_transport_retirement_reaps_queued_descriptors() {
        let _serial = lock_tolerant(&IPSEC_INNER_ORPHAN_REAP_TEST_LOCK);
        let transport = IpsecInnerWorkerTransport::new([5]);
        let pool = transport.pool().clone();
        let id = pool.acquire().expect("slot");
        let generation = transport.authority().generation();
        let mut desc = test_desc(33, id);
        desc.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(desc), Ok(5));
        assert_eq!(transport.retire_worker(5), Some(1));
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
        assert_eq!(transport.join_worker_after_termination(5), 0);
    }

    #[test]
    fn timeout_drain_terminalizes_e24_exactly_once() {
        let pool = IpsecInnerSlabPool::new();
        let queue = IpsecInnerIngressQueue::new(0);
        let id = pool.acquire().unwrap();
        let mut desc = test_desc(1, id);
        desc.enqueue_ns = 0;
        queue.try_enqueue(desc).unwrap();
        let mut tombstones = BTreeMap::new();
        tombstones.insert(1, RequestTombstone::new(1, 1));
        let timed_out = drain_timed_out(&queue, &pool, &tombstones, 10_000, 5_000);
        assert_eq!(timed_out, vec![1]);
        assert!(queue.is_empty());
        assert!(tombstones[&1].is_accounted());
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP);
        // Fresh descriptor survives the relative timeout drain.
        let id2 = pool.acquire().unwrap();
        let mut fresh = test_desc(2, id2);
        fresh.enqueue_ns = 9_999;
        queue.try_enqueue(fresh).unwrap();
        let timed_out = drain_timed_out(&queue, &pool, &tombstones, 10_000, 5_000);
        assert!(timed_out.is_empty());
        assert_eq!(queue.len(), 1);
    }

    #[test]
    fn p2_timeout_uses_absolute_wire_deadline() {
        let pool = IpsecInnerSlabPool::new();
        let queue = IpsecInnerIngressQueue::new(0);
        let expired_id = pool.acquire().unwrap();
        let mut expired = test_desc(3, expired_id);
        expired.enqueue_ns = 0;
        expired.deadline_mono_ns = 9_999;
        queue.try_enqueue(expired).unwrap();
        let fresh_id = pool.acquire().unwrap();
        let mut fresh = test_desc(4, fresh_id);
        fresh.enqueue_ns = 0;
        fresh.deadline_mono_ns = 10_001;
        queue.try_enqueue(fresh).unwrap();
        let mut tombstones = BTreeMap::new();
        tombstones.insert(3, RequestTombstone::new(3, 1));
        tombstones.insert(4, RequestTombstone::new(4, 1));
        let timed_out = drain_p2_timed_out(&queue, &pool, &tombstones, 10_000);
        assert_eq!(timed_out, vec![3]);
        assert_eq!(queue.len(), 1);
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP - 1);
    }

    #[test]
    fn provisional_journal_reaper_contract() {
        let before = IPSEC_INNER_ORPHAN_PROVISIONAL_TOTAL.load(Ordering::Relaxed);
        let journal = ProvisionalJournal::new();
        let prepared = journal
            .register(ProvisionalRecord {
                owner_worker: 0,
                owner_generation: 1,
                phase: ProvisionalPhase::Prepared,
                request_ids: vec![1],
                generation: 1,
                proof: None,
                result: None,
                rollback_cause: None,
                progress: ProvisionalProgress::default(),
                plan_expiry_ns: None,
            })
            .expect("bounded");
        let started = journal
            .register(ProvisionalRecord {
                owner_worker: 0,
                owner_generation: 1,
                phase: ProvisionalPhase::WriteStarted,
                request_ids: vec![2],
                generation: 1,
                proof: None,
                result: None,
                rollback_cause: None,
                progress: ProvisionalProgress::default(),
                plan_expiry_ns: None,
            })
            .expect("bounded");
        // Wrong owner cannot transition.
        assert!(!journal.transition(prepared, 1, 1, ProvisionalPhase::Committed));
        assert!(journal.transition(prepared, 0, 1, ProvisionalPhase::Prepared));
        // Prepared enters rollback; WriteStarted without a result stays denied.
        let rec = journal.get(prepared, 0, 1).unwrap();
        assert_eq!(reap_provisional_record(&rec), ProvisionalPhase::RollingBack);
        assert!(journal.transition(prepared, 0, 1, ProvisionalPhase::RollingBack));
        assert!(
            journal.close(prepared).is_none(),
            "nonterminal rollback work must remain journaled"
        );
        let rec = journal.get(started, 0, 1).unwrap();
        assert_eq!(reap_provisional_record(&rec), ProvisionalPhase::UncertainDenied);
        assert!(journal.transition(started, 0, 1, ProvisionalPhase::UncertainDenied));
        for bit in [
            ProvisionalProgress::UNCERTAIN_DIRECTORY_DENIED,
            ProvisionalProgress::UNCERTAIN_WAITERS_REFUSED,
            ProvisionalProgress::UNCERTAIN_GO_COMPLETION_QUEUED,
            ProvisionalProgress::UNCERTAIN_D11_ACKED_AND_SLAB_RELEASED,
        ] {
            assert!(journal.mark_progress(started, 0, 1, bit));
        }
        assert!(journal.close(started).is_some());
        assert_eq!(
            IPSEC_INNER_ORPHAN_PROVISIONAL_TOTAL.load(Ordering::Relaxed) - before,
            2
        );
        assert_eq!(journal.len(), 1);
    }
    #[test]
    fn write_started_with_written_result_reaps_to_committing() {
        let mut progress = ProvisionalProgress::default();
        progress.set(ProvisionalProgress::WRITE_RESULT_STORED);
        let record = ProvisionalRecord {
            owner_worker: 0,
            owner_generation: 1,
            phase: ProvisionalPhase::WriteStarted,
            request_ids: vec![2],
            generation: 1,
            proof: Some(ProvisionalOutputProof {
                slab_id: 3,
                expected_output_bytes: 96,
                request_id: 2,
            }),
            result: Some(ProvisionalWriteResult::Written { output_bytes: 96 }),
            rollback_cause: None,
            progress,
            plan_expiry_ns: Some(100),
        };
        assert_eq!(
            reap_provisional_record(&record),
            ProvisionalPhase::Committing,
            "a reaper must resume commit effects, not declare them complete"
        );
    }


    #[test]
    fn owner_routing_is_stable_per_flow() {
        let authority = WorkerSetAuthority::new();
        authority.publish(BTreeSet::from([2, 5, 9]));
        let a = authority.route(12345).unwrap();
        for _ in 0..16 {
            assert_eq!(authority.route(12345), Some(a), "same flow same worker");
        }
    }

    // #16495 (R3-B12-01): deterministic contention cells. Each holds the
    // competing lock from another thread and requires admission to wait
    // and then succeed — pre-fix each returned 47/52/50 respectively.
    // The admit runs on a spawned thread so a still-try_lock build fails
    // (wrong reason) instead of deadlocking, and a regression to
    // refusing is caught by the exact reason/counter assertions.
    #[test]
    fn contended_inflight_admits_not_full_16495() {
        let transport = std::sync::Arc::new(IpsecInnerWorkerTransport::new([0]));
        let pool = transport.pool().clone();
        let generation = transport.authority().generation();
        let before_full = IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed);
        // Positive control: uncontended admit works.
        let ctl_id = pool.acquire().expect("control slab");
        let mut ctl = test_desc(164_950, ctl_id);
        ctl.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(ctl), Ok(0));
        // Hold inflight_by_flow on another thread across the admit.
        let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let transport = transport.clone();
            std::thread::spawn(move || {
                let _guard = transport
                    .router
                    .inflight_by_flow
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let _ = held_tx.send(());
                std::thread::sleep(std::time::Duration::from_millis(50));
            })
        };
        held_rx.recv().expect("holder holds inflight lock");
        let slab_id = pool.acquire().expect("slab");
        let mut desc = test_desc(164_951, slab_id);
        desc.worker_set_generation = generation;
        let desc_flow = desc.flow_tag;
        let result = {
            let transport = transport.clone();
            std::thread::spawn(move || transport.admit_descriptor(desc))
                .join()
                .expect("admit thread")
        };
        holder.join().expect("holder thread");
        assert_eq!(result, Ok(0), "contended inflight must admit, not FULL");
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_FULL_TOTAL.load(Ordering::Relaxed) - before_full,
            0,
            "E23 must not move on inflight contention"
        );
        let _ = desc_flow;
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP - 2);
    }

    #[test]
    fn contended_authority_admits_not_shutdown_16495() {
        let transport = std::sync::Arc::new(IpsecInnerWorkerTransport::new([0]));
        let pool = transport.pool().clone();
        let generation = transport.authority().generation();
        let ctl_id = pool.acquire().expect("control slab");
        let mut ctl = test_desc(164_952, ctl_id);
        ctl.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(ctl), Ok(0));
        let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let transport = transport.clone();
            std::thread::spawn(move || {
                let _guard = transport
                    .authority()
                    .live
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let _ = held_tx.send(());
                std::thread::sleep(std::time::Duration::from_millis(50));
            })
        };
        held_rx.recv().expect("holder holds authority lock");
        let slab_id = pool.acquire().expect("slab");
        let mut desc = test_desc(164_953, slab_id);
        desc.worker_set_generation = generation;
        let result = {
            let transport = transport.clone();
            std::thread::spawn(move || transport.admit_descriptor(desc))
                .join()
                .expect("admit thread")
        };
        holder.join().expect("holder thread");
        assert_eq!(
            result,
            Ok(0),
            "contended authority must admit, not EVALUATOR_UNAVAILABLE"
        );
        assert_eq!(pool.free_count(), IPSEC_INNER_SLAB_CAP - 2);
    }

    #[test]
    fn contended_tombstone_admits_not_bad_lease_16495() {
        let transport = std::sync::Arc::new(IpsecInnerWorkerTransport::new([0]));
        let pool = transport.pool().clone();
        let generation = transport.authority().generation();
        let ctl_id = pool.acquire().expect("control slab");
        let mut ctl = test_desc(164_954, ctl_id);
        ctl.worker_set_generation = generation;
        assert_eq!(transport.admit_descriptor(ctl), Ok(0));
        let (held_tx, held_rx) = std::sync::mpsc::channel::<()>();
        let holder = {
            let transport = transport.clone();
            std::thread::spawn(move || {
                let _guard = transport
                    .tombstones
                    .entries
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let _ = held_tx.send(());
                std::thread::sleep(std::time::Duration::from_millis(50));
            })
        };
        held_rx.recv().expect("holder holds tombstone lock");
        let slab_id = pool.acquire().expect("slab");
        let mut desc = test_desc(164_955, slab_id);
        desc.worker_set_generation = generation;
        let result = {
            let transport = transport.clone();
            std::thread::spawn(move || transport.admit_descriptor(desc))
                .join()
                .expect("admit thread")
        };
        holder.join().expect("holder thread");
        assert_eq!(
            result,
            Ok(0),
            "contended tombstone must admit, not LEASE_EPOCH"
        );
        // Genuine duplicate still refuses LEASE_EPOCH (control).
        let dup_id = pool.acquire().expect("dup slab");
        let mut dup = test_desc(164_955, dup_id);
        dup.worker_set_generation = generation;
        assert_eq!(
            transport.admit_descriptor(dup),
            Err(reason::LEASE_EPOCH),
            "duplicate request_id remains a genuine LEASE_EPOCH refusal"
        );
    }

    static SLAB_POISON_TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn slab_poison_recovery_reclaims_clears_and_reuses_slot_17286() {
        let _serial = SLAB_POISON_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let pool = IpsecInnerSlabPool::new();
        let k = pool.acquire().expect("acquire slot");
        assert!(pool.mark_worker_owned(k));

        // Poison slot k inside a scoped thread while holding pool.buffer(k).
        let panicking_worker = std::thread::scope(|s| {
            s.spawn(|| {
                let mut guard = pool.buffer(k).expect("buffer");
                guard.extend_from_slice(b"stale-worker-bytes");
                panic!("simulated contained worker panic holding slab buffer");
            })
            .join()
        });
        assert!(panicking_worker.is_err(), "worker thread must panic");
        assert!(
            pool.slots[k as usize].buf.is_poisoned(),
            "slot mutex must be poisoned after panic"
        );

        let before = IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed);
        assert!(
            pool.reclaim_after_worker_death(k),
            "reclaim_after_worker_death must reclaim poisoned worker-owned slot"
        );
        assert!(
            !pool.slots[k as usize].buf.is_poisoned(),
            "reclaim must clear mutex poison"
        );
        assert_eq!(
            IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            1,
            "poison recovery counter must increment exactly once"
        );

        let reacquired = pool.acquire().expect("reacquire reclaimed slot");
        assert_eq!(reacquired, k, "reclaimed slot k must be reacquired");
        let mut buf = pool
            .try_buffer(reacquired)
            .expect("try_buffer must succeed on reclaimed slot");
        assert!(
            buf.is_empty(),
            "stale bytes must be cleared before publishing SLOT_FREE"
        );
        buf.extend_from_slice(b"fresh-payload");
        drop(buf);

        assert_eq!(
            pool.buffer(reacquired).expect("buffer").as_slice(),
            b"fresh-payload"
        );
        assert_eq!(
            IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            1,
            "subsequent try_buffer/buffer accesses must not recount a cleared poison"
        );
    }

    #[test]
    fn slab_try_buffer_distinguishes_would_block_from_poison_and_releases_recover_17286() {
        let _serial = SLAB_POISON_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let pool = IpsecInnerSlabPool::new();
        let k = pool.acquire().expect("acquire slot");

        // Contention (WouldBlock) returns None and never bumps poison counter.
        let before = IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed);
        let held = pool.buffer(k).expect("hold buffer");
        assert!(
            pool.try_buffer(k).is_none(),
            "contended try_buffer must return None"
        );
        drop(held);
        assert_eq!(
            IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            0
        );

        // Direct try_buffer on a poisoned slot recovers, clears poison, counts once.
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let mut guard = pool.buffer(k).expect("buffer");
                guard.extend_from_slice(b"poison-direct");
                panic!("poison for try_buffer");
            })
            .join()
        });
        assert!(pool.slots[k as usize].buf.is_poisoned());
        let recovered = pool
            .try_buffer(k)
            .expect("try_buffer must recover poisoned slab");
        assert_eq!(recovered.as_slice(), b"poison-direct");
        drop(recovered);
        assert!(!pool.slots[k as usize].buf.is_poisoned());
        assert_eq!(
            IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            1
        );

        // force_release recovers and clears a poisoned ENQUEUED slot before FREE.
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let mut guard = pool.buffer(k).expect("buffer");
                guard.extend_from_slice(b"poison-force");
                panic!("poison for force_release");
            })
            .join()
        });
        assert!(pool.force_release(k));
        assert_eq!(
            IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            2
        );
        let k2 = pool.acquire().expect("reacquire after force_release");
        assert_eq!(k2, k);
        assert!(pool.try_buffer(k2).expect("buffer").is_empty());

        // ack_release recovers and clears a poisoned slot before FREE.
        let _ = std::thread::scope(|s| {
            s.spawn(|| {
                let mut guard = pool.buffer(k2).expect("buffer");
                guard.extend_from_slice(b"poison-ack");
                panic!("poison for ack_release");
            })
            .join()
        });
        assert!(pool.ack_release(k2));
        assert_eq!(
            IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            3
        );
        let k3 = pool.acquire().expect("reacquire after ack_release");
        assert_eq!(k3, k2);
        assert!(pool.try_buffer(k3).expect("buffer").is_empty());
        assert_eq!(
            IPSEC_INNER_SLAB_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            3
        );
    }

    #[test]
    fn ingress_queue_poison_recovery_counts_once_and_recovers_17291() {
        let _serial = SLAB_POISON_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let queue = IpsecInnerIngressQueue::new(0);
        let before = IPSEC_INNER_WORKER_QUEUE_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed);
        let panicked = std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = queue.lock_for_test();
                panic!("simulated panic holding IpsecInnerIngressQueue mutex");
            })
            .join()
        });
        assert!(panicked.is_err());
        assert!(queue.is_poisoned());

        assert!(
            queue.try_enqueue(test_desc(172_910, 0)).is_ok(),
            "poisoned ingress queue must recover instead of returning permanent Busy"
        );
        assert!(!queue.is_poisoned());
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            1
        );
        assert!(queue.try_enqueue(test_desc(172_911, 1)).is_ok());
        assert_eq!(
            IPSEC_INNER_WORKER_QUEUE_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            1,
            "subsequent ingress enqueue must not recount cleared poison"
        );
    }

    #[test]
    fn verdict_queue_poison_recovery_counts_once_and_recovers_17291() {
        let _serial = SLAB_POISON_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let queue = IpsecInnerVerdictQueue::new();
        let before = IPSEC_INNER_VERDICT_QUEUE_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed);
        let panicked = std::thread::scope(|s| {
            s.spawn(|| {
                let _guard = queue.lock_for_test();
                panic!("simulated panic holding IpsecInnerVerdictQueue mutex");
            })
            .join()
        });
        assert!(panicked.is_err());
        assert!(queue.is_poisoned());

        assert!(
            queue
                .post(IpsecInnerVerdict::WouldPermit {
                    request_id: 172_912,
                    connection_id: 0,
                })
                .is_ok(),
            "poisoned verdict queue must recover instead of failing closed"
        );
        assert!(!queue.is_poisoned());
        assert_eq!(
            IPSEC_INNER_VERDICT_QUEUE_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            1
        );
        assert!(
            queue
                .post(IpsecInnerVerdict::WouldPermit {
                    request_id: 172_913,
                    connection_id: 0,
                })
                .is_ok()
        );
        assert_eq!(
            IPSEC_INNER_VERDICT_QUEUE_POISON_RECOVERIES_TOTAL.load(Ordering::Relaxed) - before,
            1,
            "subsequent verdict post must not recount cleared poison"
        );
    }
}
