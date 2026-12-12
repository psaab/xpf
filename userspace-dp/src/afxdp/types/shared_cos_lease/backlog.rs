// #2158 (P2): interface-global exact-backlog visibility, extracted from
// shared_cos_lease/mod.rs as a pure code-motion split. The
// `SharedCoSExactBacklog` cluster (PaddedBacklogSlot, PaddedResidualBudget,
// the residual-surplus token bucket) is self-contained — it reaches no
// sibling-submodule item — so this move requires NO visibility widening.
// Type/impl bodies are byte-identical to the pre-split form; atomic
// orderings are preserved exactly.

use std::sync::atomic::{AtomicU64, Ordering};

pub(in crate::afxdp) const EXACT_DEMAND_MASK_WORDS: usize = 4;

/// #19023: published `consumable_rate_bytes` sentinel indicating cold start
/// (demand just opened, cleared, or gained a newly demanding exact queue).
/// Readers treat values `<= CONSUMABLE_RATE_WARMING` as cold start and fall
/// back to configured rate for the slot's demand mask.
pub(in crate::afxdp) const CONSUMABLE_RATE_COLD_START: u64 = 0;

/// #19023: published `consumable_rate_bytes` sentinel indicating the worker
/// has anchored its measurement window and is still collecting its first full
/// sample. Readers still fall back to configured rate until an actual rate
/// (`>= 2`) is published.
pub(in crate::afxdp) const CONSUMABLE_RATE_WARMING: u64 = 1;

/// #19023: freshness horizon (2 ms) for a non-demanding slot's
/// `recent_exact_*` rate. While an active exact worker (such as a
/// non-backlogged sibling in `V8UNDER-20g`) commits exact bytes without
/// holding backlog across drains, its class-tagged live drain rate stays
/// visible to peers for up to 2 ms after its last 1 ms EWMA roll so demanding
/// siblings do not under-reserve that class's aggregate consumption while
/// bounding any post-idle tail.
pub(in crate::afxdp) const EXACT_RECENT_RATE_STALE_NS: u64 = 2_000_000;

/// #19023: maximum inter-commit gap (4 ms) for a demanding slot's continuous
/// measurement window. A scheduler preemption or stall longer than this
/// re-anchors a fresh cold-start window instead of dividing one post-stall
/// frame by a multi-millisecond pause (which would otherwise collapse the EWMA
/// to near zero). Also used as the staleness bound on single-worker private
/// roots (`shared_exact_backlog == None`).
pub(in crate::afxdp) const EXACT_CONSUMABLE_MAX_GAP_NS: u64 = 4_000_000;

/// #19023: queue-tag sentinel inside `recent_exact_rate_and_qid` indicating no
/// recent exact queue activity.
pub(in crate::afxdp) const RECENT_QUEUE_NONE: u16 = u16::MAX;

/// #19023: queue-tag sentinel inside `recent_exact_rate_and_qid` indicating
/// multiple distinct exact queues (or a queue index `>= ExactDemandQueueMask::BITS`)
/// committed on this slot during the recent measurement window.
pub(in crate::afxdp) const RECENT_QUEUE_MULTI: u16 = u16::MAX - 1;

const RECENT_PACKED_VAL_MASK: u64 = (1u64 << 48) - 1;

/// #19023: class-tagged continuous exact drain activity published by a slot
/// across brief queue-empty gaps. Fits with its timestamp inside the existing
/// 64-byte `PaddedBacklogSlot` cache line (zero extra cache lines).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct RecentExactActivity {
    pub(in crate::afxdp) rate_bytes: u64,
    /// `Some(queue_idx)` when all commits in the recent window belonged to a
    /// single exact queue `queue_idx < ExactDemandQueueMask::BITS`; `None`
    /// when multiple distinct exact queues (or an overflow index) committed.
    pub(in crate::afxdp) single_queue_idx: Option<usize>,
    /// Valid when `single_queue_idx.is_none()`: low-16 queue bitmask
    /// (`u16::MAX` if any queue index `>= 16` participated).
    pub(in crate::afxdp) multi_mask_lo16: u16,
}

#[inline]
const fn pack_recent_rate_and_qid(rate_bytes: u64, queue_tag: u16) -> u64 {
    let clamped = if rate_bytes > RECENT_PACKED_VAL_MASK {
        RECENT_PACKED_VAL_MASK
    } else {
        rate_bytes
    };
    ((queue_tag as u64) << 48) | clamped
}

#[inline]
const fn unpack_recent_rate_and_qid(packed: u64) -> (u64, u16) {
    (packed & RECENT_PACKED_VAL_MASK, (packed >> 48) as u16)
}

#[inline]
const fn pack_recent_ts_and_mask(now_ns: u64, mask_lo16: u16) -> u64 {
    if now_ns == 0 {
        return 0;
    }
    let us = now_ns / 1_000;
    let clamped_us = if us == 0 {
        1
    } else if us > RECENT_PACKED_VAL_MASK {
        RECENT_PACKED_VAL_MASK
    } else {
        us
    };
    ((mask_lo16 as u64) << 48) | clamped_us
}

#[inline]
const fn unpack_recent_ts_and_mask(packed: u64) -> (u64, u16) {
    (packed & RECENT_PACKED_VAL_MASK, (packed >> 48) as u16)
}

#[inline]
fn decode_recent_exact_activity(
    ts_and_mask: u64,
    rate_and_qid: u64,
    now_ns: u64,
) -> Option<RecentExactActivity> {
    let (updated_us, multi_mask_lo16) = unpack_recent_ts_and_mask(ts_and_mask);
    if updated_us == 0
        || now_ns.saturating_sub(updated_us.saturating_mul(1_000)) > EXACT_RECENT_RATE_STALE_NS
    {
        return None;
    }
    let (rate_bytes, queue_tag) = unpack_recent_rate_and_qid(rate_and_qid);
    if rate_bytes == 0 || queue_tag == RECENT_QUEUE_NONE {
        return None;
    }
    let single_queue_idx = if queue_tag < ExactDemandQueueMask::BITS as u16 {
        Some(usize::from(queue_tag))
    } else {
        None
    };
    Some(RecentExactActivity {
        rate_bytes,
        single_queue_idx,
        multi_mask_lo16,
    })
}

/// #19023: worker-local consumable exact drain-rate estimator (plain integers,
/// zero atomics). Tracks:
/// - `window_*` / `ewma_rate_bytes` / `last_commit_ns`: continuous-demand drain
///   rate (reset on empty <-> non-empty demand transitions or gaps exceeding
///   `EXACT_CONSUMABLE_MAX_GAP_NS`);
/// - `recent_*`: class-tagged continuous exact drain rate across brief
///   queue-empty gaps between packets (reset only after
///   `EXACT_RECENT_RATE_STALE_NS` idle), so a non-backlogged sibling worker
///   draining exact traffic still accounts for its share of that exact class
///   without polluting unrelated classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::afxdp) struct ExactConsumableEstimator {
    pub(in crate::afxdp) window_start_ns: u64,
    pub(in crate::afxdp) window_bytes: u64,
    pub(in crate::afxdp) ewma_rate_bytes: u64,
    pub(in crate::afxdp) last_commit_ns: u64,
    pub(in crate::afxdp) recent_window_start_ns: u64,
    pub(in crate::afxdp) recent_window_bytes: u64,
    pub(in crate::afxdp) recent_ewma_rate_bytes: u64,
    pub(in crate::afxdp) recent_window_qid: u16,
    pub(in crate::afxdp) recent_last_qid: u16,
    pub(in crate::afxdp) recent_window_mask_lo16: u16,
    pub(in crate::afxdp) private_demanding: bool,
}

impl Default for ExactConsumableEstimator {
    fn default() -> Self {
        Self {
            window_start_ns: 0,
            window_bytes: 0,
            ewma_rate_bytes: 0,
            last_commit_ns: 0,
            recent_window_start_ns: 0,
            recent_window_bytes: 0,
            recent_ewma_rate_bytes: 0,
            recent_window_qid: RECENT_QUEUE_NONE,
            recent_last_qid: RECENT_QUEUE_NONE,
            recent_window_mask_lo16: 0,
            private_demanding: false,
        }
    }
}

/// #9365: which exact guarantee queues on one CoS interface have demand, one
/// bit per index into `CoSInterfaceRuntime::queues`.
///
/// Queue ids are `u8` and the strict commit gate enforces a forwarding-class
/// <-> queue bijection, so a committed interface has at most 256 queues and
/// every one of them has its own bit (the const assertion below ties the width
/// to the id type). Before #9365 this was a `u64`, which cannot name index 64:
/// a serviceable queue there saturated the whole mask, and the consumers
/// counted every exact queue at index >= 64 whenever the mask was non-zero. A
/// 65-queue interface then reserved the rates of IDLE exact classes, and a pure
/// best-effort class, whose only service path is the surplus pass, lost all
/// service.
///
/// Past `BITS` — reachable only from a tolerated config that breaks the
/// bijection — there is one overflow policy, applied by `with_queue` and
/// `counts` alike: a demanding queue saturates the mask, and an untracked index
/// counts as demanding whenever the mask is non-empty. That over-reserves,
/// withholding best-effort surplus, rather than under-reserving and letting
/// best-effort take rate an exact guarantee is owed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct ExactDemandQueueMask([u64; EXACT_DEMAND_MASK_WORDS]);

const _: () = assert!(ExactDemandQueueMask::BITS > u8::MAX as usize);

impl ExactDemandQueueMask {
    pub(in crate::afxdp) const BITS: usize = EXACT_DEMAND_MASK_WORDS * u64::BITS as usize;
    pub(in crate::afxdp) const EMPTY: Self = Self([0; EXACT_DEMAND_MASK_WORDS]);
    pub(in crate::afxdp) const ALL: Self = Self([u64::MAX; EXACT_DEMAND_MASK_WORDS]);

    #[inline]
    pub(in crate::afxdp) fn with_queue(self, queue_idx: usize) -> Self {
        if queue_idx >= Self::BITS {
            return Self::ALL;
        }
        let mut words = self.0;
        words[queue_idx / u64::BITS as usize] |= 1u64 << (queue_idx % u64::BITS as usize);
        Self(words)
    }

    /// Clear one queue's bit. Past `BITS` there is no bit to clear: the
    /// overflow policy saturated the mask when that index was set.
    #[inline]
    pub(in crate::afxdp) fn without_queue(self, queue_idx: usize) -> Self {
        if queue_idx >= Self::BITS {
            return self;
        }
        let mut words = self.0;
        words[queue_idx / u64::BITS as usize] &= !(1u64 << (queue_idx % u64::BITS as usize));
        Self(words)
    }

    #[inline]
    pub(in crate::afxdp) fn counts(self, queue_idx: usize) -> bool {
        if queue_idx >= Self::BITS {
            return !self.is_empty();
        }
        self.0[queue_idx / u64::BITS as usize] & (1u64 << (queue_idx % u64::BITS as usize)) != 0
    }

    #[inline]
    pub(in crate::afxdp) fn is_empty(self) -> bool {
        self.0.iter().all(|word| *word == 0)
    }

    /// #19023: if this mask has exactly one queue bit set, return its
    /// `queue_idx` in O(1); returns `None` for empty or multi-queue masks
    /// (including the `ExactDemandQueueMask::ALL` overflow mask).
    #[inline]
    pub(in crate::afxdp) fn single_queue_idx(self) -> Option<usize> {
        let mut found: Option<usize> = None;
        for (word_idx, &word) in self.0.iter().enumerate() {
            if word == 0 {
                continue;
            }
            if word.count_ones() != 1 || found.is_some() {
                return None;
            }
            found = Some(word_idx * u64::BITS as usize + word.trailing_zeros() as usize);
        }
        found
    }

    /// #19023: lowest 16 queue bits (indices 0..16) for O(1) overlap matching
    /// against a multi-queue sibling's `RecentExactActivity`.
    #[inline]
    pub(in crate::afxdp) fn low16(self) -> u16 {
        self.0[0] as u16
    }

    /// #19091: construct a mask from a low-16 queue bitmask (`0..16`).
    #[inline]
    pub(in crate::afxdp) const fn from_low16(mask_lo16: u16) -> Self {
        Self([mask_lo16 as u64, 0, 0, 0])
    }

    /// #19091: lowest 64 queue bits (indices 0..64) for O(popcount) iteration
    /// over `ExactOversubFairState`'s 64-slot table.
    #[inline]
    pub(in crate::afxdp) const fn low64(self) -> u64 {
        self.0[0]
    }

    #[inline]
    fn from_words(words: [u64; EXACT_DEMAND_MASK_WORDS]) -> Self {
        Self(words)
    }
}

impl std::ops::BitOr for ExactDemandQueueMask {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self {
        let mut words = self.0;
        for (word, other) in words.iter_mut().zip(rhs.0) {
            *word |= other;
        }
        Self(words)
    }
}

#[repr(align(64))]
struct PaddedBacklogSlot {
    queued_bytes: AtomicU64,
    /// #9365: one `AtomicU64` per `ExactDemandQueueMask` word. (#18748
    /// dropped the write-only `serviceable_bytes` counter: its only reader
    /// was a test. #19100 dropped #19025's per-binding claim fields with the
    /// claims: the colocated turn is worker-local and never draws on the
    /// shared pool.)
    demand_queue_mask: [AtomicU64; EXACT_DEMAND_MASK_WORDS],
    /// #19023: measured consumable exact drain rate (bytes/s, headroom already
    /// applied) for this binding's currently demanding exact queues, or
    /// `<= CONSUMABLE_RATE_WARMING` during cold start (readers fall back to
    /// configured rate for this slot's mask).
    consumable_rate_bytes: AtomicU64,
    /// #19023: packed `(queue_tag: u16 << 48) | rate_bytes: u48` (headroom
    /// already applied) for continuous exact commits on this binding even when
    /// its queue empties between packets. Tagging the queue prevents a
    /// non-demanding sibling on class `q1` from polluting reservation when
    /// another worker demands unrelated class `q0`.
    recent_exact_rate_and_qid: AtomicU64,
    /// #19023: packed `(multi_mask_lo16: u16 << 48) | updated_us: u48` of the
    /// last `recent_exact_rate_and_qid` update on this slot (0 = none/cleared;
    /// 48-bit microseconds wraps after 8,925 years). Fits all 64 bytes of the
    /// cache line (`8 + 32 + 8 + 8 + 8 = 64` B: zero extra cache lines, zero
    /// false sharing).
    recent_exact_ts_and_mask: AtomicU64,
}

const _: () = assert!(std::mem::size_of::<PaddedBacklogSlot>() == 64);

#[inline]
const fn pack_residual_state(generation: u32, tokens: u32) -> u64 {
    ((generation as u64) << 32) | (tokens as u64)
}

#[inline]
const fn unpack_residual_state(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, packed as u32)
}

#[inline]
const fn clamp_residual_u32(bytes: u64) -> u32 {
    if bytes > u32::MAX as u64 {
        u32::MAX
    } else {
        bytes as u32
    }
}

#[repr(align(64))]
struct PaddedResidualBudget {
    /// #19144 + #7206 A1-b5-F4: single packed 64-bit word encoding
    /// `(generation: u32, tokens: u32)` (upper 32 bits = reset generation,
    /// lower 32 bits = available residual tokens, burst clamped to `u32::MAX`
    /// = 4 GiB). Packing both into one atomic word makes reset, refill,
    /// reserve, and refund strictly linearizable: no CAS can ever pair
    /// pre-reset tokens with a post-reset generation, transiently publish
    /// stale tokens across a reset, or clobber a newer epoch's tokens.
    state: AtomicU64,
    last_refill_ns: AtomicU64,
}

const _: () = assert!(std::mem::size_of::<PaddedResidualBudget>() == 64);

/// #19144: an atomic reservation taken from `SharedCoSExactBacklog`'s
/// interface-wide residual token bucket before batch build / transmit, to be
/// settled after transmit by refunding `reserved_bytes - sent_bytes`.
///
/// Carried by value on `CoSBatch` (12 bytes, `Copy`, zero heap allocation,
/// zero `Arc::clone` on the hot path — #4972).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct ResidualSurplusReservation {
    pub(in crate::afxdp) reserved_bytes: u32,
    pub(in crate::afxdp) burst_bytes: u32,
    pub(in crate::afxdp) generation: u32,
}

const _: () = assert!(std::mem::size_of::<ResidualSurplusReservation>() == 12);

/// Interface-global exact-backlog visibility for diagnostics and
/// cross-binding surplus suppression. Each binding owns one slot and publishes:
///   * queued exact bytes, used by diagnostics and `has_peer_backlog`; and
///   * the mask of exact queues that demand their reservation (#18748:
///     backlogged with their own tokens covering the head), used to reserve
///     each exact queue's aggregate guarantee rate once when bounding peer
///     residual surplus.
///
/// The demand mask uses release/acquire ordering so transitions are visible
/// across bindings without putting a locked operation in the forwarding loop.
/// The queued-byte diagnostic remains relaxed.
pub(in crate::afxdp) struct SharedCoSExactBacklog {
    worker_bytes: Box<[PaddedBacklogSlot]>,
    residual_budget: PaddedResidualBudget,
}

impl SharedCoSExactBacklog {
    pub(in crate::afxdp) fn new(max_binding_slot: usize) -> Self {
        Self {
            worker_bytes: (0..=max_binding_slot)
                .map(|_| PaddedBacklogSlot {
                    queued_bytes: AtomicU64::new(0),
                    demand_queue_mask: std::array::from_fn(|_| AtomicU64::new(0)),
                    consumable_rate_bytes: AtomicU64::new(CONSUMABLE_RATE_COLD_START),
                    recent_exact_rate_and_qid: AtomicU64::new(0),
                    recent_exact_ts_and_mask: AtomicU64::new(0),
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            residual_budget: PaddedResidualBudget {
                state: AtomicU64::new(0),
                last_refill_ns: AtomicU64::new(0),
            },
        }
    }

    pub(in crate::afxdp) fn matches_config(&self, max_binding_slot: usize) -> bool {
        self.worker_bytes.len() == max_binding_slot.saturating_add(1)
    }

    #[inline]
    pub(in crate::afxdp) fn publish(&self, binding_slot: u32, bytes: u64) {
        if bytes == 0
            && let Some(slot) = self.worker_bytes.get(binding_slot as usize)
        {
            slot.recent_exact_rate_and_qid.store(0, Ordering::Relaxed);
            slot.recent_exact_ts_and_mask.store(0, Ordering::Release);
            slot.consumable_rate_bytes
                .store(CONSUMABLE_RATE_COLD_START, Ordering::Release);
        }
        self.publish_demand(
            binding_slot,
            bytes,
            if bytes > 0 {
                ExactDemandQueueMask::ALL
            } else {
                ExactDemandQueueMask::EMPTY
            },
        );
    }

    #[inline]
    pub(in crate::afxdp) fn publish_demand(
        &self,
        binding_slot: u32,
        queued_bytes: u64,
        demand_queue_mask: ExactDemandQueueMask,
    ) {
        if let Some(slot) = self.worker_bytes.get(binding_slot as usize) {
            if slot.queued_bytes.load(Ordering::Relaxed) != queued_bytes {
                slot.queued_bytes.store(queued_bytes, Ordering::Relaxed);
            }
            // #19023: single-writer check on this slot's own L1 line.
            let mut old_empty = true;
            for word in &slot.demand_queue_mask {
                if word.load(Ordering::Relaxed) != 0 {
                    old_empty = false;
                    break;
                }
            }
            let new_empty = demand_queue_mask.is_empty();
            // Skip redundant Release stores when demand stays empty (zero
            // unnecessary cache-line dirtying / ARM64 stlr barriers on idle).
            if old_empty && new_empty {
                return;
            }
            // Reset `consumable_rate_bytes` to cold-start BEFORE storing the
            // new mask (Release) ONLY on empty <-> non-empty transitions.
            // When the slot is already demanding and gains a second exact
            // queue bit, keep the running 1 ms window intact so a ClassCap-
            // cycling or pulsing second exact queue cannot permanently pin the
            // worker in cold start; immediate upward EWMA attack handles
            // genuine capacity increases on the next window roll.
            if new_empty || old_empty {
                slot.consumable_rate_bytes
                    .store(CONSUMABLE_RATE_COLD_START, Ordering::Release);
            }
            // #9365: the words are stored one at a time, so a reader racing
            // this publish can combine words from two publishes. Each word is
            // one a worker really published, so the result can only add or
            // drop a queue for the one scheduling pass before the next publish.
            for (word, value) in slot.demand_queue_mask.iter().zip(demand_queue_mask.0) {
                word.store(value, Ordering::Release);
            }
        }
    }

    /// The demand mask this binding last published (#18748): single-writer
    /// self-read on this binding's own slot (`Relaxed`), letting a drain
    /// republish only when its demand actually changed.
    #[inline]
    pub(in crate::afxdp) fn published_demand_queue_mask(
        &self,
        binding_slot: u32,
    ) -> ExactDemandQueueMask {
        self.worker_bytes
            .get(binding_slot as usize)
            .map(|slot| {
                ExactDemandQueueMask::from_words(std::array::from_fn(|word| {
                    slot.demand_queue_mask[word].load(Ordering::Relaxed)
                }))
            })
            .unwrap_or(ExactDemandQueueMask::EMPTY)
    }

    /// #19025 review (Codex F3): zero a binding's slot on behalf of a worker
    /// that can no longer do it (a panic-dead worker never runs its CoS
    /// teardown). Returns whether the slot held anything.
    pub(in crate::afxdp) fn clear_slot(&self, binding_slot: u32) -> bool {
        let Some(slot) = self.worker_bytes.get(binding_slot as usize) else {
            return false;
        };
        let held = slot.queued_bytes.load(Ordering::Relaxed) != 0
            || slot
                .demand_queue_mask
                .iter()
                .any(|word| word.load(Ordering::Acquire) != 0)
            || slot.consumable_rate_bytes.load(Ordering::Acquire) != CONSUMABLE_RATE_COLD_START
            || slot.recent_exact_rate_and_qid.load(Ordering::Relaxed) != 0
            || slot.recent_exact_ts_and_mask.load(Ordering::Acquire) != 0;
        self.publish(binding_slot, 0);
        held
    }

    #[inline]
    pub(in crate::afxdp) fn has_peer_backlog(&self, binding_slot: u32) -> bool {
        self.worker_bytes
            .iter()
            .enumerate()
            .filter(|(idx, _)| *idx != binding_slot as usize)
            .any(|(_, slot)| slot.queued_bytes.load(Ordering::Relaxed) > 0)
    }

    /// #19023: publish this binding's measured consumable exact drain rate
    /// (headroom included, or `CONSUMABLE_RATE_WARMING` while the first window
    /// is still open). Single-writer Release store on the slot's existing
    /// 64-byte cache line.
    #[inline]
    pub(in crate::afxdp) fn publish_consumable_rate(&self, binding_slot: u32, rate_bytes: u64) {
        if let Some(slot) = self.worker_bytes.get(binding_slot as usize) {
            slot.consumable_rate_bytes
                .store(rate_bytes, Ordering::Release);
        }
    }

    /// #19023: read this binding's own last-published consumable rate sentinel
    /// or measured rate (single-writer local L1 read).
    #[inline]
    pub(in crate::afxdp) fn published_consumable_rate_bytes(&self, binding_slot: u32) -> u64 {
        self.worker_bytes
            .get(binding_slot as usize)
            .map(|slot| slot.consumable_rate_bytes.load(Ordering::Relaxed))
            .unwrap_or(CONSUMABLE_RATE_COLD_START)
    }

    /// #19023: publish this binding's class-tagged continuous exact drain rate
    /// (with headroom) and update timestamp, used when a sibling worker demands
    /// reservation for the same exact class while this binding drains below
    /// its worker cap without building queue backlog.
    #[inline]
    pub(in crate::afxdp) fn publish_recent_exact_activity(
        &self,
        binding_slot: u32,
        activity: RecentExactActivity,
        now_ns: u64,
    ) {
        if let Some(slot) = self.worker_bytes.get(binding_slot as usize) {
            let queue_tag = match activity.single_queue_idx {
                Some(qid) if qid < ExactDemandQueueMask::BITS => qid as u16,
                _ => RECENT_QUEUE_MULTI,
            };
            slot.recent_exact_rate_and_qid.store(
                pack_recent_rate_and_qid(activity.rate_bytes, queue_tag),
                Ordering::Relaxed,
            );
            slot.recent_exact_ts_and_mask.store(
                pack_recent_ts_and_mask(now_ns, activity.multi_mask_lo16),
                Ordering::Release,
            );
        }
    }

    /// #19023: read this binding's own recent exact drain activity if fresh at
    /// `now_ns` (single-writer local L1 read).
    #[inline]
    pub(in crate::afxdp) fn published_recent_exact_activity(
        &self,
        binding_slot: u32,
        now_ns: u64,
    ) -> Option<RecentExactActivity> {
        let slot = self.worker_bytes.get(binding_slot as usize)?;
        let ts_and_mask = slot.recent_exact_ts_and_mask.load(Ordering::Relaxed);
        let rate_and_qid = slot.recent_exact_rate_and_qid.load(Ordering::Relaxed);
        decode_recent_exact_activity(ts_and_mask, rate_and_qid, now_ns)
    }

    /// #19023: visit every peer slot, invoking `on_demanding(mask, consumable_rate)`
    /// for slots with a non-empty exact demand mask and `on_recent_active(activity)`
    /// for non-demanding slots with fresh class-tagged recent exact activity at
    /// `now_ns`.
    ///
    /// Every field read resides on the same 64-byte `PaddedBacklogSlot` cache
    /// line already loaded for `demand_queue_mask` (zero extra cache misses).
    #[inline]
    pub(in crate::afxdp) fn for_each_peer_exact_demand<FD, FR>(
        &self,
        binding_slot: u32,
        now_ns: u64,
        mut on_demanding: FD,
        mut on_recent_active: FR,
    ) where
        FD: FnMut(ExactDemandQueueMask, u64),
        FR: FnMut(RecentExactActivity),
    {
        for (idx, slot) in self.worker_bytes.iter().enumerate() {
            if idx == binding_slot as usize {
                continue;
            }
            let mask = ExactDemandQueueMask::from_words(std::array::from_fn(|word| {
                slot.demand_queue_mask[word].load(Ordering::Acquire)
            }));
            if !mask.is_empty() {
                let rate = slot.consumable_rate_bytes.load(Ordering::Acquire);
                on_demanding(mask, rate);
            } else {
                let ts_and_mask = slot.recent_exact_ts_and_mask.load(Ordering::Acquire);
                if ts_and_mask != 0 {
                    let rate_and_qid = slot.recent_exact_rate_and_qid.load(Ordering::Relaxed);
                    if let Some(activity) =
                        decode_recent_exact_activity(ts_and_mask, rate_and_qid, now_ns)
                    {
                        on_recent_active(activity);
                    }
                }
            }
        }
    }

    /// #19091: single-pass read-only scan of all peer slots returning
    /// `(peer_demand_mask, peer_recent_mask)` at `now_ns`. Reads only fields
    /// already on each peer's 64-byte `PaddedBacklogSlot` cache line (zero
    /// struct change, zero extra cache misses).
    #[inline]
    pub(in crate::afxdp) fn peer_exact_demand_and_recent_masks(
        &self,
        binding_slot: u32,
        now_ns: u64,
    ) -> (ExactDemandQueueMask, ExactDemandQueueMask) {
        let mut demand = ExactDemandQueueMask::EMPTY;
        let mut recent = ExactDemandQueueMask::EMPTY;
        for (idx, slot) in self.worker_bytes.iter().enumerate() {
            if idx == binding_slot as usize {
                continue;
            }
            let slot_demand = ExactDemandQueueMask::from_words(std::array::from_fn(|word| {
                slot.demand_queue_mask[word].load(Ordering::Acquire)
            }));
            demand = demand | slot_demand;
            let ts_and_mask = slot.recent_exact_ts_and_mask.load(Ordering::Acquire);
            if ts_and_mask != 0 {
                let rate_and_qid = slot.recent_exact_rate_and_qid.load(Ordering::Relaxed);
                if let Some(activity) =
                    decode_recent_exact_activity(ts_and_mask, rate_and_qid, now_ns)
                {
                    if let Some(qid) = activity.single_queue_idx {
                        recent = recent.with_queue(qid);
                    } else if activity.multi_mask_lo16 != 0 && activity.multi_mask_lo16 != u16::MAX {
                        recent = recent | ExactDemandQueueMask::from_low16(activity.multi_mask_lo16);
                    }
                }
            }
        }
        (demand, recent)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn peer_exact_demand_queue_mask(
        &self,
        binding_slot: u32,
    ) -> ExactDemandQueueMask {
        self.worker_bytes
            .iter()
            .enumerate()
            .filter(|(idx, _)| *idx != binding_slot as usize)
            .fold(ExactDemandQueueMask::EMPTY, |acc, (_, slot)| {
                acc | ExactDemandQueueMask::from_words(std::array::from_fn(|word| {
                    slot.demand_queue_mask[word].load(Ordering::Acquire)
                }))
            })
    }

    /// Zero the residual-surplus budget and restart its refill epoch at
    /// `now_ns` (never rewinding `last_refill_ns` backward if another worker
    /// has already advanced the clock).
    ///
    /// #19144 + #7206 A1-b5-F4: advances `last_refill_ns` via
    /// `fetch_max(now_ns, AcqRel)` BEFORE atomically transitioning the packed
    /// `state` word `(gen, _) -> (gen + 1, 0)` via `AcqRel` CAS. Because
    /// `refill_residual_surplus_budget` also only advances `last_refill_ns`
    /// forward, `last_refill_ns` is globally monotonically non-decreasing and
    /// any reader observing `gen + 1` via `state.load(Acquire)` is guaranteed
    /// by Release-Acquire happens-before to observe `last_refill_ns >= now_ns`,
    /// while any in-flight refill or refund carrying an older `gen` fails its
    /// single-word `state` CAS and exits without writing.
    pub(in crate::afxdp) fn reset_residual_surplus_budget(&self, now_ns: u64) {
        self.residual_budget
            .last_refill_ns
            .fetch_max(now_ns, Ordering::AcqRel);
        loop {
            let packed = self.residual_budget.state.load(Ordering::Acquire);
            let (generation, _) = unpack_residual_state(packed);
            let next = pack_residual_state(generation.wrapping_add(1), 0);
            if self
                .residual_budget
                .state
                .compare_exchange_weak(packed, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }

    /// #19144: refill the shared residual token bucket and atomically reserve
    /// between `min_bytes` and `max_bytes` (inclusive) BEFORE building or
    /// transmitting a non-exact surplus batch.
    ///
    /// Lock-free single-word CAS, zero mutexes, zero allocations:
    /// - If `residual_rate_bytes == 0 || residual_burst_bytes == 0`, resets
    ///   the bucket and returns an empty reservation.
    /// - If `max_bytes == 0 || min_bytes > max_bytes`, returns empty without
    ///   touching the refill path or state word.
    /// - Refills first (opening the refill epoch if `last_refill_ns == 0`).
    /// - If available tokens (clamped to `burst`) are strictly less than
    ///   `min_bytes`, leaves `state` untouched and returns empty so a
    ///   large-frame worker never transiently withholds small tokens from a
    ///   concurrent small-frame worker or bounces the cache line on a miss.
    /// - Otherwise atomically takes `take = available.min(max_bytes)` out of
    ///   the packed `(generation, tokens)` word (clamping any burst-shrink
    ///   excess) and returns a `ResidualSurplusReservation` carrying the exact
    ///   paired `generation`.
    pub(in crate::afxdp) fn reserve_residual_surplus_budget(
        &self,
        now_ns: u64,
        residual_rate_bytes: u64,
        residual_burst_bytes: u64,
        min_bytes: u64,
        max_bytes: u64,
    ) -> ResidualSurplusReservation {
        if residual_rate_bytes == 0 || residual_burst_bytes == 0 {
            self.reset_residual_surplus_budget(now_ns);
            return ResidualSurplusReservation::default();
        }
        if max_bytes == 0 || min_bytes > max_bytes {
            return ResidualSurplusReservation::default();
        }
        let burst = clamp_residual_u32(residual_burst_bytes);
        self.refill_residual_surplus_budget(now_ns, residual_rate_bytes, u64::from(burst));
        let max_u32 = clamp_residual_u32(max_bytes);
        loop {
            let packed = self.residual_budget.state.load(Ordering::Acquire);
            let (generation, tokens) = unpack_residual_state(packed);
            let available = tokens.min(burst);
            if available == 0 || u64::from(available) < min_bytes {
                return ResidualSurplusReservation::default();
            }
            let take = available.min(max_u32);
            let new_tokens = available - take;
            let next = pack_residual_state(generation, new_tokens);
            if self
                .residual_budget
                .state
                .compare_exchange_weak(packed, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return ResidualSurplusReservation {
                    reserved_bytes: take,
                    burst_bytes: burst,
                    generation,
                };
            }
        }
    }

    /// #19144: return unused bytes from a prior `reserve_residual_surplus_budget`
    /// back into the shared residual token bucket, clamped to
    /// `residual_burst_bytes`.
    ///
    /// Single-word CAS on packed `(generation, tokens)`: if a reset has since
    /// advanced `generation`, exits immediately without writing — zero
    /// transient stale publication and zero clobbering of newer-epoch tokens.
    pub(in crate::afxdp) fn refund_residual_surplus_budget(
        &self,
        bytes: u64,
        generation: u32,
        residual_burst_bytes: u64,
    ) {
        self.commit_refill_tokens(generation, bytes, residual_burst_bytes);
    }

    /// Test-only read-only refill + peek helper (production code uses
    /// `reserve_residual_surplus_budget` + `refund_residual_surplus_budget`,
    /// #19144).
    #[cfg(test)]
    pub(in crate::afxdp) fn residual_surplus_budget(
        &self,
        now_ns: u64,
        residual_rate_bytes: u64,
        residual_burst_bytes: u64,
    ) -> u64 {
        if residual_rate_bytes == 0 || residual_burst_bytes == 0 {
            self.reset_residual_surplus_budget(now_ns);
            return 0;
        }
        let burst = clamp_residual_u32(residual_burst_bytes);
        self.refill_residual_surplus_budget(now_ns, residual_rate_bytes, u64::from(burst));
        let (_, tokens) =
            unpack_residual_state(self.residual_budget.state.load(Ordering::Acquire));
        u64::from(tokens.min(burst))
    }

    fn refill_residual_surplus_budget(
        &self,
        now_ns: u64,
        residual_rate_bytes: u64,
        residual_burst_bytes: u64,
    ) {
        let burst = u64::from(clamp_residual_u32(residual_burst_bytes));
        if burst == 0 {
            return;
        }
        loop {
            // #19144 + #7206 A1-b5-F4: sample the packed generation BEFORE
            // reading `last_refill_ns`. Paired with `reset`'s
            // `last_refill_ns.store(Release)` -> `state` CAS `(gen + 1, 0)`,
            // any refill observing `gen + 1` is guaranteed to read the
            // post-reset `last_refill_ns`, never a pre-reset timestamp.
            let (generation, _) =
                unpack_residual_state(self.residual_budget.state.load(Ordering::Acquire));
            let last_refill_ns = self.residual_budget.last_refill_ns.load(Ordering::Acquire);
            if last_refill_ns == 0 {
                if self
                    .residual_budget
                    .last_refill_ns
                    .compare_exchange(0, now_ns, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            if now_ns <= last_refill_ns {
                return;
            }
            let elapsed_ns = now_ns - last_refill_ns;
            let added = ((elapsed_ns as u128).saturating_mul(residual_rate_bytes as u128)
                / 1_000_000_000u128)
                .min(burst as u128) as u64;
            if added == 0 {
                return;
            }
            if self
                .residual_budget
                .last_refill_ns
                .compare_exchange(last_refill_ns, now_ns, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            self.commit_refill_tokens(generation, added, burst);
            return;
        }
    }

    /// Add `added` tokens on behalf of a refill or refund belonging to
    /// `generation`, declining without writing if a reset has intervened
    /// (#7206 A1-b5-F4, #19144).
    ///
    /// Single-word CAS on packed `(generation, tokens)`:
    /// - If `cur_gen != generation`, returns immediately without touching
    ///   `state` (never transiently publishes stale tokens and never clobbers
    ///   newer-epoch tokens).
    /// - If `new_tokens == tokens` (already at the burst ceiling), returns
    ///   without issuing a no-op `lock cmpxchg`.
    fn commit_refill_tokens(&self, generation: u32, added: u64, residual_burst_bytes: u64) {
        let burst = clamp_residual_u32(residual_burst_bytes);
        let added = clamp_residual_u32(added);
        if added == 0 || burst == 0 {
            return;
        }
        loop {
            let packed = self.residual_budget.state.load(Ordering::Acquire);
            let (cur_gen, tokens) = unpack_residual_state(packed);
            if cur_gen != generation {
                return;
            }
            let new_tokens = tokens.saturating_add(added).min(burst);
            if new_tokens == tokens {
                return;
            }
            let next = pack_residual_state(cur_gen, new_tokens);
            if self
                .residual_budget
                .state
                .compare_exchange_weak(packed, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn residual_generation_for_test(&self) -> u64 {
        u64::from(unpack_residual_state(self.residual_budget.state.load(Ordering::Acquire)).0)
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn residual_tokens_for_test(&self) -> u64 {
        u64::from(unpack_residual_state(self.residual_budget.state.load(Ordering::Acquire)).1)
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn commit_refill_tokens_for_test(
        &self,
        generation: u64,
        added: u64,
        residual_burst_bytes: u64,
    ) {
        self.commit_refill_tokens(generation as u32, added, residual_burst_bytes);
    }
}
