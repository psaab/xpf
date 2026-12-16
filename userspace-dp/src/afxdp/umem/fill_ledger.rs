use std::cell::{Cell, RefCell};

/// Inline slot capacity for `CosFillFrameLedger`. Covers up to 16 NIC bindings
/// sharing a single `WorkerUmem` on one worker with zero heap allocations and
/// zero `RefCell` borrows on the hot path.
const COS_FILL_LEDGER_INLINE_SLOTS: usize = 16;

struct CosFillSlotEntry {
    slot: Cell<u32>,
    rx_fill_frames: Cell<u32>,
    pinned_frames: Cell<u32>,
    /// #20095: subset of `pinned_frames` held by best-effort (non-strict-high,
    /// non-guaranteed, non-exact) queues, isolating guaranteed/exact admission
    /// and ECN accounting from best-effort backlog.
    best_effort_pinned_frames: Cell<u32>,
}

impl CosFillSlotEntry {
    const fn empty() -> Self {
        Self {
            slot: Cell::new(0),
            rx_fill_frames: Cell::new(0),
            pinned_frames: Cell::new(0),
            best_effort_pinned_frames: Cell::new(0),
        }
    }

    fn with_raw_values(
        slot: u32,
        rx_fill_frames: u32,
        pinned_frames: u32,
        best_effort_pinned_frames: u32,
    ) -> Self {
        Self {
            slot: Cell::new(slot),
            rx_fill_frames: Cell::new(rx_fill_frames),
            pinned_frames: Cell::new(pinned_frames),
            best_effort_pinned_frames: Cell::new(best_effort_pinned_frames),
        }
    }
}

/// #19311: worker-local (single-threaded, lock-free, atomic-free) ledger
/// tracking how many RX fill frames (`PreparedTxRecycle::FillOnSlot*`) owned
/// by each ingress binding slot are currently pinned inside CoS queues across
/// all bindings sharing this `WorkerUmem`.
///
/// Why this lives on `WorkerUmem` (as a separate `Rc<CosFillFrameLedger>` so
/// CoS queues never extend the lifetime of the mmap'd `Umem`/`MmapArea` per
/// #5192): in-place zero-copy forwarding (`PreparedTxRecycle::fill_on_slot`)
/// is legal only between bindings that share a `WorkerUmem` on the SAME worker
/// thread (`shares_allocation_with`), so one `CosFillFrameLedger` automatically
/// spans every egress CoS queue that can ever pin frames of a given ingress
/// binding — both same-binding hairpin and cross-NIC shared UMEM — with zero
/// atomics, zero locks, and zero per-packet heap allocations.
pub(in crate::afxdp) struct CosFillFrameLedger {
    len: Cell<u8>,
    /// 1-entry MRU index hint into `inline` so consecutive `ensure_slot_state`
    /// -> `inc_pinned` -> `dec_pinned` for the same ingress slot hit in O(1)
    /// without a second linear scan.
    last_idx: Cell<u8>,
    inline: [CosFillSlotEntry; COS_FILL_LEDGER_INLINE_SLOTS],
    overflow: RefCell<Vec<CosFillSlotEntry>>,
}

impl CosFillFrameLedger {
    pub(in crate::afxdp) fn new() -> Self {
        Self {
            len: Cell::new(0),
            last_idx: Cell::new(0),
            inline: std::array::from_fn(|_| CosFillSlotEntry::empty()),
            overflow: RefCell::new(Vec::new()),
        }
    }

    /// Register (or update) an ingress binding's `rx_fill_frames` capacity at
    /// bind time. Preserves any already-tracked `pinned_frames` count.
    pub(in crate::afxdp) fn register_slot(&self, slot: u32, rx_fill_frames: u32) {
        let cap = rx_fill_frames.max(1);
        let n = usize::from(self.len.get());
        for entry in &self.inline[..n] {
            if entry.slot.get() == slot {
                entry.rx_fill_frames.set(cap);
                return;
            }
        }
        if n < COS_FILL_LEDGER_INLINE_SLOTS {
            let entry = &self.inline[n];
            entry.slot.set(slot);
            entry.rx_fill_frames.set(cap);
            entry.pinned_frames.set(0);
            entry.best_effort_pinned_frames.set(0);
            self.len.set((n + 1) as u8);
            return;
        }
        self.register_slot_overflow(slot, cap);
    }

    /// Hot-path lookup for CoS admission: returns `(rx_fill_frames,
    /// pinned_frames)` for `slot`. If `slot` was not pre-registered (or was
    /// lazily inserted by `inc_pinned` with the `0` unset-capacity sentinel),
    /// populates `fallback_rx_fill_frames.max(1)`.
    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn ensure_slot_state(
        &self,
        slot: u32,
        fallback_rx_fill_frames: u32,
    ) -> (u32, u32) {
        let (cap, pinned, _, _) =
            self.ensure_slot_state_full(slot, fallback_rx_fill_frames);
        (cap, pinned)
    }

    /// #20095: Hot-path lookup returning `(rx_fill_frames, total_pinned,
    /// best_effort_pinned)` for `slot` with zero extra scans.
    #[inline]
    pub(in crate::afxdp) fn ensure_slot_state_with_be(
        &self,
        slot: u32,
        fallback_rx_fill_frames: u32,
    ) -> (u32, u32, u32) {
        let (cap, pinned, be_pinned, _) =
            self.ensure_slot_state_full(slot, fallback_rx_fill_frames);
        (cap, pinned, be_pinned)
    }

    /// Fused lookup returning `(rx_fill_frames, pinned_frames, inline_handle)`
    /// and priming `last_idx` so the immediately following `inc_pinned(slot)`
    /// (or `inc_pinned_with_handle`) avoids a duplicate linear scan.
    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn ensure_slot_state_with_handle(
        &self,
        slot: u32,
        fallback_rx_fill_frames: u32,
    ) -> (u32, u32, Option<u8>) {
        let (cap, pinned, _, handle) =
            self.ensure_slot_state_full(slot, fallback_rx_fill_frames);
        (cap, pinned, handle)
    }

    #[inline]
    fn ensure_slot_state_full(
        &self,
        slot: u32,
        fallback_rx_fill_frames: u32,
    ) -> (u32, u32, u32, Option<u8>) {
        let n = usize::from(self.len.get());
        let hint = usize::from(self.last_idx.get());
        if hint < n {
            let entry = &self.inline[hint];
            if entry.slot.get() == slot {
                let mut cap = entry.rx_fill_frames.get();
                if cap == 0 {
                    cap = fallback_rx_fill_frames.max(1);
                    entry.rx_fill_frames.set(cap);
                }
                return (
                    cap,
                    entry.pinned_frames.get(),
                    entry.best_effort_pinned_frames.get(),
                    Some(hint as u8),
                );
            }
        }
        for (idx, entry) in self.inline[..n].iter().enumerate() {
            if entry.slot.get() == slot {
                self.last_idx.set(idx as u8);
                let mut cap = entry.rx_fill_frames.get();
                if cap == 0 {
                    cap = fallback_rx_fill_frames.max(1);
                    entry.rx_fill_frames.set(cap);
                }
                return (
                    cap,
                    entry.pinned_frames.get(),
                    entry.best_effort_pinned_frames.get(),
                    Some(idx as u8),
                );
            }
        }
        self.ensure_slot_state_cold(slot, fallback_rx_fill_frames.max(1))
    }

    /// Record one `FillOnSlot(slot)` frame entering a CoS queue using an
    /// optional inline handle returned by `ensure_slot_state_with_handle`.
    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn inc_pinned_with_handle(&self, slot: u32, handle: Option<u8>) {
        if let Some(idx) = handle {
            let idx_usize = usize::from(idx);
            if idx_usize < usize::from(self.len.get()) {
                let entry = &self.inline[idx_usize];
                if entry.slot.get() == slot {
                    entry
                        .pinned_frames
                        .set(entry.pinned_frames.get().saturating_add(1));
                    return;
                }
            }
        }
        self.inc_pinned(slot);
    }

    /// Record one `FillOnSlot(slot)` frame entering a CoS queue.
    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn inc_pinned(&self, slot: u32) {
        self.inc_pinned_classified(slot, false);
    }

    /// #20095: Record one `FillOnSlot(slot)` frame entering a CoS queue,
    /// tracking best-effort occupancy separately from guaranteed/exact classes.
    #[inline]
    pub(in crate::afxdp) fn inc_pinned_classified(&self, slot: u32, is_best_effort: bool) {
        let n = usize::from(self.len.get());
        let hint = usize::from(self.last_idx.get());
        if hint < n {
            let entry = &self.inline[hint];
            if entry.slot.get() == slot {
                entry
                    .pinned_frames
                    .set(entry.pinned_frames.get().saturating_add(1));
                if is_best_effort {
                    entry
                        .best_effort_pinned_frames
                        .set(entry.best_effort_pinned_frames.get().saturating_add(1));
                }
                return;
            }
        }
        for (idx, entry) in self.inline[..n].iter().enumerate() {
            if entry.slot.get() == slot {
                self.last_idx.set(idx as u8);
                entry
                    .pinned_frames
                    .set(entry.pinned_frames.get().saturating_add(1));
                if is_best_effort {
                    entry
                        .best_effort_pinned_frames
                        .set(entry.best_effort_pinned_frames.get().saturating_add(1));
                }
                return;
            }
        }
        self.inc_pinned_cold(slot, is_best_effort);
    }

    /// Record one `FillOnSlot(slot)` frame leaving a CoS queue (dequeue,
    /// settle, drop, demote, reset, or runtime drop).
    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn dec_pinned(&self, slot: u32) {
        self.dec_pinned_classified(slot, false);
    }

    /// #20095: Record one `FillOnSlot(slot)` frame leaving a CoS queue.
    #[inline]
    pub(in crate::afxdp) fn dec_pinned_classified(&self, slot: u32, is_best_effort: bool) {
        let n = usize::from(self.len.get());
        let hint = usize::from(self.last_idx.get());
        if hint < n {
            let entry = &self.inline[hint];
            if entry.slot.get() == slot {
                let prev = entry.pinned_frames.get();
                debug_assert!(
                    prev > 0,
                    "CosFillFrameLedger::dec_pinned underflow for slot {slot}"
                );
                entry.pinned_frames.set(prev.saturating_sub(1));
                if is_best_effort {
                    let prev_be = entry.best_effort_pinned_frames.get();
                    debug_assert!(
                        prev_be > 0,
                        "CosFillFrameLedger::dec_pinned best-effort underflow for slot {slot}"
                    );
                    entry
                        .best_effort_pinned_frames
                        .set(prev_be.saturating_sub(1));
                }
                return;
            }
        }
        for (idx, entry) in self.inline[..n].iter().enumerate() {
            if entry.slot.get() == slot {
                self.last_idx.set(idx as u8);
                let prev = entry.pinned_frames.get();
                debug_assert!(
                    prev > 0,
                    "CosFillFrameLedger::dec_pinned underflow for slot {slot}"
                );
                entry.pinned_frames.set(prev.saturating_sub(1));
                if is_best_effort {
                    let prev_be = entry.best_effort_pinned_frames.get();
                    debug_assert!(
                        prev_be > 0,
                        "CosFillFrameLedger::dec_pinned best-effort underflow for slot {slot}"
                    );
                    entry
                        .best_effort_pinned_frames
                        .set(prev_be.saturating_sub(1));
                }
                return;
            }
        }
        self.dec_pinned_cold(slot, is_best_effort);
    }

    /// Current CoS-pinned RX fill frame count for `slot`.
    #[inline]
    pub(in crate::afxdp) fn pinned_frames(&self, slot: u32) -> u32 {
        let n = usize::from(self.len.get());
        for entry in &self.inline[..n] {
            if entry.slot.get() == slot {
                return entry.pinned_frames.get();
            }
        }
        if n == COS_FILL_LEDGER_INLINE_SLOTS {
            return self.pinned_frames_overflow(slot);
        }
        0
    }

    #[cfg(test)]
    pub(in crate::afxdp) fn rx_fill_frames(&self, slot: u32) -> Option<u32> {
        let n = usize::from(self.len.get());
        for entry in &self.inline[..n] {
            if entry.slot.get() == slot {
                return Some(entry.rx_fill_frames.get());
            }
        }
        if n == COS_FILL_LEDGER_INLINE_SLOTS {
            let overflow = self.overflow.borrow();
            return overflow
                .iter()
                .find(|entry| entry.slot.get() == slot)
                .map(|entry| entry.rx_fill_frames.get());
        }
        None
    }

    #[cold]
    #[inline(never)]
    fn register_slot_overflow(&self, slot: u32, cap: u32) {
        let mut overflow = self.overflow.borrow_mut();
        if let Some(entry) = overflow.iter().find(|entry| entry.slot.get() == slot) {
            entry.rx_fill_frames.set(cap);
            return;
        }
        overflow.push(CosFillSlotEntry::with_raw_values(slot, cap, 0, 0));
    }

    #[cold]
    #[inline(never)]
    fn ensure_slot_state_cold(
        &self,
        slot: u32,
        fallback_cap: u32,
    ) -> (u32, u32, u32, Option<u8>) {
        let n = usize::from(self.len.get());
        if n < COS_FILL_LEDGER_INLINE_SLOTS {
            let entry = &self.inline[n];
            entry.slot.set(slot);
            entry.rx_fill_frames.set(fallback_cap);
            entry.pinned_frames.set(0);
            entry.best_effort_pinned_frames.set(0);
            self.len.set((n + 1) as u8);
            self.last_idx.set(n as u8);
            return (fallback_cap, 0, 0, Some(n as u8));
        }
        let mut overflow = self.overflow.borrow_mut();
        if let Some(entry) = overflow.iter().find(|entry| entry.slot.get() == slot) {
            let mut cap = entry.rx_fill_frames.get();
            if cap == 0 {
                cap = fallback_cap;
                entry.rx_fill_frames.set(cap);
            }
            return (
                cap,
                entry.pinned_frames.get(),
                entry.best_effort_pinned_frames.get(),
                None,
            );
        }
        overflow.push(CosFillSlotEntry::with_raw_values(slot, fallback_cap, 0, 0));
        (fallback_cap, 0, 0, None)
    }

    #[cold]
    #[inline(never)]
    fn inc_pinned_cold(&self, slot: u32, is_best_effort: bool) {
        // Store `0` as the "unset capacity" sentinel so a subsequent
        // `ensure_slot_state` fills in the real fallback `rx_fill_frames`
        // rather than pinning capacity at `1`.
        let be_init = u32::from(is_best_effort);
        let n = usize::from(self.len.get());
        if n < COS_FILL_LEDGER_INLINE_SLOTS {
            let entry = &self.inline[n];
            entry.slot.set(slot);
            entry.rx_fill_frames.set(0);
            entry.pinned_frames.set(1);
            entry.best_effort_pinned_frames.set(be_init);
            self.len.set((n + 1) as u8);
            return;
        }
        let mut overflow = self.overflow.borrow_mut();
        if let Some(entry) = overflow.iter().find(|entry| entry.slot.get() == slot) {
            entry
                .pinned_frames
                .set(entry.pinned_frames.get().saturating_add(1));
            if is_best_effort {
                entry
                    .best_effort_pinned_frames
                    .set(entry.best_effort_pinned_frames.get().saturating_add(1));
            }
            return;
        }
        overflow.push(CosFillSlotEntry::with_raw_values(slot, 0, 1, be_init));
    }

    #[cold]
    #[inline(never)]
    fn dec_pinned_cold(&self, slot: u32, is_best_effort: bool) {
        let overflow = self.overflow.borrow();
        if let Some(entry) = overflow.iter().find(|entry| entry.slot.get() == slot) {
            let prev = entry.pinned_frames.get();
            debug_assert!(
                prev > 0,
                "CosFillFrameLedger::dec_pinned underflow for overflow slot {slot}"
            );
            entry.pinned_frames.set(prev.saturating_sub(1));
            if is_best_effort {
                let prev_be = entry.best_effort_pinned_frames.get();
                debug_assert!(
                    prev_be > 0,
                    "CosFillFrameLedger::dec_pinned best-effort underflow for overflow slot {slot}"
                );
                entry
                    .best_effort_pinned_frames
                    .set(prev_be.saturating_sub(1));
            }
            return;
        }
        debug_assert!(
            false,
            "CosFillFrameLedger::dec_pinned called for unregistered slot {slot}"
        );
    }

    #[cold]
    #[inline(never)]
    fn pinned_frames_overflow(&self, slot: u32) -> u32 {
        let overflow = self.overflow.borrow();
        overflow
            .iter()
            .find(|entry| entry.slot.get() == slot)
            .map(|entry| entry.pinned_frames.get())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_ledger_mru_handle_and_overflow_keep_inc_dec_balance_19311() {
        let ledger = CosFillFrameLedger::new();
        for slot in 0..20u32 {
            ledger.register_slot(slot, 1024 + slot);
        }
        // Inline slots (0..16): ensure_slot_state_with_handle returns Some(idx).
        for slot in [0u32, 7, 15, 7, 0] {
            let (cap, pinned, handle) = ledger.ensure_slot_state_with_handle(slot, 512);
            assert_eq!(cap, 1024 + slot);
            assert!(handle.is_some());
            ledger.inc_pinned_with_handle(slot, handle);
            assert_eq!(ledger.pinned_frames(slot), pinned + 1);
            ledger.inc_pinned(slot);
            assert_eq!(ledger.pinned_frames(slot), pinned + 2);
            ledger.dec_pinned(slot);
            ledger.dec_pinned(slot);
            assert_eq!(ledger.pinned_frames(slot), pinned);
        }
        // Overflow slots (16..20): handle is None, fallback preserves exact counts.
        for slot in 16..20u32 {
            let (cap, pinned, handle) = ledger.ensure_slot_state_with_handle(slot, 512);
            assert_eq!(cap, 1024 + slot);
            assert_eq!(pinned, 0);
            assert!(handle.is_none());
            ledger.inc_pinned_with_handle(slot, handle);
            assert_eq!(ledger.pinned_frames(slot), 1);
            ledger.dec_pinned(slot);
            assert_eq!(ledger.pinned_frames(slot), 0);
        }
    }
}
