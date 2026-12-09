use std::cell::{Cell, RefCell};

/// Inline slot capacity for `CosFillFrameLedger`. Covers up to 16 NIC bindings
/// sharing a single `WorkerUmem` on one worker with zero heap allocations and
/// zero `RefCell` borrows on the hot path.
const COS_FILL_LEDGER_INLINE_SLOTS: usize = 16;

struct CosFillSlotEntry {
    slot: Cell<u32>,
    rx_fill_frames: Cell<u32>,
    pinned_frames: Cell<u32>,
}

impl CosFillSlotEntry {
    const fn empty() -> Self {
        Self {
            slot: Cell::new(0),
            rx_fill_frames: Cell::new(0),
            pinned_frames: Cell::new(0),
        }
    }

    fn with_raw_values(slot: u32, rx_fill_frames: u32, pinned_frames: u32) -> Self {
        Self {
            slot: Cell::new(slot),
            rx_fill_frames: Cell::new(rx_fill_frames),
            pinned_frames: Cell::new(pinned_frames),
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
    inline: [CosFillSlotEntry; COS_FILL_LEDGER_INLINE_SLOTS],
    overflow: RefCell<Vec<CosFillSlotEntry>>,
}

impl CosFillFrameLedger {
    pub(in crate::afxdp) fn new() -> Self {
        Self {
            len: Cell::new(0),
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
            self.len.set((n + 1) as u8);
            return;
        }
        self.register_slot_overflow(slot, cap);
    }

    /// Hot-path lookup for CoS admission: returns `(rx_fill_frames,
    /// pinned_frames)` for `slot`. If `slot` was not pre-registered (or was
    /// lazily inserted by `inc_pinned` with the `0` unset-capacity sentinel),
    /// populates `fallback_rx_fill_frames.max(1)`.
    #[inline]
    pub(in crate::afxdp) fn ensure_slot_state(
        &self,
        slot: u32,
        fallback_rx_fill_frames: u32,
    ) -> (u32, u32) {
        let n = usize::from(self.len.get());
        for entry in &self.inline[..n] {
            if entry.slot.get() == slot {
                let mut cap = entry.rx_fill_frames.get();
                if cap == 0 {
                    cap = fallback_rx_fill_frames.max(1);
                    entry.rx_fill_frames.set(cap);
                }
                return (cap, entry.pinned_frames.get());
            }
        }
        self.ensure_slot_state_cold(slot, fallback_rx_fill_frames.max(1))
    }

    /// Record one `FillOnSlot(slot)` frame entering a CoS queue.
    #[inline]
    pub(in crate::afxdp) fn inc_pinned(&self, slot: u32) {
        let n = usize::from(self.len.get());
        for entry in &self.inline[..n] {
            if entry.slot.get() == slot {
                entry
                    .pinned_frames
                    .set(entry.pinned_frames.get().saturating_add(1));
                return;
            }
        }
        self.inc_pinned_cold(slot);
    }

    /// Record one `FillOnSlot(slot)` frame leaving a CoS queue (dequeue,
    /// settle, drop, demote, reset, or runtime drop).
    #[inline]
    pub(in crate::afxdp) fn dec_pinned(&self, slot: u32) {
        let n = usize::from(self.len.get());
        for entry in &self.inline[..n] {
            if entry.slot.get() == slot {
                let prev = entry.pinned_frames.get();
                debug_assert!(
                    prev > 0,
                    "CosFillFrameLedger::dec_pinned underflow for slot {slot}"
                );
                entry.pinned_frames.set(prev.saturating_sub(1));
                return;
            }
        }
        self.dec_pinned_cold(slot);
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
        overflow.push(CosFillSlotEntry::with_raw_values(slot, cap, 0));
    }

    #[cold]
    #[inline(never)]
    fn ensure_slot_state_cold(&self, slot: u32, fallback_cap: u32) -> (u32, u32) {
        let n = usize::from(self.len.get());
        if n < COS_FILL_LEDGER_INLINE_SLOTS {
            let entry = &self.inline[n];
            entry.slot.set(slot);
            entry.rx_fill_frames.set(fallback_cap);
            entry.pinned_frames.set(0);
            self.len.set((n + 1) as u8);
            return (fallback_cap, 0);
        }
        let mut overflow = self.overflow.borrow_mut();
        if let Some(entry) = overflow.iter().find(|entry| entry.slot.get() == slot) {
            let mut cap = entry.rx_fill_frames.get();
            if cap == 0 {
                cap = fallback_cap;
                entry.rx_fill_frames.set(cap);
            }
            return (cap, entry.pinned_frames.get());
        }
        overflow.push(CosFillSlotEntry::with_raw_values(slot, fallback_cap, 0));
        (fallback_cap, 0)
    }

    #[cold]
    #[inline(never)]
    fn inc_pinned_cold(&self, slot: u32) {
        // Store `0` as the "unset capacity" sentinel so a subsequent
        // `ensure_slot_state` fills in the real fallback `rx_fill_frames`
        // rather than pinning capacity at `1`.
        let n = usize::from(self.len.get());
        if n < COS_FILL_LEDGER_INLINE_SLOTS {
            let entry = &self.inline[n];
            entry.slot.set(slot);
            entry.rx_fill_frames.set(0);
            entry.pinned_frames.set(1);
            self.len.set((n + 1) as u8);
            return;
        }
        let mut overflow = self.overflow.borrow_mut();
        if let Some(entry) = overflow.iter().find(|entry| entry.slot.get() == slot) {
            entry
                .pinned_frames
                .set(entry.pinned_frames.get().saturating_add(1));
            return;
        }
        overflow.push(CosFillSlotEntry::with_raw_values(slot, 0, 1));
    }

    #[cold]
    #[inline(never)]
    fn dec_pinned_cold(&self, slot: u32) {
        let overflow = self.overflow.borrow();
        if let Some(entry) = overflow.iter().find(|entry| entry.slot.get() == slot) {
            let prev = entry.pinned_frames.get();
            debug_assert!(
                prev > 0,
                "CosFillFrameLedger::dec_pinned underflow for overflow slot {slot}"
            );
            entry.pinned_frames.set(prev.saturating_sub(1));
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
