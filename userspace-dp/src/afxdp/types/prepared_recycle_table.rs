// Direct-indexed compact UMEM frame sidecar table for in-flight prepared TX
// recycles co-located with per-frame submit timestamps (Phase 3 + Phase 4).
//
// Each UMEM frame owns one 16-byte entry `(tx_submit_ns, packed_recycle_u64)`:
// 4 entries per 64-byte cache line, power-of-2 stride, indexed directly by
// `offset >> UMEM_FRAME_SHIFT`. Co-locating both fields eliminates the second
// L2/L3 cache miss on BOTH TX submit (`stamp_submits` +
// `remember_prepared_recycle`) AND TX completion (`take_submit_ns_and_recycle`).
//
// Packed `u64` layout (0 = empty):
// - bit 63:     occupied (1)
// - bits 61..62: kind (0 = FreeTxFrame, 1 = FillOnSlot, 2 = same-frame FillOnSlotWithOffset)
// - bits 24..39: fill_slot (u16)
// - bits 12..23: recycle_sub_off (12 bits, within same 4096 B UMEM frame)
// - bits  0..11: tx_sub_off (12 bits, exact sub-frame offset match)
//
// Cold `overflow` fallback handles out-of-range offsets (e.g. zero-sized
// default test fixtures), cross-frame `FillOnSlotWithOffset`, `slot > u16::MAX`,
// or same-frame synthetic sub-offset collisions in unit tests.

use crate::afxdp::binding_state::TX_SIDECAR_UNSTAMPED;
use crate::afxdp::{UMEM_FRAME_SHIFT, UMEM_FRAME_SIZE};

use super::{FastMap, PreparedTxRecycle};

const PACKED_OCCUPIED: u64 = 1u64 << 63;
const PACKED_KIND_SHIFT: u32 = 61;
const PACKED_KIND_MASK: u64 = 0b11;
const PACKED_KIND_FREE_TX_FRAME: u64 = 0;
const PACKED_KIND_FILL_ON_SLOT: u64 = 1;
const PACKED_KIND_FILL_ON_SLOT_WITH_OFFSET: u64 = 2;
const SUB_OFF_MASK: u64 = (UMEM_FRAME_SIZE as u64) - 1;
const RECYCLE_SUB_OFF_SHIFT: u32 = 12;
const FILL_SLOT_SHIFT: u32 = 24;
const FILL_SLOT_MASK: u64 = 0xFFFF;

const _: () = assert!(
    UMEM_FRAME_SIZE == 4096 && UMEM_FRAME_SHIFT == 12,
    "packed PreparedTxRecycle layout assumes 4096 B UMEM frames (12-bit sub-offset)"
);

#[inline]
fn pack_recycle(tx_offset: u64, recycle: PreparedTxRecycle) -> Option<u64> {
    let tx_sub = tx_offset & SUB_OFF_MASK;
    match recycle {
        PreparedTxRecycle::FreeTxFrame => {
            Some(PACKED_OCCUPIED | (PACKED_KIND_FREE_TX_FRAME << PACKED_KIND_SHIFT) | tx_sub)
        }
        PreparedTxRecycle::FillOnSlot(slot) if slot <= u16::MAX as u32 => Some(
            PACKED_OCCUPIED
                | (PACKED_KIND_FILL_ON_SLOT << PACKED_KIND_SHIFT)
                | (u64::from(slot) << FILL_SLOT_SHIFT)
                | tx_sub,
        ),
        PreparedTxRecycle::FillOnSlotWithOffset { slot, offset }
            if slot <= u16::MAX as u32
                && (offset >> UMEM_FRAME_SHIFT) == (tx_offset >> UMEM_FRAME_SHIFT) =>
        {
            Some(
                PACKED_OCCUPIED
                    | (PACKED_KIND_FILL_ON_SLOT_WITH_OFFSET << PACKED_KIND_SHIFT)
                    | (u64::from(slot) << FILL_SLOT_SHIFT)
                    | ((offset & SUB_OFF_MASK) << RECYCLE_SUB_OFF_SHIFT)
                    | tx_sub,
            )
        }
        _ => None,
    }
}

#[inline]
fn unpack_recycle_matching(tx_offset: u64, word: u64) -> Option<PreparedTxRecycle> {
    if word == 0 || (word & SUB_OFF_MASK) != (tx_offset & SUB_OFF_MASK) {
        return None;
    }
    let kind = (word >> PACKED_KIND_SHIFT) & PACKED_KIND_MASK;
    let slot = ((word >> FILL_SLOT_SHIFT) & FILL_SLOT_MASK) as u32;
    match kind {
        PACKED_KIND_FREE_TX_FRAME => Some(PreparedTxRecycle::FreeTxFrame),
        PACKED_KIND_FILL_ON_SLOT => Some(PreparedTxRecycle::FillOnSlot(slot)),
        PACKED_KIND_FILL_ON_SLOT_WITH_OFFSET => {
            let base = tx_offset & !SUB_OFF_MASK;
            let recycle_sub = (word >> RECYCLE_SUB_OFF_SHIFT) & SUB_OFF_MASK;
            Some(PreparedTxRecycle::FillOnSlotWithOffset {
                slot,
                offset: base | recycle_sub,
            })
        }
        _ => None,
    }
}

#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct InFlightPreparedRecycles {
    entries: Box<[(u64, u64)]>,
    overflow: FastMap<u64, PreparedTxRecycle>,
    len: usize,
}

impl InFlightPreparedRecycles {
    pub(in crate::afxdp) fn new(total_frames: usize) -> Self {
        Self {
            entries: vec![(TX_SIDECAR_UNSTAMPED, 0u64); total_frames].into_boxed_slice(),
            overflow: FastMap::default(),
            len: 0,
        }
    }

    /// #812 / #15244 (A61-01): stamp the post-commit submit timestamp for the
    /// accepted prefix of a TX batch into the co-located sidecar entry.
    #[inline]
    pub(in crate::afxdp) fn stamp_submits<I>(&mut self, offsets: I, ts_submit: u64)
    where
        I: Iterator<Item = u64>,
    {
        if ts_submit == 0 {
            return;
        }
        for offset in offsets {
            let idx = (offset >> UMEM_FRAME_SHIFT) as usize;
            if let Some(entry) = self.entries.get_mut(idx) {
                entry.0 = ts_submit;
            }
        }
    }

    /// Fused TX-completion read+clear: consumes BOTH `tx_submit_ns` (resetting
    /// to `TX_SIDECAR_UNSTAMPED`) AND any matching packed `PreparedTxRecycle`
    /// in a single 16-byte cache-line access.
    #[inline]
    pub(in crate::afxdp) fn take_submit_ns_and_recycle(
        &mut self,
        offset: u64,
    ) -> (u64, Option<PreparedTxRecycle>) {
        let idx = (offset >> UMEM_FRAME_SHIFT) as usize;
        let (ts_submit, inline_recycle) = match self.entries.get_mut(idx) {
            Some(entry) => {
                let ts = entry.0;
                entry.0 = TX_SIDECAR_UNSTAMPED;
                let word = entry.1;
                let rec = unpack_recycle_matching(offset, word);
                if rec.is_some() {
                    entry.1 = 0;
                    self.len = self.len.saturating_sub(1);
                }
                (ts, rec)
            }
            None => (TX_SIDECAR_UNSTAMPED, None),
        };
        if inline_recycle.is_some() {
            return (ts_submit, inline_recycle);
        }
        if !self.overflow.is_empty()
            && let Some(rec) = self.overflow.remove(&offset)
        {
            self.len = self.len.saturating_sub(1);
            return (ts_submit, Some(rec));
        }
        (ts_submit, None)
    }

    #[inline]
    pub(in crate::afxdp) fn insert(
        &mut self,
        offset: u64,
        recycle: PreparedTxRecycle,
    ) -> Option<PreparedTxRecycle> {
        let idx = (offset >> UMEM_FRAME_SHIFT) as usize;
        if let Some(packed) = pack_recycle(offset, recycle)
            && let Some(entry) = self.entries.get_mut(idx)
        {
            let existing = entry.1;
            if existing == 0 {
                entry.1 = packed;
                let prev = if self.overflow.is_empty() {
                    None
                } else {
                    self.overflow.remove(&offset)
                };
                if prev.is_none() {
                    self.len = self.len.saturating_add(1);
                }
                return prev;
            }
            if let Some(prev_rec) = unpack_recycle_matching(offset, existing) {
                entry.1 = packed;
                return Some(prev_rec);
            }
        } else if let Some(entry) = self.entries.get_mut(idx)
            && let Some(prev_rec) = unpack_recycle_matching(offset, entry.1)
        {
            // Replacing an inline entry with an overflow-only variant (e.g.
            // cross-frame FillOnSlotWithOffset): clear inline slot and move to
            // overflow so `offset` never lives in both places.
            entry.1 = 0;
            let _ = self.overflow.insert(offset, recycle);
            return Some(prev_rec);
        }
        let prev = self.overflow.insert(offset, recycle);
        if prev.is_none() {
            self.len = self.len.saturating_add(1);
        }
        prev
    }

    #[inline]
    pub(in crate::afxdp) fn remove(&mut self, offset: &u64) -> Option<PreparedTxRecycle> {
        let idx = (*offset >> UMEM_FRAME_SHIFT) as usize;
        if let Some(entry) = self.entries.get_mut(idx)
            && let Some(recycle) = unpack_recycle_matching(*offset, entry.1)
        {
            entry.1 = 0;
            self.len = self.len.saturating_sub(1);
            return Some(recycle);
        }
        if !self.overflow.is_empty()
            && let Some(recycle) = self.overflow.remove(offset)
        {
            self.len = self.len.saturating_sub(1);
            return Some(recycle);
        }
        None
    }

    #[inline]
    pub(in crate::afxdp) fn get(&self, offset: &u64) -> Option<PreparedTxRecycle> {
        let idx = (*offset >> UMEM_FRAME_SHIFT) as usize;
        if let Some(entry) = self.entries.get(idx)
            && let Some(recycle) = unpack_recycle_matching(*offset, entry.1)
        {
            return Some(recycle);
        }
        if !self.overflow.is_empty() {
            return self.overflow.get(offset).copied();
        }
        None
    }

    #[inline]
    pub(in crate::afxdp) fn contains_key(&self, offset: &u64) -> bool {
        self.get(offset).is_some()
    }

    #[inline]
    pub(in crate::afxdp) fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub(in crate::afxdp) fn is_empty(&self) -> bool {
        self.len == 0
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn overflow_len(&self) -> usize {
        self.overflow.len()
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn all_submit_ns_unstamped(&self) -> bool {
        self.entries
            .iter()
            .all(|(ts, _)| *ts == TX_SIDECAR_UNSTAMPED)
    }
}

#[cfg(test)]
mod tests {
    use super::InFlightPreparedRecycles;
    use crate::afxdp::binding_state::TX_SIDECAR_UNSTAMPED;
    use crate::afxdp::{PreparedTxRecycle, UMEM_FRAME_SIZE};

    #[test]
    fn in_flight_prepared_recycles_direct_indexes_frames_and_headroom_without_overflow() {
        assert_eq!(core::mem::size_of::<(u64, u64)>(), 16);
        let mut table = InFlightPreparedRecycles::new(8);
        assert!(table.is_empty());
        assert!(table.all_submit_ns_unstamped());
        let off0 = (2 * UMEM_FRAME_SIZE) as u64 + 256;
        let off1 = (7 * UMEM_FRAME_SIZE) as u64;
        let off2 = (4 * UMEM_FRAME_SIZE) as u64 + 252;
        let rec2 = PreparedTxRecycle::FillOnSlotWithOffset {
            slot: 5,
            offset: (4 * UMEM_FRAME_SIZE) as u64 + 256,
        };
        assert!(table.insert(off0, PreparedTxRecycle::FillOnSlot(1)).is_none());
        assert!(table.insert(off1, PreparedTxRecycle::FillOnSlot(2)).is_none());
        assert!(table.insert(off2, rec2).is_none());
        assert_eq!(table.len(), 3);
        assert_eq!(table.overflow_len(), 0);
        assert_eq!(table.get(&off0), Some(PreparedTxRecycle::FillOnSlot(1)));
        assert_eq!(table.get(&off1), Some(PreparedTxRecycle::FillOnSlot(2)));
        assert_eq!(table.get(&off2), Some(rec2));
        // Wrong sub-offset in the same frame must NOT alias off0.
        assert!(!table.contains_key(&((2 * UMEM_FRAME_SIZE) as u64)));

        // Co-located submit timestamp + recycle fused take.
        table.stamp_submits([off0, off2].into_iter(), 12_345_678);
        assert!(!table.all_submit_ns_unstamped());
        assert_eq!(
            table.take_submit_ns_and_recycle(off2),
            (12_345_678, Some(rec2))
        );
        // Second take sees unstamped + None.
        assert_eq!(
            table.take_submit_ns_and_recycle(off2),
            (TX_SIDECAR_UNSTAMPED, None)
        );

        // Overwrite exact offset in place keeps len == 2 and overflow == 0.
        assert_eq!(
            table.insert(off0, PreparedTxRecycle::FillOnSlot(3)),
            Some(PreparedTxRecycle::FillOnSlot(1))
        );
        assert_eq!(table.len(), 2);
        assert_eq!(table.overflow_len(), 0);

        assert_eq!(
            table.take_submit_ns_and_recycle(off0),
            (12_345_678, Some(PreparedTxRecycle::FillOnSlot(3)))
        );
        assert_eq!(table.remove(&off0), None);
        assert_eq!(table.len(), 1);
        assert_eq!(table.remove(&off1), Some(PreparedTxRecycle::FillOnSlot(2)));
        assert!(table.is_empty());
        assert!(table.all_submit_ns_unstamped());
    }

    #[test]
    fn in_flight_prepared_recycles_handles_same_frame_and_out_of_range_overflow() {
        let mut table = InFlightPreparedRecycles::new(2);
        // Two synthetic sub-offsets in frame 0 (like unit tests using 42, 43).
        assert!(table.insert(42, PreparedTxRecycle::FillOnSlot(0)).is_none());
        assert!(table.insert(43, PreparedTxRecycle::FillOnSlot(9)).is_none());
        // Cross-frame FillOnSlotWithOffset spills cleanly to overflow.
        let cross = PreparedTxRecycle::FillOnSlotWithOffset {
            slot: 3,
            offset: (3 * UMEM_FRAME_SIZE) as u64 + 256,
        };
        let off_cross = (UMEM_FRAME_SIZE as u64) + 256;
        assert!(table.insert(off_cross, cross).is_none());
        // Out-of-range frame index (>= 2).
        let far = (10 * UMEM_FRAME_SIZE) as u64;
        assert!(table.insert(far, PreparedTxRecycle::FillOnSlot(4)).is_none());
        // Slot > u16::MAX spills to overflow cleanly, and replacing an inline
        // slot with an overflow-only entry leaves no stale inline entry.
        let high_slot = PreparedTxRecycle::FillOnSlot(u32::from(u16::MAX) + 1);
        assert_eq!(
            table.insert(42, high_slot),
            Some(PreparedTxRecycle::FillOnSlot(0))
        );
        assert_eq!(table.len(), 4);
        assert_eq!(table.get(&42), Some(high_slot));
        assert_eq!(table.get(&43), Some(PreparedTxRecycle::FillOnSlot(9)));
        assert_eq!(table.get(&off_cross), Some(cross));
        assert_eq!(table.get(&far), Some(PreparedTxRecycle::FillOnSlot(4)));

        // Remove overflow-replaced entry while sibling sits in overflow, then re-insert sibling.
        assert_eq!(table.remove(&42), Some(high_slot));
        assert_eq!(table.remove(&42), None);
        assert_eq!(table.len(), 3);
        assert_eq!(
            table.insert(43, PreparedTxRecycle::FillOnSlot(11)),
            Some(PreparedTxRecycle::FillOnSlot(9))
        );
        assert_eq!(table.len(), 3);
        assert_eq!(table.remove(&43), Some(PreparedTxRecycle::FillOnSlot(11)));
        assert_eq!(table.remove(&off_cross), Some(cross));
        assert_eq!(table.remove(&far), Some(PreparedTxRecycle::FillOnSlot(4)));
        assert!(table.is_empty());
    }
}
