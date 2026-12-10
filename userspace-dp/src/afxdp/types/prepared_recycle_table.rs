// Direct-indexed flat UMEM frame recycle table for in-flight prepared TX
// completions (Phase 3).
//
// Replaces the per-packet hashed `FastMap<u64, PreparedTxRecycle>` on the TX
// submit/completion hot path with a pre-allocated `Box<[Option<(u64,
// PreparedTxRecycle)>]>` indexed directly by `offset >> UMEM_FRAME_SHIFT`.
//
// Invariants:
// - Zero hashing and zero heap allocations on production submit/reap paths
//   when sized to `worker_umem.total_frames()` (spanning the whole region
//   under shared UMEMs, matching `tx_submit_ns` per #15244 A61-01).
// - Exact offset matching per slot (`Some((stored_offset, recycle))`), so
//   sub-frame headroom offsets never alias another offset in the same frame.
// - Cold `overflow` fallback handles out-of-range offsets (e.g., zero-sized
//   default test fixtures) or same-frame synthetic sub-offset collisions in
//   unit tests without breaking `FastMap` drop-in equivalence.

use crate::afxdp::UMEM_FRAME_SHIFT;

use super::{FastMap, PreparedTxRecycle};

#[derive(Clone, Debug, Default)]
pub(in crate::afxdp) struct InFlightPreparedRecycles {
    slots: Box<[Option<(u64, PreparedTxRecycle)>]>,
    overflow: FastMap<u64, PreparedTxRecycle>,
    len: usize,
}

impl InFlightPreparedRecycles {
    pub(in crate::afxdp) fn new(total_frames: usize) -> Self {
        Self {
            slots: vec![None; total_frames].into_boxed_slice(),
            overflow: FastMap::default(),
            len: 0,
        }
    }

    #[inline]
    pub(in crate::afxdp) fn insert(
        &mut self,
        offset: u64,
        recycle: PreparedTxRecycle,
    ) -> Option<PreparedTxRecycle> {
        let idx = (offset >> UMEM_FRAME_SHIFT) as usize;
        if let Some(slot) = self.slots.get_mut(idx) {
            match slot {
                None => {
                    *slot = Some((offset, recycle));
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
                Some((existing_offset, existing_recycle)) if *existing_offset == offset => {
                    return Some(core::mem::replace(existing_recycle, recycle));
                }
                Some(_) => {
                    let prev = self.overflow.insert(offset, recycle);
                    if prev.is_none() {
                        self.len = self.len.saturating_add(1);
                    }
                    return prev;
                }
            }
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
        if let Some(slot) = self.slots.get_mut(idx)
            && matches!(slot, Some((existing_offset, _)) if *existing_offset == *offset)
        {
            let (_, recycle) = slot.take().expect("matched Some above");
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
    pub(in crate::afxdp) fn get(&self, offset: &u64) -> Option<&PreparedTxRecycle> {
        let idx = (*offset >> UMEM_FRAME_SHIFT) as usize;
        if let Some(Some((existing_offset, recycle))) = self.slots.get(idx)
            && *existing_offset == *offset
        {
            return Some(recycle);
        }
        if !self.overflow.is_empty() {
            return self.overflow.get(offset);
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
}

#[cfg(test)]
mod tests {
    use super::InFlightPreparedRecycles;
    use crate::afxdp::{PreparedTxRecycle, UMEM_FRAME_SIZE};

    #[test]
    fn in_flight_prepared_recycles_direct_indexes_frames_and_headroom_without_overflow() {
        let mut table = InFlightPreparedRecycles::new(8);
        assert!(table.is_empty());
        let off0 = (2 * UMEM_FRAME_SIZE) as u64 + 256;
        let off1 = (7 * UMEM_FRAME_SIZE) as u64;
        assert!(table.insert(off0, PreparedTxRecycle::FillOnSlot(1)).is_none());
        assert!(table.insert(off1, PreparedTxRecycle::FillOnSlot(2)).is_none());
        assert_eq!(table.len(), 2);
        assert_eq!(table.overflow_len(), 0);
        assert_eq!(table.get(&off0), Some(&PreparedTxRecycle::FillOnSlot(1)));
        assert_eq!(table.get(&off1), Some(&PreparedTxRecycle::FillOnSlot(2)));
        // Wrong sub-offset in the same frame must NOT alias off0.
        assert!(!table.contains_key(&((2 * UMEM_FRAME_SIZE) as u64)));

        // Overwrite exact offset in place keeps len == 2 and overflow == 0.
        assert_eq!(
            table.insert(off0, PreparedTxRecycle::FillOnSlot(3)),
            Some(PreparedTxRecycle::FillOnSlot(1))
        );
        assert_eq!(table.len(), 2);
        assert_eq!(table.overflow_len(), 0);

        assert_eq!(table.remove(&off0), Some(PreparedTxRecycle::FillOnSlot(3)));
        assert_eq!(table.remove(&off0), None);
        assert_eq!(table.len(), 1);
        assert_eq!(table.remove(&off1), Some(PreparedTxRecycle::FillOnSlot(2)));
        assert!(table.is_empty());
    }

    #[test]
    fn in_flight_prepared_recycles_handles_same_frame_and_out_of_range_overflow() {
        let mut table = InFlightPreparedRecycles::new(2);
        // Two synthetic sub-offsets in frame 0 (like unit tests using 42, 43).
        assert!(table.insert(42, PreparedTxRecycle::FillOnSlot(0)).is_none());
        assert!(table.insert(43, PreparedTxRecycle::FillOnSlot(9)).is_none());
        // Out-of-range frame index (>= 2).
        let far = (10 * UMEM_FRAME_SIZE) as u64;
        assert!(table.insert(far, PreparedTxRecycle::FillOnSlot(4)).is_none());
        assert_eq!(table.len(), 3);
        assert_eq!(table.get(&42), Some(&PreparedTxRecycle::FillOnSlot(0)));
        assert_eq!(table.get(&43), Some(&PreparedTxRecycle::FillOnSlot(9)));
        assert_eq!(table.get(&far), Some(&PreparedTxRecycle::FillOnSlot(4)));

        // Remove primary slot while sibling sits in overflow, then re-insert sibling.
        assert_eq!(table.remove(&42), Some(PreparedTxRecycle::FillOnSlot(0)));
        assert_eq!(table.len(), 2);
        assert_eq!(
            table.insert(43, PreparedTxRecycle::FillOnSlot(11)),
            Some(PreparedTxRecycle::FillOnSlot(9))
        );
        assert_eq!(table.len(), 2);
        assert_eq!(table.overflow_len(), 1);
        assert_eq!(table.remove(&43), Some(PreparedTxRecycle::FillOnSlot(11)));
        assert_eq!(table.remove(&far), Some(PreparedTxRecycle::FillOnSlot(4)));
        assert!(table.is_empty());
    }
}
