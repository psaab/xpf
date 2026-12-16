// Zero-allocation stack set of forwarding-active HA redundancy group IDs
// refreshed once per `poll_binding()` from the coordinator `ArcSwap` (#16217).
//
// RGs `0..64` live inline in a single `u64` bitmask (zero heap allocation on
// every production poll). Any RG `< 0 || >= 64` spills into a lazily-allocated
// cold `Vec<i32>` so arbitrary `i32` IDs remain supported without upper-bound
// loss.

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::afxdp) struct ForwardingActiveRgs {
    bits: u64,
    overflow: Option<Vec<i32>>,
}

impl ForwardingActiveRgs {
    #[inline]
    pub(in crate::afxdp) const fn new() -> Self {
        Self {
            bits: 0,
            overflow: None,
        }
    }

    #[inline]
    pub(in crate::afxdp) fn insert(&mut self, rg: i32) -> bool {
        if (0..64).contains(&rg) {
            let mask = 1u64 << (rg as u32);
            let inserted = (self.bits & mask) == 0;
            self.bits |= mask;
            inserted
        } else {
            let overflow = self.overflow.get_or_insert_with(Vec::new);
            match overflow.binary_search(&rg) {
                Ok(_) => false,
                Err(pos) => {
                    overflow.insert(pos, rg);
                    true
                }
            }
        }
    }

    #[inline]
    pub(in crate::afxdp) fn contains(&self, rg: &i32) -> bool {
        let rg = *rg;
        if (0..64).contains(&rg) {
            (self.bits & (1u64 << (rg as u32))) != 0
        } else {
            self.overflow
                .as_ref()
                .is_some_and(|overflow| overflow.binary_search(&rg).is_ok())
        }
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn clear(&mut self) {
        self.bits = 0;
        self.overflow = None;
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn is_empty(&self) -> bool {
        self.bits == 0 && self.overflow.as_ref().is_none_or(Vec::is_empty)
    }

    #[cfg(test)]
    #[inline]
    pub(in crate::afxdp) fn has_heap_overflow(&self) -> bool {
        self.overflow.is_some()
    }
}

impl FromIterator<i32> for ForwardingActiveRgs {
    #[inline]
    fn from_iter<T: IntoIterator<Item = i32>>(iter: T) -> Self {
        let mut set = Self::new();
        for rg in iter {
            set.insert(rg);
        }
        set
    }
}

impl<const N: usize> From<[i32; N]> for ForwardingActiveRgs {
    #[inline]
    fn from(rgs: [i32; N]) -> Self {
        rgs.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::ForwardingActiveRgs;

    #[test]
    fn forwarding_active_rgs_inline_bitmask_is_zero_alloc_and_exact() {
        let set: ForwardingActiveRgs = [1, 2, 15, 63].into_iter().collect();
        assert!(
            !set.has_heap_overflow(),
            "RGs 0..64 must stay completely inline without heap allocation"
        );
        assert!(set.contains(&1));
        assert!(set.contains(&2));
        assert!(set.contains(&15));
        assert!(set.contains(&63));
        assert!(!set.contains(&0));
        assert!(!set.contains(&3));
        assert!(!set.contains(&64));
        assert!(!set.contains(&-1));
        assert!(!set.is_empty());

        let mut cleared = set.clone();
        cleared.clear();
        assert!(cleared.is_empty());
        assert!(!cleared.contains(&1));
    }

    #[test]
    fn forwarding_active_rgs_overflow_handles_high_and_negative_ids() {
        let mut set = ForwardingActiveRgs::from([1, 64, 128, -5]);
        assert!(set.has_heap_overflow());
        assert!(set.contains(&1));
        assert!(set.contains(&64));
        assert!(set.contains(&128));
        assert!(set.contains(&-5));
        assert!(!set.contains(&65));
        assert!(!set.insert(64));
        assert!(set.insert(65));
        assert!(set.contains(&65));
        set.clear();
        assert!(set.is_empty());
        assert!(!set.contains(&64));
        assert_eq!(set, ForwardingActiveRgs::default());

        // Order-independent set equality for overflow IDs.
        let mut a = ForwardingActiveRgs::new();
        a.insert(100);
        a.insert(70);
        a.insert(1);
        let mut b = ForwardingActiveRgs::new();
        b.insert(70);
        b.insert(1);
        b.insert(100);
        assert_eq!(a, b);
    }
}
