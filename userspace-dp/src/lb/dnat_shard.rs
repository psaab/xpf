//! Per-shard DNAT map + bounded O(1) embryonic shedding & scan backoff (#20031).

use rustc_hash::FxHashMap;
use std::collections::VecDeque;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{
    DnatForwardKeyV4, DnatForwardKeyV6, DnatReverseEntryV4, DnatReverseEntryV6, DnatReverseKeyV4,
    DnatReverseKeyV6, LB_DNAT_MAX_PER_SHARD, LB_DNAT_REAP_STACK_CAP, LbDnatTcpState,
};

/// Bounded O(1) probe count into the per-shard embryonic FIFO when full (#20031).
const LB_DNAT_EVICT_PROBE_CAP: usize = 32;
/// Backoff window between amortized full-shard `retain` scans when saturated (#20031).
pub(crate) const LB_DNAT_FULL_SCAN_BACKOFF_NS: u64 = 1_000_000_000;

pub(crate) struct DnatShardInnerV4 {
    pub(crate) map: FxHashMap<DnatReverseKeyV4, DnatReverseEntryV4>,
    pub(crate) new_fifo: VecDeque<(DnatReverseKeyV4, u64)>,
    pub(crate) last_full_scan_ns: u64,
}

impl DnatShardInnerV4 {
    pub(crate) fn new() -> Self {
        Self {
            map: FxHashMap::default(),
            new_fifo: VecDeque::new(),
            last_full_scan_ns: 0,
        }
    }

    #[inline]
    pub(crate) fn push_embryonic(&mut self, key: DnatReverseKeyV4, generation: u64) {
        if self.new_fifo.len() >= LB_DNAT_MAX_PER_SHARD {
            let _ = self.new_fifo.pop_front();
        }
        self.new_fifo.push_back((key, generation));
    }

    /// Bounded O(1) full-shard room maker (#20031): sheds expired/Reset/unreplied
    /// `New` entries from `new_fifo` first, then falls back to at most one
    /// amortized `retain` scan per `LB_DNAT_FULL_SCAN_BACKOFF_NS`.
    pub(crate) fn try_make_room(
        &mut self,
        now_ns: u64,
        active: &AtomicU64,
        embryonic_evictions: &AtomicU64,
        full_shard_scans: &AtomicU64,
        expired_fwds: &mut [(DnatForwardKeyV4, DnatReverseKeyV4, u64); LB_DNAT_REAP_STACK_CAP],
        expired_len: &mut usize,
    ) -> bool {
        if self.map.len() < LB_DNAT_MAX_PER_SHARD {
            return true;
        }
        for _ in 0..LB_DNAT_EVICT_PROBE_CAP {
            let Some((cand_k, cand_gen)) = self.new_fifo.pop_front() else {
                break;
            };
            let evict_kind = self.map.get(&cand_k).and_then(|e| {
                if e.generation != cand_gen {
                    return None;
                }
                let expired = e.is_expired(cand_k.proto, now_ns);
                let st = e.tcp_state();
                if expired || st == LbDnatTcpState::New || st == LbDnatTcpState::Reset {
                    Some((expired, st == LbDnatTcpState::New, e.forward_key(&cand_k)))
                } else {
                    None
                }
            });
            if let Some((expired, is_new, fwd_k)) = evict_kind {
                self.map.remove(&cand_k);
                active.fetch_sub(1, Ordering::Relaxed);
                if *expired_len < LB_DNAT_REAP_STACK_CAP {
                    expired_fwds[*expired_len] = (fwd_k, cand_k, cand_gen);
                    *expired_len += 1;
                }
                if !expired && is_new {
                    embryonic_evictions.fetch_add(1, Ordering::Relaxed);
                }
                return true;
            }
        }
        if self.last_full_scan_ns != 0
            && now_ns.saturating_sub(self.last_full_scan_ns) < LB_DNAT_FULL_SCAN_BACKOFF_NS
        {
            return false;
        }
        self.last_full_scan_ns = now_ns;
        full_shard_scans.fetch_add(1, Ordering::Relaxed);
        let before = self.map.len();
        self.map.retain(|k, e| {
            if e.is_expired(k.proto, now_ns) {
                if *expired_len < LB_DNAT_REAP_STACK_CAP {
                    expired_fwds[*expired_len] = (e.forward_key(k), *k, e.generation);
                    *expired_len += 1;
                }
                false
            } else {
                true
            }
        });
        let removed = before.saturating_sub(self.map.len());
        if removed > 0 {
            active.fetch_sub(removed as u64, Ordering::Relaxed);
        }
        self.map.len() < LB_DNAT_MAX_PER_SHARD
    }
}

pub(crate) struct DnatShardInnerV6 {
    pub(crate) map: FxHashMap<DnatReverseKeyV6, DnatReverseEntryV6>,
    pub(crate) new_fifo: VecDeque<(DnatReverseKeyV6, u64)>,
    pub(crate) last_full_scan_ns: u64,
}

impl DnatShardInnerV6 {
    pub(crate) fn new() -> Self {
        Self {
            map: FxHashMap::default(),
            new_fifo: VecDeque::new(),
            last_full_scan_ns: 0,
        }
    }

    #[inline]
    pub(crate) fn push_embryonic(&mut self, key: DnatReverseKeyV6, generation: u64) {
        if self.new_fifo.len() >= LB_DNAT_MAX_PER_SHARD {
            let _ = self.new_fifo.pop_front();
        }
        self.new_fifo.push_back((key, generation));
    }

    pub(crate) fn try_make_room(
        &mut self,
        now_ns: u64,
        active: &AtomicU64,
        embryonic_evictions: &AtomicU64,
        full_shard_scans: &AtomicU64,
        expired_fwds: &mut [(DnatForwardKeyV6, DnatReverseKeyV6, u64); LB_DNAT_REAP_STACK_CAP],
        expired_len: &mut usize,
    ) -> bool {
        if self.map.len() < LB_DNAT_MAX_PER_SHARD {
            return true;
        }
        for _ in 0..LB_DNAT_EVICT_PROBE_CAP {
            let Some((cand_k, cand_gen)) = self.new_fifo.pop_front() else {
                break;
            };
            let evict_kind = self.map.get(&cand_k).and_then(|e| {
                if e.generation != cand_gen {
                    return None;
                }
                let expired = e.is_expired(cand_k.proto, now_ns);
                let st = e.tcp_state();
                if expired || st == LbDnatTcpState::New || st == LbDnatTcpState::Reset {
                    Some((expired, st == LbDnatTcpState::New, e.forward_key(&cand_k)))
                } else {
                    None
                }
            });
            if let Some((expired, is_new, fwd_k)) = evict_kind {
                self.map.remove(&cand_k);
                active.fetch_sub(1, Ordering::Relaxed);
                if *expired_len < LB_DNAT_REAP_STACK_CAP {
                    expired_fwds[*expired_len] = (fwd_k, cand_k, cand_gen);
                    *expired_len += 1;
                }
                if !expired && is_new {
                    embryonic_evictions.fetch_add(1, Ordering::Relaxed);
                }
                return true;
            }
        }
        if self.last_full_scan_ns != 0
            && now_ns.saturating_sub(self.last_full_scan_ns) < LB_DNAT_FULL_SCAN_BACKOFF_NS
        {
            return false;
        }
        self.last_full_scan_ns = now_ns;
        full_shard_scans.fetch_add(1, Ordering::Relaxed);
        let before = self.map.len();
        self.map.retain(|k, e| {
            if e.is_expired(k.proto, now_ns) {
                if *expired_len < LB_DNAT_REAP_STACK_CAP {
                    expired_fwds[*expired_len] = (e.forward_key(k), *k, e.generation);
                    *expired_len += 1;
                }
                false
            } else {
                true
            }
        });
        let removed = before.saturating_sub(self.map.len());
        if removed > 0 {
            active.fetch_sub(removed as u64, Ordering::Relaxed);
        }
        self.map.len() < LB_DNAT_MAX_PER_SHARD
    }
}

#[repr(align(64))]
pub(crate) struct DnatShardV4 {
    pub(crate) inner: RwLock<DnatShardInnerV4>,
}

impl DnatShardV4 {
    pub(crate) fn new() -> Self {
        Self {
            inner: RwLock::new(DnatShardInnerV4::new()),
        }
    }
}

#[repr(align(64))]
pub(crate) struct DnatShardV6 {
    pub(crate) inner: RwLock<DnatShardInnerV6>,
}

impl DnatShardV6 {
    pub(crate) fn new() -> Self {
        Self {
            inner: RwLock::new(DnatShardInnerV6::new()),
        }
    }
}
