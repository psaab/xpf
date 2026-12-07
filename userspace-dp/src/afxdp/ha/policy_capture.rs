//! #10512 / #19420: bounded helper-owned policy-invalidation READ capture store.
//!
//! Stores only the un-emitted `VecDeque<SessionPolicyMatch>` tail across
//! multi-page `list_sessions_by_policy` walks, rotating to a fresh strictly
//! monotonic single-use token (`policy-{seq:016x}`) on every intermediate page
//! so Go's `Manager.ListSessionsByPolicy` (`seenContinuations`) never sees a
//! repeated token across 3+ pages (> 8192 sessions, up to the full 262,144-row
//! / 64-page capture ceiling) while replaying any consumed token still fails
//! closed with `"stale-capture"`.
//!
//! Evicted, expired, completed, and cleared `PolicyCapture` values are dropped
//! strictly outside `PolicyCaptureStore::captures`'s mutex guard so bulk
//! `SessionPolicyMatch` / `String` deallocation never extends lock hold time.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::protocol::SessionPolicyMatch;

/// #10512 / #19420: rows per `list_sessions_by_policy` response page.
pub(super) const POLICY_READ_PAGE_ROWS: usize = 4096;
/// #10512 / #19420: idle TTL for an in-flight paged policy READ capture (30 s).
pub(crate) const POLICY_CAPTURE_IDLE_TTL_NS: u64 = 30 * 1_000_000_000;
/// #19420: absolute max age for one policy READ capture (120 s = 4x Go's
/// 30 s `policyReadDeadline`) so a slow-dribble caller cannot pin a 64-page
/// capture indefinitely by refreshing `last_used_ns` inside the idle window.
pub(crate) const POLICY_CAPTURE_MAX_AGE_NS: u64 = 120 * 1_000_000_000;
/// #19420: bounded capture slots on `SessionDomain`. Production invalidation
/// runs serialized under Go's `applySem` (0-1 active); 4 slots accommodate
/// overlapping retries or interleaved callers while strictly capping retained
/// memory via deterministic LRU eviction.
pub(super) const MAX_POLICY_CAPTURES: usize = 4;

/// Buffered helper-owned policy READ page state. Bounded by
/// `POLICY_READ_CAPTURE_LIMIT`; only the un-emitted tail is retained in
/// `remaining` so emitted rows drop immediately without cloning, and each
/// intermediate page rotates to a fresh single-use opaque map key (#19420).
struct PolicyCapture {
    remaining: VecDeque<SessionPolicyMatch>,
    errors: Vec<String>,
    complete: bool,
    created_at_ns: u64,
    last_used_ns: u64,
    seq: u64,
}

impl PolicyCapture {
    #[inline]
    fn is_expired(&self, now_ns: u64) -> bool {
        now_ns.saturating_sub(self.last_used_ns) > POLICY_CAPTURE_IDLE_TTL_NS
            || now_ns.saturating_sub(self.created_at_ns) > POLICY_CAPTURE_MAX_AGE_NS
    }
}

/// Bounded multi-page policy-READ capture table owned by `SessionDomain`.
#[derive(Default)]
pub(super) struct PolicyCaptureStore {
    captures: Mutex<HashMap<String, PolicyCapture>>,
    seq: AtomicU64,
    /// #19420 test-only monotonic clock offset (absent from release builds) so
    /// `"status"` heartbeat prune tests can advance time deterministically even
    /// on freshly booted VMs with uptime < 30 s.
    #[cfg(test)]
    clock_offset_ns: AtomicU64,
}

impl PolicyCaptureStore {
    #[inline]
    pub(super) fn now_ns(&self) -> u64 {
        #[cfg(test)]
        {
            crate::afxdp::monotonic_nanos()
                .saturating_add(self.clock_offset_ns.load(Ordering::Relaxed))
        }
        #[cfg(not(test))]
        {
            crate::afxdp::monotonic_nanos()
        }
    }

    #[inline]
    fn next_token(&self) -> (u64, String) {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        (seq, format!("policy-{seq:016x}"))
    }

    fn collect_expired_locked(
        captures: &mut HashMap<String, PolicyCapture>,
        now_ns: u64,
        dropped: &mut Vec<PolicyCapture>,
    ) {
        if !captures.values().any(|capture| capture.is_expired(now_ns)) {
            return;
        }
        let expired_keys: Vec<String> = captures
            .iter()
            .filter_map(|(key, capture)| capture.is_expired(now_ns).then(|| key.clone()))
            .collect();
        for key in expired_keys {
            if let Some(capture) = captures.remove(&key) {
                dropped.push(capture);
            }
        }
    }

    fn evict_lru_locked(
        captures: &mut HashMap<String, PolicyCapture>,
        dropped: &mut Vec<PolicyCapture>,
    ) {
        while captures.len() >= MAX_POLICY_CAPTURES {
            let Some(victim_key) = captures
                .iter()
                .min_by_key(|(_, capture)| (capture.last_used_ns, capture.seq))
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            if let Some(victim) = captures.remove(&victim_key) {
                dropped.push(victim);
            }
        }
    }

    /// Single canonical page-1 finalizer called by BOTH production
    /// `SessionDomain::list_sessions_by_policy` and unit-test seeders (#19420).
    /// Single-page populations (`<= POLICY_READ_PAGE_ROWS`) return immediately
    /// with zero capture retention and zero token allocation.
    pub(super) fn finish_initial_page_at(
        &self,
        rows: Vec<SessionPolicyMatch>,
        errors: Vec<String>,
        complete: bool,
        now_ns: u64,
    ) -> (Vec<SessionPolicyMatch>, bool, Vec<String>, String) {
        if rows.len() <= POLICY_READ_PAGE_ROWS {
            let page_complete = complete && errors.is_empty();
            return (rows, page_complete, errors, String::new());
        }
        let mut remaining = VecDeque::from(rows);
        let page: Vec<_> = remaining.drain(..POLICY_READ_PAGE_ROWS).collect();
        let (seq, token) = self.next_token();
        let mut dropped = Vec::new();
        {
            let mut captures = self
                .captures
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Self::collect_expired_locked(&mut captures, now_ns, &mut dropped);
            Self::evict_lru_locked(&mut captures, &mut dropped);
            captures.insert(
                token.clone(),
                PolicyCapture {
                    remaining,
                    errors: errors.clone(),
                    complete,
                    created_at_ns: now_ns,
                    last_used_ns: now_ns,
                    seq,
                },
            );
        }
        drop(dropped);
        (page, false, errors, token)
    }

    /// Serve page 2+ strictly from the captured tail identified by `token`,
    /// removing the consumed token (single-use) and rotating to a fresh
    /// monotonic token whenever rows remain.
    pub(super) fn continue_page_at(
        &self,
        token: &str,
        now_ns: u64,
    ) -> (Vec<SessionPolicyMatch>, bool, Vec<String>, String) {
        let mut dropped = Vec::new();
        let result = {
            let mut captures = self
                .captures
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Self::collect_expired_locked(&mut captures, now_ns, &mut dropped);
            let Some(mut capture) = captures.remove(token) else {
                return (
                    Vec::new(),
                    false,
                    vec!["stale-capture".to_string()],
                    String::new(),
                );
            };
            let count = capture.remaining.len().min(POLICY_READ_PAGE_ROWS);
            let page: Vec<_> = capture.remaining.drain(..count).collect();
            let done = capture.remaining.is_empty();
            let complete = done && capture.complete && capture.errors.is_empty();
            let errors = if done {
                std::mem::take(&mut capture.errors)
            } else {
                capture.errors.clone()
            };
            let continuation = if !done {
                let (seq, next_token) = self.next_token();
                capture.last_used_ns = now_ns;
                capture.seq = seq;
                captures.insert(next_token.clone(), capture);
                next_token
            } else {
                dropped.push(capture);
                String::new()
            };
            (page, complete, errors, continuation)
        };
        drop(dropped);
        result
    }

    /// O(MAX_POLICY_CAPTURES) TTL prune; expired captures drop outside lock.
    pub(super) fn prune_expired_at(&self, now_ns: u64) {
        let mut dropped = Vec::new();
        {
            let mut captures = self
                .captures
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            Self::collect_expired_locked(&mut captures, now_ns, &mut dropped);
        }
        drop(dropped);
    }

    /// Reclaim all retained captures on teardown outside the lock while keeping
    /// `seq` strictly monotonic so pre-clear tokens can never alias later ones.
    pub(super) fn clear(&self) {
        let drained: Vec<PolicyCapture> = {
            let mut captures = self
                .captures
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            captures.drain().map(|(_, capture)| capture).collect()
        };
        drop(drained);
    }

    #[cfg(test)]
    pub(super) fn active_len(&self) -> usize {
        self.captures
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    #[cfg(test)]
    pub(super) fn advance_clock_ns(&self, delta_ns: u64) {
        self.clock_offset_ns.fetch_add(delta_ns, Ordering::Relaxed);
    }
}
