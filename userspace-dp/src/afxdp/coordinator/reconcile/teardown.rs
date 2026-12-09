//! #1328 Phase 2 — teardown phase.
//!
//! Pure code motion from the head of the pre-#1328 monolithic
//! `Coordinator::reconcile` body: preserve synced sessions + healthy
//! slow-path, call `stop_inner(false)`, then — only when a rebind will
//! actually follow on the same queue set — sleep 500ms if there were
//! live workers (mlx5 zero-copy queue teardown is not synchronously
//! reusable; EBUSY guard for back-to-back snapshot refreshes).
//!
//! #2522: the quiesce is now gated on `will_rebind` (the reconcile is
//! applying a snapshot) IN ADDITION to `had_live_workers`. A teardown
//! that is not followed by a bind — the `no_snapshot` / shutdown path —
//! never rebinds the queues, so the 500ms quiesce was pure dead
//! latency there. Gating it on `will_rebind` removes that stall while
//! keeping the EBUSY guard exactly where a back-to-back rebind needs
//! it. Under `cfg(test)` the quiesce is RECORDED on the per-instance
//! `Coordinator::last_quiesce_ms` field and the real `thread::sleep`
//! is skipped, so a unit test proves the gate against ITS OWN
//! coordinator (no process-global state, no cross-test race) and the
//! suite stays fast.
use super::PreservedReconcileState;
use super::super::Coordinator;
use std::time::Duration;

/// The mlx5 zero-copy teardown quiesce. Real builds sleep; tests
/// record the request on `Coordinator::last_quiesce_ms` and skip the
/// sleep.
const TEARDOWN_QUIESCE: Duration = Duration::from_millis(500);

/// Apply the teardown quiesce. In a real build this sleeps; under
/// `cfg(test)` it records the requested duration on the coordinator's
/// own `last_quiesce_ms` field (per-instance — no shared global) and
/// returns immediately so the suite is fast.
#[inline]
fn quiesce(coord: &mut Coordinator, d: Duration) {
    #[cfg(test)]
    {
        coord.last_quiesce_ms = coord
            .last_quiesce_ms
            .saturating_add(d.as_millis() as u64);
    }
    #[cfg(not(test))]
    {
        let _ = coord;
        std::thread::sleep(d);
    }
}

/// `will_rebind` is true when the reconcile is applying a snapshot and
/// will therefore re-bind the XSK on (potentially) the same queue set
/// — the only case where the mlx5 EBUSY quiesce is load-bearing. A
/// teardown with no following bind (`no_snapshot` / shutdown) passes
/// `false` and skips the quiesce.
pub(super) fn tear_down(coord: &mut Coordinator, will_rebind: bool) -> PreservedReconcileState {
    let had_live_workers = !coord.workers.records().is_empty();
    // #8157: the synced-session set is NO LONGER captured here. It used to be
    // cloned before `stop_inner(false)` and replayed at bringup, which left a
    // window: an entry landing in the shared map between this point and the
    // replay was absent from the captured Vec, never published to the new
    // session map, and never replayed — while still being answered to Go as
    // installed. The replay now reads the live map at replay time instead, so
    // a late arrival is included by construction — and since #7209 took
    // `sync_session` off the `ServerState` mutex, a late arrival is something
    // that can actually happen rather than a hypothetical. Safe because
    // `stop_inner(false)` does NOT clear `sessions.synced` (the clear is gated
    // on `clear_synced_state`, which only full shutdown passes), so the map
    // survives the teardown intact — see #6652, whose own regression note is
    // "stop_inner(false) replaced the workers and bring-up replayed nothing,
    // while the shared map still held them".
    // #1873 R-D (AGY code r3): capture the tunnel-owner map and the
    // installed flag BEFORE stop_inner defaults coord.forwarding and
    // coord.validation — apply_snapshot's remap purge diffs against
    // these, not the (post-teardown empty) live state.
    let tunnel_owners: Vec<(u16, String)> = coord
        .forwarding
        .tunnel_endpoints
        .iter()
        .map(|(id, ep)| (*id, ep.interface.clone()))
        .collect();
    let snapshot_was_installed = coord.validation.snapshot_installed;
    // Keep a healthy slow-path reinjector across back-to-back reconciles that
    // will rebind (`will_rebind == true`). The userspace helper can receive
    // multiple snapshot refreshes during HA role changes; recreating
    // fixed-name TUNs on every reconcile can race with teardown and leave the
    // new owner without xpf-usp0/xpf-usp1/xpf-usp2. Preserve ONLY when
    // `will_rebind` is true AND every outlet worker is still active (#19238,
    // #19323) so a `NoSnapshot`/shutdown teardown (`will_rebind == false`) or
    // dead q0/q1/reply writer always retires and joins its slow-path workers.
    let slow_path = if will_rebind {
        coord.slow_path.as_ref().and_then(|slow| {
            if slow.status().active
                && slow.adjudicated_status().active
                && slow.delegated_status().active
                && slow.host_reply_status().active
            {
                Some(slow.clone())
            } else {
                None
            }
        })
    } else {
        None
    };
    coord.stop_inner_with_slow_path(false, slow_path.is_some());
    if had_live_workers && will_rebind {
        // Zero-copy queue teardown is not synchronously reusable on
        // mlx5. A short quiesce avoids EBUSY when a later snapshot
        // refresh rebuilds the same queue set immediately after
        // shutdown. #2522: skipped when no rebind follows (the
        // `no_snapshot` / shutdown teardown), where it was pure dead
        // latency. Counted in `reconcile_quiesce_count` (an internal /
        // test counter — not wired to any status surface).
        coord.reconcile_quiesce_count = coord.reconcile_quiesce_count.saturating_add(1);
        quiesce(coord, TEARDOWN_QUIESCE);
    }
    PreservedReconcileState {
        slow_path,
        tunnel_owners,
        snapshot_was_installed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slowpath::SlowPathReinjector;
    use std::sync::Arc;

    /// #19238: `tear_down` preserves `slow_path` only when all outlet workers
    /// (including isolated `Adjudicated` q0 and `Delegated` q1) remain active;
    /// a dead adjudicated or delegated worker must not be preserved across a
    /// reconcile.
    #[test]
    fn tear_down_drops_slow_path_when_adjudicated_or_delegated_inactive_19238() {
        // Healthy reinjector (all outlets active) on a rebind reconcile: preserved.
        let mut coord = Coordinator::new();
        coord.slow_path = Some(Arc::new(SlowPathReinjector::new_without_worker(1500)));
        let preserved = tear_down(&mut coord, true);
        assert!(
            preserved.slow_path.is_some(),
            "healthy reinjector with all outlets active must be preserved"
        );

        // Dead Adjudicated (q0) worker: must NOT be preserved.
        let mut coord = Coordinator::new();
        let dead_adj = Arc::new(SlowPathReinjector::new_without_worker(1500));
        dead_adj.force_adjudicated_active_for_test(false);
        coord.slow_path = Some(dead_adj);
        let preserved = tear_down(&mut coord, true);
        assert!(
            preserved.slow_path.is_none(),
            "reinjector with dead adjudicated worker must not be preserved (#19238)"
        );

        // Dead Delegated (q1) worker: must NOT be preserved.
        let mut coord = Coordinator::new();
        let dead_del = Arc::new(SlowPathReinjector::new_without_worker(1500));
        dead_del.force_delegated_active_for_test(false);
        coord.slow_path = Some(dead_del);
        let preserved = tear_down(&mut coord, true);
        assert!(
            preserved.slow_path.is_none(),
            "reinjector with dead delegated worker must not be preserved (#19238)"
        );
    }

    /// #19323 fail-on-revert: `Coordinator::stop_inner` and non-preserving
    /// `tear_down` MUST synchronously stop and join all 4 slow-path workers
    /// EVEN WHEN a concurrent 9506 socket thread still holds a cloned
    /// `Arc<SlowPathReinjector>` from `reinject_target.load_full()`, and
    /// update `slow_path_status()` / `slow_path_delegated_status()` to report
    /// `active == false`. Conversely, preserving `tear_down` (`will_rebind ==
    /// true`) on a healthy reinjector MUST leave all 4 workers running.
    #[test]
    fn stop_inner_joins_retired_slowpath_even_with_held_arc_19323() {
        use crate::slowpath_reinject_9506::ReinjectCore;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Case 1: `stop_inner` retires slow_path and joins all 4 workers even
        // while an external `Arc<SlowPathReinjector>` clone is still held.
        let live_workers = Arc::new(AtomicUsize::new(0));
        let (reinjector, _r0, _r1, _r2, _r3) = SlowPathReinjector::new_with_pipe_workers_for_test(
            1500,
            ReinjectCore::new_shared(),
            live_workers.clone(),
        );
        let shared = Arc::new(reinjector);
        let held_by_socket_thread = Arc::clone(&shared);
        let mut coord = Coordinator::new();
        coord.slow_path = Some(shared);
        coord.publish_reinject_target();
        assert_eq!(live_workers.load(Ordering::SeqCst), 4);

        coord.stop_inner(false);
        assert!(coord.slow_path.is_none());
        assert!(coord.reinject_target.load_full().is_none());
        assert_eq!(
            live_workers.load(Ordering::SeqCst),
            0,
            "stop_inner must synchronously join retired slow-path workers even while an external Arc is held (#19323)"
        );
        assert!(
            !coord.slow_path_status().active,
            "post-shutdown slow_path_status() must report active=false (#19323)"
        );
        assert!(
            !coord.slow_path_delegated_status().active,
            "post-shutdown slow_path_delegated_status() must report active=false (#19323)"
        );
        drop(held_by_socket_thread);

        // Case 2: preserving `tear_down` (`will_rebind = true`) on a healthy
        // reinjector keeps all 4 workers alive; non-preserving `tear_down`
        // (dead outlet) joins them synchronously even with a held external Arc.
        let live_workers = Arc::new(AtomicUsize::new(0));
        let (reinjector, _r0, _r1, _r2, _r3) = SlowPathReinjector::new_with_pipe_workers_for_test(
            1500,
            ReinjectCore::new_shared(),
            live_workers.clone(),
        );
        let shared = Arc::new(reinjector);
        let held_by_socket_thread = Arc::clone(&shared);
        let mut coord = Coordinator::new();
        coord.slow_path = Some(shared);
        let preserved = tear_down(&mut coord, true);
        assert!(preserved.slow_path.is_some());
        assert_eq!(
            live_workers.load(Ordering::SeqCst),
            4,
            "preserving tear_down must keep healthy slow-path workers running (#19323)"
        );

        // Now mark one outlet dead and re-run tear_down: must NOT preserve and
        // MUST synchronously join all 4 workers despite `held_by_socket_thread`.
        coord.slow_path = preserved.slow_path;
        coord
            .slow_path
            .as_ref()
            .unwrap()
            .force_adjudicated_active_for_test(false);
        let retired = tear_down(&mut coord, true);
        assert!(retired.slow_path.is_none());
        assert_eq!(
            live_workers.load(Ordering::SeqCst),
            0,
            "non-preserving tear_down must synchronously join slow-path workers even while an external Arc is held (#19323)"
        );
        assert!(!coord.slow_path_status().active);
        assert!(!coord.slow_path_delegated_status().active);
        drop(held_by_socket_thread);
    }

    /// #19323 fail-on-revert: a `NoSnapshot` / shutdown teardown
    /// (`tear_down(&mut coord, false)` and `Coordinator::reconcile(None, ...)`)
    /// MUST NOT preserve `slow_path` and MUST synchronously stop and join all 4
    /// slow-path worker threads even while a concurrent 9506 socket thread
    /// holds a cloned `Arc<SlowPathReinjector>`.
    #[test]
    fn tear_down_no_rebind_joins_slowpath_even_with_held_arc_19323() {
        use crate::slowpath_reinject_9506::ReinjectCore;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // Direct `tear_down(&mut coord, false)` with healthy reinjector + held Arc.
        let live_workers = Arc::new(AtomicUsize::new(0));
        let (reinjector, _r0, _r1, _r2, _r3) = SlowPathReinjector::new_with_pipe_workers_for_test(
            1500,
            ReinjectCore::new_shared(),
            live_workers.clone(),
        );
        let shared = Arc::new(reinjector);
        let held_by_socket_thread = Arc::clone(&shared);
        let mut coord = Coordinator::new();
        coord.slow_path = Some(shared);
        coord.publish_reinject_target();
        assert_eq!(live_workers.load(Ordering::SeqCst), 4);

        let preserved = tear_down(&mut coord, false);
        assert!(
            preserved.slow_path.is_none(),
            "will_rebind=false tear_down must not preserve slow_path (#19323)"
        );
        assert_eq!(
            live_workers.load(Ordering::SeqCst),
            0,
            "will_rebind=false tear_down must synchronously join all 4 workers even with a held external Arc (#19323)"
        );
        assert!(!coord.slow_path_status().active);
        assert!(!coord.slow_path_delegated_status().active);
        drop(held_by_socket_thread);

        // Full `Coordinator::reconcile(None, ...)` (NoSnapshot path) with held Arc.
        let live_workers = Arc::new(AtomicUsize::new(0));
        let (reinjector, _r0, _r1, _r2, _r3) = SlowPathReinjector::new_with_pipe_workers_for_test(
            1500,
            ReinjectCore::new_shared(),
            live_workers.clone(),
        );
        let shared = Arc::new(reinjector);
        let held_by_socket_thread = Arc::clone(&shared);
        let mut coord = Coordinator::new();
        coord.slow_path = Some(shared);
        coord.publish_reinject_target();
        assert_eq!(live_workers.load(Ordering::SeqCst), 4);

        coord
            .reconcile(None, &mut [], 0)
            .expect("reconcile(None) must succeed");
        assert!(coord.slow_path.is_none());
        assert!(coord.reinject_target.load_full().is_none());
        assert_eq!(
            live_workers.load(Ordering::SeqCst),
            0,
            "reconcile(None) must synchronously join all 4 workers even with a held external Arc (#19323)"
        );
        assert!(!coord.slow_path_status().active);
        assert!(!coord.slow_path_delegated_status().active);
        drop(held_by_socket_thread);
    }
}
