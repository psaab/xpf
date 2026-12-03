package cluster

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// barrierPeerSyncSource19181 pauses confirmNeverSeenIfDue inside its first
// peerSyncFreshLocked probe (under m.mu, after the timer generation / stopped
// guard has passed and m.neverSeenTimer has been cleared). It lets a test
// deterministically park Manager.Stop() or UpdateConfig() on m.mu.Lock() and
// verify that no absence confirmation, election, event emission, history write,
// degraded timer arm, or unkeyed-grace persistence can happen after Stop()
// (or UpdateConfig) returns (#19181).
type barrierPeerSyncSource19181 struct {
	enteredOnce sync.Once
	releaseOnce sync.Once
	entered     chan struct{}
	release     chan struct{}
	calls       atomic.Int64
}

func newBarrierPeerSyncSource19181() *barrierPeerSyncSource19181 {
	return &barrierPeerSyncSource19181{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (b *barrierPeerSyncSource19181) unblock() {
	b.releaseOnce.Do(func() { close(b.release) })
}

func (b *barrierPeerSyncSource19181) IsConnected() bool { return true }
func (b *barrierPeerSyncSource19181) LastPeerReceiveAge() (time.Duration, bool) {
	return 0, true
}
func (b *barrierPeerSyncSource19181) TransferChannelGen() uint64 { return 0 }
func (b *barrierPeerSyncSource19181) PeerRecentlyActiveWithinSilenceWindow() bool {
	if b.calls.Add(1) == 1 {
		b.enteredOnce.Do(func() { close(b.entered) })
		<-b.release
	}
	return false
}

func countNeverSeenHistory19181(m *Manager) int {
	n := 0
	for _, ev := range m.history.Events(EventHeartbeat) {
		if ev.Message == "Peer never seen (timeout)" {
			n++
		}
	}
	return n
}

func drainClusterEvents19181(m *Manager) []ClusterEvent {
	var out []ClusterEvent
	for {
		select {
		case ev := <-m.Events():
			out = append(out, ev)
		default:
			return out
		}
	}
}

func assertNoFile19181(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Stat(path); err == nil {
		t.Fatalf("unexpected unkeyed-grace state file written at %s after Stop()", path)
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat %s: %v", path, err)
	}
}

// TestHandlePeerNeverSeenAfterStopNoOps19181 is the deterministic RED-on-revert
// guard for the direct-caller half of #19181: calling handlePeerNeverSeen()
// after Manager.Stop() must be a complete no-op — no peerConfirmedAbsent flip,
// no RG promotion, no ClusterEvent, no history entry, no unconfirmed-fence
// mark, and no unkeyed-authority grace expiry persistence.
func TestHandlePeerNeverSeenAfterStopNoOps19181(t *testing.T) {
	t.Run("ready_rg_does_not_promote_or_emit", func(t *testing.T) {
		t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
		shortenNeverSeenGrace(t, time.Hour)

		m := coldBootManager(t)
		m.SetRGReady(0, true, nil)
		drainClusterEvents19181(m)

		m.Stop()

		if suppressed := m.handlePeerNeverSeen(); suppressed {
			t.Fatal("handlePeerNeverSeen reported fresh-proof suppression on a stopped manager")
		}
		if peerConfirmedAbsent(m) {
			t.Fatal("handlePeerNeverSeen set peerConfirmedAbsent after Manager.Stop()")
		}
		if m.IsLocalPrimary(0) {
			t.Fatal("handlePeerNeverSeen promoted RG 0 after Manager.Stop()")
		}
		if evs := drainClusterEvents19181(m); len(evs) != 0 {
			t.Fatalf("handlePeerNeverSeen emitted ClusterEvents after Manager.Stop(): %+v", evs)
		}
		if n := countNeverSeenHistory19181(m); n != 0 {
			t.Fatalf("handlePeerNeverSeen recorded %d never-seen history entries after Manager.Stop()", n)
		}
		m.mu.RLock()
		unconfirmedReason := m.fenceUnconfirmedReason
		m.mu.RUnlock()
		if unconfirmedReason != "" {
			t.Fatalf("handlePeerNeverSeen marked fenceUnconfirmedReason=%q after Manager.Stop()", unconfirmedReason)
		}
	})

	t.Run("unkeyed_grace_expired_does_not_persist", func(t *testing.T) {
		t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
		shortenNeverSeenGrace(t, time.Hour)

		baseWall := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		var wallOffsetNanos atomic.Int64
		var monoNanos atomic.Int64
		monoNanos.Store(int64(time.Second))
		t.Cleanup(SetUnkeyedAuthorityClocksForTesting(
			func() time.Time { return baseWall.Add(time.Duration(wallOffsetNanos.Load())) },
			func() int64 { return monoNanos.Load() },
		))

		var expiredAlarms atomic.Int64
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		m.SetUnkeyedGraceAlarmHook(func(rung string, raised bool, _ time.Time) {
			if rung == "expired" && raised {
				expiredAlarms.Add(1)
			}
		})
		cfg := makeConfig(makeRG(0, false, map[int]int{0: 200}))
		cfg.ControlInterface = "em0"
		m.UpdateConfig(cfg)
		m.SetRGReady(0, true, nil)
		drainClusterEvents19181(m)

		gracePath := unkeyedAuthorityGraceStatePath
		if _, err := os.Stat(gracePath); err != nil {
			t.Fatalf("setup: expected initial unkeyed-grace anchor at %s: %v", gracePath, err)
		}
		// Advance clocks past unkeyed-authority grace and remove the initial
		// anchor file so any post-Stop markUnkeyedAuthorityExpired persistence
		// is directly observable.
		advance := unkeyedAuthorityGrace + time.Minute
		wallOffsetNanos.Store(int64(advance))
		monoNanos.Add(int64(advance))
		if err := os.Remove(gracePath); err != nil {
			t.Fatalf("setup: remove anchor file: %v", err)
		}
		if m.unkeyedGrace.expired.Load() {
			t.Fatal("setup: unkeyedGrace.expired should still be false before election")
		}

		m.Stop()

		m.handlePeerNeverSeen()

		if m.unkeyedGrace.expired.Load() {
			t.Fatal("handlePeerNeverSeen marked unkeyed grace expired after Manager.Stop()")
		}
		if got := expiredAlarms.Load(); got != 0 {
			t.Fatalf("handlePeerNeverSeen fired %d unkeyed-grace expiry alarms after Manager.Stop()", got)
		}
		assertNoFile19181(t, gracePath)
		if peerConfirmedAbsent(m) {
			t.Fatal("handlePeerNeverSeen set peerConfirmedAbsent after Manager.Stop()")
		}
		if n := countNeverSeenHistory19181(m); n != 0 {
			t.Fatalf("handlePeerNeverSeen recorded %d never-seen history entries after Manager.Stop()", n)
		}
	})

	t.Run("seen_alive_does_not_timeout_after_stop", func(t *testing.T) {
		t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
		shortenNeverSeenGrace(t, time.Hour)

		m := coldBootManager(t)
		m.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:    1,
			ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 250, Weight: 255, State: uint8(StatePrimary)},
			},
		})
		m.SetRGReady(0, true, nil)
		drainClusterEvents19181(m)

		m.Stop()

		m.handlePeerNeverSeen()
		m.handlePeerTimeout()

		m.mu.RLock()
		peerAlive := m.peerAlive
		m.mu.RUnlock()
		if !peerAlive {
			t.Fatal("handlePeerNeverSeen/handlePeerTimeout cleared peerAlive after Manager.Stop()")
		}
		if m.IsLocalPrimary(0) {
			t.Fatal("handlePeerNeverSeen/handlePeerTimeout promoted RG 0 after Manager.Stop()")
		}
		if evs := drainClusterEvents19181(m); len(evs) != 0 {
			t.Fatalf("emitted ClusterEvents after Manager.Stop(): %+v", evs)
		}
	})
}

// TestConfirmNeverSeenCallbackFencedAgainstStop19181 is the deterministic
// RED-on-revert guard for #19181's unlock-reacquire race in
// confirmNeverSeenIfDue. When the timer callback is already in flight while
// Manager.Stop() runs, holding m.mu across the guard check and
// handlePeerNeverSeenLocked guarantees happens-before ordering: either Stop()
// wins m.mu first (callback bails with zero side effects) or the callback wins
// m.mu first (callback finishes completely BEFORE Stop() acquires m.mu and
// returns, and Stop() cancels any degraded timer armed by the election). In
// neither case can any state mutation, ClusterEvent, history entry, leaked
// timer, or unkeyed-grace persistence occur after Stop() returns.
func TestConfirmNeverSeenCallbackFencedAgainstStop19181(t *testing.T) {
	t.Run("inflight_callback_no_post_stop_effects", func(t *testing.T) {
		t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
		shortenNeverSeenGrace(t, 20*time.Millisecond)

		src := newBarrierPeerSyncSource19181()
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		t.Cleanup(src.unblock) // LIFO: unblocks before m.Stop if an early t.Fatal fires
		m.setPeerSyncSourceForTesting(src)

		cfg := makeConfig(
			makeRG(0, false, map[int]int{0: 200}),
			makeRG(1, false, map[int]int{0: 200}),
		)
		cfg.ControlInterface = "em0"
		m.UpdateConfig(cfg)
		m.mu.Lock()
		m.degradedPromoteTimeout = 200 * time.Millisecond
		m.groups[1].ReadinessReasons = []string{"dataplane not ready"}
		m.mu.Unlock()
		m.SetRGReady(0, true, nil)
		drainClusterEvents19181(m)

		select {
		case <-src.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for never-seen timer callback to enter peerSyncFreshLocked")
		}

		stopDone := make(chan struct{})
		go func() {
			m.Stop()
			close(stopDone)
		}()

		// Give Stop() time to park on m.mu.Lock(); it must not return while
		// the callback is still inside the critical section.
		select {
		case <-stopDone:
			t.Fatal("Manager.Stop() returned while never-seen callback was still in flight")
		case <-time.After(20 * time.Millisecond):
		}

		src.unblock()

		select {
		case <-stopDone:
		case <-time.After(3 * time.Second):
			t.Fatal("Manager.Stop() did not return after releasing never-seen callback")
		}

		// Snapshot immediately upon Manager.Stop() return.
		_ = drainClusterEvents19181(m)
		histAtStop := countNeverSeenHistory19181(m)
		primary0AtStop := m.IsLocalPrimary(0)
		absentAtStop := peerConfirmedAbsent(m)

		// Give any un-fenced post-Stop continuation (pre-#19181 unlock window)
		// ample time to run and mutate state after Stop() returned.
		time.Sleep(100 * time.Millisecond)

		if evs := drainClusterEvents19181(m); len(evs) != 0 {
			t.Fatalf("ClusterEvents emitted AFTER Manager.Stop() returned: %+v", evs)
		}
		if got := countNeverSeenHistory19181(m); got != histAtStop {
			t.Fatalf("never-seen history changed AFTER Manager.Stop() returned: atStop=%d after=%d", histAtStop, got)
		}
		if got := m.IsLocalPrimary(0); got != primary0AtStop {
			t.Fatalf("RG 0 primary state changed AFTER Manager.Stop() returned: atStop=%v after=%v", primary0AtStop, got)
		}
		if got := peerConfirmedAbsent(m); got != absentAtStop {
			t.Fatalf("peerConfirmedAbsent changed AFTER Manager.Stop() returned: atStop=%v after=%v", absentAtStop, got)
		}
		m.mu.RLock()
		leakedDegraded := m.groups[1].degradedTimer != nil
		leakedNeverSeen := m.neverSeenTimer != nil
		m.mu.RUnlock()
		if leakedDegraded {
			t.Fatal("RG 1 degradedTimer armed AFTER Manager.Stop() returned (leaked timer)")
		}
		if leakedNeverSeen {
			t.Fatal("neverSeenTimer armed AFTER Manager.Stop() returned (leaked timer)")
		}
		if got := src.calls.Load(); got != 1 {
			t.Fatalf("expected single peerSyncFreshLocked probe under one m.mu section, got %d", got)
		}
	})

	t.Run("inflight_callback_no_post_stop_unkeyed_persistence", func(t *testing.T) {
		t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
		shortenNeverSeenGrace(t, 20*time.Millisecond)

		baseWall := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		var wallOffsetNanos atomic.Int64
		var monoNanos atomic.Int64
		monoNanos.Store(int64(time.Second))
		t.Cleanup(SetUnkeyedAuthorityClocksForTesting(
			func() time.Time { return baseWall.Add(time.Duration(wallOffsetNanos.Load())) },
			func() int64 { return monoNanos.Load() },
		))

		var expiredAlarms atomic.Int64
		src := newBarrierPeerSyncSource19181()
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		t.Cleanup(src.unblock) // LIFO: unblocks before m.Stop if an early t.Fatal fires
		m.setPeerSyncSourceForTesting(src)
		m.SetUnkeyedGraceAlarmHook(func(rung string, raised bool, _ time.Time) {
			if rung == "expired" && raised {
				expiredAlarms.Add(1)
			}
		})

		cfg := makeConfig(makeRG(0, false, map[int]int{0: 200}))
		cfg.ControlInterface = "em0"
		m.UpdateConfig(cfg)
		m.SetRGReady(0, true, nil)
		drainClusterEvents19181(m)

		gracePath := unkeyedAuthorityGraceStatePath
		select {
		case <-src.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for never-seen timer callback")
		}

		// Expire the unkeyed grace before releasing the callback so that
		// electSingleNode -> UnkeyedAuthorityExpired triggers
		// markUnkeyedAuthorityExpired + persistUnkeyedAuthorityLocked.
		advance := unkeyedAuthorityGrace + time.Minute
		wallOffsetNanos.Store(int64(advance))
		monoNanos.Add(int64(advance))

		stopDone := make(chan struct{})
		go func() {
			m.Stop()
			close(stopDone)
		}()
		select {
		case <-stopDone:
			t.Fatal("Manager.Stop() returned while never-seen callback was still in flight")
		case <-time.After(20 * time.Millisecond):
		}

		src.unblock()
		select {
		case <-stopDone:
		case <-time.After(3 * time.Second):
			t.Fatal("Manager.Stop() did not return after releasing never-seen callback")
		}

		// Snapshot and clear disk file immediately upon Stop() return.
		expiredAtStop := m.unkeyedGrace.expired.Load()
		alarmsAtStop := expiredAlarms.Load()
		_ = os.Remove(gracePath)

		time.Sleep(100 * time.Millisecond)

		if got := m.unkeyedGrace.expired.Load(); got != expiredAtStop {
			t.Fatalf("unkeyedGrace.expired flipped AFTER Manager.Stop() returned: atStop=%v after=%v", expiredAtStop, got)
		}
		if got := expiredAlarms.Load(); got != alarmsAtStop {
			t.Fatalf("unkeyed-grace expiry alarm fired AFTER Manager.Stop() returned: atStop=%d after=%d", alarmsAtStop, got)
		}
		assertNoFile19181(t, gracePath)
		if got := src.calls.Load(); got != 1 {
			t.Fatalf("expected single peerSyncFreshLocked probe under one m.mu section, got %d", got)
		}
	})

	t.Run("stopped_before_callback_acquires_lock_no_side_effects", func(t *testing.T) {
		t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
		shortenNeverSeenGrace(t, time.Hour)

		m := coldBootManager(t)
		m.SetRGReady(0, true, nil)
		drainClusterEvents19181(m)

		m.mu.RLock()
		preStopGen := m.neverSeenTimerGen
		m.mu.RUnlock()

		m.Stop()

		// Simulate an already-fired AfterFunc goroutine that wakes on m.mu
		// after Manager.Stop() has released it.
		m.confirmNeverSeenIfDue(preStopGen)

		if peerConfirmedAbsent(m) {
			t.Fatal("stale confirmNeverSeenIfDue set peerConfirmedAbsent after Manager.Stop()")
		}
		if m.IsLocalPrimary(0) {
			t.Fatal("stale confirmNeverSeenIfDue promoted RG 0 after Manager.Stop()")
		}
		if evs := drainClusterEvents19181(m); len(evs) != 0 {
			t.Fatalf("stale confirmNeverSeenIfDue emitted ClusterEvents after Manager.Stop(): %+v", evs)
		}
		if n := countNeverSeenHistory19181(m); n != 0 {
			t.Fatalf("stale confirmNeverSeenIfDue recorded %d never-seen history entries after Manager.Stop()", n)
		}
	})

	t.Run("inflight_callback_fenced_against_update_config_disarm", func(t *testing.T) {
		t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
		shortenNeverSeenGrace(t, 20*time.Millisecond)

		src := newBarrierPeerSyncSource19181()
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		t.Cleanup(src.unblock) // LIFO: unblocks before m.Stop if an early t.Fatal fires
		m.setPeerSyncSourceForTesting(src)

		cfg := makeConfig(makeRG(0, false, map[int]int{0: 200}))
		cfg.ControlInterface = "em0"
		m.UpdateConfig(cfg)
		m.SetRGReady(0, true, nil)

		select {
		case <-src.entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for never-seen timer callback")
		}

		// Removing ControlInterface disarms the never-seen clock and advances
		// neverSeenTimerGen. Under the pre-#19181 unlock-reacquire window,
		// UpdateConfig slipped into the gap and returned while the stale
		// callback then entered handlePeerNeverSeen (which checks neither gen
		// nor controlInterface) and recorded "Peer never seen (timeout)" on a
		// standalone manager.
		updateDone := make(chan struct{})
		go func() {
			standalone := makeConfig(makeRG(0, false, map[int]int{0: 200}))
			standalone.ControlInterface = ""
			m.UpdateConfig(standalone)
			close(updateDone)
		}()
		select {
		case <-updateDone:
			t.Fatal("UpdateConfig() returned while never-seen callback was still in flight")
		case <-time.After(20 * time.Millisecond):
		}

		src.unblock()
		select {
		case <-updateDone:
		case <-time.After(3 * time.Second):
			t.Fatal("UpdateConfig did not return after releasing never-seen callback")
		}

		absentAtUpdate := peerConfirmedAbsent(m)
		histAtUpdate := countNeverSeenHistory19181(m)

		time.Sleep(100 * time.Millisecond)

		if got := peerConfirmedAbsent(m); got != absentAtUpdate {
			t.Fatalf("peerConfirmedAbsent flipped AFTER UpdateConfig disarmed clock: atUpdate=%v after=%v", absentAtUpdate, got)
		}
		if got := countNeverSeenHistory19181(m); got != histAtUpdate {
			t.Fatalf("never-seen history changed AFTER UpdateConfig disarmed clock: atUpdate=%d after=%d", histAtUpdate, got)
		}
		if got := src.calls.Load(); got != 1 {
			t.Fatalf("expected single peerSyncFreshLocked probe under one m.mu section, got %d", got)
		}
	})
}

// TestNeverSeenTimerStillPromotesWhenNotStopped19181 is the positive control:
// when Manager.Stop() is not called, the never-seen timer still fires, marks
// peerConfirmedAbsent, promotes the ready RG to primary, emits a ClusterEvent,
// and records "Peer never seen (timeout)" in heartbeat history.
func TestNeverSeenTimerStillPromotesWhenNotStopped19181(t *testing.T) {
	t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
	shortenNeverSeenGrace(t, 40*time.Millisecond)

	m := coldBootManager(t)
	t.Cleanup(m.Stop)
	m.SetRGReady(0, true, nil)
	drainClusterEvents19181(m)

	if !waitPeerConfirmedAbsent(t, m, 3*time.Second) {
		t.Fatal("never-seen timer did not confirm peer absent when manager was running")
	}
	if !m.IsLocalPrimary(0) {
		t.Fatal("ready RG 0 did not promote to primary after never-seen confirmation")
	}
	if n := countNeverSeenHistory19181(m); n != 1 {
		t.Fatalf("expected 1 never-seen history entry, got %d", n)
	}
	promoted := false
	for _, ev := range drainClusterEvents19181(m) {
		if ev.GroupID == 0 && ev.NewState == StatePrimary {
			promoted = true
		}
	}
	if !promoted {
		t.Fatal("expected primary promotion ClusterEvent for RG 0")
	}
}

// TestHandlePeerTimeoutStopDuringFenceWait19181 is the deterministic
// RED-on-revert guard for the unlocked fence-wait windows inside
// handlePeerTimeout() (#19181): when Manager.Stop() runs while
// handlePeerTimeout has released m.mu for awaitPeerFenceLocked or
// peerFenceFn, re-acquiring m.mu must observe m.stopped and return without
// running electSingleNode, running runElection (which could re-arm
// rg.degradedTimer), emitting ClusterEvents, or writing post-Stop EventFence
// history.
func TestHandlePeerTimeoutStopDuringFenceWait19181(t *testing.T) {
	t.Run("confirmed_fence_proceed_does_not_elect_after_stop", func(t *testing.T) {
		t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
		shortenNeverSeenGrace(t, time.Hour)

		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		cfg := makeConfig(makeRG(0, false, map[int]int{0: 200, 1: 250}))
		cfg.ControlInterface = "em0"
		cfg.PeerFencing = PeerFencingDisableRGConfirmed
		m.UpdateConfig(cfg)
		m.SetRGReady(0, true, nil)
		m.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:    1,
			ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 250, Weight: 255, State: uint8(StatePrimary)},
			},
		})
		if m.IsLocalPrimary(0) {
			t.Fatal("setup: RG 0 should be secondary while peer is primary")
		}
		drainClusterEvents19181(m)

		entered := make(chan struct{})
		release := make(chan struct{})
		m.SetPeerFenceConfirmFunc(func(_ time.Duration) (FenceAck, error) {
			close(entered)
			<-release
			return FenceAck{Status: FenceAckOK, RGsFenced: 1, RGsTotal: 1}, nil
		})

		timeoutDone := make(chan struct{})
		go func() {
			m.handlePeerTimeout()
			close(timeoutDone)
		}()

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for handlePeerTimeout to enter peerFenceConfirmFn")
		}

		// Stop completes while handlePeerTimeout has released m.mu.
		m.Stop()
		drainClusterEvents19181(m)
		fenceHistAtStop := len(m.history.Events(EventFence))

		close(release)
		select {
		case <-timeoutDone:
		case <-time.After(3 * time.Second):
			t.Fatal("handlePeerTimeout did not return after releasing fence confirm wait")
		}

		if m.IsLocalPrimary(0) {
			t.Fatal("handlePeerTimeout promoted RG 0 after Manager.Stop() during fence confirm wait")
		}
		if evs := drainClusterEvents19181(m); len(evs) != 0 {
			t.Fatalf("handlePeerTimeout emitted ClusterEvents after Manager.Stop(): %+v", evs)
		}
		if got := len(m.history.Events(EventFence)); got != fenceHistAtStop {
			t.Fatalf("awaitPeerFenceLocked recorded EventFence history AFTER Manager.Stop(): atStop=%d after=%d", fenceHistAtStop, got)
		}
		m.mu.RLock()
		unconfirmedReason := m.fenceUnconfirmedReason
		m.mu.RUnlock()
		if unconfirmedReason != "" {
			t.Fatalf("awaitPeerFenceLocked set fenceUnconfirmedReason=%q AFTER Manager.Stop()", unconfirmedReason)
		}
	})

	t.Run("confirmed_fence_abort_does_not_run_election_after_stop", func(t *testing.T) {
		t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
		shortenNeverSeenGrace(t, time.Hour)

		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		cfg := makeConfig(makeRG(0, false, map[int]int{0: 200, 1: 100}))
		cfg.ControlInterface = "em0"
		cfg.PeerFencing = PeerFencingDisableRGConfirmed
		m.UpdateConfig(cfg)
		m.mu.Lock()
		m.degradedPromoteTimeout = 200 * time.Millisecond
		m.groups[0].Weight = 200
		m.groups[0].ReadinessReasons = []string{"dataplane not ready"}
		m.mu.Unlock()
		// Initial peer heartbeat with peer primary so local stays secondary and
		// degradedTimer is not yet armed.
		m.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:    1,
			ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 250, Weight: 255, State: uint8(StatePrimary)},
			},
		})
		drainClusterEvents19181(m)

		entered := make(chan struct{})
		release := make(chan struct{})
		m.SetPeerFenceConfirmFunc(func(_ time.Duration) (FenceAck, error) {
			close(entered)
			<-release
			return FenceAck{}, errors.New("fence timeout")
		})

		timeoutDone := make(chan struct{})
		go func() {
			m.handlePeerTimeout()
			close(timeoutDone)
		}()

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for handlePeerTimeout to enter peerFenceConfirmFn")
		}

		// Peer heartbeat arrives during the unlocked fence wait with peer
		// secondary/lower-priority, setting m.peerAlive=true so
		// awaitPeerFenceLocked returns false (abort branch) and runElection
		// would arm rg.degradedTimer if not fenced by m.stopped.
		m.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:    1,
			ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			},
		})
		// Stop cancels the degradedTimer armed by the heartbeat above.
		m.Stop()
		drainClusterEvents19181(m)
		fenceHistAtStop := len(m.history.Events(EventFence))

		close(release)
		select {
		case <-timeoutDone:
		case <-time.After(3 * time.Second):
			t.Fatal("handlePeerTimeout did not return after releasing fence confirm wait")
		}

		m.mu.RLock()
		leakedDegraded := m.groups[0].degradedTimer != nil
		unconfirmedReason := m.fenceUnconfirmedReason
		m.mu.RUnlock()
		if leakedDegraded {
			t.Fatal("handlePeerTimeout abort branch re-armed rg.degradedTimer after Manager.Stop()")
		}
		if unconfirmedReason != "" {
			t.Fatalf("awaitPeerFenceLocked abort branch set fenceUnconfirmedReason=%q AFTER Manager.Stop()", unconfirmedReason)
		}
		if got := len(m.history.Events(EventFence)); got != fenceHistAtStop {
			t.Fatalf("awaitPeerFenceLocked abort branch recorded EventFence history AFTER Manager.Stop(): atStop=%d after=%d", fenceHistAtStop, got)
		}
		if evs := drainClusterEvents19181(m); len(evs) != 0 {
			t.Fatalf("handlePeerTimeout abort branch emitted ClusterEvents after Manager.Stop(): %+v", evs)
		}
	})

	t.Run("best_effort_fence_does_not_record_history_after_stop", func(t *testing.T) {
		t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(t.TempDir(), "unkeyed-authority-grace")))
		shortenNeverSeenGrace(t, time.Hour)

		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		cfg := makeConfig(makeRG(0, false, map[int]int{0: 200, 1: 250}))
		cfg.ControlInterface = "em0"
		cfg.PeerFencing = PeerFencingDisableRG
		m.UpdateConfig(cfg)
		m.SetRGReady(0, true, nil)
		m.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID:    1,
			ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 250, Weight: 255, State: uint8(StatePrimary)},
			},
		})

		entered := make(chan struct{})
		release := make(chan struct{})
		m.SetPeerFenceFunc(func() error {
			close(entered)
			<-release
			return nil
		})

		timeoutDone := make(chan struct{})
		go func() {
			m.handlePeerTimeout()
			close(timeoutDone)
		}()

		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for handlePeerTimeout to enter peerFenceFn")
		}

		m.Stop()
		fenceHistAtStop := len(m.history.Events(EventFence))

		close(release)
		select {
		case <-timeoutDone:
		case <-time.After(3 * time.Second):
			t.Fatal("handlePeerTimeout did not return after releasing peerFenceFn")
		}

		if got := len(m.history.Events(EventFence)); got != fenceHistAtStop {
			t.Fatalf("handlePeerTimeout recorded EventFence history AFTER Manager.Stop(): atStop=%d after=%d", fenceHistAtStop, got)
		}
	})
}
