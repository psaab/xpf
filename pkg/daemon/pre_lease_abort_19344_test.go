package daemon

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
)

func makeDaemonHookRelease19344(t *testing.T) (chan struct{}, func()) {
	t.Helper()
	ch := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(ch) }) }
	t.Cleanup(release)
	return ch, release
}

// #19344: a remote transfer-out whose owner-side pre-hook outlasts the
// requester's failoverAckTimeout (20s) — or whose abort goroutine beats the
// request goroutine to Manager.mu — must NOT demote the owner, arm a lease,
// or return nil (which would emit failoverAckApplied).
func TestPreLeaseAbortKeepsOwnerPrimary19344(t *testing.T) {
	t.Run("single-during-prehook", func(t *testing.T) {
		d := newBarrier8000Daemon(t, 0)
		t.Cleanup(d.cluster.Stop)
		ss := cluster.NewSessionSync("127.0.0.1:4785", "127.0.0.1:4785", nil)
		t.Cleanup(ss.Stop)
		d.wireSessionSyncFailoverCallbacks(ss)

		hookStarted := make(chan struct{})
		hookRelease, releaseHook := makeDaemonHookRelease19344(t)
		d.cluster.SetPreManualFailoverHook(func(int) error {
			close(hookStarted)
			<-hookRelease
			return nil
		})

		const reqID = uint64(19344)
		errCh := make(chan error, 1)
		go func() {
			errCh <- ss.OnRemoteFailover(0, reqID)
		}()

		select {
		case <-hookStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("pre-manual-failover hook did not start")
		}

		// Requester timed out at 20s and sent SendFailoverAbort while the
		// owner's pre-hook is still running (before any lease is armed).
		if err := ss.OnRemoteFailoverAbort(0, reqID); err != nil {
			t.Fatalf("OnRemoteFailoverAbort: %v", err)
		}
		releaseHook()

		var reqErr error
		select {
		case reqErr = <-errCh:
		case <-time.After(5 * time.Second):
			t.Fatal("OnRemoteFailover did not return after pre-hook release")
		}
		if !errors.Is(reqErr, cluster.ErrRemoteTransferOutAborted) {
			t.Fatalf("OnRemoteFailover err=%v, want ErrRemoteTransferOutAborted (returning nil would proceed toward failoverAckApplied, #19344)", reqErr)
		}
		if !d.cluster.IsLocalPrimary(0) {
			t.Fatal("owner demoted RG0 after pre-lease abort, leaving RG0 ownerless (#19344)")
		}
		if gs := d.cluster.GroupState(0); gs == nil || gs.ManualFailover {
			t.Fatalf("owner RG0 ManualFailover=%v, want false after pre-lease abort", gs != nil && gs.ManualFailover)
		}
		if d.cluster.RemoteTransferOutStillHeld([]int{0}, reqID) {
			t.Fatal("owner armed remote transfer-out lease for already-aborted reqID (#19344)")
		}
		if n := d.failoverActuations.armedCount(); n != 0 {
			t.Fatalf("%d actuation barrier(s) left armed after pre-lease abort", n)
		}
	})

	t.Run("single-reordered-before-prehook", func(t *testing.T) {
		d := newBarrier8000Daemon(t, 0)
		t.Cleanup(d.cluster.Stop)
		ss := cluster.NewSessionSync("127.0.0.1:4785", "127.0.0.1:4785", nil)
		t.Cleanup(ss.Stop)
		d.wireSessionSyncFailoverCallbacks(ss)

		var hookCalls atomic.Int32
		d.cluster.SetPreManualFailoverHook(func(int) error {
			hookCalls.Add(1)
			return nil
		})

		const reqID = uint64(19345)
		// Abort goroutine runs BEFORE OnRemoteFailover enters Manager.
		if err := ss.OnRemoteFailoverAbort(0, reqID); err != nil {
			t.Fatalf("OnRemoteFailoverAbort: %v", err)
		}
		if err := ss.OnRemoteFailover(0, reqID); !errors.Is(err, cluster.ErrRemoteTransferOutAborted) {
			t.Fatalf("OnRemoteFailover err=%v, want ErrRemoteTransferOutAborted for already-aborted reqID (#19344)", err)
		}
		if hookCalls.Load() != 0 {
			t.Fatalf("pre-hook ran %d time(s) for already-aborted reqID, want 0", hookCalls.Load())
		}
		if !d.cluster.IsLocalPrimary(0) {
			t.Fatal("owner demoted RG0 after reordered pre-lease abort")
		}
		if d.cluster.RemoteTransferOutStillHeld([]int{0}, reqID) {
			t.Fatal("owner armed lease after reordered pre-lease abort")
		}
		if n := d.failoverActuations.armedCount(); n != 0 {
			t.Fatalf("%d actuation barrier(s) left armed after reordered pre-lease abort", n)
		}
	})

	t.Run("batch-during-prehook", func(t *testing.T) {
		d := newBarrier8000Daemon(t, 1, 2)
		t.Cleanup(d.cluster.Stop)
		ss := cluster.NewSessionSync("127.0.0.1:4785", "127.0.0.1:4785", nil)
		t.Cleanup(ss.Stop)
		d.wireSessionSyncFailoverCallbacks(ss)

		hookStarted := make(chan struct{})
		hookRelease, releaseHook := makeDaemonHookRelease19344(t)
		var once sync.Once
		var hookCalls atomic.Int32
		d.cluster.SetPreManualFailoverHook(func(rgID int) error {
			hookCalls.Add(1)
			once.Do(func() { close(hookStarted) })
			<-hookRelease
			return nil
		})

		const reqID = uint64(19346)
		errCh := make(chan error, 1)
		go func() {
			errCh <- ss.OnRemoteFailoverBatch([]int{1, 2}, reqID)
		}()

		select {
		case <-hookStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("batch pre-manual-failover hook did not start")
		}

		if err := ss.OnRemoteFailoverAbortBatch([]int{1, 2}, reqID); err != nil {
			t.Fatalf("OnRemoteFailoverAbortBatch: %v", err)
		}
		releaseHook()

		var reqErr error
		select {
		case reqErr = <-errCh:
		case <-time.After(5 * time.Second):
			t.Fatal("OnRemoteFailoverBatch did not return after pre-hook release")
		}
		if !errors.Is(reqErr, cluster.ErrRemoteTransferOutAborted) {
			t.Fatalf("OnRemoteFailoverBatch err=%v, want ErrRemoteTransferOutAborted after pre-lease abort (#19344)", reqErr)
		}
		if hookCalls.Load() != 1 {
			t.Fatalf("batch pre-hook ran %d time(s), want 1 (aborted batch must skip remaining members)", hookCalls.Load())
		}
		for _, id := range []int{1, 2} {
			if !d.cluster.IsLocalPrimary(id) {
				t.Fatalf("owner demoted RG%d after batch pre-lease abort", id)
			}
			if gs := d.cluster.GroupState(id); gs == nil || gs.ManualFailover {
				t.Fatalf("owner RG%d ManualFailover=%v, want false", id, gs != nil && gs.ManualFailover)
			}
		}
		if d.cluster.RemoteTransferOutStillHeld([]int{1, 2}, reqID) {
			t.Fatal("owner armed batch lease after pre-lease abort")
		}
		if n := d.failoverActuations.armedCount(); n != 0 {
			t.Fatalf("%d actuation barrier(s) left armed after batch pre-lease abort", n)
		}
	})

	t.Run("batch-reordered-before-prehook", func(t *testing.T) {
		d := newBarrier8000Daemon(t, 1, 2)
		t.Cleanup(d.cluster.Stop)
		ss := cluster.NewSessionSync("127.0.0.1:4785", "127.0.0.1:4785", nil)
		t.Cleanup(ss.Stop)
		d.wireSessionSyncFailoverCallbacks(ss)

		var hookCalls atomic.Int32
		d.cluster.SetPreManualFailoverHook(func(int) error {
			hookCalls.Add(1)
			return nil
		})

		const reqID = uint64(19347)
		if err := ss.OnRemoteFailoverAbortBatch([]int{1, 2}, reqID); err != nil {
			t.Fatalf("OnRemoteFailoverAbortBatch: %v", err)
		}
		if err := ss.OnRemoteFailoverBatch([]int{1, 2}, reqID); !errors.Is(err, cluster.ErrRemoteTransferOutAborted) {
			t.Fatalf("OnRemoteFailoverBatch err=%v, want ErrRemoteTransferOutAborted for already-aborted reqID (#19344)", err)
		}
		if hookCalls.Load() != 0 {
			t.Fatalf("batch pre-hook ran %d time(s) for already-aborted reqID, want 0", hookCalls.Load())
		}
		for _, id := range []int{1, 2} {
			if !d.cluster.IsLocalPrimary(id) {
				t.Fatalf("owner demoted RG%d after reordered batch pre-lease abort", id)
			}
		}
		if n := d.failoverActuations.armedCount(); n != 0 {
			t.Fatalf("%d actuation barrier(s) left armed after reordered batch pre-lease abort", n)
		}
	})

	t.Run("positive-control-unaborted-demotes-arms-and-post-lease-abort-restores", func(t *testing.T) {
		// Single RG
		d := newBarrier8000Daemon(t, 0)
		t.Cleanup(d.cluster.Stop)
		ss := cluster.NewSessionSync("127.0.0.1:4785", "127.0.0.1:4785", nil)
		t.Cleanup(ss.Stop)
		d.wireSessionSyncFailoverCallbacks(ss)

		const singleReq = uint64(19348)
		if err := ss.OnRemoteFailover(0, singleReq); err != nil {
			t.Fatalf("unaborted OnRemoteFailover: %v", err)
		}
		if d.cluster.IsLocalPrimary(0) {
			t.Fatal("unaborted OnRemoteFailover did not demote RG0")
		}
		if !d.cluster.RemoteTransferOutStillHeld([]int{0}, singleReq) {
			t.Fatal("unaborted OnRemoteFailover did not arm remote transfer-out lease")
		}
		if err := ss.OnRemoteFailoverAbort(0, singleReq); err != nil {
			t.Fatalf("post-lease OnRemoteFailoverAbort: %v", err)
		}
		if !d.cluster.IsLocalPrimary(0) {
			t.Fatal("post-lease OnRemoteFailoverAbort did not restore RG0 primary")
		}

		// Batch RGs
		db := newBarrier8000Daemon(t, 1, 2)
		t.Cleanup(db.cluster.Stop)
		ssb := cluster.NewSessionSync("127.0.0.1:4785", "127.0.0.1:4785", nil)
		t.Cleanup(ssb.Stop)
		db.wireSessionSyncFailoverCallbacks(ssb)

		const batchReq = uint64(19349)
		if err := ssb.OnRemoteFailoverBatch([]int{1, 2}, batchReq); err != nil {
			t.Fatalf("unaborted OnRemoteFailoverBatch: %v", err)
		}
		for _, id := range []int{1, 2} {
			if db.cluster.IsLocalPrimary(id) {
				t.Fatalf("unaborted OnRemoteFailoverBatch did not demote RG%d", id)
			}
		}
		if !db.cluster.RemoteTransferOutStillHeld([]int{1, 2}, batchReq) {
			t.Fatal("unaborted OnRemoteFailoverBatch did not arm remote transfer-out leases")
		}
		if err := ssb.OnRemoteFailoverAbortBatch([]int{1, 2}, batchReq); err != nil {
			t.Fatalf("post-lease OnRemoteFailoverAbortBatch: %v", err)
		}
		for _, id := range []int{1, 2} {
			if !db.cluster.IsLocalPrimary(id) {
				t.Fatalf("post-lease OnRemoteFailoverAbortBatch did not restore RG%d primary", id)
			}
		}
	})
}
