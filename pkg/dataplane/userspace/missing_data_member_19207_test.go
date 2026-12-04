package userspace

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf"
)

// #19207: observeDataMembers runs on its own lightweight memberObsLoop
// goroutine under the leaf lock memberObsMu, decoupled from m.mu and
// statusLoop's helper round-trip stalls.

func memberObsIntervalForTest19207(t *testing.T, d time.Duration) {
	t.Helper()
	old := memberObsInterval
	memberObsInterval = d
	t.Cleanup(func() { memberObsInterval = old })
}

func stopAndJoinStatusLoop19207(t *testing.T, m *Manager) {
	t.Helper()
	t.Cleanup(func() {
		m.mu.Lock()
		cancel, done := m.syncCancel, m.syncDone
		m.syncCancel = nil
		m.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if done != nil {
			<-done
		}
	})
}

// Holding m.mu across a simulated multi-second helper round-trip (>
// memberVerdictMaxAge) must NEVER stall memberObsLoop or expire the XDP shim
// verdict into a false "unverified: no observation in the last 3s".
func TestMemberObsContinuesWhileMuHeldAcrossHelperStall19207(t *testing.T) {
	// Keep statusLoop parked on a long interval so ONLY memberObsLoop drives
	// observations (statusLoop is also blocked behind m.mu anyway).
	statusLoopIntervalForTest18707(t, time.Hour)
	memberObsIntervalForTest19207(t, 10*time.Millisecond)

	f := newMemberFixture19110(t, true)
	stopAndJoinStatusLoop19207(t, f.m)

	// Seed an initial fresh verdict at t=0.
	f.m.observeDataMembers()
	if ready, reasons := f.m.TakeoverReadyForPeerRG(true, 1); !ready {
		t.Fatalf("precondition: expected RG1 ready, got reasons=%v", reasons)
	}

	// Start the dedicated observation loop alongside statusLoop.
	f.m.mu.Lock()
	f.m.startStatusLoopLocked(false)
	f.m.mu.Unlock()

	// Simulate an HA cutover / apply_snapshot / SetRGActive holding m.mu
	// continuously for > memberVerdictMaxAge (4 simulated seconds across 4
	// 1-second advances) while memberObsLoop continues ticking off m.mu.
	f.m.mu.Lock()
	for step := 1; step <= 4; step++ {
		f.k.advance(time.Second)
		wantAt := f.k.clock()
		deadline := time.Now().Add(2 * time.Second)
		for {
			v, ok := f.m.DataMemberShimVerdict()
			if ok && !v.At.Before(wantAt) {
				if !v.Checked || len(v.Members) != 2 {
					f.m.mu.Unlock()
					t.Fatalf("step %d: unexpected verdict while m.mu held: %+v", step, v)
				}
				for _, mem := range v.Members {
					if mem.Status != DataMemberShimAttached {
						f.m.mu.Unlock()
						t.Fatalf("step %d: member %s status=%s (%q) while m.mu held, want attached",
							step, mem.LinuxName, mem.Status, mem.Detail)
					}
				}
				break
			}
			if time.Now().After(deadline) {
				f.m.mu.Unlock()
				t.Fatalf("step %d: memberObsLoop stalled while m.mu was held (last At=%v, want >= %v)", step, v.At, wantAt)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	// Release m.mu after 4s (> memberVerdictMaxAge = 3s) of continuous lock
	// hold. Readiness MUST still be true immediately with zero unverified blip.
	f.m.mu.Unlock()

	for _, rgID := range []int{0, 1} {
		if ready, reasons := f.m.TakeoverReadyForPeerRG(true, rgID); !ready {
			t.Fatalf("rg=%d falsely flipped not ready after 4s m.mu stall: reasons=%v", rgID, reasons)
		}
	}
}

// Fail-closed control: if memberObsLoop is stopped/stalled without refreshing
// memberVerdict.oldest, memberVerdictMaxAge MUST still fail closed to
// DataMemberShimUnverified and block TakeoverReadyForPeerRG.
func TestMemberObsStillFailsClosedWhenLoopStopped19207(t *testing.T) {
	statusLoopIntervalForTest18707(t, time.Hour)
	memberObsIntervalForTest19207(t, 10*time.Millisecond)

	f := newMemberFixture19110(t, false)
	f.m.mu.Lock()
	f.m.startStatusLoopLocked(true)
	f.m.mu.Unlock()

	// Wait for at least one observation from the running loop.
	deadline := time.Now().Add(2 * time.Second)
	for {
		v, ok := f.m.DataMemberShimVerdict()
		if ok && v.Checked && len(v.Members) == 1 && v.Members[0].Status == DataMemberShimAttached {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("memberObsLoop did not publish initial attached verdict")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Stop the observation loop and join syncDone so no further observations run.
	f.m.mu.Lock()
	cancel, done := f.m.syncCancel, f.m.syncDone
	f.m.syncCancel = nil
	f.m.mu.Unlock()
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("syncDone did not close after cancel")
	}

	// Advance past memberVerdictMaxAge with the loop stopped: MUST fail closed.
	f.k.advance(memberVerdictMaxAge + time.Second)
	wantNotReady19110(t, f.m, "stopped observation loop past maxAge", "unverified")

	// A republish under memberObsMu (e.g. link event or explicit check) also
	// reflects DataMemberShimUnverified.
	f.m.memberObsMu.Lock()
	members, checked := f.m.classifyDataMembersObsLocked()
	f.m.memberObsMu.Unlock()
	if !checked || len(members) != 1 || members[0].Status != DataMemberShimUnverified {
		t.Fatalf("classifyDataMembersObsLocked after stall = checked=%v members=%+v, want unverified", checked, members)
	}
}

// Lifecycle control: Close() stops both statusLoop and memberObsLoop cleanly,
// closing syncDone promptly with zero leaked goroutines or post-Close lookups.
func TestMemberObsLoopStopsCleanlyOnClose19207(t *testing.T) {
	statusLoopIntervalForTest18707(t, time.Hour)
	memberObsIntervalForTest19207(t, 5*time.Millisecond)

	f := newMemberFixture19110(t, false)
	// Do not keep a fake proc during Close() (Close waits on procSup if proc!=nil).
	f.m.mu.Lock()
	f.m.proc = nil
	f.m.startStatusLoopLocked(true)
	done := f.m.syncDone
	f.m.mu.Unlock()

	// Wait until memberObsLoop has executed at least 2 observations.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if lookups, _, _ := f.k.counts(); lookups >= 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("memberObsLoop did not run multiple ticks before Close")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := f.m.Close(); err != nil {
		t.Fatalf("Close() failed: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("syncDone did not close after Manager.Close(); memberObsLoop or statusLoop leaked")
	}

	lookupsAfterClose, _, _ := f.k.counts()
	time.Sleep(30 * time.Millisecond)
	if lookupsLater, _, _ := f.k.counts(); lookupsLater != lookupsAfterClose {
		t.Fatalf("memberObsLoop kept running after Close(): lookups grew %d -> %d", lookupsAfterClose, lookupsLater)
	}
}

// Concurrency & -race stress: concurrent config updates, link refreshes,
// program swaps, TakeoverReadyForPeerRG, DataMemberShimVerdict, and the live
// memberObsLoop must execute with zero races and zero deadlocks.
func TestMemberObsConcurrentUpdatesRaceFree19207(t *testing.T) {
	statusLoopIntervalForTest18707(t, time.Hour)
	memberObsIntervalForTest19207(t, 2*time.Millisecond)

	f := newMemberFixture19110(t, true)
	stopAndJoinStatusLoop19207(t, f.m)

	progB := &ebpf.Program{}
	f.k.mu.Lock()
	f.k.ids[progB] = shimProg19110 + 1
	f.k.mu.Unlock()
	cfg2 := f4Config19110(true)

	f.m.mu.Lock()
	f.m.startStatusLoopLocked(true)
	f.m.mu.Unlock()

	var stop atomic.Bool
	var wg sync.WaitGroup

	// Writer 1: alternating config authority refreshes.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stop.Load() && i < 80; i++ {
			if i%2 == 0 {
				f.m.refreshGenericDataMembers(f.cfg)
			} else {
				f.m.refreshGenericDataMembers(cfg2)
			}
		}
	}()

	// Writer 2: link-refresh events bumping memberLink generations.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stop.Load() && i < 80; i++ {
			_, _ = f.m.RefreshInterfaceRowsForLink(f.cfg, "ge-0-0-1")
		}
	}()

	// Writer 3: program swaps + direct observeDataMembers calls.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stop.Load() && i < 80; i++ {
			if i%2 == 0 {
				f.setProgram(f.progA)
			} else {
				f.setProgram(progB)
			}
			f.m.observeDataMembers()
		}
	}()

	// Reader: readiness + lock-free verdict snapshots.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stop.Load() && i < 120; i++ {
			_, _ = f.m.TakeoverReadyForPeerRG(true, 1)
			_, _ = f.m.DataMemberShimVerdict()
		}
	}()

	wg.Wait()
	stop.Store(true)
}

// Cancellation control: observeDataMembersCtx checks ctx.Err() before
// programIDFn and between per-member netlink lookups, returning early without
// overwriting the previous complete verdict with a partial pass.
func TestObserveDataMembersCtxCancelsBetweenLookups19207(t *testing.T) {
	f := newMemberFixture19110(t, true)
	f.m.observeDataMembers()
	wantReady19110(t, f.m, "precondition")

	ctx, cancel := context.WithCancel(context.Background())
	// Cancel during the first member's lookup; the second member must NOT be
	// looked up and the previous complete verdict must remain intact.
	f.k.onLook["ge-0-0-1"] = func() {
		cancel()
	}
	f.k.mu.Lock()
	beforeSecond := f.k.byName["ge-0-0-2"]
	f.k.mu.Unlock()

	f.m.observeDataMembersCtx(ctx)

	f.k.mu.Lock()
	afterSecond := f.k.byName["ge-0-0-2"]
	f.k.mu.Unlock()
	if afterSecond != beforeSecond {
		t.Fatalf("canceled observeDataMembersCtx still looked up second member: %d -> %d", beforeSecond, afterSecond)
	}
	// Previous complete verdict must still be intact (no partial overwrite).
	wantReady19110(t, f.m, "previous complete verdict preserved after mid-pass cancel")
}
