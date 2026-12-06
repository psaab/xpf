package dhcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestApplyAsyncWithPreSeedCoalescingAndOrder19268 pins the #19268
// applyAsyncWorker contract on dhcpserver.Manager:
//  1. preApply runs on the singleton worker strictly before the coalesced
//     m.apply restarts Kea, receiving the exact request-scoped RG set.
//  2. Coalescing a newer non-clear request (preApply == nil, cfg != nil) over
//     a pending request with preApply != nil preserves preApply and its RGs.
//  3. Coalescing a preempted lower-gen takeover producer (preApply != nil) with
//     a higher-gen non-clear request (preApply == nil) merges its RGs and
//     preserves preApply.
//  4. Coalescing a clear request (cfg == nil) drops preApply and RGs.
//  5. A superseded request (gen <= lastAppliedGen) skips preApply.
//  6. Shutdown() skips a queued preApply on applyAsyncWorker.
func TestApplyAsyncWithPreSeedCoalescingAndOrder19268(t *testing.T) {
	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea4.conf")
	conf6 := filepath.Join(dir, "kea6.conf")

	var (
		mu             sync.Mutex
		order          []string
		seenRGs        [][]int
		restartCount   atomic.Int32
		blockNext      atomic.Bool
		blockedEntered = make(chan struct{}, 4)
		blockRelease   = make(chan struct{}, 4)
		secondDone     = make(chan struct{})
		thirdDone      = make(chan struct{})
	)

	m := NewManagerForTesting(
		conf4, conf6,
		func(args ...string) error {
			if len(args) >= 2 && args[0] == "restart" && args[1] == kea4Svc {
				n := restartCount.Add(1)
				mu.Lock()
				order = append(order, "restart")
				mu.Unlock()
				if n == 1 || blockNext.Swap(false) {
					blockedEntered <- struct{}{}
					<-blockRelease
				}
				switch n {
				case 2:
					close(secondDone)
				case 3:
					close(thirdDone)
				}
			}
			return nil
		},
		func(string) bool { return false },
	)
	t.Cleanup(func() {
		// Unblock any stalled restart before Shutdown and TempDir cleanup.
		for i := 0; i < 4; i++ {
			select {
			case blockRelease <- struct{}{}:
			default:
			}
		}
		_ = m.Shutdown()
	})

	// 1. Prime worker so m.mu is held in restart #1.
	m.ApplyAsyncWithLeaseAuthority(v4Config("ge-0-0-0"), "rg1", LeaseApplyAuthority{Generation: 1})
	select {
	case <-blockedEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("first ApplyAsync did not enter restart")
	}

	// 2. Enqueue takeover with preApply for RG 2, then overwrite with a newer
	// non-clear request with preApply == nil (DHCP-less RG promotion).
	var preApplyCalls atomic.Int32
	m.ApplyAsyncWithPreSeedAndLeaseAuthority(
		v4Config("ge-0-0-1"),
		"rg2-takeover",
		LeaseApplyAuthority{Generation: 2},
		func(_ uint64, rgIDs []int) {
			preApplyCalls.Add(1)
			mu.Lock()
			order = append(order, "preApply")
			seenRGs = append(seenRGs, append([]int(nil), rgIDs...))
			mu.Unlock()
		},
		2,
	)
	m.ApplyAsyncWithLeaseAuthority(v4Config("ge-0-0-2"), "rg3-dhcp-less", LeaseApplyAuthority{Generation: 3})

	blockRelease <- struct{}{}
	select {
	case <-secondDone:
	case <-time.After(3 * time.Second):
		t.Fatal("coalesced ApplyAsync did not run restart #2")
	}

	if got := preApplyCalls.Load(); got != 1 {
		t.Fatalf("preApply calls = %d, want 1", got)
	}
	mu.Lock()
	gotOrder := append([]string(nil), order...)
	gotRGs := append([][]int(nil), seenRGs...)
	mu.Unlock()
	if len(gotOrder) != 3 || gotOrder[0] != "restart" || gotOrder[1] != "preApply" || gotOrder[2] != "restart" {
		t.Fatalf("order = %v, want [restart preApply restart]", gotOrder)
	}
	if len(gotRGs) != 1 || !reflect.DeepEqual(gotRGs[0], []int{2}) {
		t.Fatalf("preApply rgIDs = %v, want [[2]]", gotRGs)
	}

	// 3. Preempted lower-gen takeover producer (preApply != nil, RG 5) reaches
	// enqueueAsync AFTER a higher-gen non-clear request (preApply == nil).
	blockNext.Store(true)
	m.ApplyAsyncWithLeaseAuthority(v4Config("ge-0-0-10"), "prime-3", LeaseApplyAuthority{Generation: 4})
	select {
	case <-blockedEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("restart #3 did not enter blocked state")
	}
	oldGen := m.applyGen.Add(1)
	m.ApplyAsyncWithLeaseAuthority(v4Config("ge-0-0-11"), "newer-nonclear", LeaseApplyAuthority{Generation: 5})
	m.enqueueAsync(&asyncApplyReq{
		gen:    oldGen,
		cfg:    v4Config("ge-0-0-12"),
		reason: "preempted-takeover",
		preApply: func(_ uint64, rgIDs []int) {
			preApplyCalls.Add(1)
			mu.Lock()
			seenRGs = append(seenRGs, append([]int(nil), rgIDs...))
			mu.Unlock()
		},
		preSeedRGs: map[int]struct{}{5: {}},
	})
	blockRelease <- struct{}{}
	select {
	case <-thirdDone:
	case <-time.After(3 * time.Second):
		t.Fatal("restart #3 did not finish")
	}
	waitForCondition(t, "newer-nonclear applied with merged RG 5 preApply", func() bool {
		return m.AppliedGeneration(4) >= 5
	})
	if got := preApplyCalls.Load(); got != 2 {
		t.Fatalf("preempted takeover preApply calls = %d, want 2", got)
	}
	mu.Lock()
	lastRGs := append([]int(nil), seenRGs[len(seenRGs)-1]...)
	mu.Unlock()
	if !reflect.DeepEqual(lastRGs, []int{5}) {
		t.Fatalf("preempted takeover rgIDs = %v, want [5]", lastRGs)
	}

	// 4. Coalescing a nil-cfg clear drops a pending preApply.
	m.asyncMu.Lock()
	m.pendingAsync = &asyncApplyReq{
		gen:        m.applyGen.Add(1),
		cfg:        v4Config("ge-0-0-3"),
		preApply:   func(uint64, []int) { preApplyCalls.Add(1) },
		preSeedRGs: map[int]struct{}{7: {}},
	}
	m.asyncMu.Unlock()
	m.ApplyAsyncWithLeaseAuthority(nil, "clear-all", LeaseApplyAuthority{Generation: 6})
	waitForCondition(t, "clear-all applied", func() bool {
		return m.AppliedGeneration(4) >= 6
	})
	if got := preApplyCalls.Load(); got != 2 {
		t.Fatalf("clear-all must drop pending preApply, calls = %d", got)
	}

	// 5. Superseded request skips preApply.
	m.enqueueAsync(&asyncApplyReq{
		gen:        1,
		cfg:        v4Config("ge-0-0-4"),
		reason:     "superseded",
		preApply:   func(uint64, []int) { preApplyCalls.Add(1) },
		preSeedRGs: map[int]struct{}{8: {}},
	})
	waitForCondition(t, "superseded skip", func() bool {
		return m.staleApplySkips.Load() >= 1
	})
	if got := preApplyCalls.Load(); got != 2 {
		t.Fatalf("superseded request must not run preApply, calls = %d", got)
	}

	// 6. Shutdown() skips a queued preApply on applyAsyncWorker.
	blockNext.Store(true)
	m.ApplyAsyncWithLeaseAuthority(v4Config("ge-0-0-20"), "prime-shutdown", LeaseApplyAuthority{Generation: 7})
	select {
	case <-blockedEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("prime-shutdown did not enter blocked restart")
	}
	var shutdownPreApplyCalls atomic.Int32
	m.ApplyAsyncWithPreSeedAndLeaseAuthority(
		v4Config("ge-0-0-21"),
		"queued-before-shutdown",
		LeaseApplyAuthority{Generation: 8},
		func(uint64, []int) { shutdownPreApplyCalls.Add(1) },
		9,
	)
	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- m.Shutdown()
	}()
	// Wait until Shutdown() latches shuttingDown before releasing the restart.
	waitForCondition(t, "shuttingDown latched", func() bool {
		return m.shuttingDown.Load()
	})
	blockRelease <- struct{}{}
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("Shutdown(): %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown() did not complete after releasing blocked restart")
	}
	waitForCondition(t, "async worker drained post-shutdown request", func() bool {
		m.asyncMu.Lock()
		empty := m.pendingAsync == nil
		m.asyncMu.Unlock()
		return empty
	})
	if got := shutdownPreApplyCalls.Load(); got != 0 {
		t.Fatalf("Shutdown() must skip queued preApply, calls = %d", got)
	}
}

// TestSyncClusterCommitRacingQueuedPreSeedNoDisableBlackout19268 pins R1
// Finding 1: a synchronous ApplyClusterCommitWithLeaseAuthority racing a queued
// async takeover pre-seed must:
//  1. Pre-seed the queued RG's leases before restarting Kea (never dropping the
//     memfile pre-seed when the sync commit supersedes the async request).
//  2. Never leave live Kea in dhcp-disable without a subsequent restart.
//  3. Reject a stale-generation PreSeedMemfileMerged4WithAuthorityForGen under
//     m.mu with ErrPreSeedSuperseded BEFORE issuing dhcp-disable.
func TestSyncClusterCommitRacingQueuedPreSeedNoDisableBlackout19268(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "kea19268")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sock4 := filepath.Join(sockDir, "k4.sock")

	var (
		evMu         sync.Mutex
		events       []string
		disableCount atomic.Int32
		restartCount atomic.Int32
		firstEntered = make(chan struct{})
		firstRelease = make(chan struct{})
		releaseOnce  sync.Once
		releaseFirst = func() { releaseOnce.Do(func() { close(firstRelease) }) }
	)
	t.Cleanup(releaseFirst)

	ln, err := net.Listen("unix", sock4)
	if err != nil {
		t.Fatalf("listen %s: %v", sock4, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req struct {
					Command string `json:"command"`
				}
				if err := json.NewDecoder(c).Decode(&req); err != nil {
					return
				}
				switch req.Command {
				case "dhcp-disable":
					disableCount.Add(1)
					evMu.Lock()
					events = append(events, "dhcp-disable")
					evMu.Unlock()
					_, _ = c.Write([]byte(`{"result":0,"text":"ok"}`))
				case "lease4-get-all":
					_, _ = c.Write([]byte(`{"result":0,"arguments":{"leases":[]}}`))
				default:
					_, _ = c.Write([]byte(`{"result":0,"text":"ok"}`))
				}
			}(c)
		}
	}()

	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea4.conf")
	conf6 := filepath.Join(dir, "kea6.conf")
	lease4 := filepath.Join(dir, "kea-leases4.csv")
	lease6 := filepath.Join(dir, "kea-leases6.csv")

	m := NewManagerForTesting(
		conf4, conf6,
		func(args ...string) error {
			if len(args) >= 2 && args[0] == "restart" && args[1] == kea4Svc {
				n := restartCount.Add(1)
				evMu.Lock()
				events = append(events, "restart")
				evMu.Unlock()
				if n == 1 {
					close(firstEntered)
					<-firstRelease
				}
			}
			return nil
		},
		func(string) bool { return true },
	)
	m.SetLeaseSyncSeamsForTesting(
		func(ctx context.Context, path string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		sock4,
		filepath.Join(sockDir, "missing6.sock"),
		lease4,
		lease6,
	)
	m.SetUnitActiveForTesting(func(string) (bool, error) { return true, nil })
	t.Cleanup(func() {
		releaseFirst()
		_ = m.Shutdown()
	})

	peerSnap := LeaseSyncSnapshot{
		Received:   true,
		Generation: 10,
		Leases: []SyncLease{
			{Family: 4, Address: "10.0.62.42", HWAddress: "02:00:00:00:62:42", SubnetID: 2, Remaining: 3600, ValidLife: 3600},
		},
	}

	// 1. Block applyAsyncWorker in RG1 restart (gen 1).
	m.ApplyAsyncWithLeaseAuthority(v4Config("ge-0-0-0"), "rg1", LeaseApplyAuthority{Generation: 1})
	select {
	case <-firstEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("RG1 restart did not block")
	}

	// 2. Queue RG2 takeover (gen 2) with preApply calling the gen-guarded
	// PreSeedMemfileMerged4WithAuthorityForGen.
	m.ApplyAsyncWithPreSeedAndLeaseAuthority(
		v4Config("ge-0-0-1"),
		"rg2-takeover",
		LeaseApplyAuthority{Generation: 2},
		func(applyGen uint64, _ []int) {
			_ = m.PreSeedMemfileMerged4WithAuthorityForGen(
				context.Background(), applyGen, peerSnap, time.Now(), true, LeaseSyncAuthority{},
			)
		},
		2,
	)

	// 3. Concurrent synchronous ApplyClusterCommitWithLeaseAuthority (gen 3)
	// arrives while RG1 restart still holds m.mu.
	commitDone := make(chan error, 1)
	go func() {
		commitDone <- m.ApplyClusterCommitWithLeaseAuthority(v4Config("ge-0-0-1"), LeaseApplyAuthority{Generation: 3})
	}()
	// Wait until the sync commit has allocated gen 3 and stolen the pending
	// pre-seed slot before releasing RG1's restart.
	waitForCondition(t, "sync commit stole pending pre-seed", func() bool {
		m.asyncMu.Lock()
		stolen := m.pendingAsync == nil
		m.asyncMu.Unlock()
		return stolen && m.applyGen.Load() >= 3
	})

	releaseFirst()
	select {
	case err := <-commitDone:
		if err != nil {
			t.Fatalf("ApplyClusterCommitWithLeaseAuthority: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ApplyClusterCommitWithLeaseAuthority did not complete")
	}

	raw, err := os.ReadFile(lease4)
	if err != nil || !strings.Contains(string(raw), "10.0.62.42") {
		t.Fatalf("RG2 lease missing from memfile after racing sync commit (err=%v raw=%q)", err, string(raw))
	}
	evMu.Lock()
	gotEvents := append([]string(nil), events...)
	evMu.Unlock()
	if len(gotEvents) == 0 || gotEvents[len(gotEvents)-1] != "restart" {
		t.Fatalf("Kea left disabled after racing sync commit: events=%v", gotEvents)
	}

	// 4. A direct stale-generation pre-seed must fail under m.mu with
	// ErrPreSeedSuperseded BEFORE issuing dhcp-disable.
	disablesBefore := disableCount.Load()
	err = m.PreSeedMemfileMerged4WithAuthorityForGen(
		context.Background(), 2, peerSnap, time.Now(), true, LeaseSyncAuthority{},
	)
	if !errors.Is(err, ErrPreSeedSuperseded) {
		t.Fatalf("stale-gen pre-seed err = %v, want ErrPreSeedSuperseded", err)
	}
	if got := disableCount.Load(); got != disablesBefore {
		t.Fatalf("stale-gen pre-seed sent dhcp-disable (before=%d after=%d)", disablesBefore, got)
	}
}

// TestWithQuiescedPreSeedFailsFastOnShutdownOrCancel19268 proves that
// withQuiescedPreSeedForGen and getSyncLeasesWithSource return immediately
// without shelling out to systemctl is-active once the manager is shutting down
// or ctx is already cancelled.
func TestWithQuiescedPreSeedFailsFastOnShutdownOrCancel19268(t *testing.T) {
	dir := t.TempDir()
	var unitActiveCalls atomic.Int32
	m := NewManagerForTesting(
		filepath.Join(dir, "kea4.conf"),
		filepath.Join(dir, "kea6.conf"),
		func(args ...string) error { return nil },
		func(string) bool {
			unitActiveCalls.Add(1)
			return false
		},
	)
	m.SetLeaseSyncSeamsForTesting(
		nil,
		filepath.Join(dir, "missing4.sock"),
		filepath.Join(dir, "missing6.sock"),
		filepath.Join(dir, "leases4.csv"),
		filepath.Join(dir, "leases6.csv"),
	)
	m.SetUnitActiveForTesting(func(string) (bool, error) {
		unitActiveCalls.Add(1)
		return false, nil
	})

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.PreSeedMemfileMerged4WithAuthority(
		canceledCtx,
		LeaseSyncSnapshot{Received: true},
		time.Now(),
		false,
		LeaseSyncAuthority{},
	); err == nil {
		t.Fatal("expected error on cancelled context")
	}
	if _, _, err := m.GetSyncLeases4WithSource(canceledCtx, time.Now()); err == nil {
		t.Fatal("expected GetSyncLeases4WithSource error on cancelled context")
	}
	if got := unitActiveCalls.Load(); got != 0 {
		t.Fatalf("cancelled pre-seed/lease read called unitActive %d times, want 0", got)
	}

	if err := m.Shutdown(); err != nil {
		t.Fatalf("Shutdown(): %v", err)
	}
	unitActiveCalls.Store(0)
	if err := m.PreSeedMemfileMerged4WithAuthority(
		context.Background(),
		LeaseSyncSnapshot{Received: true},
		time.Now(),
		false,
		LeaseSyncAuthority{},
	); err == nil {
		t.Fatal("expected error after Shutdown()")
	}
	if _, _, err := m.GetSyncLeases4WithSource(context.Background(), time.Now()); err == nil {
		t.Fatal("expected GetSyncLeases4WithSource error after Shutdown()")
	}
	if got := unitActiveCalls.Load(); got != 0 {
		t.Fatalf("post-shutdown pre-seed/lease read called unitActive %d times, want 0", got)
	}
}

// TestSyncClusterCommitRacingInFlightPreApplyWaitsAndStartsInactiveKea19268
// pins the R2 post-pop in-flight preApply race: when applyAsyncWorker has
// already popped pendingAsync and is actively executing req.preApply on an
// inactive Kea unit, a concurrent ApplyClusterCommitWithLeaseAuthority
// (restartInactive=false) must:
//  1. Wait for the in-flight req.preApply to finish writing the memfile CSV
//     before calling m.apply (cannot start Kea ahead of the CSV write).
//  2. Promote restartInactive=true so Kea IS started even though the sync
//     commit supersedes the in-flight async request, and advance
//     AppliedGeneration(4) to the sync commit's generation.
func TestSyncClusterCommitRacingInFlightPreApplyWaitsAndStartsInactiveKea19268(t *testing.T) {
	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea4.conf")
	conf6 := filepath.Join(dir, "kea6.conf")
	lease4 := filepath.Join(dir, "kea-leases4.csv")
	lease6 := filepath.Join(dir, "kea-leases6.csv")

	preApplyEntered := make(chan struct{})
	preApplyRelease := make(chan struct{})
	var releaseOnce sync.Once
	releasePreApply := func() { releaseOnce.Do(func() { close(preApplyRelease) }) }

	var (
		restartCount         atomic.Int32
		restartSawPreSeedCSV atomic.Bool
		restartBeforeRelease atomic.Bool
		preApplyFinished     atomic.Bool
		unitIsRunning        atomic.Bool
	)

	m := NewManagerForTesting(
		conf4, conf6,
		func(args ...string) error {
			if len(args) >= 2 && args[0] == "restart" && args[1] == kea4Svc {
				if !preApplyFinished.Load() {
					restartBeforeRelease.Store(true)
				}
				if raw, err := os.ReadFile(lease4); err == nil && strings.Contains(string(raw), "10.0.62.77") {
					restartSawPreSeedCSV.Store(true)
				}
				unitIsRunning.Store(true)
				restartCount.Add(1)
			}
			return nil
		},
		func(string) bool { return unitIsRunning.Load() },
	)
	m.SetLeaseSyncSeamsForTesting(
		func(ctx context.Context, path string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", path)
		},
		filepath.Join(dir, "missing4.sock"),
		filepath.Join(dir, "missing6.sock"),
		lease4,
		lease6,
	)
	m.SetUnitActiveForTesting(func(string) (bool, error) { return unitIsRunning.Load(), nil })
	t.Cleanup(func() {
		releasePreApply()
		_ = m.Shutdown()
	})

	peerSnap := LeaseSyncSnapshot{
		Received:   true,
		Generation: 20,
		Leases: []SyncLease{
			{Family: 4, Address: "10.0.62.77", HWAddress: "02:00:00:00:62:77", SubnetID: 2, Remaining: 3600, ValidLife: 3600},
		},
	}

	// 1. Enqueue async takeover (gen 1) on an INACTIVE Kea unit; worker pops it
	// (leaving pendingAsync == nil) and parks inside req.preApply.
	m.ApplyAsyncWithPreSeedAndLeaseAuthority(
		v4Config("ge-0-0-1"),
		"rg2-takeover",
		LeaseApplyAuthority{Generation: 1},
		func(applyGen uint64, _ []int) {
			close(preApplyEntered)
			<-preApplyRelease
			if err := m.PreSeedMemfileMerged4WithAuthorityForGen(
				context.Background(), applyGen, peerSnap, time.Now(), false, LeaseSyncAuthority{},
			); err != nil {
				t.Errorf("in-flight pre-seed failed: %v", err)
			}
			preApplyFinished.Store(true)
		},
		2,
	)
	select {
	case <-preApplyEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("async worker did not enter in-flight preApply")
	}

	// Verify pendingAsync is already nil (post-pop window).
	if m.HasPendingPreSeedForTesting() {
		t.Fatal("expected pendingAsync to be empty once preApply started")
	}

	// 2. Concurrent synchronous ApplyClusterCommitWithLeaseAuthority (gen 2,
	// restartInactive=false) races the in-flight preApply.
	commitDone := make(chan error, 1)
	go func() {
		commitDone <- m.ApplyClusterCommitWithLeaseAuthority(v4Config("ge-0-0-1"), LeaseApplyAuthority{Generation: 2})
	}()

	// Sync commit MUST wait for the in-flight preApply to finish writing the CSV.
	select {
	case err := <-commitDone:
		releasePreApply()
		t.Fatalf("sync cluster commit returned before in-flight preApply finished (err=%v)", err)
	case <-time.After(50 * time.Millisecond):
	}
	if restartCount.Load() != 0 {
		releasePreApply()
		t.Fatalf("Kea restarted %d times while in-flight preApply was still blocked", restartCount.Load())
	}

	// 3. Release in-flight preApply; sync commit must now proceed, promote
	// restartInactive=true, start Kea AFTER the CSV was written, and advance
	// AppliedGeneration(4) to 2.
	releasePreApply()
	select {
	case err := <-commitDone:
		if err != nil {
			t.Fatalf("ApplyClusterCommitWithLeaseAuthority: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ApplyClusterCommitWithLeaseAuthority did not finish after preApply released")
	}

	if restartBeforeRelease.Load() {
		t.Fatal("Kea restart raced ahead of in-flight preApply CSV write")
	}
	if restartCount.Load() == 0 {
		t.Fatal("sync cluster commit left inactive Kea stopped after superseding in-flight async takeover")
	}
	if !restartSawPreSeedCSV.Load() {
		raw, _ := os.ReadFile(lease4)
		t.Fatalf("Kea started without pre-seeded lease 10.0.62.77 in memfile (raw=%q)", string(raw))
	}
	if got := m.AppliedGeneration(4); got != 2 {
		t.Fatalf("AppliedGeneration(4) = %d, want 2", got)
	}
}

// TestPrunePendingPreSeedRG19268 verifies PrunePendingPreSeedRG directly without
// context cancellation: pruning the sole RG skips preApply completely, while
// pruning one RG from a multi-RG coalesced set preserves the remaining RG.
func TestPrunePendingPreSeedRG19268(t *testing.T) {
	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea4.conf")
	conf6 := filepath.Join(dir, "kea6.conf")

	var (
		mu             sync.Mutex
		seenRGs        [][]int
		blockNext      atomic.Bool
		blockedEntered = make(chan struct{}, 4)
		blockRelease   = make(chan struct{}, 4)
	)
	m := NewManagerForTesting(
		conf4, conf6,
		func(args ...string) error {
			if len(args) >= 2 && args[0] == "restart" && args[1] == kea4Svc {
				if blockNext.Swap(false) {
					blockedEntered <- struct{}{}
					<-blockRelease
				}
			}
			return nil
		},
		func(string) bool { return false },
	)
	t.Cleanup(func() {
		for i := 0; i < 4; i++ {
			select {
			case blockRelease <- struct{}{}:
			default:
			}
		}
		_ = m.Shutdown()
	})

	// Subcase A: prune sole pending RG 2 -> preApply must not run at all.
	blockNext.Store(true)
	m.ApplyAsyncWithLeaseAuthority(v4Config("ge-0-0-0"), "prime-a", LeaseApplyAuthority{Generation: 1})
	<-blockedEntered

	var calls atomic.Int32
	m.ApplyAsyncWithPreSeedAndLeaseAuthority(
		v4Config("ge-0-0-1"), "rg2", LeaseApplyAuthority{Generation: 2},
		func(_ uint64, rgIDs []int) {
			calls.Add(1)
			mu.Lock()
			seenRGs = append(seenRGs, append([]int(nil), rgIDs...))
			mu.Unlock()
		},
		2,
	)
	if !m.HasPendingPreSeedForTesting() {
		t.Fatal("expected pending pre-seed before prune")
	}
	m.PrunePendingPreSeedRG(2)
	if m.HasPendingPreSeedForTesting() {
		t.Fatal("PrunePendingPreSeedRG(2) left pending pre-seed armed")
	}
	blockRelease <- struct{}{}
	waitForCondition(t, "subcase A applied", func() bool {
		return m.AppliedGeneration(4) >= 2
	})
	if got := calls.Load(); got != 0 {
		t.Fatalf("pruned sole RG still ran preApply %d times", got)
	}

	// Subcase B: coalesce RG 2 and RG 3, prune RG 2 -> preApply runs with [3] only.
	blockNext.Store(true)
	m.ApplyAsyncWithLeaseAuthority(v4Config("ge-0-0-2"), "prime-b", LeaseApplyAuthority{Generation: 3})
	<-blockedEntered

	cb := func(_ uint64, rgIDs []int) {
		calls.Add(1)
		mu.Lock()
		seenRGs = append(seenRGs, append([]int(nil), rgIDs...))
		mu.Unlock()
	}
	m.ApplyAsyncWithPreSeedAndLeaseAuthority(v4Config("ge-0-0-3"), "rg2", LeaseApplyAuthority{Generation: 4}, cb, 2)
	m.ApplyAsyncWithPreSeedAndLeaseAuthority(v4Config("ge-0-0-4"), "rg3", LeaseApplyAuthority{Generation: 5}, cb, 3)
	m.PrunePendingPreSeedRG(2)
	blockRelease <- struct{}{}
	waitForCondition(t, "subcase B applied", func() bool {
		return m.AppliedGeneration(4) >= 5
	})
	if got := calls.Load(); got != 1 {
		t.Fatalf("subcase B preApply calls = %d, want 1", got)
	}
	mu.Lock()
	gotRGs := append([][]int(nil), seenRGs...)
	mu.Unlock()
	if len(gotRGs) != 1 || !reflect.DeepEqual(gotRGs[0], []int{3}) {
		t.Fatalf("subcase B preApply rgIDs = %v, want [[3]]", gotRGs)
	}
}
