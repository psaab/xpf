package daemon

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"
)

type genRaceRedriveFixture18758 struct {
	d          *Daemon
	fake       *fakeNftInstaller
	dp         *fakePreActivateDP
	installs   atomic.Int32
	verifies   atomic.Int32
	overlay    xnft.HostInputFenceOverlay
	eventsMu   sync.Mutex
	events     []string
	deletedMu  sync.Mutex
	deletedTbl []string
}

func (f *genRaceRedriveFixture18758) record(ev string) {
	f.eventsMu.Lock()
	f.events = append(f.events, ev)
	f.eventsMu.Unlock()
}

func (f *genRaceRedriveFixture18758) eventsSnapshot() []string {
	f.eventsMu.Lock()
	defer f.eventsMu.Unlock()
	return append([]string(nil), f.events...)
}

func (f *genRaceRedriveFixture18758) deletedTablesSnapshot() []string {
	f.deletedMu.Lock()
	defer f.deletedMu.Unlock()
	return append([]string(nil), f.deletedTbl...)
}

func newGenRaceRedriveFixture18758(t *testing.T, verifyFn func(attempt int32, o xnft.HostInputFenceOverlay) error) *genRaceRedriveFixture18758 {
	t.Helper()
	base := newCredentialTailFixture6790(t)

	origInstaller := nftInstaller
	origSample := sampleHostInboundSnapshots
	origDelete := conntrackDeleteFilters
	origOverlayDelete := hostInputFenceConntrackDeleteFilters
	origCensus := hostInputFenceAllLocalAddrs
	origPostureWrite := hostPostureWriteFile
	origPostureRead := hostPostureReadFile
	origHandoffPath := EarlyInputHandoffMarkerPath
	origFirstApplyPath := HostInboundFirstApplyMarkerPath
	t.Cleanup(func() {
		nftInstaller = origInstaller
		sampleHostInboundSnapshots = origSample
		conntrackDeleteFilters = origDelete
		hostInputFenceConntrackDeleteFilters = origOverlayDelete
		hostInputFenceAllLocalAddrs = origCensus
		hostPostureWriteFile = origPostureWrite
		hostPostureReadFile = origPostureRead
		EarlyInputHandoffMarkerPath = origHandoffPath
		HostInboundFirstApplyMarkerPath = origFirstApplyPath
	})

	runDir := t.TempDir()
	EarlyInputHandoffMarkerPath = filepath.Join(runDir, "early-input-handoff.done")
	HostInboundFirstApplyMarkerPath = filepath.Join(runDir, "host-inbound-applied.done")
	hostPostureWriteFile = func(string, []byte, os.FileMode) error { return nil }
	hostPostureReadFile = func(string) ([]byte, error) { return []byte("0\n"), nil }
	conntrackDeleteFilters = func(netlink.InetFamily, ...netlink.CustomConntrackFilter) (uint, error) { return 0, nil }
	hostInputFenceConntrackDeleteFilters = func(netlink.InetFamily, ...netlink.CustomConntrackFilter) (uint, error) { return 0, nil }
	hostInputFenceAllLocalAddrs = func() ([]string, error) { return nil, nil }

	uni := int(netlink.SCOPE_UNIVERSE)
	snap := scriptedSnap10751("ge-0/0/0.0", "trust", scriptedAddr10751("inet", "10.0.10.1/24", uni))
	sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot {
		return []dpuserspace.InterfaceSnapshot{snap}
	}

	f := &genRaceRedriveFixture18758{
		d: base.d,
		overlay: xnft.CanonicalHostInputFenceOverlay(xnft.HostInputFenceOverlay{
			MasterSet:       []string{"st0"},
			Generation:      3,
			PermitEpoch:     2,
			CloseRequestSeq: 1,
			CloseRequestKey: "3/[xfrmi:st0]",
			WatchGeneration: 3,
			State:           "CLOSING",
		}),
	}
	f.d.applySem = semaphore.NewWeighted(1)
	f.d.setHostInputFenceOverlay(&f.overlay)

	dp := &fakePreActivateDP{
		fakeOverlayDP: &fakeOverlayDP{
			RuntimeDataPlane: &runtimeOnlyApplyTestDP{},
			callsChanged:     make(chan struct{}, 8),
		},
		epoch: 7,
	}
	f.dp = dp
	f.d.setDataplane(dp)
	f.d.opts.NoDataplane = true

	fake := &fakeNftInstaller{
		hostInbound: func(spec xnft.HostInboundSpec) error {
			n := f.installs.Add(1)
			f.record(fmt.Sprintf("install-%d", n))
			return nil
		},
		overlayReadback: func(o xnft.HostInputFenceOverlay) error {
			n := f.verifies.Add(1)
			err := verifyFn(n, o)
			if err != nil {
				f.record(fmt.Sprintf("verify-%d-err", n))
			} else {
				f.record(fmt.Sprintf("verify-%d-ok", n))
			}
			return err
		},
		del: func(name string) error {
			f.deletedMu.Lock()
			f.deletedTbl = append(f.deletedTbl, name)
			f.deletedMu.Unlock()
			return nil
		},
		tableEnforcing: func(string) (bool, error) { return true, nil },
	}
	f.fake = fake
	nftInstaller = fake
	return f
}

func stageHostInboundCandidate18758(t *testing.T, s *configstore.Store, hostName string) {
	t.Helper()
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"system host-name " + hostName,
		"interfaces ge-0/0/0 unit 0 family inet address 10.0.10.1/24",
		"security zones security-zone trust interfaces ge-0/0/0.0",
		"security zones security-zone trust host-inbound-traffic system-services ssh",
	}
	for _, cmd := range cmds {
		if err := s.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
}

func genChangedErr18758(before, after uint32) error {
	return fmt.Errorf("host overlay readback: %w; failing closed (a concurrent nftables commit raced the readback; re-run commit)",
		&xnft.GenerationChangedError{CommitsObserved: after - before, Before: before, After: after})
}

// #18758 item 3: one-shot re-drive fires on ErrGenerationChanged, re-runs the
// whole host-inbound apply (install + readback), completes all skipped follow-
// ups (gap-fence delete, pre-activation-fence delete, early-barrier handoff),
// clears staleness, and stamps ActiveApplied.
func TestCommitHostInboundGenRaceRedriveSucceedsAndCompletesFollowups18758(t *testing.T) {
	f := newGenRaceRedriveFixture18758(t, func(attempt int32, _ xnft.HostInputFenceOverlay) error {
		if attempt == 1 {
			return genChangedErr18758(10, 11)
		}
		return nil
	})

	// Seed obsolete gap fence, pre-activation fence, and unhanded-off early
	// barrier so we verify the re-drive completes every follow-up skipped on
	// attempt 1.
	f.d.hostInboundGapFenceSpec = &xnft.GapFenceSpec{UncoveredV4: []string{"10.0.10.1"}}
	f.d.hostInboundGapFenceActive.Store(true)
	f.d.hostInboundPreActivationFence = &xnft.GapFenceSpec{UncoveredV4: []string{"10.0.10.1"}, PreActivation: true}
	f.d.earlyInputHandoffDone.Store(false)

	stageHostInboundCandidate18758(t, f.d.store, "r18758-ok")
	if _, err := f.d.commitAndApply(context.Background(), configstore.InternalCommitter(), "test", peerSyncNever); err != nil {
		t.Fatalf("commitAndApply after 1-shot gen-race redrive = %v, want nil", err)
	}
	if got := f.installs.Load(); got != 2 {
		t.Fatalf("InstallHostInbound calls = %d, want 2 (initial + 1 redrive)", got)
	}
	if got := f.verifies.Load(); got != 2 {
		t.Fatalf("VerifyHostInboundOverlay calls = %d, want 2 (initial + 1 redrive)", got)
	}
	deleted := f.deletedTablesSnapshot()
	if !slices.Contains(deleted, xnft.HostInboundGapTableName) {
		t.Fatalf("gap fence table was not deleted by redrive; deleted=%v", deleted)
	}
	if !slices.Contains(deleted, xnft.HostInboundPreActivationTableName) {
		t.Fatalf("pre-activation fence table was not deleted by redrive; deleted=%v", deleted)
	}
	if f.d.hostInboundGapFenceSpec != nil || f.d.HostInboundApplied().GapFenceActive {
		t.Fatalf("gap fence state not cleared after redrive: spec=%v active=%v",
			f.d.hostInboundGapFenceSpec, f.d.HostInboundApplied().GapFenceActive)
	}
	if f.d.hostInboundPreActivationFence != nil {
		t.Fatalf("pre-activation fence spec not cleared after redrive")
	}
	if !f.d.earlyInputHandoffDone.Load() {
		t.Fatal("early-input barrier handoff did not complete on redrive")
	}
	if f.d.HostInboundApplied().LastApplyFailed {
		t.Fatal("host-inbound applied state remained stale after successful redrive")
	}
	if !f.d.store.ActiveApplied() {
		t.Fatal("ActiveApplied was not stamped after successful redrive")
	}
}

// #18758 acceptance: a queued HA failover (beginTransferPreActivation) MUST
// acquire applySem BETWEEN the failed commit hold and the one-shot re-drive
// hold, keeping make-before-break intact under transferPreActivateLockWait.
func TestCommitHostInboundGenRaceRedriveLetsQueuedHAFailoverAcquireApplySem18758(t *testing.T) {
	t.Run("queued failover acquires applySem FIFO between failed commit and redrive", func(t *testing.T) {
		failoverAtAcquire := make(chan struct{})
		failoverDone := make(chan error, 1)

		var f *genRaceRedriveFixture18758
		f = newGenRaceRedriveFixture18758(t, func(attempt int32, _ xnft.HostInputFenceOverlay) error {
			if attempt == 1 {
				// Commit hold #1 currently holds applySem. Launch a queued HA
				// failover and wait until it reaches applySem.Acquire before
				// returning ErrGenerationChanged and releasing hold #1.
				go func() {
					err := f.d.beginTransferPreActivation([]int{1})
					f.record("failover-done")
					failoverDone <- err
				}()
				<-failoverAtAcquire
				// Brief yield so the failover goroutine is parked in
				// semaphore.Weighted.Acquire's FIFO waiter queue before hold #1
				// releases applySem (no pause hook after release).
				time.Sleep(15 * time.Millisecond)
				return genChangedErr18758(20, 21)
			}
			return nil
		})
		f.d.testBeforeTransferPreActivateAcquire = func() {
			close(failoverAtAcquire)
		}
		// Wrap fakePreActivateDP's Begin/Publish recording into the shared
		// event timeline by overriding overlayDP via a thin wrapper.
		origDP := f.dp
		f.d.setDataplane(&recordingPreActivateDP18758{fakePreActivateDP: origDP, record: f.record})

		stageHostInboundCandidate18758(t, f.d.store, "r18758-fifo")
		if _, err := f.d.commitAndApply(context.Background(), configstore.InternalCommitter(), "fifo", peerSyncNever); err != nil {
			t.Fatalf("commitAndApply = %v, want nil", err)
		}
		select {
		case err := <-failoverDone:
			if err != nil {
				t.Fatalf("queued HA failover beginTransferPreActivation = %v, want nil (make-before-break)", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("queued HA failover did not finish")
		}
		events := f.eventsSnapshot()
		idxVerify1 := slices.Index(events, "verify-1-err")
		idxFailoverBegin := slices.Index(events, "failover-begin")
		idxInstall2 := slices.Index(events, "install-2")
		if idxVerify1 < 0 || idxFailoverBegin < 0 || idxInstall2 < 0 {
			t.Fatalf("incomplete event timeline: %v", events)
		}
		if !(idxVerify1 < idxFailoverBegin && idxFailoverBegin < idxInstall2) {
			t.Fatalf("queued HA failover did NOT acquire applySem between failed commit and redrive; events=%v", events)
		}
	})

	t.Run("applySem is provably released before redrive acquires a new hold", func(t *testing.T) {
		var f *genRaceRedriveFixture18758
		f = newGenRaceRedriveFixture18758(t, func(attempt int32, _ xnft.HostInputFenceOverlay) error {
			if attempt == 1 {
				return genChangedErr18758(30, 31)
			}
			return nil
		})
		var failoverErr error
		f.d.testBeforeHostInboundGenRaceRedrive = func() {
			// Must succeed synchronously right here; if hold #1 were still
			// held, beginTransferPreActivation would time out with
			// errTransferPreActivationLockBusy.
			failoverErr = f.d.beginTransferPreActivation([]int{1})
			f.record("failover-ran-between-holds")
		}
		stageHostInboundCandidate18758(t, f.d.store, "r18758-boundary")
		if _, err := f.d.commitAndApply(context.Background(), configstore.InternalCommitter(), "boundary", peerSyncNever); err != nil {
			t.Fatalf("commitAndApply = %v, want nil", err)
		}
		if failoverErr != nil {
			t.Fatalf("beginTransferPreActivation between commit hold and redrive hold = %v, want nil", failoverErr)
		}
		events := f.eventsSnapshot()
		idxVerify1 := slices.Index(events, "verify-1-err")
		idxBetween := slices.Index(events, "failover-ran-between-holds")
		idxInstall2 := slices.Index(events, "install-2")
		if !(idxVerify1 >= 0 && idxVerify1 < idxBetween && idxBetween < idxInstall2) {
			t.Fatalf("expected verify-1-err < failover-ran-between-holds < install-2; got %v", events)
		}
	})
}

type recordingPreActivateDP18758 struct {
	*fakePreActivateDP
	record func(string)
}

func (r *recordingPreActivateDP18758) BeginTransferPreActivation(rgIDs []int, until time.Time) uint64 {
	r.record("failover-begin")
	return r.fakePreActivateDP.BeginTransferPreActivation(rgIDs, until)
}

// #18758 item 3(a): re-drive MUST NEVER fire on a content mismatch or any
// non-ErrGenerationChanged verify failure.
func TestCommitHostInboundRedriveNeverFiresOnContentMismatch18758(t *testing.T) {
	contentMismatch := errors.New(`host overlay marker "xpf_fence_deadbeef" absent`)
	f := newGenRaceRedriveFixture18758(t, func(attempt int32, _ xnft.HostInputFenceOverlay) error {
		return contentMismatch
	})
	redriveHookCalled := false
	f.d.testBeforeHostInboundGenRaceRedrive = func() { redriveHookCalled = true }

	stageHostInboundCandidate18758(t, f.d.store, "r18758-mismatch")
	_, err := f.d.commitAndApply(context.Background(), configstore.InternalCommitter(), "mismatch", peerSyncNever)
	if err == nil {
		t.Fatal("commitAndApply succeeded on content mismatch, want fail-closed error")
	}
	if !errors.Is(err, contentMismatch) {
		t.Fatalf("commitAndApply error = %v, want wrapped content mismatch", err)
	}
	if errors.Is(err, xnft.ErrGenerationChanged) {
		t.Fatalf("content mismatch falsely matched ErrGenerationChanged: %v", err)
	}
	if strings.Contains(err.Error(), "raced the readback") {
		t.Fatalf("content mismatch falsely carried generation-race operator hint: %v", err)
	}
	if redriveHookCalled {
		t.Fatal("re-drive hook ran on a content mismatch")
	}
	if got := f.installs.Load(); got != 1 {
		t.Fatalf("InstallHostInbound calls = %d, want 1 (no redrive on content mismatch)", got)
	}
	if got := f.verifies.Load(); got != 1 {
		t.Fatalf("VerifyHostInboundOverlay calls = %d, want 1 (no redrive on content mismatch)", got)
	}
}

// #18758 item 3(c): re-drive is strictly bounded to ONE attempt. A persistent
// generation race fails closed after attempt 2 with ErrGenerationChanged and
// the operator hint intact.
func TestCommitHostInboundGenRaceRedriveBoundedToOneRetry18758(t *testing.T) {
	f := newGenRaceRedriveFixture18758(t, func(attempt int32, _ xnft.HostInputFenceOverlay) error {
		// Return bare GenerationChangedError (without pre-attached hint) to
		// also prove hostInboundOverlayGenRaceError attaches the hint cleanly.
		return &xnft.GenerationChangedError{CommitsObserved: 1, Before: uint32(attempt), After: uint32(attempt + 1)}
	})

	stageHostInboundCandidate18758(t, f.d.store, "r18758-bounded")
	_, err := f.d.commitAndApply(context.Background(), configstore.InternalCommitter(), "bounded", peerSyncNever)
	if err == nil {
		t.Fatal("commitAndApply succeeded despite persistent generation changes, want fail-closed error")
	}
	if !errors.Is(err, xnft.ErrGenerationChanged) {
		t.Fatalf("commitAndApply error = %v, want errors.Is ErrGenerationChanged", err)
	}
	if !strings.Contains(err.Error(), hostInboundOverlayGenRaceHint18758) {
		t.Fatalf("commitAndApply error %q missing operator hint %q", err.Error(), hostInboundOverlayGenRaceHint18758)
	}
	if got := f.installs.Load(); got != 2 {
		t.Fatalf("InstallHostInbound calls = %d, want 2 (1 initial + 1 bounded redrive)", got)
	}
	if got := f.verifies.Load(); got != 2 {
		t.Fatalf("VerifyHostInboundOverlay calls = %d, want 2 (1 initial + 1 bounded redrive)", got)
	}
	if !f.d.HostInboundApplied().LastApplyFailed {
		t.Fatal("host-inbound applied state must remain stale when redrive also fails")
	}
	if f.d.store.ActiveApplied() {
		t.Fatal("ActiveApplied must NOT be stamped when redrive fails")
	}
}

// #18758 item 3(d): if a newer commit supersedes the config between hold #1's
// release and hold #2's acquire, the re-drive MUST abort cleanly without
// overwriting the newer config's host-inbound state.
func TestCommitHostInboundGenRaceRedriveAbortsWhenSupersededByNewerCommit18758(t *testing.T) {
	var commitBStarted atomic.Bool
	var f *genRaceRedriveFixture18758
	f = newGenRaceRedriveFixture18758(t, func(attempt int32, _ xnft.HostInputFenceOverlay) error {
		if attempt == 1 {
			// Commit A's hold #1 hits ErrGenerationChanged.
			return genChangedErr18758(40, 41)
		}
		// Commit B's apply succeeds cleanly.
		return nil
	})
	var commitBErr error
	f.d.testBeforeHostInboundGenRaceRedrive = func() {
		if !commitBStarted.CompareAndSwap(false, true) {
			return
		}
		// Run Commit B while Commit A is between hold #1 and hold #2. The
		// default configure session is already open from Commit A.
		if err := f.d.store.SetFromInput("system host-name r18758-commit-B"); err != nil {
			commitBErr = err
			return
		}
		_, commitBErr = f.d.commitAndApply(context.Background(), configstore.InternalCommitter(), "commit-B", peerSyncNever)
	}

	stageHostInboundCandidate18758(t, f.d.store, "r18758-commit-A")
	_, commitAErr := f.d.commitAndApply(context.Background(), configstore.InternalCommitter(), "commit-A", peerSyncNever)
	if commitBErr != nil {
		t.Fatalf("superseding commit B failed: %v", commitBErr)
	}
	if !errors.Is(commitAErr, xnft.ErrGenerationChanged) {
		t.Fatalf("superseded commit A error = %v, want fail-closed ErrGenerationChanged", commitAErr)
	}
	// Total installs must be exactly 2: Commit A attempt 1 + Commit B attempt 1.
	// Commit A's redrive must NOT have run a 3rd install over Commit B's state!
	if got := f.installs.Load(); got != 2 {
		t.Fatalf("InstallHostInbound calls = %d, want 2 (Commit A #1 + Commit B #1; superseded redrive must not run)", got)
	}
	if active := f.d.store.ActiveConfig(); active == nil || active.System.HostName != "r18758-commit-B" {
		t.Fatalf("active config after supersession = %v, want r18758-commit-B", active)
	}
}

// #18758: co-existing non-generation-race errors (e.g. lo0 failure) must be
// preserved when host-inbound re-drive heals the overlay generation race.
func TestCommitHostInboundGenRaceRedrivePreservesOtherErrors18758(t *testing.T) {
	lo0Fail := errors.New("injected lo0 failure")
	f := newGenRaceRedriveFixture18758(t, func(attempt int32, _ xnft.HostInputFenceOverlay) error {
		if attempt == 1 {
			return genChangedErr18758(50, 51)
		}
		return nil
	})
	f.fake.lo0 = func(xnft.Lo0FilterSpec) error { return lo0Fail }

	if err := f.d.store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"system host-name r18758-othererr",
		"interfaces lo0 unit 0 family inet filter input protect-re",
		"firewall family inet filter protect-re term allow-ssh from protocol tcp",
		"firewall family inet filter protect-re term allow-ssh then accept",
		"interfaces ge-0/0/0 unit 0 family inet address 10.0.10.1/24",
		"security zones security-zone trust interfaces ge-0/0/0.0",
		"security zones security-zone trust host-inbound-traffic system-services ssh",
	} {
		if err := f.d.store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}

	_, err := f.d.commitAndApply(context.Background(), configstore.InternalCommitter(), "other-err", peerSyncNever)
	if !errors.Is(err, lo0Fail) {
		t.Fatalf("commitAndApply error = %v, want preserved lo0Fail", err)
	}
	if errors.Is(err, xnft.ErrGenerationChanged) {
		t.Fatalf("resolved host-inbound gen-race error leaked after successful redrive: %v", err)
	}
	if got := f.installs.Load(); got != 2 {
		t.Fatalf("InstallHostInbound calls = %d, want 2 (redrive healed host-inbound)", got)
	}
	if f.d.HostInboundApplied().LastApplyFailed {
		t.Fatal("host-inbound applied state should be fresh after redrive healed it")
	}
	if f.d.store.ActiveApplied() {
		t.Fatal("ActiveApplied must NOT be stamped while lo0Fail remains unresolved")
	}
}

// #18758: commitConfirmedAndApply and syncAndApplyWithAncestry follow the same
// release-then-redrive contract.
func TestCommitConfirmedAndPeerSyncGenRaceRedrive18758(t *testing.T) {
	t.Run("commitConfirmedAndApply", func(t *testing.T) {
		f := newGenRaceRedriveFixture18758(t, func(attempt int32, _ xnft.HostInputFenceOverlay) error {
			if attempt == 1 {
				return genChangedErr18758(60, 61)
			}
			return nil
		})
		var sawReleased bool
		f.d.testBeforeHostInboundGenRaceRedrive = func() {
			if f.d.applySem.TryAcquire(1) {
				sawReleased = true
				f.d.applySem.Release(1)
			}
		}
		stageHostInboundCandidate18758(t, f.d.store, "r18758-confirmed")
		if _, err := f.d.commitConfirmedAndApply(context.Background(), configstore.InternalCommitter(), 1, peerSyncNever); err != nil {
			t.Fatalf("commitConfirmedAndApply = %v, want nil", err)
		}
		t.Cleanup(func() { _ = f.d.store.ConfirmCommit() })
		if !sawReleased {
			t.Fatal("commitConfirmedAndApply did not release applySem before redrive")
		}
		if got := f.installs.Load(); got != 2 {
			t.Fatalf("InstallHostInbound calls = %d, want 2", got)
		}
		if !f.d.store.ActiveApplied() {
			t.Fatal("ActiveApplied not stamped after commitConfirmedAndApply redrive")
		}
	})

	t.Run("syncAndApplyWithAncestry", func(t *testing.T) {
		f := newGenRaceRedriveFixture18758(t, func(attempt int32, _ xnft.HostInputFenceOverlay) error {
			if attempt == 1 {
				return genChangedErr18758(70, 71)
			}
			return nil
		})
		var sawReleased bool
		f.d.testBeforeHostInboundGenRaceRedrive = func() {
			if f.d.applySem.TryAcquire(1) {
				sawReleased = true
				f.d.applySem.Release(1)
			}
		}
		cfgText := `system {
    host-name r18758-sync;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.10.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/0.0;
            }
            host-inbound-traffic {
                system-services {
                    ssh;
                }
            }
        }
    }
}
`
		if _, err := f.d.syncAndApplyWithAncestry(context.Background(), cfgText, nil, nil); err != nil {
			t.Fatalf("syncAndApplyWithAncestry = %v, want nil", err)
		}
		if !sawReleased {
			t.Fatal("syncAndApplyWithAncestry did not release applySem before redrive")
		}
		if got := f.installs.Load(); got != 2 {
			t.Fatalf("InstallHostInbound calls = %d, want 2", got)
		}
		if !f.d.store.ActiveApplied() {
			t.Fatal("ActiveApplied not stamped after syncAndApplyWithAncestry redrive")
		}
	})
}
