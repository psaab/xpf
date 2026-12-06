package daemon

import (
	"errors"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
)

// holdOnPublishDP19490 arms a kernel-upgrade hold inside the connected-route
// republish (after BeginTransferPreActivation and before
// PublishTransferPreActivation) to pin self-contained rollback (#19490).
type holdOnPublishDP19490 struct {
	*fakePreActivateDP
	onPublish func()
}

func (p *holdOnPublishDP19490) PublishRouteOverlaySnapshotWithLatch(cfg *config.Config, entries []config.RouteOverlayEntry, active map[string]bool, force bool) (bool, error) {
	if p.onPublish != nil {
		fn := p.onPublish
		p.onPublish = nil
		fn()
	}
	return p.fakePreActivateDP.PublishRouteOverlaySnapshotWithLatch(cfg, entries, active, force)
}

// #19490 / #1930 INC-2 defense in depth: beginTransferPreActivation must never
// open local forwarding on d.dataplane() while a node-wide election hold is
// active (cluster kernel-upgrade hold, #16016 unkeyed-expired or recovery hold,
// or mirrored rgStateMachine kernel-upgrade hold), must make zero dataplane
// calls when a hold arrives while waiting on applySem, and must self-roll-back
// via endTransferPreActivation if a hold arrives during route republish.
func TestBeginTransferPreActivationRefusesElectionHolds19490(t *testing.T) {
	t.Run("cluster-kernel-upgrade-hold", func(t *testing.T) {
		d, dp := newPreActivateDaemon18559(t)
		cm := cluster.NewManager(0, 1)
		cm.SetKernelUpgradeHold(cluster.KernelUpgradeHoldCandidate)
		d.cluster = cm

		err := d.beginTransferPreActivation([]int{1})
		if !errors.Is(err, errTransferPreActivationElectionHold) {
			t.Fatalf("err = %v, want errTransferPreActivationElectionHold", err)
		}
		if got := dp.callsSnapshot(); len(got) != 0 {
			t.Fatalf("dataplane calls = %v under cluster kernelUpgradeHold, want none", got)
		}

		// Control: clearing the hold lets pre-activation succeed.
		cm.ClearKernelUpgradeHold()
		if err := d.beginTransferPreActivation([]int{1}); err != nil {
			t.Fatalf("beginTransferPreActivation after ClearKernelUpgradeHold: %v", err)
		}
	})

	t.Run("rg-state-machine-kernel-upgrade-hold", func(t *testing.T) {
		d, dp := newPreActivateDaemon18559(t)
		d.getOrCreateRGState(1).SetKernelUpgradeHold(true)

		err := d.beginTransferPreActivation([]int{1})
		if !errors.Is(err, errTransferPreActivationElectionHold) {
			t.Fatalf("err = %v, want errTransferPreActivationElectionHold", err)
		}
		if got := dp.callsSnapshot(); len(got) != 0 {
			t.Fatalf("dataplane calls = %v under rgStateMachine kernelUpgradeHold, want none", got)
		}

		d.getOrCreateRGState(1).SetKernelUpgradeHold(false)
		if err := d.beginTransferPreActivation([]int{1}); err != nil {
			t.Fatalf("beginTransferPreActivation after clearing rgStateMachine hold: %v", err)
		}
	})

	t.Run("cluster-16016-election-hold-expired-and-recovery", func(t *testing.T) {
		restorePath := cluster.SetUnkeyedAuthorityGraceStatePathForTesting(
			filepath.Join(t.TempDir(), "unkeyed-authority-grace.json"))
		defer restorePath()

		var clockMu sync.Mutex
		nowWall := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
		nowMono := int64(10 * time.Second)
		advanceClock := func(delta time.Duration) {
			clockMu.Lock()
			nowWall = nowWall.Add(delta)
			nowMono += int64(delta)
			clockMu.Unlock()
		}
		restoreClocks := cluster.SetUnkeyedAuthorityClocksForTesting(
			func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return nowWall
			},
			func() int64 {
				clockMu.Lock()
				defer clockMu.Unlock()
				return nowMono
			},
		)
		defer restoreClocks()

		d, dp := newPreActivateDaemon18559(t)
		cm := cluster.NewManager(0, 1)
		baseCfg := &config.ClusterConfig{
			ClusterID:        1,
			NodeID:           0,
			ControlInterface: "em0",
			RedundancyGroups: []*config.RedundancyGroup{
				{ID: 1, NodePriorities: map[int]int{0: 100, 1: 200}},
			},
		}
		cm.UpdateConfig(baseCfg)
		d.cluster = cm

		// 1. Unkeyed-authority grace expired.
		advanceClock(73 * time.Hour)
		if !cm.UnkeyedAuthorityExpired() || !cm.ElectionHoldActive() {
			t.Fatal("setup: expected #16016 unkeyed-authority expiry hold to be active")
		}
		if err := d.beginTransferPreActivation([]int{1}); !errors.Is(err, errTransferPreActivationElectionHold) {
			t.Fatalf("expired err = %v, want errTransferPreActivationElectionHold", err)
		}
		if got := dp.callsSnapshot(); len(got) != 0 {
			t.Fatalf("dataplane calls = %v under expired #16016 hold, want none", got)
		}

		// 2. Positive control: restarting unkeyed grace clears the hold and
		// allows pre-activation.
		if _, err := cm.RestartUnkeyedAuthorityGrace("operator"); err != nil {
			t.Fatalf("RestartUnkeyedAuthorityGrace: %v", err)
		}
		if cm.ElectionHoldActive() {
			t.Fatal("setup: RestartUnkeyedAuthorityGrace did not clear #16016 hold")
		}
		if err := d.beginTransferPreActivation([]int{1}); err != nil {
			t.Fatalf("beginTransferPreActivation after clearing #16016 hold: %v", err)
		}

		// 3. Re-expire and key the cluster -> #16016 recovery hold active.
		d2, dp2 := newPreActivateDaemon18559(t)
		d2.cluster = cm
		advanceClock(73 * time.Hour)
		if !cm.UnkeyedAuthorityExpired() {
			t.Fatal("setup: expected #16016 grace to re-expire")
		}
		keyedCfg := *baseCfg
		keyedCfg.ControlLinkAuthKey = config.NewSecret("recovery-key-19490-daemon")
		cm.UpdateConfig(&keyedCfg)
		if !cm.RecoveryHoldActive() || !cm.ElectionHoldActive() {
			t.Fatal("setup: keying expired cluster did not arm #16016 recovery hold")
		}
		if err := d2.beginTransferPreActivation([]int{1}); !errors.Is(err, errTransferPreActivationElectionHold) {
			t.Fatalf("recovery-hold err = %v, want errTransferPreActivationElectionHold", err)
		}
		if got := dp2.callsSnapshot(); len(got) != 0 {
			t.Fatalf("dataplane calls = %v under #16016 recovery hold, want none", got)
		}
	})

	t.Run("hold-armed-while-waiting-on-applySem", func(t *testing.T) {
		d, dp := newPreActivateDaemon18559(t)
		cm := cluster.NewManager(0, 1)
		d.cluster = cm
		// Arm the kernel-upgrade hold before applySem is acquired: the
		// post-acquire check must refuse BEFORE BeginTransferPreActivation,
		// producing zero dataplane calls.
		d.testBeforeTransferPreActivateAcquire = func() {
			cm.SetKernelUpgradeHold(cluster.KernelUpgradeHoldCandidate)
		}

		err := d.beginTransferPreActivation([]int{1})
		if !errors.Is(err, errTransferPreActivationElectionHold) {
			t.Fatalf("err = %v, want errTransferPreActivationElectionHold", err)
		}
		if got := dp.callsSnapshot(); len(got) != 0 {
			t.Fatalf("dataplane calls = %v when hold armed before applySem acquire, want zero calls", got)
		}
	})

	t.Run("hold-armed-during-route-republish-rolls-back", func(t *testing.T) {
		d, dp := newPreActivateDaemon18559(t)
		cm := cluster.NewManager(0, 1)
		d.cluster = cm
		dp.reverted = true
		d.setDataplane(&holdOnPublishDP19490{
			fakePreActivateDP: dp,
			onPublish: func() {
				cm.SetKernelUpgradeHold(cluster.KernelUpgradeHoldCandidate)
			},
		})

		err := d.beginTransferPreActivation([]int{1})
		if !errors.Is(err, errTransferPreActivationElectionHold) {
			t.Fatalf("err = %v, want errTransferPreActivationElectionHold", err)
		}
		got := dp.callsSnapshot()
		if slices.Contains(got, "ha-publish") {
			t.Fatalf("helper forwarding opened despite hold armed during route republish: calls=%v", got)
		}
		if !slices.Contains(got, "end") {
			t.Fatalf("beginTransferPreActivation leaked pre-activation mark without self-rollback endTransferPreActivation: calls=%v", got)
		}
		// Wait for the scheduled withdrawal republish triggered by endTransferPreActivation.
		deadline := time.Now().Add(2 * time.Second)
		for {
			calls := dp.callsSnapshot()
			endIdx := slices.Index(calls, "end")
			if endIdx >= 0 && slices.Contains(calls[endIdx:], "publish") {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("calls = %v: expected scheduled withdrawal republish after endTransferPreActivation", calls)
			}
			time.Sleep(5 * time.Millisecond)
		}
	})
}
