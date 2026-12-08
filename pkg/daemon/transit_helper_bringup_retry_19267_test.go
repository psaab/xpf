package daemon

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// #19267: End-to-end daemon regression test driving a REAL userspace Manager
// wrapped in LegacyDataPlaneAdapter through a failed syncSnapshotLocked
// binding-plan restart -> supervisor observer wake -> reassertTransitGate:
//   - kernel transit closes (unconditional nft barrier + ip_forward=0);
//   - RG1 drops from weight 255 to 1 immediately (DataplaneArmMonitorIface
//     debt, NOT F2 pass-through keeping 255) while RG0 stays primary (> 0);
//   - helperDownForDemotion(), helperControlConfirmedSilent(), and
//     helperElectionReason() all reflect the dead-helper failed-bring-up state;
//   - saturating bring-up retries sets crashLooping=true and drops non-preempt
//     RG1 to weight 0 (StateSecondary) while RG0 stays primary with no
//     crash-loop debt;
//   - Manager.Close() cancels the armed retry and clears election debt cleanly.

type bringUpRetryRuntime19267 struct {
	*gateRuntime9725
	adapter *dpuserspace.LegacyDataPlaneAdapter
}

func (r *bringUpRetryRuntime19267) HelperSupervisorState() (bool, bool) {
	return r.adapter.HelperSupervisorState()
}

func (r *bringUpRetryRuntime19267) SetHelperSupervisorObserver(fn func()) {
	r.adapter.SetHelperSupervisorObserver(fn)
}

func (r *bringUpRetryRuntime19267) HelperElectionNotReady() bool {
	return r.adapter.HelperElectionNotReady()
}

func (r *bringUpRetryRuntime19267) HelperElectionReason() string {
	return r.adapter.HelperElectionReason()
}

func (r *bringUpRetryRuntime19267) HelperControlUnresponsive() bool {
	return r.adapter.HelperControlUnresponsive()
}

func (r *bringUpRetryRuntime19267) HelperExitedUnexpectedly() bool {
	return r.adapter.HelperExitedUnexpectedly()
}

func TestFailedHelperBringUpRaisesElectionDebtAndDemotesPrimary19267(t *testing.T) {
	var _ helperSupervisorStateSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
	var _ helperElectionReadinessSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
	var _ helperElectionReasonSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)
	var _ helperControlSource = (*dpuserspace.LegacyDataPlaneAdapter)(nil)

	v4, v6 := withTempTransitForwardSysctls(t, "1")
	barrier := withBarrierRecorder(t)

	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(&config.ClusterConfig{
		ControlInterface: "hb0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200}, Preempt: false},
			{ID: 1, NodePriorities: map[int]int{0: 200}, Preempt: false},
		},
	})
	for _, rgID := range []int{0, 1} {
		cm.SetMonitorWeight(rgID, cluster.DataplaneArmMonitorIface, false, cluster.DataplaneArmMonitorCost)
		cm.SetRGReady(rgID, true, nil)
		cm.SetGroupStateForTesting(rgID, cluster.StatePrimary)
	}

	fixture, err := dpuserspace.NewBringUpRetryFixtureForTest(errors.New("simulated helper bring-up failure"))
	if err != nil {
		t.Fatalf("NewBringUpRetryFixtureForTest: %v", err)
	}
	mgr := fixture.ManagerForTest()
	t.Cleanup(func() { _ = mgr.Close() })
	adapter := dpuserspace.NewLegacyDataPlaneAdapter(mgr)

	base := &gateRuntime9725{RuntimeDataPlane: &armedRecorderDP{}}
	base.setCount(1, false)
	rt := &bringUpRetryRuntime19267{gateRuntime9725: base, adapter: adapter}

	d := &Daemon{cluster: cm}
	d.setDataplane(dataplane.RuntimeDataPlane(rt))
	d.transitGateOwned.Store(true)
	d.dataplaneArmed.Store(true)

	// Wire the supervisor observer so production bring-up failure wakes the
	// transit gate.
	observerWakes := 0
	adapter.SetHelperSupervisorObserver(func() {
		observerWakes++
	})

	// Baseline healthy state: helper running, transit open, RG0 and RG1 at 255.
	d.reassertTransitGate("healthy")
	if got := lastFenceCall10302(barrier); got != "install" {
		t.Fatalf("healthy transit fence call = %q, want install", got)
	}
	if got := rgWeight12159(cm, 0); got != 255 {
		t.Fatalf("healthy RG0 weight = %d, want 255", got)
	}
	if got := rgWeight12159(cm, 1); got != 255 {
		t.Fatalf("healthy RG1 weight = %d, want 255", got)
	}

	// Trigger a REAL failed binding-plan restart through Manager.syncSnapshotLocked.
	if err := fixture.TriggerBindingPlanRestartForTest(); err == nil {
		t.Fatal("TriggerBindingPlanRestartForTest unexpectedly succeeded")
	}
	if observerWakes == 0 {
		t.Fatal("failed binding-plan restart did not notify helper supervisor observer")
	}

	// Reassert transit gate against the real Manager/Adapter state.
	d.reassertTransitGate("bringup-failed")

	// Kernel transit must close (unconditional inet+bridge barrier + IPv4
	// ip_forward=0; IPv6 forwarding=1 is preserved while the verified barrier
	// blocks IPv6 transit so solicited NUD NAs keep Router=1, #19355).
	if got := lastBarrierCall(barrier); got != "install" {
		t.Fatalf("failed bring-up transit barrier = %q, want install (closed)", got)
	}
	for _, tc := range []struct {
		name, path, want string
	}{
		{"v4", v4, "0"},
		{"v6", v6, "1"},
	} {
		raw, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatalf("read %s sysctl: %v", tc.name, err)
		}
		if got := strings.TrimSpace(string(raw)); got != tc.want {
			t.Fatalf("%s forwarding sysctl = %q after failed bring-up, want %q", tc.name, got, tc.want)
		}
	}

	// RG1 must immediately drop from 255 to 1 (arm debt, NOT F2 pass-through),
	// while RG0 stays primary with weight > 0 and no crash-loop resignation.
	if got := rgWeight12159(cm, 1); got != 1 {
		t.Fatalf("RG1 weight after failed bring-up = %d, want 1 (DataplaneArmMonitorIface debt)", got)
	}
	if got := cm.GroupState(0).State; got != cluster.StatePrimary {
		t.Fatalf("RG0 state after failed bring-up = %v, want primary", got)
	}
	if got := rgWeight12159(cm, 0); got <= 0 {
		t.Fatalf("RG0 weight after failed bring-up = %d, want > 0", got)
	}

	// Demotion surfaces must take the fast VIP-first + silent-control path.
	if !d.helperDownForDemotion() {
		t.Fatal("helperDownForDemotion() = false after failed bring-up")
	}
	if !d.helperControlConfirmedSilent() {
		t.Fatal("helperControlConfirmedSilent() = false with dead helper after failed bring-up")
	}
	if reason := d.helperElectionReason(); reason == "" {
		t.Fatal("helperElectionReason() is empty after failed bring-up")
	}

	// Drive real supervisor bring-up retries until backoff saturates the cap.
	saturated := false
	for i := 0; i < 16; i++ {
		if _, looping := adapter.HelperSupervisorState(); looping {
			saturated = true
			break
		}
		if !fixture.FireNextRetryForTest() {
			t.Fatalf("no bring-up retry timer armed at iteration %d", i)
		}
	}
	if !saturated {
		t.Fatal("repeated bring-up retries never reached crashLooping=true at backoff cap")
	}

	// Non-preempt RG1 must resign to weight 0 / secondary while RG0 stays primary.
	d.reassertTransitGate("bringup-looping")
	if got := rgWeight12159(cm, 1); got != 0 {
		t.Fatalf("non-preempt RG1 weight at backoff cap = %d, want 0 (full resignation debt)", got)
	}
	if got := cm.GroupState(1).State; got != cluster.StateSecondary {
		t.Fatalf("non-preempt RG1 state at backoff cap = %v, want secondary", got)
	}
	if got := cm.GroupState(0).State; got != cluster.StatePrimary {
		t.Fatalf("RG0 state at backoff cap = %v, want primary (RG0 excluded from crash-loop resignation)", got)
	}
	if got := rgWeight12159(cm, 0); got <= 0 {
		t.Fatalf("RG0 weight at backoff cap = %d, want > 0", got)
	}

	// Clean terminal Close() cancels the armed retry and clears election debt.
	if err := mgr.Close(); err != nil {
		t.Fatalf("mgr.Close(): %v", err)
	}
	if adapter.HelperElectionNotReady() {
		t.Fatal("closed Manager/Adapter still reported HelperElectionNotReady() = true")
	}
	if running, looping := adapter.HelperSupervisorState(); running || looping {
		t.Fatalf("closed Manager/Adapter reported HelperSupervisorState() = (%v, %v), want (false, false)", running, looping)
	}
	// Firing the previously captured timer after Close() must be a fenced no-op.
	if !fixture.FireLastRetryForTest() {
		t.Fatal("premise: expected at least one captured retry callback")
	}
	if adapter.HelperElectionNotReady() {
		t.Fatal("stale retry callback re-raised election debt after Manager.Close()")
	}
	if running, looping := adapter.HelperSupervisorState(); running || looping {
		t.Fatalf("stale retry callback mutated supervisor state to (%v, %v) after Manager.Close()", running, looping)
	}
}
