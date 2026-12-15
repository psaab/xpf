package vrrp

import (
	"errors"
	"testing"
)

// #19900: reverting a failed VRRP VIP edit (e.g., new-family socket open
// failure) back to the instance's retained VIP set must clear
// vipUpdateDiverged on the no-op/converged path while retaining cumulative
// vipUpdateFailures and independent BACKUP/kernel divergence flags.

func TestFamilySocketFailureExactRevertClearsUpdateDivergence_19900(t *testing.T) {
	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	const iface = "reth19900"
	const v4VIP = "10.90.0.1/24"
	const v6VIP = "2001:db8:9000::1/64"

	key := instanceKey{iface: iface, groupID: 101}
	vi := seedRunningInstance(m, key, Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		Preempt:          true,
		VirtualAddresses: []string{v4VIP},
	}, 1)
	vi.setState(StateMaster)
	installFakeVIPNetlink(vi)

	m.ensureVIPFamilySockets = func(_ *vrrpInstance, _ []string) error {
		return errors.New("injected ipv6 raw socket open failure")
	}

	// Step 1: failed new-family edit sets vipUpdateDiverged and bumps failures.
	failingDesired := []*Instance{{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		Preempt:          true,
		VirtualAddresses: []string{v4VIP, v6VIP},
	}}
	if err := m.UpdateInstances(failingDesired); err != nil {
		t.Fatalf("UpdateInstances failing family edit: %v", err)
	}
	if !vi.vipUpdateDiverged.Load() || vi.vipUpdateFailures.Load() != 1 {
		t.Fatalf("after failed family edit: diverged=%v failures=%d, want true/1",
			vi.vipUpdateDiverged.Load(), vi.vipUpdateFailures.Load())
	}
	if ready, _ := m.RGVRRPReady(1, true); ready {
		t.Fatal("RGVRRPReady must be false after failed family socket open")
	}

	// Step 2: exact revert to stored VIP set clears vipUpdateDiverged and
	// restores readiness while preserving historical failure count.
	revertedDesired := []*Instance{{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		Preempt:          true,
		VirtualAddresses: []string{v4VIP},
	}}
	if err := m.UpdateInstances(revertedDesired); err != nil {
		t.Fatalf("UpdateInstances exact revert: %v", err)
	}
	if ready, reasons := m.RGVRRPReady(1, true); !ready {
		t.Fatalf("RGVRRPReady = false after exact revert: %v", reasons)
	}
	if vi.vipUpdateDiverged.Load() {
		t.Fatal("vipUpdateDiverged remained stuck true after exact revert")
	}
	if got := vi.vipUpdateFailures.Load(); got != 1 {
		t.Fatalf("vipUpdateFailures = %d after exact revert, want 1 (historical count preserved)", got)
	}
	running, unbuilt := m.RuntimeStatusSnapshot()
	if len(unbuilt) != 0 {
		t.Fatalf("unbuiltDesired not empty after exact revert: %v", unbuilt)
	}
	ev := running[StateKey(iface, 101, "")]
	if ev.VIPDiverged || ev.VIPUpdateFailures != 1 {
		t.Fatalf("RuntimeStatusSnapshot after revert: diverged=%v failures=%d, want false/1",
			ev.VIPDiverged, ev.VIPUpdateFailures)
	}

	// Step 3: reapplying the failing candidate sets divergence again.
	if err := m.UpdateInstances(failingDesired); err != nil {
		t.Fatalf("UpdateInstances reapply failing edit: %v", err)
	}
	if !vi.vipUpdateDiverged.Load() || vi.vipUpdateFailures.Load() != 2 {
		t.Fatalf("after reapplying failing edit: diverged=%v failures=%d, want true/2",
			vi.vipUpdateDiverged.Load(), vi.vipUpdateFailures.Load())
	}
}

func TestExactRevertPreservesIndependentBackupDivergence_19900(t *testing.T) {
	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	const iface = "reth19900-bk"
	const v4VIP = "10.90.1.1/24"
	const v6VIP = "2001:db8:9001::1/64"

	key := instanceKey{iface: iface, groupID: 101}
	vi := seedRunningInstance(m, key, Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		VirtualAddresses: []string{v4VIP},
	}, 1)
	vi.setState(StateBackup)
	vi.vipDiverged.Store(true) // independent BACKUP stale-VIP divergence
	installFakeVIPNetlink(vi)

	m.ensureVIPFamilySockets = func(*vrrpInstance, []string) error {
		return errors.New("injected socket open failure")
	}

	_ = m.UpdateInstances([]*Instance{{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		VirtualAddresses: []string{v4VIP, v6VIP},
	}})
	if !vi.vipUpdateDiverged.Load() {
		t.Fatal("precondition: expected vipUpdateDiverged=true")
	}

	// Exact revert clears vipUpdateDiverged, NOT independent vipDiverged.
	_ = m.UpdateInstances([]*Instance{{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		VirtualAddresses: []string{v4VIP},
	}})
	if vi.vipUpdateDiverged.Load() {
		t.Fatal("vipUpdateDiverged should clear on exact revert")
	}
	if !vi.vipDiverged.Load() {
		t.Fatal("independent BACKUP vipDiverged was wrongly cleared by exact revert")
	}
	running, _ := m.RuntimeStatusSnapshot()
	if !running[StateKey(iface, 101, "")].VIPDiverged {
		t.Fatal("RuntimeStatusSnapshot VIPDiverged must stay true while BACKUP vipDiverged is set")
	}
}
