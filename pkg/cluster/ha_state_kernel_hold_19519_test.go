package cluster

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestHAStateKernelUpgradeHoldParity19519 pins the typed HAState kernel-upgrade
// election hold fields against FormatStatus and FormatInformation across every
// hold state (unheld, candidate promotion gate, #5682 unreadable journal, and
// cleared) so typed and operator views cannot drift (#19519).
func TestHAStateKernelUpgradeHoldParity19519(t *testing.T) {
	m := NewManager(0, 1)
	m.UpdateConfig(&config.ClusterConfig{
		ClusterID: 1,
		NodeID:    0,
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, Preempt: true, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})

	check := func(wantHeld bool, wantReason string) {
		t.Helper()
		st := m.HAState()
		stat := m.FormatStatus()
		info := m.FormatInformation()
		if st.KernelUpgradeHeld != wantHeld {
			t.Fatalf("HAState.KernelUpgradeHeld = %v, want %v", st.KernelUpgradeHeld, wantHeld)
		}
		if st.KernelUpgradeHoldReason != wantReason {
			t.Fatalf("HAState.KernelUpgradeHoldReason = %q, want %q", st.KernelUpgradeHoldReason, wantReason)
		}
		if strings.Contains(stat, "Held secondary:") != wantHeld {
			t.Fatalf("FormatStatus Held secondary presence disagrees with HAState.KernelUpgradeHeld=%v:\n%s", wantHeld, stat)
		}
		if strings.Contains(info, "Held secondary:") != wantHeld {
			t.Fatalf("FormatInformation Held secondary presence disagrees with HAState.KernelUpgradeHeld=%v:\n%s", wantHeld, info)
		}
		if wantHeld && !strings.Contains(stat, wantReason) {
			t.Fatalf("FormatStatus missing reason %q:\n%s", wantReason, stat)
		}
	}

	check(false, "")
	m.SetKernelUpgradeHold(KernelUpgradeHoldCandidate)
	check(true, KernelUpgradeHoldCandidate)
	m.SetKernelUpgradeHold(KernelUpgradeHoldUnreadableJournal)
	check(true, KernelUpgradeHoldUnreadableJournal)
	m.ClearKernelUpgradeHold()
	check(false, "")
}

// TestForceSecondaryRefusesKernelUpgradeHold19519 pins server-side defense in
// depth: Manager.ForceSecondary refuses while kernelUpgradeHold is active
// (without demoting/stamping ManualFailover or clearing the hold), even if an
// older CLI invokes `in-service-upgrade` without checking HAState first.
func TestForceSecondaryRefusesKernelUpgradeHold19519(t *testing.T) {
	m := NewManager(0, 1)
	m.UpdateConfig(&config.ClusterConfig{
		ClusterID: 1,
		NodeID:    0,
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, Preempt: true, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, Preempt: true, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
		},
	})

	for _, reason := range []string{KernelUpgradeHoldCandidate, KernelUpgradeHoldUnreadableJournal} {
		m.SetKernelUpgradeHold(reason)
		err := m.ForceSecondary()
		if err == nil {
			t.Fatalf("ForceSecondary succeeded while kernelUpgradeHold (%q) active", reason)
		}
		if !strings.Contains(err.Error(), "kernel-upgrade election hold active") ||
			!strings.Contains(err.Error(), reason) {
			t.Fatalf("ForceSecondary error = %v, want kernel-upgrade hold reason %q", err, reason)
		}
		if !m.KernelUpgradeHeld() {
			t.Fatalf("ForceSecondary cleared kernelUpgradeHold (%q)", reason)
		}
		for _, rg := range m.GroupStates() {
			if rg.ManualFailover || rg.Weight == 0 {
				t.Fatalf("RG %d mutated despite ForceSecondary refusal: %+v", rg.GroupID, rg)
			}
		}
	}

	// Control: once the hold is cleared, ForceSecondary works normally.
	m.ClearKernelUpgradeHold()
	if err := m.ForceSecondary(); err != nil {
		t.Fatalf("ForceSecondary after ClearKernelUpgradeHold: %v", err)
	}
	for _, rg := range m.GroupStates() {
		if !rg.ManualFailover || rg.Weight != 0 {
			t.Fatalf("RG %d not drained after control ForceSecondary: %+v", rg.GroupID, rg)
		}
	}
}

// TestForceSecondaryRefusesKernelUpgradeHoldArmedDuringPreHook19519 pins the
// post-runPreHook re-check in ForceSecondary: if SetKernelUpgradeHold races
// while ForceSecondary unlocked m.mu to run the pre-manual-failover hook,
// ForceSecondary must refuse cleanly, preserve m.mu lock balance, release its
// failover reservation (so a later ForceSecondary after clearing the hold
// succeeds without "already in progress"), and leave every RG un-mutated.
func TestForceSecondaryRefusesKernelUpgradeHoldArmedDuringPreHook19519(t *testing.T) {
	m := NewManager(0, 1)
	m.UpdateConfig(&config.ClusterConfig{
		ClusterID: 1,
		NodeID:    0,
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, Preempt: true, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, Preempt: true, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
		},
	})

	hookRan := false
	m.SetPreManualFailoverHook(func(rgID int) error {
		if !hookRan {
			hookRan = true
			m.SetKernelUpgradeHold(KernelUpgradeHoldCandidate)
		}
		return nil
	})

	err := m.ForceSecondary()
	if !hookRan {
		t.Fatal("pre-manual-failover hook did not run")
	}
	if err == nil {
		t.Fatal("ForceSecondary succeeded after kernelUpgradeHold armed during pre-hook")
	}
	if !strings.Contains(err.Error(), "kernel-upgrade election hold active") ||
		!strings.Contains(err.Error(), KernelUpgradeHoldCandidate) {
		t.Fatalf("ForceSecondary error = %v, want candidate kernel-upgrade hold refusal", err)
	}
	if !m.KernelUpgradeHeld() {
		t.Fatal("ForceSecondary cleared kernelUpgradeHold armed during pre-hook")
	}
	for _, rg := range m.GroupStates() {
		if rg.ManualFailover || rg.Weight == 0 {
			t.Fatalf("RG %d mutated despite post-hook ForceSecondary refusal: %+v", rg.GroupID, rg)
		}
	}

	// Clear the hook and hold: lock must be balanced and reservation released
	// so a subsequent ForceSecondary succeeds cleanly.
	m.SetPreManualFailoverHook(nil)
	m.ClearKernelUpgradeHold()
	if err := m.ForceSecondary(); err != nil {
		t.Fatalf("subsequent ForceSecondary after post-hook refusal failed (leaked reservation?): %v", err)
	}
	for _, rg := range m.GroupStates() {
		if !rg.ManualFailover || rg.Weight != 0 {
			t.Fatalf("RG %d not drained after subsequent ForceSecondary: %+v", rg.GroupID, rg)
		}
	}
}
