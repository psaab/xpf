package cluster

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19451: ForceSecondary (ISSU drain) must enforce peer-takeover-ready
// admission under m.mu both before and after its unlocked pre-hook barrier,
// and RollbackForcedSecondary must cleanly undo the weight-0 drain pin on
// unconfirmed handoff without clearing a node-global kernel-upgrade hold.

func newISSUDrainFixture19451(t *testing.T) *Manager {
	t.Helper()
	m := NewManager(0, 1)
	m.UpdateConfig(makeConfig(
		makeRG(0, false, map[int]int{0: 200, 1: 100}),
		makeRG(1, false, map[int]int{0: 200, 1: 100}),
	))
	drainEvents(m, 4)
	if !m.IsLocalPrimary(0) || !m.IsLocalPrimary(1) {
		t.Fatal("fixture: node 0 must start primary for RG0 and RG1")
	}
	return m
}

func assertUndemoted19451(t *testing.T, m *Manager, rgIDs ...int) {
	t.Helper()
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, id := range rgIDs {
		rg := m.groups[id]
		if rg == nil {
			t.Fatalf("RG %d missing", id)
		}
		if rg.State != StatePrimary {
			t.Errorf("RG %d: state = %s, want primary (refused ForceSecondary must not demote)", id, rg.State)
		}
		if rg.Weight <= 0 {
			t.Errorf("RG %d: weight = %d, want > 0", id, rg.Weight)
		}
		if rg.ManualFailover || rg.forcedSecondary {
			t.Errorf("RG %d: ManualFailover=%v forcedSecondary=%v, want both false", id, rg.ManualFailover, rg.forcedSecondary)
		}
	}
}

func TestForceSecondaryRefusesUnreadyPeer19451(t *testing.T) {
	cases := []struct {
		name string
		pkt  *HeartbeatPacket
	}{
		{
			name: "positive-weight-not-takeover-ready-xpfr",
			pkt: &HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
				},
				NotTakeoverReadyGroups: []uint8{1},
			},
		},
		{
			name: "arm-floor-weight-1",
			pkt: &HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 1, State: uint8(StateSecondary)},
				},
			},
		},
		{
			name: "peer-weight-zero",
			pkt: &HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 0, State: uint8(StateSecondary)},
				},
			},
		},
		{
			name: "missing-peer-rg",
			pkt: &HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
				},
			},
		},
		{
			name: "peer-secondary-hold",
			pkt: &HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondaryHold)},
				},
			},
		},
		{
			name: "peer-disabled",
			pkt: &HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateDisabled)},
				},
			},
		},
		{
			name: "peer-lost",
			pkt: &HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateLost)},
				},
			},
		},
		{
			name: "peer-primary-weight-zero",
			pkt: &HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 0, State: uint8(StatePrimary)},
				},
			},
		},
		{
			name: "dual-active-peer-primary-not-takeover-ready",
			pkt: &HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 1, State: uint8(StatePrimary)},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newISSUDrainFixture19451(t)
			m.handlePeerHeartbeat(tc.pkt)
			drainEvents(m, 4)

			preHookCalls := 0
			m.SetPreManualFailoverHook(func(rgID int) error {
				preHookCalls++
				return nil
			})

			err := m.ForceSecondary()
			if !errors.Is(err, ErrPeerNotTakeoverReady) {
				t.Fatalf("ForceSecondary err = %v, want ErrPeerNotTakeoverReady", err)
			}
			if preHookCalls != 0 {
				t.Errorf("pre-hook ran %d times on refused peer readiness, want 0", preHookCalls)
			}
			assertUndemoted19451(t, m, 0, 1)
		})
	}
}

func TestForceSecondaryTOCTOUPeerBecomesUnreadyDuringPreHook19451(t *testing.T) {
	m := newISSUDrainFixture19451(t)
	healthyPkt := &HeartbeatPacket{
		NodeID: 1, ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
		},
	}
	m.handlePeerHeartbeat(healthyPkt)
	drainEvents(m, 4)

	hookRan := false
	m.SetPreManualFailoverHook(func(rgID int) error {
		if !hookRan {
			hookRan = true
			// Peer loses takeover readiness while ForceSecondary holds no lock.
			m.handlePeerHeartbeat(&HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
				},
				NotTakeoverReadyGroups: []uint8{1},
			})
		}
		return nil
	})

	err := m.ForceSecondary()
	if !hookRan {
		t.Fatal("pre-hook did not run")
	}
	if !errors.Is(err, ErrPeerNotTakeoverReady) {
		t.Fatalf("ForceSecondary err = %v, want ErrPeerNotTakeoverReady after TOCTOU readiness drop", err)
	}
	assertUndemoted19451(t, m, 0, 1)

	// Reservation must be cleanly released so a retry succeeds once peer recovers.
	m.SetPreManualFailoverHook(nil)
	m.handlePeerHeartbeat(healthyPkt)
	if err := m.ForceSecondary(); err != nil {
		t.Fatalf("retry ForceSecondary after peer recovery failed: %v", err)
	}
	for _, rg := range m.GroupStates() {
		if rg.State != StateSecondary || rg.Weight != 0 || !rg.ManualFailover {
			t.Errorf("RG %d not drained on retry: %+v", rg.GroupID, rg)
		}
	}
}

func TestForceSecondaryPermitsAlreadyPrimaryPeerAndSkipsDisabledLocalRG19451(t *testing.T) {
	m := NewManager(0, 1)
	m.UpdateConfig(makeConfig(
		makeRG(0, false, map[int]int{0: 200, 1: 100}),
		makeRG(1, false, map[int]int{0: 100, 1: 200}),
		makeRG(2, false, map[int]int{0: 200, 1: 100}),
	))
	drainEvents(m, 6)
	m.mu.Lock()
	m.setLocalRGStateLocked(m.groups[1], StateSecondary)
	m.setLocalRGStateLocked(m.groups[2], StateDisabled)
	m.mu.Unlock()

	// RG0: peer secondary + takeover-ready.
	// RG1: peer already primary but flagged NotTakeoverReady (#9452 DEGRADED
	// primary) — unified #19396 admission refuses rather than draining into a
	// peer state that WaitForUpgradeHandoff / DrainComplete would reject.
	// RG2: local disabled — peer missing RG2 must not block ForceSecondary.
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID: 1, ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			{GroupID: 1, Priority: 200, Weight: 255, State: uint8(StatePrimary)},
		},
		NotTakeoverReadyGroups: []uint8{1},
	})
	drainEvents(m, 6)

	if err := m.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
		t.Fatalf("ForceSecondary with degraded already-primary peer RG1 err = %v, want ErrPeerNotTakeoverReady (#19396)", err)
	}

	// Healthy non-degraded already-primary peer RG1 + disabled local RG2: permitted.
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID: 1, ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			{GroupID: 1, Priority: 200, Weight: 255, State: uint8(StatePrimary)},
		},
	})
	drainEvents(m, 6)

	if err := m.ForceSecondary(); err != nil {
		t.Fatalf("ForceSecondary failed with healthy already-primary peer RG1 and disabled RG2: %v", err)
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.groups[0].State != StateSecondary || m.groups[0].Weight != 0 || !m.groups[0].forcedSecondary {
		t.Errorf("RG0 not drained: %+v", m.groups[0])
	}
	if m.groups[1].State != StateSecondary || m.groups[1].Weight != 0 || !m.groups[1].forcedSecondary {
		t.Errorf("RG1 not drained: %+v", m.groups[1])
	}
	if m.groups[2].State != StateDisabled || m.groups[2].forcedSecondary {
		t.Errorf("disabled RG2 mutated: %+v", m.groups[2])
	}
}

func TestForceSecondaryHealthyPairDrainsAndConfirmsHandoff19451(t *testing.T) {
	cfg := &config.ClusterConfig{
		ClusterID:        1,
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, Preempt: false, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, Preempt: false, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	}
	node0 := NewManager(0, 1)
	node1 := NewManager(1, 1)
	node0.UpdateConfig(cfg)
	node1.UpdateConfig(cfg)
	for _, id := range []int{0, 1} {
		node0.SetMonitorWeight(id, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
		node1.SetMonitorWeight(id, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
		node0.SetRGReady(id, true, nil)
		node1.SetRGReady(id, true, nil)
	}
	// Backdate ReadySince past takeoverHoldTime so both nodes are takeover-ready.
	for _, n := range []*Manager{node0, node1} {
		n.mu.Lock()
		for _, rg := range n.groups {
			rg.ReadySince = time.Now().Add(-n.takeoverHoldTime - time.Second)
		}
		n.mu.Unlock()
	}
	exchange := func(rounds int) {
		for range rounds {
			node1.handlePeerHeartbeat(node0.buildHeartbeat())
			node0.handlePeerHeartbeat(node1.buildHeartbeat())
		}
		drainEvents(node0, 20)
		drainEvents(node1, 20)
	}
	exchange(3)
	if !node0.IsLocalPrimary(0) || !node0.IsLocalPrimary(1) {
		t.Fatal("setup: node0 must be primary on RG0 and RG1")
	}

	// While node1 is NOT ready, ForceSecondary on node0 MUST refuse.
	node1.SetRGReady(1, false, []string{"helper restarting"})
	exchange(2)
	if err := node0.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
		t.Fatalf("ForceSecondary against unready node1 err = %v, want ErrPeerNotTakeoverReady", err)
	}
	assertUndemoted19451(t, node0, 0, 1)

	// Once node1 is takeover-ready again, ForceSecondary succeeds and handoff confirms.
	node1.SetRGReady(1, true, nil)
	node1.mu.Lock()
	node1.groups[1].ReadySince = time.Now().Add(-node1.takeoverHoldTime - time.Second)
	node1.mu.Unlock()
	exchange(2)

	if err := node0.ForceSecondary(); err != nil {
		t.Fatalf("ForceSecondary against ready node1 failed: %v", err)
	}
	exchange(3)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if !node0.WaitForUpgradeHandoff(ctx, 5*time.Millisecond) {
		t.Fatal("WaitForUpgradeHandoff did not confirm after healthy peer takeover")
	}
	if !node1.IsLocalPrimary(0) || !node1.IsLocalPrimary(1) {
		t.Fatalf("node1 must own RG0 and RG1 after drain: rg0=%v rg1=%v",
			node1.IsLocalPrimary(0), node1.IsLocalPrimary(1))
	}
}

func TestForceSecondaryRefusesPeerUnderElectionHold19451(t *testing.T) {
	cfg := &config.ClusterConfig{
		ClusterID: 1,
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	}
	node0 := NewManager(0, 1)
	node1 := NewManager(1, 1)
	node0.UpdateConfig(cfg)
	node1.UpdateConfig(cfg)
	drainEvents(node0, 4)
	drainEvents(node1, 4)
	node0.handlePeerHeartbeat(node1.buildHeartbeat())
	node1.handlePeerHeartbeat(node0.buildHeartbeat())
	drainEvents(node0, 4)
	drainEvents(node1, 4)

	// Arm #16016 recovery hold on node1 (secondary): node1 cannot promote.
	node1.unkeyedGrace.recoveryHold.Store(true)
	pkt := node1.buildHeartbeat()
	if len(pkt.NotTakeoverReadyGroups) != 1 || pkt.NotTakeoverReadyGroups[0] != 0 {
		t.Fatalf("election-held peer NotTakeoverReadyGroups = %v, want [0]", pkt.NotTakeoverReadyGroups)
	}
	node0.handlePeerHeartbeat(pkt)
	if err := node0.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
		t.Fatalf("ForceSecondary against election-held peer err = %v, want ErrPeerNotTakeoverReady", err)
	}
	assertUndemoted19451(t, node0, 0)
}

func TestRollbackForcedSecondaryClearsPinAndPreservesKernelHold19451(t *testing.T) {
	m := newISSUDrainFixture19451(t)
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID: 1, ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
		},
	})
	if err := m.ForceSecondary(); err != nil {
		t.Fatalf("ForceSecondary: %v", err)
	}
	// Simulate kernelUpgradeHold racing in before rollback: RollbackForcedSecondary
	// MUST NOT clear it (#15239/#19519).
	m.SetKernelUpgradeHold(KernelUpgradeHoldCandidate)

	if err := m.RollbackForcedSecondary(); err != nil {
		t.Fatalf("RollbackForcedSecondary: %v", err)
	}
	if !m.KernelUpgradeHeld() {
		t.Fatal("RollbackForcedSecondary cleared kernelUpgradeHold (must preserve #15239/#19519)")
	}
	m.mu.RLock()
	for _, id := range []int{0, 1} {
		rg := m.groups[id]
		if rg.forcedSecondary || rg.ManualFailover || rg.Weight == 0 {
			t.Errorf("RG %d pin not cleared by RollbackForcedSecondary: %+v", id, rg)
		}
	}
	m.mu.RUnlock()

	// Without kernel hold, RollbackForcedSecondary restores primary ownership
	// when the peer never promoted.
	m.ClearKernelUpgradeHold()
	if err := m.ForceSecondary(); err != nil {
		t.Fatalf("second ForceSecondary: %v", err)
	}
	if err := m.RollbackForcedSecondary(); err != nil {
		t.Fatalf("second RollbackForcedSecondary: %v", err)
	}
	assertUndemoted19451(t, m, 0, 1)
}

func TestUpgradeDrainReportWithRollback19451(t *testing.T) {
	rolledBack := strings.Join(UpgradeDrainReportWithRollback(false, nil), "\n")
	for _, want := range []string{
		"NOT confirmed",
		"rolled back",
		"Do NOT stop xpfd yet",
		"show chassis cluster status",
		"request chassis cluster failover reset redundancy-group <id>",
	} {
		if !strings.Contains(rolledBack, want) {
			t.Errorf("rolled-back report missing %q:\n%s", want, rolledBack)
		}
	}
	if strings.Contains(rolledBack, "systemctl stop") {
		t.Errorf("rolled-back report must not contain systemctl stop:\n%s", rolledBack)
	}

	rbFailed := strings.Join(UpgradeDrainReportWithRollback(false, errors.New("boom")), "\n")
	for _, want := range []string{
		"NOT confirmed",
		"rollback",
		"FAILED",
		"boom",
		"Do NOT stop xpfd yet",
		"request chassis cluster failover reset redundancy-group <id>",
	} {
		if !strings.Contains(rbFailed, want) {
			t.Errorf("rollback-failed report missing %q:\n%s", want, rbFailed)
		}
	}
	if strings.Contains(rbFailed, "systemctl stop") {
		t.Errorf("rollback-failed report must not contain systemctl stop:\n%s", rbFailed)
	}
}

func TestForceSecondaryClearsTransferCommitGraceAndConfirmsHandoff19451(t *testing.T) {
	for _, tc := range []struct {
		name string
		arm  func(m *Manager)
		rgs  []int
	}{
		{
			name: "single-rg-commit",
			arm:  func(m *Manager) { m.notePeerTransferCommitted(0) },
			rgs:  []int{0},
		},
		{
			name: "batch-commit",
			arm:  func(m *Manager) { m.notePeerTransferCommittedBatch([]int{0, 1}) },
			rgs:  []int{0, 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newISSUDrainFixture19451(t)
			m.handlePeerHeartbeat(&HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
				},
			})
			drainEvents(m, 4)

			// Simulate a recent completed transfer commit arming a >=11s grace window
			// that overrides m.peerGroups[rg].State to StateSecondaryHold locally.
			tc.arm(m)
			m.mu.RLock()
			for _, id := range tc.rgs {
				pg := m.peerGroups[id]
				if !pg.StateOverriddenLocally || pg.State != StateSecondaryHold || pg.wireState != StateSecondary {
					m.mu.RUnlock()
					t.Fatalf("setup RG %d: expected locally overridden StateSecondaryHold over wire StateSecondary, got %+v", id, pg)
				}
			}
			m.mu.RUnlock()

			if _, err := m.ForceSecondaryWithGen(); err != nil {
				t.Fatalf("ForceSecondaryWithGen with active transfer-commit grace over ready peer failed: %v", err)
			}

			// Peer now promotes and reports StatePrimary on both RGs. Because
			// ForceSecondary cleared peerTransferCommitGraceUntil, the heartbeat must
			// NOT be masked back to StateSecondaryHold and WaitForUpgradeHandoff must
			// confirm immediately.
			m.handlePeerHeartbeat(&HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
					{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
				},
			})
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			if !m.WaitForUpgradeHandoff(ctx, 5*time.Millisecond) {
				t.Fatal("WaitForUpgradeHandoff failed to confirm after ForceSecondary cleared transfer-commit grace")
			}
		})
	}
}

func TestForceSecondaryRefusesIneligibleWireStateUnderTransferGrace19451(t *testing.T) {
	for _, badState := range []NodeState{StateSecondaryHold, StateDisabled, StateLost} {
		t.Run(badState.String(), func(t *testing.T) {
			m := newISSUDrainFixture19451(t)
			m.handlePeerHeartbeat(&HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
				},
			})
			m.notePeerTransferCommitted(1)
			// Peer's real wire state becomes ineligible while the local
			// transfer-commit grace window still masks pg.State as
			// StateSecondaryHold with StateOverriddenLocally=true.
			m.handlePeerHeartbeat(&HeartbeatPacket{
				NodeID: 1, ClusterID: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
					{GroupID: 1, Priority: 100, Weight: 255, State: uint8(badState)},
				},
			})
			m.mu.RLock()
			pg := m.peerGroups[1]
			m.mu.RUnlock()
			if !pg.StateOverriddenLocally || pg.wireState != badState {
				t.Fatalf("setup: want StateOverriddenLocally=true wireState=%s, got %+v", badState, pg)
			}

			if err := m.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
				t.Fatalf("ForceSecondary with wire state %s under grace err = %v, want ErrPeerNotTakeoverReady", badState, err)
			}
			assertUndemoted19451(t, m, 0, 1)
		})
	}
}

func TestForceSecondaryRefusesStaleHeartbeatAndExpiredEchoLease19451(t *testing.T) {
	t.Run("stale-lastPeerHeartbeatAt", func(t *testing.T) {
		m := newISSUDrainFixture19451(t)
		m.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID: 1, ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
				{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			},
		})
		m.SetPeerHeartbeatAgeForTesting(5 * time.Second)
		if err := m.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
			t.Fatalf("ForceSecondary with stale heartbeat err = %v, want ErrPeerNotTakeoverReady", err)
		}
		assertUndemoted19451(t, m, 0, 1)
	})

	t.Run("expired-echo-lease-non-primary", func(t *testing.T) {
		m := newISSUDrainFixture19451(t)
		m.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID: 1, ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
				{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			},
		})
		m.mu.Lock()
		pg := m.peerGroups[1]
		pg.heartbeatEchoLeaseUntil = time.Now().Add(-time.Second)
		m.peerGroups[1] = pg
		m.mu.Unlock()
		if err := m.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
			t.Fatalf("ForceSecondary with expired echo lease err = %v, want ErrPeerNotTakeoverReady", err)
		}
		assertUndemoted19451(t, m, 0, 1)
	})

	t.Run("zero-lastPeerHeartbeatAt-with-active-receiver", func(t *testing.T) {
		m := newISSUDrainFixture19451(t)
		m.mu.Lock()
		m.peerAlive = true
		m.hbReceiver = &heartbeatReceiver{}
		m.lastPeerHeartbeatAt = time.Time{}
		m.peerGroups[0] = PeerGroupState{GroupID: 0, Weight: 255, State: StateSecondary, wireState: StateSecondary, takeoverReady: true}
		m.peerGroups[1] = PeerGroupState{GroupID: 1, Weight: 255, State: StateSecondary, wireState: StateSecondary, takeoverReady: true}
		m.mu.Unlock()
		if err := m.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
			t.Fatalf("ForceSecondary with active receiver and zero lastPeerHeartbeatAt err = %v, want ErrPeerNotTakeoverReady", err)
		}
		assertUndemoted19451(t, m, 0, 1)
	})
}

func TestRollbackForcedSecondaryGenRestoresPreDrainPinsUnderPreempt19451(t *testing.T) {
	m := NewManager(0, 1)
	// Preempt: true with node0 higher priority (200 > 100) on every RG:
	// wiping RG1's or RG2's pre-drain pin on rollback would yank them back from peer!
	m.UpdateConfig(makeConfig(
		makeRG(0, true, map[int]int{0: 200, 1: 100}),
		makeRG(1, true, map[int]int{0: 200, 1: 100}),
		makeRG(2, true, map[int]int{0: 200, 1: 100}),
	))
	drainEvents(m, 6)

	// RG0: local primary (peer secondary).
	// RG1: operator previously ran ManualFailover (StateSecondaryHold, peer primary).
	// RG2: completed transfer pinned local secondary (transferCommitRolePinned, peer primary).
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID: 1, ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
			{GroupID: 2, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
		},
	})
	if _, err := m.ManualFailover(1); err != nil {
		t.Fatalf("ManualFailover(1): %v", err)
	}
	m.mu.Lock()
	rg1HoldAt := m.groups[1].ManualFailoverAt
	m.setLocalRGStateLocked(m.groups[2], StateSecondary)
	m.groups[2].transferCommitRolePinned = true
	m.groups[2].transferCommitRole = StateSecondary
	m.mu.Unlock()
	drainEvents(m, 6)

	gen, err := m.ForceSecondaryWithGen()
	if err != nil {
		t.Fatalf("ForceSecondaryWithGen: %v", err)
	}
	if gen == 0 {
		t.Fatal("ForceSecondaryWithGen returned gen=0, want non-zero")
	}

	// Peer never takes RG0 -> roll back gen.
	if err := m.RollbackForcedSecondaryGen(gen); err != nil {
		t.Fatalf("RollbackForcedSecondaryGen: %v", err)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()
	// RG0: reclaimed primary, weight restored, unpinned.
	rg0 := m.groups[0]
	if rg0.State != StatePrimary || rg0.Weight != 255 || rg0.ManualFailover || rg0.forcedSecondary {
		t.Errorf("RG0 after rollback = %+v, want Primary/255/unpinned", rg0)
	}
	// RG1: pre-drain ManualFailover hold restored (stays SecondaryHold, NOT yanked back under Preempt!).
	rg1 := m.groups[1]
	if rg1.State != StateSecondaryHold || !rg1.ManualFailover || !rg1.ManualFailoverAt.Equal(rg1HoldAt) || rg1.forcedSecondary || rg1.Weight != 255 {
		t.Errorf("RG1 after rollback = state=%s manual=%v at=%v forced=%v weight=%d, want SecondaryHold/true/%v/false/255",
			rg1.State, rg1.ManualFailover, rg1.ManualFailoverAt, rg1.forcedSecondary, rg1.Weight, rg1HoldAt)
	}
	// RG2: pre-drain transferCommitRolePinned restored (stays Secondary, NOT yanked back under Preempt!).
	rg2 := m.groups[2]
	if rg2.State != StateSecondary || !rg2.transferCommitRolePinned || rg2.transferCommitRole != StateSecondary || rg2.ManualFailover || rg2.forcedSecondary || rg2.Weight != 255 {
		t.Errorf("RG2 after rollback = state=%s pinned=%v role=%s manual=%v forced=%v weight=%d, want Secondary/true/secondary/false/false/255",
			rg2.State, rg2.transferCommitRolePinned, rg2.transferCommitRole, rg2.ManualFailover, rg2.forcedSecondary, rg2.Weight)
	}
}

func TestRollbackForcedSecondaryGenIgnoresStaleGeneration19451(t *testing.T) {
	m := newISSUDrainFixture19451(t)
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID: 1, ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
		},
	})
	genA, err := m.ForceSecondaryWithGen()
	if err != nil {
		t.Fatalf("first ForceSecondaryWithGen: %v", err)
	}
	genB, err := m.ForceSecondaryWithGen()
	if err != nil {
		t.Fatalf("second ForceSecondaryWithGen: %v", err)
	}
	if genB <= genA {
		t.Fatalf("genB=%d <= genA=%d, want strictly monotonic", genB, genA)
	}

	// Delayed rollback from call A must NOT clear call B's active drain pin.
	if err := m.RollbackForcedSecondaryGen(genA); err != nil {
		t.Fatalf("RollbackForcedSecondaryGen(genA): %v", err)
	}
	m.mu.RLock()
	for _, id := range []int{0, 1} {
		rg := m.groups[id]
		if !rg.forcedSecondary || rg.forcedSecondaryGen != genB || rg.Weight != 0 || rg.State != StateSecondary {
			m.mu.RUnlock()
			t.Fatalf("stale genA rollback clobbered genB pin on RG %d: %+v", id, rg)
		}
	}
	m.mu.RUnlock()

	// Matching genB rollback DOES clear the pin and restore primary.
	if err := m.RollbackForcedSecondaryGen(genB); err != nil {
		t.Fatalf("RollbackForcedSecondaryGen(genB): %v", err)
	}
	assertUndemoted19451(t, m, 0, 1)
}

func TestForceSecondaryFailsFastWithNoEnabledRGs19451(t *testing.T) {
	m := NewManager(0, 1)
	m.UpdateConfig(makeConfig(makeRG(0, false, map[int]int{0: 200, 1: 100})))
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID: 1, ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
		},
	})
	m.mu.Lock()
	m.setLocalRGStateLocked(m.groups[0], StateDisabled)
	m.mu.Unlock()

	err := m.ForceSecondary()
	if err == nil || !strings.Contains(err.Error(), "no enabled redundancy groups") {
		t.Fatalf("ForceSecondary with all RGs disabled err = %v, want no-enabled-RGs refusal", err)
	}
}
