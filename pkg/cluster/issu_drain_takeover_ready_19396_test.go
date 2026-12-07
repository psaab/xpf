package cluster

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19396: HAState must export peer per-RG takeover readiness, weight, and
// monitor failures; ForceSecondary must refuse a peer with failed monitors or
// closed readiness gate; and WaitForUpgradeHandoff must NOT be satisfied by a
// #9452 fail-open DEGRADED peer primary promotion.

func newTwoManagerClusterPair19396(t *testing.T) (nodeB, nodeA *Manager, exchange func(int)) {
	t.Helper()
	cfg := &config.ClusterConfig{
		ClusterID:        1,
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, Preempt: false, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, Preempt: false, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	}
	// Node B (node 0) is the healthy primary; Node A (node 1) is the secondary.
	nodeB = NewManager(0, 1)
	nodeA = NewManager(1, 1)
	nodeB.UpdateConfig(cfg)
	nodeA.UpdateConfig(cfg)
	for _, id := range []int{0, 1} {
		nodeB.SetMonitorWeight(id, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
		nodeA.SetMonitorWeight(id, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
		nodeB.SetRGReady(id, true, nil)
		nodeA.SetRGReady(id, true, nil)
	}
	for _, n := range []*Manager{nodeB, nodeA} {
		n.mu.Lock()
		for _, rg := range n.groups {
			rg.ReadySince = time.Now().Add(-n.takeoverHoldTime - time.Second)
		}
		n.mu.Unlock()
	}
	exchange = func(rounds int) {
		for range rounds {
			nodeA.handlePeerHeartbeat(nodeB.buildHeartbeat())
			nodeB.handlePeerHeartbeat(nodeA.buildHeartbeat())
		}
		drainEvents(nodeB, 20)
		drainEvents(nodeA, 20)
	}
	exchange(3)
	if !nodeB.IsLocalPrimary(0) || !nodeB.IsLocalPrimary(1) {
		t.Fatal("setup: nodeB must start primary on RG0 and RG1")
	}
	if nodeA.IsLocalPrimary(0) || nodeA.IsLocalPrimary(1) {
		t.Fatal("setup: nodeA must start secondary on RG0 and RG1")
	}
	return nodeB, nodeA, exchange
}

func TestHAStateExportsPeerTakeoverReadinessAndBlocksDegradedHandoff19396(t *testing.T) {
	nodeB, nodeA, exchange := newTwoManagerClusterPair19396(t)

	// Healthy ready peer A: HAState exports PeerTakeoverReadyKnown=true,
	// PeerTakeoverReady=true, PeerWeight=255 for both RGs.
	st := nodeB.HAState()
	if !st.PeerAlive || len(st.Groups) != 2 {
		t.Fatalf("healthy HAState = %+v, want PeerAlive=true with 2 groups", st)
	}
	for _, g := range st.Groups {
		if !g.PeerStateKnown || !g.PeerTakeoverReadyKnown || !g.PeerTakeoverReady || g.PeerWeight != maxRedundancyGroupWeight {
			t.Errorf("healthy RG %d: peerStateKnown=%v peerTakeoverReadyKnown=%v peerTakeoverReady=%v peerWeight=%d, want true/true/true/255",
				g.ID, g.PeerStateKnown, g.PeerTakeoverReadyKnown, g.PeerTakeoverReady, g.PeerWeight)
		}
		if len(g.PeerMonitorFailures) != 0 {
			t.Errorf("healthy RG %d: unexpected PeerMonitorFailures=%v", g.ID, g.PeerMonitorFailures)
		}
	}

	// Secondary A becomes unready on RG1 (weight remains 255, XPFR NotTakeoverReadyGroups=[1]).
	nodeA.SetRGReady(1, false, []string{"helper restarting"})
	exchange(2)

	st = nodeB.HAState()
	if !st.Groups[0].PeerTakeoverReadyKnown || !st.Groups[0].PeerTakeoverReady {
		t.Errorf("RG0 peer readiness unexpectedly dropped: %+v", st.Groups[0])
	}
	if !st.Groups[1].PeerTakeoverReadyKnown || st.Groups[1].PeerTakeoverReady {
		t.Errorf("RG1 peer readiness = known:%v ready:%v, want known:true ready:false",
			st.Groups[1].PeerTakeoverReadyKnown, st.Groups[1].PeerTakeoverReady)
	}
	if st.Groups[1].PeerWeight != maxRedundancyGroupWeight {
		t.Errorf("RG1 peerWeight = %d, want 255 (readiness closed despite full weight)", st.Groups[1].PeerWeight)
	}

	// ForceSecondary on B MUST refuse rather than demoting and triggering
	// #9452 DEGRADED promotion on A.
	if err := nodeB.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
		t.Fatalf("ForceSecondary against unready peer A err = %v, want ErrPeerNotTakeoverReady", err)
	}
	if !nodeB.IsLocalPrimary(0) || !nodeB.IsLocalPrimary(1) {
		t.Fatal("nodeB must remain primary after refused ForceSecondary")
	}
	if nodeA.IsLocalPrimary(0) || nodeA.IsLocalPrimary(1) {
		t.Fatal("unready nodeA must NOT have promoted DEGRADED after refused ForceSecondary")
	}

	// Defense-in-depth: simulate B having already dropped to weight 0 / secondary
	// (e.g. peer lost readiness AFTER ForceSecondary committed), causing unready
	// nodeA to promote DEGRADED via #9452 peerYieldedOwnership.
	nodeB.mu.Lock()
	for _, rg := range nodeB.groups {
		rg.Weight = 0
		rg.forcedSecondary = true
		rg.ManualFailover = true
		nodeB.setLocalRGStateLocked(rg, StateSecondary)
	}
	nodeB.mu.Unlock()
	exchange(3)

	if !nodeA.IsLocalPrimary(1) {
		t.Fatal("fixture: unready nodeA should have promoted DEGRADED on RG1 when nodeB advertised weight 0 (#9452)")
	}
	st = nodeB.HAState()
	if st.Groups[1].PeerState != StatePrimary {
		t.Fatalf("RG1 peer state = %s, want primary (DEGRADED promotion)", st.Groups[1].PeerState)
	}
	if !st.Groups[1].PeerTakeoverReadyKnown || st.Groups[1].PeerTakeoverReady {
		t.Fatalf("RG1 DEGRADED primary peer must report PeerTakeoverReadyKnown=true PeerTakeoverReady=false, got %+v", st.Groups[1])
	}
	// WaitForUpgradeHandoff MUST NOT confirm a #9452 DEGRADED promotion!
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if nodeB.WaitForUpgradeHandoff(ctx, 5*time.Millisecond) {
		t.Fatal("WaitForUpgradeHandoff confirmed handoff on a #9452 DEGRADED unready peer primary")
	}

	// Once nodeA becomes ready again, PeerTakeoverReady flips true and
	// WaitForUpgradeHandoff confirms immediately.
	nodeA.SetRGReady(1, true, nil)
	nodeA.mu.Lock()
	nodeA.groups[1].ReadySince = time.Now().Add(-nodeA.takeoverHoldTime - time.Second)
	nodeA.mu.Unlock()
	exchange(2)

	st = nodeB.HAState()
	if !st.Groups[1].PeerTakeoverReadyKnown || !st.Groups[1].PeerTakeoverReady {
		t.Fatalf("recovered RG1 peer must report PeerTakeoverReady=true, got %+v", st.Groups[1])
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	if !nodeB.WaitForUpgradeHandoff(ctx2, 5*time.Millisecond) {
		t.Fatal("WaitForUpgradeHandoff failed to confirm once peer A became ready")
	}
}

func TestHAStateAndForceSecondaryPeerMonitorAndArmFloorAndOverride19396(t *testing.T) {
	t.Run("arm-debt-floor-weight-1", func(t *testing.T) {
		nodeB, nodeA, exchange := newTwoManagerClusterPair19396(t)
		nodeA.SetMonitorWeight(1, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)
		exchange(2)

		st := nodeB.HAState()
		if st.Groups[1].PeerWeight != ArmFloorWeight {
			t.Fatalf("RG1 peerWeight = %d, want ArmFloorWeight (%d)", st.Groups[1].PeerWeight, ArmFloorWeight)
		}
		if !st.Groups[1].PeerTakeoverReadyKnown || st.Groups[1].PeerTakeoverReady {
			t.Fatalf("RG1 arm-debt peer must report PeerTakeoverReady=false, got %+v", st.Groups[1])
		}
		if err := nodeB.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
			t.Fatalf("ForceSecondary against arm-debt peer err = %v, want ErrPeerNotTakeoverReady", err)
		}
	})

	t.Run("peer-failed-monitor-blocks-ha-state-and-force-secondary", func(t *testing.T) {
		nodeB, _, _ := newTwoManagerClusterPair19396(t)
		nodeB.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID: 1, ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
				{GroupID: 1, Priority: 100, Weight: 155, State: uint8(StateSecondary)},
			},
			Monitors: []HeartbeatMonitor{
				{RGID: 1, Weight: 100, Up: false, Interface: "ge-0/0/1"},
			},
		})
		st := nodeB.HAState()
		if len(st.Groups[1].PeerMonitorFailures) != 1 || st.Groups[1].PeerMonitorFailures[0] != "ge-0/0/1" {
			t.Fatalf("RG1 PeerMonitorFailures = %v, want [ge-0/0/1]", st.Groups[1].PeerMonitorFailures)
		}
		if !st.Groups[1].PeerTakeoverReadyKnown || st.Groups[1].PeerTakeoverReady {
			t.Fatalf("RG1 with failed peer monitor must report PeerTakeoverReady=false, got %+v", st.Groups[1])
		}
		if err := nodeB.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
			t.Fatalf("ForceSecondary against peer with failed monitor err = %v, want ErrPeerNotTakeoverReady", err)
		}
	})

	t.Run("unadvertised-peer-rg-known-not-ready", func(t *testing.T) {
		nodeB, _, _ := newTwoManagerClusterPair19396(t)
		nodeB.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID: 1, ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			},
		})
		st := nodeB.HAState()
		if st.Groups[1].PeerStateKnown {
			t.Fatalf("unadvertised RG1 PeerStateKnown = true, want false")
		}
		if !st.Groups[1].PeerTakeoverReadyKnown || st.Groups[1].PeerTakeoverReady {
			t.Fatalf("unadvertised RG1 must report PeerTakeoverReadyKnown=true PeerTakeoverReady=false, got %+v", st.Groups[1])
		}
	})

	t.Run("transfer-commit-grace-override-vs-genuine-secondary-hold", func(t *testing.T) {
		nodeB, _, _ := newTwoManagerClusterPair19396(t)
		// Active transfer-commit grace locally overrides pg.State to
		// StateSecondaryHold while pg.wireState is StateSecondary: peer IS ready.
		nodeB.notePeerTransferCommitted(1)
		st := nodeB.HAState()
		if st.Groups[1].PeerState != StateSecondaryHold {
			t.Fatalf("setup: expected locally overridden StateSecondaryHold, got %s", st.Groups[1].PeerState)
		}
		if !st.Groups[1].PeerTakeoverReadyKnown || !st.Groups[1].PeerTakeoverReady {
			t.Fatalf("transfer-commit grace over ready wire StateSecondary must stay PeerTakeoverReady=true, got %+v", st.Groups[1])
		}

		// Peer genuinely advertises StateSecondaryHold on the wire: NOT ready.
		nodeB.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID: 1, ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
				{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondaryHold)},
			},
		})
		st = nodeB.HAState()
		if !st.Groups[1].PeerTakeoverReadyKnown || st.Groups[1].PeerTakeoverReady {
			t.Fatalf("genuine wire StateSecondaryHold must report PeerTakeoverReady=false, got %+v", st.Groups[1])
		}
	})

	t.Run("stale-heartbeat-and-expired-echo-lease", func(t *testing.T) {
		nodeB, _, _ := newTwoManagerClusterPair19396(t)
		nodeB.SetPeerHeartbeatAgeForTesting(5 * time.Second)
		st := nodeB.HAState()
		if !st.Groups[1].PeerTakeoverReadyKnown || st.Groups[1].PeerTakeoverReady {
			t.Fatalf("stale heartbeat must report PeerTakeoverReady=false, got %+v", st.Groups[1])
		}

		// Refresh heartbeat, then expire RG1's echo lease.
		nodeB.handlePeerHeartbeat(&HeartbeatPacket{
			NodeID: 1, ClusterID: 1,
			Groups: []HeartbeatGroup{
				{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
				{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
			},
		})
		nodeB.mu.Lock()
		pg := nodeB.peerGroups[1]
		pg.heartbeatEchoLeaseUntil = time.Now().Add(-time.Second)
		nodeB.peerGroups[1] = pg
		nodeB.mu.Unlock()
		st = nodeB.HAState()
		if !st.Groups[1].PeerTakeoverReadyKnown || st.Groups[1].PeerTakeoverReady {
			t.Fatalf("expired echo lease must report PeerTakeoverReady=false, got %+v", st.Groups[1])
		}
	})
}

// TestIdleHealthyPrimaryVsDegradedPrimary19396 pins the #19396 distinction
// between:
//   - A cleanly promoted primary on an idle userspace cluster whose
//     SetRGReady(1, false, "userspace XSK liveness not proven") fires after
//     promotion while DegradedPromoted==false, Weight==255, and monitors are up:
//     buildHeartbeat must NOT put RG1 in NotTakeoverReadyGroups, so
//     WaitForUpgradeHandoff confirms cleanly and standby upgrades are NOT
//     falsely blocked.
//   - A #9452 DEGRADED primary (DegradedPromoted==true), an arm-floor weight-1
//     primary, a monitor-failed primary, or a stale heartbeat: all MUST be
//     refused uniformly by ForceSecondary, HAState, and WaitForUpgradeHandoff.
func TestIdleHealthyPrimaryVsDegradedPrimary19396(t *testing.T) {
	t.Run("cleanly-promoted-idle-userspace-primary-passes-handoff-and-standby-drain", func(t *testing.T) {
		nodeB, nodeA, exchange := newTwoManagerClusterPair19396(t)
		// Drain ready nodeB cleanly into ready nodeA.
		if err := nodeB.ForceSecondary(); err != nil {
			t.Fatalf("ForceSecondary against ready nodeA: %v", err)
		}
		exchange(3)
		if !nodeA.IsLocalPrimary(0) || !nodeA.IsLocalPrimary(1) {
			t.Fatal("setup: nodeA must cleanly promote primary on RG0/RG1")
		}
		if nodeA.GroupState(1).DegradedPromoted {
			t.Fatal("setup: cleanly promoted nodeA must have DegradedPromoted=false")
		}

		// Simulate idle userspace primary reconcile <=2s after promotion:
		// hasActiveDataRGLocked()==true with zero transit RX flips Ready=false
		// ("userspace XSK liveness not proven") while Weight=255 and monitors UP.
		nodeA.SetRGReady(1, false, []string{"userspace XSK liveness not proven"})
		pkt := nodeA.buildHeartbeat()
		if len(pkt.NotTakeoverReadyGroups) != 0 {
			t.Fatalf("cleanly promoted idle primary advertised NotTakeoverReadyGroups=%v, want empty", pkt.NotTakeoverReadyGroups)
		}
		exchange(2)

		stB := nodeB.HAState()
		if !stB.Groups[1].PeerTakeoverReadyKnown || !stB.Groups[1].PeerTakeoverReady {
			t.Fatalf("idle healthy primary must stay PeerTakeoverReady=true, got %+v", stB.Groups[1])
		}
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if !nodeB.WaitForUpgradeHandoff(ctx, 5*time.Millisecond) {
			t.Fatal("WaitForUpgradeHandoff falsely rejected cleanly promoted idle userspace primary")
		}

		// Symmetrically, upgrading standby nodeB while idle primary nodeA owns
		// RG0/RG1 must pass ForceSecondary (after resetting B's drain pin).
		if err := nodeB.RollbackForcedSecondary(); err != nil {
			t.Fatalf("RollbackForcedSecondary: %v", err)
		}
		exchange(2)
		if err := nodeB.ForceSecondary(); err != nil {
			t.Fatalf("standby ForceSecondary while idle healthy primary owns RGs failed: %v", err)
		}
	})

	t.Run("unified-refusal-for-degraded-armfloor-monfail-and-stale-primary", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(m *Manager)
		}{
			{
				name: "primary-failed-peer-monitor-dual-active-and-handoff",
				mutate: func(m *Manager) {
					m.handlePeerHeartbeat(&HeartbeatPacket{
						NodeID: 1, ClusterID: 1,
						Groups: []HeartbeatGroup{
							{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
							{GroupID: 1, Priority: 100, Weight: 155, State: uint8(StatePrimary)},
						},
						Monitors: []HeartbeatMonitor{
							{RGID: 1, Weight: 100, Up: false, Interface: "ge-0/0/1"},
						},
					})
				},
			},
			{
				name: "primary-arm-floor-weight-1",
				mutate: func(m *Manager) {
					m.handlePeerHeartbeat(&HeartbeatPacket{
						NodeID: 1, ClusterID: 1,
						Groups: []HeartbeatGroup{
							{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
							{GroupID: 1, Priority: 100, Weight: uint8(ArmFloorWeight), State: uint8(StatePrimary)},
						},
					})
				},
			},
			{
				name: "primary-degraded-not-takeover-ready",
				mutate: func(m *Manager) {
					m.handlePeerHeartbeat(&HeartbeatPacket{
						NodeID: 1, ClusterID: 1,
						Groups: []HeartbeatGroup{
							{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
							{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
						},
						NotTakeoverReadyGroups: []uint8{1},
					})
				},
			},
			{
				name: "primary-stale-heartbeat",
				mutate: func(m *Manager) {
					m.handlePeerHeartbeat(&HeartbeatPacket{
						NodeID: 1, ClusterID: 1,
						Groups: []HeartbeatGroup{
							{GroupID: 0, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
							{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StatePrimary)},
						},
					})
					m.SetPeerHeartbeatAgeForTesting(5 * time.Second)
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				nodeB, _, _ := newTwoManagerClusterPair19396(t)
				tc.mutate(nodeB)

				// ForceSecondary must refuse even when local is secondary (split-RG) or primary (dual-active).
				if err := nodeB.ForceSecondary(); !errors.Is(err, ErrPeerNotTakeoverReady) {
					t.Fatalf("ForceSecondary(%s) err = %v, want ErrPeerNotTakeoverReady", tc.name, err)
				}
				// Even if local is already secondary, WaitForUpgradeHandoff MUST reject.
				nodeB.mu.Lock()
				nodeB.setLocalRGStateLocked(nodeB.groups[0], StateSecondary)
				nodeB.setLocalRGStateLocked(nodeB.groups[1], StateSecondary)
				nodeB.mu.Unlock()
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
				defer cancel()
				if nodeB.WaitForUpgradeHandoff(ctx, 5*time.Millisecond) {
					t.Fatalf("WaitForUpgradeHandoff(%s) confirmed, want false", tc.name)
				}
				// HAState must also report PeerTakeoverReadyKnown=true, PeerTakeoverReady=false.
				st := nodeB.HAState()
				if !st.Groups[1].PeerTakeoverReadyKnown || st.Groups[1].PeerTakeoverReady {
					t.Fatalf("HAState(%s) RG1 = %+v, want PeerTakeoverReadyKnown=true PeerTakeoverReady=false", tc.name, st.Groups[1])
				}
			})
		}
	})
}
