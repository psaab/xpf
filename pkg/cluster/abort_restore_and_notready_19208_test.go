package cluster

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19208:
//  1. AbortRemoteTransferOut (and remote transfer-out lease expiry) on a
//     lower-priority incumbent MUST immediately restore StatePrimary regardless
//     of priority ordering or node-ID tie, while preserving localWeight == 0,
//     #18715 prior-hold, peer-already-Primary, and duplicate-node-id guards.
//  2. In "Neither is primary" (both non-preempt and preempt), a healthy,
//     armed, takeover-ready lower-priority / higher-node-ID node must not defer
//     into an ownerless blackhole behind a peer whose heartbeat explicitly
//     advertises !takeoverReady (#18731), while preserving simultaneous
//     cold-boot safety and dual-active-free convergence when the peer becomes
//     ready later.

func pair19208(t *testing.T, preempt bool, prio0, prio1 int) (node0, node1 *Manager) {
	t.Helper()
	cfg := func() *config.ClusterConfig {
		return &config.ClusterConfig{
			ControlInterface: "em0",
			RedundancyGroups: []*config.RedundancyGroup{{
				ID:             2,
				Preempt:        preempt,
				NodePriorities: map[int]int{0: prio0, 1: prio1},
			}},
		}
	}
	node0 = NewManager(0, 1)
	node1 = NewManager(1, 1)
	t.Cleanup(func() { node0.Stop(); node1.Stop() })
	node0.UpdateConfig(cfg())
	node1.UpdateConfig(cfg())
	node0.mu.Lock()
	node0.takeoverHoldTime = 0
	node0.mu.Unlock()
	node1.mu.Lock()
	node1.takeoverHoldTime = 0
	node1.mu.Unlock()
	for _, m := range []*Manager{node0, node1} {
		m.SetMonitorWeight(2, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
		m.SetRGReady(2, true, nil)
	}
	return node0, node1
}

func wireDeliver19208(t *testing.T, dst, src *Manager) {
	t.Helper()
	got, err := UnmarshalHeartbeat(MarshalHeartbeat(src.buildHeartbeat()))
	if err != nil {
		t.Fatalf("heartbeat wire round-trip: %v", err)
	}
	dst.handlePeerHeartbeat(got)
}

// setupLowerPriorityIncumbent19208 puts node1 (prio 100) in StatePrimary and
// node0 (prio 200) in StateSecondary, with fresh wire heartbeats exchanged.
func setupLowerPriorityIncumbent19208(t *testing.T, preempt bool) (node0, node1 *Manager) {
	t.Helper()
	node0, node1 = pair19208(t, preempt, 200, 100)
	node0.mu.Lock()
	node0.setLocalRGStateLocked(node0.groups[2], StateSecondary)
	node0.mu.Unlock()
	node1.mu.Lock()
	node1.setLocalRGStateLocked(node1.groups[2], StatePrimary)
	node1.mu.Unlock()
	// Make node0 not ready before exchanging heartbeats so preempt doesn't
	// immediately move RG2 to node0 during fixture setup.
	node0.SetRGReady(2, false, []string{"setup: requester not ready"})
	wireDeliver19208(t, node1, node0)
	wireDeliver19208(t, node0, node1)
	if !node1.IsLocalPrimary(2) || node0.IsLocalPrimary(2) {
		t.Fatalf("fixture: want node1 primary, node0 secondary; got node0=%v node1=%v",
			node0.IsLocalPrimary(2), node1.IsLocalPrimary(2))
	}
	return node0, node1
}

// Exact reproduction of the live loss outage (#19208): lower-priority node1
// (prio 100) demotes for a planned transfer to higher-priority node0 (prio
// 200); node0 loses readiness (!takeoverReady) and sends AbortRemoteTransferOut
// -> node1 MUST immediately re-promote to StatePrimary with zero ownerless
// window (both when node1 is healthy-ready and on #19140 degraded rollback).
func TestAbortRemoteTransferOutRestoresLowerPriorityIncumbent19208(t *testing.T) {
	for _, tc := range []struct {
		name       string
		preempt    bool
		localReady bool
	}{
		{"non-preempt/local-ready", false, true},
		{"non-preempt/local-degraded-rollback", false, false},
		{"preempt/local-ready", true, true},
		{"preempt/local-degraded-rollback", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node0, node1 := setupLowerPriorityIncumbent19208(t, tc.preempt)
			if !tc.localReady {
				node1.SetRGReady(2, false, []string{"#19140 missing shim on one member"})
			}

			// Planned transfer-out on lower-priority incumbent node1.
			if _, err := node1.ManualFailover(2); err != nil {
				t.Fatalf("ManualFailover on node1: %v", err)
			}
			node1.ArmRemoteTransferOutLease([]int{2}, 42)
			if node1.IsLocalPrimary(2) {
				t.Fatal("setup: node1 must be demoted into secondary-hold for transfer-out")
			}

			// Deliver node0's Secondary !takeoverReady heartbeat.
			node0.SetRGReady(2, false, []string{"userspace data interface ge-0-0-1 has no XDP shim attached"})
			wireDeliver19208(t, node1, node0)

			// node0 aborts the transfer: node1 MUST immediately restore Primary.
			if err := node1.AbortRemoteTransferOut(2, 42); err != nil {
				t.Fatalf("AbortRemoteTransferOut: %v", err)
			}
			if !node1.IsLocalPrimary(2) {
				t.Fatalf("node1 state = %s after AbortRemoteTransferOut, want Primary immediately (#19208)",
					node1.GroupState(2).State)
			}
			if !tc.localReady && !node1.GroupState(2).DegradedPromoted {
				t.Fatal("degraded rollback must surface DegradedPromoted")
			}
			if node0.IsLocalPrimary(2) {
				t.Fatal("node0 unexpectedly became Primary during aborted transfer")
			}
		})
	}
}

// Same lower-priority incumbent shape, but the requester crashes / drops its
// abort frame and the remote transfer-out lease expires (election.go:170-171):
// node1 MUST immediately restore StatePrimary on lease expiry when the peer is
// not takeover-ready.
func TestLapsedTransferOutLeaseRestoresLowerPriorityIncumbent19208(t *testing.T) {
	for _, tc := range []struct {
		name       string
		preempt    bool
		localReady bool
	}{
		{"non-preempt/local-ready", false, true},
		{"non-preempt/local-degraded-rollback", false, false},
		{"preempt/local-ready", true, true},
		{"preempt/local-degraded-rollback", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node0, node1 := setupLowerPriorityIncumbent19208(t, tc.preempt)
			if !tc.localReady {
				node1.SetRGReady(2, false, []string{"#19140 missing shim on one member"})
			}

			if _, err := node1.ManualFailover(2); err != nil {
				t.Fatalf("ManualFailover on node1: %v", err)
			}
			node1.ArmRemoteTransferOutLease([]int{2}, 99)

			node0.SetRGReady(2, false, []string{"requester not ready"})

			// Expire the transfer-out lease on node1 and trigger election via heartbeat.
			node1.mu.Lock()
			node1.remoteTransferOutLeaseUntil[2] = time.Now().Add(-time.Second)
			node1.mu.Unlock()

			wireDeliver19208(t, node1, node0)
			if !node1.IsLocalPrimary(2) {
				t.Fatalf("node1 state = %s after lapsed transfer-out lease, want Primary immediately (#19208)",
					node1.GroupState(2).State)
			}
		})
	}
}

// Negative controls for AbortRemoteTransferOut and lease expiry:
//   - localWeight == 0 must NOT restore Primary.
//   - #18715 prior-hold restores the hold, NOT Primary.
//   - Peer already StatePrimary must NOT cause dual-active.
//   - Duplicate node-id (nodeID == peerNodeID) must fail closed to Secondary.
func TestAbortRestoreNegativeControls19208(t *testing.T) {
	t.Run("local-weight-zero-does-not-restore", func(t *testing.T) {
		node0, node1 := setupLowerPriorityIncumbent19208(t, false)
		if _, err := node1.ManualFailover(2); err != nil {
			t.Fatalf("ManualFailover: %v", err)
		}
		node1.ArmRemoteTransferOutLease([]int{2}, 10)
		// Drop node1's monitor-derived weight to 0 while demoted.
		node1.SetMonitorWeight(2, "ge-7/0/1", true, 255)
		wireDeliver19208(t, node1, node0)

		if err := node1.AbortRemoteTransferOut(2, 10); err != nil {
			t.Fatalf("AbortRemoteTransferOut: %v", err)
		}
		if node1.IsLocalPrimary(2) {
			t.Fatal("localWeight == 0 node promoted to Primary on AbortRemoteTransferOut")
		}
	})

	t.Run("prior-hold-18715-restores-hold-not-primary", func(t *testing.T) {
		node0, node1 := setupLowerPriorityIncumbent19208(t, false)
		// Operator explicitly puts node1 in ManualFailover BEFORE an ownerless transfer.
		if _, err := node1.ManualFailover(2); err != nil {
			t.Fatalf("operator ManualFailover: %v", err)
		}
		// Now accept an ownerless remote transfer on top of that operator hold.
		if _, err := node1.ManualFailoverOwnerless(2, 20); err != nil {
			t.Fatalf("ManualFailoverOwnerless: %v", err)
		}
		node1.ArmRemoteTransferOutLease([]int{2}, 20)
		wireDeliver19208(t, node1, node0)

		if err := node1.AbortRemoteTransferOut(2, 20); err != nil {
			t.Fatalf("AbortRemoteTransferOut: %v", err)
		}
		gs := node1.GroupState(2)
		if gs.State == StatePrimary || !gs.ManualFailover {
			t.Fatalf("prior hold not preserved after abort: state=%s ManualFailover=%v, want SecondaryHold/ManualFailover=true",
				gs.State, gs.ManualFailover)
		}
	})

	t.Run("peer-already-primary-does-not-dual-active", func(t *testing.T) {
		for _, preempt := range []bool{false, true} {
			node0, node1 := setupLowerPriorityIncumbent19208(t, preempt)
			if _, err := node1.ManualFailover(2); err != nil {
				t.Fatalf("ManualFailover: %v", err)
			}
			node1.ArmRemoteTransferOutLease([]int{2}, 30)

			// Peer has ALREADY claimed Primary.
			node0.SetRGReady(2, true, nil)
			node0.mu.Lock()
			node0.setLocalRGStateLocked(node0.groups[2], StatePrimary)
			node0.mu.Unlock()
			wireDeliver19208(t, node1, node0)

			if err := node1.AbortRemoteTransferOut(2, 30); err != nil {
				t.Fatalf("AbortRemoteTransferOut: %v", err)
			}
			if node1.IsLocalPrimary(2) {
				t.Fatalf("preempt=%v: AbortRemoteTransferOut caused dual-active while peer is already Primary", preempt)
			}
		}
	})

	t.Run("duplicate-node-id-fails-closed", func(t *testing.T) {
		node0, node1 := setupLowerPriorityIncumbent19208(t, false)
		if _, err := node1.ManualFailover(2); err != nil {
			t.Fatalf("ManualFailover: %v", err)
		}
		node1.ArmRemoteTransferOutLease([]int{2}, 40)
		wireDeliver19208(t, node1, node0)

		// Corrupt peerNodeID to duplicate local nodeID (#4549 F11).
		node1.mu.Lock()
		node1.peerNodeID = node1.nodeID
		node1.mu.Unlock()

		if err := node1.AbortRemoteTransferOut(2, 40); err != nil {
			t.Fatalf("AbortRemoteTransferOut: %v", err)
		}
		if node1.IsLocalPrimary(2) {
			t.Fatal("duplicate node-id restored Primary instead of failing closed to Secondary")
		}
	})

	t.Run("dataplane-arm-debt-does-not-restore", func(t *testing.T) {
		for _, postAck := range []bool{false, true} {
			node0, node1 := setupLowerPriorityIncumbent19208(t, false)
			if _, err := node1.ManualFailover(2); err != nil {
				t.Fatalf("ManualFailover: %v", err)
			}
			node1.ArmRemoteTransferOutLease([]int{2}, 45)
			if postAck {
				node1.MarkRemoteTransferOutAcked([]int{2}, 45)
			}
			// Owner incurs dataplane-arm debt (weight drops to floor 1).
			node1.SetMonitorWeight(2, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)
			node0.SetRGReady(2, false, []string{"requester not ready"})
			wireDeliver19208(t, node1, node0)

			if err := node1.AbortRemoteTransferOut(2, 45); err != nil {
				t.Fatalf("AbortRemoteTransferOut: %v", err)
			}
			if node1.IsLocalPrimary(2) {
				t.Fatalf("postAck=%v: dataplane-arm-debt owner (weight 1) must NOT restore Primary on AbortRemoteTransferOut", postAck)
			}
		}
	})

	t.Run("pre-ack-healthy-higher-priority-requester-keeps-17713-18715-secondary", func(t *testing.T) {
		node0, node1 := setupLowerPriorityIncumbent19208(t, false)
		if _, err := node1.ManualFailover(2); err != nil {
			t.Fatalf("ManualFailover: %v", err)
		}
		// Pre-ACK: MarkRemoteTransferOutAcked is NOT called (fence failed before applied-ACK).
		node1.ArmRemoteTransferOutLease([]int{2}, 50)
		// node0 is healthy and takeover-ready (the #17713/#18715 failed-fence
		// shape where #18715 retries to hand ownership to the healthy peer).
		node0.SetRGReady(2, true, nil)
		node0.mu.Lock()
		node0.setLocalRGStateLocked(node0.groups[2], StateSecondary)
		node0.mu.Unlock()
		wireDeliver19208(t, node1, node0)

		if err := node1.AbortRemoteTransferOut(2, 50); err != nil {
			t.Fatalf("AbortRemoteTransferOut: %v", err)
		}
		if node1.IsLocalPrimary(2) {
			t.Fatal("pre-ACK lower-priority owner must stay Secondary when higher-priority requester is takeoverReady (#17713/#18715)")
		}
	})
}

// #19208 Round-1 P0/P1: TCP AbortRemoteTransferOut arriving BEFORE the
// requester's 200ms UDP !takeoverReady heartbeat. Because RequestPeerFailover
// only starts while node0 IS takeoverReady, node1.peerGroups[2].takeoverReady
// is STILL true when TCP syncMsgFailoverAbort lands ~1ms later. With the lease
// marked post-ACK (MarkRemoteTransferOutAcked / OnRemoteFailoverAcked), node1
// MUST restore StatePrimary at t=0ms — before any UDP heartbeat arrives — for
// both healthy-ready and #19140 degraded-rollback incumbents, in both
// non-preempt and preempt modes.
func TestPostAckAbortRestoresBeforeUDPHeartbeat19208(t *testing.T) {
	for _, tc := range []struct {
		name       string
		preempt    bool
		localReady bool
	}{
		{"non-preempt/local-ready", false, true},
		{"non-preempt/local-degraded-rollback", false, false},
		{"preempt/local-ready", true, true},
		{"preempt/local-degraded-rollback", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node0, node1 := setupLowerPriorityIncumbent19208(t, tc.preempt)
			// node0 starts healthy & takeoverReady (required to start a transfer),
			// and node1 has received that heartbeat (peerGroups[2].takeoverReady==true).
			node0.SetRGReady(2, true, nil)
			node0.mu.Lock()
			node0.setLocalRGStateLocked(node0.groups[2], StateSecondary)
			node0.mu.Unlock()
			if tc.preempt {
				// Pin node1 primary during setup so preempt doesn't move RG2 before transfer starts.
				node1.mu.Lock()
				node1.groups[2].transferCommitRolePinned = true
				node1.groups[2].transferCommitRole = StatePrimary
				node1.mu.Unlock()
			}
			wireDeliver19208(t, node1, node0)
			if pg := node1.PeerGroupStates()[2]; !pg.takeoverReady {
				t.Fatal("setup: want node1 to observe node0 takeoverReady=true before transfer")
			}
			if !tc.localReady {
				node1.SetRGReady(2, false, []string{"#19140 missing shim on one member"})
			}

			// Drive the real SessionSync applied-ACK path (single RG) so
			// OnRemoteFailoverAcked -> MarkRemoteTransferOutAcked is exercised.
			ss := NewSessionSync(":0", "10.0.0.2:4785", nil)
			ss.OnRemoteFailover = func(rgID int, reqID uint64) error {
				if _, err := node1.ManualFailover(rgID); err != nil {
					return err
				}
				node1.ArmRemoteTransferOutLease([]int{rgID}, reqID)
				return nil
			}
			ss.TransferOutStillHeld = node1.RemoteTransferOutStillHeld
			ss.OnRemoteFailoverAcked = node1.MarkRemoteTransferOutAcked
			localConn, peerConn := net.Pipe()
			defer localConn.Close()
			defer peerConn.Close()
			frames := make(chan syncFrame, 2)
			readFramesInto(peerConn, frames)

			const reqID = uint64(19208)
			ss.handleRemoteFailover(localConn, 2, reqID)
			select {
			case f := <-frames:
				if f.typ != syncMsgFailoverAck {
					t.Fatalf("ack frame type = %d, want syncMsgFailoverAck", f.typ)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for failoverAckApplied frame")
			}

			// node0 loses readiness locally, but its next UDP heartbeat has NOT
			// arrived on node1 yet (node1 still sees peer takeoverReady==true!).
			node0.SetRGReady(2, false, []string{"lost readiness mid-transfer"})
			if pg := node1.PeerGroupStates()[2]; !pg.takeoverReady {
				t.Fatal("precondition: UDP !takeoverReady heartbeat must not have arrived yet")
			}

			// TCP AbortRemoteTransferOut arrives FIRST: node1 MUST restore at t=0ms!
			if err := node1.AbortRemoteTransferOut(2, reqID); err != nil {
				t.Fatalf("AbortRemoteTransferOut: %v", err)
			}
			if !node1.IsLocalPrimary(2) {
				t.Fatalf("node1 state = %s after post-ACK TCP abort (before UDP heartbeat), want Primary immediately (#19208)",
					node1.GroupState(2).State)
			}
			if !tc.localReady && !node1.GroupState(2).DegradedPromoted {
				t.Fatal("degraded rollback must surface DegradedPromoted")
			}
		})
	}
}

// #19208 Round-1 P1: legacy pre-#18731 peer (never emits XPFR
// NotTakeoverReadyGroups on the wire, so peerGroups[2].takeoverReady stays true
// at weight 255). Post-ACK abort and post-ACK lapsed lease MUST still restore
// lower-priority incumbent node1 immediately.
func TestPostAckLegacyPeerNoXPFRAbortRestores19208(t *testing.T) {
	for _, viaLease := range []bool{false, true} {
		name := "abort"
		if viaLease {
			name = "lapsed-lease"
		}
		t.Run(name, func(t *testing.T) {
			_, node1 := setupLowerPriorityIncumbent19208(t, false)
			// Inject a legacy pre-#18731 heartbeat (no XPFR section, full weight 255).
			legacyPkt := &HeartbeatPacket{
				NodeID:    0,
				ClusterID: 1,
				Groups: []HeartbeatGroup{{
					GroupID:  2,
					Priority: 200,
					Weight:   255,
					State:    uint8(StateSecondary),
				}},
			}
			node1.handlePeerHeartbeat(legacyPkt)
			if pg := node1.PeerGroupStates()[2]; !pg.takeoverReady {
				t.Fatal("setup: legacy peer without XPFR at weight 255 maps to takeoverReady=true")
			}

			if _, err := node1.ManualFailover(2); err != nil {
				t.Fatalf("ManualFailover: %v", err)
			}
			const reqID = uint64(208)
			node1.ArmRemoteTransferOutLease([]int{2}, reqID)
			node1.MarkRemoteTransferOutAcked([]int{2}, reqID)

			if viaLease {
				node1.mu.Lock()
				node1.remoteTransferOutLeaseUntil[2] = time.Now().Add(-time.Second)
				node1.mu.Unlock()
				node1.handlePeerHeartbeat(legacyPkt)
			} else {
				if err := node1.AbortRemoteTransferOut(2, reqID); err != nil {
					t.Fatalf("AbortRemoteTransferOut: %v", err)
				}
			}
			if !node1.IsLocalPrimary(2) {
				t.Fatalf("legacy pre-#18731 peer (%s): node1 stayed %s, want Primary immediately (#19208)",
					name, node1.GroupState(2).State)
			}
		})
	}
}

// #19208 Round-1 P1: post-ACK localCommitReadyFn failure while higher-priority
// requester node0 stays Ready=true (takeoverReady==true). node1 MUST restore
// StatePrimary immediately upon AbortRemoteTransferOut and node0 MUST stay
// Secondary (blocked by its #16592 abort marker, then peer-is-primary), with
// zero dual-active.
func TestPostAckLocalCommitReadyAbortRestoresWithoutPeerSelfPromotion19208(t *testing.T) {
	node0, node1 := setupLowerPriorityIncumbent19208(t, false)
	node0.SetRGReady(2, true, nil)
	node0.mu.Lock()
	node0.setLocalRGStateLocked(node0.groups[2], StateSecondary)
	node0.mu.Unlock()
	wireDeliver19208(t, node1, node0)
	wireDeliver19208(t, node0, node1)

	const reqID = uint64(308)
	node0.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
		if _, err := node1.ManualFailover(rgID); err != nil {
			return 0, err
		}
		node1.ArmRemoteTransferOutLease([]int{rgID}, reqID)
		node1.MarkRemoteTransferOutAcked([]int{rgID}, reqID)
		// Owner's hold heartbeat arrives before the applied-ACK.
		wireDeliver19208(t, node0, node1)
		return reqID, nil
	})
	node0.SetPeerFailoverAbortFunc(func(rgID int, id uint64) error {
		return node1.AbortRemoteTransferOut(rgID, id)
	})
	node0.SetPeerFailoverCommitFunc(func(int, uint64) error {
		t.Fatal("commit must not run when localCommitReadyFn fails")
		return nil
	})
	node0.SetLocalTransferCommitReadyHook(func([]int) error {
		return errors.New("simulated post-ACK local commit readiness failure")
	})

	if err := node0.RequestPeerFailover(2); err == nil {
		t.Fatal("expected RequestPeerFailover to fail on localCommitReadyFn error")
	}
	if !node1.IsLocalPrimary(2) {
		t.Fatalf("node1 state = %s after post-ACK localCommitReadyFn abort, want Primary immediately (#19208)",
			node1.GroupState(2).State)
	}
	if node0.IsLocalPrimary(2) {
		t.Fatal("node0 self-promoted after aborting post-ACK localCommitReadyFn")
	}
	// Subsequent heartbeat exchanges resolve node0's abort marker cleanly while
	// keeping node1 as the sole Primary (zero dual-active).
	for round := range 4 {
		wireDeliver19208(t, node0, node1)
		wireDeliver19208(t, node1, node0)
		if !node1.IsLocalPrimary(2) || node0.IsLocalPrimary(2) {
			t.Fatalf("round %d: want node1 sole Primary, got node0=%v node1=%v",
				round, node0.IsLocalPrimary(2), node1.IsLocalPrimary(2))
		}
	}
}

// #19208 + #18731: In "Neither is primary", a healthy, armed, takeover-ready
// lower-priority (or higher-node-ID tie) node promotes when the peer's
// heartbeat explicitly advertises !takeoverReady — and converges cleanly with
// zero dual-active when the peer later becomes ready (staying Secondary in
// non-preempt, preempting cleanly in preempt).
func TestNeitherPrimaryRespectsPeerNotTakeoverReady19208(t *testing.T) {
	for _, tc := range []struct {
		name         string
		preempt      bool
		prio0, prio1 int
	}{
		{"non-preempt/lower-priority", false, 200, 100},
		{"non-preempt/tie-higher-node-id", false, 200, 200},
		{"preempt/lower-priority", true, 200, 100},
		{"preempt/tie-higher-node-id", true, 200, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node0, node1 := pair19208(t, tc.preempt, tc.prio0, tc.prio1)
			// Both start StateSecondary ("Neither is primary").
			node0.mu.Lock()
			node0.setLocalRGStateLocked(node0.groups[2], StateSecondary)
			node0.mu.Unlock()
			node1.mu.Lock()
			node1.setLocalRGStateLocked(node1.groups[2], StateSecondary)
			node1.mu.Unlock()

			// node0 (higher priority / lower node-ID) is full weight 255, but
			// its readiness gate is closed (e.g. missing shim / fabric hold).
			node0.SetRGReady(2, false, []string{"userspace data interface ge-0-0-1 has no XDP shim attached"})

			// Exchange heartbeats over the wire: node1 MUST promote immediately.
			wireDeliver19208(t, node1, node0)
			wireDeliver19208(t, node0, node1)

			if !node1.IsLocalPrimary(2) {
				t.Fatalf("node1 stayed %s while higher-priority node0 advertised !takeoverReady",
					node1.GroupState(2).State)
			}
			if node0.IsLocalPrimary(2) {
				t.Fatal("unready node0 promoted to Primary")
			}

			// Now node0 becomes takeover-ready: verify clean convergence.
			node0.SetRGReady(2, true, nil)
			if tc.preempt {
				// Preempt mode: once node0 becomes takeoverReady, normal
				// preempt hands ownership back to higher-priority node0 and
				// node1 yields to Secondary on receiving node0's heartbeat.
				for range 6 {
					wireDeliver19208(t, node1, node0)
					wireDeliver19208(t, node0, node1)
				}
				if !node0.IsLocalPrimary(2) || node1.IsLocalPrimary(2) {
					t.Fatalf("preempt: want node0 Primary, node1 Secondary after recovery; got node0=%v node1=%v",
						node0.IsLocalPrimary(2), node1.IsLocalPrimary(2))
				}
			} else {
				// Non-preempt mode: node0 already sees node1 Primary, so node0
				// must stay Secondary immediately after SetRGReady(true) and
				// after every single-direction heartbeat delivery (zero dual-active).
				if node0.IsLocalPrimary(2) {
					t.Fatal("non-preempt: node0 promoted immediately on SetRGReady(true) while node1 is Primary")
				}
				for round := range 6 {
					wireDeliver19208(t, node0, node1)
					if node0.IsLocalPrimary(2) || !node1.IsLocalPrimary(2) {
						t.Fatalf("non-preempt round %d (node1->node0): dual-active or lost owner: node0=%v node1=%v",
							round, node0.IsLocalPrimary(2), node1.IsLocalPrimary(2))
					}
					wireDeliver19208(t, node1, node0)
					if node0.IsLocalPrimary(2) || !node1.IsLocalPrimary(2) {
						t.Fatalf("non-preempt round %d (node0->node1): dual-active or lost owner: node0=%v node1=%v",
							round, node0.IsLocalPrimary(2), node1.IsLocalPrimary(2))
					}
				}
			}
		})
	}
}

// Cold-boot, arm-floor, and duplicate-node-id safety for !peerGroup.takeoverReady
// in "Neither is primary":
//   - Simultaneous cold boot (both unready): lower-priority node1 must stay
//     Secondary and NOT arm a competing degraded-promotion timer.
//   - Arm floor on node1: un-armed node1 (Weight==1) must NOT steal Primary
//     from unready node0.
//   - Duplicate node-id: fails closed to Secondary.
func TestNeitherPrimaryPeerNotTakeoverReadySafetyControls19208(t *testing.T) {
	t.Run("simultaneous-cold-boot-both-unready", func(t *testing.T) {
		for _, preempt := range []bool{false, true} {
			node0, node1 := pair19208(t, preempt, 200, 100)
			// Establish peer liveness first so preempt UpdateConfig/SetRGReady
			// single-node election does not pre-arm a cold-boot timer before
			// peer heartbeats are exchanged.
			node0.mu.Lock()
			node0.setLocalRGStateLocked(node0.groups[2], StateSecondary)
			node0.groups[2].Ready = false
			node0.groups[2].ReadySince = time.Time{}
			node0.groups[2].ReadinessReasons = []string{"cold boot"}
			if node0.groups[2].degradedTimer != nil {
				node0.groups[2].degradedTimer.Stop()
				node0.groups[2].degradedTimer = nil
			}
			node0.mu.Unlock()
			node1.mu.Lock()
			node1.setLocalRGStateLocked(node1.groups[2], StateSecondary)
			node1.groups[2].Ready = false
			node1.groups[2].ReadySince = time.Time{}
			node1.groups[2].ReadinessReasons = []string{"cold boot"}
			if node1.groups[2].degradedTimer != nil {
				node1.groups[2].degradedTimer.Stop()
				node1.groups[2].degradedTimer = nil
			}
			node1.mu.Unlock()

			wireDeliver19208(t, node1, node0)
			wireDeliver19208(t, node0, node1)

			if node0.IsLocalPrimary(2) || node1.IsLocalPrimary(2) {
				t.Fatalf("preempt=%v: cold-booting unready node promoted: node0=%v node1=%v",
					preempt, node0.IsLocalPrimary(2), node1.IsLocalPrimary(2))
			}
			node1.mu.RLock()
			node1ArmedTimer := node1.groups[2].degradedTimer != nil
			node1.mu.RUnlock()
			if node1ArmedTimer {
				t.Fatalf("preempt=%v: lower-priority unready node1 armed a competing degradedTimer on simultaneous cold boot", preempt)
			}
		}
	})

	t.Run("arm-floor-local-does-not-steal", func(t *testing.T) {
		for _, preempt := range []bool{false, true} {
			node0, node1 := pair19208(t, preempt, 200, 100)
			// node0 is not takeover-ready, AND node1 is still at the dataplane-arm
			// floor (weight 1). Set weights/readiness BEFORE resetting both to
			// StateSecondary so preempt single-node election does not pre-promote
			// node1 before it hears from node0.
			node0.SetRGReady(2, false, []string{"not ready"})
			node1.SetMonitorWeight(2, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)
			node0.mu.Lock()
			node0.setLocalRGStateLocked(node0.groups[2], StateSecondary)
			node0.mu.Unlock()
			node1.mu.Lock()
			node1.setLocalRGStateLocked(node1.groups[2], StateSecondary)
			node1.mu.Unlock()

			wireDeliver19208(t, node1, node0)
			if node1.IsLocalPrimary(2) {
				t.Fatalf("preempt=%v: arm-floor lower-priority node1 promoted over unready higher-priority node0", preempt)
			}
		}
	})

	t.Run("duplicate-node-id-fails-closed", func(t *testing.T) {
		for _, preempt := range []bool{false, true} {
			node0, node1 := pair19208(t, preempt, 200, 100)
			node0.mu.Lock()
			node0.setLocalRGStateLocked(node0.groups[2], StateSecondary)
			node0.mu.Unlock()
			node1.mu.Lock()
			node1.setLocalRGStateLocked(node1.groups[2], StateSecondary)
			node1.mu.Unlock()
			node0.SetRGReady(2, false, []string{"not ready"})

			wireDeliver19208(t, node1, node0)
			// Reset to Secondary and simulate duplicate node-id.
			node1.mu.Lock()
			node1.setLocalRGStateLocked(node1.groups[2], StateSecondary)
			node1.peerNodeID = node1.nodeID
			res, _ := node1.electRG(node1.groups[2], &PeerGroupState{
				GroupID:            2,
				Priority:           200,
				Weight:             255,
				State:              StateSecondary,
				takeoverReady:      false,
				takeoverReadyKnown: true,
			})
			node1.mu.Unlock()
			if res == electLocalPrimary {
				t.Fatalf("preempt=%v: duplicate node-id promoted via !peerGroup.takeoverReady", preempt)
			}
		}
	})
}
