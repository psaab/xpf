package cluster

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func isolateClusterState19029(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	t.Cleanup(SetUnkeyedAuthorityGraceStatePathForTesting(filepath.Join(d, "unkeyed")))
	t.Cleanup(SetFabricAuthGraceStatePathForTesting(filepath.Join(d, "fabric")))
	t.Cleanup(SetPeerEpochStatePathForTesting(filepath.Join(d, "epoch")))
}

func newDualActivePair19029(t *testing.T, preempt bool, prio0, prio1 int) (*Manager, *Manager) {
	t.Helper()
	isolateClusterState19029(t)
	cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{
		{ID: 0, Preempt: preempt, NodePriorities: map[int]int{0: 100, 1: 90}},
		{ID: 1, Preempt: preempt, NodePriorities: map[int]int{0: prio0, 1: prio1}},
	}}
	n0 := NewManager(0, 22)
	n0.UpdateConfig(cfg)
	n0.SetGroupStateForTesting(0, StatePrimary)
	n0.SetGroupStateForTesting(1, StatePrimary)
	n0.SetPeerGroupStateForTesting(1, StatePrimary)

	n1 := NewManager(1, 22)
	n1.UpdateConfig(cfg)
	n1.SetGroupStateForTesting(0, StateSecondary)
	n1.SetGroupStateForTesting(1, StatePrimary)
	n1.SetPeerGroupStateForTesting(1, StatePrimary)
	return n0, n1
}

// #19029: PinDualActiveTakeoverPrimary prevents dual-active lower-priority and
// higher-node-ID yields in both non-preempt and preempt modes across incoming
// peer PRIMARY heartbeats, and clears cleanly once the peer's SecondaryHold
// arrives after Phase 2 confirmation.
func TestDualActivePinSuppressesYieldAcrossModes19029(t *testing.T) {
	cases := []struct {
		name         string
		preempt      bool
		prio0, prio1 int
	}{
		{"non-preempt lower priority", false, 100, 90},
		{"non-preempt equal priority tie", false, 100, 100},
		{"preempt lower priority", true, 100, 90},
		{"preempt equal priority tie", true, 100, 100},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n0, n1 := newDualActivePair19029(t, tc.preempt, tc.prio0, tc.prio1)

			tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
			if err != nil || !pinned || tok == 0 {
				t.Fatalf("PinDualActiveTakeoverPrimary() = (%d, %v, %v), want (non-zero, true, nil)", tok, pinned, err)
			}

			// Peer PRIMARY heartbeat must NOT demote pinned node1.
			n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
			if !n1.IsLocalPrimary(1) {
				t.Fatalf("pinned node1 yielded to peer PRIMARY heartbeat (state=%s)", n1.GroupState(1).State)
			}

			// Phase 2 confirmation succeeds and keeps node1 pinned across
			// another in-flight peer PRIMARY heartbeat.
			if err := n1.ConfirmDualActiveTakeoverPrimary(1, tok); err != nil {
				t.Fatalf("ConfirmDualActiveTakeoverPrimary() = %v, want nil", err)
			}
			n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
			if !n1.IsLocalPrimary(1) {
				t.Fatalf("confirmed node1 yielded to peer PRIMARY heartbeat (state=%s)", n1.GroupState(1).State)
			}

			// Node0 demotes; node1 receives node0's SecondaryHold heartbeat,
			// clears its confirmed hold, and remains the sole primary.
			if _, err := n0.ManualFailover(1); err != nil {
				t.Fatalf("node0 ManualFailover: %v", err)
			}
			n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
			if !n1.IsLocalPrimary(1) || n0.IsLocalPrimary(1) {
				t.Fatalf("post-handoff ownership wrong: n0 primary=%v n1 primary=%v", n0.IsLocalPrimary(1), n1.IsLocalPrimary(1))
			}
			n1.mu.RLock()
			stillHeld := n1.groups[1].dualActiveHoldToken != 0
			n1.mu.RUnlock()
			if stillHeld {
				t.Fatal("confirmed dual-active hold was not cleared after peer SecondaryHold heartbeat arrived")
			}
		})
	}
}

// If the peer already yielded before locking, PinDualActiveTakeoverPrimary
// returns (0, false, nil) so the caller runs normal RequestPeerFailover instead
// of pinning or returning bare "already primary".
func TestDualActivePinWhenAlreadySecondaryReturnsNotPinned19029(t *testing.T) {
	n0, n1 := newDualActivePair19029(t, false, 100, 90)
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	if n1.IsLocalPrimary(1) {
		t.Fatal("setup: unpinned node1 should have yielded on lower priority")
	}
	tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
	if err != nil || pinned || tok != 0 {
		t.Fatalf("PinDualActiveTakeoverPrimary on secondary = (%d, %v, %v), want (0, false, nil)", tok, pinned, err)
	}
}

// Bounded hold expiry: if node0 crashes after Phase 1 or Phase 2 and never
// demotes, node1's hold expires cleanly and normal dual-active election
// resolves on the next heartbeat (zero dual-active deadlock).
func TestDualActiveHoldExpiresWithoutDeadlock19029(t *testing.T) {
	n0, n1 := newDualActivePair19029(t, false, 100, 90)
	n1.SetDualActiveHoldDurationForTesting(25 * time.Millisecond)

	tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
	if err != nil || !pinned {
		t.Fatalf("PinDualActiveTakeoverPrimary = (%d, %v, %v)", tok, pinned, err)
	}
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	if !n1.IsLocalPrimary(1) {
		t.Fatal("node1 yielded before hold expired")
	}

	time.Sleep(40 * time.Millisecond)

	// Confirm must reject an expired hold.
	if err := n1.ConfirmDualActiveTakeoverPrimary(1, tok); err == nil {
		t.Fatal("ConfirmDualActiveTakeoverPrimary succeeded on expired hold")
	}
	// Next heartbeat resolves dual-active cleanly (no deadlock).
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	if n1.IsLocalPrimary(1) {
		t.Fatal("expired dual-active hold deadlocked: node1 did not yield after expiry")
	}
}

// Release is token-matched and concurrent active pins are rejected: a second
// pin while an unconfirmed or confirmed hold is active fails with "failover
// already in progress", a mismatched release token does not clear the hold,
// and a matching release clears immediately so dual-active resolves on the
// next heartbeat and subsequent pins succeed.
func TestDualActiveReleaseIsTokenMatched19029(t *testing.T) {
	n0, n1 := newDualActivePair19029(t, false, 100, 90)

	tok1, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
	if err != nil || !pinned {
		t.Fatalf("first pin failed: %d, %v, %v", tok1, pinned, err)
	}
	// Concurrent pin while an active unconfirmed hold stands must be rejected
	// (prevents two concurrent same-node calls from overwriting each other).
	if tokDup, pinnedDup, errDup := n1.PinDualActiveTakeoverPrimary(1); errDup == nil || pinnedDup || tokDup != 0 ||
		!strings.Contains(errDup.Error(), "failover already in progress") {
		t.Fatalf("concurrent pin = (%d, %v, %v), want in-progress refusal", tokDup, pinnedDup, errDup)
	}
	// Mismatched release token must not clear tok1.
	wrongTok := tok1 ^ 0x1
	if wrongTok == 0 {
		wrongTok = tok1 + 1
	}
	if n1.ReleaseDualActiveTakeoverPrimary(1, wrongTok) {
		t.Fatal("mismatched release cleared active hold")
	}
	// Mismatched confirm token must fail.
	if err := n1.ConfirmDualActiveTakeoverPrimary(1, wrongTok); err == nil {
		t.Fatal("confirm succeeded for mismatched token")
	}
	// Matching release for tok1 clears immediately.
	if !n1.ReleaseDualActiveTakeoverPrimary(1, tok1) {
		t.Fatal("matching release returned false")
	}
	// After release, a fresh pin succeeds with a distinct token.
	tok2, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
	if err != nil || !pinned || tok2 == 0 || tok2 == tok1 {
		t.Fatalf("post-release pin failed: tok1=%d tok2=%d pinned=%v err=%v", tok1, tok2, pinned, err)
	}
	if !n1.ReleaseDualActiveTakeoverPrimary(1, tok2) {
		t.Fatal("second matching release returned false")
	}
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	if n1.IsLocalPrimary(1) {
		t.Fatal("node1 stayed primary after its dual-active hold was released")
	}
}

// #19029 (P1 cross-restart collision): hold tokens are minted randomly so two
// fresh Manager incarnations do not deterministically collide at token=1.
func TestDualActiveHoldTokenRandomizedAcrossRestarts19029(t *testing.T) {
	_, a := newDualActivePair19029(t, false, 100, 90)
	_, b := newDualActivePair19029(t, false, 100, 90)
	tokA, pinnedA, errA := a.PinDualActiveTakeoverPrimary(1)
	tokB, pinnedB, errB := b.PinDualActiveTakeoverPrimary(1)
	if errA != nil || !pinnedA || tokA == 0 || errB != nil || !pinnedB || tokB == 0 {
		t.Fatalf("pins failed: A=(%d,%v,%v) B=(%d,%v,%v)", tokA, pinnedA, errA, tokB, pinnedB, errB)
	}
	if tokA == tokB {
		t.Fatalf("two fresh Managers minted identical token %d (cross-restart collision)", tokA)
	}
}

// #19029 (NIT defense-in-depth): RG0 and negative RG IDs are rejected directly
// by PinDualActiveTakeoverPrimary and ConfirmDualActiveTakeoverPrimary.
func TestDualActiveCoordRejectsNonDataRG19029(t *testing.T) {
	_, n1 := newDualActivePair19029(t, false, 100, 90)
	for _, rgID := range []int{0, -1} {
		if _, pinned, err := n1.PinDualActiveTakeoverPrimary(rgID); err == nil || pinned {
			t.Errorf("PinDualActiveTakeoverPrimary(%d) unexpectedly succeeded", rgID)
		}
		if err := n1.ConfirmDualActiveTakeoverPrimary(rgID, 123); err == nil {
			t.Errorf("ConfirmDualActiveTakeoverPrimary(%d) unexpectedly succeeded", rgID)
		}
	}
}

// Genuine faults (weight=0, ResetFailover, state transition out of primary,
// kernelUpgradeHold, failoverInProgress) are never masked by the dual-active
// hold, and Confirm rejects any group that left primary or lost health.
func TestDualActiveConfirmRejectsFaultAndIncarnationChange19029(t *testing.T) {
	t.Run("weight zero yields and fails confirm", func(t *testing.T) {
		n0, n1 := newDualActivePair19029(t, false, 100, 90)
		tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
		if err != nil || !pinned {
			t.Fatalf("pin failed: %v", err)
		}
		n1.SetMonitorWeight(1, "ge-0/0/0", true, 255)
		n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
		if n1.IsLocalPrimary(1) {
			t.Fatal("weight-0 node1 stayed primary behind dual-active hold")
		}
		if err := n1.ConfirmDualActiveTakeoverPrimary(1, tok); err == nil {
			t.Fatal("confirm succeeded after node1 demoted on weight 0")
		}
	})

	t.Run("demote and re-promote changes mastershipGen and fails confirm", func(t *testing.T) {
		_, n1 := newDualActivePair19029(t, false, 100, 90)
		tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
		if err != nil || !pinned {
			t.Fatalf("pin failed: %v", err)
		}
		n1.SetGroupStateForTesting(1, StateSecondary)
		n1.SetGroupStateForTesting(1, StatePrimary)
		if err := n1.ConfirmDualActiveTakeoverPrimary(1, tok); err == nil {
			t.Fatal("confirm succeeded after primary incarnation changed")
		}
	})

	t.Run("direct mastershipGen mismatch fails confirm with incarnation error", func(t *testing.T) {
		_, n1 := newDualActivePair19029(t, false, 100, 90)
		tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
		if err != nil || !pinned {
			t.Fatalf("pin failed: %v", err)
		}
		n1.mu.Lock()
		n1.groups[1].mastershipGen++
		n1.mu.Unlock()
		err = n1.ConfirmDualActiveTakeoverPrimary(1, tok)
		if err == nil || !strings.Contains(err.Error(), "primary incarnation changed") {
			t.Fatalf("err = %v, want primary incarnation changed error", err)
		}
	})

	t.Run("arm debt rejects pin and confirm and electRG still yields on arm debt", func(t *testing.T) {
		n0, n1 := newDualActivePair19029(t, false, 100, 90)
		// Establish live heartbeat echo so arm-debt yield is eligible.
		n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
		// Re-establish dual-active on node1 after initial heartbeat.
		n1.SetGroupStateForTesting(1, StatePrimary)
		n0.HandlePeerHeartbeatForTesting(n1.BuildHeartbeatForTesting())
		// Now pin node1 while healthy.
		tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
		if err != nil || !pinned {
			t.Fatalf("healthy pin failed: %v", err)
		}
		// Inject dataplane arm debt on node1 while pinned.
		n1.SetMonitorWeight(1, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)
		// Confirm must reject while arm debt is active (and clear the hold).
		if err := n1.ConfirmDualActiveTakeoverPrimary(1, tok); err == nil || !strings.Contains(err.Error(), "dataplane arm debt") {
			t.Fatalf("confirm with arm debt err = %v, want arm debt refusal", err)
		}
		// Fresh pin must also reject while arm debt is active.
		if _, pinned2, err2 := n1.PinDualActiveTakeoverPrimary(1); err2 == nil || pinned2 || !strings.Contains(err2.Error(), "dataplane arm debt") {
			t.Fatalf("pin with arm debt = (%v, %v), want arm debt refusal", pinned2, err2)
		}
		// Even if a dual-active hold is active when arm debt arrives on a
		// heartbeat with live echo, electRG MUST yield on arm debt.
		n1.SetMonitorWeight(1, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
		n1.SetGroupStateForTesting(1, StatePrimary)
		if _, pinned3, err3 := n1.PinDualActiveTakeoverPrimary(1); err3 != nil || !pinned3 {
			t.Fatalf("re-pin after clearing arm debt failed: %v", err3)
		}
		n1.SetMonitorWeight(1, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)
		hb := n0.BuildHeartbeatForTesting()
		n1.HandlePeerHeartbeatForTesting(hb)
		if n1.IsLocalPrimary(1) {
			t.Fatal("arm-debt primary stayed primary behind dual-active hold")
		}
	})

	t.Run("ResetFailover clears dual-active hold", func(t *testing.T) {
		n0, n1 := newDualActivePair19029(t, false, 100, 90)
		tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
		if err != nil || !pinned {
			t.Fatalf("pin failed: %v", err)
		}
		if err := n1.ResetFailover(1); err != nil {
			t.Fatalf("ResetFailover: %v", err)
		}
		if err := n1.ConfirmDualActiveTakeoverPrimary(1, tok); err == nil {
			t.Fatal("confirm succeeded after ResetFailover cleared hold")
		}
		n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
		if n1.IsLocalPrimary(1) {
			t.Fatal("node1 stayed primary after ResetFailover cleared hold")
		}
	})

	t.Run("confirm rejects while failoverInProgress is held", func(t *testing.T) {
		_, n1 := newDualActivePair19029(t, false, 100, 90)
		tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
		if err != nil || !pinned {
			t.Fatalf("pin failed: %v", err)
		}
		n1.mu.Lock()
		n1.failoverInProgress[1] = 1
		n1.mu.Unlock()
		if err := n1.ConfirmDualActiveTakeoverPrimary(1, tok); err == nil {
			t.Fatal("confirm succeeded while failoverInProgress was held")
		}
	})
}

// ManualFailoverIfMastershipWithConfirm refuses to demote when confirm fails,
// refuses when this node holds an active inbound dual-active pin
// (ErrDualActiveHoldActive), and skips confirm when ResetFailover supersedes
// during the pre-hook.
func TestManualFailoverIfMastershipWithConfirm19029(t *testing.T) {
	t.Run("confirm failure aborts without demoting", func(t *testing.T) {
		n0, _ := newDualActivePair19029(t, false, 100, 90)
		_, gen := n0.LocalMastershipSnapshot(1)
		wantErr := errors.New("peer lost primaryship")
		_, err := n0.ManualFailoverIfMastershipWithConfirm(1, gen, func() error {
			return wantErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("err = %v, want %v", err, wantErr)
		}
		if !n0.IsLocalPrimary(1) {
			t.Fatal("node0 demoted despite confirm failure")
		}
	})

	t.Run("inbound dual-active hold blocks concurrent local resign", func(t *testing.T) {
		n0, _ := newDualActivePair19029(t, false, 100, 90)
		_, gen := n0.LocalMastershipSnapshot(1)
		if _, pinned, err := n0.PinDualActiveTakeoverPrimary(1); err != nil || !pinned {
			t.Fatalf("pin failed: %v", err)
		}
		confirmCalled := false
		_, err := n0.ManualFailoverIfMastershipWithConfirm(1, gen, func() error {
			confirmCalled = true
			return nil
		})
		if !errors.Is(err, ErrDualActiveHoldActive) {
			t.Fatalf("err = %v, want ErrDualActiveHoldActive", err)
		}
		if confirmCalled || !n0.IsLocalPrimary(1) {
			t.Fatalf("confirmCalled=%v primary=%v, want false/true", confirmCalled, n0.IsLocalPrimary(1))
		}
	})

	t.Run("ResetFailover during preHook supersedes before confirm", func(t *testing.T) {
		n0, _ := newDualActivePair19029(t, false, 100, 90)
		_, gen := n0.LocalMastershipSnapshot(1)
		n0.SetPreManualFailoverHook(func(rgID int) error {
			return n0.ResetFailover(rgID)
		})
		confirmCalled := false
		outcome, err := n0.ManualFailoverIfMastershipWithConfirm(1, gen, func() error {
			confirmCalled = true
			return nil
		})
		if err != nil || outcome != FailoverSuperseded {
			t.Fatalf("outcome=%v err=%v, want (FailoverSuperseded, nil)", outcome, err)
		}
		if confirmCalled || !n0.IsLocalPrimary(1) {
			t.Fatalf("confirmCalled=%v primary=%v, want false/true", confirmCalled, n0.IsLocalPrimary(1))
		}
	})

	t.Run("ResetFailover during confirm supersedes without demoting", func(t *testing.T) {
		n0, _ := newDualActivePair19029(t, false, 100, 90)
		_, gen := n0.LocalMastershipSnapshot(1)
		outcome, err := n0.ManualFailoverIfMastershipWithConfirm(1, gen, func() error {
			return n0.ResetFailover(1)
		})
		if err != nil || outcome != FailoverSuperseded {
			t.Fatalf("outcome=%v err=%v, want (FailoverSuperseded, nil)", outcome, err)
		}
		if !n0.IsLocalPrimary(1) {
			t.Fatal("node0 demoted although ResetFailover ran during confirm")
		}
	})

	t.Run("monotonic lease budget rejects slow confirm even if confirm returns nil", func(t *testing.T) {
		n0, _ := newDualActivePair19029(t, false, 100, 90)
		if got := n0.DualActiveConfirmBudget(); got > maxDualActiveConfirmBudget || got > minTransferCommitGracePeriod/2 {
			t.Fatalf("default DualActiveConfirmBudget = %v, want <= %v and <= %v", got, maxDualActiveConfirmBudget, minTransferCommitGracePeriod/2)
		}
		n0.SetDualActiveHoldDurationForTesting(80 * time.Millisecond) // budget = 40ms
		_, gen := n0.LocalMastershipSnapshot(1)
		_, err := n0.ManualFailoverIfMastershipWithConfirm(1, gen, func() error {
			time.Sleep(55 * time.Millisecond)
			return nil
		})
		if !errors.Is(err, ErrDualActiveConfirmBudgetExceeded) {
			t.Fatalf("err = %v, want ErrDualActiveConfirmBudgetExceeded", err)
		}
		if !n0.IsLocalPrimary(1) {
			t.Fatal("node0 demoted after confirm exceeded monotonic lease budget")
		}
	})
}

// #19029 (P1 Seat 1): ManualFailover, ManualFailoverBatch,
// ManualFailoverIfMastership, and ForceSecondary MUST refuse to demote an RG
// holding a CONFIRMED dual-active pin (ErrDualActiveHoldActive), whereas an
// unconfirmed Phase 1 pin remains demotable and clears cleanly on transition.
func TestConfirmedDualActiveHoldBlocksLocalDemotionPaths19029(t *testing.T) {
	newMultiRG := func(t *testing.T) *Manager {
		t.Helper()
		isolateClusterState19029(t)
		m := NewManager(1, 22)
		m.UpdateConfig(&config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 100, 1: 90}},
			{ID: 1, NodePriorities: map[int]int{0: 100, 1: 90}},
			{ID: 2, NodePriorities: map[int]int{0: 100, 1: 90}},
		}})
		m.SetGroupStateForTesting(0, StateSecondary)
		m.SetGroupStateForTesting(1, StatePrimary)
		m.SetGroupStateForTesting(2, StatePrimary)
		m.SetPeerGroupStateForTesting(1, StatePrimary)
		m.SetPeerGroupStateForTesting(2, StatePrimary)
		return m
	}

	t.Run("confirmed hold blocks ManualFailover, Batch, IfMastership, ForceSecondary", func(t *testing.T) {
		m := newMultiRG(t)
		tok, pinned, err := m.PinDualActiveTakeoverPrimary(1)
		if err != nil || !pinned {
			t.Fatalf("pin failed: %v", err)
		}
		if err := m.ConfirmDualActiveTakeoverPrimary(1, tok); err != nil {
			t.Fatalf("confirm failed: %v", err)
		}
		if _, err := m.ManualFailover(1); !errors.Is(err, ErrDualActiveHoldActive) {
			t.Fatalf("ManualFailover err = %v, want ErrDualActiveHoldActive", err)
		}
		_, gen := m.LocalMastershipSnapshot(1)
		if _, err := m.ManualFailoverIfMastership(1, gen); !errors.Is(err, ErrDualActiveHoldActive) {
			t.Fatalf("ManualFailoverIfMastership err = %v, want ErrDualActiveHoldActive", err)
		}
		if _, err := m.ManualFailoverBatch([]int{1, 2}); !errors.Is(err, ErrDualActiveHoldActive) {
			t.Fatalf("ManualFailoverBatch err = %v, want ErrDualActiveHoldActive", err)
		}
		if err := m.ForceSecondary(); !errors.Is(err, ErrDualActiveHoldActive) {
			t.Fatalf("ForceSecondary err = %v, want ErrDualActiveHoldActive", err)
		}
		if !m.IsLocalPrimary(1) || !m.IsLocalPrimary(2) {
			t.Fatalf("confirmed hold failed to protect primaryship: rg1=%v rg2=%v", m.IsLocalPrimary(1), m.IsLocalPrimary(2))
		}
	})

	t.Run("unconfirmed pin does not block ManualFailover and clears on demotion", func(t *testing.T) {
		m := newMultiRG(t)
		tok, pinned, err := m.PinDualActiveTakeoverPrimary(1)
		if err != nil || !pinned {
			t.Fatalf("pin failed: %v", err)
		}
		if _, err := m.ManualFailover(1); err != nil {
			t.Fatalf("ManualFailover on unconfirmed pin err = %v, want nil", err)
		}
		if m.IsLocalPrimary(1) {
			t.Fatal("ManualFailover did not demote unconfirmed pin")
		}
		if err := m.ConfirmDualActiveTakeoverPrimary(1, tok); err == nil {
			t.Fatal("confirm succeeded after unconfirmed pin was demoted")
		}
	})
}

// #19029 (P1 Seat 1): a locally-overridden StateSecondaryHold
// (StateOverriddenLocally=true, e.g. transfer-commit grace) MUST NOT clear
// dualActiveHoldConfirmed; only a genuine peer SecondaryHold heartbeat
// (StateOverriddenLocally=false) clears it.
func TestConfirmedHoldNotClearedByLocallyOverriddenSecondaryHold19029(t *testing.T) {
	n0, n1 := newDualActivePair19029(t, false, 100, 90)
	tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
	if err != nil || !pinned {
		t.Fatalf("pin failed: %v", err)
	}
	if err := n1.ConfirmDualActiveTakeoverPrimary(1, tok); err != nil {
		t.Fatalf("confirm failed: %v", err)
	}
	// Inject a locally-overridden peer StateSecondaryHold (as
	// applyTransferCommitOverridesOnPeerStateLocked produces) and run election.
	n1.mu.Lock()
	pg := n1.peerGroups[1]
	pg.State = StateSecondaryHold
	pg.StateOverriddenLocally = true
	pg.OverrideReason = "transfer-commit grace"
	n1.peerGroups[1] = pg
	n1.runElection()
	stillHeld := n1.groups[1].dualActiveHoldToken == tok && n1.groups[1].dualActiveHoldConfirmed
	n1.mu.Unlock()
	if !stillHeld {
		t.Fatal("locally-overridden StateSecondaryHold cleared dualActiveHoldConfirmed")
	}
	// A genuine peer PRIMARY heartbeat arriving next must still NOT demote node1.
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	if !n1.IsLocalPrimary(1) {
		t.Fatal("node1 yielded after locally-overridden SecondaryHold cleared its hold")
	}
	// Now node0 demotes and sends a genuine wire SecondaryHold heartbeat
	// (StateOverriddenLocally=false) -> hold clears cleanly and node1 stays primary.
	if _, err := n0.ManualFailover(1); err != nil {
		t.Fatalf("node0 ManualFailover: %v", err)
	}
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	n1.mu.RLock()
	cleared := n1.groups[1].dualActiveHoldToken == 0
	n1.mu.RUnlock()
	if !cleared || !n1.IsLocalPrimary(1) {
		t.Fatalf("genuine wire SecondaryHold did not clear hold cleanly: cleared=%v primary=%v", cleared, n1.IsLocalPrimary(1))
	}
}

// #19029 (P2 Seat 1): clearPeerIncarnationAuthorityLocked (peer timeout /
// silent peer restart) clears any lingering dualActiveHold so stale
// peer-incarnation holds do not survive a peer restart.
func TestPeerIncarnationEndClearsDualActiveHold19029(t *testing.T) {
	n0, n1 := newDualActivePair19029(t, false, 100, 90)
	// Establish initial heartbeat session from n0 on n1.
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	n1.SetGroupStateForTesting(1, StatePrimary)

	tok, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
	if err != nil || !pinned {
		t.Fatalf("pin failed: %v", err)
	}
	if err := n1.ConfirmDualActiveTakeoverPrimary(1, tok); err != nil {
		t.Fatalf("confirm failed: %v", err)
	}
	// Simulate silent peer restart: a brand-new n0 Manager has a new
	// heartbeat session token, which invokes clearPeerIncarnationAuthorityLocked.
	n0Restarted := NewManager(0, 22)
	n0Restarted.UpdateConfig(&config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{
		{ID: 0, NodePriorities: map[int]int{0: 100, 1: 90}},
		{ID: 1, NodePriorities: map[int]int{0: 100, 1: 90}},
	}})
	n0Restarted.SetGroupStateForTesting(0, StatePrimary)
	n0Restarted.SetGroupStateForTesting(1, StatePrimary)

	n1.HandlePeerHeartbeatForTesting(n0Restarted.BuildHeartbeatForTesting())
	n1.mu.RLock()
	tokAfter := n1.groups[1].dualActiveHoldToken
	n1.mu.RUnlock()
	if tokAfter != 0 {
		t.Fatalf("dualActiveHoldToken = %d after peer restart, want 0", tokAfter)
	}
}
