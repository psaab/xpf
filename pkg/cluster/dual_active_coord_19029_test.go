package cluster

import (
	"errors"
	"path/filepath"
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

// Release is token-matched: a mismatched token cannot clear a newer pin, while
// the matching token clears immediately so dual-active resolves on the next
// heartbeat without waiting for expiry.
func TestDualActiveReleaseIsTokenMatched19029(t *testing.T) {
	n0, n1 := newDualActivePair19029(t, false, 100, 90)

	tok1, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
	if err != nil || !pinned {
		t.Fatalf("first pin failed: %d, %v, %v", tok1, pinned, err)
	}
	// A fresh unconfirmed pin supersedes tok1 with tok2.
	tok2, pinned, err := n1.PinDualActiveTakeoverPrimary(1)
	if err != nil || !pinned || tok2 == tok1 {
		t.Fatalf("second pin failed: tok1=%d tok2=%d pinned=%v err=%v", tok1, tok2, pinned, err)
	}
	// Stale release for tok1 must not clear tok2.
	if n1.ReleaseDualActiveTakeoverPrimary(1, tok1) {
		t.Fatal("stale release cleared a newer token")
	}
	// Confirm for tok1 must fail.
	if err := n1.ConfirmDualActiveTakeoverPrimary(1, tok1); err == nil {
		t.Fatal("confirm succeeded for superseded token")
	}
	// Matching release for tok2 clears immediately.
	if !n1.ReleaseDualActiveTakeoverPrimary(1, tok2) {
		t.Fatal("matching release returned false")
	}
	n1.HandlePeerHeartbeatForTesting(n0.BuildHeartbeatForTesting())
	if n1.IsLocalPrimary(1) {
		t.Fatal("node1 stayed primary after its dual-active hold was released")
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
}
