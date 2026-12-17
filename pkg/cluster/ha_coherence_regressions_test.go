package cluster

import (
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

// #20621: RecordPeerPDPIOs must anchor expiresAt to an untruncated monotonic
// receive time so wall-clock jumps do not prematurely expire or extend peer
// PD PIO deprecation entries.
func TestPeerPDPIORetainsMonotonicExpiryAcrossWallSteps(t *testing.T) {
	ss := &SessionSync{}
	recvNow := time.Now()
	pfx := netip.MustParsePrefix("2001:db8:42::/64")
	ss.RecordPeerPDPIOs([]PeerPDPIOEntry{
		{
			RAIface:        "reth0.10",
			Prefix:         pfx,
			ValidRemaining: 600 * time.Second,
		},
	}, recvNow)

	// 60s elapsed monotonically (same monotonic base as recvNow).
	after60s := recvNow.Add(60 * time.Second)
	got := ss.PeerPDPIOs(after60s)
	if len(got) != 1 {
		t.Fatalf("PeerPDPIOs(after60s) len=%d, want 1", len(got))
	}
	if got[0].ValidRemaining < 539*time.Second || got[0].ValidRemaining > 541*time.Second {
		t.Fatalf("ValidRemaining=%v, want ~540s", got[0].ValidRemaining)
	}
	// Verify the returned ExpiresAt preserves a monotonic clock reading:
	// Go's Time.String includes "m=+" when a monotonic reading is attached.
	if !strings.Contains(got[0].ExpiresAt.String(), "m=+") {
		t.Fatalf("ExpiresAt=%q lost monotonic clock reading", got[0].ExpiresAt.String())
	}

	// Expiry at true elapsed 600s.
	after600s := recvNow.Add(600 * time.Second)
	if expired := ss.PeerPDPIOs(after600s); len(expired) != 0 {
		t.Fatalf("PeerPDPIOs(after600s) len=%d, want 0", len(expired))
	}
}

// #20658: Single and batch failover readiness refusals must snapshot Ready
// under m.mu alongside ReadySince and ReadinessReasons so concurrent
// SetRGReady calls are race-free and never emit ready=true with stale
// not-ready reasons.
func TestFailoverRefusalReadinessSnapshotRaceFree(t *testing.T) {
	m := NewManager(0, 1)
	defer m.Stop()
	cfg := makeConfig(
		makeRG(0, false, map[int]int{0: 100, 1: 200}),
		makeRG(1, false, map[int]int{0: 100, 1: 200}),
	)
	m.UpdateConfig(cfg)
	m.mu.Lock()
	m.takeoverHoldTime = 5 * time.Second
	m.mu.Unlock()

	// Make peer primary so local is secondary and hits the readiness gate.
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 200, Weight: 255, State: uint8(StatePrimary)},
			{GroupID: 1, Priority: 200, Weight: 255, State: uint8(StatePrimary)},
		},
	})
	m.SetRGReady(0, false, []string{"bulk-sync-pending"})
	m.SetRGReady(1, false, []string{"bulk-sync-pending"})

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				m.SetRGReady(0, false, []string{"bulk-sync-pending"})
				m.SetRGReady(1, false, []string{"bulk-sync-pending"})
				m.SetRGReady(0, true, nil)
				m.SetRGReady(1, true, nil)
			}
		}
	}()

	for i := 0; i < 100; i++ {
		if err := m.RequestPeerFailover(0); err != nil {
			msg := err.Error()
			if strings.Contains(msg, "ready=true") && strings.Contains(msg, "bulk-sync-pending") {
				close(done)
				wg.Wait()
				t.Fatalf("inconsistent single refusal diagnostic: %s", msg)
			}
		}
		if err := m.RequestPeerFailoverBatch([]int{0, 1}); err != nil {
			msg := err.Error()
			if strings.Contains(msg, "ready=true") && strings.Contains(msg, "bulk-sync-pending") {
				close(done)
				wg.Wait()
				t.Fatalf("inconsistent batch refusal diagnostic: %s", msg)
			}
		}
	}
	close(done)
	wg.Wait()

	// Ready-within-hold refusal must coherently report ready=true with empty reasons.
	m.SetRGReady(1, true, nil)
	err := m.RequestPeerFailover(1)
	if err == nil {
		t.Fatal("expected ready-within-hold refusal, got nil")
	}
	if !strings.Contains(err.Error(), "ready=true") || !strings.Contains(err.Error(), "reasons=[]") {
		t.Fatalf("unexpected ready-within-hold refusal: %v", err)
	}
}

// #20661: HAState must snapshot local and peer roles in a single RLock hold
// before invoking unlocked transfer-readiness callbacks, so a handover cannot
// produce an invented dual-primary row.
func TestHAStateSnapshotsLocalAndPeerCoherentlyAcrossCallback(t *testing.T) {
	m := NewManager(0, 1)
	defer m.Stop()
	cfg := makeConfig(makeRG(1, false, map[int]int{0: 200, 1: 100}))
	m.UpdateConfig(cfg)

	// Start with local=PRIMARY, peer=SECONDARY.
	m.mu.Lock()
	m.groups[1].State = StatePrimary
	m.peerAlive = true
	m.peerNodeID = 1
	m.peerGroups = map[int]PeerGroupState{
		1: {GroupID: 1, State: StateSecondary, Priority: 100, Weight: 255},
	}
	m.mu.Unlock()

	cbEntered := make(chan struct{})
	cbRelease := make(chan struct{})
	m.SetTransferReadinessFunc(func(rgID int) (bool, []string) {
		close(cbEntered)
		<-cbRelease
		return true, nil
	})

	resultCh := make(chan HAState, 1)
	go func() {
		resultCh <- m.HAState()
	}()

	<-cbEntered
	// Atomically perform handover while callback is paused: local=SECONDARY, peer=PRIMARY.
	m.mu.Lock()
	m.groups[1].State = StateSecondary
	m.peerGroups[1] = PeerGroupState{GroupID: 1, State: StatePrimary, Priority: 200, Weight: 255}
	m.mu.Unlock()
	close(cbRelease)

	st := <-resultCh
	if len(st.Groups) != 1 {
		t.Fatalf("HAState Groups=%d, want 1", len(st.Groups))
	}
	g := st.Groups[0]
	if g.LocalState == StatePrimary && g.PeerState == StatePrimary {
		t.Fatalf("HAState invented dual-primary row across callback handover: %+v", g)
	}
	if g.LocalState != StatePrimary || g.PeerState != StateSecondary {
		t.Fatalf("expected coherent pre-handover pair (primary/secondary), got local=%v peer=%v",
			g.LocalState, g.PeerState)
	}
}

// #20672: ReconcileGroupState captures local membership alongside local and
// peer primary state under one lock so removed local groups are distinguished
// from known local secondaries.
func TestReconcileGroupStateDistinguishesRemovedLocalGroup(t *testing.T) {
	m := NewManager(0, 1)
	defer m.Stop()
	m.UpdateConfig(makeConfig(
		makeRG(0, false, map[int]int{0: 100, 1: 200}),
		makeRG(1, false, map[int]int{0: 100, 1: 200}),
	))
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 200, Weight: 255, State: uint8(StatePrimary)},
			{GroupID: 1, Priority: 200, Weight: 255, State: uint8(StatePrimary)},
		},
	})

	snap := m.ReconcileGroupState(1)
	if !snap.LocalKnown || snap.LocalPrimary || !snap.PeerAlive || !snap.PeerPrimary {
		t.Fatalf("known local secondary snapshot = %+v, want LocalKnown=true LocalPrimary=false PeerAlive=true PeerPrimary=true", snap)
	}

	// Remove RG 1 from local config while peer still advertises RG 1 primary.
	m.UpdateConfig(makeConfig(
		makeRG(0, false, map[int]int{0: 100, 1: 200}),
	))
	removed := m.ReconcileGroupState(1)
	if removed.LocalKnown {
		t.Fatalf("removed local RG snapshot = %+v, want LocalKnown=false", removed)
	}
	if !removed.PeerAlive || !removed.PeerPrimary {
		t.Fatalf("removed local RG should still reflect live peer state, got %+v", removed)
	}
}

// #20813: Peer priority must be cleared and reported unavailable when a live
// heartbeat withdraws a group or when the peer times out, while retained
// groups continue showing updated peer priorities.
func TestPeerPriorityClearedOnGroupWithdrawalAndTimeout(t *testing.T) {
	m := NewManager(0, 1)
	defer m.Stop()
	m.UpdateConfig(makeConfig(
		makeRG(0, false, map[int]int{0: 200, 1: 155}),
		makeRG(1, false, map[int]int{0: 200, 1: 100}),
	))

	// Advertise both groups (155 and 100).
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 0, Priority: 155, Weight: 255, State: uint8(StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 255, State: uint8(StateSecondary)},
		},
	})

	st := m.HAState()
	if st.Groups[0].PeerPriority != 155 || !st.Groups[0].PeerStateKnown {
		t.Fatalf("initial rg0 = %+v, want PeerPriority=155 known=true", st.Groups[0])
	}
	if st.Groups[1].PeerPriority != 100 || !st.Groups[1].PeerStateKnown {
		t.Fatalf("initial rg1 = %+v, want PeerPriority=100 known=true", st.Groups[1])
	}

	// Next live heartbeat withdraws RG 0 and updates RG 1 to priority 110.
	m.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 1, Priority: 110, Weight: 255, State: uint8(StateSecondary)},
		},
	})

	st = m.HAState()
	if st.Groups[0].PeerStateKnown || st.Groups[0].PeerPriority != 0 {
		t.Fatalf("withdrawn rg0 = %+v, want PeerStateKnown=false PeerPriority=0", st.Groups[0])
	}
	if !st.Groups[1].PeerStateKnown || st.Groups[1].PeerPriority != 110 {
		t.Fatalf("retained rg1 = %+v, want PeerStateKnown=true PeerPriority=110", st.Groups[1])
	}
	info := m.FormatInformation()
	if !strings.Contains(info, "Redundancy group 0:\n  Local priority: 200\n  Peer priority: unavailable\n") {
		t.Fatalf("FormatInformation did not mark withdrawn rg0 peer priority unavailable:\n%s", info)
	}
	if !strings.Contains(info, "Redundancy group 1:\n  Local priority: 200\n  Peer priority: 110\n") {
		t.Fatalf("FormatInformation missing updated rg1 peer priority 110:\n%s", info)
	}

	// Peer timeout clears all peer priorities.
	m.mu.Lock()
	m.lastPeerHeartbeatAt = time.Now().Add(-time.Hour)
	m.mu.Unlock()
	m.handlePeerTimeout()

	st = m.HAState()
	for _, g := range st.Groups {
		if g.PeerStateKnown || g.PeerPriority != 0 {
			t.Fatalf("post-timeout rg%d = %+v, want PeerStateKnown=false PeerPriority=0", g.ID, g)
		}
	}
	info = m.FormatInformation()
	if strings.Contains(info, "Peer priority: 110") || strings.Contains(info, "Peer priority: 155") {
		t.Fatalf("FormatInformation leaked stale peer priority after timeout:\n%s", info)
	}
	if strings.Count(info, "Peer priority: unavailable") != 2 {
		t.Fatalf("FormatInformation should report unavailable for both groups after timeout:\n%s", info)
	}
}
