package cluster

import (
	"sync/atomic"
	"testing"
	"time"
)

// #17805: the Manager-owned never-seen clock previously checked freshness
// outside handlePeerNeverSeen, unlocked m.mu, and then called
// handlePeerNeverSeen which checked freshness a second time; if fresh sync
// proof suppressed the inner check, nobody rearmed the clock. #19181 collapsed
// confirmNeverSeenIfDue into a single m.mu critical section calling
// handlePeerNeverSeenLocked directly so the two-check window no longer exists,
// and confirmNeverSeenIfDue still reschedules when handlePeerNeverSeenLocked
// reports fresh-proof suppression.
//
// The scripted source below returns true on the first probe (fresh proof
// suppresses confirmation and must re-arm the clock) and false thereafter so
// the rearmed clock confirms absence with no receiver and no further
// UpdateConfig. The counter is atomic because peerSyncFreshLocked probes the
// source under m.mu while the test may observe the query count from another
// goroutine.

// scriptedPeerSyncSource17805 returns scripted freshness verdicts: one
// verdict per PeerRecentlyActiveWithinSilenceWindow probe, sticking at
// the final value once the script is exhausted.
type scriptedPeerSyncSource17805 struct {
	script []bool
	calls  atomic.Int64
}

func (s *scriptedPeerSyncSource17805) IsConnected() bool { return true }
func (s *scriptedPeerSyncSource17805) LastPeerReceiveAge() (time.Duration, bool) {
	return 0, true
}
func (s *scriptedPeerSyncSource17805) TransferChannelGen() uint64 { return 0 }
func (s *scriptedPeerSyncSource17805) PeerRecentlyActiveWithinSilenceWindow() bool {
	n := s.calls.Add(1)
	if int(n) > len(s.script) {
		n = int64(len(s.script))
	}
	return s.script[n-1]
}

// TestNoReceiverNeverSeenFreshProofBetweenChecksRearms17805 is the
// RED-on-revert guard for #17805: fresh sync proof reported by
// handlePeerNeverSeenLocked must suppress that confirmation attempt WITHOUT
// consuming the clock, so once the proof goes stale the rearmed clock still
// confirms absence — with no receiver ever created and no further UpdateConfig
// re-apply.
func TestNoReceiverNeverSeenFreshProofBetweenChecksRearms17805(t *testing.T) {
	shortenNeverSeenGrace(t, 60*time.Millisecond)
	src := &scriptedPeerSyncSource17805{script: []bool{true, false}}
	m := NewManager(0, 1)
	t.Cleanup(m.Stop)
	m.setPeerSyncSourceForTesting(src)
	cfg := makeConfig(makeRG(0, false, map[int]int{0: 200}))
	cfg.ControlInterface = "em0"
	m.UpdateConfig(cfg)
	if m.IsLocalPrimary(0) {
		t.Fatal("setup: node should start secondary before any peer heartbeat")
	}
	// Deliberately no receiver: hbReceiver stays nil for the whole cell.
	if m.HeartbeatRunning() {
		t.Fatal("setup: no heartbeat should be running in the no-receiver cell")
	}
	m.SetRGReady(0, true, nil)

	if !waitPeerConfirmedAbsent(t, m, 5*time.Second) {
		t.Fatal("fresh proof suppression consumed the never-seen clock: absence never confirmed")
	}
	if peerEverSeen(m) {
		t.Fatal("confirmed absence must not rewrite peer-ever-seen history")
	}
	if !m.IsLocalPrimary(0) {
		t.Fatal("ready lone node did not promote after Manager-confirmed absence")
	}
	if got := src.calls.Load(); got < 2 {
		t.Fatalf("scripted source queried %d times; initial suppressed probe and recheck must both have run", got)
	}
}
