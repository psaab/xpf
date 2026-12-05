package cluster

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19265: under preempt, a higher-priority (or tie-winning lower-node-ID)
// standby that is not takeover-ready due to a non-arm blocker (weight 255,
// dataplaneArmDebt 0, !rg.Ready) must NEVER arm or fire the degraded-promotion
// fallback while a live peer already owns the RG as StatePrimary.
//
// Before the fix, electRG returns electLocalPrimary, runElection consults
// readinessGateVerdictLocked, and readinessGateVerdictLocked arms
// degradedTimer unconditionally. After degradedPromoteTimeout (2m in
// production), the unready standby promotes DEGRADED over the healthy
// incumbent primary, forcing the healthy primary to yield to StateSecondary.

func preemptPairFixture19265(
	t *testing.T,
	prioH, prioL int,
	degradedTimeout time.Duration,
) (standbyH, primaryL *Manager) {
	t.Helper()
	return pairFixture19265(t, true, prioH, prioL, degradedTimeout)
}

func pairFixture19265(
	t *testing.T,
	preempt bool,
	prioH, prioL int,
	degradedTimeout time.Duration,
) (standbyH, primaryL *Manager) {
	t.Helper()
	cfg := func() *config.ClusterConfig {
		c := makeConfig(makeRG(1, preempt, map[int]int{0: prioH, 1: prioL}))
		c.ControlInterface = "em0"
		return c
	}

	standbyH = NewManager(0, 1)
	primaryL = NewManager(1, 1)
	t.Cleanup(standbyH.Stop)
	t.Cleanup(primaryL.Stop)

	standbyH.mu.Lock()
	standbyH.degradedPromoteTimeout = degradedTimeout
	standbyH.mu.Unlock()
	primaryL.mu.Lock()
	primaryL.degradedPromoteTimeout = degradedTimeout
	primaryL.mu.Unlock()

	standbyH.UpdateConfig(cfg())
	primaryL.UpdateConfig(cfg())

	// Clear dataplane arm debt on both nodes so both carry full weight 255
	// (arm-debt 0). Standby H is blocked solely by non-arm takeover blockers.
	standbyH.SetMonitorWeight(1, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
	primaryL.SetMonitorWeight(1, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)

	// Establish healthy incumbent primary L and unready standby H.
	primaryL.mu.Lock()
	primaryL.groups[1].Ready = true
	primaryL.groups[1].ReadySince = time.Now().Add(-time.Hour)
	primaryL.groups[1].ReadinessReasons = nil
	primaryL.setLocalRGStateLocked(primaryL.groups[1], StatePrimary)
	primaryL.groups[1].FailoverCount = 0
	primaryL.mu.Unlock()

	standbyH.mu.Lock()
	standbyH.setLocalRGStateLocked(standbyH.groups[1], StateSecondary)
	standbyH.groups[1].Ready = false
	standbyH.groups[1].ReadySince = time.Time{}
	standbyH.groups[1].ReadinessReasons = []string{"session_mirror_failed", "fabric_peer_unresolved"}
	if standbyH.groups[1].degradedTimer != nil {
		standbyH.groups[1].degradedTimer.Stop()
		standbyH.groups[1].degradedTimer = nil
	}
	standbyH.groups[1].NotReadySince = time.Time{}
	standbyH.groups[1].DegradedPromoted = false
	standbyH.mu.Unlock()

	if !primaryL.IsLocalPrimary(1) {
		t.Fatal("fixture: incumbent L must start primary")
	}
	if standbyH.IsLocalPrimary(1) {
		t.Fatal("fixture: unready standby H must start secondary")
	}
	return standbyH, primaryL
}

func exchangeOnce19265(a, b *Manager) {
	b.handlePeerHeartbeat(a.buildHeartbeat())
	a.handlePeerHeartbeat(b.buildHeartbeat())
}

func assertHealthyIncumbentUninterrupted19265(t *testing.T, standbyH, primaryL *Manager, duration time.Duration) {
	t.Helper()
	deadline := time.Now().Add(duration)
	round := 0
	for {
		round++
		exchangeOnce19265(primaryL, standbyH)

		hPrim := standbyH.IsLocalPrimary(1)
		lPrim := primaryL.IsLocalPrimary(1)
		if hPrim || !lPrim {
			standbyH.mu.RLock()
			hDeg := standbyH.groups[1].DegradedPromoted
			standbyH.mu.RUnlock()
			t.Fatalf("round %d: unready standby disrupted healthy incumbent primary: "+
				"standbyH.primary=%v (DegradedPromoted=%v), primaryL.primary=%v (#19265)",
				round, hPrim, hDeg, lPrim)
		}

		standbyH.mu.RLock()
		degraded := standbyH.groups[1].DegradedPromoted
		standbyH.mu.RUnlock()
		if degraded {
			t.Fatalf("round %d: standbyH marked DegradedPromoted while secondary (#19265)", round)
		}

		if time.Now().After(deadline) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	standbyH.mu.RLock()
	notReadySince := standbyH.groups[1].NotReadySince
	timerArmed := standbyH.groups[1].degradedTimer != nil
	standbyH.mu.RUnlock()
	if !notReadySince.IsZero() {
		t.Fatalf("standbyH stamped NotReadySince=%v while peer is live PRIMARY (#19265)", notReadySince)
	}
	if timerArmed {
		t.Fatal("standbyH armed degradedTimer while peer is live PRIMARY (#19265)")
	}

	primaryL.mu.RLock()
	failovers := primaryL.groups[1].FailoverCount
	primaryL.mu.RUnlock()
	if failovers != 0 {
		t.Fatalf("healthy incumbent primaryL FailoverCount=%d, want 0 (#19265)", failovers)
	}
}

func TestPreemptUnreadyStandbyDoesNotDegradedPromoteOverLivePrimary19265(t *testing.T) {
	standbyH, primaryL := preemptPairFixture19265(t, 200, 100, 50*time.Millisecond)
	// Exchange heartbeats for >4x degradedPromoteTimeout (250ms vs 50ms).
	assertHealthyIncumbentUninterrupted19265(t, standbyH, primaryL, 250*time.Millisecond)
}

func TestPreemptTiePriorityUnreadyStandbyDoesNotDegradedPromoteOverLivePrimary19265(t *testing.T) {
	// Equal priority: node 0 (standbyH) wins preempt tie over node 1 (primaryL).
	standbyH, primaryL := preemptPairFixture19265(t, 150, 150, 50*time.Millisecond)
	assertHealthyIncumbentUninterrupted19265(t, standbyH, primaryL, 250*time.Millisecond)
}

// Control (a): both-secondary (#7939/#7962) MUST still arm and fire degraded
// promotion after degradedPromoteTimeout so an idle cluster never strands
// secondary on both nodes.
func TestPreemptBothSecondaryStillDegradedPromotes19265(t *testing.T) {
	standbyH, standbyL := preemptPairFixture19265(t, 200, 100, 200*time.Millisecond)

	// Demote L to unready secondary so NEITHER node owns RG1.
	standbyL.mu.Lock()
	standbyL.setLocalRGStateLocked(standbyL.groups[1], StateSecondary)
	standbyL.groups[1].Ready = false
	standbyL.groups[1].ReadySince = time.Time{}
	standbyL.groups[1].ReadinessReasons = []string{"userspace XSK liveness not proven"}
	standbyL.mu.Unlock()

	exchangeOnce19265(standbyH, standbyL)
	if standbyH.IsLocalPrimary(1) || standbyL.IsLocalPrimary(1) {
		t.Fatal("precondition: both nodes must start secondary before degradedPromoteTimeout")
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		exchangeOnce19265(standbyH, standbyL)
		if standbyH.IsLocalPrimary(1) {
			standbyH.mu.RLock()
			degraded := standbyH.groups[1].DegradedPromoted
			standbyH.mu.RUnlock()
			if !degraded {
				t.Fatal("both-secondary fallback promotion must set DegradedPromoted=true (#7939)")
			}
			if standbyL.IsLocalPrimary(1) {
				t.Fatal("lower-priority standbyL must remain secondary after standbyH promotes")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("both-secondary RG never degraded-promoted after degradedPromoteTimeout (#7939/#7962 regression)")
		}
		time.Sleep(15 * time.Millisecond)
	}
}

// Control (b): once standbyH becomes ready, ordinary preempt takes over
// immediately with DegradedPromoted=false.
func TestPreemptStandbyPreemptsCleanlyOnceReady19265(t *testing.T) {
	standbyH, primaryL := preemptPairFixture19265(t, 200, 100, 50*time.Millisecond)
	assertHealthyIncumbentUninterrupted19265(t, standbyH, primaryL, 150*time.Millisecond)

	standbyH.SetRGReady(1, true, nil)
	for range 4 {
		exchangeOnce19265(standbyH, primaryL)
	}

	if !standbyH.IsLocalPrimary(1) {
		t.Fatal("ready higher-priority standbyH must preempt primaryL cleanly")
	}
	if primaryL.IsLocalPrimary(1) {
		t.Fatal("primaryL must yield to StateSecondary after ready standbyH preempts")
	}
	standbyH.mu.RLock()
	degraded := standbyH.groups[1].DegradedPromoted
	standbyH.mu.RUnlock()
	if degraded {
		t.Fatal("ready preempt takeover must have DegradedPromoted=false")
	}
}

// Control (c): a live peer reporting StatePrimary with Weight == 0 MUST still
// fail open immediately via peerYieldedOwnership (#9452) even when the local
// standby is not ready.
func TestPreemptPeerPrimaryWeightZeroStillFailsOpen19265(t *testing.T) {
	standbyH, _ := preemptPairFixture19265(t, 200, 100, 10*time.Second)

	standbyH.handlePeerHeartbeat(&HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []HeartbeatGroup{
			{GroupID: 1, Priority: 100, Weight: 0, State: uint8(StatePrimary)},
		},
	})

	if !standbyH.IsLocalPrimary(1) {
		t.Fatal("peer StatePrimary with Weight=0 must still fail open via peerYieldedOwnership (#9452)")
	}
	standbyH.mu.RLock()
	degraded := standbyH.groups[1].DegradedPromoted
	standbyH.mu.RUnlock()
	if !degraded {
		t.Fatal("weight-0 fail-open promotion while unready must set DegradedPromoted=true")
	}
}

// Control (d): peer loss (!peerAlive) and cold boot without a peer (#7161)
// still promote standbyH as expected.
func TestPreemptPeerLossAndColdBootStillPromote19265(t *testing.T) {
	t.Run("peer_loss_fails_open", func(t *testing.T) {
		standbyH, primaryL := preemptPairFixture19265(t, 200, 100, 10*time.Second)
		exchangeOnce19265(primaryL, standbyH)
		if standbyH.IsLocalPrimary(1) {
			t.Fatal("precondition: standbyH must stay secondary while primaryL is alive")
		}

		// Peer times out -> genuine peer loss (peerEverSeen && !peerAlive).
		standbyH.handlePeerTimeout()
		if !standbyH.IsLocalPrimary(1) {
			t.Fatal("after peer loss (!peerAlive), standbyH must promote immediately (#7161)")
		}
	})

	t.Run("cold_boot_no_peer_degraded_promotes", func(t *testing.T) {
		m := NewManager(0, 1)
		t.Cleanup(m.Stop)
		m.mu.Lock()
		m.degradedPromoteTimeout = 100 * time.Millisecond
		m.mu.Unlock()

		cfg := makeConfig(makeRG(1, true, map[int]int{0: 200, 1: 100}))
		cfg.ControlInterface = "em0"
		m.UpdateConfig(cfg)
		m.SetMonitorWeight(1, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)

		m.mu.Lock()
		m.setLocalRGStateLocked(m.groups[1], StateSecondary)
		m.groups[1].Ready = false
		m.groups[1].ReadySince = time.Time{}
		m.groups[1].ReadinessReasons = []string{"session_mirror_failed"}
		m.electSingleNode()
		stateBefore := m.groups[1].State
		notReadyBefore := m.groups[1].NotReadySince
		m.mu.Unlock()

		if stateBefore == StatePrimary {
			t.Fatal("precondition: cold-boot unready node must hold secondary before timeout")
		}
		if notReadyBefore.IsZero() {
			t.Fatal("precondition: cold-boot decline must stamp NotReadySince")
		}

		deadline := time.Now().Add(2 * time.Second)
		for {
			if m.IsLocalPrimary(1) {
				m.mu.RLock()
				degraded := m.groups[1].DegradedPromoted
				m.mu.RUnlock()
				if !degraded {
					t.Fatal("cold-boot degraded fallback must set DegradedPromoted=true (#7161)")
				}
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("cold-boot unready node never degraded-promoted with no peer (#7161)")
			}
			time.Sleep(15 * time.Millisecond)
		}
	})
}

// Control (e): if standbyH armed degradedTimer while both nodes were secondary
// (e.g., simultaneous boot), and lower-priority peer L then becomes ready and
// takes over as StatePrimary (#19208), standbyH MUST stop & clear degradedTimer
// and reset NotReadySince in BOTH preempt and non-preempt modes so the stale
// timer never fires later and a subsequent fast peer restart gets a fresh
// degradedPromoteTimeout window rather than instant degraded promotion.
func TestPreemptArmedDegradedTimerStoppedWhenPeerBecomesPrimary19265(t *testing.T) {
	for _, tc := range []struct {
		name    string
		preempt bool
	}{
		{name: "preempt_true", preempt: true},
		{name: "preempt_false", preempt: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Use a wide enough timeout (250ms) so the timer cannot fire under
			// loaded -race CI before peerL transitions to StatePrimary.
			const timeout = 250 * time.Millisecond
			standbyH, peerL := pairFixture19265(t, tc.preempt, 200, 100, timeout)

			// Start with both nodes unready and secondary (simultaneous cold boot).
			peerL.mu.Lock()
			peerL.setLocalRGStateLocked(peerL.groups[1], StateSecondary)
			peerL.groups[1].Ready = false
			peerL.groups[1].ReadySince = time.Time{}
			peerL.groups[1].ReadinessReasons = []string{"starting"}
			peerL.mu.Unlock()

			// Exchange heartbeats: standbyH wins election but is blocked by readiness
			// gate while peerL is secondary -> standbyH arms degradedTimer.
			exchangeOnce19265(peerL, standbyH)

			standbyH.mu.RLock()
			armedBefore := standbyH.groups[1].degradedTimer != nil
			notReadyBefore := standbyH.groups[1].NotReadySince
			standbyH.mu.RUnlock()
			if !armedBefore || notReadyBefore.IsZero() {
				t.Fatalf("precondition: standbyH must arm degradedTimer while both nodes are secondary "+
					"(timer=%v, NotReadySince=%v)", armedBefore, notReadyBefore)
			}

			// Lower-priority peerL becomes ready first and takes ownership via #19208.
			peerL.SetRGReady(1, true, nil)
			for range 3 {
				exchangeOnce19265(peerL, standbyH)
			}
			if !peerL.IsLocalPrimary(1) {
				t.Fatal("precondition: ready peerL must take ownership while standbyH is not takeover-ready (#19208)")
			}

			// Now standbyH has received peerL's StatePrimary heartbeat: its previously
			// armed degradedTimer and NotReadySince MUST be cleared (both when electRG
			// returned electLocalPrimary under preempt=true and when it returned
			// electNoChange under preempt=false), and peerL must remain undisturbed
			// well past the 250ms timeout.
			assertHealthyIncumbentUninterrupted19265(t, standbyH, peerL, 600*time.Millisecond)

			// Verify a subsequent fast peer restart (fresh session advertising
			// StateSecondary at arm floor weight 1, not observed primary in the new
			// session) starts a fresh degraded window instead of immediately promoting
			// from a stale NotReadySince timestamp.
			standbyH.handlePeerHeartbeat(&HeartbeatPacket{
				NodeID:            1,
				ClusterID:         1,
				HeartbeatSession:  0xdeadbeef19265,
				HeartbeatSequence: 1,
				Groups: []HeartbeatGroup{
					{GroupID: 1, Priority: 100, Weight: 1, State: uint8(StateSecondary)},
				},
			})
			if standbyH.IsLocalPrimary(1) {
				t.Fatal("standbyH degraded-promoted immediately on fast peer restart; stale NotReadySince was not reset (#19265)")
			}
			standbyH.mu.RLock()
			freshNotReady := standbyH.groups[1].NotReadySince
			freshTimer := standbyH.groups[1].degradedTimer != nil
			standbyH.mu.RUnlock()
			if freshNotReady.IsZero() || !freshTimer {
				t.Fatalf("standbyH should arm a fresh degraded window after peer restart (NotReadySince=%v, timer=%v)",
					freshNotReady, freshTimer)
			}
		})
	}
}
