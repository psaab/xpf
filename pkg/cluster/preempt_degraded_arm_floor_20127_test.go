package cluster

import (
	"testing"
	"time"
)

// TestPreemptArmedStandbySelfHealsBehindArmFloorPrimary20127 pins #20127:
// in the double-fault state where the incumbent PRIMARY on a data RG is at
// ArmFloorWeight (1, dataplane-arm debt) and the higher-priority preempt
// standby is armed (weight 255, arm-debt 0) but blocked by a persistent
// non-arm readiness term (!rg.Ready):
//   - Before degradedPromoteTimeout, the arm-debt owner does not yield to the
//     unready peer (#18731) and there is no ownerless window.
//   - After degradedPromoteTimeout, the armed standby's degraded fallback MUST
//     fire (not be indefinitely disarmed by the arm-floor PRIMARY), promoting
//     DEGRADED, and the arm-floor owner MUST then yield cleanly to secondary
//     with no persistent dual-active.
//
// Fail-on-revert: disarming degraded fallback against ANY StatePrimary peer
// regardless of ArmFloorWeight leaves the standby secondary forever and fails
// the promotion deadline below.
func TestPreemptArmedStandbySelfHealsBehindArmFloorPrimary20127(t *testing.T) {
	standbyH, primaryL := preemptPairFixture19265(t, 200, 100, 120*time.Millisecond)

	// Incumbent primaryL incurs dataplane arm debt (drops to ArmFloorWeight=1).
	primaryL.SetMonitorWeight(1, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)
	if got := primaryL.GroupState(1).Weight; got != ArmFloorWeight {
		t.Fatalf("fixture: primaryL weight = %d, want ArmFloorWeight (%d)", got, ArmFloorWeight)
	}
	if got := standbyH.GroupState(1).Weight; got != 255 {
		t.Fatalf("fixture: standbyH weight = %d, want 255", got)
	}

	// Exchange heartbeats past degradedPromoteTimeout.
	deadline := time.Now().Add(2 * time.Second)
	promoted := false
	for time.Now().Before(deadline) {
		exchangeOnce19265(primaryL, standbyH)
		if standbyH.IsLocalPrimary(1) {
			promoted = true
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !promoted {
		t.Fatal("#20127: armed preempt standby stayed secondary behind arm-floor (weight 1) PRIMARY past degradedPromoteTimeout")
	}

	standbyH.mu.RLock()
	degraded := standbyH.groups[1].DegradedPromoted
	standbyH.mu.RUnlock()
	if !degraded {
		t.Fatal("#20127: timeout escape promotion must record DegradedPromoted=true")
	}

	// Subsequent exchanges must converge with zero persistent dual-active:
	// arm-debt primaryL yields to the now-PRIMARY armed standbyH.
	for range 6 {
		exchangeOnce19265(primaryL, standbyH)
	}
	if !standbyH.IsLocalPrimary(1) || primaryL.IsLocalPrimary(1) {
		t.Fatalf("#20127: did not converge without dual-active: standbyH.primary=%v primaryL.primary=%v",
			standbyH.IsLocalPrimary(1), primaryL.IsLocalPrimary(1))
	}
}

// Control: if BOTH the incumbent PRIMARY and the unready standby are at the
// arm floor (standby also has dataplane-arm debt), the standby MUST stay
// disarmed and NOT steal ownership from the incumbent.
func TestPreemptUnarmedStandbyStaysDisarmedBehindArmFloorPrimary20127(t *testing.T) {
	standbyH, primaryL := preemptPairFixture19265(t, 200, 100, 50*time.Millisecond)

	primaryL.SetMonitorWeight(1, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)
	standbyH.SetMonitorWeight(1, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)

	assertHealthyIncumbentUninterrupted19265(t, standbyH, primaryL, 250*time.Millisecond)
}

// Control: if the arm-floor incumbent recovers its dataplane arm before
// degradedPromoteTimeout fires, the standby's degraded timer MUST disarm so
// the recovered healthy incumbent is never preempted while standby is unready.
func TestPreemptDisarmsWhenArmFloorPrimaryRecoversBeforeTimeout20127(t *testing.T) {
	standbyH, primaryL := preemptPairFixture19265(t, 200, 100, 200*time.Millisecond)

	primaryL.SetMonitorWeight(1, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)
	exchangeOnce19265(primaryL, standbyH)
	standbyH.mu.RLock()
	armed := standbyH.groups[1].degradedTimer != nil
	standbyH.mu.RUnlock()
	if !armed {
		t.Fatal("fixture: armed standby should arm degradedTimer while incumbent is at arm floor")
	}

	// Incumbent recovers dataplane arm -> weight returns to 255 > ArmFloorWeight.
	primaryL.SetMonitorWeight(1, DataplaneArmMonitorIface, false, DataplaneArmMonitorCost)
	assertHealthyIncumbentUninterrupted19265(t, standbyH, primaryL, 300*time.Millisecond)
}
