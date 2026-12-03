package daemon

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/vrrp"
)

// #19177: stableLLTenure must track each pending resign's captured tenure so
// removal responsibility follows the CURRENT resigned tenure across handoffs,
// and an obsolete pending resign from an earlier tenure (< current gen) is
// never treated as a valid hand-off successor and never suppresses
// removeStableRethLinkLocal for the current tenure.

func waitBarrier19177(t *testing.T, name string, b vipReleaseBarrier) {
	t.Helper()
	select {
	case <-b.Done():
	case <-time.After(2 * time.Second):
		t.Fatalf("%s barrier never settled", name)
	}
}

func assertNoPendingStableLL19177(t *testing.T, d *Daemon, rgID int) {
	t.Helper()
	d.stableLL.mu.Lock()
	defer d.stableLL.mu.Unlock()
	if m, ok := d.stableLL.pending[rgID]; ok {
		t.Fatalf("stableLL.pending[%d] still present (len=%d): %v", rgID, len(m), m)
	}
}

func stableLLGen19177(d *Daemon, rgID int) uint64 {
	d.stableLL.mu.Lock()
	defer d.stableLL.mu.Unlock()
	return d.stableLL.gen[rgID]
}

const rethVRRPClusterSet19177 = rethFenceClusterSet +
	"set interfaces reth1 redundant-ether-options redundancy-group 1\n" +
	"set interfaces reth1 unit 0 family inet address 10.0.1.1/24\n" +
	"set interfaces ge-0/0/0 gigether-options redundant-parent reth1\n"

func setupSeededRethRG1_19177(t *testing.T) (*Daemon, *order18701, vrrp.Instance) {
	t.Helper()
	d, log := legacyDemotion18716(t, false, 0)
	d.store = fenceTestStore(t, rethVRRPClusterSet19177)
	d.cluster.UpdateConfig(d.store.ActiveConfig().Chassis.Cluster)
	if d.isNoRethVRRP() {
		t.Fatal("setup: daemon must be in legacy RETH VRRP mode")
	}
	d.rethVIPReleaseTimeout = 5 * time.Second
	d.addStableRethLLFn = func(rg int) { log.add(fmt.Sprintf("ll-added:%d", rg)) }

	instances := vrrp.CollectRethInstances(d.store.ActiveConfig(), d.cluster.LocalPriorities())
	var rg1Inst *vrrp.Instance
	for _, inst := range instances {
		if rgIDFromVRID(inst.GroupID) == 1 {
			rg1Inst = inst
			break
		}
	}
	if rg1Inst == nil {
		t.Fatalf("setup: expected a RETH VRRP instance for RG1, got %d instances", len(instances))
	}
	d.vrrpMgr.SeedInstanceForTesting(*rg1Inst, vrrp.StateMaster)
	return d, log, *rg1Inst
}

// TestStableLLTenureHandoffAcrossRepromotion19177 verifies the exact #19177
// sequence in both release orders:
//  1. R1 captures tenure 1, its burst finishes, and its release parks before
//     the check.
//  2. A new MASTER activation adds the stable link-local (tenure 2).
//  3. R2 resigns tenure 2; R2's BACKUP arm defers removal because R2 is
//     pending for tenure 2.
//  4. Regardless of whether R2 releases before R1 or R1 releases before R2:
//     R2 removes the stable link-local cleanly (nil verdict, never handing off
//     to obsolete R1) and R1 returns errStableLLSuperseded.
func TestStableLLTenureHandoffAcrossRepromotion19177(t *testing.T) {
	for _, order := range []string{"R2-releases-before-R1", "R1-releases-before-R2"} {
		t.Run(order, func(t *testing.T) {
			d, log := legacyDemotion18716(t, false, 0)
			d.rethVIPReleaseTimeout = 5 * time.Second
			d.addStableRethLLFn = func(rg int) { log.add(fmt.Sprintf("ll-added:%d", rg)) }

			r1Inner := newFakeVIPRelease()
			r2Inner := newFakeVIPRelease()
			t.Cleanup(func() {
				r1Inner.release(nil)
				r2Inner.release(nil)
			})

			r1Parked := make(chan struct{})
			r1Release := make(chan struct{})
			var unparkR1Once sync.Once
			unparkR1 := func() { unparkR1Once.Do(func() { close(r1Release) }) }
			t.Cleanup(unparkR1)
			var holdFirst atomic.Bool
			holdFirst.Store(true)
			d.stableLLReleaseHoldFn = func(int) {
				if holdFirst.CompareAndSwap(true, false) {
					close(r1Parked)
					<-r1Release
				}
			}

			// Tenure 1: RG1 is primary + VRRP MASTER with stable LL installed.
			primeRG1PrimaryVRRPMaster18716(t, d)
			d.addStableRethLinkLocal(1)

			// R1 resigns tenure 1; its VRRP barrier settles and release parks.
			_, r1WithLL := d.resignRethRGReleasingLL(1, func(rg int) vipReleaseBarrier {
				log.add(fmt.Sprintf("resign-r1:%d", rg))
				return r1Inner
			})
			d.cluster.SetGroupStateForTesting(1, cluster.StateSecondary)
			d.getOrCreateRGState(1).SetCluster(false)
			vrrpBackupRG1_18716(d, log)
			r1Inner.release(nil)
			select {
			case <-r1Parked:
			case <-time.After(2 * time.Second):
				t.Fatal("setup: R1 release never parked")
			}
			if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 0 {
				t.Fatalf("setup: events %v: stable LL removed %d times before release", log.snapshot(), n)
			}

			// Tenure 2: re-promotion to MASTER adds the stable link-local (gen -> 2).
			beforeAdd := len(log.snapshot())
			d.handleVRRPEvent(context.Background(),
				vrrp.VRRPEvent{Interface: "reth1", GroupID: rethVRIDBase + 1, State: vrrp.StateMaster}, rgTransition{})
			if !slices.Contains(log.snapshot()[beforeAdd:], "ll-added:1") {
				t.Fatalf("setup: events %v: MASTER activation did not add stable LL", log.snapshot()[beforeAdd:])
			}

			// R2 resigns tenure 2. Its BACKUP arm must defer removal while R2's
			// burst barrier is still open.
			_, r2WithLL := d.resignRethRGReleasingLL(1, func(rg int) vipReleaseBarrier {
				log.add(fmt.Sprintf("resign-r2:%d", rg))
				return r2Inner
			})
			vrrpBackupRG1_18716(d, log)
			if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 0 {
				t.Fatalf("events %v: BACKUP arm removed stable LL while R2 burst was still open", log.snapshot())
			}

			switch order {
			case "R2-releases-before-R1":
				// R2 settles while obsolete R1 is still parked. R2 must remove
				// the stable LL itself and report nil (not errStableLLHandedOn).
				r2Inner.release(nil)
				waitBarrier19177(t, "R2", r2WithLL)
				if err := r2WithLL.Err(); err != nil {
					t.Fatalf("R2 verdict = %v, want nil (R2 must not hand off to obsolete R1)", err)
				}
				if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
					t.Fatalf("events %v: R2 removed stable LL %d times, want 1", log.snapshot(), n)
				}

				// Now obsolete R1 finishes: superseded, no extra removal.
				unparkR1()
				waitBarrier19177(t, "R1", r1WithLL)
				if !errors.Is(r1WithLL.Err(), errStableLLSuperseded) {
					t.Fatalf("R1 verdict = %v, want errStableLLSuperseded", r1WithLL.Err())
				}
				if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
					t.Fatalf("events %v: stable LL removed %d times after R1 finished, want 1", log.snapshot(), n)
				}

			case "R1-releases-before-R2":
				// Obsolete R1 finishes while R2's burst is still open: R1 must
				// report errStableLLSuperseded and leave tenure 2's LL intact.
				unparkR1()
				waitBarrier19177(t, "R1", r1WithLL)
				if !errors.Is(r1WithLL.Err(), errStableLLSuperseded) {
					t.Fatalf("R1 verdict = %v, want errStableLLSuperseded", r1WithLL.Err())
				}
				d.reconcileRGState()
				if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 0 {
					t.Fatalf("events %v: stable LL removed %d times while R2 was still pending, want 0", log.snapshot(), n)
				}

				// R2 now settles and removes tenure 2's stable LL cleanly.
				r2Inner.release(nil)
				waitBarrier19177(t, "R2", r2WithLL)
				if err := r2WithLL.Err(); err != nil {
					t.Fatalf("R2 verdict = %v, want nil", err)
				}
				if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
					t.Fatalf("events %v: stable LL removed %d times, want 1", log.snapshot(), n)
				}
			}

			assertNoPendingStableLL19177(t, d, 1)
		})
	}
}

// TestStableLLSameTenureConcurrentResignsHandOff19177 verifies that two
// concurrent resigns of the SAME tenure still hand off removal responsibility
// to the later-finishing one, while ignoring any obsolete pending resign from
// an earlier tenure.
func TestStableLLSameTenureConcurrentResignsHandOff19177(t *testing.T) {
	d, log := legacyDemotion18716(t, false, 0)
	d.rethVIPReleaseTimeout = 5 * time.Second
	d.addStableRethLLFn = func(rg int) { log.add(fmt.Sprintf("ll-added:%d", rg)) }

	r1Inner := newFakeVIPRelease()
	r2aInner := newFakeVIPRelease()
	r2bInner := newFakeVIPRelease()
	t.Cleanup(func() {
		r1Inner.release(nil)
		r2aInner.release(nil)
		r2bInner.release(nil)
	})

	r1Parked := make(chan struct{})
	r1Release := make(chan struct{})
	var unparkR1Once sync.Once
	unparkR1 := func() { unparkR1Once.Do(func() { close(r1Release) }) }
	t.Cleanup(unparkR1)
	var holdFirst atomic.Bool
	holdFirst.Store(true)
	d.stableLLReleaseHoldFn = func(int) {
		if holdFirst.CompareAndSwap(true, false) {
			close(r1Parked)
			<-r1Release
		}
	}

	// Tenure 1: R1 starts and parks so an obsolete gen-1 entry stays in pending.
	primeRG1PrimaryVRRPMaster18716(t, d)
	d.addStableRethLinkLocal(1)
	_, r1WithLL := d.resignRethRGReleasingLL(1, func(int) vipReleaseBarrier { return r1Inner })
	d.cluster.SetGroupStateForTesting(1, cluster.StateSecondary)
	d.getOrCreateRGState(1).SetCluster(false)
	vrrpBackupRG1_18716(d, log)
	r1Inner.release(nil)
	select {
	case <-r1Parked:
	case <-time.After(2 * time.Second):
		t.Fatal("setup: R1 release never parked")
	}

	// Tenure 2: re-promote to MASTER, then start two concurrent resigns in gen 2.
	d.handleVRRPEvent(context.Background(),
		vrrp.VRRPEvent{Interface: "reth1", GroupID: rethVRIDBase + 1, State: vrrp.StateMaster}, rgTransition{})
	_, r2aWithLL := d.resignRethRGReleasingLL(1, func(int) vipReleaseBarrier { return r2aInner })
	_, r2bWithLL := d.resignRethRGReleasingLL(1, func(int) vipReleaseBarrier { return r2bInner })

	// R2a finishes first: must hand off to same-tenure R2b and keep the LL.
	r2aInner.release(nil)
	waitBarrier19177(t, "R2a", r2aWithLL)
	if !errors.Is(r2aWithLL.Err(), errStableLLHandedOn) {
		t.Fatalf("R2a verdict = %v, want errStableLLHandedOn", r2aWithLL.Err())
	}
	if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 0 {
		t.Fatalf("events %v: R2a removed stable LL while same-tenure R2b was still pending", log.snapshot())
	}

	// R2b finishes second while obsolete R1 is still parked: R2b is the last
	// gen-2 resign, so it must remove the LL (not hand off to R1).
	r2bInner.release(nil)
	waitBarrier19177(t, "R2b", r2bWithLL)
	if err := r2bWithLL.Err(); err != nil {
		t.Fatalf("R2b verdict = %v, want nil", err)
	}
	if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
		t.Fatalf("events %v: R2b removed stable LL %d times, want 1", log.snapshot(), n)
	}

	// Obsolete R1 unparks: superseded, no extra removal.
	unparkR1()
	waitBarrier19177(t, "R1", r1WithLL)
	if !errors.Is(r1WithLL.Err(), errStableLLSuperseded) {
		t.Fatalf("R1 verdict = %v, want errStableLLSuperseded", r1WithLL.Err())
	}
	if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
		t.Fatalf("events %v: stable LL removed %d times after R1 finished, want 1", log.snapshot(), n)
	}
	assertNoPendingStableLL19177(t, d, 1)
}

// TestStableLLStalePendingDoesNotSuppressCurrentTenureRemoval19177 verifies
// that a stale pending resign from tenure 1 never suppresses
// removeStableRethLinkLocal for tenure 2 (neither in the VRRP BACKUP arm nor
// on the reconcile tick) when tenure 2 has no current-tenure forced resign
// pending.
func TestStableLLStalePendingDoesNotSuppressCurrentTenureRemoval19177(t *testing.T) {
	for _, path := range []string{"backup-arm", "reconcile-tick"} {
		t.Run(path, func(t *testing.T) {
			d, log := legacyDemotion18716(t, false, 0)
			d.rethVIPReleaseTimeout = 5 * time.Second
			d.addStableRethLLFn = func(rg int) { log.add(fmt.Sprintf("ll-added:%d", rg)) }

			r1Inner := newFakeVIPRelease()
			t.Cleanup(func() { r1Inner.release(nil) })

			r1Parked := make(chan struct{})
			r1Release := make(chan struct{})
			var unparkR1Once sync.Once
			unparkR1 := func() { unparkR1Once.Do(func() { close(r1Release) }) }
			t.Cleanup(unparkR1)
			var holdFirst atomic.Bool
			holdFirst.Store(true)
			d.stableLLReleaseHoldFn = func(int) {
				if holdFirst.CompareAndSwap(true, false) {
					close(r1Parked)
					<-r1Release
				}
			}

			// Tenure 1: R1 starts and parks, leaving a stale gen-1 entry pending.
			primeRG1PrimaryVRRPMaster18716(t, d)
			d.addStableRethLinkLocal(1)
			_, r1WithLL := d.resignRethRGReleasingLL(1, func(int) vipReleaseBarrier { return r1Inner })
			d.cluster.SetGroupStateForTesting(1, cluster.StateSecondary)
			d.getOrCreateRGState(1).SetCluster(false)
			vrrpBackupRG1_18716(d, log)
			r1Inner.release(nil)
			select {
			case <-r1Parked:
			case <-time.After(2 * time.Second):
				t.Fatal("setup: R1 release never parked")
			}

			// Tenure 2: MASTER activation bumps tenure to 2. No gen-2 forced
			// resign is registered.
			beforeAdd := len(log.snapshot())
			d.handleVRRPEvent(context.Background(),
				vrrp.VRRPEvent{Interface: "reth1", GroupID: rethVRIDBase + 1, State: vrrp.StateMaster}, rgTransition{})
			if !slices.Contains(log.snapshot()[beforeAdd:], "ll-added:1") {
				t.Fatalf("setup: events %v: MASTER activation did not add stable LL", log.snapshot()[beforeAdd:])
			}

			// Tenure 2 drops to BACKUP/inactive without a gen-2 forced resign:
			// removal must run immediately even though stale gen-1 R1 is still
			// parked.
			switch path {
			case "backup-arm":
				vrrpBackupRG1_18716(d, log)
			case "reconcile-tick":
				d.getOrCreateRGState(1).SetVRRP("reth1", false)
				d.reconcileRGState()
			}
			if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
				t.Fatalf("events %v: %s removed stable LL %d times, want 1 (stale gen-1 R1 must not suppress gen-2 removal)",
					log.snapshot(), path, n)
			}

			// Obsolete R1 unparks: superseded, no extra removal.
			unparkR1()
			waitBarrier19177(t, "R1", r1WithLL)
			if !errors.Is(r1WithLL.Err(), errStableLLSuperseded) {
				t.Fatalf("R1 verdict = %v, want errStableLLSuperseded", r1WithLL.Err())
			}
			if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
				t.Fatalf("events %v: stable LL removed %d times after R1 finished, want 1", log.snapshot(), n)
			}
			assertNoPendingStableLL19177(t, d, 1)
		})
	}
}

// TestStableLLPostureResignInReconcileKeepsBurstProtection19177 verifies the
// P1 regression where reconcileRGState fired vrrpPostureNeedsResign (capturing
// tenure N) and then called addStableRethLinkLocal later in the same loop
// iteration (bumping tenure to N+1), which made the BACKUP arm delete the
// stable LL mid-burst and caused releaseStableLL to return errStableLLSuperseded.
func TestStableLLPostureResignInReconcileKeepsBurstProtection19177(t *testing.T) {
	d, log, inst := setupSeededRethRG1_19177(t)

	postureInner := newFakeVIPRelease()
	t.Cleanup(func() { postureInner.release(nil) })
	d.resignRethRGFn = func(rg int) vipReleaseBarrier {
		log.add(fmt.Sprintf("resign-posture:%d", rg))
		return postureInner
	}
	confirmAbsentCh := make(chan struct{}, 1)
	d.stableLLConfirmAbsentFn = func(int) error {
		select {
		case confirmAbsentCh <- struct{}{}:
		default:
		}
		return nil
	}

	// RG1 is cluster secondary while VRRP is still MASTER past the posture
	// grace period so reconcileRGState triggers vrrpPostureNeedsResign.
	d.cluster.SetGroupStateForTesting(1, cluster.StateSecondary)
	s := d.getOrCreateRGState(1)
	s.SetCluster(false)
	s.SetVRRP(inst.Interface, true)
	s.MarkApplied(true)
	s.mu.Lock()
	s.startedAt = time.Now().Add(-time.Minute)
	s.vrrpMismatchSince = time.Now().Add(-10 * time.Second)
	s.mu.Unlock()

	d.addStableRethLinkLocal(1)
	genBefore := stableLLGen19177(d, 1)
	addsBefore := countEvents18716(log.snapshot(), "ll-added:1")

	d.reconcileRGState()

	if !slices.Contains(log.snapshot(), "resign-posture:1") {
		t.Fatalf("setup: events %v: reconcileRGState did not fire vrrpPostureNeedsResign", log.snapshot())
	}
	if got := stableLLGen19177(d, 1); got != genBefore {
		t.Fatalf("stableLL.gen[1] = %d after posture resign reconcile, want %d (must not bump tenure)", got, genBefore)
	}
	if got := countEvents18716(log.snapshot(), "ll-added:1"); got != addsBefore {
		t.Fatalf("events %v: reconcileRGState re-added stable LL after firing posture resign", log.snapshot())
	}

	// While the posture resign's burst barrier is still open, the VRRP BACKUP
	// event arrives: the BACKUP arm must defer removal.
	d.handleVRRPEvent(context.Background(),
		vrrp.VRRPEvent{Interface: inst.Interface, GroupID: inst.GroupID, State: vrrp.StateBackup}, rgTransition{})
	if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 0 {
		t.Fatalf("events %v: BACKUP arm removed stable LL mid-burst while posture resign was pending", log.snapshot())
	}

	// Once the posture resign's barrier settles, releaseStableLL removes the
	// stable LL cleanly (never returning errStableLLSuperseded) and confirms it
	// absent.
	postureInner.release(nil)
	select {
	case <-confirmAbsentCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("events %v: posture resign never completed stable LL removal/confirm (likely bumped tenure -> errStableLLSuperseded)", log.snapshot())
	}
	if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
		t.Fatalf("events %v: stable LL removed %d times, want 1", log.snapshot(), n)
	}
	assertNoPendingStableLL19177(t, d, 1)
}

// TestStableLLSteadyStateRepairDoesNotSupersedePendingResign19177 verifies
// that steady-state reconcile ticks (!tr.Changed && tr.Active with !clusterPri
// and VRRP still MASTER) and link-cycle recovery (ensureStableRethLinkLocal)
// neither bump tenure nor re-add while a forced resign is pending, preserving
// BACKUP-arm deferral and a clean nil resign verdict.
func TestStableLLSteadyStateRepairDoesNotSupersedePendingResign19177(t *testing.T) {
	d, log, inst := setupSeededRethRG1_19177(t)

	resignInner := newFakeVIPRelease()
	t.Cleanup(func() { resignInner.release(nil) })

	// Cluster demotion moved RG1 to secondary while VRRP is still MASTER and a
	// forced resign is in flight.
	d.cluster.SetGroupStateForTesting(1, cluster.StateSecondary)
	s := d.getOrCreateRGState(1)
	s.SetCluster(false)
	s.SetVRRP(inst.Interface, true)
	s.MarkApplied(true)
	d.addStableRethLinkLocal(1)

	_, withLL := d.resignRethRGReleasingLL(1, func(rg int) vipReleaseBarrier {
		log.add(fmt.Sprintf("resign-cluster:%d", rg))
		return resignInner
	})

	genBefore := stableLLGen19177(d, 1)
	addsBefore := countEvents18716(log.snapshot(), "ll-added:1")

	// Steady-state reconcile tick (!tr.Changed && tr.Active) and link-cycle
	// recovery both run while the forced resign is pending.
	d.reconcileRGState()
	d.ensureStableRethLinkLocal(1)

	if got := stableLLGen19177(d, 1); got != genBefore {
		t.Fatalf("stableLL.gen[1] = %d after steady-state repair, want %d (must not bump tenure)", got, genBefore)
	}
	if got := countEvents18716(log.snapshot(), "ll-added:1"); got != addsBefore {
		t.Fatalf("events %v: steady-state repair re-added stable LL while forced resign was pending", log.snapshot())
	}

	// BACKUP arm arriving during the burst must still defer.
	d.handleVRRPEvent(context.Background(),
		vrrp.VRRPEvent{Interface: inst.Interface, GroupID: inst.GroupID, State: vrrp.StateBackup}, rgTransition{})
	if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 0 {
		t.Fatalf("events %v: BACKUP arm removed stable LL mid-burst after steady-state repair", log.snapshot())
	}

	// Resign barrier settles cleanly with nil verdict and removes the LL once.
	resignInner.release(nil)
	waitBarrier19177(t, "cluster-resign", withLL)
	if err := withLL.Err(); err != nil {
		t.Fatalf("resign verdict = %v, want nil (steady-state repair must not supersede resign)", err)
	}
	if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
		t.Fatalf("events %v: stable LL removed %d times, want 1", log.snapshot(), n)
	}
	assertNoPendingStableLL19177(t, d, 1)

	// Control: with no resign pending, ensureStableRethLinkLocal repairs the
	// address without bumping tenure.
	d.ensureStableRethLinkLocal(1)
	if got := countEvents18716(log.snapshot(), "ll-added:1"); got != addsBefore+1 {
		t.Fatalf("control: events %v: ensureStableRethLinkLocal did not repair missing stable LL when idle", log.snapshot())
	}
	if got := stableLLGen19177(d, 1); got != genBefore {
		t.Fatalf("control: stableLL.gen[1] = %d after idle ensureStableRethLinkLocal, want %d", got, genBefore)
	}
}

// TestStableLLInitialZeroTenureHandoffAcrossRepromotion19177 verifies the
// gen == 0 initial tenure edge (before any addStableRethLinkLocal has bumped
// gen): R1 captures gen 0 and parks -> MASTER add bumps gen to 1 -> R2
// captures gen 1 and releases before R1 -> R2 removes cleanly without handing
// off to obsolete gen-0 R1, and R1 returns errStableLLSuperseded.
func TestStableLLInitialZeroTenureHandoffAcrossRepromotion19177(t *testing.T) {
	d, log := legacyDemotion18716(t, false, 0)
	d.rethVIPReleaseTimeout = 5 * time.Second
	d.addStableRethLLFn = func(rg int) { log.add(fmt.Sprintf("ll-added:%d", rg)) }

	r1Inner := newFakeVIPRelease()
	r2Inner := newFakeVIPRelease()
	t.Cleanup(func() {
		r1Inner.release(nil)
		r2Inner.release(nil)
	})

	r1Parked := make(chan struct{})
	r1Release := make(chan struct{})
	var unparkR1Once sync.Once
	unparkR1 := func() { unparkR1Once.Do(func() { close(r1Release) }) }
	t.Cleanup(unparkR1)
	var holdFirst atomic.Bool
	holdFirst.Store(true)
	d.stableLLReleaseHoldFn = func(int) {
		if holdFirst.CompareAndSwap(true, false) {
			close(r1Parked)
			<-r1Release
		}
	}

	// Gen 0: no addStableRethLinkLocal has run yet.
	primeRG1PrimaryVRRPMaster18716(t, d)
	if got := stableLLGen19177(d, 1); got != 0 {
		t.Fatalf("setup: stableLL.gen[1] = %d, want 0", got)
	}

	_, r1WithLL := d.resignRethRGReleasingLL(1, func(int) vipReleaseBarrier { return r1Inner })
	d.cluster.SetGroupStateForTesting(1, cluster.StateSecondary)
	d.getOrCreateRGState(1).SetCluster(false)
	vrrpBackupRG1_18716(d, log)
	r1Inner.release(nil)
	select {
	case <-r1Parked:
	case <-time.After(2 * time.Second):
		t.Fatal("setup: R1 release never parked")
	}

	// First activation add bumps gen from 0 to 1.
	d.handleVRRPEvent(context.Background(),
		vrrp.VRRPEvent{Interface: "reth1", GroupID: rethVRIDBase + 1, State: vrrp.StateMaster}, rgTransition{})
	if got := stableLLGen19177(d, 1); got != 1 {
		t.Fatalf("setup: stableLL.gen[1] = %d after MASTER add, want 1", got)
	}

	// R2 resigns gen 1 and releases before obsolete gen-0 R1.
	_, r2WithLL := d.resignRethRGReleasingLL(1, func(int) vipReleaseBarrier { return r2Inner })
	vrrpBackupRG1_18716(d, log)
	if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 0 {
		t.Fatalf("events %v: BACKUP arm removed stable LL while R2 burst was open", log.snapshot())
	}

	r2Inner.release(nil)
	waitBarrier19177(t, "R2", r2WithLL)
	if err := r2WithLL.Err(); err != nil {
		t.Fatalf("R2 verdict = %v, want nil (must not hand off to obsolete gen-0 R1)", err)
	}
	if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
		t.Fatalf("events %v: R2 removed stable LL %d times, want 1", log.snapshot(), n)
	}

	unparkR1()
	waitBarrier19177(t, "R1", r1WithLL)
	if !errors.Is(r1WithLL.Err(), errStableLLSuperseded) {
		t.Fatalf("R1 verdict = %v, want errStableLLSuperseded", r1WithLL.Err())
	}
	if n := countEvents18716(log.snapshot(), "ll-removed:1"); n != 1 {
		t.Fatalf("events %v: stable LL removed %d times after R1 finished, want 1", log.snapshot(), n)
	}
	assertNoPendingStableLL19177(t, d, 1)
}
