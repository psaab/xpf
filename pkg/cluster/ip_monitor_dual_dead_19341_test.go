package cluster

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19341: when a shared upstream ip-monitoring target is unreachable from BOTH
// nodes, the primary demotes to weight 0 and the peer promotes. On the demoted
// secondary (which holds no VIP and no installed secondary-ip-address, or an
// unroutable unbound target), releasing the dampened DOWN state while the peer
// is still probing, at the dataplane-arm floor, actively losing weight, or also
// at weight 0 restores weight 255 on the secondary, bypassing #16736's
// both-zero tie-break and ping-ponging ownership via "Peer weight 0" (or
// preempt / arm-debt yield) for the entire outage.
//
// These two-manager election-wired tests verify that:
//   - a target dead for both nodes converges in <= 2 primary transitions to
//     one stable owner across 35+ poll+heartbeat cycles (preempt/non-preempt,
//     both priority orders, equal priority tie-break, bound and unbound,
//     global-threshold and independent, short/no hold-down, multi-wave target
//     counts, slow heartbeats, and VIP-bringup skipped primary polls);
//   - a single-node upstream failure while the peer is healthy still fails over
//     cleanly and stays stably on the healthy peer without bounce-back;
//   - peer in kernelUpgradeHold (ownerless both-secondary zero-weight) does not
//     deadlock permanently on recovery;
//   - peer primary at dataplane arm-debt floor (weight 1) does not ping-pong;
//   - multi-target staggered degradation (255 -> 127 -> 0) and partial recovery
//     (0 -> 127 under preempt) stay bounded without premature release;
//   - real wired operator failover (RequestPeerFailover, RequestPeerFailoverBatch,
//     ResetFailover) recovers a held higher-priority secondary immediately when
//     repaired, and fails back without looping if still broken;
//   - UpdateGroups purges removed target ipState on kept RGs;
//   - concurrent poll + UpdateConfig + heartbeat exchange is deadlock/race-free.

type dualNodeHarness19341 struct {
	n0, n1     *Manager
	mon0, mon1 *Monitor
	now        time.Time
	mu         sync.Mutex
	reach0     bool
	reach1     bool
	targetMap0 map[string]bool // optional per-target reachability override for node0
	targetMap1 map[string]bool // optional per-target reachability override for node1
}

func newDualNodeHarness19341(
	t *testing.T,
	rg *config.RedundancyGroup,
	failThreshold, passThreshold int,
	holdDown time.Duration,
	withUninstalledSecondaryNl bool,
	unboundWriteErr error,
) *dualNodeHarness19341 {
	return newDualNodeHarnessMultiRG19341(
		t, []*config.RedundancyGroup{rg}, failThreshold, passThreshold, holdDown,
		withUninstalledSecondaryNl, unboundWriteErr, 0,
	)
}

func newDualNodeHarnessMultiRG19341(
	t *testing.T,
	rgs []*config.RedundancyGroup,
	failThreshold, passThreshold int,
	holdDown time.Duration,
	withUninstalledSecondaryNl bool,
	unboundWriteErr error,
	hbInterval time.Duration,
) *dualNodeHarness19341 {
	t.Helper()

	h := &dualNodeHarness19341{
		now:    time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC),
		reach0: true,
		reach1: true,
	}

	probeReach := func(nodeID int, addr string) bool {
		h.mu.Lock()
		defer h.mu.Unlock()
		if nodeID == 0 {
			if h.targetMap0 != nil {
				if v, ok := h.targetMap0[addr]; ok {
					return v
				}
			}
			return h.reach0
		}
		if h.targetMap1 != nil {
			if v, ok := h.targetMap1[addr]; ok {
				return v
			}
		}
		return h.reach1
	}

	makeNode := func(nodeID int) (*Manager, *Monitor) {
		cfg := &config.ClusterConfig{
			RethCount:        1,
			RedundancyGroups: rgs,
		}
		if hbInterval > 0 {
			cfg.HeartbeatInterval = int(hbInterval / time.Millisecond)
		}
		m := NewManager(nodeID, 1)
		m.UpdateConfig(cfg)
		drainEvents(m, 8)
		t.Cleanup(m.Stop)

		mon := NewMonitor(m, cfg.RedundancyGroups)
		t.Cleanup(mon.Stop)
		if withUninstalledSecondaryNl {
			mon.nlHandle = newSourceAddressNlHandle17759(false)
		} else {
			injectFakeNl(mon)
		}
		mon.FailThreshold = failThreshold
		mon.PassThreshold = passThreshold
		mon.HoldDown = holdDown
		mon.nowFunc = func() time.Time {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.now
		}

		// Attach monitor to manager so ResetFailover / RequestPeerFailover
		// exercise the real Monitor.clearHeldUnmeasurableIPDebts wiring.
		m.mu.Lock()
		m.monitor = mon
		m.mu.Unlock()

		// Map each target address back to its RG ID for IsLocalPrimary lookup.
		addrToRG := make(map[string]int)
		for _, rg := range rgs {
			if rg.IPMonitoring != nil {
				for _, tgt := range rg.IPMonitoring.Targets {
					addrToRG[tgt.Address] = rg.ID
				}
			}
		}
		defaultRGID := rgs[0].ID

		if unboundWriteErr != nil {
			mon.icmpDialer = func(network, src string) (icmpConn, error) {
				if !m.IsLocalPrimary(defaultRGID) {
					return &writeFailICMPConn{err: unboundWriteErr}, nil
				}
				return &mockICMPConn{reachable: probeReach(nodeID, rgs[0].IPMonitoring.Targets[0].Address)}, nil
			}
		} else {
			mon.probeFn = func(_ context.Context, target *config.IPMonitorTarget, _ string, _ string) (bool, bool) {
				rgID := defaultRGID
				if target != nil {
					if id, ok := addrToRG[target.Address]; ok {
						rgID = id
					}
				}
				if !m.IsLocalPrimary(rgID) {
					return false, false
				}
				addr := ""
				if target != nil {
					addr = target.Address
				}
				return probeReach(nodeID, addr), true
			}
		}
		return m, mon
	}

	h.n0, h.mon0 = makeNode(0)
	h.n1, h.mon1 = makeNode(1)
	// Start cleanly from two-node heartbeat election.
	for _, rg := range rgs {
		h.n0.SetGroupStateForTesting(rg.ID, StateSecondary)
		h.n1.SetGroupStateForTesting(rg.ID, StateSecondary)
	}
	h.exchangeHeartbeats()
	return h
}

func (h *dualNodeHarness19341) exchangeHeartbeats() {
	for range 2 {
		h.n0.handlePeerHeartbeat(h.n1.buildHeartbeat())
		h.n1.handlePeerHeartbeat(h.n0.buildHeartbeat())
		drainEvents(h.n0, 8)
		drainEvents(h.n1, 8)
	}
}

func (h *dualNodeHarness19341) step(dt time.Duration) {
	h.mu.Lock()
	h.now = h.now.Add(dt)
	h.mu.Unlock()
	h.mon0.poll()
	h.mon1.poll()
	h.exchangeHeartbeats()
}

func (h *dualNodeHarness19341) owner(rgID int) int {
	p0 := h.n0.IsLocalPrimary(rgID)
	p1 := h.n1.IsLocalPrimary(rgID)
	switch {
	case p0 && p1:
		return -2 // dual primary
	case p0:
		return 0
	case p1:
		return 1
	default:
		return -1 // ownerless
	}
}

func (h *dualNodeHarness19341) setReachable(r0, r1 bool) {
	h.mu.Lock()
	h.reach0 = r0
	h.reach1 = r1
	h.targetMap0 = nil
	h.targetMap1 = nil
	h.mu.Unlock()
}

func (h *dualNodeHarness19341) setTargetReachable(m0, m1 map[string]bool) {
	h.mu.Lock()
	h.targetMap0 = m0
	h.targetMap1 = m1
	h.mu.Unlock()
}

func makeBoundRG19341(preempt bool, prio0, prio1, globalThreshold int, secondaryIP string, numTargets int) *config.RedundancyGroup {
	return makeBoundRGWithID19341(1, preempt, prio0, prio1, globalThreshold, secondaryIP, numTargets, 1)
}

func makeBoundRGWithID19341(rgID int, preempt bool, prio0, prio1, globalThreshold int, secondaryIP string, numTargets int, addrOctetBase int) *config.RedundancyGroup {
	targets := make([]*config.IPMonitorTarget, 0, numTargets)
	for i := range numTargets {
		targets = append(targets, &config.IPMonitorTarget{
			Address:            fmt.Sprintf("10.0.%d.%d", addrOctetBase, i+1),
			Weight:             255,
			Interface:          "reth0.0",
			SecondaryIPAddress: secondaryIP,
		})
	}
	return &config.RedundancyGroup{
		ID:             rgID,
		Preempt:        preempt,
		NodePriorities: map[int]int{0: prio0, 1: prio1},
		IPMonitoring: &config.IPMonitoring{
			GlobalWeight:    255,
			GlobalThreshold: globalThreshold,
			Targets:         targets,
		},
	}
}

// TestIPMonitorDualDeadNoPingPong19341 is the core #19341 regression test:
// two election-wired managers with an ip-monitoring target permanently
// unreachable from both nodes must keep primary transitions bounded (<= 2)
// and converge to one stable owner across 35+ poll+heartbeat cycles.
func TestIPMonitorDualDeadNoPingPong19341(t *testing.T) {
	cases := []struct {
		name               string
		rg                 *config.RedundancyGroup
		failThreshold      int
		holdDown           time.Duration
		uninstalledSec     bool
		unboundWriteErr    error
		hbInterval         time.Duration
		hbEveryNCycles     int // 0 or 1 = every cycle; >1 = delayed heartbeats
		skipPriAfterSwitch int // simulate VIP-bringup lag skipping first N primary polls after promotion
		wantInitOwner      int
		extraSecPolls      int // extra polls on secondary per primary poll (multi-wave skew)
	}{
		{
			name:          "bound_no_secondary_nonpreempt",
			rg:            makeBoundRG19341(false, 200, 100, 255, "", 1),
			failThreshold: DefaultMonitorFailThreshold,
			holdDown:      DefaultMonitorHoldDown,
			wantInitOwner: 0,
		},
		{
			name:          "bound_no_secondary_preempt_node0_higher",
			rg:            makeBoundRG19341(true, 200, 100, 255, "", 1),
			failThreshold: DefaultMonitorFailThreshold,
			holdDown:      DefaultMonitorHoldDown,
			wantInitOwner: 0,
		},
		{
			name:          "bound_no_secondary_preempt_node1_higher",
			rg:            makeBoundRG19341(true, 100, 200, 255, "", 1),
			failThreshold: DefaultMonitorFailThreshold,
			holdDown:      DefaultMonitorHoldDown,
			wantInitOwner: 1,
		},
		{
			name:          "bound_equal_priority_tie_preempt",
			rg:            makeBoundRG19341(true, 100, 100, 255, "", 1),
			failThreshold: DefaultMonitorFailThreshold,
			holdDown:      DefaultMonitorHoldDown,
			wantInitOwner: 0,
		},
		{
			name:           "bound_uninstalled_secondary_preempt",
			rg:             makeBoundRG19341(true, 200, 100, 255, "10.0.0.3", 1),
			failThreshold:  DefaultMonitorFailThreshold,
			holdDown:       DefaultMonitorHoldDown,
			uninstalledSec: true,
			wantInitOwner:  0,
		},
		{
			name:          "bound_independent_mode_nonpreempt",
			rg:            makeBoundRG19341(false, 200, 100, 0, "", 1),
			failThreshold: DefaultMonitorFailThreshold,
			holdDown:      DefaultMonitorHoldDown,
			wantInitOwner: 0,
		},
		{
			name:          "bound_short_holddown_below_fail_window",
			rg:            makeBoundRG19341(true, 200, 100, 255, "", 1),
			failThreshold: 3,
			holdDown:      1 * time.Second,
			wantInitOwner: 0,
		},
		{
			name:          "bound_no_dampening_preempt",
			rg:            makeBoundRG19341(true, 200, 100, 255, "", 1),
			failThreshold: 1,
			holdDown:      1 * time.Nanosecond,
			wantInitOwner: 0,
		},
		{
			name:            "unbound_enetunreach_nonpreempt",
			rg:              &config.RedundancyGroup{ID: 1, Preempt: false, NodePriorities: map[int]int{0: 200, 1: 100}, IPMonitoring: &config.IPMonitoring{GlobalWeight: 255, GlobalThreshold: 255, Targets: []*config.IPMonitorTarget{{Address: "10.0.0.1", Weight: 255}}}},
			failThreshold:   DefaultMonitorFailThreshold,
			holdDown:        DefaultMonitorHoldDown,
			unboundWriteErr: wrapSendtoErr19218("udp4", syscall.ENETUNREACH),
			wantInitOwner:   0,
		},
		{
			name:            "unbound_enetunreach_preempt",
			rg:              unboundIPMonitorRG("10.0.0.1", 255),
			failThreshold:   DefaultMonitorFailThreshold,
			holdDown:        DefaultMonitorHoldDown,
			unboundWriteErr: wrapSendtoErr19218("udp4", syscall.ENETUNREACH),
			wantInitOwner:   0,
		},
		{
			name:          "multi_wave_32_targets_fast_secondary",
			rg:            makeBoundRG19341(true, 200, 100, 255, "", 32),
			failThreshold: DefaultMonitorFailThreshold,
			holdDown:      DefaultMonitorHoldDown,
			wantInitOwner: 0,
			extraSecPolls: 1, // secondary polls twice per primary 2-wave cycle
		},
		{
			name:           "slow_heartbeat_1500ms_delayed_delivery",
			rg:             makeBoundRG19341(true, 200, 100, 255, "", 1),
			failThreshold:  DefaultMonitorFailThreshold,
			holdDown:       DefaultMonitorHoldDown,
			hbInterval:     1500 * time.Millisecond,
			hbEveryNCycles: 2, // heartbeat lands every 2s
			wantInitOwner:  0,
		},
		{
			name:               "slow_heartbeat_2000ms_plus_vip_bringup_lag",
			rg:                 makeBoundRG19341(true, 200, 100, 255, "", 1),
			failThreshold:      DefaultMonitorFailThreshold,
			holdDown:           DefaultMonitorHoldDown,
			hbInterval:         2000 * time.Millisecond,
			hbEveryNCycles:     2, // heartbeat lands every 2s
			skipPriAfterSwitch: 2, // newly promoted primary skips 2 polls during VIP install
			wantInitOwner:      0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newDualNodeHarnessMultiRG19341(
				t, []*config.RedundancyGroup{tc.rg}, tc.failThreshold, DefaultMonitorPassThreshold, tc.holdDown,
				tc.uninstalledSec, tc.unboundWriteErr, tc.hbInterval,
			)

			// Healthy warmup: stable initial owner at weight 255.
			for range 3 {
				h.step(time.Second)
			}
			if got := h.owner(1); got != tc.wantInitOwner {
				t.Fatalf("initial healthy owner = %d, want %d", got, tc.wantInitOwner)
			}
			if w0, w1 := h.n0.GroupStates()[0].Weight, h.n1.GroupStates()[0].Weight; w0 != 255 || w1 != 255 {
				t.Fatalf("initial weights = (%d, %d), want (255, 255)", w0, w1)
			}

			// Outage: target permanently unreachable from BOTH nodes.
			h.setReachable(false, false)

			prevOwner := h.owner(1)
			transitions := 0
			lastTransitionCycle := 0
			skipPrimaryLeft := 0
			const totalCycles = 35
			for cycle := 1; cycle <= totalCycles; cycle++ {
				if tc.extraSecPolls > 0 {
					for range tc.extraSecPolls {
						h.mu.Lock()
						h.now = h.now.Add(time.Second)
						h.mu.Unlock()
						if h.n0.IsLocalPrimary(1) {
							h.mon1.poll()
						} else {
							h.mon0.poll()
						}
						h.exchangeHeartbeats()
					}
				}
				h.mu.Lock()
				h.now = h.now.Add(time.Second)
				h.mu.Unlock()
				if skipPrimaryLeft > 0 {
					skipPrimaryLeft--
					// Only the secondary polls while the newly promoted primary
					// is still bringing up its VIP / route.
					if h.n0.IsLocalPrimary(1) {
						h.mon1.poll()
					} else {
						h.mon0.poll()
					}
				} else {
					h.mon0.poll()
					h.mon1.poll()
				}
				if tc.hbEveryNCycles <= 1 || cycle%tc.hbEveryNCycles == 0 {
					h.exchangeHeartbeats()
				}
				curOwner := h.owner(1)
				if tc.hbEveryNCycles <= 1 && curOwner < 0 {
					t.Fatalf("cycle %d: invalid ownership state=%d (n0=%s w=%d, n1=%s w=%d)",
						cycle, curOwner,
						h.n0.GroupStates()[0].State, h.n0.GroupStates()[0].Weight,
						h.n1.GroupStates()[0].State, h.n1.GroupStates()[0].Weight)
				}
				if curOwner >= 0 && curOwner != prevOwner {
					transitions++
					lastTransitionCycle = cycle
					prevOwner = curOwner
					if tc.skipPriAfterSwitch > 0 {
						skipPrimaryLeft = tc.skipPriAfterSwitch
					}
				}
			}
			// Final heartbeat sync in case totalCycles landed between delayed ticks.
			h.exchangeHeartbeats()

			if transitions > 2 {
				t.Fatalf("dual-dead outage caused %d primary transitions across %d cycles (last at cycle %d), want <= 2 (ping-pong regression #19341)",
					transitions, totalCycles, lastTransitionCycle)
			}
			if got := h.owner(1); got != 0 {
				t.Fatalf("converged owner = %d, want 0 (#16736 lower-node-ID owner)", got)
			}
			maxConvCycle := 12
			if tc.hbEveryNCycles > 1 || tc.skipPriAfterSwitch > 0 {
				maxConvCycle = 20
			}
			if lastTransitionCycle > maxConvCycle {
				t.Fatalf("ownership kept changing late in outage (last transition at cycle %d > %d)", lastTransitionCycle, maxConvCycle)
			}
		})
	}
}

// TestIPMonitorKernelUpgradeHoldOwnerlessRecovery19341 covers Seat 1 MAJOR #1:
// when node0 is in kernelUpgradeHold (advertising StateSecondary, Weight=0) and
// node1 suffers a transient upstream blip and yields via #16736 (both non-
// primary at weight 0), node1 must not deadlock permanently ownerless — once
// the ownerless grace and hold-down elapse, node1 releases its unmeasurable
// debt and reclaims primary.
func TestIPMonitorKernelUpgradeHoldOwnerlessRecovery19341(t *testing.T) {
	rg := makeBoundRG19341(false, 200, 100, 255, "", 1)
	h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)

	// Put node0 in kernel-upgrade hold: node0 stays StateSecondary and
	// advertises Weight=0 on the wire.
	h.n0.SetKernelUpgradeHold(KernelUpgradeHoldCandidate)
	h.exchangeHeartbeats()
	if got := h.owner(1); got != 1 {
		t.Fatalf("owner with node0 kernelUpgradeHold = %d, want 1", got)
	}

	// Transient outage on node1 -> 3 failed polls -> node1 hits weight 0 and
	// yields via #16736 (nodeID 1 > 0). Because node0 is kernel-held, the RG
	// is temporarily ownerless (both secondary at weight 0).
	h.setReachable(false, false)
	for range 3 {
		h.step(time.Second)
	}
	if got := h.owner(1); got != -1 {
		t.Fatalf("owner right after node1 demotion while node0 kernel-held = %d, want -1 (ownerless)", got)
	}

	// Upstream recovers: after hold-down + bounded ownerless grace, node1 must
	// release its unmeasurable DOWN debt and reclaim Primary cleanly.
	h.setReachable(true, true)
	for range 10 {
		h.step(time.Second)
	}
	if got := h.owner(1); got != 1 {
		t.Fatalf("owner after recovery with node0 kernel-held = %d, want 1 (must not deadlock ownerless)", got)
	}
	if w := h.n1.GroupStates()[0].Weight; w != 255 {
		t.Fatalf("node1 weight after recovery = %d, want 255", w)
	}
}

// TestIPMonitorPeerAtArmDebtFloorNoPingPong19341 covers Seat 2 MAJOR #1:
// when the peer primary is at the dataplane-arm floor (Weight=1), releasing
// local IP debt to Weight=255 would trigger #12164 arm-debt yield and
// ping-pong ownership. The unmeasurable secondary must hold its DOWN state
// while the peer primary stays at or below the arm floor.
func TestIPMonitorPeerAtArmDebtFloorNoPingPong19341(t *testing.T) {
	for _, preempt := range []bool{false, true} {
		t.Run(fmt.Sprintf("preempt_%v", preempt), func(t *testing.T) {
			rg := makeBoundRG19341(preempt, 200, 100, 255, "", 1)
			h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)
			// Establish readiness and echo lease so #12164 arm-debt yield would
			// actively fire if node0 jumped back to weight 255.
			h.n0.SetRGReady(1, true, nil)
			h.n1.SetRGReady(1, true, nil)
			h.n1.SetMonitorWeight(1, DataplaneArmMonitorIface, true, DataplaneArmMonitorCost)
			for range 3 {
				h.step(time.Second)
			}
			if got := h.owner(1); got != 0 {
				t.Fatalf("initial owner = %d, want 0", got)
			}

			// Break node0's upstream while node1's upstream is reachable but
			// node1 is still at the dataplane-arm floor (weight 1).
			h.setReachable(false, true)
			prevOwner := h.owner(1)
			transitions := 0
			for range 30 {
				h.step(time.Second)
				if cur := h.owner(1); cur != prevOwner {
					transitions++
					prevOwner = cur
				}
			}
			if transitions != 1 {
				t.Fatalf("arm-floor peer transitions = %d, want 1 (must not ping-pong via #12164 arm-debt yield)", transitions)
			}
			if got := h.owner(1); got != 1 {
				t.Fatalf("owner = %d, want 1", got)
			}
		})
	}
}

// TestIPMonitorPartialWeightDegradationAndRecovery19341 covers Seat 2 MAJOR #2:
//   - staggered multi-target degradation (128+128 -> 255 -> 127 -> 0) resets
//     peerHealthyPolls on weight drop so the secondary does not release before
//     the primary finishes failing its second target;
//   - partial recovery (0 -> 127) under Preempt=true does not prematurely
//     release sawPeerZeroWeight and bounce primary onto an impaired path,
//     whereas full recovery (127 -> 255) releases cleanly.
func TestIPMonitorPartialWeightDegradationAndRecovery19341(t *testing.T) {
	rg := &config.RedundancyGroup{
		ID:             1,
		Preempt:        true,
		NodePriorities: map[int]int{0: 100, 1: 200},
		IPMonitoring: &config.IPMonitoring{
			GlobalWeight:    255,
			GlobalThreshold: 0, // independent per-target weights
			Targets: []*config.IPMonitorTarget{
				{Address: "10.0.0.1", Weight: 128, Interface: "reth0.0"},
				{Address: "10.0.0.2", Weight: 128, Interface: "reth0.0"},
			},
		},
	}
	h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)
	for range 3 {
		h.step(time.Second)
	}
	if got := h.owner(1); got != 1 {
		t.Fatalf("initial owner = %d, want 1", got)
	}

	// Both targets die on node1 -> node1 demotes -> node0 promotes.
	// On node0, stagger the failures: target1 fails immediately, target2 fails
	// 4 cycles later (so node0 degrades 255 -> 127 -> 0 over ~7 cycles).
	h.setTargetReachable(
		map[string]bool{"10.0.0.1": false, "10.0.0.2": true},
		map[string]bool{"10.0.0.1": false, "10.0.0.2": false},
	)
	prevOwner := h.owner(1)
	transitions := 0
	for cycle := 1; cycle <= 30; cycle++ {
		if cycle == 7 {
			// Target 2 also dies on node0 after target 1 already dropped node0 to 127.
			h.setTargetReachable(
				map[string]bool{"10.0.0.1": false, "10.0.0.2": false},
				map[string]bool{"10.0.0.1": false, "10.0.0.2": false},
			)
		}
		h.step(time.Second)
		if cur := h.owner(1); cur != prevOwner {
			transitions++
			prevOwner = cur
		}
	}
	if transitions != 1 {
		t.Fatalf("staggered degradation transitions = %d, want 1 (node1 -> node0)", transitions)
	}
	if got := h.owner(1); got != 0 {
		t.Fatalf("converged owner = %d, want 0", got)
	}
	if w0, w1 := h.n0.GroupStates()[0].Weight, h.n1.GroupStates()[0].Weight; w0 != 0 || w1 != 0 {
		t.Fatalf("converged weights = (%d, %d), want (0, 0)", w0, w1)
	}

	// Partial recovery: ONLY target1 recovers (node0 rises 0 -> 127, target2
	// still dead). Under Preempt=true, node1 (prio 200) must NOT release and
	// bounce onto a still-impaired path.
	h.setTargetReachable(
		map[string]bool{"10.0.0.1": true, "10.0.0.2": false},
		map[string]bool{"10.0.0.1": true, "10.0.0.2": false},
	)
	for range 15 {
		h.step(time.Second)
	}
	if got := h.owner(1); got != 0 {
		t.Fatalf("owner during partial recovery (0 -> 127) = %d, want 0 (must not preempt on partial recovery)", got)
	}
	if w0 := h.n0.GroupStates()[0].Weight; w0 != 127 {
		t.Fatalf("node0 partial-recovery weight = %d, want 127", w0)
	}

	// Full recovery: target2 also recovers -> node0 reaches 255 -> node1
	// releases stale debt and cleanly reclaims primary under Preempt=true.
	h.setReachable(true, true)
	for range 15 {
		h.step(time.Second)
	}
	if got := h.owner(1); got != 1 {
		t.Fatalf("owner after full recovery = %d, want 1 (higher-priority node1 reclaims)", got)
	}
	if w0, w1 := h.n0.GroupStates()[0].Weight, h.n1.GroupStates()[0].Weight; w0 != 255 || w1 != 255 {
		t.Fatalf("post-full-recovery weights = (%d, %d), want (255, 255)", w0, w1)
	}
}

// TestIPMonitorSingleNodeFailurePeerHealthy19341 verifies that when only one
// node's upstream path fails while the peer's path is healthy, ownership fails
// over cleanly in 1 transition and stays stably on the healthy peer (including
// under Preempt=true when the broken node has higher priority), and that the
// demoted node still recovers/promotes cleanly if the healthy peer later loses
// its own monitor.
func TestIPMonitorSingleNodeFailurePeerHealthy19341(t *testing.T) {
	for _, tc := range []struct {
		name        string
		preempt     bool
		prio0       int
		prio1       int
		brokenNode  int
		healthyNode int
	}{
		{"nonpreempt_node0_broken", false, 200, 100, 0, 1},
		{"preempt_higher_prio_node0_broken", true, 200, 100, 0, 1},
		{"preempt_higher_prio_node1_broken", true, 100, 200, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rg := makeBoundRG19341(tc.preempt, tc.prio0, tc.prio1, 255, "", 1)
			h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)

			for range 3 {
				h.step(time.Second)
			}
			if got := h.owner(1); got != tc.brokenNode {
				t.Fatalf("initial owner = %d, want %d", got, tc.brokenNode)
			}

			// Break ONLY brokenNode's path; healthyNode can reach the target.
			if tc.brokenNode == 0 {
				h.setReachable(false, true)
			} else {
				h.setReachable(true, false)
			}

			prevOwner := h.owner(1)
			transitions := 0
			for cycle := 1; cycle <= 30; cycle++ {
				h.step(time.Second)
				curOwner := h.owner(1)
				if curOwner != prevOwner {
					transitions++
					prevOwner = curOwner
				}
			}

			if transitions != 1 {
				t.Fatalf("single-node failure transitions = %d, want exactly 1 (must fail over cleanly without bouncing back)", transitions)
			}
			if got := h.owner(1); got != tc.healthyNode {
				t.Fatalf("owner after single-node failure = %d, want healthy node %d", got, tc.healthyNode)
			}
			healthyMgr := h.n1
			if tc.healthyNode == 0 {
				healthyMgr = h.n0
			}
			if w := healthyMgr.GroupStates()[0].Weight; w != 255 {
				t.Fatalf("healthy primary weight = %d, want 255", w)
			}

			// Subsequent failure of the healthy peer (e.g., interface monitor down)
			// while the previously broken node's path has been repaired must allow
			// the previously demoted node to take over cleanly (even when brokenNode
			// is higher node ID 1 under Preempt=true).
			h.setReachable(true, true)
			healthyMgr.SetMonitorWeight(1, "ge-0/0/1", true, 255)
			h.exchangeHeartbeats()
			for range 3 {
				h.step(time.Second)
			}
			if got := h.owner(1); got != tc.brokenNode {
				t.Fatalf("owner after healthy peer interface failure = %d, want %d", got, tc.brokenNode)
			}
			brokenMgr := h.n0
			if tc.brokenNode == 1 {
				brokenMgr = h.n1
			}
			if w := brokenMgr.GroupStates()[0].Weight; w != 255 {
				t.Fatalf("recovered node weight = %d, want 255", w)
			}
		})
	}
}

// TestIPMonitorOperatorFailoverAndResetFromHeldSecondary19341 covers Seat 1
// MAJOR #2 & Seat 2 MAJOR #3: real wired RequestPeerFailover,
// RequestPeerFailoverBatch, and ResetFailover on a held higher-priority
// secondary under Preempt=true synchronously release held unmeasurable IP debt
// so operator failback succeeds immediately when the path is repaired (and
// fails back once without ping-ponging if the path is still broken).
func TestIPMonitorOperatorFailoverAndResetFromHeldSecondary19341(t *testing.T) {
	wirePeerFailover := func(req, owner *Manager) {
		var seq atomic.Uint64
		req.SetPeerFailoverFunc(func(rgID int) (uint64, error) {
			id := seq.Add(1)
			if _, err := owner.ManualFailover(rgID); err != nil {
				return id, err
			}
			owner.ArmRemoteTransferOutLease([]int{rgID}, id)
			return id, nil
		})
		req.SetPeerFailoverCommitFunc(func(rgID int, _ uint64) error {
			return owner.FinalizePeerTransferOut(rgID)
		})
		req.SetPeerFailoverAbortFunc(func(rgID int, reqID uint64) error {
			return owner.AbortRemoteTransferOut(rgID, reqID)
		})
		req.SetPeerFailoverBatchFunc(func(rgIDs []int) (uint64, error) {
			id := seq.Add(1)
			if _, err := owner.ManualFailoverBatch(rgIDs); err != nil {
				return id, err
			}
			owner.ArmRemoteTransferOutLease(rgIDs, id)
			return id, nil
		})
		req.SetPeerFailoverCommitBatchFunc(func(rgIDs []int, _ uint64) error {
			for _, rgID := range rgIDs {
				if err := owner.FinalizePeerTransferOut(rgID); err != nil {
					return err
				}
			}
			return nil
		})
		req.SetPeerFailoverAbortBatchFunc(func(rgIDs []int, reqID uint64) error {
			for _, rgID := range rgIDs {
				_ = owner.AbortRemoteTransferOut(rgID, reqID)
			}
			return nil
		})
	}

	t.Run("RequestPeerFailover_repaired_path_succeeds", func(t *testing.T) {
		rg := makeBoundRG19341(true, 200, 100, 255, "", 1)
		h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)
		h.n0.SetRGReady(1, true, nil)
		h.n1.SetRGReady(1, true, nil)
		wirePeerFailover(h.n0, h.n1)

		for range 3 {
			h.step(time.Second)
		}
		// Local-only failure on node0 -> node1 healthy primary, node0 held secondary at weight 0.
		h.setReachable(false, true)
		for range 12 {
			h.step(time.Second)
		}
		if got := h.owner(1); got != 1 {
			t.Fatalf("owner before operator failover = %d, want 1", got)
		}
		if w := h.n0.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("held node0 weight = %d, want 0", w)
		}

		// Operator repairs node0's path and runs explicit RequestPeerFailover(1).
		h.setReachable(true, true)
		if err := h.n0.RequestPeerFailover(1); err != nil {
			t.Fatalf("RequestPeerFailover(1) failed on held secondary: %v", err)
		}
		h.exchangeHeartbeats()
		for range 5 {
			h.step(time.Second)
		}
		if got := h.owner(1); got != 0 {
			t.Fatalf("owner after RequestPeerFailover = %d, want 0", got)
		}
		if w := h.n0.GroupStates()[0].Weight; w != 255 {
			t.Fatalf("node0 weight after RequestPeerFailover = %d, want 255", w)
		}
	})

	t.Run("RequestPeerFailover_still_broken_fails_once_no_pingpong", func(t *testing.T) {
		rg := makeBoundRG19341(true, 200, 100, 255, "", 1)
		h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)
		h.n0.SetRGReady(1, true, nil)
		h.n1.SetRGReady(1, true, nil)
		wirePeerFailover(h.n0, h.n1)

		for range 3 {
			h.step(time.Second)
		}
		h.setReachable(false, true)
		for range 12 {
			h.step(time.Second)
		}

		// Operator tries RequestPeerFailover while node0's path is STILL broken:
		// transfer commits, node0 probes 3 times, demotes back to node1, and
		// stays stably on node1 without ping-ponging.
		if err := h.n0.RequestPeerFailover(1); err != nil {
			t.Fatalf("RequestPeerFailover(1) failed: %v", err)
		}
		h.exchangeHeartbeats()
		if got := h.owner(1); got != 0 {
			t.Fatalf("owner immediately after RequestPeerFailover = %d, want 0", got)
		}
		prevOwner := 0
		transitions := 0
		for range 25 {
			h.step(time.Second)
			if cur := h.owner(1); cur != prevOwner {
				transitions++
				prevOwner = cur
			}
		}
		if transitions != 1 {
			t.Fatalf("transitions after failed-path operator failover = %d, want 1 (single demotion back to node1)", transitions)
		}
		if got := h.owner(1); got != 1 {
			t.Fatalf("final owner = %d, want 1", got)
		}
	})

	t.Run("RequestPeerFailoverBatch_succeeds", func(t *testing.T) {
		rg1 := makeBoundRGWithID19341(1, true, 200, 100, 255, "", 1, 0)
		rg2 := makeBoundRGWithID19341(2, true, 200, 100, 255, "", 1, 1)
		h := newDualNodeHarnessMultiRG19341(t, []*config.RedundancyGroup{rg1, rg2}, 3, 3, 5*time.Second, false, nil, 0)
		h.n0.SetRGReady(1, true, nil)
		h.n0.SetRGReady(2, true, nil)
		h.n1.SetRGReady(1, true, nil)
		h.n1.SetRGReady(2, true, nil)
		wirePeerFailover(h.n0, h.n1)

		for range 3 {
			h.step(time.Second)
		}
		h.setReachable(false, true)
		for range 12 {
			h.step(time.Second)
		}
		if h.owner(1) != 1 || h.owner(2) != 1 {
			t.Fatalf("owners before batch failover = (%d, %d), want (1, 1)", h.owner(1), h.owner(2))
		}

		h.setReachable(true, true)
		if err := h.n0.RequestPeerFailoverBatch([]int{1, 2}); err != nil {
			t.Fatalf("RequestPeerFailoverBatch([1,2]) failed: %v", err)
		}
		h.exchangeHeartbeats()
		for range 5 {
			h.step(time.Second)
		}
		if h.owner(1) != 0 || h.owner(2) != 0 {
			t.Fatalf("owners after batch failover = (%d, %d), want (0, 0)", h.owner(1), h.owner(2))
		}
	})

	t.Run("ResetFailover_reclaims_repaired_preempt_secondary", func(t *testing.T) {
		rg := makeBoundRG19341(true, 200, 100, 255, "", 1)
		h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)

		for range 3 {
			h.step(time.Second)
		}
		h.setReachable(false, true)
		for range 12 {
			h.step(time.Second)
		}
		if got := h.owner(1); got != 1 {
			t.Fatalf("owner before ResetFailover = %d, want 1", got)
		}

		// Operator repairs node0's path and runs ResetFailover(1).
		h.setReachable(true, true)
		if err := h.n0.ResetFailover(1); err != nil {
			t.Fatalf("ResetFailover(1) failed: %v", err)
		}
		h.exchangeHeartbeats()
		for range 5 {
			h.step(time.Second)
		}
		if got := h.owner(1); got != 0 {
			t.Fatalf("owner after ResetFailover = %d, want 0", got)
		}
		if w := h.n0.GroupStates()[0].Weight; w != 255 {
			t.Fatalf("node0 weight after ResetFailover = %d, want 255", w)
		}
	})
}

// TestIPMonitorSingleNodeFailurePeerStillBrokenTerminates19341 checks that if
// a higher-priority node1 failed locally, node0 stayed stably healthy, and then
// node0's upstream ALSO dies while node1's path is STILL dead, node1 tries once
// and converges back to node0 without entering a ping-pong loop.
func TestIPMonitorSingleNodeFailurePeerStillBrokenTerminates19341(t *testing.T) {
	rg := makeBoundRG19341(true, 100, 200, 255, "", 1)
	h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)

	for range 3 {
		h.step(time.Second)
	}
	// Break node1 locally; node0 stays healthy past peerHealthyReleasePolls.
	h.setReachable(true, false)
	for range 14 {
		h.step(time.Second)
	}
	if got := h.owner(1); got != 0 {
		t.Fatalf("owner during node1-only outage = %d, want 0", got)
	}

	// Now node0's upstream ALSO dies (both dead).
	h.setReachable(false, false)
	prevOwner := h.owner(1)
	transitions := 0
	for range 30 {
		h.step(time.Second)
		if cur := h.owner(1); cur != prevOwner {
			transitions++
			prevOwner = cur
		}
	}
	if transitions > 2 {
		t.Fatalf("transitions after both paths dead = %d, want <= 2", transitions)
	}
	if got := h.owner(1); got != 0 {
		t.Fatalf("final owner = %d, want 0", got)
	}
}

// TestIPMonitorDualDeadTargetRecoveryAndPeerLoss19341 verifies that after
// converging during a dual-dead outage:
//   - target recovery restores BOTH nodes to weight 255 (and returns primary
//     to the higher-priority node under Preempt=true);
//   - peer loss promotes the surviving secondary cleanly (#16734/#19218);
//   - UpdateGroups purges ipState for targets removed from a kept RG.
func TestIPMonitorDualDeadTargetRecoveryAndPeerLoss19341(t *testing.T) {
	t.Run("target_recovery_nonpreempt", func(t *testing.T) {
		rg := makeBoundRG19341(false, 200, 100, 255, "", 1)
		h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)

		for range 3 {
			h.step(time.Second)
		}
		h.setReachable(false, false)
		for range 15 {
			h.step(time.Second)
		}
		if got := h.owner(1); got != 0 {
			t.Fatalf("outage owner = %d, want 0", got)
		}
		if w0, w1 := h.n0.GroupStates()[0].Weight, h.n1.GroupStates()[0].Weight; w0 != 0 || w1 != 0 {
			t.Fatalf("outage weights = (%d, %d), want (0, 0)", w0, w1)
		}

		// Target recovers for both nodes.
		h.setReachable(true, true)
		for range 15 {
			h.step(time.Second)
		}
		if got := h.owner(1); got != 0 {
			t.Fatalf("post-recovery non-preempt owner = %d, want 0", got)
		}
		if w0, w1 := h.n0.GroupStates()[0].Weight, h.n1.GroupStates()[0].Weight; w0 != 255 || w1 != 255 {
			t.Fatalf("post-recovery weights = (%d, %d), want (255, 255)", w0, w1)
		}
		if len(h.n0.GroupStates()[0].MonitorFails) != 0 || len(h.n1.GroupStates()[0].MonitorFails) != 0 {
			t.Fatalf("post-recovery MonitorFails = (%v, %v), want empty",
				h.n0.GroupStates()[0].MonitorFails, h.n1.GroupStates()[0].MonitorFails)
		}
	})

	t.Run("target_recovery_preempt_node1_higher_reclaims", func(t *testing.T) {
		rg := makeBoundRG19341(true, 100, 200, 255, "", 1)
		h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)

		for range 3 {
			h.step(time.Second)
		}
		h.setReachable(false, false)
		for range 15 {
			h.step(time.Second)
		}
		if got := h.owner(1); got != 0 {
			t.Fatalf("outage owner = %d, want 0 (#16736 lower node ID)", got)
		}

		// Target recovers: node0 measures UP -> weight 255 -> node1 sees peer
		// recover from weight 0 -> releases stale DOWN debt -> preempts back.
		h.setReachable(true, true)
		for range 15 {
			h.step(time.Second)
		}
		if got := h.owner(1); got != 1 {
			t.Fatalf("post-recovery preempt owner = %d, want 1 (higher priority)", got)
		}
		if w0, w1 := h.n0.GroupStates()[0].Weight, h.n1.GroupStates()[0].Weight; w0 != 255 || w1 != 255 {
			t.Fatalf("post-recovery weights = (%d, %d), want (255, 255)", w0, w1)
		}
	})

	t.Run("peer_loss_during_dual_dead_promotes_survivor", func(t *testing.T) {
		rg := makeBoundRG19341(false, 200, 100, 255, "", 1)
		h := newDualNodeHarness19341(t, rg, 3, 3, 5*time.Second, false, nil)

		for range 3 {
			h.step(time.Second)
		}
		h.setReachable(false, false)
		for range 15 {
			h.step(time.Second)
		}
		if got := h.owner(1); got != 0 {
			t.Fatalf("outage owner = %d, want 0", got)
		}

		// Node0 dies: node1 loses peer heartbeat and becomes sole survivor.
		h.n1.mu.Lock()
		h.n1.peerAlive = false
		h.n1.peerEverSeen = true
		h.n1.electSingleNode()
		h.n1.mu.Unlock()

		// Next poll on node1 sees !peerAlive (hold-down already elapsed),
		// releases stale DOWN debt, and promotes node1 cleanly.
		h.mu.Lock()
		h.now = h.now.Add(time.Second)
		h.mu.Unlock()
		h.mon1.poll()

		if w := h.n1.GroupStates()[0].Weight; w != 255 {
			t.Fatalf("survivor weight after peer loss = %d, want 255", w)
		}
		if !h.n1.IsLocalPrimary(1) {
			t.Fatalf("survivor did not promote after peer loss: state=%s weight=%d",
				h.n1.GroupStates()[0].State, h.n1.GroupStates()[0].Weight)
		}
	})

	t.Run("update_groups_purges_removed_target_ipState_on_kept_RG", func(t *testing.T) {
		rgTwo := makeBoundRG19341(false, 200, 100, 255, "", 2)
		h := newDualNodeHarness19341(t, rgTwo, 3, 3, 5*time.Second, false, nil)
		h.setReachable(false, false)
		for range 6 {
			h.step(time.Second)
		}
		// Remove second target on kept RG 1 via UpdateGroups.
		rgOne := makeBoundRG19341(false, 200, 100, 255, "", 1)
		h.mon0.UpdateGroups([]*config.RedundancyGroup{rgOne})
		h.mon0.mu.Lock()
		_, stalePresent := h.mon0.ipState[ipMonitorKey{rgID: 1, address: "10.0.1.2"}]
		h.mon0.mu.Unlock()
		if stalePresent {
			t.Fatalf("UpdateGroups left stale ipState entry for removed target on kept RG")
		}
	})
}

// TestIPMonitorReleaseLockDiscipline19341 stresses concurrent Monitor.poll()
// (exercising releaseIPTargetState + ipMonitorPeerSnapshot), Manager.UpdateConfig
// (holding m.mu across Monitor.UpdateGroups, alternating [rg1, rg2] and [rg1]),
// and handlePeerHeartbeat under -race to verify zero deadlocks and zero races.
func TestIPMonitorReleaseLockDiscipline19341(t *testing.T) {
	rg1 := makeBoundRGWithID19341(1, true, 200, 100, 255, "", 1, 0)
	rg2 := makeBoundRGWithID19341(2, true, 200, 100, 255, "", 1, 1)
	cfgOne := &config.ClusterConfig{
		RethCount:        1,
		RedundancyGroups: []*config.RedundancyGroup{rg1},
	}
	cfgTwo := &config.ClusterConfig{
		RethCount:        1,
		RedundancyGroups: []*config.RedundancyGroup{rg1, rg2},
	}
	m := NewManager(0, 1)
	t.Cleanup(m.Stop)
	m.UpdateConfig(cfgTwo)
	drainEvents(m, 8)
	mon := NewMonitor(m, cfgTwo.RedundancyGroups)
	t.Cleanup(mon.Stop)
	injectFakeNl(mon)
	setNoDampening(mon)
	mon.probeFn = func(_ context.Context, _ *config.IPMonitorTarget, _ string, _ string) (bool, bool) {
		if !m.IsLocalPrimary(1) {
			return false, false
		}
		return false, true
	}
	m.mu.Lock()
	m.monitor = mon
	m.mu.Unlock()

	// Put node0 into dampened DOWN state, then demote to secondary.
	m.SetGroupStateForTesting(1, StatePrimary)
	mon.poll()
	m.SetGroupStateForTesting(1, StateSecondary)

	var updates, heartbeats atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		useTwo := true
		for {
			select {
			case <-stop:
				return
			default:
				if useTwo {
					m.UpdateConfig(cfgTwo)
				} else {
					m.UpdateConfig(cfgOne)
				}
				useTwo = !useTwo
				drainEvents(m, 8)
				updates.Add(1)
			}
		}
	}()
	go func() {
		defer wg.Done()
		weight := uint8(255)
		for {
			select {
			case <-stop:
				return
			default:
				weight = 255 - weight
				m.handlePeerHeartbeat(&HeartbeatPacket{
					NodeID:    1,
					ClusterID: 1,
					Groups: []HeartbeatGroup{
						{GroupID: 1, Priority: 100, Weight: weight, State: uint8(StatePrimary)},
					},
				})
				drainEvents(m, 8)
				heartbeats.Add(1)
			}
		}
	}()

	func() {
		defer close(stop)
		const pollCycles = 200
		for range pollCycles {
			mon.poll()
		}
	}()
	wg.Wait()

	if updates.Load() == 0 {
		t.Fatalf("concurrent UpdateConfig goroutine made 0 iterations")
	}
	if heartbeats.Load() == 0 {
		t.Fatalf("concurrent handlePeerHeartbeat goroutine made 0 iterations")
	}
}
