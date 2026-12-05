package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ra"
	"github.com/psaab/xpf/pkg/vipstamp"
)

func directModeShutdownConfig19357() string {
	return `
chassis {
    cluster {
        cluster-id 1;
        control-interface em0;
        peer-address 10.99.0.2;
        node 0;
        authentication-key "cyaLE6jUXcHqZBB6xSJP7CVc5S9dHRBAtF5vTBqFEss=";
        redundancy-group 0 {
            node 0 priority 200;
            node 1 priority 100;
        }
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
        redundancy-group 2 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}
interfaces {
    em0 {
        unit 0 {
            family inet {
                address 10.99.0.1/24;
            }
        }
    }
    reth0 {
        redundant-ether-options {
            redundancy-group 1;
        }
        unit 0 {
            family inet {
                address 10.0.61.1/24;
            }
            family inet6 {
                address 2001:db8:61::1/64;
            }
        }
    }
}
`
}

func directModeClusterConfig19357() *config.ClusterConfig {
	return &config.ClusterConfig{
		ClusterID:        1,
		ControlInterface: "em0",
		PeerAddress:      "10.99.0.2",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 2, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	}
}

func admitLivePeer19357(mgr *cluster.Manager) {
	mgr.HandlePeerHeartbeatForTesting(&cluster.HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []cluster.HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(cluster.StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 255, State: uint8(cluster.StateSecondary)},
			{GroupID: 2, Priority: 100, Weight: 255, State: uint8(cluster.StateSecondary)},
		},
	})
}

type shutdownDirectVIPTrace19357 struct {
	mu                  sync.Mutex
	vipRemoved          map[int]int
	llRemoved           map[int]int
	unlockedCalls       []string
	afterStopCalls      []string
	order               []string
	clusterStopSeen     bool
	latchedAtResignStep bool
	resignStepSeen      bool
}

func newShutdownDirectVIPTrace19357() *shutdownDirectVIPTrace19357 {
	return &shutdownDirectVIPTrace19357{
		vipRemoved: make(map[int]int),
		llRemoved:  make(map[int]int),
	}
}

func (tr *shutdownDirectVIPTrace19357) recordRemoval(d *Daemon, kind string, rgID int) {
	unlocked := false
	if d.directVIPMu.TryLock() {
		d.directVIPMu.Unlock()
		unlocked = true
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if kind == "vip" {
		tr.vipRemoved[rgID]++
	} else {
		tr.llRemoved[rgID]++
	}
	ev := fmt.Sprintf("%s-remove:%d", kind, rgID)
	tr.order = append(tr.order, ev)
	if unlocked {
		tr.unlockedCalls = append(tr.unlockedCalls, ev)
	}
	if tr.clusterStopSeen {
		tr.afterStopCalls = append(tr.afterStopCalls, ev)
	}
}

func (tr *shutdownDirectVIPTrace19357) observeStep(d *Daemon, step string, completed bool) {
	latched := d.directVIPShuttingDown.Load()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.order = append(tr.order, fmt.Sprintf("step:%s:%v", step, completed))
	if step == "cluster-resign" {
		tr.resignStepSeen = true
		tr.latchedAtResignStep = latched
	}
	if step == "cluster-stop" {
		tr.clusterStopSeen = true
	}
}

func newDirectShutdownDaemon19357(t *testing.T, peerAlive bool) (*Daemon, *cluster.Manager, *shutdownDirectVIPTrace19357) {
	t.Helper()
	_, _, _ = seamTransitClose9686(t)

	// Hermetic netlink stub so pre-fix bare directRemoveVIPs cannot touch host netlink.
	origDump := directVIPAddrDumpFn
	directVIPAddrDumpFn = func() ([]vipstamp.Row, error) { return nil, nil }
	t.Cleanup(func() { directVIPAddrDumpFn = origDump })

	store := commitShutdownFixture9686(t, directModeShutdownConfig19357())

	mgr := cluster.NewManager(0, 1)
	mgr.UpdateConfig(directModeClusterConfig19357())
	t.Cleanup(mgr.Stop)
	// Clear the startup dataplane-arm debt so all RGs start healthy (weight 255),
	// matching a running primary node before graceful shutdown.
	for _, rgID := range []int{0, 1, 2} {
		mgr.SetMonitorWeight(rgID, cluster.DataplaneArmMonitorIface, false, 0)
	}
	if peerAlive {
		admitLivePeer19357(mgr)
	}
	// Put node 0 in StatePrimary for all RGs (matching an active primary node
	// before graceful shutdown; with peerAlive=true this lets ResignForPlannedShutdown
	// demote all RGs into mgr.Events(), while with peerAlive=false resign is a no-op).
	for _, rgID := range []int{0, 1, 2} {
		mgr.SetGroupStateForTesting(rgID, cluster.StatePrimary)
	}

	if got := mgr.PeerAlive(); got != peerAlive {
		t.Fatalf("fixture: PeerAlive() = %v, want %v", got, peerAlive)
	}
	for _, rgID := range []int{0, 1, 2} {
		primary, known := mgr.LocalGroupPrimary(rgID)
		if !known || !primary {
			t.Fatalf("fixture: RG %d must start local primary (primary=%v known=%v)", rgID, primary, known)
		}
	}

	daemonCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	trace := newShutdownDirectVIPTrace19357()
	dp := &budgetTestDP19108{ha: &budgetTestHA19108{}}
	d := &Daemon{
		store:     store,
		applySem:  semaphore.NewWeighted(1),
		daemonCtx: daemonCtx,
		cluster:   mgr,
		rgStates:  make(map[int]*rgStateMachine),
		linkByNameFn: func(string) (netlink.Link, error) {
			return nil, netlink.LinkNotFoundError{}
		},
		directVIPOwned: map[int]bool{
			0: true,
			1: true,
			2: true,
		},
		directAnnounceSeq: map[int]uint64{
			0: 5,
			1: 7,
			2: 9,
		},
	}
	d.shutdownStepObserver = func(step string, completed bool) {
		trace.observeStep(d, step, completed)
	}
	d.directRemoveVIPsFn = func(rgID int) int {
		trace.recordRemoval(d, "vip", rgID)
		return 1
	}
	// Leave d.directRemoveStableLLFn nil so the real removeDirectStableLinkLocal
	// -> removeStableRethLinkLocal -> deleteStableRethLinkLocalLocked path runs.
	d.removeStableRethLLFn = func(rgID int) {
		trace.recordRemoval(d, "ll", rgID)
	}
	d.setDataplane(dp)
	d.dataplaneArmed.Store(true)

	if !d.isNoRethVRRP() {
		t.Fatal("fixture: expected default direct-VIP mode (isNoRethVRRP() == true)")
	}
	return d, mgr, trace
}

func driveShutdownSequence19357(t *testing.T, d *Daemon) {
	t.Helper()
	var wg sync.WaitGroup
	_, stopRun := context.WithCancel(context.Background())
	defer stopRun()
	sentinel := errors.New("shutdown-sentinel-19357")
	done := make(chan error, 1)
	go func() {
		done <- d.runShutdownSequence(context.Background(), &wg, stopRun, sentinel)
	}()
	select {
	case got := <-done:
		if !errors.Is(got, sentinel) {
			t.Fatalf("runShutdownSequence returned %v, want %v", got, sentinel)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("runShutdownSequence did not return within 15s")
	}
}

// TestRunShutdownSequenceDirectVIPRemovesStableLLUnderLockBeforeClusterStop19357
// drives the REAL runShutdownSequence for both:
//  1. Lone-primary direct-mode HA (peerAlive=false, RG0/RG1/RG2 primary), where
//     ResignForPlannedShutdown returns 0 so shutdown MUST explicitly remove both
//     RETH VIPs and stable router link-locals before cluster-stop; and
//  2. Live-peer multi-RG direct-mode HA (peerAlive=true) with a stalled
//     watchClusterEvents (events unconsumed), proving teardown does not depend
//     on the unjoined watcher goroutine to remove VIPs or stable link-locals.
func TestRunShutdownSequenceDirectVIPRemovesStableLLUnderLockBeforeClusterStop19357(t *testing.T) {
	cases := []struct {
		name      string
		peerAlive bool
	}{
		{name: "lone-primary-peer-dead", peerAlive: false},
		{name: "live-peer-stalled-watcher", peerAlive: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, mgr, trace := newDirectShutdownDaemon19357(t, tc.peerAlive)

			validBurstRG0 := d.directBurstStillValid(0, 5)
			validBurstRG1 := d.directBurstStillValid(1, 7)
			validBurstRG2 := d.directBurstStillValid(2, 9)
			if !validBurstRG0() || !validBurstRG1() || !validBurstRG2() {
				t.Fatal("fixture: pre-shutdown direct announce burst gate must be valid")
			}

			epochBefore := map[int]uint64{
				0: d.directVIPEpoch19050(0),
				1: d.directVIPEpoch19050(1),
				2: d.directVIPEpoch19050(2),
			}

			driveShutdownSequence19357(t, d)

			trace.mu.Lock()
			defer trace.mu.Unlock()

			if !trace.resignStepSeen || !trace.latchedAtResignStep {
				t.Errorf("directVIPShuttingDown must be latched BEFORE cluster-resign/ra-stop "+
					"(resignStepSeen=%v latched=%v order=%v)",
					trace.resignStepSeen, trace.latchedAtResignStep, trace.order)
			}
			if !trace.clusterStopSeen {
				t.Fatalf("fixture: cluster-stop step was not observed; order=%v", trace.order)
			}
			if len(trace.unlockedCalls) != 0 {
				t.Errorf("direct-vip-remove invoked callbacks WITHOUT holding directVIPMu: %v (order=%v)",
					trace.unlockedCalls, trace.order)
			}
			if len(trace.afterStopCalls) != 0 {
				t.Errorf("direct-vip-remove invoked callbacks AFTER cluster-stop: %v (order=%v)",
					trace.afterStopCalls, trace.order)
			}

			for _, rgID := range []int{0, 1, 2} {
				if trace.vipRemoved[rgID] == 0 {
					t.Errorf("RG %d: directRemoveVIPsFn was never called before cluster-stop (order=%v)",
						rgID, trace.order)
				}
				if trace.llRemoved[rgID] == 0 {
					t.Errorf("RG %d: removeStableRethLLFn was never called before cluster-stop (order=%v)",
						rgID, trace.order)
				}
				if d.directVIPOwnershipApplied(rgID) {
					t.Errorf("RG %d: directVIPOwned remained true after direct-vip-remove", rgID)
				}
				if got := d.directVIPEpoch19050(rgID); got != epochBefore[rgID]+1 {
					t.Errorf("RG %d: directVIPEpoch19050 = %d, want %d (previously owned RG must bump epoch)",
						rgID, got, epochBefore[rgID]+1)
				}
			}

			if validBurstRG0() || validBurstRG1() || validBurstRG2() {
				t.Errorf("in-flight direct announce burst gate stayed valid after shutdown (rg0=%v rg1=%v rg2=%v)",
					validBurstRG0(), validBurstRG1(), validBurstRG2())
			}

			// Verify ordering indices explicitly: every RG's VIP and stable LL
			// removal appears strictly before step:cluster-stop:true.
			clusterStopIdx := -1
			for i, ev := range trace.order {
				if ev == "step:cluster-stop:true" {
					clusterStopIdx = i
					break
				}
			}
			if clusterStopIdx < 0 {
				t.Fatalf("missing step:cluster-stop:true in order=%v", trace.order)
			}
			for _, want := range []string{
				"vip-remove:0", "ll-remove:0",
				"vip-remove:1", "ll-remove:1",
				"vip-remove:2", "ll-remove:2",
			} {
				idx := -1
				for i, ev := range trace.order {
					if ev == want {
						idx = i
						break
					}
				}
				if idx < 0 || idx >= clusterStopIdx {
					t.Errorf("event %q at idx=%d must occur strictly before cluster-stop (idx=%d); order=%v",
						want, idx, clusterStopIdx, trace.order)
				}
			}

			if tc.peerAlive {
				// Confirm live-peer resign actually ran and left unread events in the
				// stalled watcher channel — proving removal happened synchronously in
				// direct-vip-remove rather than via watchClusterEvents.
				if all, _ := hasPlannedShutdownDebt18540(mgr); !all {
					t.Errorf("live-peer fixture: expected planned-shutdown resign debt on all RGs")
				}
			} else {
				// Lone primary must NOT have resigned (preserving #18540 invariant).
				if _, any := hasPlannedShutdownDebt18540(mgr); any {
					t.Errorf("lone-primary fixture: unexpected planned-shutdown resign debt installed")
				}
			}
		})
	}
}

// TestDirectShutdownRemoveVIPsStandbySecondary19357 verifies that when an RG
// is standby/secondary (directVIPOwned[rgID] == false), directShutdownRemoveVIPs
// during runShutdownSequence still sweeps stale VIPs and stable link-locals
// under directVIPMu, leaves the #19050 epoch unchanged when prev == false
// (while bumping it for a previously owned RG), and skips shutdown-time
// clearRethServicesForRG / triggerStaticNHTReeval19083 side effects.
func TestDirectShutdownRemoveVIPsStandbySecondary19357(t *testing.T) {
	d, mgr, trace := newDirectShutdownDaemon19357(t, true)

	// Make RG 1 standby/secondary (not locally owned), while keeping RG 2
	// locally owned as the positive control for epoch bumping.
	mgr.SetGroupStateForTesting(1, cluster.StateSecondary)
	d.directVIPMu.Lock()
	d.directVIPOwned[1] = false
	d.directVIPOwned[2] = true
	d.directVIPMu.Unlock()

	var (
		mu             sync.Mutex
		nhtReevalCalls int
	)
	d.frrStaticNHTReevalFn = func(int) {
		mu.Lock()
		nhtReevalCalls++
		mu.Unlock()
	}

	ep1Before := d.directVIPEpoch19050(1)
	ep2Before := d.directVIPEpoch19050(2)

	driveShutdownSequence19357(t, d)

	trace.mu.Lock()
	defer trace.mu.Unlock()

	if len(trace.unlockedCalls) != 0 {
		t.Errorf("callbacks ran without directVIPMu held: %v", trace.unlockedCalls)
	}
	if trace.vipRemoved[1] == 0 || trace.llRemoved[1] == 0 {
		t.Errorf("standby RG 1 must still sweep stale VIPs and stable LL under lock (vip=%d ll=%d)",
			trace.vipRemoved[1], trace.llRemoved[1])
	}
	if trace.vipRemoved[2] == 0 || trace.llRemoved[2] == 0 {
		t.Errorf("owned RG 2 must remove VIPs and stable LL under lock (vip=%d ll=%d)",
			trace.vipRemoved[2], trace.llRemoved[2])
	}
	if got := d.directVIPEpoch19050(1); got != ep1Before {
		t.Errorf("standby RG 1 (prev=false): directVIPEpoch19050 = %d, want unchanged %d", got, ep1Before)
	}
	if got := d.directVIPEpoch19050(2); got != ep2Before+1 {
		t.Errorf("owned RG 2 (prev=true): directVIPEpoch19050 = %d, want %d", got, ep2Before+1)
	}

	mu.Lock()
	defer mu.Unlock()
	if nhtReevalCalls != 0 {
		t.Errorf("frrStaticNHTReevalFn called %d time(s) during shutdown, want 0", nhtReevalCalls)
	}
}

// TestDirectVIPShutdownLatchBlocksRacingWatcherReAdd19357 verifies that once
// shutdown latches directVIPShuttingDown, every direct-mode ownership and
// announcement entry point (reconcileDirectVIPOwnership, applyDirectVIPOwnership,
// shouldOwnDirectVIPs, scheduleDirectAnnounce, directAnnounceActive,
// reconcileAfterRethLinkCycle, and directSendGARPs frame 0) refuses to re-add
// VIPs, re-add the stable router link-local, emit any GARP/NA/probe frame, or
// trigger static-NHT re-evaluation — even while LocalGroupPrimary(1) and
// rgStates[1].IsActive() remain true.
func TestDirectVIPShutdownLatchBlocksRacingWatcherReAdd19357(t *testing.T) {
	d, mgr, _ := newDirectShutdownDaemon19357(t, false)

	// Activate RG 1's state machine BEFORE shutdown so directAnnounceActive
	// would return true without the directVIPShuttingDown latch (making the
	// sendGARPCalls == 0 assertion genuinely fail-on-revert).
	d.getOrCreateRGState(1).SetCluster(true)
	if !d.getOrCreateRGState(1).IsActive() {
		t.Fatal("fixture: rgStates[1] must be active before shutdown")
	}

	var (
		mu             sync.Mutex
		addVIPCalls    int
		addRethLLCalls int
		sendGARPCalls  int
		nhtReevalCalls int
		wireFrames     int
	)
	d.directAddVIPsFn = func(int) int {
		mu.Lock()
		addVIPCalls++
		mu.Unlock()
		return 1
	}
	// Leave d.directAddStableLLFn nil so addDirectStableLinkLocal exercises the
	// real addStableRethLinkLocal -> installStableRethLinkLocalLocked -> addStableRethLLFn path.
	d.addStableRethLLFn = func(int) {
		mu.Lock()
		addRethLLCalls++
		mu.Unlock()
	}
	d.directSendGARPsFn = func(int) {
		mu.Lock()
		sendGARPCalls++
		mu.Unlock()
	}
	d.frrStaticNHTReevalFn = func(int) {
		mu.Lock()
		nhtReevalCalls++
		mu.Unlock()
	}

	// Install wire-level announce seams for the directSendGARPs frame-0 gate check.
	origARP, origNA, origProxyNA, origProbe := directGARPBurstFn, directNABurstFn, directProxyNABurstFn, directARPProbeFn
	t.Cleanup(func() {
		directGARPBurstFn = origARP
		directNABurstFn = origNA
		directProxyNABurstFn = origProxyNA
		directARPProbeFn = origProbe
	})
	countBurst := func(string, net.IP, int, cluster.BurstStillValid) error {
		mu.Lock()
		wireFrames++
		mu.Unlock()
		return nil
	}
	directGARPBurstFn = countBurst
	directNABurstFn = countBurst
	directProxyNABurstFn = countBurst
	directARPProbeFn = func(string, net.IP, net.IP) error {
		mu.Lock()
		wireFrames++
		mu.Unlock()
		return nil
	}

	cfg := d.store.ActiveConfig()
	if len(announceTargetsFor(cfg, 1)) == 0 {
		t.Fatal("fixture: RG 1 must produce non-empty announce targets for directSendGARPs check")
	}

	driveShutdownSequence19357(t, d)

	// Precondition: on a lone primary, LocalGroupPrimary(1) and rgStates[1].IsActive()
	// are STILL true after shutdown, matching what an unjoined racing goroutine sees.
	primary, known := mgr.LocalGroupPrimary(1)
	if !known || !primary {
		t.Fatalf("fixture: expected LocalGroupPrimary(1) to remain true on lone primary (primary=%v known=%v)",
			primary, known)
	}
	if !d.getOrCreateRGState(1).IsActive() {
		t.Fatal("fixture: expected rgStates[1].IsActive() to remain true for fail-on-revert announce test")
	}

	// 1. shouldOwnDirectVIPs under directVIPMu must report false.
	d.directVIPMu.Lock()
	shouldOwn := d.shouldOwnDirectVIPs(1)
	d.directVIPMu.Unlock()
	if shouldOwn {
		t.Errorf("shouldOwnDirectVIPs(1) = true after shutdown, want false")
	}

	// 2. directAnnounceActive must report false even for the current sequence.
	d.directAnnounceMu.Lock()
	curSeq := d.directAnnounceSeq[1]
	d.directAnnounceMu.Unlock()
	if d.directAnnounceActive(1, curSeq) {
		t.Errorf("directAnnounceActive(1, %d) = true after shutdown, want false", curSeq)
	}

	// 3. Racing ownership reconcile / explicit promote must not re-add or announce.
	d.reconcileDirectVIPOwnership(1, "racing-watcher")
	d.applyDirectVIPOwnership(1, true, "racing-watcher-explicit")

	// 4. Direct scheduleDirectAnnounce (e.g. dual-active-win) must not send.
	d.scheduleDirectAnnounce(1, "dual-active-win")

	// 5. Late link-cycle recovery / MAC-change announce must neither add nor announce.
	// Clear the torn-down mock dataplane so renewLinkCycleLease is a nil-rt no-op.
	d.setDataplane(nil)
	d.reconcileAfterRethLinkCycle(cfg, true, map[int]bool{1: true})
	d.reconcileAfterRethLinkCycle(cfg, false, map[int]bool{1: true})

	// 6. Direct call to directSendGARPs must gate frame 0 via !stillValid().
	d.directSendGARPs(1)

	mu.Lock()
	defer mu.Unlock()
	if addVIPCalls != 0 {
		t.Errorf("directAddVIPsFn called %d time(s) after shutdown, want 0", addVIPCalls)
	}
	if addRethLLCalls != 0 {
		t.Errorf("addStableRethLLFn called %d time(s) after shutdown, want 0", addRethLLCalls)
	}
	if sendGARPCalls != 0 {
		t.Errorf("directSendGARPsFn called %d time(s) after shutdown, want 0", sendGARPCalls)
	}
	if wireFrames != 0 {
		t.Errorf("directSendGARPs emitted %d wire frame(s) after shutdown, want 0", wireFrames)
	}
	if nhtReevalCalls != 0 {
		t.Errorf("frrStaticNHTReevalFn called %d time(s) after shutdown, want 0", nhtReevalCalls)
	}
	if d.directVIPOwnershipApplied(1) {
		t.Errorf("directVIPOwned[1] became true after racing calls")
	}
}

// TestRunShutdownSequenceDoesNotHangWhenDirectVIPMuHeld19357 is the #19108
// budget-safety regression for #19357: if another goroutine (e.g. a racing
// watchClusterEvents parked on dhcpServer.mu after a timed-out kea-shutdown)
// holds directVIPMu when runShutdownSequence runs, beginDirectVIPShutdown must
// latch directVIPShuttingDown non-blockingly (0s) without acquiring directVIPMu,
// and direct-vip-remove must time out within its bounded step so cluster-resign,
// ra-stop, and cluster-stop all still complete well inside the shutdown budget.
func TestRunShutdownSequenceDoesNotHangWhenDirectVIPMuHeld19357(t *testing.T) {
	d, _, trace := newDirectShutdownDaemon19357(t, true)
	d.ra = ra.New()
	d.shutdownBudgetOverride = 200 * time.Millisecond

	// Track when the timed-out direct-vip-remove goroutine finishes after we
	// release directVIPMu in cleanup so no goroutine outlives the test.
	rg2Done := make(chan struct{})
	var rg2Once sync.Once
	origRemoveLL := d.removeStableRethLLFn
	d.removeStableRethLLFn = func(rgID int) {
		origRemoveLL(rgID)
		if rgID == 2 {
			rg2Once.Do(func() { close(rg2Done) })
		}
	}

	// Hold directVIPMu across the entire runShutdownSequence call; release only
	// in t.Cleanup AFTER runShutdownSequence has returned.
	d.directVIPMu.Lock()
	t.Cleanup(func() {
		d.directVIPMu.Unlock()
		select {
		case <-rg2Done:
		case <-time.After(2 * time.Second):
		}
	})

	start := time.Now()
	driveShutdownSequence19357(t, d)
	elapsed := time.Since(start)

	if elapsed > 2*time.Second {
		t.Errorf("runShutdownSequence took %v with directVIPMu held, want < 2s (budget=%v)",
			elapsed, d.shutdownBudgetOverride)
	}
	if !d.directVIPShuttingDown.Load() {
		t.Error("directVIPShuttingDown was not latched while directVIPMu was held")
	}

	trace.mu.Lock()
	order := append([]string(nil), trace.order...)
	latchedAtResign := trace.latchedAtResignStep
	trace.mu.Unlock()

	if !latchedAtResign {
		t.Errorf("directVIPShuttingDown must latch non-blockingly BEFORE cluster-resign; order=%v", order)
	}
	wantSteps := []string{
		"step:cluster-resign:true",
		"step:ra-stop:true",
		"step:direct-vip-remove:false",
		"step:cluster-stop:true",
	}
	for _, want := range wantSteps {
		found := false
		for _, ev := range order {
			if ev == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("expected %q in shutdown step order; got %v", want, order)
		}
	}
}
