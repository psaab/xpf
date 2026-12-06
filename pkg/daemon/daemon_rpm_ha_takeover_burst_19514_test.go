package daemon

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/ipmon"
	"github.com/psaab/xpf/pkg/rpm"
	"github.com/psaab/xpf/pkg/vrrp"
	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"
)

func reserveDeadTCPPort19514(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve dead tcp port: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return deadPortInt(t, addr)
}

func reserveDistinctDeadTCPPort19514(t *testing.T, exclude int) int {
	t.Helper()
	for range 16 {
		p := reserveDeadTCPPort19514(t)
		if p != exclude {
			return p
		}
	}
	t.Fatalf("could not reserve a dead TCP port distinct from %d", exclude)
	return 0
}

func deadBurstTest19514(port int, src string) *config.RPMTest {
	return &config.RPMTest{
		Name:                "t",
		ProbeType:           "tcp-ping",
		Target:              "127.0.0.1",
		DestPort:            port,
		SourceAddress:       src,
		ProbeCount:          1,
		ProbeInterval:       60,
		TestInterval:        60,
		ThresholdSuccessive: 3,
	}
}

// haTakeoverBurstConfig19514 builds a two-data-RG cluster config whose
// ip-monitoring probes bind loopback VIPs on reth0 (RG1) and reth1 (RG2)
// so real tcp-ping probes execute without requiring netns reth devices:
//   - WAN1: source 127.0.0.1 -> reth0 (RG1), referenced by wan1-failover
//   - WAN2: source 127.0.0.2 -> reth1 (RG2), referenced by wan2-failover
//   - plain: unreferenced, ungated control probe
//
// With TestInterval=60s and ThresholdSuccessive=3, only a takeover burst
// can produce a FAIL transition inside 2s; normal cadence needs ~120s.
func haTakeoverBurstConfig19514(t *testing.T, port1, port2 int) *config.Config {
	t.Helper()
	cfg := &config.Config{}
	cfg.Chassis.Cluster = &config.ClusterConfig{
		ClusterID:        1,
		NodeID:           0,
		RethCount:        2,
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 100, 1: 200}},
			{ID: 1, NodePriorities: map[int]int{0: 100, 1: 200}},
			{ID: 2, NodePriorities: map[int]int{0: 100, 1: 200}},
		},
	}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/0": {Name: "ge-0/0/0", RedundantParent: "reth0"},
		"ge-0/0/1": {Name: "ge-0/0/1", RedundantParent: "reth1"},
		"reth0": {
			Name:            "reth0",
			RedundancyGroup: 1,
			Units: map[int]*config.InterfaceUnit{
				50: {Number: 50, Addresses: []string{"127.0.0.1/32"}},
			},
		},
		"reth1": {
			Name:            "reth1",
			RedundancyGroup: 2,
			Units: map[int]*config.InterfaceUnit{
				50: {Number: 50, Addresses: []string{"127.0.0.2/32"}},
			},
		},
	}
	cfg.Services.RPM = &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"WAN1":  {Name: "WAN1", Tests: map[string]*config.RPMTest{"t": deadBurstTest19514(port1, "127.0.0.1")}},
		"WAN2":  {Name: "WAN2", Tests: map[string]*config.RPMTest{"t": deadBurstTest19514(port2, "127.0.0.2")}},
		"plain": {Name: "plain", Tests: map[string]*config.RPMTest{"t": deadBurstTest19514(port1, "")}},
	}}
	cfg.Services.IPMonitoring = &config.IPMonitoringConfig{Policies: map[string]*config.IPMonitoringPolicy{
		"wan1-failover": {
			Name:          "wan1-failover",
			MatchRPMProbe: "WAN1",
			PreferredRoutes: []*config.PreferredRoute{
				{Destination: "0.0.0.0/0", NextHop: "192.0.2.1"},
			},
		},
		"wan2-failover": {
			Name:          "wan2-failover",
			MatchRPMProbe: "WAN2",
			PreferredRoutes: []*config.PreferredRoute{
				{Destination: "198.51.100.0/24", NextHop: "192.0.2.2"},
			},
		},
	}}
	return cfg
}

func newHATakeoverBurstDaemon19514(t *testing.T, cfg *config.Config, store *configstore.Store, rg1Pri, rg2Pri bool) (*Daemon, *cluster.Manager, *ipmon.Engine, chan rpm.Transition) {
	t.Helper()
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg.Chassis.Cluster)
	for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
		cm.SetRGReady(rg.ID, true, nil)
	}
	cm.SetGroupStateForTesting(0, cluster.StateSecondary)
	if rg1Pri {
		cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	} else {
		cm.SetGroupStateForTesting(1, cluster.StateSecondary)
	}
	if rg2Pri {
		cm.SetGroupStateForTesting(2, cluster.StatePrimary)
	} else {
		cm.SetGroupStateForTesting(2, cluster.StateSecondary)
	}
	for drained := true; drained; {
		select {
		case <-cm.Events():
		default:
			drained = false
		}
	}

	engine := ipmon.New(nil)
	mgr := rpm.New()
	transitions := make(chan rpm.Transition, 32)
	mgr.SetTransitionCallback(func(tr rpm.Transition) {
		engine.HandleTransition(tr)
		select {
		case transitions <- tr:
		default:
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{
		store:                      store,
		cluster:                    cm,
		vrrpMgr:                    vrrp.NewManager(),
		rgStates:                   make(map[int]*rgStateMachine),
		blackholeRoutes:            make(map[int][]netlink.Route),
		failoverActuations:         failoverActuationRegistry{timeout: 2 * time.Second},
		userspaceDemotionPrepUntil: make(map[int]time.Time),
		applySem:                   semaphore.NewWeighted(1),
		applyCancelContext:         ctx,
		ipmon:                      engine,
		rpm:                        mgr,
		daemonCtx:                  ctx,
	}
	t.Cleanup(func() {
		cancel()
		mgr.StopAll()
	})
	return d, cm, engine, transitions
}

func drainRPMTransitions19514(ch chan rpm.Transition) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func waitBurstFail19514(t *testing.T, ch <-chan rpm.Transition, wantProbe string) {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case tr := <-ch:
			if tr.ProbeName == wantProbe && tr.TestName == "t" && tr.Status == "fail" {
				if !tr.TakeoverBurst {
					t.Fatalf("%s/t FAIL transition not marked TakeoverBurst: %+v", wantProbe, tr)
				}
				return
			}
			t.Fatalf("unexpected transition while waiting for %s/t burst FAIL: %+v", wantProbe, tr)
		case <-deadline:
			t.Fatalf("%s/t takeover burst FAIL did not arrive within 2s (normal cadence takes ~120s)", wantProbe)
		}
	}
}

func assertNoFailTransition19514(t *testing.T, ch <-chan rpm.Transition, window time.Duration, reason string) {
	t.Helper()
	timer := time.NewTimer(window)
	defer timer.Stop()
	for {
		select {
		case tr := <-ch:
			if tr.Status == "fail" {
				t.Fatalf("%s: unexpected FAIL transition %+v", reason, tr)
			}
		case <-timer.C:
			return
		}
	}
}

func haTakeoverBurstStore19514(t *testing.T, port1, port2 int) *configstore.Store {
	t.Helper()
	return fenceTestStore(t, fmt.Sprintf(""+
		"set chassis cluster cluster-id 1\n"+
		"set chassis cluster node 0\n"+
		"set chassis cluster reth-count 2\n"+
		"set chassis cluster redundancy-group 0 node 0 priority 100\n"+
		"set chassis cluster redundancy-group 0 node 1 priority 200\n"+
		"set chassis cluster redundancy-group 1 node 0 priority 100\n"+
		"set chassis cluster redundancy-group 1 node 1 priority 200\n"+
		"set chassis cluster redundancy-group 2 node 0 priority 100\n"+
		"set chassis cluster redundancy-group 2 node 1 priority 200\n"+
		"set chassis cluster authentication-key test-cluster-psk-19514\n"+
		"set chassis cluster control-interface em0\n"+
		"set chassis cluster peer-address 10.99.0.2\n"+
		"set interfaces em0 unit 0 family inet address 10.99.0.1/24\n"+
		"set interfaces ge-0/0/0 gigether-options redundant-parent reth0\n"+
		"set interfaces ge-0/0/1 gigether-options redundant-parent reth1\n"+
		"set interfaces reth0 vlan-tagging\n"+
		"set interfaces reth0 redundant-ether-options redundancy-group 1\n"+
		"set interfaces reth0 unit 50 vlan-id 50\n"+
		"set interfaces reth0 unit 50 family inet address 127.0.0.1/32\n"+
		"set interfaces reth1 vlan-tagging\n"+
		"set interfaces reth1 redundant-ether-options redundancy-group 2\n"+
		"set interfaces reth1 unit 50 vlan-id 50\n"+
		"set interfaces reth1 unit 50 family inet address 127.0.0.2/32\n"+
		"set services rpm probe WAN1 test t probe-type tcp-ping\n"+
		"set services rpm probe WAN1 test t target address 127.0.0.1\n"+
		"set services rpm probe WAN1 test t destination-port %d\n"+
		"set services rpm probe WAN1 test t source-address 127.0.0.1\n"+
		"set services rpm probe WAN1 test t probe-count 1\n"+
		"set services rpm probe WAN1 test t probe-interval 60\n"+
		"set services rpm probe WAN1 test t test-interval 60\n"+
		"set services rpm probe WAN1 test t thresholds successive-loss 3\n"+
		"set services rpm probe WAN2 test t probe-type tcp-ping\n"+
		"set services rpm probe WAN2 test t target address 127.0.0.1\n"+
		"set services rpm probe WAN2 test t destination-port %d\n"+
		"set services rpm probe WAN2 test t source-address 127.0.0.2\n"+
		"set services rpm probe WAN2 test t probe-count 1\n"+
		"set services rpm probe WAN2 test t probe-interval 60\n"+
		"set services rpm probe WAN2 test t test-interval 60\n"+
		"set services rpm probe WAN2 test t thresholds successive-loss 3\n"+
		"set services rpm probe plain test t probe-type tcp-ping\n"+
		"set services rpm probe plain test t target address 127.0.0.1\n"+
		"set services rpm probe plain test t destination-port %d\n"+
		"set services rpm probe plain test t probe-count 1\n"+
		"set services rpm probe plain test t probe-interval 60\n"+
		"set services rpm probe plain test t test-interval 60\n"+
		"set services rpm probe plain test t thresholds successive-loss 3\n"+
		"set services ip-monitoring policy wan1-failover match rpm-probe WAN1\n"+
		"set services ip-monitoring policy wan1-failover then preferred-route route 0.0.0.0/0 next-hop 192.0.2.1\n"+
		"set services ip-monitoring policy wan2-failover match rpm-probe WAN2\n"+
		"set services ip-monitoring policy wan2-failover then preferred-route route 198.51.100.0/24 next-hop 192.0.2.2\n",
		port1, port2, port1))
}

// TestHATakeoverBurstPreservedWhenOrdinaryReconcileObservesPromotionFirst19514
// is the #19514 regression: when an ordinary reconcileRPM(cfg) (e.g. from an
// in-flight or queued config apply on applySem) runs after RG1 promotes to
// primary and ahead of the debounced scheduleIPMonGating callback, it MUST
// still issue ApplyWithProbeBurst for the newly un-gated ip-monitoring probe
// rather than starting it at normal cadence and consuming the promotion diff.
func TestHATakeoverBurstPreservedWhenOrdinaryReconcileObservesPromotionFirst19514(t *testing.T) {
	port1 := reserveDeadTCPPort19514(t)
	port2 := reserveDeadTCPPort19514(t)
	store := haTakeoverBurstStore19514(t, port1, port2)
	cfg := store.ActiveConfig()
	if cfg == nil {
		t.Fatal("ActiveConfig nil")
	}

	d, cm, engine, transitions := newHATakeoverBurstDaemon19514(t, cfg, store, false, false)

	// Boot reconcile while secondary for RG1 and RG2: gated probes stay off,
	// rpmFirstReconcileDone latches true, and no burst FAIL occurs.
	if !d.reconcileRPM(cfg) {
		t.Fatal("boot reconcile on secondary must apply")
	}
	d.reconcileIPMon(cfg)
	engine.SetPublishEnabled(d.ipmonPublishAllowed(cfg))
	assertNoFailTransition19514(t, transitions, 300*time.Millisecond, "boot-time secondary must not burst")

	// Hold applySem across the promotion + ordinary apply steps, matching
	// production applyConfigLocked serialization so a >250ms scheduler stall
	// under -race can never let scheduleIPMonGating preempt reconcileRPM.
	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatalf("acquire applySem: %v", err)
	}
	semHeld := true
	defer func() {
		if semHeld {
			d.applySem.Release(1)
		}
	}()

	// RG1 promotes to primary; cluster event schedules debounced gating.
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	if timer := d.handleClusterEvent(context.Background(), cluster.ClusterEvent{
		GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary,
	}, nil); timer != nil {
		timer.Stop()
	}

	// Ordinary config apply runs step 17b reconcileRPM(cfg) BEFORE the
	// debounced scheduleIPMonGating callback can acquire applySem.
	if !d.reconcileRPM(cfg) {
		t.Fatal("ordinary reconcileRPM observing RG1 promotion must apply")
	}
	d.reconcileIPMon(cfg)
	if engine.PublishEnabled() {
		t.Fatal("scheduleIPMonGating unexpectedly ran while applySem was held")
	}

	// WAN1 must reach FAIL via the takeover burst within 2s (not ~120s)
	// before scheduleIPMonGating ever runs.
	waitBurstFail19514(t, transitions, "WAN1")
	// Control: unreferenced plain and still-secondary WAN2 must not burst.
	assertNoFailTransition19514(t, transitions, 300*time.Millisecond, "control probes must not burst")

	// Release applySem so debounced scheduleIPMonGating can run and open the
	// ipmon publish gate without re-applying or re-bursting.
	d.applySem.Release(1)
	semHeld = false
	waitIPMonGate(t, engine, true)
	assertNoFailTransition19514(t, transitions, 300*time.Millisecond, "debounced scheduleIPMonGating must not re-burst")
}

// TestHATakeoverBurstWhenScheduleIPMonGatingArrivesFirst19514 verifies the
// baseline ordering: when reconcileIPMonGating / reconcileRPMForHATransition
// observes the RG1 promotion before any ordinary reconcileRPM, WAN1 bursts and
// a subsequent ordinary reconcileRPM is a no-op with no second burst.
func TestHATakeoverBurstWhenScheduleIPMonGatingArrivesFirst19514(t *testing.T) {
	port1 := reserveDeadTCPPort19514(t)
	port2 := reserveDeadTCPPort19514(t)
	cfg := haTakeoverBurstConfig19514(t, port1, port2)

	d, cm, _, transitions := newHATakeoverBurstDaemon19514(t, cfg, nil, false, false)

	// Boot reconcile while secondary.
	if !d.reconcileRPM(cfg) {
		t.Fatal("boot reconcile on secondary must apply")
	}
	assertNoFailTransition19514(t, transitions, 300*time.Millisecond, "boot-time secondary must not burst")

	// Promote RG1 and run the HA-transition path first.
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	if !d.reconcileRPMForHATransition(cfg) {
		t.Fatal("reconcileRPMForHATransition observing RG1 promotion must apply")
	}
	waitBurstFail19514(t, transitions, "WAN1")

	// Subsequent ordinary reconcileRPM with unchanged config is a no-op.
	if d.reconcileRPM(cfg) {
		t.Fatal("unchanged ordinary reconcileRPM after HA transition must not re-apply")
	}
	assertNoFailTransition19514(t, transitions, 300*time.Millisecond, "post-burst reconcile must not re-burst")
}

// TestNoSpuriousBurstOnNonPromotionCommitWhilePrimary19514 verifies that
// ordinary commits while already primary (editing an active probe or adding a
// brand-new ip-monitoring probe on an already-primary RG) do NOT burst.
func TestNoSpuriousBurstOnNonPromotionCommitWhilePrimary19514(t *testing.T) {
	port1 := reserveDeadTCPPort19514(t)
	port2 := reserveDeadTCPPort19514(t)
	cfg := haTakeoverBurstConfig19514(t, port1, port2)

	d, _, _, transitions := newHATakeoverBurstDaemon19514(t, cfg, nil, true, false)

	// Boot as primary for RG1: #16636 boot burst fires once for WAN1.
	if !d.reconcileRPM(cfg) {
		t.Fatal("boot reconcile on primary must apply")
	}
	waitBurstFail19514(t, transitions, "WAN1")
	drainRPMTransitions19514(transitions)

	// 1. Edit WAN1 target port while still primary -> must re-apply WITHOUT burst.
	port1Edited := reserveDistinctDeadTCPPort19514(t, port1)
	cfgEdited := haTakeoverBurstConfig19514(t, port1Edited, port2)
	if !d.reconcileRPM(cfgEdited) {
		t.Fatal("edited WAN1 config must re-apply")
	}
	assertNoFailTransition19514(t, transitions, 500*time.Millisecond, "edit while primary must not burst")

	// 2. Add a brand-new ip-monitoring probe on already-primary RG1 -> must
	// re-apply WITHOUT burst (no RG promoted).
	portAdded := reserveDeadTCPPort19514(t)
	cfgAdded := haTakeoverBurstConfig19514(t, port1Edited, port2)
	cfgAdded.Services.RPM.Probes["WAN1_ADDED"] = &config.RPMProbe{
		Name:  "WAN1_ADDED",
		Tests: map[string]*config.RPMTest{"t": deadBurstTest19514(portAdded, "127.0.0.1")},
	}
	cfgAdded.Services.IPMonitoring.Policies["wan1-added-failover"] = &config.IPMonitoringPolicy{
		Name:          "wan1-added-failover",
		MatchRPMProbe: "WAN1_ADDED",
		PreferredRoutes: []*config.PreferredRoute{
			{Destination: "203.0.113.0/24", NextHop: "192.0.2.3"},
		},
	}
	if !d.reconcileRPM(cfgAdded) {
		t.Fatal("new probe commit on already-primary RG must re-apply")
	}
	assertNoFailTransition19514(t, transitions, 500*time.Millisecond, "newly committed probe on already-primary RG must not burst")
}

// TestDemotionAndRepromotionBurstsCleanly19514 verifies that demoting an RG to
// secondary and later re-promoting it fires a fresh takeover burst even when
// ordinary reconcileRPM observes the re-promotion first.
func TestDemotionAndRepromotionBurstsCleanly19514(t *testing.T) {
	port1 := reserveDeadTCPPort19514(t)
	port2 := reserveDeadTCPPort19514(t)
	cfg := haTakeoverBurstConfig19514(t, port1, port2)

	d, cm, _, transitions := newHATakeoverBurstDaemon19514(t, cfg, nil, true, false)

	// Initial boot as primary for RG1 -> boot burst fires.
	if !d.reconcileRPM(cfg) {
		t.Fatal("boot reconcile on primary must apply")
	}
	waitBurstFail19514(t, transitions, "WAN1")
	drainRPMTransitions19514(transitions)

	// Demote RG1 -> ordinary reconcile stops WAN1 without bursting.
	cm.SetGroupStateForTesting(1, cluster.StateSecondary)
	if !d.reconcileRPM(cfg) {
		t.Fatal("demotion reconcile must re-apply to drop gated probe")
	}
	waitRPMHas(t, d, "WAN1", false)
	drainRPMTransitions19514(transitions)

	// Re-promote RG1 -> ordinary reconcile observes promotion first and MUST burst.
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	if !d.reconcileRPM(cfg) {
		t.Fatal("re-promotion reconcile must re-apply")
	}
	waitBurstFail19514(t, transitions, "WAN1")

	// Trailing HA-transition reconcile is a no-op.
	if d.reconcileRPMForHATransition(cfg) {
		t.Fatal("trailing reconcileRPMForHATransition after re-promotion must be a no-op")
	}
	assertNoFailTransition19514(t, transitions, 300*time.Millisecond, "trailing HA reconcile must not re-burst")
}

// TestMultiRGIndependentPromotionBursts19514 verifies multi-RG isolation:
// when RG1 is already primary and RG2 promotes while an ordinary reconcileRPM
// also commits a brand-new probe on RG1, ONLY RG2's newly un-gated probe
// (WAN2) bursts; already-active WAN1 and newly-committed WAN1_ADDED do not.
func TestMultiRGIndependentPromotionBursts19514(t *testing.T) {
	port1 := reserveDeadTCPPort19514(t)
	port2 := reserveDeadTCPPort19514(t)
	cfg := haTakeoverBurstConfig19514(t, port1, port2)

	d, cm, _, transitions := newHATakeoverBurstDaemon19514(t, cfg, nil, true, false)

	// Boot with RG1 primary, RG2 secondary: only WAN1 runs and bursts.
	if !d.reconcileRPM(cfg) {
		t.Fatal("boot reconcile must apply")
	}
	waitBurstFail19514(t, transitions, "WAN1")
	waitRPMHas(t, d, "WAN2", false)
	drainRPMTransitions19514(transitions)

	// Promote RG2 (RG1 stays primary) and concurrently commit a new probe on
	// already-primary RG1; ordinary reconcileRPM observes both together.
	cm.SetGroupStateForTesting(2, cluster.StatePrimary)
	portAdded := reserveDeadTCPPort19514(t)
	cfg2 := haTakeoverBurstConfig19514(t, port1, port2)
	cfg2.Services.RPM.Probes["WAN1_ADDED"] = &config.RPMProbe{
		Name:  "WAN1_ADDED",
		Tests: map[string]*config.RPMTest{"t": deadBurstTest19514(portAdded, "127.0.0.1")},
	}
	cfg2.Services.IPMonitoring.Policies["wan1-added-failover"] = &config.IPMonitoringPolicy{
		Name:          "wan1-added-failover",
		MatchRPMProbe: "WAN1_ADDED",
		PreferredRoutes: []*config.PreferredRoute{
			{Destination: "203.0.113.0/24", NextHop: "192.0.2.3"},
		},
	}

	if !d.reconcileRPM(cfg2) {
		t.Fatal("ordinary reconcileRPM observing RG2 promotion must apply")
	}

	// WAN2 must burst immediately; neither WAN1 nor WAN1_ADDED may burst.
	waitBurstFail19514(t, transitions, "WAN2")
	assertNoFailTransition19514(t, transitions, 500*time.Millisecond, "RG1 probes must not burst on RG2 promotion")
}

// TestNewlyPromotedRGsAndSelector19514 unit-pins newlyPromotedRGs and
// newlyEnabledPromotedIPMonProbeNames across edge cases: unseen RGs, steady
// primary RGs, demotions, mixed-RG probes already partly active (#15074), and
// secondary boot with nil initial RPM config.
func TestNewlyPromotedRGsAndSelector19514(t *testing.T) {
	// Only false -> true for explicitly observed RGs counts as promoted.
	gotRGs := newlyPromotedRGs(
		map[int]bool{0: false, 1: true, 2: false, 3: true},
		map[int]bool{0: false, 1: true, 2: true, 3: false, 4: true},
	)
	if len(gotRGs) != 1 {
		t.Fatalf("newlyPromotedRGs = %v, want only {2}", gotRGs)
	}
	if _, ok := gotRGs[2]; !ok {
		t.Fatalf("newlyPromotedRGs = %v, missing RG 2", gotRGs)
	}
	if got := newlyPromotedRGs(nil, map[int]bool{1: true}); got != nil {
		t.Fatalf("nil prev must not report promoted RGs, got %v", got)
	}

	// Mixed-RG probe (#15074): already partly active on RG1 must NOT re-burst
	// when RG2 promotes, while a completely absent probe on RG2 DOES burst.
	cfg := mixedRG15074Config()
	gating := rpmProbeTestGating(cfg)
	prevPartial := &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"MIXED": {Name: "MIXED", Tests: map[string]*config.RPMTest{
			"rg1-iface": cfg.Services.RPM.Probes["MIXED"].Tests["rg1-iface"],
			"plain":     cfg.Services.RPM.Probes["MIXED"].Tests["plain"],
		}},
		"FREE": cfg.Services.RPM.Probes["FREE"],
	}}
	if got := newlyEnabledPromotedIPMonProbeNames(cfg, prevPartial, cfg.Services.RPM, gating, map[int]struct{}{2: {}}); len(got) != 0 {
		t.Fatalf("already-partly-active mixed probe must not re-burst on RG2 promotion: %v", got)
	}
	// When MIXED was completely absent (previous == nil after nil-RPM secondary
	// boot), RG2 promotion activates MIXED and selects it for burst.
	effRG2 := &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"MIXED": {Name: "MIXED", Tests: map[string]*config.RPMTest{
			"rg2-iface": cfg.Services.RPM.Probes["MIXED"].Tests["rg2-iface"],
			"rg2-src":   cfg.Services.RPM.Probes["MIXED"].Tests["rg2-src"],
		}},
	}}
	got := newlyEnabledPromotedIPMonProbeNames(cfg, nil, effRG2, gating, map[int]struct{}{2: {}})
	if len(got) != 1 {
		t.Fatalf("newlyEnabledPromotedIPMonProbeNames(nil prev) = %v, want {MIXED}", got)
	}
	if _, ok := got["MIXED"]; !ok {
		t.Fatalf("newlyEnabledPromotedIPMonProbeNames(nil prev) = %v, missing MIXED", got)
	}
}
