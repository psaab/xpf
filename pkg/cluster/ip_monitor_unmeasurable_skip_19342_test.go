package cluster

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// #19342: when probeSourceFor classifies a bound ip-monitoring target on a
// non-primary as unmeasurable (canMeasure=false — no secondary-ip-address, or
// a configured secondary-ip-address confirmed absent on the target device or
// wrong family), pollCycleMode / probeIPTargets must NOT launch a probe at all
// and Phase 3 must release any prior dampened DOWN state regardless of the
// probe result slot. Previously probeIPTargets still called probeICMP with
// src="" (wildcard 0.0.0.0/::) and a no-op BindToDevice; whenever any other
// non-blackhole main-table route covered the target (e.g. active/active multi-RG
// or multi-uplink), WriteTo succeeded out the wrong interface, ReadFrom timed
// out after 800ms returning (false, true), and Phase 3 bypassed
// releaseIPTargetState and installed DOWN debt, pinning the standby RG at
// weight 0 and defeating #16734's frozen-debt release on demotion.

func boundRG19342(id int, iface, targetAddr, secondaryIP string) *config.RedundancyGroup {
	return &config.RedundancyGroup{
		ID:             id,
		Preempt:        true,
		NodePriorities: map[int]int{0: 200, 1: 100},
		IPMonitoring: &config.IPMonitoring{
			GlobalWeight:    255,
			GlobalThreshold: 255,
			Targets: []*config.IPMonitorTarget{
				{
					Address:            targetAddr,
					Weight:             255,
					Interface:          iface,
					SecondaryIPAddress: secondaryIP,
				},
			},
		},
	}
}

func activeActiveConfig19342() *config.Config {
	return &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {RedundantParent: "reth1"},
				"ge-0/0/1": {RedundantParent: "reth2"},
				"reth1": {
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.1.0.2/24"}},
					},
				},
				"reth2": {
					RedundancyGroup: 2,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.2.0.2/24"}},
					},
				},
			},
		},
	}
}

func newSecondaryMonitor19342(t *testing.T, rg *config.RedundancyGroup, nlh nlLinkGetter) (*Manager, *Monitor) {
	t.Helper()
	cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
	m := NewManager(1, 1)
	m.UpdateConfig(cfg)
	drainEvents(m, 1)
	m.SetGroupStateForTesting(rg.ID, StateSecondary)

	mon := NewMonitor(m, cfg.RedundancyGroups)
	if nlh != nil {
		mon.nlHandle = nlh
	} else {
		injectFakeNl(mon)
	}
	setNoDampening(mon)
	return m, mon
}

// TestIPMonitorUnmeasurableSkipsProbeAndStaysPromotable19342 pins the core
// #19342 acceptance criteria: for every canMeasure=false bound-target shape on
// a non-primary, zero probes are launched (both probeFn and real probeICMP),
// releaseIPTargetState executes (clearing any prior frozen debt on demotion),
// and standby RG weight stays 255.
func TestIPMonitorUnmeasurableSkipsProbeAndStaysPromotable19342(t *testing.T) {
	t.Run("no-secondary-ip probeFn returning completed failure launches zero probes", func(t *testing.T) {
		rg := boundRG19342(1, "reth0.0", "10.0.0.1", "")
		m, mon := newSecondaryMonitor19342(t, rg, nil)

		var probeCalls atomic.Int32
		mon.probeFn = func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
			probeCalls.Add(1)
			return false, true // completed failure (models wildcard probe timeout)
		}

		for range 5 {
			mon.poll()
		}
		if got := probeCalls.Load(); got != 0 {
			t.Fatalf("probeFn called %d times for canMeasure=false target, want 0 (#19342)", got)
		}
		if w := m.GroupStates()[0].Weight; w != 255 {
			t.Fatalf("standby RG weight = %d, want 255 (#19342)", w)
		}
		if fails := m.GroupStates()[0].MonitorFails; len(fails) != 0 {
			t.Fatalf("standby RG MonitorFails = %v, want none (#19342)", fails)
		}
	})

	t.Run("no-secondary-ip real probeICMP routable timeout launches zero sockets", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			target string
			v6     bool
		}{
			{name: "ipv4", target: "10.0.0.1", v6: false},
			{name: "ipv6", target: "2001:db8::1", v6: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rg := boundRG19342(1, "reth0.0", tc.target, "")
				m, mon := newSecondaryMonitor19342(t, rg, nil)

				var dialCalls atomic.Int32
				mon.icmpDialer = func(network, src string) (icmpConn, error) {
					dialCalls.Add(1)
					// Production deviceBoundICMPConn makes BindToDevice a no-op;
					// mockICMPConn{reachable:false} succeeds WriteTo and times
					// out ReadFrom -> probeICMP returns (false, true).
					return &deviceBoundICMPConn{icmpConn: &mockICMPConn{reachable: false, v6: tc.v6}}, nil
				}

				for range 5 {
					mon.poll()
				}
				if got := dialCalls.Load(); got != 0 {
					t.Fatalf("icmpDialer called %d times for canMeasure=false %s target, want 0 (#19342)", got, tc.name)
				}
				if w := m.GroupStates()[0].Weight; w != 255 {
					t.Fatalf("standby RG weight = %d, want 255 (#19342)", w)
				}
				if fails := m.GroupStates()[0].MonitorFails; len(fails) != 0 {
					t.Fatalf("standby RG MonitorFails = %v, want none (#19342)", fails)
				}
			})
		}
	})

	t.Run("secondary-ip absent on target device launches zero sockets", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			secondaryIP string
			setupNl     func() *sourceAddressNlHandle17759
		}{
			{
				name:        "uninstalled",
				secondaryIP: "10.0.0.3",
				setupNl:     func() *sourceAddressNlHandle17759 { return newSourceAddressNlHandle17759(false) },
			},
			{
				name:        "installed-only-on-other-device",
				secondaryIP: "10.0.0.3",
				setupNl: func() *sourceAddressNlHandle17759 {
					nlh := newSourceAddressNlHandle17759(false)
					nlh.mockNlHandle.setLink("reth1", true)
					nlh.addresses["reth1"] = []netlink.Addr{sourceAddress17759()}
					return nlh
				},
			},
			{
				name:        "interface-missing-clean-link-list",
				secondaryIP: "10.0.0.3",
				setupNl: func() *sourceAddressNlHandle17759 {
					nlh := newSourceAddressNlHandle17759(false)
					nlh.linkByNameErr = netlink.LinkNotFoundError{}
					delete(nlh.mockNlHandle.links, "reth0")
					return nlh
				},
			},
			{
				name:        "wrong-family-ipv6-secondary-for-ipv4-target",
				secondaryIP: "2001:db8::3",
				setupNl: func() *sourceAddressNlHandle17759 {
					nlh := newSourceAddressNlHandle17759(false)
					nlh.addresses["reth0"] = []netlink.Addr{{
						IPNet: &net.IPNet{
							IP:   net.ParseIP("2001:db8::3"),
							Mask: net.CIDRMask(128, 128),
						},
					}}
					return nlh
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rg := boundRG19342(1, "reth0.0", "10.0.0.1", tc.secondaryIP)
				m, mon := newSecondaryMonitor19342(t, rg, tc.setupNl())

				var dialCalls atomic.Int32
				mon.icmpDialer = func(network, src string) (icmpConn, error) {
					dialCalls.Add(1)
					return &deviceBoundICMPConn{icmpConn: &mockICMPConn{reachable: false}}, nil
				}

				for range 5 {
					mon.poll()
				}
				if got := dialCalls.Load(); got != 0 {
					t.Fatalf("%s: icmpDialer called %d times, want 0 (#19342)", tc.name, got)
				}
				if w := m.GroupStates()[0].Weight; w != 255 {
					t.Fatalf("%s: standby RG weight = %d, want 255 (#19342)", tc.name, w)
				}
				if fails := m.GroupStates()[0].MonitorFails; len(fails) != 0 {
					t.Fatalf("%s: standby RG MonitorFails = %v, want none (#19342)", tc.name, fails)
				}
			})
		}
	})

	t.Run("demoted primary releases frozen debt without probing even when probe would return completed failure", func(t *testing.T) {
		for _, useRealProbeICMP := range []bool{false, true} {
			mode := "probeFn"
			if useRealProbeICMP {
				mode = "real-probeICMP"
			}
			t.Run(mode, func(t *testing.T) {
				rg := boundRG19342(1, "reth0.0", "10.0.0.1", "")
				cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
				m := NewManager(0, 1)
				m.UpdateConfig(cfg)
				drainEvents(m, 1)
				m.SetGroupStateForTesting(1, StatePrimary)

				now := time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)
				mon := NewMonitor(m, cfg.RedundancyGroups)
				injectFakeNl(mon)
				mon.FailThreshold = 3
				mon.PassThreshold = 3
				mon.HoldDown = 5 * time.Second
				mon.nowFunc = func() time.Time { return now }

				var calls atomic.Int32
				if useRealProbeICMP {
					mon.icmpDialer = func(network, src string) (icmpConn, error) {
						calls.Add(1)
						return &deviceBoundICMPConn{icmpConn: &mockICMPConn{reachable: false}}, nil
					}
				} else {
					mon.probeFn = func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
						calls.Add(1)
						return false, true
					}
				}

				// Phase 1: primary measures real DOWN -> installs debt, weight 0.
				for range 3 {
					now = now.Add(time.Second)
					mon.poll()
				}
				if got := calls.Load(); got != 3 {
					t.Fatalf("%s: primary probe calls = %d, want 3", mode, got)
				}
				if w := m.GroupStates()[0].Weight; w != 0 {
					t.Fatalf("%s: primary weight after DOWN = %d, want 0", mode, w)
				}
				if len(m.GroupStates()[0].MonitorFails) == 0 {
					t.Fatalf("%s: primary MonitorFails empty after measured DOWN", mode)
				}

				// Phase 2: node demotes to secondary (no VIP, no secondary IP ->
				// canMeasure=false). Even though probeFn / icmpDialer still returns
				// completed failure if called, zero probes may launch and
				// releaseIPTargetState must clear the frozen DOWN debt once
				// hold-down elapses (#16734 + #19342).
				m.SetGroupStateForTesting(1, StateSecondary)
				calls.Store(0)
				now = now.Add(6 * time.Second) // past 5s hold-down
				mon.poll()

				if got := calls.Load(); got != 0 {
					t.Fatalf("%s: secondary launched %d probes after demotion, want 0 (#19342)", mode, got)
				}
				if w := m.GroupStates()[0].Weight; w != 255 {
					t.Fatalf("%s: demoted secondary weight after hold-down = %d, want 255 (#16734/#19342)", mode, w)
				}
				if fails := m.GroupStates()[0].MonitorFails; len(fails) != 0 {
					t.Fatalf("%s: demoted secondary MonitorFails = %v, want none (#16734/#19342)", mode, fails)
				}
				mon.mu.Lock()
				_, stateStillPresent := mon.ipState[ipMonitorKey{rgID: 1, address: "10.0.0.1"}]
				mon.mu.Unlock()
				if stateStillPresent {
					t.Fatalf("%s: ipState entry still present after releaseIPTargetState (#19342)", mode)
				}
			})
		}
	})
}

// TestIPMonitorActiveActiveMultiRGSkipsStandbyProbesPrimaryStillDemotes19342
// models an active/active two-RG cluster: node 0 is primary for RG1 (reth1.0,
// VIP 10.1.0.2) and secondary for RG2 (reth2.0, no secondary-ip-address), while
// live peer node 1 owns RG2. When another main-table route covers RG2's target
// so a wildcard probe would time out and return (false, true), RG1's failing
// primary probe still demotes RG1 to weight 0 while RG2 launches zero probes
// and stays promotable at weight 255.
func TestIPMonitorActiveActiveMultiRGSkipsStandbyProbesPrimaryStillDemotes19342(t *testing.T) {
	rg1 := boundRG19342(1, "reth1.0", "10.1.0.1", "")
	rg1.NodePriorities = map[int]int{0: 200, 1: 100}
	rg2 := boundRG19342(2, "reth2.0", "10.2.0.1", "")
	rg2.NodePriorities = map[int]int{0: 100, 1: 200}
	clusterCfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg1, rg2}}

	m0 := NewManager(0, 1)
	m0.UpdateConfig(clusterCfg)
	drainEvents(m0, 2)
	m1 := NewManager(1, 1)
	m1.UpdateConfig(clusterCfg)
	drainEvents(m1, 2)

	// Establish live two-node active/active election: node 0 owns RG1, node 1 owns RG2.
	for _, rgID := range []int{1, 2} {
		m0.SetGroupStateForTesting(rgID, StateSecondary)
		m1.SetGroupStateForTesting(rgID, StateSecondary)
	}
	for range 2 {
		m0.handlePeerHeartbeat(m1.buildHeartbeat())
		m1.handlePeerHeartbeat(m0.buildHeartbeat())
		drainEvents(m0, 4)
		drainEvents(m1, 4)
	}
	if !m0.IsLocalPrimary(1) || m0.IsLocalPrimary(2) {
		t.Fatalf("precondition: node0 primary(rg1)=%v primary(rg2)=%v, want true/false",
			m0.IsLocalPrimary(1), m0.IsLocalPrimary(2))
	}

	now := time.Date(2026, 12, 8, 2, 0, 0, 0, time.UTC)
	mon := NewMonitor(m0, clusterCfg.RedundancyGroups)
	mon.SetConfig(activeActiveConfig19342())
	injectFakeNl(mon)
	mon.FailThreshold = 3
	mon.PassThreshold = 3
	mon.HoldDown = 5 * time.Second
	mon.nowFunc = func() time.Time { return now }

	var mu sync.Mutex
	var dialedSrcs []string
	mon.icmpDialer = func(network, src string) (icmpConn, error) {
		mu.Lock()
		dialedSrcs = append(dialedSrcs, src)
		mu.Unlock()
		return &deviceBoundICMPConn{icmpConn: &mockICMPConn{reachable: false}}, nil
	}

	// Cycles 1..3: RG1 is primary (canMeasure=true, src=10.1.0.2) and fails
	// reachability -> hits FailThreshold=3 and demotes RG1 to weight 0 /
	// secondary while RG2 stays standby with zero probes launched.
	for range 3 {
		now = now.Add(time.Second)
		mon.poll()
	}
	// Cycles 4..5: both RG1 (now demoted secondary) and RG2 (standby) are
	// unmeasurable -> zero additional sockets dialed.
	for range 2 {
		now = now.Add(time.Second)
		mon.poll()
	}

	mu.Lock()
	gotSrcs := append([]string(nil), dialedSrcs...)
	mu.Unlock()
	if len(gotSrcs) != 3 {
		t.Fatalf("dialed %d sockets across 5 cycles (srcs=%v), want exactly 3 (RG1 while primary only, 0 for standby RG2 or demoted RG1)", len(gotSrcs), gotSrcs)
	}
	for i, src := range gotSrcs {
		if src != "10.1.0.2" {
			t.Fatalf("dial[%d] src = %q, want 10.1.0.2 (RG1 VIP; standby RG2 must never dial wildcard)", i, src)
		}
	}

	weights := make(map[int]int)
	fails := make(map[int][]string)
	for _, st := range m0.GroupStates() {
		weights[st.GroupID] = st.Weight
		fails[st.GroupID] = st.MonitorFails
	}
	if weights[1] != 0 || len(fails[1]) == 0 {
		t.Fatalf("primary RG1 weight=%d fails=%v, want weight=0 with debt installed (primary control)", weights[1], fails[1])
	}
	if weights[2] != 255 || len(fails[2]) != 0 {
		t.Fatalf("standby RG2 weight=%d fails=%v, want weight=255 with no debt (#19342)", weights[2], fails[2])
	}
}

// TestIPMonitorSecondaryWithInstalledSourceStillProbesAndDemotes19342 is the
// positive control for measurable secondaries: when secondary-ip-address is
// installed on the target device (canMeasure=true), probes still launch from
// that source and failing targets install debt; when netlink lookup is
// inconclusive, canMeasure stays true and aborts remain neutral (#17759).
func TestIPMonitorSecondaryWithInstalledSourceStillProbesAndDemotes19342(t *testing.T) {
	t.Run("installed secondary-ip probes and demotes on unreachable target", func(t *testing.T) {
		rg := boundRG19342(1, "reth0.0", "10.0.0.1", "10.0.0.3")
		m, mon := newSecondaryMonitor19342(t, rg, newSourceAddressNlHandle17759(true))

		var mu sync.Mutex
		var dialedSrcs []string
		mon.icmpDialer = func(network, src string) (icmpConn, error) {
			mu.Lock()
			dialedSrcs = append(dialedSrcs, src)
			mu.Unlock()
			return &deviceBoundICMPConn{icmpConn: &mockICMPConn{reachable: false}}, nil
		}

		for range 5 {
			mon.poll()
		}
		mu.Lock()
		gotSrcs := append([]string(nil), dialedSrcs...)
		mu.Unlock()
		if len(gotSrcs) != 5 {
			t.Fatalf("installed-secondary dial count = %d, want 5", len(gotSrcs))
		}
		for i, src := range gotSrcs {
			if src != "10.0.0.3" {
				t.Fatalf("dial[%d] src = %q, want 10.0.0.3", i, src)
			}
		}
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("installed-secondary weight after unreachable target = %d, want 0", w)
		}
		if len(m.GroupStates()[0].MonitorFails) == 0 {
			t.Fatal("installed-secondary MonitorFails empty after unreachable target")
		}
	})

	t.Run("inconclusive netlink lookup still probes and stays neutral on abort", func(t *testing.T) {
		rg := boundRG19342(1, "reth0.0", "10.0.0.1", "10.0.0.3")
		cfg := &config.ClusterConfig{RedundancyGroups: []*config.RedundancyGroup{rg}}
		m := NewManager(1, 1)
		m.UpdateConfig(cfg)
		drainEvents(m, 1)
		m.SetGroupStateForTesting(1, StatePrimary)

		nlh := newSourceAddressNlHandle17759(false)
		nlh.addressListErr = errors.New("temporary netlink error")
		mon := NewMonitor(m, cfg.RedundancyGroups)
		mon.nlHandle = nlh
		setNoDampening(mon)

		var secondaryProbes atomic.Int32
		primary := true
		mon.probeFn = func(context.Context, *config.IPMonitorTarget, string, string) (bool, bool) {
			if primary {
				return false, true
			}
			secondaryProbes.Add(1)
			return false, false
		}
		for range 3 {
			mon.poll()
		}
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("setup primary weight = %d, want 0", w)
		}

		m.SetGroupStateForTesting(1, StateSecondary)
		primary = false
		for range 3 {
			mon.poll()
		}
		if got := secondaryProbes.Load(); got != 3 {
			t.Fatalf("inconclusive-lookup secondary probe calls = %d, want 3", got)
		}
		if w := m.GroupStates()[0].Weight; w != 0 {
			t.Fatalf("inconclusive-lookup secondary weight = %d, want 0 (must stay neutral)", w)
		}
	})
}

// TestProbeIPTargetsSkipsUnmeasurableAndPreservesIndexOrder19342 directly pins
// probeIPTargets: unmeasurable tasks invoke zero probes while measurable tasks
// execute and land at their exact original indices.
func TestProbeIPTargetsSkipsUnmeasurableAndPreservesIndexOrder19342(t *testing.T) {
	mon := NewMonitor(nil, nil)
	var mu sync.Mutex
	probed := make(map[string]int)
	mon.probeFn = func(_ context.Context, target *config.IPMonitorTarget, _ string, _ string) (bool, bool) {
		mu.Lock()
		probed[target.Address]++
		mu.Unlock()
		return target.Address == "10.0.0.2", true
	}

	tasks := []ipProbeTask{
		{target: &config.IPMonitorTarget{Address: "10.0.0.1"}, rgID: 1, canMeasure: false},
		{target: &config.IPMonitorTarget{Address: "10.0.0.2"}, rgID: 2, canMeasure: true},
		{target: &config.IPMonitorTarget{Address: "10.0.0.3"}, rgID: 3, canMeasure: false},
		{target: &config.IPMonitorTarget{Address: "10.0.0.4"}, rgID: 4, canMeasure: true},
	}

	results := mon.probeIPTargets(context.Background(), tasks)
	if len(results) != len(tasks) {
		t.Fatalf("len(results) = %d, want %d", len(results), len(tasks))
	}
	if results[0] != (ipProbeResult{}) {
		t.Fatalf("results[0] (unmeasurable) = %+v, want zero", results[0])
	}
	if !results[1].completed || !results[1].reachable {
		t.Fatalf("results[1] (measurable reachable) = %+v, want {reachable:true completed:true}", results[1])
	}
	if results[2] != (ipProbeResult{}) {
		t.Fatalf("results[2] (unmeasurable) = %+v, want zero", results[2])
	}
	if !results[3].completed || results[3].reachable {
		t.Fatalf("results[3] (measurable unreachable) = %+v, want {reachable:false completed:true}", results[3])
	}
	if probed["10.0.0.1"] != 0 || probed["10.0.0.3"] != 0 {
		t.Fatalf("unmeasurable targets were probed: %v", probed)
	}
	if probed["10.0.0.2"] != 1 || probed["10.0.0.4"] != 1 {
		t.Fatalf("measurable targets probe counts = %v, want 1 each", probed)
	}

	// All-unmeasurable slice returns zero results with zero probes launched.
	allUnmeasurable := []ipProbeTask{
		{target: &config.IPMonitorTarget{Address: "10.0.0.10"}, rgID: 1, canMeasure: false},
		{target: &config.IPMonitorTarget{Address: "10.0.0.11"}, rgID: 2, canMeasure: false},
	}
	resAll := mon.probeIPTargets(context.Background(), allUnmeasurable)
	if len(resAll) != 2 || resAll[0] != (ipProbeResult{}) || resAll[1] != (ipProbeResult{}) {
		t.Fatalf("all-unmeasurable results = %+v, want two zero results", resAll)
	}
	if probed["10.0.0.10"] != 0 || probed["10.0.0.11"] != 0 {
		t.Fatalf("all-unmeasurable targets were probed: %v", probed)
	}
}
