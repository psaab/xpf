package lb

import (
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestStateJoinRejectsMismatchedVIPAndBackendTuples_19820 pins #19820:
//   - replacing a named VIP's port (80 -> 443), protocol, mode, address, or
//     backend target-port while the helper still returns the old program's
//     stats (including after a failed push) must NOT attach old counters to the
//     replacement service and must mark measurements unavailable rather than
//     zero or inherited
//   - once matching helper stats arrive, exact counters are attached
func TestStateJoinRejectsMismatchedVIPAndBackendTuples_19820(t *testing.T) {
	var failPush bool
	var curStats *DataplaneStats

	mgr := New(
		func(Program) error {
			if failPush {
				return errors.New("helper rpc failed")
			}
			return nil
		},
		func() (*DataplaneStats, error) { return curStats, nil },
	)

	cfgPort80 := &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true, TargetPort: 8080},
				},
			},
		},
	}
	if err := mgr.SetConfig(cfgPort80); err != nil {
		t.Fatalf("SetConfig(port80): %v", err)
	}
	curStats = &DataplaneStats{
		DNATSessionsActive: 14,
		VIPs: []DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 8080, Packets: 500, Bytes: 64000, Connections: 12},
				},
			},
		},
	}

	st80 := mgr.State()
	if !st80.DataplaneStatsOK || st80.DNATSessionsActive != 14 {
		t.Fatalf("port80 state = %+v, want stats OK with 14 sessions", st80)
	}
	if be := st80.VIPs[0].Backends[0]; be.StatsUnavailable || be.Packets != 500 || be.Bytes != 64000 || be.Connections != 12 {
		t.Fatalf("port80 backend = %+v, want exact 500/64000/12", be)
	}

	// Replace VIP "web" port 80 -> port 443 with a failed push so helper still serves port-80 stats.
	failPush = true
	cfgPort443 := &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true, TargetPort: 8443},
				},
			},
		},
	}
	if err := mgr.SetConfig(cfgPort443); err == nil {
		t.Fatal("expected failed push error for port443 replacement")
	}

	// State MUST mark measurements unavailable and NEVER attach port-80 counters to port-443.
	stMismatch := mgr.State()
	if stMismatch.DataplaneStatsOK {
		t.Fatalf("port443 with port80 helper stats reported DataplaneStatsOK=true, want false")
	}
	if stMismatch.DNATSessionsActive != 0 {
		t.Fatalf("mismatched DNATSessionsActive = %d, want 0 (unavailable)", stMismatch.DNATSessionsActive)
	}
	be := stMismatch.VIPs[0].Backends[0]
	if !be.StatsUnavailable || be.Packets != 0 || be.Bytes != 0 || be.Connections != 0 {
		t.Fatalf("port443 inherited or zero-attributed port80 stats: %+v", be)
	}

	// Also verify backend target-port mismatch on otherwise matching VIP tuple marks backend unavailable.
	failPush = false
	if err := mgr.SetConfig(cfgPort443); err != nil {
		t.Fatalf("SetConfig(port443 retry): %v", err)
	}
	curStats = &DataplaneStats{
		DNATSessionsActive: 3,
		VIPs: []DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 8080, Packets: 999, Bytes: 99900, Connections: 9},
				},
			},
		},
	}
	stTargetMismatch := mgr.State()
	if be2 := stTargetMismatch.VIPs[0].Backends[0]; !be2.StatsUnavailable || be2.Packets != 0 {
		t.Fatalf("backend target-port mismatch attributed old counters: %+v", be2)
	}

	// Once helper returns matching port-443 + target-port 8443 stats, exact counters appear.
	curStats = &DataplaneStats{
		DNATSessionsActive: 5,
		VIPs: []DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 8443, Packets: 77, Bytes: 8800, Connections: 4},
				},
			},
		},
	}
	stMatch := mgr.State()
	if !stMatch.DataplaneStatsOK || stMatch.DNATSessionsActive != 5 {
		t.Fatalf("matching port443 state = %+v, want stats OK with 5 sessions", stMatch)
	}
	if be3 := stMatch.VIPs[0].Backends[0]; be3.StatsUnavailable || be3.Packets != 77 || be3.Bytes != 8800 || be3.Connections != 4 {
		t.Fatalf("matching port443 backend = %+v, want exact 77/8800/4", be3)
	}

	// Mode mismatch (dnat -> dsr-l2) under same VIP name/addr/proto/port marks unavailable.
	curStats = &DataplaneStats{
		DNATSessionsActive: 5,
		VIPs: []DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dsr-l2",
				Backends: []DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 8443, Packets: 333, Bytes: 44400, Connections: 6},
				},
			},
		},
	}
	stModeMismatch := mgr.State()
	if stModeMismatch.DataplaneStatsOK || !stModeMismatch.VIPs[0].Backends[0].StatsUnavailable || stModeMismatch.VIPs[0].Backends[0].Packets != 0 {
		t.Fatalf("mode mismatch attributed stale stats: %+v", stModeMismatch)
	}

	// IPv6 non-canonical address spelling and uppercase protocol normalize and match cleanly.
	cfgV6 := &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web6": {
				Name:     "web6",
				Address:  "2001:0db8:0000::443",
				Protocol: "TCP",
				Port:     443,
				Mode:     "DNAT",
				Backends: []*config.LoadBalancerBackend{
					{Address: "2001:0db8:0000:be::0001", Weight: 100, HasWeight: true, TargetPort: 8443},
				},
			},
		},
	}
	if err := mgr.SetConfig(cfgV6); err != nil {
		t.Fatalf("SetConfig(web6): %v", err)
	}
	curStats = &DataplaneStats{
		DNATSessionsActive: 2,
		VIPs: []DataplaneVIPStat{
			{
				Name:     "web6",
				Address:  "2001:db8::443",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []DataplaneBackendStat{
					{Address: "2001:db8:0:be::1", TargetPort: 8443, Packets: 19, Bytes: 2048, Connections: 2},
				},
			},
		},
	}
	stV6 := mgr.State()
	if !stV6.DataplaneStatsOK || stV6.DNATSessionsActive != 2 {
		t.Fatalf("canonical IPv6/protocol join failed: %+v", stV6)
	}
	if beV6 := stV6.VIPs[0].Backends[0]; beV6.StatsUnavailable || beV6.Packets != 19 || beV6.Bytes != 2048 || beV6.Connections != 2 {
		t.Fatalf("canonical IPv6/protocol backend = %+v, want exact 19/2048/2", beV6)
	}
}

// TestFormatStateRendersUnavailableOnStatsFailureAndConfigFallback_19821 pins #19821:
//   - identical all-zero traffic values render numeric zeros when DataplaneStatsOK=true
//     and render "unavailable" when DataplaneStatsOK=false in both summary and detail views
//   - configured VIP/backend metadata (weights, target port, state, live count) stays visible
//   - StateFromConfig fallback and nil-statsFn Manager both produce unavailable measurements
func TestFormatStateRendersUnavailableOnStatsFailureAndConfigFallback_19821(t *testing.T) {
	base := StateSnapshot{
		Enabled:            true,
		DNATSessionsActive: 0,
		AgentsActive:       1,
		VIPs: []VIPState{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Source:   "static-seed",
				Backends: []BackendState{
					{Address: "10.0.1.11", Weight: 100, TargetPort: 8443, Packets: 0, Bytes: 0, Connections: 0},
				},
			},
		},
	}

	valid := base
	valid.DataplaneStatsOK = true
	validSummary := FormatState(valid, true)
	validDetail := FormatState(valid, false)
	if !strings.Contains(validSummary, "0 active DNAT session(s)") {
		t.Fatalf("valid zero summary missing numeric zero sessions:\n%s", validSummary)
	}
	if strings.Contains(validDetail, "unavailable") {
		t.Fatalf("valid zero detail must not render unavailable:\n%s", validDetail)
	}

	failed := base
	failed.DataplaneStatsOK = false
	failedSummary := FormatState(failed, true)
	failedDetail := FormatState(failed, false)
	if strings.Contains(failedSummary, "0 active DNAT session(s)") || !strings.Contains(failedSummary, "active DNAT sessions: unavailable") {
		t.Fatalf("failed summary misrepresented DNAT sessions as numeric zero:\n%s", failedSummary)
	}
	if !strings.Contains(failedSummary, "1/1 live") || !strings.Contains(failedSummary, "203.0.113.10") {
		t.Fatalf("failed summary dropped configured VIP/backend details:\n%s", failedSummary)
	}
	if strings.Contains(failedDetail, "0 active DNAT session(s)") || !strings.Contains(failedDetail, "active DNAT sessions: unavailable") {
		t.Fatalf("failed detail misrepresented DNAT sessions as numeric zero:\n%s", failedDetail)
	}
	if !strings.Contains(failedDetail, "unavailable") || !strings.Contains(failedDetail, "10.0.1.11") || !strings.Contains(failedDetail, "8443") || !strings.Contains(failedDetail, "active") {
		t.Fatalf("failed detail missing unavailable counters or preserved backend config:\n%s", failedDetail)
	}

	// Config-fallback path (no daemon/LB manager) renders unavailable, not zero.
	cfgFallback := StateFromConfig(testLBConfig())
	if cfgFallback.DataplaneStatsOK {
		t.Fatal("StateFromConfig must set DataplaneStatsOK=false")
	}
	fbDetail := FormatState(cfgFallback, false)
	if !strings.Contains(fbDetail, "active DNAT sessions: unavailable") || !strings.Contains(fbDetail, "unavailable") {
		t.Fatalf("StateFromConfig detail rendered numeric zeros instead of unavailable:\n%s", fbDetail)
	}

	// Nil statsFn Manager marks DataplaneStatsOK=false.
	mgr := New(nil, nil)
	if err := mgr.SetConfig(testLBConfig()); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if st := mgr.State(); st.DataplaneStatsOK {
		t.Fatal("Manager with nil statsFn must report DataplaneStatsOK=false")
	}
}

// TestStateSingleConsistentLeaseSnapshot_19822 pins #19822:
//   - pausing during interface resolution after State() snapshots a sole live
//     agent and unregistering (or expiring) that agent before State() resumes
//     must never return AgentsActive=0 alongside Source="health-agent"
func TestStateSingleConsistentLeaseSnapshot_19822(t *testing.T) {
	now := time.Date(2026, 12, 15, 6, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	curNow := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	mgr := New(nil, nil)
	mgr.nowFn = curNow
	cfg := &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true, Interface: "eth1"},
				},
			},
		},
	}
	if err := mgr.SetConfig(cfg); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if err := mgr.RegisterAgent("hc-sole", 30); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	if err := mgr.SyncBackends("hc-sole", "web", []BackendInput{
		{Address: "10.0.1.11", Weight: 100},
	}); err != nil {
		t.Fatalf("SyncBackends: %v", err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var paused atomic.Bool
	mgr.SetIfIndexResolver(func(ifname string) int32 {
		if paused.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return 7
	})

	stateCh := make(chan StateSnapshot, 1)
	go func() {
		stateCh <- mgr.State()
	}()

	<-entered
	// Unregister sole agent while State() is paused in interface resolution.
	if err := mgr.UnregisterAgent("hc-sole"); err != nil {
		t.Fatalf("UnregisterAgent while State paused: %v", err)
	}
	close(release)

	st := <-stateCh
	web := findVIP(t, st, "web")
	if web.Source == "health-agent" && st.AgentsActive == 0 {
		t.Fatalf("incompatible lease snapshots in one State response: AgentsActive=%d with Source=%q", st.AgentsActive, web.Source)
	}
	if st.AgentsActive != 1 || web.Source != "health-agent" {
		t.Fatalf("expected coherent pre-unregister snapshot (AgentsActive=1, health-agent), got AgentsActive=%d Source=%q", st.AgentsActive, web.Source)
	}

	// Next State() reflects the post-unregister coherent snapshot.
	stAfter := mgr.State()
	webAfter := findVIP(t, stAfter, "web")
	if stAfter.AgentsActive != 0 || webAfter.Source != "static-seed" {
		t.Fatalf("post-unregister snapshot = AgentsActive=%d Source=%q, want 0/static-seed", stAfter.AgentsActive, webAfter.Source)
	}

	// Also verify lease expiry during resolver pause cannot split AgentsActive from Source.
	if err := mgr.RegisterAgent("hc-exp", 10); err != nil {
		t.Fatalf("RegisterAgent(hc-exp): %v", err)
	}
	if err := mgr.SyncBackends("hc-exp", "web", []BackendInput{
		{Address: "10.0.1.11", Weight: 100},
	}); err != nil {
		t.Fatalf("SyncBackends(hc-exp): %v", err)
	}
	var expOnce sync.Once
	mgr.SetIfIndexResolver(func(ifname string) int32 {
		expOnce.Do(func() {
			nowMu.Lock()
			now = now.Add(20 * time.Second)
			nowMu.Unlock()
		})
		return 7
	})
	stExp := mgr.State()
	webExp := findVIP(t, stExp, "web")
	if webExp.Source == "health-agent" && stExp.AgentsActive == 0 {
		t.Fatalf("clock advance during resolver split lease snapshot: AgentsActive=%d Source=%q", stExp.AgentsActive, webExp.Source)
	}
	if stExp.AgentsActive != 1 || webExp.Source != "health-agent" {
		t.Fatalf("expected coherent single-clock snapshot (1/health-agent), got %d/%q", stExp.AgentsActive, webExp.Source)
	}
}
