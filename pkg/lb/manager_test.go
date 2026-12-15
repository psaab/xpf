package lb

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func testLBConfig() *config.LoadBalancerConfig {
	return &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true, TargetPort: 8443},
					{Address: "10.0.1.12", Weight: 100, HasWeight: true, TargetPort: 8443},
				},
			},
			"dns6": {
				Name:        "dns6",
				Address:     "2001:db8:2::53",
				Protocol:    "udp",
				Port:        53,
				Mode:        "dsr-encap",
				EncapSource: "2001:db8:fe::1",
				Backends: []*config.LoadBalancerBackend{
					{Address: "2001:db8:be::1", Weight: 50, HasWeight: true},
				},
			},
		},
	}
}

func TestManagerHealthAgentLeaseExpiryFallbackAndDrain(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	var pushes []Program
	stats := &DataplaneStats{
		DNATSessionsActive: 42,
		VIPs: []DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 8443, Packets: 1200, Bytes: 96000, Connections: 15},
				},
			},
		},
	}

	mgr := New(
		func(p Program) error {
			pushes = append(pushes, p)
			return nil
		},
		func() (*DataplaneStats, error) { return stats, nil },
	)
	mgr.nowFn = func() time.Time { return now }

	if err := mgr.SetConfig(testLBConfig()); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if len(pushes) != 1 {
		t.Fatalf("expected 1 push on SetConfig, got %d", len(pushes))
	}
	st := mgr.State()
	if !st.Enabled || st.DNATSessionsActive != 42 || len(st.VIPs) != 2 {
		t.Fatalf("unexpected initial state: %+v", st)
	}
	// Static seeds active initially.
	webVIP := findVIP(t, st, "web")
	if webVIP.Source != "static-seed" || len(webVIP.Backends) != 2 {
		t.Fatalf("expected static-seed with 2 backends, got %+v", webVIP)
	}
	if webVIP.Backends[0].Packets != 1200 || webVIP.Backends[0].Connections != 15 {
		t.Fatalf("expected dataplane stats merged, got %+v", webVIP.Backends[0])
	}

	// Register health agent with 10s TTL and sync live backends (draining 10.0.1.12).
	if err := mgr.RegisterAgent("hc-1", 10); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	if err := mgr.SyncBackends("hc-1", "web", []BackendInput{
		{Address: "10.0.1.11", Weight: 100},
		{Address: "10.0.1.12", Weight: 0}, // graceful drain
		{Address: "10.0.1.13", Weight: 200},
	}); err != nil {
		t.Fatalf("SyncBackends: %v", err)
	}
	if len(pushes) != 2 {
		t.Fatalf("expected 2 pushes after SyncBackends, got %d", len(pushes))
	}
	// Re-syncing identical set must coalesce (no redundant dataplane push!).
	now = now.Add(5 * time.Second)
	if err := mgr.SyncBackends("hc-1", "web", []BackendInput{
		{Address: "10.0.1.13", Weight: 200},
		{Address: "10.0.1.11", Weight: 100},
		{Address: "10.0.1.12", Weight: 0},
	}); err != nil {
		t.Fatalf("SyncBackends idempotent: %v", err)
	}
	if len(pushes) != 2 {
		t.Fatalf("identical backend sync must not re-push dataplane, got %d pushes", len(pushes))
	}

	st = mgr.State()
	webVIP = findVIP(t, st, "web")
	if webVIP.Source != "health-agent" || len(webVIP.Backends) != 3 {
		t.Fatalf("expected health-agent source with 3 backends, got %+v", webVIP)
	}
	// TargetPort 8443 inherited from static seed for 10.0.1.11, and 10.0.1.12 is drained.
	if webVIP.Backends[0].TargetPort != 8443 {
		t.Fatalf("expected inherited target-port 8443, got %d", webVIP.Backends[0].TargetPort)
	}
	if !webVIP.Backends[1].Drained || webVIP.Backends[1].Weight != 0 {
		t.Fatalf("expected 10.0.1.12 drained, got %+v", webVIP.Backends[1])
	}

	// Lease was refreshed at t+5s with 10s TTL (expires at t+15s).
	// At t+14s, agent is still alive.
	if n := mgr.ExpireAt(now.Add(9 * time.Second)); n != 0 {
		t.Fatalf("expected 0 expired before deadline, got %d", n)
	}
	// At t+16s, lease expires -> auto-withdraw + fail-safe fallback to static seeds!
	if n := mgr.ExpireAt(now.Add(11 * time.Second)); n != 1 {
		t.Fatalf("expected 1 expired after deadline, got %d", n)
	}
	if len(pushes) != 3 {
		t.Fatalf("expected dataplane push after expiry fallback, got %d", len(pushes))
	}
	st = mgr.State()
	if st.AgentsActive != 0 {
		t.Fatalf("expected 0 active agents, got %d", st.AgentsActive)
	}
	webVIP = findVIP(t, st, "web")
	if webVIP.Source != "static-seed" || len(webVIP.Backends) != 2 {
		t.Fatalf("expected clean fallback to 2 static seeds, got %+v", webVIP)
	}
}

func TestManagerValidationErrors(t *testing.T) {
	mgr := New(nil, nil)
	if err := mgr.SetConfig(testLBConfig()); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}
	if err := mgr.RegisterAgent("hc-1", 30); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	// Unknown VIP -> VIPNotFoundError (maps to 404).
	err := mgr.SyncBackends("hc-1", "does-not-exist", []BackendInput{{Address: "10.0.0.1", Weight: 100}})
	var vipNF *VIPNotFoundError
	if !errors.As(err, &vipNF) {
		t.Fatalf("expected VIPNotFoundError, got %v", err)
	}
	// Family mismatch: IPv6 backend on IPv4 VIP.
	if err := mgr.SyncBackends("hc-1", "web", []BackendInput{{Address: "2001:db8::1", Weight: 100}}); err == nil {
		t.Fatalf("expected family mismatch error")
	}
	// Unregister unknown agent -> AgentNotFoundError.
	err = mgr.UnregisterAgent("missing")
	var agentNF *AgentNotFoundError
	if !errors.As(err, &agentNF) {
		t.Fatalf("expected AgentNotFoundError, got %v", err)
	}
	// Invalid agent names (dot segments, spaces, slashes).
	for _, bad := range []string{"", ".", "..", " a", "a ", "a/b", "a@b"} {
		if err := mgr.RegisterAgent(bad, 30); err == nil {
			t.Fatalf("expected invalid agent name %q to be rejected", bad)
		}
	}
	// SyncBackends for unknown agent returns AgentNotFoundError.
	err = mgr.SyncBackends("unknown-agent", "web", nil)
	if !errors.As(err, &agentNF) {
		t.Fatalf("expected AgentNotFoundError on unknown SyncBackends, got %v", err)
	}
}

func TestManagerPushFailureRetryExpiredLeaseAndStatsError(t *testing.T) {
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	failPush := true
	pushAttempts := 0
	mgr := New(
		func(p Program) error {
			pushAttempts++
			if failPush {
				return errors.New("socket broken")
			}
			return nil
		},
		func() (*DataplaneStats, error) {
			return nil, errors.New("helper unreachable")
		},
	)
	mgr.nowFn = func() time.Time { return now }

	// SetConfig returns DataplanePushError when push fails and MUST NOT commit lastDigest.
	err := mgr.SetConfig(testLBConfig())
	var pushErr *DataplanePushError
	if !errors.As(err, &pushErr) {
		t.Fatalf("expected DataplanePushError, got %v", err)
	}
	if pushAttempts != 1 {
		t.Fatalf("expected 1 push attempt, got %d", pushAttempts)
	}
	// State() marks DataplaneStatsOK=false on stats RPC error.
	if st := mgr.State(); st.DataplaneStatsOK {
		t.Fatalf("expected DataplaneStatsOK=false when statsFn errors")
	}

	// Once push recovers, ExpireAt retries pending sync!
	failPush = false
	mgr.ExpireAt(now)
	if pushAttempts != 2 {
		t.Fatalf("expected ExpireAt to retry previously failed push, got %d attempts", pushAttempts)
	}

	// Expired lease is rejected by SyncBackends with AgentNotFoundError.
	if err := mgr.RegisterAgent("expiring", 10); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	now = now.Add(15 * time.Second)
	err = mgr.SyncBackends("expiring", "web", []BackendInput{{Address: "10.0.1.11", Weight: 100}})
	var agentNF *AgentNotFoundError
	if !errors.As(err, &agentNF) {
		t.Fatalf("expected AgentNotFoundError for expired lease, got %v", err)
	}
}

func TestManagerFailedUpdateWithdrawalReplaysOnlyA19717(t *testing.T) {
	now := time.Date(2026, 12, 14, 21, 0, 0, 0, time.UTC)

	// Simulate userspace.Manager.SyncLB caching the latest payload BEFORE helper I/O
	// and replaying it on status-poll retry or helper restart.
	var (
		failRPC      bool
		cachedProg   *Program
		cachePending bool
		applied      []Program
		syncCalls    []Program
	)
	pushFn := func(p Program) error {
		cp := p
		syncCalls = append(syncCalls, cp)
		cachedProg = &cp
		cachePending = true
		if failRPC {
			return errors.New("helper rpc timeout")
		}
		cachePending = false
		applied = append(applied, cp)
		return nil
	}
	statusRetry := func() {
		if cachePending && cachedProg != nil && !failRPC {
			cachePending = false
			applied = append(applied, *cachedProg)
		}
	}
	helperRestartReplay := func() {
		if cachedProg != nil && !failRPC {
			cachePending = false
			applied = append(applied, *cachedProg)
		}
	}

	mgr := New(pushFn, nil)
	mgr.nowFn = func() time.Time { return now }

	// 1. Acknowledge initial static-seed program A.
	if err := mgr.SetConfig(testLBConfig()); err != nil {
		t.Fatalf("SetConfig(A): %v", err)
	}
	digestA := programDigest(mgr.EffectiveProgram())
	if len(syncCalls) != 1 || len(applied) != 1 {
		t.Fatalf("expected 1 initial push/apply, got sync=%d applied=%d", len(syncCalls), len(applied))
	}

	// 2. Register agent and attempt update B which fails at helper RPC (leaving B cached).
	if err := mgr.RegisterAgent("hc-1", 30); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	failRPC = true
	err := mgr.SyncBackends("hc-1", "web", []BackendInput{
		{Address: "10.0.1.99", Weight: 100},
	})
	var pushErr *DataplanePushError
	if !errors.As(err, &pushErr) {
		t.Fatalf("expected DataplanePushError on failed B push, got %v", err)
	}
	if cachedProg == nil || programDigest(*cachedProg) == digestA || !cachePending {
		t.Fatalf("expected downstream cache to hold pending B after failed push")
	}

	// 3. Withdraw B (restoring desired program A) after helper recovers.
	//    Manager MUST push A despite A matching the pre-B acknowledged digest.
	failRPC = false
	if err := mgr.SyncBackends("hc-1", "web", nil); err != nil {
		t.Fatalf("withdraw B -> A: %v", err)
	}
	if len(syncCalls) != 3 {
		t.Fatalf("expected withdrawal to force SyncLB(A) (3 total calls), got %d", len(syncCalls))
	}
	if got := programDigest(*cachedProg); got != digestA {
		t.Fatalf("downstream cache must hold A after withdrawal, got %s", got)
	}
	statusRetry()
	helperRestartReplay()
	for i, p := range applied {
		if programDigest(p) != digestA {
			t.Fatalf("applied[%d] replayed withdrawn program B instead of A: %+v", i, p)
		}
	}

	// 4. Repeat when withdrawal A ALSO fails at RPC: downstream cache must still
	//    be overwritten with A so status retry / restart / ExpireAt replay ONLY A.
	failRPC = true
	if err := mgr.SyncBackends("hc-1", "web", []BackendInput{
		{Address: "10.0.1.88", Weight: 100},
	}); !errors.As(err, &pushErr) {
		t.Fatalf("expected DataplanePushError on second B push, got %v", err)
	}
	if err := mgr.SyncBackends("hc-1", "web", nil); !errors.As(err, &pushErr) {
		t.Fatalf("expected DataplanePushError on failing withdrawal A, got %v", err)
	}
	if got := programDigest(*cachedProg); got != digestA {
		t.Fatalf("failing withdrawal must still overwrite downstream cache with A, got %s", got)
	}
	failRPC = false
	statusRetry()
	helperRestartReplay()
	mgr.ExpireAt(now)
	for i, p := range applied {
		if programDigest(p) != digestA {
			t.Fatalf("post-recovery applied[%d] replayed withdrawn B instead of A: %+v", i, p)
		}
	}
}

func TestManagerTiedAgentWeightsDeterministicMetadata19718(t *testing.T) {
	setup := func(reverse bool) (*Manager, *int) {
		pushes := 0
		mgr := New(func(Program) error {
			pushes++
			return nil
		}, nil)
		if err := mgr.SetConfig(testLBConfig()); err != nil {
			t.Fatalf("SetConfig: %v", err)
		}
		type spec struct {
			name string
			in   BackendInput
		}
		agents := []spec{
			{
				name: "agent-a",
				in:   BackendInput{Address: "10.0.1.50", Weight: 100, TargetPort: 9443, MAC: "02:00:00:00:00:22"},
			},
			{
				name: "agent-b",
				in:   BackendInput{Address: "10.0.1.50", Weight: 100, TargetPort: 8443, MAC: "02:00:00:00:00:11"},
			},
			{
				name: "agent-c",
				in:   BackendInput{Address: "10.0.1.50", Weight: 100, TargetPort: 8443, MAC: "02:00:00:00:00:09"},
			},
		}
		if reverse {
			for i, j := 0, len(agents)-1; i < j; i, j = i+1, j-1 {
				agents[i], agents[j] = agents[j], agents[i]
			}
		}
		for _, a := range agents {
			if err := mgr.RegisterAgent(a.name, 30); err != nil {
				t.Fatalf("RegisterAgent(%s): %v", a.name, err)
			}
			if err := mgr.SyncBackends(a.name, "web", []BackendInput{a.in}); err != nil {
				t.Fatalf("SyncBackends(%s): %v", a.name, err)
			}
		}
		return mgr, &pushes
	}

	mgrFwd, pushesFwd := setup(false)
	mgrRev, _ := setup(true)

	wantProg := mgrFwd.EffectiveProgram()
	wantDigest := programDigest(wantProg)
	if wantDigest != programDigest(mgrRev.EffectiveProgram()) {
		t.Fatalf("reversed agent insertion produced different program:\nfwd=%s\nrev=%s",
			wantDigest, programDigest(mgrRev.EffectiveProgram()))
	}

	// Verify canonical tie-break winner: lowest TargetPort (8443), then lowest MAC (02:00:00:00:00:09).
	var gotBackend ProgramBackend
	for _, v := range wantProg.VIPs {
		if v.Name == "web" && len(v.Backends) == 1 {
			gotBackend = v.Backends[0]
		}
	}
	if gotBackend.TargetPort != 8443 || gotBackend.MAC != "02:00:00:00:00:09" {
		t.Fatalf("unexpected canonical tie-break winner: %+v", gotBackend)
	}

	// Repeat 50 reads across Program, State, and no-op syncs to catch map-order flapping.
	beforePushes := *pushesFwd
	for i := 0; i < 50; i++ {
		if d := programDigest(mgrFwd.EffectiveProgram()); d != wantDigest {
			t.Fatalf("iteration %d: EffectiveProgram digest drifted:\nwant=%s\ngot =%s", i, wantDigest, d)
		}
		st := mgrFwd.State()
		web := findVIP(t, st, "web")
		if len(web.Backends) != 1 || web.Backends[0].TargetPort != 8443 {
			t.Fatalf("iteration %d: State() disagreed with EffectiveProgram: %+v", i, web.Backends)
		}
		if err := mgrFwd.syncProgram(false); err != nil {
			t.Fatalf("iteration %d: syncProgram: %v", i, err)
		}
	}
	if *pushesFwd != beforePushes {
		t.Fatalf("expected 0 redundant pushes on unchanged tied agents, got %d", *pushesFwd-beforePushes)
	}
}

func TestManagerCommittedSeedChangesReflectUnderLiveAgent19719(t *testing.T) {
	now := time.Date(2026, 12, 14, 21, 0, 0, 0, time.UTC)
	var pushes []Program
	mgr := New(func(p Program) error {
		pushes = append(pushes, p)
		return nil
	}, nil)
	mgr.nowFn = func() time.Time { return now }
	mgr.SetIfIndexResolver(func(ifname string) int32 {
		switch ifname {
		case "eth1":
			return 11
		case "eth2":
			return 22
		default:
			return 0
		}
	})

	cfgV1 := &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true, TargetPort: 8443, MAC: "02:00:00:00:00:11", Interface: "eth1"},
					{Address: "10.0.1.12", Weight: 100, HasWeight: true, TargetPort: 8443, MAC: "02:00:00:00:00:12", Interface: "eth1"},
				},
			},
		},
	}
	if err := mgr.SetConfig(cfgV1); err != nil {
		t.Fatalf("SetConfig(v1): %v", err)
	}
	if err := mgr.RegisterAgent("hc-1", 30); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	// Agent omits TargetPort/MAC on 10.0.1.11 (inherits from seed),
	// and supplies explicit TargetPort/MAC overrides on 10.0.1.12.
	if err := mgr.SyncBackends("hc-1", "web", []BackendInput{
		{Address: "10.0.1.11", Weight: 100},
		{Address: "10.0.1.12", Weight: 100, TargetPort: 7443, MAC: "02:aa:bb:cc:dd:ee"},
	}); err != nil {
		t.Fatalf("SyncBackends: %v", err)
	}

	// Keepalive-only lease renewal without re-syncing backends.
	now = now.Add(15 * time.Second)
	if err := mgr.RegisterAgent("hc-1", 30); err != nil {
		t.Fatalf("RegisterAgent keepalive: %v", err)
	}

	// Operator commits updated seed port, MAC, and interface during the live lease.
	pushesBefore := len(pushes)
	cfgV2 := &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true, TargetPort: 9443, MAC: "02:00:00:00:00:91", Interface: "eth2"},
					{Address: "10.0.1.12", Weight: 100, HasWeight: true, TargetPort: 9443, MAC: "02:00:00:00:00:92", Interface: "eth2"},
				},
			},
		},
	}
	if err := mgr.SetConfig(cfgV2); err != nil {
		t.Fatalf("SetConfig(v2): %v", err)
	}
	if len(pushes) != pushesBefore+1 {
		t.Fatalf("expected committed seed change to push updated program, pushes=%d->%d", pushesBefore, len(pushes))
	}

	prog := pushes[len(pushes)-1]
	if len(prog.VIPs) != 1 || len(prog.VIPs[0].Backends) != 2 {
		t.Fatalf("unexpected program after seed change: %+v", prog)
	}
	be11 := prog.VIPs[0].Backends[0]
	be12 := prog.VIPs[0].Backends[1]
	if be11.Address != "10.0.1.11" || be11.TargetPort != 9443 || be11.MAC != "02:00:00:00:00:91" || be11.EgressIfIndex != 22 {
		t.Fatalf("omitted agent fields must inherit updated seed immediately, got %+v", be11)
	}
	if be12.Address != "10.0.1.12" || be12.TargetPort != 7443 || be12.MAC != "02:aa:bb:cc:dd:ee" || be12.EgressIfIndex != 22 {
		t.Fatalf("explicit agent overrides must stay intact while seed interface updates, got %+v", be12)
	}

	// Removing static seed for 10.0.1.11 clears previously inherited seed metadata.
	cfgV3 := &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.12", Weight: 100, HasWeight: true, TargetPort: 9443, MAC: "02:00:00:00:00:92", Interface: "eth2"},
				},
			},
		},
	}
	if err := mgr.SetConfig(cfgV3); err != nil {
		t.Fatalf("SetConfig(v3): %v", err)
	}
	be11After := mgr.EffectiveProgram().VIPs[0].Backends[0]
	if be11After.TargetPort != 0 || be11After.MAC != "" || be11After.EgressIfIndex != 0 {
		t.Fatalf("removing static seed must clear previously inherited fields, got %+v", be11After)
	}
}

func TestManagerVIPFamilyChangePrunesIncompatibleOverlay19720(t *testing.T) {
	// Enforce the exact userspace-dp whole-program family-match invariant.
	var lastPushed Program
	mgr := New(func(p Program) error {
		for _, v := range p.VIPs {
			va, err := netip.ParseAddr(v.Address)
			if err != nil {
				return err
			}
			va = va.Unmap()
			for _, b := range v.Backends {
				ba, err := netip.ParseAddr(b.Address)
				if err != nil {
					return err
				}
				if ba.Unmap().Is4() != va.Is4() {
					return errors.New("VIP backend family mismatch")
				}
			}
		}
		lastPushed = p
		return nil
	}, nil)

	cfgV4 := &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true},
				},
			},
			"api": {
				Name:     "api",
				Address:  "203.0.113.20",
				Protocol: "tcp",
				Port:     8080,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.2.21", Weight: 100, HasWeight: true},
				},
			},
		},
	}
	if err := mgr.SetConfig(cfgV4); err != nil {
		t.Fatalf("SetConfig(v4): %v", err)
	}
	if err := mgr.RegisterAgent("hc-1", 30); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	if err := mgr.SyncBackends("hc-1", "web", []BackendInput{
		{Address: "10.0.1.50", Weight: 100},
	}); err != nil {
		t.Fatalf("SyncBackends(v4): %v", err)
	}

	// Change "web" from IPv4 -> IPv6 alongside an unrelated update to "api".
	// Incompatible IPv4 overlay on "web" MUST be pruned so the full program applies immediately.
	cfgV6 := &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "2001:db8:2::443",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "2001:db8:be::11", Weight: 100, HasWeight: true},
				},
			},
			"api": {
				Name:     "api",
				Address:  "203.0.113.20",
				Protocol: "tcp",
				Port:     8443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.2.22", Weight: 100, HasWeight: true},
				},
			},
		},
	}
	if err := mgr.SetConfig(cfgV6); err != nil {
		t.Fatalf("SetConfig(v4->v6) must prune incompatible overlay and apply: %v", err)
	}

	st := mgr.State()
	web := findVIP(t, st, "web")
	if web.Address != "2001:db8:2::443" || web.Source != "static-seed" || len(web.Backends) != 1 || web.Backends[0].Address != "2001:db8:be::11" {
		t.Fatalf("expected web to fall back to IPv6 static seed, got %+v", web)
	}
	api := findVIP(t, st, "api")
	if api.Port != 8443 || len(api.Backends) != 1 || api.Backends[0].Address != "10.0.2.22" {
		t.Fatalf("expected unrelated api VIP update to apply, got %+v", api)
	}
	agents := mgr.Agents()
	if len(agents) != 1 || agents[0].VIPs != 0 || agents[0].Backends != 0 {
		t.Fatalf("expected incompatible overlay pruned from agent accounting, got %+v", agents)
	}
	if len(lastPushed.VIPs) != 2 {
		t.Fatalf("expected full 2-VIP program pushed, got %+v", lastPushed)
	}

	// Reverse direction: sync IPv6 overlay on "web", then flip back to IPv4.
	if err := mgr.SyncBackends("hc-1", "web", []BackendInput{
		{Address: "2001:db8:be::99", Weight: 100},
	}); err != nil {
		t.Fatalf("SyncBackends(v6): %v", err)
	}
	if err := mgr.SetConfig(cfgV4); err != nil {
		t.Fatalf("SetConfig(v6->v4) must prune incompatible overlay and apply: %v", err)
	}
	webBack := findVIP(t, mgr.State(), "web")
	if webBack.Address != "203.0.113.10" || webBack.Source != "static-seed" || len(webBack.Backends) != 1 || webBack.Backends[0].Address != "10.0.1.11" {
		t.Fatalf("expected web to fall back to IPv4 static seed, got %+v", webBack)
	}
}

func TestManagerRegisterBetweenExpiryAndSweepDiscardsStaleOverlay19721(t *testing.T) {
	newSeeded := func() (*Manager, *time.Time, *[]Program) {
		now := time.Date(2026, 12, 14, 21, 0, 0, 0, time.UTC)
		var pushes []Program
		mgr := New(func(p Program) error {
			pushes = append(pushes, p)
			return nil
		}, nil)
		mgr.nowFn = func() time.Time { return now }
		if err := mgr.SetConfig(testLBConfig()); err != nil {
			t.Fatalf("SetConfig: %v", err)
		}
		if err := mgr.RegisterAgent("hc-1", 10); err != nil {
			t.Fatalf("RegisterAgent: %v", err)
		}
		if err := mgr.SyncBackends("hc-1", "web", []BackendInput{
			{Address: "10.0.1.77", Weight: 100},
		}); err != nil {
			t.Fatalf("SyncBackends: %v", err)
		}
		return mgr, &now, &pushes
	}

	// Case A: Agent re-registers AFTER lease deadline (t+11s) but BEFORE sweep runs.
	mgrBefore, nowBefore, pushesBefore := newSeeded()
	// Live keepalive before expiry (t+5s) must retain overlay and not push.
	*nowBefore = nowBefore.Add(5 * time.Second)
	if err := mgrBefore.RegisterAgent("hc-1", 10); err != nil {
		t.Fatalf("live RegisterAgent keepalive: %v", err)
	}
	if len(*pushesBefore) != 2 {
		t.Fatalf("live keepalive must not push, got %d pushes", len(*pushesBefore))
	}
	if got := findVIP(t, mgrBefore.State(), "web").Source; got != "health-agent" {
		t.Fatalf("live keepalive must preserve overlay, got source=%q", got)
	}

	// Now advance past the refreshed deadline (t+16s > t+15s) WITHOUT running ExpireAt.
	*nowBefore = nowBefore.Add(11 * time.Second)
	if err := mgrBefore.RegisterAgent("hc-1", 30); err != nil {
		t.Fatalf("post-expiry RegisterAgent before sweep: %v", err)
	}

	// Case B: Identical flow where ExpireAt sweeps BEFORE re-registration.
	mgrAfter, nowAfter, pushesAfter := newSeeded()
	*nowAfter = nowAfter.Add(11 * time.Second)
	if n := mgrAfter.ExpireAt(*nowAfter); n != 1 {
		t.Fatalf("expected 1 expired agent on sweep, got %d", n)
	}
	if err := mgrAfter.RegisterAgent("hc-1", 30); err != nil {
		t.Fatalf("post-sweep RegisterAgent: %v", err)
	}

	// Effective program, pushed program, State(), and Agents() must be identical.
	dBefore := programDigest(mgrBefore.EffectiveProgram())
	dAfter := programDigest(mgrAfter.EffectiveProgram())
	if dBefore != dAfter {
		t.Fatalf("re-register before sweep diverged from post-sweep:\nbefore=%s\nafter =%s", dBefore, dAfter)
	}
	if len(*pushesBefore) != 3 || len(*pushesAfter) != 3 {
		t.Fatalf("expected fallback push in both cases (3 pushes), got before=%d after=%d",
			len(*pushesBefore), len(*pushesAfter))
	}
	if programDigest((*pushesBefore)[2]) != programDigest((*pushesAfter)[2]) {
		t.Fatalf("pushed fallback programs differed")
	}

	webBefore := findVIP(t, mgrBefore.State(), "web")
	if webBefore.Source != "static-seed" || len(webBefore.Backends) != 2 {
		t.Fatalf("expected fallback to 2 static seeds after expired re-register, got %+v", webBefore)
	}
	agentsBefore := mgrBefore.Agents()
	if len(agentsBefore) != 1 || agentsBefore[0].VIPs != 0 || agentsBefore[0].Backends != 0 || agentsBefore[0].TTLSeconds != 30 {
		t.Fatalf("expected clean new agent incarnation with 0 stale backends, got %+v", agentsBefore)
	}
}

func TestManagerExpiredAgentSnapshotMaxAgentsReapAndRace19721(t *testing.T) {
	now := time.Date(2026, 12, 14, 21, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	var pushes []Program
	mgr := New(func(p Program) error {
		pushes = append(pushes, p)
		return nil
	}, nil)
	mgr.nowFn = curNow

	if err := mgr.SetConfig(testLBConfig()); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}

	// 1. Register MaxAgents (64) agents: agent-00 has 5s TTL + overlay, others have 60s TTL.
	for i := 0; i < MaxAgents; i++ {
		ttl := 60
		if i == 0 {
			ttl = 5
		}
		if err := mgr.RegisterAgent(fmt.Sprintf("agent-%02d", i), ttl); err != nil {
			t.Fatalf("RegisterAgent(%d): %v", i, err)
		}
	}
	if err := mgr.SyncBackends("agent-00", "web", []BackendInput{
		{Address: "10.0.1.77", Weight: 100},
	}); err != nil {
		t.Fatalf("SyncBackends(agent-00): %v", err)
	}

	// While all 64 are live, registering a 65th agent must fail with MaxAgents error.
	if err := mgr.RegisterAgent("agent-new", 30); err == nil {
		t.Fatalf("expected MaxAgents rejection while all 64 agents are live")
	}

	// Advance past agent-00's 5s TTL WITHOUT running ExpireAt:
	// snapshotEffectiveProgram / State must immediately ignore expired agent-00.
	mu.Lock()
	now = now.Add(6 * time.Second)
	mu.Unlock()

	st := mgr.State()
	if st.AgentsActive != MaxAgents-1 {
		t.Fatalf("expected %d live agents before sweep, got %d", MaxAgents-1, st.AgentsActive)
	}
	web := findVIP(t, st, "web")
	if web.Source != "static-seed" || len(web.Backends) != 2 {
		t.Fatalf("expired agent must not govern EffectiveProgram/State before sweep, got %+v", web)
	}

	// Registering a 65th agent now must reap expired agent-00 inline, succeed, and reconcile!
	pushesBefore := len(pushes)
	if err := mgr.RegisterAgent("agent-new", 30); err != nil {
		t.Fatalf("RegisterAgent after 1 agent expired must reap inline and succeed, got: %v", err)
	}
	if len(pushes) != pushesBefore+1 {
		t.Fatalf("inline reap of expired overlay must trigger reconciliation push, pushes=%d->%d", pushesBefore, len(pushes))
	}

	// 2. Concurrent expireNow / RegisterAgent / SyncBackends under -race (clock sampled under m.mu).
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			mgr.expireNow()
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = mgr.RegisterAgent("agent-new", 30)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			_ = mgr.SyncBackends("agent-new", "web", []BackendInput{{Address: "10.0.1.11", Weight: 100}})
		}
	}()
	wg.Wait()
}

func TestManagerBuildProgramDeduplicatesCanonicalVIPTuples19722(t *testing.T) {
	mgr := New(nil, nil)
	// Simulate a tolerant-loaded config containing duplicate canonical service tuples
	// (equivalent IPv6 spellings and IPv4-mapped IPv6 alias) plus distinct TCP/UDP services.
	err := mgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"a-v6": {
				Name:     "a-v6",
				Address:  "2001:0db8:0000::1",
				Protocol: "TCP",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "2001:db8:be::1", Weight: 100, HasWeight: true}},
			},
			"b-v6-dup": {
				Name:     "b-v6-dup",
				Address:  "2001:db8::1",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "2001:db8:be::2", Weight: 100, HasWeight: true}},
			},
			"c-v4": {
				Name:     "c-v4",
				Address:  "::ffff:203.0.113.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "10.0.1.11", Weight: 100, HasWeight: true}},
			},
			"d-v4-dup": {
				Name:     "d-v4-dup",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "10.0.1.12", Weight: 100, HasWeight: true}},
			},
			"e-dns-tcp": {
				Name:     "e-dns-tcp",
				Address:  "203.0.113.53",
				Protocol: "tcp",
				Port:     53,
				Mode:     "dnat",
			},
			"f-dns-udp": {
				Name:     "f-dns-udp",
				Address:  "203.0.113.53",
				Protocol: "udp",
				Port:     53,
				Mode:     "dnat",
			},
		},
	})
	if err != nil {
		t.Fatalf("SetConfig: %v", err)
	}

	prog := mgr.EffectiveProgram()
	if len(prog.VIPs) != 4 {
		t.Fatalf("expected 4 deduplicated VIPs (a-v6, c-v4, e-dns-tcp, f-dns-udp), got %d: %+v", len(prog.VIPs), prog.VIPs)
	}
	wantNames := []string{"a-v6", "c-v4", "e-dns-tcp", "f-dns-udp"}
	for i, want := range wantNames {
		if prog.VIPs[i].Name != want {
			t.Fatalf("prog.VIPs[%d].Name = %q, want %q (all=%+v)", i, prog.VIPs[i].Name, want, prog.VIPs)
		}
	}
	if prog.VIPs[0].Address != "2001:db8::1" || prog.VIPs[0].Protocol != "tcp" {
		t.Fatalf("expected canonicalized IPv6/protocol on a-v6, got %+v", prog.VIPs[0])
	}
	if prog.VIPs[1].Address != "203.0.113.10" {
		t.Fatalf("expected unmapped IPv4 on c-v4, got %+v", prog.VIPs[1])
	}
}

func findVIP(t *testing.T, st StateSnapshot, name string) VIPState {
	t.Helper()
	for _, v := range st.VIPs {
		if v.Name == name {
			return v
		}
	}
	t.Fatalf("VIP %q not found in state %+v", name, st)
	return VIPState{}
}
