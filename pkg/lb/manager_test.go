package lb

import (
	"errors"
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
				Name: "web",
				Backends: []DataplaneBackendStat{
					{Address: "10.0.1.11", Packets: 1200, Bytes: 96000, Connections: 15},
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
