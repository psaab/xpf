package lb

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func TestLBAgentReplicationPreservesDrainAndOriginalDeadlineAcrossFailover20174(t *testing.T) {
	baseTime := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	nowA := baseTime
	nowB := baseTime

	cfg := &config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "198.51.100.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.0.1", Weight: 100, HasWeight: true},
					{Address: "10.0.0.2", Weight: 100, HasWeight: true},
				},
			},
		},
	}

	var pushedB []Program
	mgrA := New(nil, nil)
	mgrA.nowFn = func() time.Time { return nowA }
	mgrB := New(func(p Program) error {
		pushedB = append(pushedB, p)
		return nil
	}, nil)
	mgrB.nowFn = func() time.Time { return nowB }

	if err := mgrA.SetConfig(cfg); err != nil {
		t.Fatalf("mgrA.SetConfig: %v", err)
	}
	if err := mgrB.SetConfig(cfg); err != nil {
		t.Fatalf("mgrB.SetConfig: %v", err)
	}

	// Wire replication A -> B (simulating HA fabric sync channel).
	var syncCount int
	mgrA.SetOnAgentStateChange(func(snap AgentSyncSnapshot) {
		syncCount++
		if err := mgrB.ImportPeerAgentState(snap); err != nil {
			t.Fatalf("mgrB.ImportPeerAgentState: %v", err)
		}
	})
	// B importing must NOT echo back to A (no ping-pong loop).
	var echoCount int
	mgrB.SetOnAgentStateChange(func(AgentSyncSnapshot) {
		echoCount++
	})

	// 1. Health agent registers on Node A (TTL=30s) and drains backend 10.0.0.2.
	if err := mgrA.RegisterAgent("hc-prod", 30); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	if err := mgrA.SyncBackends("hc-prod", "web", []BackendInput{
		{Address: "10.0.0.1", Weight: 100},
		{Address: "10.0.0.2", Weight: 0, Drain: true},
	}); err != nil {
		t.Fatalf("SyncBackends: %v", err)
	}
	if syncCount < 2 {
		t.Fatalf("expected replication callback on register+sync, got %d", syncCount)
	}
	if echoCount != 0 {
		t.Fatalf("peer import must not trigger reverse replication callback, got %d", echoCount)
	}

	// 2. Failover to Node B: B's effective program must exclude 10.0.0.2 (weight 0),
	// NOT fall back to static seed weight 100!
	progB := mgrB.EffectiveProgram()
	if len(progB.VIPs) != 1 || len(progB.VIPs[0].Backends) != 2 {
		t.Fatalf("unexpected mgrB program: %+v", progB)
	}
	for _, b := range progB.VIPs[0].Backends {
		if b.Address == "10.0.0.1" && b.Weight != 100 {
			t.Fatalf("mgrB 10.0.0.1 weight = %d, want 100", b.Weight)
		}
		if b.Address == "10.0.0.2" && b.Weight != 0 {
			t.Fatalf("mgrB resurrected drained backend 10.0.0.2 with weight %d (want 0)", b.Weight)
		}
	}

	// 3. Advance clock by 20s and re-export from A -> B: remaining lease must be
	// ~10s (original deadline baseTime+30s), NEVER re-extended to baseTime+50s!
	nowA = baseTime.Add(20 * time.Second)
	nowB = baseTime.Add(20 * time.Second)
	if err := mgrB.ImportPeerAgentState(mgrA.ExportLocalAgentState()); err != nil {
		t.Fatalf("re-import at +20s: %v", err)
	}
	// At +29s, drain is still active on B.
	nowB = baseTime.Add(29 * time.Second)
	if expired := mgrB.ExpireAt(nowB); expired != 0 {
		t.Fatalf("mgrB expired prematurely at +29s: %d", expired)
	}
	// At +31s (past original 30s deadline), B expires the replicated lease cleanly
	// back to static seeds without extending the lease.
	nowB = baseTime.Add(31 * time.Second)
	if expired := mgrB.ExpireAt(nowB); expired != 1 {
		t.Fatalf("mgrB did not expire replicated agent at original +31s deadline: expired=%d", expired)
	}
	progBExpired := mgrB.EffectiveProgram()
	for _, b := range progBExpired.VIPs[0].Backends {
		if b.Weight != 100 {
			t.Fatalf("expected static seed fallback weight 100 after expiry, got %+v", b)
		}
	}

	// 4. Local agent authority on B must never be clobbered by peer snapshot.
	if err := mgrB.RegisterAgent("hc-prod", 60); err != nil {
		t.Fatalf("mgrB local RegisterAgent: %v", err)
	}
	if err := mgrB.SyncBackends("hc-prod", "web", []BackendInput{
		{Address: "10.0.0.2", Weight: 100},
	}); err != nil {
		t.Fatalf("mgrB local SyncBackends: %v", err)
	}
	nowA = baseTime.Add(25 * time.Second)
	if err := mgrB.ImportPeerAgentState(mgrA.ExportLocalAgentState()); err != nil {
		t.Fatalf("mgrB ImportPeerAgentState over local agent: %v", err)
	}
	progBLocal := mgrB.EffectiveProgram()
	if len(progBLocal.VIPs[0].Backends) != 1 || progBLocal.VIPs[0].Backends[0].Address != "10.0.0.2" {
		t.Fatalf("peer snapshot overwrote live local agent on B: %+v", progBLocal.VIPs[0].Backends)
	}

	// 5. Pre-SetConfig VIP overlay retention: peer snapshot arrives BEFORE standby's
	// async configApplyLoop installs a newly added VIP; once SetConfig runs, the
	// replicated drain activates immediately without waiting for another push (#20174).
	mgrStandby := New(nil, nil)
	mgrStandby.nowFn = func() time.Time { return baseTime }
	preCfgSnap := AgentSyncSnapshot{
		Version: 1,
		Seq:     10,
		Agents: []ReplicatedAgentEntry{
			{
				Name:        "hc-early",
				TTLSeconds:  60,
				RemainingMS: 45000,
				Backends: map[string][]ReplicatedBackendSpec{
					"new-vip": {
						{Address: "10.0.1.1", Weight: 0},
						{Address: "10.0.1.2", Weight: 100},
					},
				},
			},
		},
	}
	if err := ValidatePeerAgentState(preCfgSnap); err != nil {
		t.Fatalf("ValidatePeerAgentState(preCfgSnap): %v", err)
	}
	if err := mgrStandby.ImportPeerAgentState(preCfgSnap); err != nil {
		t.Fatalf("ImportPeerAgentState before SetConfig: %v", err)
	}
	if err := mgrStandby.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"new-vip": {
				Name:     "new-vip",
				Address:  "198.51.100.20",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.1", Weight: 100, HasWeight: true},
					{Address: "10.0.1.2", Weight: 100, HasWeight: true},
				},
			},
		},
	}); err != nil {
		t.Fatalf("mgrStandby SetConfig: %v", err)
	}
	progEarly := mgrStandby.EffectiveProgram()
	if len(progEarly.VIPs) != 1 || len(progEarly.VIPs[0].Backends) != 2 ||
		progEarly.VIPs[0].Backends[0].Address != "10.0.1.1" || progEarly.VIPs[0].Backends[0].Weight != 0 {
		t.Fatalf("pre-SetConfig replicated drain was dropped on standby: %+v", progEarly.VIPs)
	}
}
