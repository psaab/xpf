package lb

import (
	"errors"
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func TestStatePreservesDrainingDNATSessionsAfterLastVIPWithdrawal20653(t *testing.T) {
	var (
		rpcCalls   atomic.Int64
		failStats  atomic.Bool
		dnatActive atomic.Uint64
		reportVIPs atomic.Bool
	)
	dnatActive.Store(1)
	reportVIPs.Store(true)

	mgr := New(nil, func() (*DataplaneStats, error) {
		rpcCalls.Add(1)
		if failStats.Load() {
			return nil, errors.New("helper unavailable")
		}
		st := &DataplaneStats{
			DNATSessionsActive: dnatActive.Load(),
		}
		if reportVIPs.Load() {
			st.VIPs = []DataplaneVIPStat{
				{
					Name:     "web",
					Address:  "198.51.100.10",
					Protocol: "tcp",
					Port:     80,
					Mode:     "dnat",
					Backends: []DataplaneBackendStat{{Address: "10.0.0.1", Packets: 5}},
				},
			}
		}
		return st, nil
	})

	// 1. Cold empty manager must make ZERO stats RPCs.
	cold := mgr.State()
	if rpcCalls.Load() != 0 || cold.DNATDrainPending || cold.DNATSessionsActive != 0 {
		t.Fatalf("cold empty State() = %+v (rpcCalls=%d), want 0 RPCs and no drain pending", cold, rpcCalls.Load())
	}

	// 2. Configure one VIP with 1 active DNAT session.
	if err := mgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "198.51.100.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "10.0.0.1", Weight: 100, HasWeight: true}},
			},
		},
	}); err != nil {
		t.Fatalf("SetConfig(web): %v", err)
	}
	active := mgr.State()
	if !active.DataplaneStatsOK || active.DNATSessionsActive != 1 || rpcCalls.Load() != 1 {
		t.Fatalf("active State() = %+v (rpcCalls=%d), want statsOK=true dnat=1 rpcCalls=1", active, rpcCalls.Load())
	}

	// 3. Withdraw last VIP while 1 reverse DNAT session is still draining.
	reportVIPs.Store(false)
	if err := mgr.SetConfig(nil); err != nil {
		t.Fatalf("SetConfig(nil): %v", err)
	}
	draining := mgr.State()
	if !draining.DNATDrainPending || !draining.DataplaneStatsOK || draining.DNATSessionsActive != 1 {
		t.Fatalf("draining State() = %+v, want DNATDrainPending=true DataplaneStatsOK=true DNATSessionsActive=1", draining)
	}
	if rpcCalls.Load() != 2 {
		t.Fatalf("rpcCalls after draining State() = %d, want 2", rpcCalls.Load())
	}

	// 4. Stats failure during drain must mark DataplaneStatsOK=false while retaining DNATDrainPending=true.
	failStats.Store(true)
	unknown := mgr.State()
	if !unknown.DNATDrainPending || unknown.DataplaneStatsOK {
		t.Fatalf("unknown draining State() = %+v, want DNATDrainPending=true DataplaneStatsOK=false", unknown)
	}

	// 5. Reverse session expires: helper reports 0 VIPs + 0 active DNAT sessions.
	failStats.Store(false)
	dnatActive.Store(0)
	drained := mgr.State()
	if drained.DNATDrainPending || !drained.DataplaneStatsOK || drained.DNATSessionsActive != 0 {
		t.Fatalf("drained State() = %+v, want DNATDrainPending=false DataplaneStatsOK=true DNATSessionsActive=0", drained)
	}

	// 6. Once confirmed drained, subsequent empty scrapes return to ZERO RPCs.
	beforeIdle := rpcCalls.Load()
	idle := mgr.State()
	if rpcCalls.Load() != beforeIdle || idle.DNATDrainPending || idle.DNATSessionsActive != 0 {
		t.Fatalf("post-drain idle State() = %+v (rpcCalls delta=%d), want 0 extra RPCs", idle, rpcCalls.Load()-beforeIdle)
	}
}

func TestNotifyOnlyAgentCallbackSkipsEagerExportsAndClampsRemainingMS20777(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	mgr := New(nil, nil)
	mgr.nowFn = func() time.Time { return now }

	if err := mgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "198.51.100.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{{Address: "10.0.0.1", Weight: 100, HasWeight: true}},
			},
		},
	}); err != nil {
		t.Fatalf("SetConfig: %v", err)
	}

	var notifications atomic.Int64
	mgr.SetOnAgentStateNotify(func() {
		notifications.Add(1)
	})

	if err := mgr.RegisterAgent("hc-1", 60); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	if err := mgr.SyncBackends("hc-1", "web", []BackendInput{
		{Address: "10.0.0.1", Weight: 100},
		{Address: "10.0.0.2", Weight: 50},
	}); err != nil {
		t.Fatalf("SyncBackends: %v", err)
	}
	// Perform K renewals with populated overlays while worker is paused.
	const renewals = 20
	for i := 0; i < renewals; i++ {
		now = now.Add(time.Second)
		if err := mgr.RegisterAgent("hc-1", 60); err != nil {
			t.Fatalf("renewal %d: %v", i, err)
		}
	}

	if got := mgr.LocalAgentExportCount(); got != 0 {
		t.Fatalf("eager local agent exports during %d renewals = %d, want 0", renewals, got)
	}
	if got := notifications.Load(); got != int64(2+renewals) {
		t.Fatalf("notifications = %d, want %d", got, 2+renewals)
	}

	// Single latest-state worker export captures current seq and overlays.
	snap := mgr.ExportLocalAgentState()
	if got := mgr.LocalAgentExportCount(); got != 1 {
		t.Fatalf("export count after single worker export = %d, want 1", got)
	}
	if snap.Seq != uint64(2+renewals) || len(snap.Agents) != 1 || len(snap.Agents[0].Backends["web"]) != 2 {
		t.Fatalf("unexpected exported snapshot: %+v", snap)
	}

	// Empty clear (unregister) triggers notification and exports empty Agents.
	if err := mgr.UnregisterAgent("hc-1"); err != nil {
		t.Fatalf("UnregisterAgent: %v", err)
	}
	if got := mgr.LocalAgentExportCount(); got != 1 {
		t.Fatalf("unregister triggered eager export: count = %d, want 1", got)
	}
	emptySnap := mgr.ExportLocalAgentState()
	if len(emptySnap.Agents) != 0 || emptySnap.Seq <= snap.Seq {
		t.Fatalf("post-unregister snapshot = %+v, want 0 agents and higher Seq > %d", emptySnap, snap.Seq)
	}

	// Overflow guard: huge RemainingMS must clamp to TTLSeconds without int64 overflow.
	hugeSnap := AgentSyncSnapshot{
		Version: agentSyncWireVersion,
		Seq:     99,
		Agents: []ReplicatedAgentEntry{
			{
				Name:        "peer-hc",
				TTLSeconds:  60,
				RemainingMS: math.MaxInt64,
			},
		},
	}
	parsed, err := parsePeerAgentState(hugeSnap)
	if err != nil {
		t.Fatalf("parsePeerAgentState(MaxInt64): %v", err)
	}
	if len(parsed) != 1 || parsed[0].remaining != 60*time.Second {
		t.Fatalf("clamped remaining = %+v, want 60s", parsed)
	}
}
