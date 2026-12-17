package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lb"
)

func TestDaemonLBAgentSyncCoalescesWithoutEagerExports20777(t *testing.T) {
	mgr := lb.New(nil, nil)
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

	d := &Daemon{lb: mgr}
	// Pre-populate a paused nudge channel so the sync worker is NOT running yet;
	// wireLBAgentPeerSyncCallbacks reuses the existing channels without launching
	// the worker goroutine, allowing deterministic measurement of K coalesced
	// renewals before a single worker export.
	nudgeCh := make(chan struct{}, 1)
	d.lbSyncMu.Lock()
	d.lbAgentImportCh = make(chan lbAgentImportBatch, 1)
	d.lbAgentSendNudgeCh = nudgeCh
	d.lbSyncCancel = func() {}
	d.lbSyncMu.Unlock()

	ss := &cluster.SessionSync{}
	d.wireLBAgentPeerSyncCallbacks(ss)

	if err := mgr.RegisterAgent("hc-1", 60); err != nil {
		t.Fatalf("RegisterAgent: %v", err)
	}
	if err := mgr.SyncBackends("hc-1", "web", []lb.BackendInput{
		{Address: "10.0.0.1", Weight: 100},
		{Address: "10.0.0.2", Weight: 100},
	}); err != nil {
		t.Fatalf("SyncBackends: %v", err)
	}
	for i := 0; i < 15; i++ {
		if err := mgr.RegisterAgent("hc-1", 60); err != nil {
			t.Fatalf("renewal %d: %v", i, err)
		}
	}

	// Zero eager exports under m.mu while worker is paused; nudge is coalesced.
	if got := mgr.LocalAgentExportCount(); got != 0 {
		t.Fatalf("eager exports during 15 coalesced renewals = %d, want 0", got)
	}
	if len(nudgeCh) != 1 {
		t.Fatalf("coalesced nudge channel len = %d, want 1", len(nudgeCh))
	}

	// Release one worker pass (no active sessionSync connection needed to verify
	// export behavior, so attach ss and invoke sendLatestLocalLBAgentsToPeer).
	d.sessionSyncPtrMu.Lock()
	d.sessionSync = ss
	d.sessionSyncPtrMu.Unlock()
	<-nudgeCh
	d.sendLatestLocalLBAgentsToPeer()
	if got := mgr.LocalAgentExportCount(); got != 1 {
		t.Fatalf("exports after single worker pass = %d, want 1", got)
	}

	// Empty clear still nudges and exports once when worker runs.
	if err := mgr.UnregisterAgent("hc-1"); err != nil {
		t.Fatalf("UnregisterAgent: %v", err)
	}
	if got := mgr.LocalAgentExportCount(); got != 1 {
		t.Fatalf("unregister triggered eager export: count = %d, want 1", got)
	}
	if len(nudgeCh) != 1 {
		t.Fatalf("unregister did not nudge worker")
	}
	<-nudgeCh
	d.sendLatestLocalLBAgentsToPeer()
	if got := mgr.LocalAgentExportCount(); got != 2 {
		t.Fatalf("exports after clear worker pass = %d, want 2", got)
	}
}
