package daemon

import (
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lb"
)

func TestDaemonLBAgentPeerSyncNonBlockingAsyncAndEmptyClear20174(t *testing.T) {
	vipCfg := &config.LoadBalancerConfig{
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

	// 1. Non-blocking receive: even when lb.Manager's dataplane pushFn is
	// blocked, SessionSync.OnLBAgentStateReceived returns immediately without
	// blocking receiveLoop, and malformed JSON is rejected synchronously (#20174).
	pushStarted := make(chan struct{})
	pushRelease := make(chan struct{})
	var pushOnce sync.Once
	var pushMu sync.Mutex
	var lastPushed lb.Program

	lbRecv := lb.New(func(p lb.Program) error {
		pushMu.Lock()
		lastPushed = p
		pushMu.Unlock()
		// Block only on the first agent-backed push (when weight==0 appears).
		if len(p.VIPs) == 1 && len(p.VIPs[0].Backends) == 2 && p.VIPs[0].Backends[0].Weight == 0 {
			pushOnce.Do(func() {
				close(pushStarted)
				<-pushRelease
			})
		}
		return nil
	}, nil)
	if err := lbRecv.SetConfig(vipCfg); err != nil {
		t.Fatalf("lbRecv.SetConfig: %v", err)
	}

	d := &Daemon{lb: lbRecv}
	defer d.stopLBAgentPeerSync()
	ss := &cluster.SessionSync{}
	d.wireLBAgentPeerSyncCallbacks(ss)

	// Malformed JSON and invalid version must fail synchronously so SessionSync
	// does not advance sequence or refresh peer liveness.
	if err := ss.OnLBAgentStateReceived([]byte(`{bad-json`)); err == nil {
		t.Fatal("expected error for malformed JSON payload")
	}
	if err := ss.OnLBAgentStateReceived([]byte(`{"version":99,"seq":1}`)); err == nil {
		t.Fatal("expected error for unsupported sync version")
	}

	drainSnap := lb.AgentSyncSnapshot{
		Version: 1,
		Seq:     1,
		Agents: []lb.ReplicatedAgentEntry{{
			Name:        "hc-1",
			TTLSeconds:  60,
			RemainingMS: 50000,
			Backends: map[string][]lb.ReplicatedBackendSpec{
				"web": {
					{Address: "10.0.0.1", Weight: 0},
					{Address: "10.0.0.2", Weight: 100},
				},
			},
		}},
	}
	rawDrain, err := json.Marshal(drainSnap)
	if err != nil {
		t.Fatalf("marshal drainSnap: %v", err)
	}
	if err := ss.OnLBAgentStateReceived(rawDrain); err != nil {
		t.Fatalf("OnLBAgentStateReceived(drain): %v", err)
	}

	// Wait for worker goroutine to enter blocked pushFn.
	select {
	case <-pushStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async worker to start dataplane push")
	}

	// While worker is blocked in pushFn, delivering an empty full-set snapshot
	// (simulating reconnect/withdrawal clear) MUST return immediately (non-blocking)
	// and coalesce into the 1-slot import channel.
	emptySnap := lb.AgentSyncSnapshot{Version: 1, Seq: 2}
	rawEmpty, err := json.Marshal(emptySnap)
	if err != nil {
		t.Fatalf("marshal emptySnap: %v", err)
	}
	doneRecv := make(chan error, 1)
	go func() {
		doneRecv <- ss.OnLBAgentStateReceived(rawEmpty)
	}()
	select {
	case recvErr := <-doneRecv:
		if recvErr != nil {
			t.Fatalf("OnLBAgentStateReceived(empty): %v", recvErr)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("OnLBAgentStateReceived blocked while lb.Manager pushFn was in flight")
	}

	// Release the blocked pushFn; the coalesced empty snapshot must clear the
	// replicated agent immediately back to static seeds (weight 100).
	close(pushRelease)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		pushMu.Lock()
		p := lastPushed
		pushMu.Unlock()
		if len(p.VIPs) == 1 && len(p.VIPs[0].Backends) == 2 && p.VIPs[0].Backends[0].Weight == 100 && len(lbRecv.Agents()) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("empty snapshot did not clear vanished replicated agent: agents=%+v prog=%+v", lbRecv.Agents(), lbRecv.EffectiveProgram())
}
