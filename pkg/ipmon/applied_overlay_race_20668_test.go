package ipmon

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/rpm"
)

// #20668: a probe transition arriving in the unlocked window between coalesce's
// convergence check and recordConvergedActuation must NOT publish the newer
// desired overlay B as applied; applied must stay A while B's retry mark is
// preserved until a subsequent actuation actually accepts B.
func TestTransitionAfterConvergenceCheckDoesNotPublishDesiredAsApplied_20668(t *testing.T) {
	var (
		mu           sync.Mutex
		allowActuate = true
		actuateCount int
		lastActuated []config.RouteOverlayEntry
		hookFired    bool
		bRetryDone   = make(chan struct{}, 1)
		bSuccessDone = make(chan struct{}, 1)
		phase        = 0 // 0=A ok, 1=B fail, 2=B ok
		eng          *Engine
	)

	eng = New(func(ctx context.Context) bool {
		ov := eng.ActiveOverlay()
		mu.Lock()
		actuateCount++
		p := phase
		ok := allowActuate
		if ok {
			lastActuated = append([]config.RouteOverlayEntry(nil), ov...)
		}
		mu.Unlock()
		if p == 1 {
			select {
			case bRetryDone <- struct{}{}:
			default:
			}
		} else if p == 2 && ok {
			select {
			case bSuccessDone <- struct{}{}:
			default:
			}
		}
		return ok
	})
	eng.debounce = 5 * time.Millisecond
	eng.throttle = 5 * time.Millisecond

	cfg := &config.IPMonitoringConfig{
		Policies: map[string]*config.IPMonitoringPolicy{
			"pol-a": {
				Name:          "pol-a",
				MatchRPMProbe: "probe-a",
				PreferredRoutes: []*config.PreferredRoute{
					{Destination: "10.10.0.0/24", NextHop: "192.0.2.1", PreferredMetric: 1},
				},
			},
			"pol-b": {
				Name:          "pol-b",
				MatchRPMProbe: "probe-b",
				PreferredRoutes: []*config.PreferredRoute{
					{Destination: "10.20.0.0/24", NextHop: "192.0.2.2", PreferredMetric: 1},
				},
			},
		},
	}

	eng.beforeRecordConverged = func() {
		mu.Lock()
		if hookFired {
			mu.Unlock()
			return
		}
		hookFired = true
		// Right between coalesce's dirtyGen check and recordConvergedActuation:
		// transition desired state from A (pol-a) to B (pol-a + pol-b) and make
		// B's retry fail.
		allowActuate = false
		phase = 1
		mu.Unlock()
		eng.HandleTransition(rpm.Transition{
			ProbeName:  "probe-b",
			TestName:   "t1",
			Status:     "fail",
			Generation: 2,
			Results: []*rpm.ProbeResult{
				{ProbeName: "probe-a", TestName: "t1", LastStatus: "fail"},
				{ProbeName: "probe-b", TestName: "t1", LastStatus: "fail"},
			},
		})
	}

	eng.Apply(cfg, []*rpm.ProbeResult{
		{ProbeName: "probe-a", TestName: "t1", LastStatus: "pass"},
		{ProbeName: "probe-b", TestName: "t1", LastStatus: "pass"},
	})
	eng.Start()
	defer eng.Stop()

	// Trigger A (pol-a fails).
	eng.HandleTransition(rpm.Transition{
		ProbeName:  "probe-a",
		TestName:   "t1",
		Status:     "fail",
		Generation: 1,
		Results: []*rpm.ProbeResult{
			{ProbeName: "probe-a", TestName: "t1", LastStatus: "fail"},
			{ProbeName: "probe-b", TestName: "t1", LastStatus: "pass"},
		},
	})

	// Wait for B's failing retry attempt to run.
	select {
	case <-bRetryDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for B retry attempt")
	}

	// Desired must be A+B (2 routes), while Applied MUST remain A only (1 route: 10.10.0.0/24).
	desired := eng.ActiveOverlay()
	if len(desired) != 2 {
		t.Fatalf("desired overlay = %+v, want 2 routes (A+B)", desired)
	}
	if got := eng.RoutesApplied(); got != 1 {
		t.Fatalf("RoutesApplied() = %d, want 1 (only A was accepted, not B) (#20668)", got)
	}
	statuses := eng.Status()
	for _, ps := range statuses {
		switch ps.Name {
		case "pol-a":
			if len(ps.AppliedRoutes) != 1 || ps.AppliedRoutes[0].Destination != "10.10.0.0/24" {
				t.Fatalf("pol-a AppliedRoutes = %+v, want [10.10.0.0/24]", ps.AppliedRoutes)
			}
		case "pol-b":
			if len(ps.AppliedRoutes) != 0 || len(ps.Routes) != 1 {
				t.Fatalf("pol-b Status = (desired=%d applied=%d), want (1, 0) while B fails (#20668)",
					len(ps.Routes), len(ps.AppliedRoutes))
			}
		}
	}

	// Now allow B's retry to succeed and confirm applied converges to A+B (2 routes).
	mu.Lock()
	allowActuate = true
	phase = 2
	mu.Unlock()
	select {
	case <-bSuccessDone:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for B retry to succeed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for eng.RoutesApplied() != 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := eng.RoutesApplied(); got != 2 {
		t.Fatalf("RoutesApplied() after B succeeded = %d, want 2", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(lastActuated) != 2 {
		t.Fatalf("lastActuated = %+v, want 2 routes", lastActuated)
	}
}

// #20668: public ActiveOverlay() must remain strictly read-only with no
// mutation side effects on actuatedOverlay, and a dynamic next-hop change that
// alters the effective overlay while actuate is in flight must trigger a
// follow-up actuation instead of publishing the stale pre-change snapshot.
func TestConcurrentActiveOverlayReaderAndDynamicNextHopDrift_20668(t *testing.T) {
	var (
		mu          sync.Mutex
		gw          = "192.0.2.10"
		actuatedGWs []string
		inActuate   = make(chan struct{}, 1)
		allowFinish = make(chan struct{})
		converged   = make(chan struct{}, 1)
		eng         *Engine
	)

	eng = New(func(ctx context.Context) bool {
		ov := eng.ActiveOverlay()
		mu.Lock()
		first := len(actuatedGWs) == 0
		if len(ov) == 1 {
			actuatedGWs = append(actuatedGWs, ov[0].NextHop)
		}
		mu.Unlock()
		if first {
			inActuate <- struct{}{}
			<-allowFinish
		}
		return true
	})
	eng.debounce = 5 * time.Millisecond
	eng.throttle = 5 * time.Millisecond
	eng.SetNextHopResolver(func(_ string) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		return gw, true
	})

	cfg := &config.IPMonitoringConfig{
		Policies: map[string]*config.IPMonitoringPolicy{
			"pol-dhcp": {
				Name:          "pol-dhcp",
				MatchRPMProbe: "probe-dhcp",
				PreferredRoutes: []*config.PreferredRoute{
					{Destination: "0.0.0.0/0", NextHopInterface: "wan0", PreferredMetric: 10},
				},
			},
		},
	}

	eng.Apply(cfg, []*rpm.ProbeResult{{ProbeName: "probe-dhcp", TestName: "t1", LastStatus: "pass"}})
	eng.Start()
	defer eng.Stop()

	eng.HandleTransition(rpm.Transition{
		ProbeName:  "probe-dhcp",
		TestName:   "t1",
		Status:     "fail",
		Generation: 1,
		Results:    []*rpm.ProbeResult{{ProbeName: "probe-dhcp", TestName: "t1", LastStatus: "fail"}},
	})

	select {
	case <-inActuate:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for first actuation")
	}

	// While first actuation is in flight (having read 192.0.2.10), mutate the
	// dynamic gateway resolver to 192.0.2.20 AND call ActiveOverlay() from an
	// unrelated reader goroutine. ActiveOverlay() must NOT corrupt actuatedOverlay
	// and actuateForLoop's drift check must trigger a second actuation.
	mu.Lock()
	gw = "192.0.2.20"
	mu.Unlock()
	if ov := eng.ActiveOverlay(); len(ov) != 1 || ov[0].NextHop != "192.0.2.20" {
		t.Fatalf("reader ActiveOverlay() = %+v, want NextHop 192.0.2.20", ov)
	}
	close(allowFinish)

	go func() {
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			st := eng.Status()
			if len(st) == 1 && len(st[0].AppliedRoutes) == 1 && st[0].AppliedRoutes[0].NextHop == "192.0.2.20" {
				mu.Lock()
				n := len(actuatedGWs)
				mu.Unlock()
				if n >= 2 {
					converged <- struct{}{}
					return
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()

	select {
	case <-converged:
	case <-time.After(2 * time.Second):
		mu.Lock()
		got := append([]string(nil), actuatedGWs...)
		mu.Unlock()
		t.Fatalf("did not re-actuate and converge to 192.0.2.20 after dynamic drift; actuatedGWs=%v status=%+v",
			got, eng.Status())
	}
}
