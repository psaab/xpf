package daemon

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	"github.com/psaab/xpf/pkg/routing"
)

type stubMPLSSyncDP19810 struct {
	dataplane.RuntimeDataPlane
	mu     sync.Mutex
	pushed [][]routing.MPLSLabelRoute
}

func (s *stubMPLSSyncDP19810) SyncMPLSRoutes(routes []routing.MPLSLabelRoute) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := append([]routing.MPLSLabelRoute(nil), routes...)
	s.pushed = append(s.pushed, cp)
	return nil
}

type stubMPLSProviderDaemon19810 struct {
	mu     sync.Mutex
	routes []routing.MPLSLabelRoute
}

func (p *stubMPLSProviderDaemon19810) ListMPLSLabelRoutes(_ context.Context, _ map[uint32]string) ([]routing.MPLSLabelRoute, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]routing.MPLSLabelRoute(nil), p.routes...), nil
}

type stubMPLSSubDaemon19810 struct {
	ch chan routing.MPLSRouteEvent
}

func (s *stubMPLSSubDaemon19810) Subscribe(ctx context.Context) (<-chan routing.MPLSRouteEvent, error) {
	ch := make(chan routing.MPLSRouteEvent, 4)
	s.ch = ch
	go func() {
		<-ctx.Done()
		close(ch)
	}()
	return ch, nil
}

func TestDaemonMPLSWatcherLifecycleAndPush19810(t *testing.T) {
	dp := &stubMPLSSyncDP19810{}
	d := &Daemon{daemonCtx: context.Background()}
	d.setDataplane(dp)
	d.initMPLSWatcher()
	if d.mplsWatcher == nil {
		t.Fatalf("initMPLSWatcher must initialize d.mplsWatcher")
	}

	prov := &stubMPLSProviderDaemon19810{
		routes: []routing.MPLSLabelRoute{
			{InLabel: 700, Action: "swap", OutLabels: []uint32{701}, NextHops: []string{"10.0.0.2"}, Source: "ldp"},
		},
	}
	sub := &stubMPLSSubDaemon19810{}
	d.mplsWatcher = routing.NewMPLSWatcher(prov, sub, 10*time.Millisecond, time.Hour, func(routes []routing.MPLSLabelRoute) error {
		return d.pushMPLSRoutesToDataplane(routes)
	})
	defer d.mplsWatcher.Stop()

	// Unconfigured: stays idle.
	d.reconcileMPLSWatcher(&config.Config{})
	if d.mplsWatcher.Running() {
		t.Fatalf("mplsWatcher must stay idle when MPLS is unconfigured")
	}

	// Enable MPLS -> starts watcher and pushes dynamic route to dataplane.
	cfg := &config.Config{
		Protocols: config.ProtocolsConfig{
			MPLS: &config.MPLSConfig{
				Interfaces: []string{"ge-0/0/0.0"},
			},
		},
	}
	d.reconcileMPLSWatcher(cfg)
	if !d.mplsWatcher.Running() {
		t.Fatalf("mplsWatcher should be running after MPLS config commit")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		dp.mu.Lock()
		n := len(dp.pushed)
		dp.mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	dp.mu.Lock()
	if len(dp.pushed) == 0 || len(dp.pushed[0]) != 1 || dp.pushed[0][0].InLabel != 700 {
		t.Fatalf("expected dynamic MPLS route 700 pushed to dataplane, got %+v", dp.pushed)
	}
	dp.mu.Unlock()

	// Remove MPLS config -> stops watcher cleanly and withdraws dynamic routes via empty push.
	d.reconcileMPLSWatcher(&config.Config{})
	if d.mplsWatcher.Running() {
		t.Fatalf("mplsWatcher must stop when MPLS config is removed")
	}
	dp.mu.Lock()
	defer dp.mu.Unlock()
	if len(dp.pushed) != 2 || len(dp.pushed[1]) != 0 {
		t.Fatalf("expected teardown withdrawal empty push (len=2, pushed[1]=empty), got %+v", dp.pushed)
	}
}
