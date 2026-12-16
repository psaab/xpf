package api

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lb"
)

func drainLBCollect(c *xpfCollector) []prometheus.Metric {
	ch := make(chan prometheus.Metric, 64)
	c.collectLBMetrics(ch)
	close(ch)
	var out []prometheus.Metric
	for m := range ch {
		out = append(out, m)
	}
	return out
}

func TestLBMetricsZeroVIPSkipsRPCAndCachesConfiguredScrapes20137(t *testing.T) {
	var (
		rpcCalls  atomic.Int64
		failStats atomic.Bool
		pkts      atomic.Uint64
		gate      = make(chan struct{})
		inFlight  = make(chan struct{}, 16)
		useGate   atomic.Bool
	)
	pkts.Store(42)

	mgr := lb.New(nil, func() (*lb.DataplaneStats, error) {
		rpcCalls.Add(1)
		if useGate.Load() {
			inFlight <- struct{}{}
			<-gate
		}
		if failStats.Load() {
			return nil, errors.New("helper temporarily unavailable")
		}
		return &lb.DataplaneStats{
			DNATSessionsActive: 7,
			VIPs: []lb.DataplaneVIPStat{
				{
					Name:     "web",
					Address:  "198.51.100.10",
					Protocol: "tcp",
					Port:     80,
					Mode:     "dnat",
					Backends: []lb.DataplaneBackendStat{
						{Address: "10.0.0.1", Packets: pkts.Load(), Bytes: 4096, Connections: 3},
					},
				},
			},
		}, nil
	})

	c := &xpfCollector{
		deps: collectorDeps{
			lbStateFn: mgr.State,
		},
	}
	c.initLBDescriptors()
	c.lbCache.ttlOverride = time.Hour

	// 1. With ZERO VIPs configured, repeated scrapes must make ZERO lb_stats RPCs
	// and must not increment counterReadErrors.
	for range 10 {
		ms := drainLBCollect(c)
		if len(ms) != 3 {
			t.Fatalf("expected 3 zero-VIP summary gauges, got %d", len(ms))
		}
	}
	if got := rpcCalls.Load(); got != 0 {
		t.Fatalf("zero-VIP scrapes invoked lb_stats %d times, want 0", got)
	}
	if got := c.counterReadErrors.Load(); got != 0 {
		t.Fatalf("zero-VIP scrapes incremented counterReadErrors to %d, want 0", got)
	}

	// 2. Configure one VIP day-2: the very next scrape immediately queries lb_stats
	// (zero-VIP was not cached) and populates the TTL cache.
	if err := mgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "198.51.100.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.0.1", Weight: 100, HasWeight: true},
				},
			},
		},
	}); err != nil {
		t.Fatalf("mgr.SetConfig: %v", err)
	}

	drainLBCollect(c)
	if got := rpcCalls.Load(); got != 1 {
		t.Fatalf("first configured scrape rpcCalls = %d, want 1", got)
	}
	// Repeated scrapes within TTL serve from cache with ZERO additional RPCs.
	for range 5 {
		drainLBCollect(c)
	}
	if got := rpcCalls.Load(); got != 1 {
		t.Fatalf("scrapes within TTL invoked lb_stats %d times, want 1", got)
	}

	// 3. Expire cache and fire 8 concurrent scrapes -> singleflight coalesces to 1 RPC.
	c.lbCache.mu.Lock()
	c.lbCache.computedAt = time.Now().Add(-2 * time.Hour)
	c.lbCache.mu.Unlock()
	useGate.Store(true)
	pkts.Store(99)

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			drainLBCollect(c)
		}()
	}
	<-inFlight
	time.Sleep(25 * time.Millisecond)
	close(gate)
	wg.Wait()
	useGate.Store(false)
	if got := rpcCalls.Load(); got != 2 {
		t.Fatalf("8 concurrent expired scrapes coalesced to %d RPCs, want 2 total", got)
	}

	// 4. Stats error after TTL expiry must NOT poison the cache.
	c.lbCache.mu.Lock()
	c.lbCache.computedAt = time.Now().Add(-2 * time.Hour)
	c.lbCache.mu.Unlock()
	failStats.Store(true)
	drainLBCollect(c)
	if got := c.counterReadErrors.Load(); got != 1 {
		t.Fatalf("expected counterReadErrors=1 on stats RPC error, got %d", got)
	}
	failStats.Store(false)
	drainLBCollect(c)
	if got := rpcCalls.Load(); got != 4 {
		t.Fatalf("post-error retry scrape rpcCalls = %d, want 4", got)
	}
}
