package api

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lb"
)

func findGaugeValue20653(t *testing.T, c *xpfCollector, name string) (float64, bool) {
	t.Helper()
	for _, m := range drainLBCollect(c) {
		if !strings.Contains(m.Desc().String(), `fqName: "`+name+`"`) {
			continue
		}
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("m.Write: %v", err)
		}
		return pb.GetGauge().GetValue(), true
	}
	return 0, false
}

func TestLBMetricsReportsDrainingDNATSessionsAfterLastVIPRemoved20653(t *testing.T) {
	var (
		rpcCalls   atomic.Int64
		failStats  atomic.Bool
		dnatActive atomic.Uint64
		hasVIPRow  atomic.Bool
	)
	dnatActive.Store(1)
	hasVIPRow.Store(true)

	mgr := lb.New(nil, func() (*lb.DataplaneStats, error) {
		rpcCalls.Add(1)
		if failStats.Load() {
			return nil, errors.New("helper stats error")
		}
		st := &lb.DataplaneStats{DNATSessionsActive: dnatActive.Load()}
		if hasVIPRow.Load() {
			st.VIPs = []lb.DataplaneVIPStat{
				{
					Name:     "web",
					Address:  "198.51.100.10",
					Protocol: "tcp",
					Port:     80,
					Mode:     "dnat",
					Backends: []lb.DataplaneBackendStat{{Address: "10.0.0.1", Packets: 1}},
				},
			}
		}
		return st, nil
	})

	c := &xpfCollector{
		deps: collectorDeps{lbStateFn: mgr.State},
	}
	c.initLBDescriptors()
	c.lbCache.ttlOverride = time.Hour

	// 1. Cold empty manager emits 0 with ZERO RPCs.
	val, ok := findGaugeValue20653(t, c, "xpf_lb_dnat_sessions_active")
	if !ok || val != 0 || rpcCalls.Load() != 0 {
		t.Fatalf("cold empty scrape = (val=%v, ok=%v, rpcs=%d), want (0, true, 0)", val, ok, rpcCalls.Load())
	}

	// 2. Configure VIP with 1 active DNAT session.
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
	val, ok = findGaugeValue20653(t, c, "xpf_lb_dnat_sessions_active")
	if !ok || val != 1 {
		t.Fatalf("configured VIP scrape = (val=%v, ok=%v), want (1, true)", val, ok)
	}

	// 3. Withdraw last VIP while helper retains 0 VIP rows + 1 draining DNAT session;
	// expire cache to force an uncached scrape.
	hasVIPRow.Store(false)
	if err := mgr.SetConfig(nil); err != nil {
		t.Fatalf("SetConfig(nil): %v", err)
	}
	c.lbCache.mu.Lock()
	c.lbCache.valid = false
	c.lbCache.mu.Unlock()

	val, ok = findGaugeValue20653(t, c, "xpf_lb_dnat_sessions_active")
	if !ok || val != 1 {
		t.Fatalf("post-withdrawal draining scrape = (val=%v, ok=%v), want (1, true)", val, ok)
	}

	// 4. Stats failure during drain omits gauge rather than emitting a false 0.
	failStats.Store(true)
	c.lbCache.mu.Lock()
	c.lbCache.valid = false
	c.lbCache.mu.Unlock()
	if _, ok := findGaugeValue20653(t, c, "xpf_lb_dnat_sessions_active"); ok {
		t.Fatalf("expected xpf_lb_dnat_sessions_active omitted when draining stats read fails")
	}

	// 5. After reverse-entry expiry (0 VIP rows + 0 active sessions), gauge reports 0
	// and subsequent idle scrapes return to ZERO RPCs.
	failStats.Store(false)
	dnatActive.Store(0)
	c.lbCache.mu.Lock()
	c.lbCache.valid = false
	c.lbCache.mu.Unlock()
	val, ok = findGaugeValue20653(t, c, "xpf_lb_dnat_sessions_active")
	if !ok || val != 0 {
		t.Fatalf("post-expiry scrape = (val=%v, ok=%v), want (0, true)", val, ok)
	}
	rpcsAfterExpiry := rpcCalls.Load()
	val, ok = findGaugeValue20653(t, c, "xpf_lb_dnat_sessions_active")
	if !ok || val != 0 || rpcCalls.Load() != rpcsAfterExpiry {
		t.Fatalf("idle scrape after confirmed drain = (val=%v, ok=%v, extraRPCs=%d), want (0, true, 0)",
			val, ok, rpcCalls.Load()-rpcsAfterExpiry)
	}
}
