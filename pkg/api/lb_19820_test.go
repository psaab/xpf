package api

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/authz"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/lb"
)

// TestLBMetricsOmitMismatchedReplacementServiceCounters_19820 pins #19820 at
// the Prometheus scrape boundary: when a port-80 VIP is replaced by port-443
// under the same name/backend and the push fails while the helper still serves
// port-80 stats, /metrics must NOT export port-80 counters under port="443"
// labels, and must export exact counts once matching port-443 stats arrive.
func TestLBMetricsOmitMismatchedReplacementServiceCounters_19820(t *testing.T) {
	var failPush bool
	curStats := &lb.DataplaneStats{
		DNATSessionsActive: 11,
		VIPs: []lb.DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []lb.DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 8080, Packets: 500, Bytes: 64000, Connections: 12},
				},
			},
		},
	}

	mgr := lb.New(
		func(lb.Program) error {
			if failPush {
				return errors.New("helper down")
			}
			return nil
		},
		func() (*lb.DataplaneStats, error) { return curStats, nil },
	)

	if err := mgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     80,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true, TargetPort: 8080},
				},
			},
		},
	}); err != nil {
		t.Fatalf("SetConfig(80): %v", err)
	}

	// Replace with port 443 and fail the push so helper keeps returning port-80 stats.
	failPush = true
	_ = mgr.SetConfig(&config.LoadBalancerConfig{
		VIPs: map[string]*config.LoadBalancerVIP{
			"web": {
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []*config.LoadBalancerBackend{
					{Address: "10.0.1.11", Weight: 100, HasWeight: true, TargetPort: 8443},
				},
			},
		},
	})

	srv := NewServer(Config{Addr: "127.0.0.1:0", LBMgr: mgr})
	scrape := func() string {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		pending := &pendingPeer{
			done: make(chan struct{}),
			id:   authz.PeerIdentity{OK: true, Local: true, UID: 0},
		}
		close(pending.done)
		req = req.WithContext(context.WithValue(req.Context(), peerIdentityKey{}, pending))
		rec := httptest.NewRecorder()
		srv.sharedBase.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /metrics status=%d", rec.Code)
		}
		return rec.Body.String()
	}

	bodyMismatch := scrape()
	if strings.Contains(bodyMismatch, "xpf_lb_backend_packets_total") ||
		strings.Contains(bodyMismatch, "xpf_lb_dnat_sessions_active") {
		t.Fatalf("mismatched replacement service leaked old counters into /metrics:\n%s", bodyMismatch)
	}
	if !strings.Contains(bodyMismatch, `xpf_lb_backend_weight{backend="10.0.1.11",mode="dnat",port="443",protocol="tcp",target_port="8443",vip="web",vip_address="203.0.113.10"} 100`) {
		t.Fatalf("desired weight gauge missing during stats mismatch")
	}

	// Now helper converges to port-443 stats -> exact counts exported under port="443".
	failPush = false
	if err := mgr.ForceSync(); err != nil {
		t.Fatalf("ForceSync: %v", err)
	}
	curStats = &lb.DataplaneStats{
		DNATSessionsActive: 4,
		VIPs: []lb.DataplaneVIPStat{
			{
				Name:     "web",
				Address:  "203.0.113.10",
				Protocol: "tcp",
				Port:     443,
				Mode:     "dnat",
				Backends: []lb.DataplaneBackendStat{
					{Address: "10.0.1.11", TargetPort: 8443, Packets: 21, Bytes: 2400, Connections: 2},
				},
			},
		},
	}
	bodyMatch := scrape()
	for _, want := range []string{
		"xpf_lb_dnat_sessions_active 4",
		`xpf_lb_backend_packets_total{backend="10.0.1.11",mode="dnat",port="443",protocol="tcp",target_port="8443",vip="web",vip_address="203.0.113.10"} 21`,
		`xpf_lb_backend_bytes_total{backend="10.0.1.11",mode="dnat",port="443",protocol="tcp",target_port="8443",vip="web",vip_address="203.0.113.10"} 2400`,
		`xpf_lb_backend_connections_total{backend="10.0.1.11",mode="dnat",port="443",protocol="tcp",target_port="8443",vip="web",vip_address="203.0.113.10"} 2`,
	} {
		if !strings.Contains(bodyMatch, want) {
			t.Errorf("converged /metrics missing %q", want)
		}
	}
}
