package api

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/psaab/xpf/pkg/tailscale"
)

func TestTailscalePrometheusMetrics(t *testing.T) {
	srv := NewServer(Config{
		TailscaleStatusFn: func() tailscale.Status {
			return tailscale.Status{
				Enabled:           true,
				State:             "running",
				Interface:         "ts0",
				HAActive:          true,
				DirectPeers:       3,
				DERPPeers:         1,
				OfflinePeers:      0,
				FastPathRxPackets: 1000,
				FastPathRxBytes:   1280000,
				FastPathTxPackets: 950,
				FastPathTxBytes:   1216000,
				FastPathDrops:     2,
				DiscoAdmitted:     10,
				DiscoEvictions:    2,
				DERPShed:          4,
				PuntQueueDepth:    5,
				PuntQueueDrops:    1,
				HAStandbyDrops:    0,
				AdvertisedRoutes:  []string{"10.77.0.0/24", "0.0.0.0/0"},
				AcceptedRoutes:    []string{"10.99.0.0/24"},
			}
		},
	})
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(newCollector(srv)); err != nil {
		t.Fatalf("Register collector: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	seen := map[string]bool{}
	for _, mf := range mfs {
		seen[mf.GetName()] = true
	}
	for _, want := range []string{
		"xpf_tailscale_enabled",
		"xpf_tailscale_ha_active",
		"xpf_tailscale_peers",
		"xpf_tailscale_wg_fastpath_packets_total",
		"xpf_tailscale_wg_fastpath_bytes_total",
		"xpf_tailscale_wg_fastpath_drops_total",
		"xpf_tailscale_disco_events_total",
		"xpf_tailscale_derp_shed_total",
		"xpf_tailscale_punt_queue_depth",
		"xpf_tailscale_punt_queue_drops_total",
		"xpf_tailscale_ha_standby_drops_total",
		"xpf_tailscale_routes",
	} {
		if !seen[want] {
			t.Errorf("expected metric %q to be gathered", want)
		}
	}
}

func TestTailscalePeersMetricConnectivityStates19626(t *testing.T) {
	srv := NewServer(Config{
		TailscaleStatusFn: func() tailscale.Status {
			return tailscale.Status{
				Enabled:          true,
				State:            "running",
				Interface:        "ts0",
				HAActive:         true,
				DirectPeers:      0,
				DERPPeers:        1,
				UnconfirmedPeers: 2,
				OfflinePeers:     3,
			}
		},
	})
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(newCollector(srv)); err != nil {
		t.Fatalf("Register collector: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	got := map[string]float64{}
	for _, mf := range mfs {
		if mf.GetName() != "xpf_tailscale_peers" {
			continue
		}
		for _, m := range mf.GetMetric() {
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "state" {
					got[lp.GetValue()] = m.GetGauge().GetValue()
				}
			}
		}
	}
	want := map[string]float64{
		"direct":      0,
		"derp":        1,
		"unconfirmed": 2,
		"offline":     3,
	}
	for state, wantVal := range want {
		val, ok := got[state]
		if !ok {
			t.Errorf("missing xpf_tailscale_peers{state=%q}", state)
			continue
		}
		if val != wantVal {
			t.Errorf("xpf_tailscale_peers{state=%q} = %v, want %v", state, val, wantVal)
		}
	}
}

// TestTailscaleDisabledEmitsZeroEnabledGauge20359 pins the #20359 contract:
// when Tailscale is disabled, xpf_tailscale_enabled emits 0 (matching its HELP
// promise so `xpf_tailscale_enabled == 0` alerts can fire) while active-only
// runtime series remain omitted.
func TestTailscaleDisabledEmitsZeroEnabledGauge20359(t *testing.T) {
	srv := NewServer(Config{
		TailscaleStatusFn: func() tailscale.Status {
			return tailscale.Status{
				Enabled:   false,
				Interface: "ts0",
			}
		},
	})
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(newCollector(srv)); err != nil {
		t.Fatalf("Register collector: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	var foundEnabled bool
	for _, mf := range mfs {
		switch mf.GetName() {
		case "xpf_tailscale_enabled":
			foundEnabled = true
			if len(mf.GetMetric()) != 1 {
				t.Fatalf("xpf_tailscale_enabled metric count = %d, want 1", len(mf.GetMetric()))
			}
			m := mf.GetMetric()[0]
			if got := m.GetGauge().GetValue(); got != 0 {
				t.Errorf("xpf_tailscale_enabled = %v, want 0 when disabled", got)
			}
			var iface string
			for _, lp := range m.GetLabel() {
				if lp.GetName() == "interface" {
					iface = lp.GetValue()
				}
			}
			if iface != "ts0" {
				t.Errorf("xpf_tailscale_enabled interface label = %q, want ts0", iface)
			}
		case "xpf_tailscale_peers", "xpf_tailscale_ha_active", "xpf_tailscale_routes":
			t.Errorf("active-only metric %q must not emit when Tailscale is disabled", mf.GetName())
		}
	}
	if !foundEnabled {
		t.Fatal("expected xpf_tailscale_enabled{interface=\"ts0\"} = 0 when Tailscale is disabled")
	}
}
