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
