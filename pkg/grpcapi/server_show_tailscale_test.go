package grpcapi

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/tailscale"
)

func TestShowTailscaleStatusGRPC(t *testing.T) {
	s := NewServer("", Config{
		TailscaleStatusFn: func() tailscale.Status {
			return tailscale.Status{
				Enabled:          true,
				State:            "running",
				Interface:        "ts0",
				Hostname:         "edge-gw",
				ListenPort:       41641,
				DataplaneClaimed: true,
				HAActive:         true,
				DirectPeers:      2,
			}
		},
	})
	var buf strings.Builder
	s.showTailscaleStatus(&buf)
	out := buf.String()
	for _, want := range []string{"Tailscale status (ts0):", "State:              running", "port 41641", "direct=2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("showTailscaleStatus missing %q:\n%s", want, out)
		}
	}
}
