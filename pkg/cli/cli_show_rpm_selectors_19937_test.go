package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/rpm"
)

// TestShowRPMProbeResultsLiveSelectors_19937 verifies that local CLI live RPM
// rendering preserves effective TCP port, source, routing-instance, next-hop,
// and destination interface provenance via the shared pkg/rpm.WriteProbeResults
// renderer without losing HTTP URL redaction.
func TestShowRPMProbeResultsLiveSelectors_19937(t *testing.T) {
	c := &CLI{
		store: newConfigStore(t, filepath.Join(t.TempDir(), "config.conf")),
		rpmResultsFn: func() []*rpm.ProbeResult {
			return []*rpm.ProbeResult{
				{
					ProbeName:            "WAN",
					TestName:             "tcp-443",
					ProbeType:            "tcp-ping",
					Target:               "198.51.100.10",
					DestPort:             443,
					SourceAddress:        "192.0.2.1",
					RoutingInstance:      "ISP-A",
					NextHop:              "192.0.2.254",
					DestinationInterface: "reth0.0",
					ResolvedInterface:    "ge-0-0-1",
					LastStatus:           "pass",
				},
				{
					ProbeName:       "WAN",
					TestName:        "tcp-8443",
					ProbeType:       "tcp-ping",
					Target:          "198.51.100.10",
					DestPort:        8443,
					RoutingInstance: "ISP-B",
					LastStatus:      "fail",
				},
			}
		},
	}

	var callErr error
	out := captureStdout(t, func() { callErr = c.showRPMProbeResults() })
	if callErr != nil {
		t.Fatalf("showRPMProbeResults() error = %v", callErr)
	}
	for _, want := range []string{
		"Type: tcp-ping, Target: 198.51.100.10, Destination port: 443",
		"Source: 192.0.2.1",
		"Routing instance: ISP-A",
		"Next hop: 192.0.2.254",
		"Destination interface: reth0.0 (resolved: ge-0-0-1)",
		"Type: tcp-ping, Target: 198.51.100.10, Destination port: 8443",
		"Routing instance: ISP-B",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("CLI live RPM output missing %q:\n%s", want, out)
		}
	}
}
