package grpcapi

import (
	"bytes"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/rpm"
)

// TestShowRPMLiveSelectorsMatchSharedFormatter_19937 verifies that gRPC
// ShowText{Topic:"rpm"} delegates live rendering to pkg/rpm.WriteProbeResults,
// displaying TCP destination port and path selectors identically to the local CLI.
func TestShowRPMLiveSelectorsMatchSharedFormatter_19937(t *testing.T) {
	results := []*rpm.ProbeResult{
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

	s := &Server{rpmResultsFn: func() []*rpm.ProbeResult { return results }}
	var got strings.Builder
	s.showRPM(&got)

	var want bytes.Buffer
	rpm.WriteProbeResults(&want, results)
	if got.String() != want.String() {
		t.Fatalf("gRPC showRPM output diverged from rpm.WriteProbeResults:\ngot:\n%s\nwant:\n%s", got.String(), want.String())
	}
	for _, needle := range []string{
		"Destination port: 443",
		"Destination port: 8443",
		"Routing instance: ISP-A",
		"Routing instance: ISP-B",
		"Destination interface: reth0.0 (resolved: ge-0-0-1)",
	} {
		if !strings.Contains(got.String(), needle) {
			t.Errorf("gRPC live RPM output missing %q:\n%s", needle, got.String())
		}
	}
}
