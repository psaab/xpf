package config

import (
	"strings"
	"testing"
)

// TestRenderFlowMonitoringIncludesAddressFamily19930 pins #19930 on the shared
// configuration summary: dual-family flow servers targeting the same collector
// address must explicitly identify family inet vs family inet6.
func TestRenderFlowMonitoringIncludesAddressFamily19930(t *testing.T) {
	cfg := &Config{}
	cfg.ForwardingOptions.Sampling = &SamplingConfig{
		Instances: map[string]*SamplingInstance{
			"s1": {
				Name: "s1",
				FamilyInet: &SamplingFamily{
					FlowServers: []*FlowServer{
						{Address: "10.0.0.1", Port: 2055, Version9Template: "v9-t"},
					},
				},
				FamilyInet6: &SamplingFamily{
					FlowServers: []*FlowServer{
						{Address: "10.0.0.1", Port: 2055, Version9Template: "v9-t"},
					},
				},
			},
		},
	}

	var sb strings.Builder
	RenderFlowMonitoring(&sb, cfg, nil)
	out := sb.String()

	for _, want := range []string{
		"Flow server: 10.0.0.1:2055 (family inet)",
		"Flow server: 10.0.0.1:2055 (family inet6)",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("RenderFlowMonitoring output missing %q:\n%s", want, out)
		}
	}
}
