package cli

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/flowexport"
)

// TestCLIShowFlowMonitoringStatisticsDualFamilyLabels19930 pins #19930:
// dual-family collector rows sharing address, protocol, source, instance, and
// template must include "family inet" / "family inet6" so opposite outcomes
// remain attributable without relying on row order, while single-family
// source/template labels remain intact.
func TestCLIShowFlowMonitoringStatisticsDualFamilyLabels19930(t *testing.T) {
	c := &CLI{
		flowCollectorHealthFn: func() []flowexport.ExporterCollectorHealth {
			return []flowexport.ExporterCollectorHealth{
				{
					Protocol: "netflow-v9",
					Instance: "s1",
					Template: "t1",
					Family:   "inet",
					CollectorHealth: flowexport.CollectorHealth{
						Address:       "10.0.0.1:2055",
						SourceAddress: "192.0.2.1",
						WriteAttempts: 12,
						WriteFailures: 0,
						Healthy:       true,
					},
				},
				{
					Protocol: "netflow-v9",
					Instance: "s1",
					Template: "t1",
					Family:   "inet6",
					CollectorHealth: flowexport.CollectorHealth{
						Address:       "10.0.0.1:2055",
						SourceAddress: "192.0.2.1",
						WriteAttempts: 4,
						WriteFailures: 4,
						Healthy:       false,
						LastError:     "network is unreachable",
					},
				},
			}
		},
	}

	out := captureStdout(t, func() {
		if err := c.showFlowMonitoringStatistics(); err != nil {
			t.Fatalf("showFlowMonitoringStatistics: %v", err)
		}
	})

	inetHdr := "Collector 10.0.0.1:2055 (netflow-v9) family inet source 192.0.2.1 instance s1 template t1"
	inet6Hdr := "Collector 10.0.0.1:2055 (netflow-v9) family inet6 source 192.0.2.1 instance s1 template t1"
	inetIdx := strings.Index(out, inetHdr)
	inet6Idx := strings.Index(out, inet6Hdr)
	if inetIdx < 0 || inet6Idx < 0 {
		t.Fatalf("missing family-qualified collector labels:\n%s", out)
	}
	inetBlock := out[inetIdx:inet6Idx]
	inet6Block := out[inet6Idx:]
	if !strings.Contains(inetBlock, "State:          up") {
		t.Fatalf("inet block missing up state:\n%s", inetBlock)
	}
	if !strings.Contains(inet6Block, "State:          DOWN") || !strings.Contains(inet6Block, "network is unreachable") {
		t.Fatalf("inet6 block missing DOWN state/error:\n%s", inet6Block)
	}
}

// TestCLIShowFlowMonitoringStatisticsBuildFailed19931 pins #19931 on the local
// CLI surface: absent, failed-only, and mixed states render distinctly.
func TestCLIShowFlowMonitoringStatisticsBuildFailed19931(t *testing.T) {
	render := func(rows []flowexport.ExporterCollectorHealth) string {
		t.Helper()
		c := &CLI{flowCollectorHealthFn: func() []flowexport.ExporterCollectorHealth { return rows }}
		return captureStdout(t, func() {
			if err := c.showFlowMonitoringStatistics(); err != nil {
				t.Fatalf("showFlowMonitoringStatistics: %v", err)
			}
		})
	}

	if out := render(nil); strings.TrimSpace(out) != "No flow export configured" {
		t.Fatalf("absent output = %q, want No flow export configured", out)
	}

	failedOnly := render([]flowexport.ExporterCollectorHealth{{
		Protocol:    "ipfix",
		Instance:    "ha-sec",
		Template:    "t-fail",
		Family:      "inet",
		BuildFailed: true,
		CollectorHealth: flowexport.CollectorHealth{
			Address:       "10.0.0.5:4739",
			SourceAddress: "203.0.113.250",
			Healthy:       false,
			LastError:     "dial collector 10.0.0.5:4739: bind: cannot assign requested address",
		},
	}})
	if strings.Contains(failedOnly, "No flow export configured") {
		t.Fatalf("failed-only output falsely reported unconfigured:\n%s", failedOnly)
	}
	for _, want := range []string{"family inet", "State:          BUILD FAILED", "cannot assign requested address"} {
		if !strings.Contains(failedOnly, want) {
			t.Fatalf("failed-only output missing %q:\n%s", want, failedOnly)
		}
	}

	mixed := render([]flowexport.ExporterCollectorHealth{
		{
			Protocol: "ipfix",
			Instance: "ha-sec",
			Template: "t-live",
			Family:   "inet",
			CollectorHealth: flowexport.CollectorHealth{
				Address:       "10.0.0.5:4739",
				WriteAttempts: 7,
				Healthy:       true,
			},
		},
		{
			Protocol:    "ipfix",
			Instance:    "ha-sec",
			Template:    "t-fail",
			Family:      "inet6",
			BuildFailed: true,
			CollectorHealth: flowexport.CollectorHealth{
				Address:       "10.0.0.5:4739",
				SourceAddress: "2001:db8::250",
				Healthy:       false,
				LastError:     "bind: cannot assign requested address",
			},
		},
	})
	for _, want := range []string{"family inet", "State:          up", "family inet6", "State:          BUILD FAILED", "bind: cannot assign requested address"} {
		if !strings.Contains(mixed, want) {
			t.Fatalf("mixed output missing %q:\n%s", want, mixed)
		}
	}
}
