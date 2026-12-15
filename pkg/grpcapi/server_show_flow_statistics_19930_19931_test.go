package grpcapi

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/flowexport"
)

// TestGRPCShowFlowMonitoringStatisticsDualFamilyLabels19930 pins #19930 on the
// remote gRPC ShowText surface: dual-family rows sharing address, protocol,
// source, instance, and template include "family inet" / "family inet6" so
// opposite outcomes stay attributable to the correct family.
func TestGRPCShowFlowMonitoringStatisticsDualFamilyLabels19930(t *testing.T) {
	srv := &Server{
		flowCollectorHealthFn: func() []flowexport.ExporterCollectorHealth {
			return []flowexport.ExporterCollectorHealth{
				{
					Protocol: "ipfix",
					Instance: "edge",
					Template: "t1",
					Family:   "inet6",
					CollectorHealth: flowexport.CollectorHealth{
						Address:       "10.0.0.1:4739",
						SourceAddress: "192.0.2.10",
						WriteAttempts: 8,
						WriteFailures: 8,
						Healthy:       false,
						LastError:     "connection refused",
					},
				},
				{
					Protocol: "ipfix",
					Instance: "edge",
					Template: "t1",
					Family:   "inet",
					CollectorHealth: flowexport.CollectorHealth{
						Address:       "10.0.0.1:4739",
						SourceAddress: "192.0.2.10",
						WriteAttempts: 20,
						WriteFailures: 0,
						Healthy:       true,
					},
				},
			}
		},
	}

	var buf strings.Builder
	srv.showFlowMonitoringStatistics(&buf)
	out := buf.String()

	inet6Hdr := "Collector 10.0.0.1:4739 (ipfix) family inet6 source 192.0.2.10 instance edge template t1"
	inetHdr := "Collector 10.0.0.1:4739 (ipfix) family inet source 192.0.2.10 instance edge template t1"
	i6 := strings.Index(out, inet6Hdr)
	i4 := strings.Index(out, inetHdr)
	if i6 < 0 || i4 < 0 {
		t.Fatalf("missing family-qualified collector headers:\n%s", out)
	}
	if !strings.Contains(out[i6:i4], "State:          DOWN") {
		t.Fatalf("inet6 block missing DOWN state:\n%s", out[i6:i4])
	}
	if !strings.Contains(out[i4:], "State:          up") {
		t.Fatalf("inet block missing up state:\n%s", out[i4:])
	}
}

// TestGRPCShowFlowMonitoringStatisticsBuildFailed19931 pins #19931 on the
// remote gRPC ShowText surface: absent, failed-only, and mixed inventories
// render distinctly without invoking TestFlowExport.
func TestGRPCShowFlowMonitoringStatisticsBuildFailed19931(t *testing.T) {
	render := func(rows []flowexport.ExporterCollectorHealth) string {
		srv := &Server{
			flowCollectorHealthFn: func() []flowexport.ExporterCollectorHealth { return rows },
		}
		var buf strings.Builder
		srv.showFlowMonitoringStatistics(&buf)
		return buf.String()
	}

	if out := render(nil); strings.TrimSpace(out) != "No flow export configured" {
		t.Fatalf("absent output = %q, want No flow export configured", out)
	}

	failedOnly := render([]flowexport.ExporterCollectorHealth{{
		Protocol:    "netflow-v9",
		Instance:    "s1",
		Template:    "t1",
		Family:      "inet6",
		BuildFailed: true,
		CollectorHealth: flowexport.CollectorHealth{
			Address:   "[2001:db8::9]:2055",
			Healthy:   false,
			LastError: "lookup collector.invalid: no such host",
		},
	}})
	if strings.Contains(failedOnly, "No flow export configured") {
		t.Fatalf("failed-only output falsely reported unconfigured:\n%s", failedOnly)
	}
	for _, want := range []string{"family inet6", "State:          BUILD FAILED", "no such host"} {
		if !strings.Contains(failedOnly, want) {
			t.Fatalf("failed-only output missing %q:\n%s", want, failedOnly)
		}
	}

	mixed := render([]flowexport.ExporterCollectorHealth{
		{
			Protocol: "netflow-v9",
			Instance: "s1",
			Template: "t-live",
			Family:   "inet",
			CollectorHealth: flowexport.CollectorHealth{
				Address:       "10.0.0.1:2055",
				WriteAttempts: 3,
				Healthy:       true,
			},
		},
		{
			Protocol:    "netflow-v9",
			Instance:    "s1",
			Template:    "t-bad",
			Family:      "inet6",
			BuildFailed: true,
			CollectorHealth: flowexport.CollectorHealth{
				Address:   "10.0.0.1:2055",
				Healthy:   false,
				LastError: "bind failed",
			},
		},
	})
	for _, want := range []string{"family inet", "State:          up", "family inet6", "State:          BUILD FAILED", "bind failed"} {
		if !strings.Contains(mixed, want) {
			t.Fatalf("mixed output missing %q:\n%s", want, mixed)
		}
	}
}
