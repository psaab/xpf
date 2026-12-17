package main

import (
	"context"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/grpc"
)

type natPoolStatsStub20662 struct {
	pb.BpfrxServiceClient
	pools []*pb.NATPoolStats
}

func (s *natPoolStatsStub20662) GetNATPoolStats(
	_ context.Context, _ *pb.GetNATPoolStatsRequest, _ ...grpc.CallOption,
) (*pb.GetNATPoolStatsResponse, error) {
	return &pb.GetNATPoolStatsResponse{Pools: s.pools}, nil
}

func (s *natPoolStatsStub20662) ShowText(
	_ context.Context, _ *pb.ShowTextRequest, _ ...grpc.CallOption,
) (*pb.ShowTextResponse, error) {
	return &pb.ShowTextResponse{}, nil
}

// TestRemoteNATStatsHonorUnknownOccupancy20662 verifies #20662:
// equal-capacity pools with missing (Utilization="unknown"), measured-zero,
// measured-positive occupancy, and address-only ("NOT APPLICABLE") must render
// unknown, full, partial, and NOT APPLICABLE availability respectively in both
// remote summary and pool detail views.
func TestRemoteNATStatsHonorUnknownOccupancy20662(t *testing.T) {
	stub := &natPoolStatsStub20662{
		pools: []*pb.NATPoolStats{
			{
				Name:           "p-unknown",
				Address:        "198.51.100.1/32",
				TotalPorts:     1000,
				UsedPorts:      0,
				AvailablePorts: 1000,
				Utilization:    "unknown",
			},
			{
				Name:           "p-zero",
				Address:        "198.51.100.2/32",
				TotalPorts:     1000,
				UsedPorts:      0,
				AvailablePorts: 1000,
				Utilization:    "0.0%",
			},
			{
				Name:           "p-partial",
				Address:        "198.51.100.3/32",
				TotalPorts:     1000,
				UsedPorts:      250,
				AvailablePorts: 750,
				Utilization:    "25.0%",
			},
			{
				Name:           "p-addr-only",
				Address:        "198.51.100.4/32",
				TotalPorts:     0,
				UsedPorts:      0,
				AvailablePorts: 0,
				Utilization:    "NOT APPLICABLE",
			},
		},
	}
	c := &ctl{client: stub}

	t.Run("summary_view", func(t *testing.T) {
		out := captureStdout(t, func() {
			if err := c.showNATSourceSummary(); err != nil {
				t.Fatalf("showNATSourceSummary: %v", err)
			}
		})
		row := func(name string) []string {
			for _, ln := range strings.Split(out, "\n") {
				f := strings.Fields(ln)
				if len(f) > 0 && f[0] == name {
					return f
				}
			}
			t.Fatalf("missing row %s in:\n%s", name, out)
			return nil
		}
		if r := row("p-unknown"); r[2] != "1000" || r[3] != "unknown" || r[4] != "unknown" || r[5] != "unknown" {
			t.Errorf("p-unknown summary fields = %v, want [p-unknown addr 1000 unknown unknown unknown]", r)
		}
		if r := row("p-zero"); r[2] != "1000" || r[3] != "0" || r[4] != "1000" || r[5] != "0.0%" {
			t.Errorf("p-zero summary fields = %v, want full availability 1000", r)
		}
		if r := row("p-partial"); r[2] != "1000" || r[3] != "250" || r[4] != "750" || r[5] != "25.0%" {
			t.Errorf("p-partial summary fields = %v, want partial availability 750", r)
		}
		if !strings.Contains(out, "p-addr-only") || !strings.Contains(out, "NOT APPLICABLE") {
			t.Errorf("p-addr-only missing NOT APPLICABLE:\n%s", out)
		}
	})

	t.Run("detail_view", func(t *testing.T) {
		for _, tc := range []struct {
			pool string
			want []string
		}{
			{
				pool: "p-unknown",
				want: []string{"Ports allocated: unknown\n", "Ports available: unknown\n", "Utilization: unknown\n"},
			},
			{
				pool: "p-zero",
				want: []string{"Ports allocated: 0\n", "Ports available: 1000\n", "Utilization: 0.0%\n"},
			},
			{
				pool: "p-partial",
				want: []string{"Ports allocated: 250\n", "Ports available: 750\n", "Utilization: 25.0%\n"},
			},
			{
				pool: "p-addr-only",
				want: []string{"Ports allocated: NOT APPLICABLE\n", "Ports available: NOT APPLICABLE\n", "Utilization: NOT APPLICABLE\n"},
			},
		} {
			out := captureStdout(t, func() {
				if err := c.showNATPoolStats(tc.pool); err != nil {
					t.Fatalf("showNATPoolStats(%s): %v", tc.pool, err)
				}
			})
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("detail %s missing %q:\n%s", tc.pool, w, out)
				}
			}
		}
	})
}

// TestRemoteDestPoolsNotInstalledSingleRulePass20776 verifies #20776:
// remote destination pool not-installed reduction visits each rule once
// independent of pool count and preserves TranslateIp-only legacy replies.
func TestRemoteDestPoolsNotInstalledSingleRulePass20776(t *testing.T) {
	rules := []*pb.NATDestInfo{
		{Name: "r-excl", PoolName: "p-excl", NotInstalled: true, NotInstalledReason: "pool invalid"},
		{Name: "r-mixed-1", PoolName: "p-mixed", NotInstalled: true, NotInstalledReason: "bad"},
		{Name: "r-mixed-2", PoolName: "p-mixed", NotInstalled: false},
		// Legacy daemon reply with empty PoolName using TranslateIp key.
		{Name: "r-legacy", TranslateIp: "10.0.0.9", NotInstalled: true, NotInstalledReason: "legacy excluded"},
	}

	visits := 0
	got := reduceRemoteDestPoolsNotInstalled(rules, func() { visits++ })
	if visits != len(rules) {
		t.Fatalf("rule visits = %d, want %d (#20776)", visits, len(rules))
	}
	if got["p-excl"] != "pool invalid" {
		t.Fatalf("p-excl reason = %q, want pool invalid", got["p-excl"])
	}
	if got["p-mixed"] != "" {
		t.Fatalf("p-mixed reason = %q, want empty", got["p-mixed"])
	}
	if got["p-unreferenced"] != "" {
		t.Fatalf("p-unreferenced reason = %q, want empty", got["p-unreferenced"])
	}
	if got["10.0.0.9"] != "legacy excluded" {
		t.Fatalf("legacy TranslateIp reason = %q, want legacy excluded", got["10.0.0.9"])
	}
}
