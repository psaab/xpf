package api

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ipmon"
)

func TestIPMonMetricsCountsRemovedPolicyAppliedRoutesWithoutInventingHealth20663(t *testing.T) {
	statuses := []ipmon.PolicyStatus{
		{
			Name:    "wan-failover",
			Removed: true,
			AppliedRoutes: []config.RouteOverlayEntry{
				{Policy: "wan-failover", Destination: "0.0.0.0/0", NextHop: "198.51.100.2"},
				{Policy: "wan-failover", Destination: "10.0.0.0/8", NextHop: "198.51.100.2"},
			},
		},
	}

	c := newCollector(&Server{
		ipmonStatusFn: func() []ipmon.PolicyStatus { return statuses },
	})

	collect := func() map[string]float64 {
		ch := make(chan prometheus.Metric, 64)
		c.collectSystemMetrics(ch)
		close(ch)
		got := make(map[string]float64)
		for m := range ch {
			desc := m.Desc().String()
			var pb dto.Metric
			if err := m.Write(&pb); err != nil {
				t.Fatalf("m.Write: %v", err)
			}
			for _, name := range []string{
				"xpf_ipmon_routes_applied",
				"xpf_ipmon_routes_desired",
				"xpf_ipmon_policy_failed",
				"xpf_ipmon_policy_transitions_total",
			} {
				if strings.Contains(desc, `fqName: "`+name+`"`) {
					if pb.Gauge != nil {
						got[name] = pb.GetGauge().GetValue()
					} else if pb.Counter != nil {
						got[name] = pb.GetCounter().GetValue()
					}
				}
			}
		}
		return got
	}

	// While deleted policy still holds 2 applied routes pending withdrawal:
	// routes_applied must be 2, routes_desired must be 0, and NO policy_failed
	// or policy_transitions series may be invented for the removed policy.
	m1 := collect()
	if got := m1["xpf_ipmon_routes_applied"]; got != 2 {
		t.Fatalf("xpf_ipmon_routes_applied = %v, want 2", got)
	}
	if got := m1["xpf_ipmon_routes_desired"]; got != 0 {
		t.Fatalf("xpf_ipmon_routes_desired = %v, want 0", got)
	}
	if _, exists := m1["xpf_ipmon_policy_failed"]; exists {
		t.Fatalf("unexpected xpf_ipmon_policy_failed synthesized for removed policy")
	}
	if _, exists := m1["xpf_ipmon_policy_transitions_total"]; exists {
		t.Fatalf("unexpected xpf_ipmon_policy_transitions_total synthesized for removed policy")
	}

	// Once withdrawal converges and Status() is empty, routes_applied drops to 0.
	statuses = nil
	m2 := collect()
	if got := m2["xpf_ipmon_routes_applied"]; got != 0 {
		t.Fatalf("xpf_ipmon_routes_applied after withdrawal = %v, want 0", got)
	}
}
