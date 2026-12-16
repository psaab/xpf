package api

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/pcp"
)

func TestCollectPCPListenerMetrics20193(t *testing.T) {
	run := func(st *pcp.Stats) map[string]float64 {
		srv := &Server{
			pcpStatsFn: func() *pcp.Stats { return st },
		}
		reg := prometheus.NewPedanticRegistry()
		col := newCollector(srv)
		if err := reg.Register(col); err != nil {
			t.Fatalf("register collector: %v", err)
		}
		mfs, err := reg.Gather()
		if err != nil {
			t.Fatalf("gather: %v", err)
		}
		got := make(map[string]float64)
		for _, mf := range mfs {
			if mf.GetType() == dto.MetricType_GAUGE && len(mf.GetMetric()) == 1 {
				got[mf.GetName()] = mf.GetMetric()[0].GetGauge().GetValue()
			}
		}
		return got
	}

	down := run(&pcp.Stats{
		ListenerStateKnown: true,
		BindingsDesired:    2,
		BindingsActive:     0,
		BindingsFailed:     2,
		ListenerRetrying:   true,
	})
	if down["xpf_nat_pcp_listener_active_bindings"] != 0 ||
		down["xpf_nat_pcp_listener_desired_bindings"] != 2 ||
		down["xpf_nat_pcp_listener_degraded"] != 1 ||
		down["xpf_nat_pcp_listener_retrying"] != 1 {
		t.Fatalf("down listener metrics mismatch: %+v", down)
	}

	healthy := run(&pcp.Stats{
		ListenerStateKnown: true,
		BindingsDesired:    2,
		BindingsActive:     2,
	})
	if healthy["xpf_nat_pcp_listener_active_bindings"] != 2 ||
		healthy["xpf_nat_pcp_listener_desired_bindings"] != 2 ||
		healthy["xpf_nat_pcp_listener_degraded"] != 0 ||
		healthy["xpf_nat_pcp_listener_retrying"] != 0 {
		t.Fatalf("healthy listener metrics mismatch: %+v", healthy)
	}
}
