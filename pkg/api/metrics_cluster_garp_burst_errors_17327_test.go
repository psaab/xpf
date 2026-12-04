package api

import (
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func gatherPedantic17327(t *testing.T, c *xpfCollector) []*dto.MetricFamily {
	t.Helper()
	reg := prometheus.NewPedanticRegistry()
	if err := reg.Register(c); err != nil {
		t.Fatalf("register collector: %v", err)
	}
	mfs, err := reg.Gather()
	if err != nil {
		t.Fatalf("pedantic Gather() failed: %v", err)
	}
	return mfs
}

func garpBurstErrorsSample17327(t *testing.T, mfs []*dto.MetricFamily) (float64, bool) {
	t.Helper()
	for _, mf := range mfs {
		if mf.GetName() != "xpf_cluster_garp_burst_send_errors_total" {
			continue
		}
		if mf.GetType() != dto.MetricType_COUNTER {
			t.Fatalf("xpf_cluster_garp_burst_send_errors_total type = %v, want COUNTER", mf.GetType())
		}
		if len(mf.GetMetric()) != 1 {
			t.Fatalf("xpf_cluster_garp_burst_send_errors_total metric count = %d, want 1", len(mf.GetMetric()))
		}
		return mf.GetMetric()[0].GetCounter().GetValue(), true
	}
	return 0, false
}

// #17327: xpf_cluster_garp_burst_send_errors_total reports 0 when healthy,
// increments monotonically as burst follow-up send errors occur, and emits
// before the dataplane gate (dp == nil).
func TestClusterGARPBurstSendErrorsMetric17327(t *testing.T) {
	var count atomic.Uint64
	srv := NewServer(Config{
		ClusterGARPBurstSendErrorsFn: count.Load,
	})
	if srv.clusterGARPBurstSendErrorsFn == nil {
		t.Fatal("NewServer dropped Config.ClusterGARPBurstSendErrorsFn")
	}
	c := newCollector(srv)

	got, ok := garpBurstErrorsSample17327(t, gatherPedantic17327(t, c))
	if !ok {
		t.Fatal("xpf_cluster_garp_burst_send_errors_total missing on healthy scrape")
	}
	if got != 0 {
		t.Fatalf("healthy xpf_cluster_garp_burst_send_errors_total = %v, want 0", got)
	}

	count.Add(5)
	got, ok = garpBurstErrorsSample17327(t, gatherPedantic17327(t, c))
	if !ok || got != 5 {
		t.Fatalf("after +5 errors: sample = (%v, %v), want (5, true)", got, ok)
	}

	count.Add(2)
	got, ok = garpBurstErrorsSample17327(t, gatherPedantic17327(t, c))
	if !ok || got != 7 {
		t.Fatalf("after +2 errors: sample = (%v, %v), want (7, true)", got, ok)
	}
}

// #17327: unwired hook omits the family rather than panicking or fabricating
// a sample on a bare test Server.
func TestClusterGARPBurstSendErrorsOmittedWhenUnwired17327(t *testing.T) {
	if val, ok := garpBurstErrorsSample17327(t, gatherPedantic17327(t, newCollector(&Server{}))); ok {
		t.Fatalf("unwired collector emitted xpf_cluster_garp_burst_send_errors_total = %v, want omitted", val)
	}
}
