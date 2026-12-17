package api

import (
	"encoding/json"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestIPsecInnerWorkerQueueBusyFoldedIntoAdvertisedMetric20733 pins #20733:
// xpf_userspace_ipsec_inner_worker_queue_full_total advertises full, closed,
// contended, or capped ingress enqueues, so Rust-emitted
// ipsec_inner_worker_queue_busy_total must be included in the emitted counter
// across pure-busy, pure-full, mixed, and legacy payloads.
func TestIPsecInnerWorkerQueueBusyFoldedIntoAdvertisedMetric20733(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		want    float64
	}{
		{
			name:    "pure busy contention",
			payload: `{"ipsec_inner_worker_queue_busy_total":42}`,
			want:    42,
		},
		{
			name:    "pure full exhaustion",
			payload: `{"ipsec_inner_worker_queue_full_total":17}`,
			want:    17,
		},
		{
			name:    "mixed full and busy",
			payload: `{"ipsec_inner_worker_queue_full_total":17,"ipsec_inner_worker_queue_busy_total":42}`,
			want:    59,
		},
		{
			name:    "legacy payload omitting busy",
			payload: `{}`,
			want:    0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var status dpuserspace.ProcessStatus
			if err := json.Unmarshal([]byte(tc.payload), &status); err != nil {
				t.Fatalf("decode ProcessStatus: %v", err)
			}
			collector := newCollector(nil)
			ch := make(chan prometheus.Metric)
			go func() {
				collector.emitUserspaceDynamicBufferMetrics(ch, status)
				close(ch)
			}()
			var metrics []prometheus.Metric
			for m := range ch {
				metrics = append(metrics, m)
			}
			assertCounterClose(t, metrics, collector.userspaceIpsecInnerWorkerQueueFull, nil, tc.want)
		})
	}
}
