package api

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func TestUserspaceDPIMetricsEmit19583(t *testing.T) {
	c := newCollector(nil)
	status := dpuserspace.ProcessStatus{
		DPIStatus: &dpuserspace.DpiStatusSnapshot{
			Enabled:                true,
			Backend:                "pure-rust-zero-alloc",
			PacketsInspected:       500,
			BytesInspected:         256000,
			FlowsClassified:        80,
			FlowsBypassedFinalized: 12000,
			LateBindingDenies:      3,
			LateBindingRejects:     2,
			CustomSignatureHits:    14,
			ProtocolFlows: map[string]uint64{
				"tls":  50,
				"quic": 30,
			},
		},
	}

	ch := make(chan prometheus.Metric)
	go func() {
		c.emitUserspaceDPI19583(ch, status)
		close(ch)
	}()
	var got []prometheus.Metric
	for m := range ch {
		got = append(got, m)
	}
	if len(got) != 9 {
		t.Fatalf("emitted %d metrics, want 9 (7 scalar + 2 protocol)", len(got))
	}
	assertGaugeClose(t, got, c.userspaceDPIEnabled, nil, 1)
	assertCounterClose(t, got, c.userspaceDPIPacketsInspected, nil, 500)
	assertCounterClose(t, got, c.userspaceDPIBytesInspected, nil, 256000)
	assertCounterClose(t, got, c.userspaceDPIFlowsClassified, nil, 80)
	assertCounterClose(t, got, c.userspaceDPIFlowsBypassed, nil, 12000)
	assertCounterClose(t, got, c.userspaceDPILateBindingDenies, nil, 5)
	assertCounterClose(t, got, c.userspaceDPICustomHits, nil, 14)
	assertCounterClose(t, got, c.userspaceDPIProtocolFlows, map[string]string{"protocol": "tls"}, 50)
	assertCounterClose(t, got, c.userspaceDPIProtocolFlows, map[string]string{"protocol": "quic"}, 30)

	// Verify all descriptors are declared via Describe().
	dch := make(chan *prometheus.Desc)
	go func() {
		c.Describe(dch)
		close(dch)
	}()
	seen := map[*prometheus.Desc]bool{}
	for d := range dch {
		seen[d] = true
	}
	for _, d := range []*prometheus.Desc{
		c.userspaceDPIEnabled,
		c.userspaceDPIPacketsInspected,
		c.userspaceDPIBytesInspected,
		c.userspaceDPIFlowsClassified,
		c.userspaceDPIFlowsBypassed,
		c.userspaceDPILateBindingDenies,
		c.userspaceDPICustomHits,
		c.userspaceDPIProtocolFlows,
	} {
		if d == nil || !seen[d] {
			t.Fatalf("descriptor %v not declared in Describe", d)
		}
	}
}
