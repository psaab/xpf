package api

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type bridgeFilterUserspaceDP20284 struct {
	*dataplane.Manager
	status dpuserspace.ProcessStatus
}

func (*bridgeFilterUserspaceDP20284) IsLoaded() bool { return true }

func (d *bridgeFilterUserspaceDP20284) Status() (dpuserspace.ProcessStatus, error) {
	return d.status, nil
}

// TestCollectFilterCountersEmitsFamilyBridge20284 pins the #20284 REST/metrics
// follow-up: collectFilterCounters must include cfg.Firewall.FiltersBridge so
// Prometheus emits xpf_filter_hits_total{family="bridge",...} for counted
// bridge terms (and implicit discard when no catch-all is authored).
func TestCollectFilterCountersEmitsFamilyBridge20284(t *testing.T) {
	store := newFilterStore(t, []string{
		"set firewall family bridge filter l2-edge term drop-arp-spoof from ether-type arp",
		"set firewall family bridge filter l2-edge term drop-arp-spoof then count drop-arp-spoof",
		"set firewall family bridge filter l2-edge term drop-arp-spoof then discard",
		"set firewall family bridge filter l2-edge term uncounted-accept from vlan-id 100",
		"set firewall family bridge filter l2-edge term uncounted-accept then accept",
	})

	c := newCollector(&Server{store: store})

	dp := &bridgeFilterUserspaceDP20284{
		Manager: dataplane.New(),
		status: dpuserspace.ProcessStatus{
			FilterTermCounters: []dpuserspace.FirewallFilterTermCounterStatus{
				{
					Family:      "bridge",
					FilterName:  "l2-edge",
					TermName:    "drop-arp-spoof",
					TermOrdinal: 0,
					Packets:     42,
					Bytes:       2688,
				},
				{
					Family:      "bridge",
					FilterName:  "l2-edge",
					TermName:    dpuserspace.ImplicitDiscardTermName,
					TermOrdinal: 2,
					Packets:     7,
					Bytes:       448,
				},
			},
		},
	}

	ch := make(chan prometheus.Metric, 32)
	c.collectFilterCounters(ch, dp, fetchUserspaceStatus(dp))
	close(ch)

	got := make(map[string]float64)
	for m := range ch {
		if !strings.Contains(m.Desc().String(), "xpf_filter_hits_total") {
			continue
		}
		var pb dto.Metric
		if err := m.Write(&pb); err != nil {
			t.Fatalf("metric write: %v", err)
		}
		var family, filter, term string
		for _, lp := range pb.GetLabel() {
			switch lp.GetName() {
			case "family":
				family = lp.GetValue()
			case "filter":
				filter = lp.GetValue()
			case "term":
				term = lp.GetValue()
			}
		}
		got[family+"|"+filter+"|"+term] = pb.GetCounter().GetValue()
	}

	if v, ok := got["bridge|l2-edge|drop-arp-spoof"]; !ok || v != 42 {
		t.Fatalf("bridge counted term series = (%v, %v), want (42, true); got=%v", v, ok, got)
	}
	if v, ok := got["bridge|l2-edge|"+dpuserspace.ImplicitDiscardTermName]; !ok || v != 7 {
		t.Fatalf("bridge implicit-discard series = (%v, %v), want (7, true); got=%v", v, ok, got)
	}
	if _, ok := got["bridge|l2-edge|uncounted-accept"]; ok {
		t.Fatalf("uncounted bridge term must not emit a series; got=%v", got)
	}
}
