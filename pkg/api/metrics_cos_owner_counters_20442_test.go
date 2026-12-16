package api

import (
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

type cosOwnerCounterStubDP20442 struct {
	*dataplane.Manager
	owner uint64
	peer  uint64
}

func (*cosOwnerCounterStubDP20442) IsLoaded() bool { return true }

func (d *cosOwnerCounterStubDP20442) Status() (dpuserspace.ProcessStatus, error) {
	ownerWorker := uint32(1)
	return dpuserspace.ProcessStatus{
		CoSInterfaces: []dpuserspace.CoSInterfaceStatus{{
			Ifindex: 7,
			Queues: []dpuserspace.CoSQueueStatus{{
				QueueID:       2,
				OwnerWorkerID: &ownerWorker,
				OwnerPPS:      d.owner,
				PeerPPS:       d.peer,
			}},
		}},
	}, nil
}

// TestCoSOwnerAndPeerPacketTotalsExportedAsCounters20442 pins #20442:
// owner_pps and peer_pps are monotonic packet accumulators, so Prometheus must
// export them as COUNTER families named xpf_cos_owner_packets_total and
// xpf_cos_peer_packets_total (never gauges named _pps claiming operator clear),
// advancing monotonically across scrapes.
func TestCoSOwnerAndPeerPacketTotalsExportedAsCounters20442(t *testing.T) {
	dp := &cosOwnerCounterStubDP20442{
		Manager: dataplane.New(),
		owner:   1000,
		peer:    250,
	}
	c := newCollector(&Server{dp: dp})

	scrape := func() map[string]*dto.MetricFamily {
		reg := prometheus.NewPedanticRegistry()
		reg.MustRegister(c)
		mfs, err := reg.Gather()
		if err != nil {
			t.Fatalf("Gather: %v", err)
		}
		out := make(map[string]*dto.MetricFamily, len(mfs))
		for _, mf := range mfs {
			out[mf.GetName()] = mf
		}
		return out
	}

	first := scrape()
	for _, legacy := range []string{"xpf_cos_owner_pps", "xpf_cos_peer_pps"} {
		if _, ok := first[legacy]; ok {
			t.Fatalf("legacy mislabelled gauge %q must not be emitted", legacy)
		}
	}
	for _, tc := range []struct {
		name string
		want float64
	}{
		{"xpf_cos_owner_packets_total", 1000},
		{"xpf_cos_peer_packets_total", 250},
	} {
		mf, ok := first[tc.name]
		if !ok {
			t.Fatalf("missing counter family %q", tc.name)
		}
		if mf.GetType() != dto.MetricType_COUNTER {
			t.Errorf("%s type = %v, want COUNTER", tc.name, mf.GetType())
		}
		if strings.Contains(strings.ToLower(mf.GetHelp()), "cleared by operator") {
			t.Errorf("%s HELP must not claim nonexistent operator clear: %q", tc.name, mf.GetHelp())
		}
		if len(mf.GetMetric()) != 1 || mf.GetMetric()[0].GetCounter().GetValue() != tc.want {
			t.Errorf("%s scrape 1 = %+v, want %v", tc.name, mf.GetMetric(), tc.want)
		}
	}

	// Second scrape after more packets accumulate must advance monotonically.
	dp.owner = 1750
	dp.peer = 600
	second := scrape()
	if got := second["xpf_cos_owner_packets_total"].GetMetric()[0].GetCounter().GetValue(); got != 1750 {
		t.Errorf("scrape 2 xpf_cos_owner_packets_total = %v, want 1750", got)
	}
	if got := second["xpf_cos_peer_packets_total"].GetMetric()[0].GetCounter().GetValue(); got != 600 {
		t.Errorf("scrape 2 xpf_cos_peer_packets_total = %v, want 600", got)
	}
}
