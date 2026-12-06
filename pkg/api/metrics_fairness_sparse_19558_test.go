package api

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestEmitFairnessThroughputGaugesSparseStalledFlow19558 verifies end-to-end
// through the Prometheus collector that an intermittently absent stalled flow
// (dropping out of FlowWorkerMap between scrapes because its inter-packet gap
// exceeds ACTIVE_WINDOW_EPOCHS) yields its cumulative byte delta on
// reappearance and drives both xpf_fairness_observed_cov and
// xpf_fairness_starved_flows.
func TestEmitFairnessThroughputGaugesSparseStalledFlow19558(t *testing.T) {
	store := newDescriptorCoverageStore(t)
	c := newCollector(&Server{store: store})

	queueID := uint8(4)
	healthyTuple := dpuserspace.FlowTupleStatus{
		AddrFamily: 2, Protocol: 6,
		SrcIP: "10.0.0.1", DstIP: "198.51.100.1", SrcPort: 10001, DstPort: 5201,
	}
	stalledTuple := dpuserspace.FlowTupleStatus{
		AddrFamily: 2, Protocol: 6,
		SrcIP: "10.0.0.2", DstIP: "198.51.100.1", SrcPort: 10002, DstPort: 5201,
	}
	mkStatus := func(healthyBytes uint64, includeStalled bool, stalledBytes uint64) dpuserspace.ProcessStatus {
		rows := []dpuserspace.FlowWorkerStatus{{
			EgressIfindex:  80,
			CoSQueueID:     &queueID,
			WorkerID:       0,
			ForwardWireKey: healthyTuple,
			ObservedBytes:  healthyBytes,
		}}
		if includeStalled {
			rows = append(rows, dpuserspace.FlowWorkerStatus{
				EgressIfindex:  80,
				CoSQueueID:     &queueID,
				WorkerID:       1,
				ForwardWireKey: stalledTuple,
				ObservedBytes:  stalledBytes,
			})
		}
		return dpuserspace.ProcessStatus{
			Workers: 2,
			CoSInterfaces: []dpuserspace.CoSInterfaceStatus{{
				Ifindex: 80,
				Queues:  []dpuserspace.CoSQueueStatus{{QueueID: int(queueID), TransmitRateBytes: 500}},
			}},
			CoSActiveFlowCounts: []dpuserspace.CoSActiveFlowCountStatus{
				{Ifindex: 80, QueueID: queueID, WorkerID: 0, ActiveFlowCount: 1},
				{Ifindex: 80, QueueID: queueID, WorkerID: 1, ActiveFlowCount: 1},
			},
			FlowWorkerMap: rows,
		}
	}

	collectValues := func(status dpuserspace.ProcessStatus) map[string]float64 {
		ch := make(chan prometheus.Metric)
		go func() {
			c.emitFairnessThroughputGauges(ch, status)
			close(ch)
		}()
		vals := make(map[string]float64)
		for m := range ch {
			var pb dto.Metric
			if err := m.Write(&pb); err != nil {
				t.Fatalf("Write metric %s: %v", descName(m.Desc()), err)
			}
			switch {
			case pb.Gauge != nil:
				vals[descName(m.Desc())] = pb.Gauge.GetValue()
			case pb.Counter != nil:
				vals[descName(m.Desc())] = pb.Counter.GetValue()
			}
		}
		return vals
	}

	// Scrape 1: both flows present (baseline).
	_ = collectValues(mkStatus(1_000, true, 1_000))
	time.Sleep(2 * time.Millisecond)

	// Scrape 2: stalled flow absent from FlowWorkerMap; healthy flow advances.
	_ = collectValues(mkStatus(201_000, false, 0))
	time.Sleep(2 * time.Millisecond)

	// Scrape 3: stalled flow reappears with +1500 bytes (RTO retransmit).
	vals := collectValues(mkStatus(401_000, true, 2_500))
	cov, ok := vals["xpf_fairness_observed_cov"]
	if !ok {
		t.Fatalf("missing xpf_fairness_observed_cov in emitted metrics: %v", vals)
	}
	if cov <= 0.9 {
		t.Fatalf("xpf_fairness_observed_cov = %.6f, want > 0.9 (stalled flow delta lost)", cov)
	}
	starved, ok := vals["xpf_fairness_starved_flows"]
	if !ok {
		t.Fatalf("missing xpf_fairness_starved_flows in emitted metrics: %v", vals)
	}
	if starved != 1 {
		t.Fatalf("xpf_fairness_starved_flows = %.0f, want 1", starved)
	}
}
