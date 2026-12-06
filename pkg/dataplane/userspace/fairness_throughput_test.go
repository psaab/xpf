package userspace

import (
	"math"
	"testing"
	"time"
)

func TestFairnessThroughputWindowComputesRollingCoVAndSaturation(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 1_000, 1_000)

	if got := window.Update(now, status); len(got) != 0 {
		t.Fatalf("first update produced %d summaries, want 0", len(got))
	}

	status.FlowWorkerMap[0].ObservedBytes = 6_000
	status.FlowWorkerMap[1].ObservedBytes = 2_000
	got := window.Update(now.Add(10*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("second update produced %d summaries, want 1", len(got))
	}
	summary := got[0]
	if !summary.Saturated {
		t.Fatalf("Saturated = false, want true: %+v", summary)
	}
	if summary.FlowCount != 2 {
		t.Fatalf("FlowCount = %d, want 2", summary.FlowCount)
	}
	if math.Abs(summary.ObservedCoV-(2.0/3.0)) > 0.0001 {
		t.Fatalf("ObservedCoV = %.6f, want %.6f", summary.ObservedCoV, 2.0/3.0)
	}
	if summary.ObservedBytes != 6_000 {
		t.Fatalf("ObservedBytes = %d, want 6000", summary.ObservedBytes)
	}
	if summary.WindowSeconds != 10 {
		t.Fatalf("WindowSeconds = %.1f, want 10", summary.WindowSeconds)
	}
}

func TestFairnessThroughputWindowCountsStarvedFlowsOnce(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 1_000, 1_000)

	window.Update(now, status)
	status.FlowWorkerMap[0].ObservedBytes = 101_000
	status.FlowWorkerMap[1].ObservedBytes = 1_100
	got := window.Update(now.Add(10*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("second update produced %d summaries, want 1", len(got))
	}
	if got[0].StarvedFlowsTotal != 1 {
		t.Fatalf("StarvedFlowsTotal = %d, want 1", got[0].StarvedFlowsTotal)
	}

	status.FlowWorkerMap[0].ObservedBytes = 201_000
	status.FlowWorkerMap[1].ObservedBytes = 1_200
	got = window.Update(now.Add(20*time.Second), status)
	if got[0].StarvedFlowsTotal != 1 {
		t.Fatalf("StarvedFlowsTotal after repeated starvation = %d, want 1", got[0].StarvedFlowsTotal)
	}
}

func TestFairnessThroughputWindowAdvancesDuringIdleScrapes(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 1_000, 1_000)

	window.Update(now, status)
	status.FlowWorkerMap[0].ObservedBytes = 6_000
	got := window.Update(now.Add(10*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("second update produced %d summaries, want 1", len(got))
	}
	if !got[0].Saturated {
		t.Fatalf("Saturated after 500 B/s sample = false, want true: %+v", got[0])
	}

	status.FlowWorkerMap = nil
	got = window.Update(now.Add(20*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("idle update produced %d summaries, want 1", len(got))
	}
	if got[0].Saturated {
		t.Fatalf("Saturated after idle wall-clock advance = true, want false: %+v", got[0])
	}
	if got[0].WindowSeconds != 20 {
		t.Fatalf("WindowSeconds after idle update = %.1f, want 20", got[0].WindowSeconds)
	}
}

func TestFairnessThroughputWindowPrunesBoundarySampleWithoutCapping(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 1_000, 1_000)

	window.Update(now, status)
	for step := 1; step <= 4; step++ {
		status.FlowWorkerMap[0].ObservedBytes += 5_000
		got := window.Update(now.Add(time.Duration(step)*10*time.Second), status)
		if len(got) != 1 {
			t.Fatalf("step %d produced %d summaries, want 1", step, len(got))
		}
		if step == 4 {
			if got[0].ObservedBytes != 15_000 {
				t.Fatalf("ObservedBytes after boundary prune = %d, want 15000", got[0].ObservedBytes)
			}
			if got[0].WindowSeconds != 30 {
				t.Fatalf("WindowSeconds after boundary prune = %.1f, want 30", got[0].WindowSeconds)
			}
		}
	}
}

// TestFairnessThroughputWindowDuplicateTupleAcrossBindingsAddsNoPhantomBytes
// pins the #13091 contract: two bindings reporting the same (egress
// ifindex, CoS queue, forward wire key) are two independent ObservedBytes
// counters. Completely static counters must add zero bytes on every
// scrape, and real progress must contribute each counter's own delta
// exactly once. Pre-fix, the (queue, tuple)-only key let the duplicate
// rows overwrite w.prev in place, so each scrape after the first
// fabricated min(a, b) + |a - b| phantom bytes via the counter-reset
// branch (1_000 per scrape for the values below).
func TestFairnessThroughputWindowDuplicateTupleAcrossBindingsAddsNoPhantomBytes(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	dupTuple := FlowTupleStatus{
		AddrFamily: 2,
		Protocol:   6,
		SrcIP:      "10.0.0.9",
		DstIP:      "198.51.100.1",
		SrcPort:    10009,
		DstPort:    5201,
	}
	status := throughputStatus(queueID, 1_000, 500)
	status.FlowWorkerMap[1].ForwardWireKey = dupTuple
	status.FlowWorkerMap[0].ForwardWireKey = dupTuple
	status.FlowWorkerMap[0].Slot = 0
	status.FlowWorkerMap[1].Slot = 1

	if got := window.Update(now, status); len(got) != 0 {
		t.Fatalf("first update produced %d summaries, want 0", len(got))
	}
	// Zero packet progress on every row: no summary may carry new bytes.
	for step := 1; step <= 2; step++ {
		if got := window.Update(now.Add(time.Duration(step)*10*time.Second), status); len(got) != 0 {
			t.Fatalf("static scrape %d produced %d summaries, want 0: %+v", step, len(got), got)
		}
	}
	// Real progress: each counter adds its own delta once (1_000 + 1_000),
	// with no reset-branch inflation and no lost bytes.
	status.FlowWorkerMap[0].ObservedBytes = 2_000
	status.FlowWorkerMap[1].ObservedBytes = 1_500
	got := window.Update(now.Add(30*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("progress scrape produced %d summaries, want 1", len(got))
	}
	if got[0].ObservedBytes != 2_000 {
		t.Fatalf("ObservedBytes = %d, want 2000", got[0].ObservedBytes)
	}
	if got[0].FlowCount != 2 {
		t.Fatalf("FlowCount = %d, want 2 (one flow per binding counter)", got[0].FlowCount)
	}
}

func TestFairnessThroughputWindowTruncationResetsWindow(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 1_000, 1_000)

	window.Update(now, status)
	status.FlowWorkerMap[0].ObservedBytes = 6_000
	got := window.Update(now.Add(10*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("second update produced %d summaries, want 1", len(got))
	}

	truncated := status
	truncated.FlowWorkerMapTruncated = true
	if got := window.Update(now.Add(20*time.Second), truncated); len(got) != 0 {
		t.Fatalf("truncated update produced %d summaries, want 0", len(got))
	}

	status.FlowWorkerMap[0].ObservedBytes = 7_000
	got = window.Update(now.Add(30*time.Second), status)
	if len(got) != 0 {
		t.Fatalf("post-truncation baseline update produced stale summaries: %+v", got)
	}

	status.FlowWorkerMap[0].ObservedBytes = 8_000
	got = window.Update(now.Add(40*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("post-truncation delta update produced %d summaries, want 1", len(got))
	}
	if got[0].WindowSeconds != 10 {
		t.Fatalf("post-truncation WindowSeconds = %.1f, want 10", got[0].WindowSeconds)
	}
}

func TestFairnessThroughputWindowDoesNotInflateSaturationAtWindowBoundary(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 0, 0)

	window.Update(now, status)

	var got []FairnessThroughputSummary
	for i := 1; i <= 4; i++ {
		status.FlowWorkerMap[0].ObservedBytes += 2_000
		status.FlowWorkerMap[1].ObservedBytes += 2_000
		got = window.Update(now.Add(time.Duration(i)*10*time.Second), status)
	}
	if len(got) != 1 {
		t.Fatalf("boundary update produced %d summaries, want 1", len(got))
	}
	if got[0].Saturated {
		t.Fatalf("Saturated at steady 400 B/s = true, want false: %+v", got[0])
	}
	if got[0].ObservedBytes != 12_000 {
		t.Fatalf("ObservedBytes at boundary = %d, want 12000", got[0].ObservedBytes)
	}
	if got[0].WindowSeconds != 30 {
		t.Fatalf("WindowSeconds at boundary = %.1f, want 30", got[0].WindowSeconds)
	}
}

func TestFairnessThroughputWindowPrunesStarvedFlowDedup(t *testing.T) {
	window := NewFairnessThroughputWindow(5 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 1_000, 1_000)

	window.Update(now, status)
	status.FlowWorkerMap[0].ObservedBytes = 101_000
	status.FlowWorkerMap[1].ObservedBytes = 1_001
	got := window.Update(now.Add(time.Second), status)
	if len(got) != 1 {
		t.Fatalf("second update produced %d summaries, want 1", len(got))
	}
	if got[0].StarvedFlowsTotal != 1 {
		t.Fatalf("StarvedFlowsTotal = %d, want 1", got[0].StarvedFlowsTotal)
	}

	status.FlowWorkerMap = status.FlowWorkerMap[:1]
	status.FlowWorkerMap[0].ObservedBytes = 201_000
	got = window.Update(now.Add(10*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("after prune produced %d summaries, want 1", len(got))
	}

	second := throughputStatus(queueID, 0, 5_000).FlowWorkerMap[1]
	status.FlowWorkerMap = append(status.FlowWorkerMap, second)
	status.FlowWorkerMap[0].ObservedBytes = 202_000
	window.Update(now.Add(11*time.Second), status)

	status.FlowWorkerMap[0].ObservedBytes = 302_000
	status.FlowWorkerMap[1].ObservedBytes = 5_001
	got = window.Update(now.Add(12*time.Second), status)
	if got[0].StarvedFlowsTotal != 2 {
		t.Fatalf("StarvedFlowsTotal after re-entry = %d, want 2", got[0].StarvedFlowsTotal)
	}
}

func TestFairnessThroughputWindowPrunesOldSamples(t *testing.T) {
	window := NewFairnessThroughputWindow(15 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 1_000, 1_000)

	window.Update(now, status)
	status.FlowWorkerMap[0].ObservedBytes = 2_000
	status.FlowWorkerMap[1].ObservedBytes = 2_000
	got := window.Update(now.Add(10*time.Second), status)
	if len(got) != 1 || got[0].ObservedBytes != 2_000 {
		t.Fatalf("after first delta got %+v, want 2000 observed bytes", got)
	}

	status.FlowWorkerMap[0].ObservedBytes = 3_000
	status.FlowWorkerMap[1].ObservedBytes = 3_000
	got = window.Update(now.Add(30*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("after prune got %d summaries, want 1", len(got))
	}
	if got[0].ObservedBytes != 2_000 {
		t.Fatalf("ObservedBytes after prune = %d, want 2000", got[0].ObservedBytes)
	}
}

func TestFairnessThroughputWindowEqualFlowEstimate(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 0, 0)
	status.CoSActiveFlowCounts = []CoSActiveFlowCountStatus{
		{Ifindex: 80, QueueID: queueID, WorkerID: 0, ActiveFlowCount: 3},
		{Ifindex: 80, QueueID: queueID, WorkerID: 1, ActiveFlowCount: 1},
	}

	window.Update(now, status)
	status.FlowWorkerMap[0].ObservedBytes = 12_000
	status.FlowWorkerMap[1].ObservedBytes = 8_000
	got := window.Update(now.Add(10*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("second update produced %d summaries, want 1", len(got))
	}
	estimate := got[0].EqualFlowEstimate
	if !estimate.Valid {
		t.Fatalf("EqualFlowEstimate.Valid = false, want true: %+v", estimate)
	}
	if estimate.ActiveWorkers != 2 || estimate.SampledActiveWorkers != 2 || estimate.UnsampledActiveWorkers != 0 {
		t.Fatalf("worker counts = active %d sampled %d unsampled %d, want 2/2/0",
			estimate.ActiveWorkers, estimate.SampledActiveWorkers, estimate.UnsampledActiveWorkers)
	}
	if math.Abs(estimate.TargetPerFlowBPS-3_200) > 0.0001 {
		t.Fatalf("TargetPerFlowBPS = %.3f, want 3200", estimate.TargetPerFlowBPS)
	}
	if math.Abs(estimate.ObservedBPS-16_000) > 0.0001 {
		t.Fatalf("ObservedBPS = %.3f, want 16000", estimate.ObservedBPS)
	}
	if math.Abs(estimate.CappedBPS-12_800) > 0.0001 {
		t.Fatalf("CappedBPS = %.3f, want 12800", estimate.CappedBPS)
	}
	if math.Abs(estimate.SuppressedBPS-3_200) > 0.0001 {
		t.Fatalf("SuppressedBPS = %.3f, want 3200", estimate.SuppressedBPS)
	}
	if math.Abs(estimate.ThroughputLossRatio-0.2) > 0.0001 {
		t.Fatalf("ThroughputLossRatio = %.6f, want 0.2", estimate.ThroughputLossRatio)
	}
	if got := estimate.Workers[0].CapBPS; math.Abs(got-9_600) > 0.0001 {
		t.Fatalf("worker 0 CapBPS = %.3f, want 9600", got)
	}
	if got := estimate.Workers[1].CapBPS; math.Abs(got-3_200) > 0.0001 {
		t.Fatalf("worker 1 CapBPS = %.3f, want 3200", got)
	}
	if got := estimate.Workers[1].SuppressedBPS; math.Abs(got-3_200) > 0.0001 {
		t.Fatalf("worker 1 SuppressedBPS = %.3f, want 3200", got)
	}
}

func TestFairnessThroughputWindowEqualFlowEstimateRequiresUntruncatedActiveCounts(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 0, 0)

	window.Update(now, status)
	status.FlowWorkerMap[0].ObservedBytes = 12_000
	status.FlowWorkerMap[1].ObservedBytes = 8_000
	status.CoSActiveFlowCountsTruncated = true
	got := window.Update(now.Add(10*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("second update produced %d summaries, want 1", len(got))
	}
	if got[0].EqualFlowEstimate.Valid {
		t.Fatalf("EqualFlowEstimate.Valid = true with truncated CoS active-flow counts: %+v", got[0].EqualFlowEstimate)
	}
	if got[0].EqualFlowEstimate.ActiveWorkers != 0 {
		t.Fatalf("ActiveWorkers = %d with truncated CoS active-flow counts, want 0", got[0].EqualFlowEstimate.ActiveWorkers)
	}
}

func TestFairnessThroughputWindowEqualFlowEstimateValidityBoundaries(t *testing.T) {
	t.Run("single sampled worker is invalid", func(t *testing.T) {
		window := NewFairnessThroughputWindow(30 * time.Second)
		now := time.Unix(100, 0)
		queueID := uint8(4)
		status := throughputStatus(queueID, 0, 0)
		status.FlowWorkerMap = status.FlowWorkerMap[:1]
		status.CoSActiveFlowCounts = []CoSActiveFlowCountStatus{
			{Ifindex: 80, QueueID: queueID, WorkerID: 0, ActiveFlowCount: 1},
		}

		window.Update(now, status)
		status.FlowWorkerMap[0].ObservedBytes = 12_000
		got := window.Update(now.Add(10*time.Second), status)
		if len(got) != 1 {
			t.Fatalf("second update produced %d summaries, want 1", len(got))
		}
		estimate := got[0].EqualFlowEstimate
		if estimate.Valid {
			t.Fatalf("EqualFlowEstimate.Valid = true for single sampled worker: %+v", estimate)
		}
		if estimate.ActiveWorkers != 1 || estimate.SampledActiveWorkers != 1 {
			t.Fatalf("worker counts = active %d sampled %d, want 1/1", estimate.ActiveWorkers, estimate.SampledActiveWorkers)
		}
	})

	t.Run("all active workers unsampled is invalid", func(t *testing.T) {
		window := NewFairnessThroughputWindow(30 * time.Second)
		now := time.Unix(100, 0)
		queueID := uint8(4)
		status := throughputStatus(queueID, 0, 0)
		status.Workers = 4
		status.CoSActiveFlowCounts = []CoSActiveFlowCountStatus{
			{Ifindex: 80, QueueID: queueID, WorkerID: 2, ActiveFlowCount: 1},
			{Ifindex: 80, QueueID: queueID, WorkerID: 3, ActiveFlowCount: 1},
		}

		window.Update(now, status)
		status.FlowWorkerMap[0].ObservedBytes = 12_000
		status.FlowWorkerMap[1].ObservedBytes = 8_000
		got := window.Update(now.Add(10*time.Second), status)
		if len(got) != 1 {
			t.Fatalf("second update produced %d summaries, want 1", len(got))
		}
		estimate := got[0].EqualFlowEstimate
		if estimate.Valid {
			t.Fatalf("EqualFlowEstimate.Valid = true when all active workers are unsampled: %+v", estimate)
		}
		if estimate.ActiveWorkers != 2 || estimate.SampledActiveWorkers != 0 || estimate.UnsampledActiveWorkers != 2 {
			t.Fatalf("worker counts = active %d sampled %d unsampled %d, want 2/0/2",
				estimate.ActiveWorkers, estimate.SampledActiveWorkers, estimate.UnsampledActiveWorkers)
		}
	})

	t.Run("zero window seconds is invalid", func(t *testing.T) {
		q := &fairnessQueueThroughputWindow{
			bytesByFlow: map[fairnessFlowThroughputKey]uint64{
				{queue: fairnessQueueKey{ifindex: 80, queueID: 4}, tuple: FlowTupleStatus{AddrFamily: 2, Protocol: 6, SrcIP: "10.0.0.1", DstIP: "198.51.100.1", SrcPort: 10001, DstPort: 5201}}: 12_000,
			},
			bytesByWorker: map[uint32]uint64{0: 12_000, 1: 8_000},
			starvedFlows:  make(map[fairnessFlowThroughputKey]struct{}),
		}
		summary := q.summary(fairnessQueueKey{ifindex: 80, queueID: 4}, 0, map[uint32]uint32{0: 1, 1: 1})
		if summary.WindowSeconds != 0 {
			t.Fatalf("WindowSeconds = %.3f, want 0", summary.WindowSeconds)
		}
		if summary.EqualFlowEstimate.Valid {
			t.Fatalf("EqualFlowEstimate.Valid = true with zero window seconds: %+v", summary.EqualFlowEstimate)
		}
	})
}

func TestFairnessThroughputWindowEqualFlowEstimateCapsWorkerIDs(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)
	status := throughputStatus(queueID, 0, 0)
	status.Workers = 2
	status.FlowWorkerMap[1].WorkerID = 4_096
	status.CoSActiveFlowCounts = append(status.CoSActiveFlowCounts,
		CoSActiveFlowCountStatus{Ifindex: 80, QueueID: queueID, WorkerID: 4_096, ActiveFlowCount: 1},
	)

	window.Update(now, status)
	status.FlowWorkerMap[0].ObservedBytes = 12_000
	status.FlowWorkerMap[1].ObservedBytes = 8_000
	got := window.Update(now.Add(10*time.Second), status)
	if len(got) != 1 {
		t.Fatalf("second update produced %d summaries, want 1", len(got))
	}
	queueState := window.queues[fairnessQueueKey{ifindex: 80, queueID: queueID}]
	if queueState == nil {
		t.Fatalf("queue state missing after update")
	}
	if got := queueState.bytesByWorker[0]; got != 12_000 {
		t.Fatalf("bytesByWorker[0] = %d, want 12000", got)
	}
	if _, ok := queueState.bytesByWorker[4_096]; ok {
		t.Fatalf("out-of-range worker ID leaked into bytesByWorker: %+v", queueState.bytesByWorker)
	}
	if len(queueState.bytesByWorker) != 1 {
		t.Fatalf("bytesByWorker length = %d, want 1: %+v", len(queueState.bytesByWorker), queueState.bytesByWorker)
	}
	estimate := got[0].EqualFlowEstimate
	if estimate.Valid {
		t.Fatalf("EqualFlowEstimate.Valid = true after out-of-range worker was ignored: %+v", estimate)
	}
	if estimate.ActiveWorkers != 2 || estimate.SampledActiveWorkers != 1 || estimate.UnsampledActiveWorkers != 1 {
		t.Fatalf("worker counts = active %d sampled %d unsampled %d, want 2/1/1",
			estimate.ActiveWorkers, estimate.SampledActiveWorkers, estimate.UnsampledActiveWorkers)
	}
	for _, worker := range estimate.Workers {
		if worker.WorkerID >= 2 {
			t.Fatalf("out-of-range worker ID leaked into estimate: %+v", estimate.Workers)
		}
	}
}

// TestFairnessThroughputWindowRetiresVanishedQueueIdentity asserts that a
// (ifindex, queueID) that disappears from the status and then idles past the
// rolling window is DELETED from w.queues (retired), while a still-active
// queue is retained. Without retirement the vanished key lingers for the
// process lifetime: the seed-all-keys idle-advancement loop keeps appending
// empty samples to it, so its state never drains on its own, and every scrape
// re-seeds and re-sorts the full historical key slice. Reverting the
// retirement leaves the vanished key present and fails this test.
func TestFairnessThroughputWindowRetiresVanishedQueueIdentity(t *testing.T) {
	window := NewFairnessThroughputWindow(15 * time.Second)
	now := time.Unix(100, 0)
	qA := uint8(4)
	qB := uint8(5)
	keyA := fairnessQueueKey{ifindex: 80, queueID: qA}
	keyB := fairnessQueueKey{ifindex: 80, queueID: qB}

	build := func(includeA bool, aBytes, bBytes uint64) ProcessStatus {
		var flows []FlowWorkerStatus
		if includeA {
			flows = append(flows, FlowWorkerStatus{
				EgressIfindex: 80,
				CoSQueueID:    &qA,
				WorkerID:      0,
				ForwardWireKey: FlowTupleStatus{
					AddrFamily: 2, Protocol: 6,
					SrcIP: "10.0.0.1", DstIP: "198.51.100.1",
					SrcPort: 10001, DstPort: 5201,
				},
				ObservedBytes: aBytes,
			})
		}
		flows = append(flows, FlowWorkerStatus{
			EgressIfindex: 80,
			CoSQueueID:    &qB,
			WorkerID:      1,
			ForwardWireKey: FlowTupleStatus{
				AddrFamily: 2, Protocol: 6,
				SrcIP: "10.0.0.2", DstIP: "198.51.100.1",
				SrcPort: 10002, DstPort: 5201,
			},
			ObservedBytes: bBytes,
		})
		return ProcessStatus{
			Workers: 2,
			CoSInterfaces: []CoSInterfaceStatus{{
				Ifindex: 80,
				Queues: []CoSQueueStatus{
					{QueueID: int(qA), TransmitRateBytes: 500},
					{QueueID: int(qB), TransmitRateBytes: 500},
				},
			}},
			FlowWorkerMap: flows,
		}
	}

	// Baseline observation (no delta yet).
	window.Update(now, build(true, 1_000, 1_000))
	// Both queues take a real sample and register in w.queues.
	window.Update(now.Add(10*time.Second), build(true, 6_000, 6_000))
	if _, ok := window.queues[keyA]; !ok {
		t.Fatalf("queue A missing after active sample")
	}
	if _, ok := window.queues[keyB]; !ok {
		t.Fatalf("queue B missing after active sample")
	}

	// Queue A vanishes from the status but its last sample is still inside
	// the window: it must be RETAINED (recently active), not retired.
	window.Update(now.Add(20*time.Second), build(false, 0, 11_000))
	if _, ok := window.queues[keyA]; !ok {
		t.Fatalf("queue A retired while still inside the rolling window")
	}

	// Advance well past the window with A still absent. A's real sample ages
	// out, draining its state; A is absent from the active set and must be
	// retired. B stays active and must be retained.
	got := window.Update(now.Add(100*time.Second), build(false, 0, 16_000))
	if _, ok := window.queues[keyA]; ok {
		t.Fatalf("vanished queue A not retired from w.queues after idling past the window")
	}
	if _, ok := window.queues[keyB]; !ok {
		t.Fatalf("active queue B was retired")
	}

	// Correctness preserved: the retired queue emits no summary, the active
	// one still does.
	for _, summary := range got {
		if summary.QueueID == qA {
			t.Fatalf("retired queue A still produced a summary: %+v", summary)
		}
	}
	sawB := false
	for _, summary := range got {
		if summary.QueueID == qB {
			sawB = true
		}
	}
	if !sawB {
		t.Fatalf("active queue B produced no summary: %+v", got)
	}

	// A retired key that reappears re-registers cleanly with a fresh
	// baseline (one update to seed w.prev, the next measures a delta).
	window.Update(now.Add(110*time.Second), build(true, 21_000, 21_000))
	window.Update(now.Add(120*time.Second), build(true, 26_000, 26_000))
	if _, ok := window.queues[keyA]; !ok {
		t.Fatalf("queue A did not re-register after reappearing")
	}
}

// TestFairnessThroughputWindowBoundsMemoryUnderQueueChurn drives a long run
// where a fresh (ifindex, queueID) appears, delivers one real sample, then
// vanishes forever — the interface-recreation / ifindex-churn pattern from
// the bug report. With retirement, w.queues is bounded by the active queue
// plus the handful still inside the rolling window; without it, every churned
// identity accumulates for the process lifetime (hundreds here).
func TestFairnessThroughputWindowBoundsMemoryUnderQueueChurn(t *testing.T) {
	window := NewFairnessThroughputWindow(15 * time.Second)
	base := time.Unix(100, 0)
	q := uint8(0)
	maxSeen := 0
	// Each identity spans two updates: a baseline observation then a real
	// delta sample, after which a new ifindex takes over and it never returns.
	for j := 0; j < 400; j++ {
		ifindex := 2_000 + j/2
		observed := uint64(1_000)
		if j%2 == 1 {
			observed = 6_000
		}
		status := ProcessStatus{
			Workers: 1,
			FlowWorkerMap: []FlowWorkerStatus{{
				EgressIfindex: ifindex,
				CoSQueueID:    &q,
				WorkerID:      0,
				ForwardWireKey: FlowTupleStatus{
					AddrFamily: 2, Protocol: 6,
					SrcIP: "10.0.0.1", DstIP: "198.51.100.1",
					SrcPort: 10001, DstPort: 5201,
				},
				ObservedBytes: observed,
			}},
		}
		window.Update(base.Add(time.Duration(j)*10*time.Second), status)
		if n := len(window.queues); n > maxSeen {
			maxSeen = n
		}
	}
	t.Logf("peak w.queues size under churn = %d (200 distinct identities churned)", maxSeen)
	if maxSeen > 8 {
		t.Fatalf("w.queues grew to %d identities under churn; retirement is not bounding memory", maxSeen)
	}
}

// TestFairnessThroughputWindowSparseStalledFlow19558 pins #19558: a flow whose
// inter-packet gap exceeds the dataplane active-flow debug window (~650 ms,
// e.g. a CoS-stalled TCP flow in RTO backoff) drops out of FlowWorkerMap on
// intervening scrapes while its FlowCache entry retains cumulative
// ObservedBytes. Retaining w.prev baselines across transient absences within
// w.window ensures reappearance yields the real cumulative byte delta and feeds
// FlowCount, ObservedCoV, StarvedFlowsTotal, and EqualFlowEstimate.
func TestFairnessThroughputWindowSparseStalledFlow19558(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)

	bothPresent := func(healthyBytes, stalledBytes uint64) ProcessStatus {
		return throughputStatus(queueID, healthyBytes, stalledBytes)
	}
	stalledAbsent := func(healthyBytes uint64) ProcessStatus {
		st := throughputStatus(queueID, healthyBytes, 0)
		st.FlowWorkerMap = st.FlowWorkerMap[:1]
		return st
	}

	// t=0: both flows baselined.
	if got := window.Update(now, bothPresent(1_000, 1_000)); len(got) != 0 {
		t.Fatalf("t=0 baseline update produced %d summaries, want 0", len(got))
	}

	// t=2: healthy flow progresses; stalled flow is absent from snapshot.
	got := window.Update(now.Add(2*time.Second), stalledAbsent(201_000))
	if len(got) != 1 {
		t.Fatalf("t=2 update produced %d summaries, want 1", len(got))
	}
	if got[0].FlowCount != 1 || got[0].ObservedBytes != 200_000 {
		t.Fatalf("t=2 summary = {FlowCount:%d ObservedBytes:%d}, want {1 200000}",
			got[0].FlowCount, got[0].ObservedBytes)
	}

	// t=4: stalled flow reappears after RTO retransmit (+1500 bytes).
	// Must compute delta 1500 against the retained t=0 baseline rather than
	// re-baselining to zero.
	got = window.Update(now.Add(4*time.Second), bothPresent(401_000, 2_500))
	if len(got) != 1 {
		t.Fatalf("t=4 update produced %d summaries, want 1", len(got))
	}
	summary := got[0]
	if summary.FlowCount != 2 {
		t.Fatalf("t=4 FlowCount = %d, want 2 (stalled flow delta lost on transient absence)", summary.FlowCount)
	}
	if summary.ObservedBytes != 401_500 {
		t.Fatalf("t=4 ObservedBytes = %d, want 401500", summary.ObservedBytes)
	}
	wantCoV := coefficientOfVariation([]float64{400_000, 1_500})
	if math.Abs(summary.ObservedCoV-wantCoV) > 1e-6 {
		t.Fatalf("t=4 ObservedCoV = %.6f, want %.6f", summary.ObservedCoV, wantCoV)
	}
	if summary.StarvedFlowsTotal != 1 {
		t.Fatalf("t=4 StarvedFlowsTotal = %d, want 1", summary.StarvedFlowsTotal)
	}
	if !summary.EqualFlowEstimate.Valid || summary.EqualFlowEstimate.SampledActiveWorkers != 2 {
		t.Fatalf("t=4 EqualFlowEstimate = %+v, want Valid=true SampledActiveWorkers=2",
			summary.EqualFlowEstimate)
	}

	// t=6: stalled flow absent again; starvation stays de-duplicated.
	got = window.Update(now.Add(6*time.Second), stalledAbsent(601_000))
	if len(got) != 1 || got[0].StarvedFlowsTotal != 1 {
		t.Fatalf("t=6 StarvedFlowsTotal = %+v, want 1", got)
	}

	// t=10: stalled flow reappears with another 1500-byte RTO packet.
	got = window.Update(now.Add(10*time.Second), bothPresent(1_001_000, 4_000))
	if len(got) != 1 {
		t.Fatalf("t=10 update produced %d summaries, want 1", len(got))
	}
	if got[0].FlowCount != 2 || got[0].ObservedBytes != 1_003_000 {
		t.Fatalf("t=10 summary = {FlowCount:%d ObservedBytes:%d}, want {2 1003000}",
			got[0].FlowCount, got[0].ObservedBytes)
	}
	if got[0].StarvedFlowsTotal != 1 {
		t.Fatalf("t=10 StarvedFlowsTotal = %d, want 1 (deduped in window)", got[0].StarvedFlowsTotal)
	}
}

// TestFairnessThroughputWindowSparseFlowBaselineExpiresAfterWindow19558
// verifies that absent flow baselines are retained strictly inside w.window
// and expired once their age reaches w.window, so a flow returning after a
// full window absence starts from a clean baseline without emitting a stale
// delta.
func TestFairnessThroughputWindowSparseFlowBaselineExpiresAfterWindow19558(t *testing.T) {
	t.Run("expires during absent scrape at window boundary", func(t *testing.T) {
		window := NewFairnessThroughputWindow(15 * time.Second)
		now := time.Unix(100, 0)
		queueID := uint8(4)

		absent := func(healthyBytes uint64) ProcessStatus {
			st := throughputStatus(queueID, healthyBytes, 0)
			st.FlowWorkerMap = st.FlowWorkerMap[:1]
			return st
		}

		window.Update(now, throughputStatus(queueID, 1_000, 1_000))

		// t=5 (< 15s window): absent flow's baseline is still retained.
		window.Update(now.Add(5*time.Second), absent(11_000))
		if len(window.prev) != 2 {
			t.Fatalf("t=5 len(w.prev) = %d, want 2 (absent baseline must survive inside window)", len(window.prev))
		}

		// t=15 (age == 15s window): absent baseline expires.
		window.Update(now.Add(15*time.Second), absent(21_000))
		if len(window.prev) != 1 {
			t.Fatalf("t=15 len(w.prev) = %d, want 1 (absent baseline must expire at window boundary)", len(window.prev))
		}

		// t=16: flow reappears with higher bytes -> re-baselined cleanly (no stale delta).
		got := window.Update(now.Add(16*time.Second), throughputStatus(queueID, 31_000, 50_000))
		if len(got) != 1 {
			t.Fatalf("t=16 update produced %d summaries, want 1", len(got))
		}
		if got[0].FlowCount != 1 || got[0].ObservedBytes != 30_000 {
			t.Fatalf("t=16 summary = {FlowCount:%d ObservedBytes:%d}, want {1 30000}",
				got[0].FlowCount, got[0].ObservedBytes)
		}

		// t=17: subsequent progress measures cleanly from the fresh baseline.
		got = window.Update(now.Add(17*time.Second), throughputStatus(queueID, 41_000, 51_000))
		if len(got) != 1 {
			t.Fatalf("t=17 update produced %d summaries, want 1", len(got))
		}
		if got[0].FlowCount != 2 || got[0].ObservedBytes != 41_000 {
			t.Fatalf("t=17 summary = {FlowCount:%d ObservedBytes:%d}, want {2 41000}",
				got[0].FlowCount, got[0].ObservedBytes)
		}
	})

	t.Run("reappears at window boundary without intervening expiry scrape", func(t *testing.T) {
		window := NewFairnessThroughputWindow(15 * time.Second)
		now := time.Unix(100, 0)
		queueID := uint8(4)

		absent := func(healthyBytes uint64) ProcessStatus {
			st := throughputStatus(queueID, healthyBytes, 0)
			st.FlowWorkerMap = st.FlowWorkerMap[:1]
			return st
		}

		window.Update(now, throughputStatus(queueID, 1_000, 1_000))

		// t=10 (< 15s window): stalled flow absent, baseline retained.
		window.Update(now.Add(10*time.Second), absent(11_000))
		if len(window.prev) != 2 {
			t.Fatalf("t=10 len(w.prev) = %d, want 2", len(window.prev))
		}

		// t=15: stalled flow reappears when baseline age == 15s (window).
		// Even though no scrape occurred between t=10 and t=15 to prune it,
		// the stale baseline must not produce a delta.
		got := window.Update(now.Add(15*time.Second), throughputStatus(queueID, 21_000, 50_000))
		if len(got) != 1 {
			t.Fatalf("t=15 update produced %d summaries, want 1", len(got))
		}
		if got[0].FlowCount != 1 || got[0].ObservedBytes != 20_000 {
			t.Fatalf("t=15 summary = {FlowCount:%d ObservedBytes:%d}, want {1 20000}",
				got[0].FlowCount, got[0].ObservedBytes)
		}

		// t=16: progress after clean re-baseline records exact delta.
		got = window.Update(now.Add(16*time.Second), throughputStatus(queueID, 31_000, 50_500))
		if len(got) != 1 {
			t.Fatalf("t=16 update produced %d summaries, want 1", len(got))
		}
		if got[0].FlowCount != 2 || got[0].ObservedBytes != 30_500 {
			t.Fatalf("t=16 summary = {FlowCount:%d ObservedBytes:%d}, want {2 30500}",
				got[0].FlowCount, got[0].ObservedBytes)
		}
	})
}

// TestFairnessThroughputWindowSparseFlowCounterResetWhileAbsent19558 verifies
// that a flow evicted and re-inserted in FlowCache during a brief snapshot
// absence (< w.window) records its reset counter value as delta on reappearance.
func TestFairnessThroughputWindowSparseFlowCounterResetWhileAbsent19558(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	queueID := uint8(4)

	absent := func(healthyBytes uint64) ProcessStatus {
		st := throughputStatus(queueID, healthyBytes, 0)
		st.FlowWorkerMap = st.FlowWorkerMap[:1]
		return st
	}

	window.Update(now, throughputStatus(queueID, 1_000, 50_000))
	window.Update(now.Add(5*time.Second), absent(151_000))

	got := window.Update(now.Add(10*time.Second), throughputStatus(queueID, 301_000, 1_200))
	if len(got) != 1 {
		t.Fatalf("t=10 update produced %d summaries, want 1", len(got))
	}
	if got[0].FlowCount != 2 || got[0].ObservedBytes != 301_200 {
		t.Fatalf("t=10 summary = {FlowCount:%d ObservedBytes:%d}, want {2 301200}",
			got[0].FlowCount, got[0].ObservedBytes)
	}
	if got[0].StarvedFlowsTotal != 1 {
		t.Fatalf("t=10 StarvedFlowsTotal = %d, want 1", got[0].StarvedFlowsTotal)
	}
}

// TestFairnessThroughputWindowBoundsPrevBaselinesUnderFlowChurn19558 verifies
// that retaining baselines across transient absences cannot leak memory under
// closed-flow churn: baselines age out after w.window and are additionally
// capped by maxBaselines, evicting oldest unseen baselines while keeping
// currently observed and most-recently-seen flows intact.
func TestFairnessThroughputWindowBoundsPrevBaselinesUnderFlowChurn19558(t *testing.T) {
	mkFlow := func(queueID uint8, srcPort uint16, bytes uint64) FlowWorkerStatus {
		return FlowWorkerStatus{
			EgressIfindex: 80,
			CoSQueueID:    &queueID,
			WorkerID:      0,
			ForwardWireKey: FlowTupleStatus{
				AddrFamily: 2,
				Protocol:   6,
				SrcIP:      "10.0.0.1",
				DstIP:      "198.51.100.1",
				SrcPort:    srcPort,
				DstPort:    5201,
			},
			ObservedBytes: bytes,
		}
	}

	t.Run("TTL bounds closed-flow baselines over sustained churn", func(t *testing.T) {
		window := NewFairnessThroughputWindow(10 * time.Second)
		base := time.Unix(100, 0)
		q := uint8(4)
		peakPrev := 0
		for i := 0; i < 200; i++ {
			st := ProcessStatus{
				Workers:       1,
				FlowWorkerMap: []FlowWorkerStatus{mkFlow(q, uint16(10000+i), 1_000)},
			}
			window.Update(base.Add(time.Duration(i)*time.Second), st)
			if n := len(window.prev); n > peakPrev {
				peakPrev = n
			}
		}
		if peakPrev != 10 {
			t.Fatalf("peak len(w.prev) under 1/s churn with 10s window = %d, want 10", peakPrev)
		}
		if len(window.prev) != 10 {
			t.Fatalf("final len(w.prev) = %d, want 10", len(window.prev))
		}
	})

	t.Run("cap evicts oldest unseen baselines and preserves recent sparse flows", func(t *testing.T) {
		window := NewFairnessThroughputWindow(30 * time.Second)
		window.maxBaselines = 4
		base := time.Unix(100, 0)
		q := uint8(4)

		// t=0: flows 1, 2, 3 baselined.
		window.Update(base, ProcessStatus{
			Workers: 1,
			FlowWorkerMap: []FlowWorkerStatus{
				mkFlow(q, 10001, 1_000),
				mkFlow(q, 10002, 1_000),
				mkFlow(q, 10003, 1_000),
			},
		})
		// t=1: flows 4, 5 baselined -> total 5 > cap 4 -> oldest unseen (10001) evicted.
		window.Update(base.Add(time.Second), ProcessStatus{
			Workers: 1,
			FlowWorkerMap: []FlowWorkerStatus{
				mkFlow(q, 10004, 1_000),
				mkFlow(q, 10005, 1_000),
			},
		})
		if len(window.prev) != 4 {
			t.Fatalf("t=1 len(w.prev) = %d, want 4", len(window.prev))
		}
		// t=2: flows 6, 7 baselined -> total 6 > cap 4 -> remaining t=0 flows (10002, 10003) evicted;
		// t=1 flows (10004, 10005) and current t=2 flows (10006, 10007) survive.
		window.Update(base.Add(2*time.Second), ProcessStatus{
			Workers: 1,
			FlowWorkerMap: []FlowWorkerStatus{
				mkFlow(q, 10006, 1_000),
				mkFlow(q, 10007, 1_000),
			},
		})
		if len(window.prev) != 4 {
			t.Fatalf("t=2 len(w.prev) = %d, want 4", len(window.prev))
		}

		// t=3: evicted flow 10001 reappears (re-baselined, 0 delta) while surviving
		// unseen flow 10004 reappears with +500 bytes (must record delta 500).
		got := window.Update(base.Add(3*time.Second), ProcessStatus{
			Workers: 1,
			FlowWorkerMap: []FlowWorkerStatus{
				mkFlow(q, 10001, 9_000),
				mkFlow(q, 10004, 1_500),
			},
		})
		if len(got) != 1 {
			t.Fatalf("t=3 update produced %d summaries, want 1", len(got))
		}
		if got[0].FlowCount != 1 || got[0].ObservedBytes != 500 {
			t.Fatalf("t=3 summary = {FlowCount:%d ObservedBytes:%d}, want {1 500}",
				got[0].FlowCount, got[0].ObservedBytes)
		}
	})

	t.Run("oversized current snapshot keeps all active flows and evicts unseen", func(t *testing.T) {
		window := NewFairnessThroughputWindow(30 * time.Second)
		window.maxBaselines = 4
		base := time.Unix(100, 0)
		q := uint8(4)

		window.Update(base, ProcessStatus{
			Workers:       1,
			FlowWorkerMap: []FlowWorkerStatus{mkFlow(q, 10001, 1_000)},
		})
		window.Update(base.Add(time.Second), ProcessStatus{
			Workers: 1,
			FlowWorkerMap: []FlowWorkerStatus{
				mkFlow(q, 20001, 1_000),
				mkFlow(q, 20002, 1_000),
				mkFlow(q, 20003, 1_000),
				mkFlow(q, 20004, 1_000),
				mkFlow(q, 20005, 1_000),
				mkFlow(q, 20006, 1_000),
			},
		})
		if len(window.prev) != 6 {
			t.Fatalf("len(w.prev) = %d, want 6 (all current active flows kept, unseen evicted)", len(window.prev))
		}
		evictedKey := fairnessFlowCounterKey{
			ifindex: 80,
			worker:  0,
			slot:    0,
			tuple: FlowTupleStatus{
				AddrFamily: 2,
				Protocol:   6,
				SrcIP:      "10.0.0.1",
				DstIP:      "198.51.100.1",
				SrcPort:    10001,
				DstPort:    5201,
			},
		}
		if _, ok := window.prev[evictedKey]; ok {
			t.Fatalf("unseen flow srcPort 10001 survived oversized current snapshot eviction")
		}
	})
}

// TestFairnessThroughputWindowBAReclassificationNoCrossQueueMisattribution19558
// pins the #13077 + #19558 interaction: a single FlowCacheEntry owns ONE
// monotonic ObservedBytes counter even when BA DSCP/PCP reclassification moves
// its packets across CoS queues (q0 -> q4 -> q0). Keying w.prev by counter
// identity (without queueID) and checking previous.queueID == current queueID
// supersedes the q0 baseline on migration so returning to q0 never attributes
// q4 bytes to q0 or falsely starves peer flows on q0.
func TestFairnessThroughputWindowBAReclassificationNoCrossQueueMisattribution19558(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	q0 := uint8(0)
	q4 := uint8(4)
	flowATuple := FlowTupleStatus{
		AddrFamily: 2, Protocol: 6,
		SrcIP: "10.0.0.1", DstIP: "198.51.100.1",
		SrcPort: 10001, DstPort: 5201,
	}
	peerTuple := FlowTupleStatus{
		AddrFamily: 2, Protocol: 6,
		SrcIP: "10.0.0.2", DstIP: "198.51.100.1",
		SrcPort: 10002, DstPort: 5201,
	}
	mkStatus := func(flowAQueue uint8, flowABytes uint64, peerBytes uint64) ProcessStatus {
		return ProcessStatus{
			Workers: 2,
			CoSInterfaces: []CoSInterfaceStatus{{
				Ifindex: 80,
				Queues: []CoSQueueStatus{
					{QueueID: int(q0), TransmitRateBytes: 500_000},
					{QueueID: int(q4), TransmitRateBytes: 500_000},
				},
			}},
			FlowWorkerMap: []FlowWorkerStatus{
				{
					EgressIfindex:  80,
					CoSQueueID:     &flowAQueue,
					WorkerID:       0,
					Slot:           0,
					ForwardWireKey: flowATuple,
					ObservedBytes:  flowABytes,
				},
				{
					EgressIfindex:  80,
					CoSQueueID:     &q0,
					WorkerID:       1,
					Slot:           0,
					ForwardWireKey: peerTuple,
					ObservedBytes:  peerBytes,
				},
			},
		}
	}
	findQueue := func(summaries []FairnessThroughputSummary, q uint8) (FairnessThroughputSummary, bool) {
		for _, s := range summaries {
			if s.QueueID == q {
				return s, true
			}
		}
		return FairnessThroughputSummary{}, false
	}

	// t=0: flowA and peer both start on q0.
	window.Update(now, mkStatus(q0, 1_000, 1_000))

	// t=2: flowA reclassifies to q4 and sends 1 MB there; peer advances +2 KB on q0.
	got := window.Update(now.Add(2*time.Second), mkStatus(q4, 1_001_000, 3_000))
	if s0, ok := findQueue(got, q0); !ok || s0.ObservedBytes != 2_000 || s0.FlowCount != 1 {
		t.Fatalf("t=2 q0 summary = (%+v, %v), want FlowCount=1 ObservedBytes=2000", s0, ok)
	}
	if s4, ok := findQueue(got, q4); ok {
		t.Fatalf("t=2 q4 summary unexpectedly emitted on initial queue migration: %+v", s4)
	}

	// t=4: flowA sends another 1 MB on q4; peer advances +2 KB on q0.
	got = window.Update(now.Add(4*time.Second), mkStatus(q4, 2_001_000, 5_000))
	if s4, ok := findQueue(got, q4); !ok || s4.ObservedBytes != 1_000_000 || s4.FlowCount != 1 {
		t.Fatalf("t=4 q4 summary = (%+v, %v), want FlowCount=1 ObservedBytes=1000000", s4, ok)
	}

	// t=6: flowA reclassifies back to q0 (+2 KB since t=4); peer advances +2 KB on q0.
	// Must re-baseline flowA cleanly on q0 without attributing q4's 2 MB to q0 or
	// falsely marking peer as starved on q0.
	got = window.Update(now.Add(6*time.Second), mkStatus(q0, 2_003_000, 7_000))
	s0, ok := findQueue(got, q0)
	if !ok {
		t.Fatalf("t=6 missing q0 summary: %+v", got)
	}
	if s0.ObservedBytes != 6_000 || s0.FlowCount != 1 {
		t.Fatalf("t=6 q0 summary = {FlowCount:%d ObservedBytes:%d}, want {1 6000} (cross-queue bytes leaked onto q0)",
			s0.FlowCount, s0.ObservedBytes)
	}
	if s0.StarvedFlowsTotal != 0 {
		t.Fatalf("t=6 q0 StarvedFlowsTotal = %d, want 0 (false starvation from cross-queue misattribution)",
			s0.StarvedFlowsTotal)
	}
	if s4, ok := findQueue(got, q4); !ok || s4.ObservedBytes != 1_000_000 {
		t.Fatalf("t=6 q4 summary = (%+v, %v), want ObservedBytes=1000000", s4, ok)
	}

	// t=8: flowA stays on q0 and advances +2 KB; both flows now contribute cleanly.
	got = window.Update(now.Add(8*time.Second), mkStatus(q0, 2_005_000, 9_000))
	s0, ok = findQueue(got, q0)
	if !ok || s0.FlowCount != 2 || s0.ObservedBytes != 10_000 || s0.StarvedFlowsTotal != 0 {
		t.Fatalf("t=8 q0 summary = (%+v, %v), want FlowCount=2 ObservedBytes=10000 StarvedFlowsTotal=0", s0, ok)
	}
}

// TestFairnessThroughputWindowRetainsElapsedWindowForSparseSoleFlow19558 pins
// that a queue whose sole flow is absent across intervening scrapes keeps
// advancing its elapsed wall-clock WindowSeconds while w.prev retains the
// flow's baseline. Without this, w.queues[q] would be retired and recreated on
// reappearance with only a single scrape duration, inflating observedRate and
// EqualFlowEstimate BPS and falsely asserting Saturated=true.
func TestFairnessThroughputWindowRetainsElapsedWindowForSparseSoleFlow19558(t *testing.T) {
	window := NewFairnessThroughputWindow(30 * time.Second)
	now := time.Unix(100, 0)
	q := uint8(4)
	queueKey := fairnessQueueKey{ifindex: 80, queueID: q}

	present := func(bytes uint64) ProcessStatus {
		st := throughputStatus(q, bytes, 0)
		st.FlowWorkerMap = st.FlowWorkerMap[:1]
		st.CoSActiveFlowCounts = st.CoSActiveFlowCounts[:1]
		return st
	}
	absent := func() ProcessStatus {
		st := throughputStatus(q, 0, 0)
		st.FlowWorkerMap = nil
		st.CoSActiveFlowCounts = nil
		return st
	}

	// t=0: sole sparse flow baselined (TransmitRateBytes = 500 B/s).
	if got := window.Update(now, present(1_000)); len(got) != 0 {
		t.Fatalf("t=0 baseline update produced %d summaries, want 0", len(got))
	}

	// t=1..19: sole flow absent across 19 one-second scrapes. Queue state must
	// stay alive to track elapsed wall-clock seconds without emitting summaries.
	for step := 1; step <= 19; step++ {
		if got := window.Update(now.Add(time.Duration(step)*time.Second), absent()); len(got) != 0 {
			t.Fatalf("t=%d absent update produced %d summaries, want 0", step, len(got))
		}
		if _, ok := window.queues[queueKey]; !ok {
			t.Fatalf("t=%d queue retired while sole flow baseline was still retained in w.prev", step)
		}
	}

	// t=20: sole flow reappears with +2000 bytes over 20s (100 B/s < 475 B/s cap).
	got := window.Update(now.Add(20*time.Second), present(3_000))
	if len(got) != 1 {
		t.Fatalf("t=20 update produced %d summaries, want 1", len(got))
	}
	summary := got[0]
	if summary.WindowSeconds != 20 {
		t.Fatalf("t=20 WindowSeconds = %.1f, want 20 (elapsed window lost across absent scrapes)", summary.WindowSeconds)
	}
	if summary.ObservedBytes != 2_000 || summary.FlowCount != 1 {
		t.Fatalf("t=20 summary = {FlowCount:%d ObservedBytes:%d}, want {1 2000}",
			summary.FlowCount, summary.ObservedBytes)
	}
	if summary.Saturated {
		t.Fatalf("t=20 Saturated = true at 100 B/s (500 B/s cap), want false: %+v", summary)
	}
	if math.Abs(summary.EqualFlowEstimate.ObservedBPS-800) > 1e-6 {
		t.Fatalf("t=20 EqualFlowEstimate.ObservedBPS = %.3f, want 800 (2000 B * 8 / 20s)",
			summary.EqualFlowEstimate.ObservedBPS)
	}

	// t=50 (30s after last observation at t=20): both baseline and queue retire cleanly.
	if got := window.Update(now.Add(50*time.Second), absent()); len(got) != 0 {
		t.Fatalf("t=50 post-window update produced %d summaries, want 0", len(got))
	}
	if len(window.prev) != 0 {
		t.Fatalf("t=50 len(w.prev) = %d, want 0 after full window absence", len(window.prev))
	}
	if _, ok := window.queues[queueKey]; ok {
		t.Fatalf("t=50 queue was not retired after both baseline and samples expired past window")
	}
}

func throughputStatus(queueID uint8, firstBytes uint64, secondBytes uint64) ProcessStatus {
	return ProcessStatus{
		Workers: 2,
		CoSInterfaces: []CoSInterfaceStatus{{
			Ifindex: 80,
			Queues: []CoSQueueStatus{{
				QueueID:           int(queueID),
				TransmitRateBytes: 500,
			}},
		}},
		FlowWorkerMap: []FlowWorkerStatus{
			{
				EgressIfindex: 80,
				CoSQueueID:    &queueID,
				WorkerID:      0,
				ForwardWireKey: FlowTupleStatus{
					AddrFamily: 2,
					Protocol:   6,
					SrcIP:      "10.0.0.1",
					DstIP:      "198.51.100.1",
					SrcPort:    10001,
					DstPort:    5201,
				},
				ObservedBytes: firstBytes,
			},
			{
				EgressIfindex: 80,
				CoSQueueID:    &queueID,
				WorkerID:      1,
				ForwardWireKey: FlowTupleStatus{
					AddrFamily: 2,
					Protocol:   6,
					SrcIP:      "10.0.0.2",
					DstIP:      "198.51.100.1",
					SrcPort:    10002,
					DstPort:    5201,
				},
				ObservedBytes: secondBytes,
			},
		},
		CoSActiveFlowCounts: []CoSActiveFlowCountStatus{
			{Ifindex: 80, QueueID: queueID, WorkerID: 0, ActiveFlowCount: 1},
			{Ifindex: 80, QueueID: queueID, WorkerID: 1, ActiveFlowCount: 1},
		},
	}
}
