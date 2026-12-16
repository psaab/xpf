package nfqueue

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// bufferedChunkDrainer20275 mimics SocketReinjectSubmitter's
// popPendingCompletionsLocked behavior by returning at most max rows per
// TryDrainReinjectCompletions call.
type bufferedChunkDrainer20275 struct {
	mu        sync.Mutex
	buffered  []ReinjectCompletion
	cancelled []uint64
	drainCall int
}

func (d *bufferedChunkDrainer20275) SubmitAdjudicated(frames []AdjudicatedFrame) ([]ReinjectAdmission, error) {
	out := make([]ReinjectAdmission, 0, len(frames))
	for _, f := range frames {
		family, hook, err := originWire(f.Origin)
		if err != nil {
			return nil, err
		}
		out = append(out, ReinjectAdmission{
			RequestID: f.Lease.RequestID, PermitEpoch: f.Lease.PermitEpoch,
			QueueNumber: f.Lease.QueueNumber, QueueEpoch: f.Lease.QueueEpoch,
			Family: family, Hook: hook, OwnedIfindex: f.Origin.OwnedIfindex,
			Admitted: true,
		})
	}
	return out, nil
}

func (d *bufferedChunkDrainer20275) DrainReinjectCompletions(max uint32) ([]ReinjectCompletion, error) {
	return d.TryDrainReinjectCompletions(max, true)
}

func (d *bufferedChunkDrainer20275) TryDrainReinjectCompletions(max uint32, _ bool) ([]ReinjectCompletion, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.drainCall++
	if len(d.buffered) == 0 || max == 0 {
		return nil, nil
	}
	n := min(int(max), len(d.buffered))
	out := append([]ReinjectCompletion(nil), d.buffered[:n]...)
	d.buffered = d.buffered[n:]
	return out, nil
}

func (d *bufferedChunkDrainer20275) CancelReinject(ids []uint64, _ uint64, _ []ReinjectQueueScope) ([]uint64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.cancelled = append(d.cancelled, ids...)
	return ids, nil
}

// TestPollDrainsBeyond256BufferedCompletionsBeforeExpiring20275 proves that
// when >256 terminal Written completions are already buffered in the drainer
// and deadlines have passed, a single Poll drains all ready completions before
// expiring remaining pending entries — yielding zero spurious timeouts or late
// completions (#20275).
func TestPollDrainsBeyond256BufferedCompletionsBeforeExpiring20275(t *testing.T) {
	const totalReady = 300
	drainer := &bufferedChunkDrainer20275{}
	sink := &pipelineTestSink{}
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:      pipelineTestRegistry(t),
		Phase:         PipelineEnforcing,
		Sink:          sink,
		ZoneEvaluator: passZoneEvaluator9506{},
		ZoneSnapshot:  passZoneSnapshot9506{},
		LeaseMinter:   &pipelineTestMinter{},
		Submitter:     drainer,
		HandoffCap:    512,
		BatchCap:      64,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Enqueue and submit 301 distinct flows so all 301 are pending concurrently.
	for i := 1; i <= totalReady+1; i++ {
		if err := p.Enqueue(CaptureFrame{
			Packet: pipelineTestPacket(77, 2, 2, 7, uint32(i)), FlowKey: fmt.Sprintf("flow-%d", i),
			Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1,
			FIBGeneration: 1, QueueNumber: 77, QueueEpoch: 1,
		}); err != nil {
			t.Fatalf("Enqueue %d: %v", i, err)
		}
	}
	drained := 0
	for {
		n := p.Drain(64)
		if n == 0 {
			break
		}
		drained += n
	}
	if drained != totalReady+1 {
		t.Fatalf("Drain total = %d, want %d", drained, totalReady+1)
	}

	// Expire all 301 deadlines while buffering Written completions for the first 300.
	expiredMono := pipelineTestMonotonicDeadline(t, -time.Second)
	p.mu.Lock()
	if len(p.pending) != totalReady+1 {
		p.mu.Unlock()
		t.Fatalf("pending len = %d, want %d", len(p.pending), totalReady+1)
	}
	for id, item := range p.pending {
		item.deadlineMonoNS = expiredMono
		if id <= totalReady {
			drainer.buffered = append(drainer.buffered, ReinjectCompletion{
				RequestID:    id,
				PermitEpoch:  item.lease.PermitEpoch,
				QueueNumber:  item.lease.QueueNumber,
				QueueEpoch:   item.lease.QueueEpoch,
				Family:       reinjectOriginInet,
				Hook:         reinjectOriginForward,
				OwnedIfindex: 7,
				Outcome:      CompletionWritten,
				BytesWritten: uint32(len(item.frame.Packet.Payload())),
			})
		}
	}
	p.mu.Unlock()

	resolved := p.Poll(time.Now())
	if resolved != totalReady+1 {
		t.Fatalf("Poll resolved = %d, want %d", resolved, totalReady+1)
	}
	stats := p.Stats()
	if stats.Written != totalReady {
		t.Fatalf("stats.Written = %d, want %d (full stats=%+v)", stats.Written, totalReady, stats)
	}
	if stats.Timeouts != 1 || stats.Uncertain != 1 {
		t.Fatalf("expected exactly 1 timeout/uncertain (the 301st uncompleted request), got stats=%+v", stats)
	}
	if stats.LateCompletions != 0 {
		t.Fatalf("expected 0 LateCompletions, got %d", stats.LateCompletions)
	}
	drainer.mu.Lock()
	if len(drainer.buffered) != 0 {
		drainer.mu.Unlock()
		t.Fatalf("expected buffered completions fully drained, %d left", len(drainer.buffered))
	}
	if len(drainer.cancelled) != 1 || drainer.cancelled[0] != totalReady+1 {
		drainer.mu.Unlock()
		t.Fatalf("cancelled = %v, want only uncompleted request [%d]", drainer.cancelled, totalReady+1)
	}
	drainer.mu.Unlock()
}
