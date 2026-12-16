package nfqueue

import (
	"errors"
	"sync"
	"testing"
	"time"
)

// tombstoneTrackingSubmitter19987 models Rust slowpath_reinject_9506.rs
// queue-scope tombstoning: any CancelReinject carrying a non-empty queue scope
// with permit==0 permanently refuses future admissions for that (queue, epoch).
type tombstoneTrackingSubmitter19987 struct {
	mu           sync.Mutex
	failNext     error
	mismatchNext bool
	tombstoned   map[ReinjectQueueScope]bool
	cancelCalls  []struct {
		ids    []uint64
		permit uint64
		scopes []ReinjectQueueScope
	}
	admitted []AdjudicatedFrame
	drain    []ReinjectCompletion
}

func (s *tombstoneTrackingSubmitter19987) SubmitAdjudicated(frames []AdjudicatedFrame) ([]ReinjectAdmission, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failNext != nil {
		err := s.failNext
		s.failNext = nil
		return nil, err
	}
	out := make([]ReinjectAdmission, 0, len(frames))
	for _, f := range frames {
		scope := ReinjectQueueScope{QueueNumber: f.Lease.QueueNumber, QueueEpoch: f.Lease.QueueEpoch}
		if s.tombstoned[scope] {
			out = append(out, ReinjectAdmission{
				RequestID: f.Lease.RequestID, PermitEpoch: f.Lease.PermitEpoch,
				QueueNumber: f.Lease.QueueNumber, QueueEpoch: f.Lease.QueueEpoch,
				Admitted: false, Reason: "queue epoch tombstoned",
			})
			continue
		}
		family, hook, err := originWire(f.Origin)
		if err != nil {
			return nil, err
		}
		admit := ReinjectAdmission{
			RequestID: f.Lease.RequestID, PermitEpoch: f.Lease.PermitEpoch,
			QueueNumber: f.Lease.QueueNumber, QueueEpoch: f.Lease.QueueEpoch,
			Family: family, Hook: hook, OwnedIfindex: f.Origin.OwnedIfindex,
			Admitted: true,
		}
		if s.mismatchNext {
			s.mismatchNext = false
			admit.QueueEpoch = f.Lease.QueueEpoch + 99 // echo identity mismatch
		} else {
			s.admitted = append(s.admitted, f)
		}
		out = append(out, admit)
	}
	return out, nil
}

func (s *tombstoneTrackingSubmitter19987) DrainReinjectCompletions(uint32) ([]ReinjectCompletion, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := append([]ReinjectCompletion(nil), s.drain...)
	s.drain = nil
	return out, nil
}

func (s *tombstoneTrackingSubmitter19987) CancelReinject(ids []uint64, permit uint64, scopes []ReinjectQueueScope) ([]uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancelCalls = append(s.cancelCalls, struct {
		ids    []uint64
		permit uint64
		scopes []ReinjectQueueScope
	}{
		ids:    append([]uint64(nil), ids...),
		permit: permit,
		scopes: append([]ReinjectQueueScope(nil), scopes...),
	})
	if permit == 0 {
		for _, sc := range scopes {
			if s.tombstoned == nil {
				s.tombstoned = make(map[ReinjectQueueScope]bool)
			}
			s.tombstoned[sc] = true
		}
	}
	return ids, nil
}

// TestSubmitTransportErrorCancelsByRequestIDWithoutTombstoningQueueEpoch19987
// verifies that a transient SubmitAdjudicated transport error cancels only the
// uncertain request IDs (no queue-scope tombstone), so the next healthy frame
// on the same (queue, epoch) is admitted without generation rotation, while a
// genuine admission echo mismatch still issues a queue-scoped cancel (#19987).
func TestSubmitTransportErrorCancelsByRequestIDWithoutTombstoningQueueEpoch19987(t *testing.T) {
	sub := &tombstoneTrackingSubmitter19987{
		failNext: errors.New("read unix: i/o timeout"),
	}
	sink := &pipelineTestSink{}
	p, err := NewCapturePipeline(CapturePipelineConfig{
		Registry:      pipelineTestRegistry(t),
		Phase:         PipelineEnforcing,
		Sink:          sink,
		ZoneEvaluator: passZoneEvaluator9506{},
		ZoneSnapshot:  passZoneSnapshot9506{},
		LeaseMinter:   &pipelineTestMinter{},
		Submitter:     sub,
		HandoffCap:    4,
		BatchCap:      4,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Frame 1 hits a transient SubmitAdjudicated transport error.
	if err := p.Enqueue(CaptureFrame{
		Packet: pipelineTestPacket(77, 2, 2, 7, 1), FlowKey: "flow-1",
		Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1,
		FIBGeneration: 1, QueueNumber: 77, QueueEpoch: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if got := p.Drain(1); got != 1 {
		t.Fatalf("Drain(1) = %d, want 1", got)
	}

	sub.mu.Lock()
	if len(sub.cancelCalls) != 1 {
		t.Fatalf("expected 1 cancel call after transport error, got %+v", sub.cancelCalls)
	}
	c0 := sub.cancelCalls[0]
	if len(c0.ids) != 1 || c0.ids[0] != 1 || c0.permit != 0 || len(c0.scopes) != 0 {
		t.Fatalf("transport error cancel = %+v, want request-ID-only [1] with permit=0 scopes=nil", c0)
	}
	if len(sub.tombstoned) != 0 {
		t.Fatalf("transport error tombstoned queue epochs: %+v", sub.tombstoned)
	}
	sub.mu.Unlock()

	// Frame 2 on the EXACT SAME (queue=77, epoch=1) must be admitted cleanly.
	if err := p.Enqueue(CaptureFrame{
		Packet: pipelineTestPacket(77, 2, 2, 7, 2), FlowKey: "flow-2",
		Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1,
		FIBGeneration: 1, QueueNumber: 77, QueueEpoch: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if got := p.Drain(1); got != 1 {
		t.Fatalf("Drain(1) frame 2 = %d, want 1", got)
	}

	sub.mu.Lock()
	if len(sub.admitted) != 1 || sub.admitted[0].Lease.RequestID != 2 {
		t.Fatalf("frame 2 was not admitted on same queue epoch after transient error: admitted=%+v", sub.admitted)
	}
	sub.drain = []ReinjectCompletion{{
		RequestID:    2,
		PermitEpoch:  1,
		QueueNumber:  77,
		QueueEpoch:   1,
		Family:       reinjectOriginInet,
		Hook:         reinjectOriginForward,
		OwnedIfindex: 7,
		Outcome:      CompletionWritten,
	}}
	sub.mu.Unlock()

	if resolved := p.Poll(time.Now()); resolved != 1 {
		t.Fatalf("Poll resolved = %d, want 1", resolved)
	}

	// Control: an echo/contract identity mismatch MUST still send queue-scoped cancel.
	sub.mu.Lock()
	sub.mismatchNext = true
	sub.mu.Unlock()
	if err := p.Enqueue(CaptureFrame{
		Packet: pipelineTestPacket(77, 2, 2, 7, 3), FlowKey: "flow-3",
		Generation: 1, SnapshotGeneration: 1, ConfigGeneration: 1,
		FIBGeneration: 1, QueueNumber: 77, QueueEpoch: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if got := p.Drain(1); got != 1 {
		t.Fatalf("Drain(1) frame 3 = %d, want 1", got)
	}

	sub.mu.Lock()
	if len(sub.cancelCalls) != 2 {
		t.Fatalf("expected second cancel call on identity mismatch, got %+v", sub.cancelCalls)
	}
	c1 := sub.cancelCalls[1]
	if len(c1.scopes) != 1 || c1.scopes[0] != (ReinjectQueueScope{QueueNumber: 77, QueueEpoch: 1}) {
		t.Fatalf("identity mismatch cancel = %+v, want queue-scoped (77,1)", c1)
	}
	sub.mu.Unlock()
}
