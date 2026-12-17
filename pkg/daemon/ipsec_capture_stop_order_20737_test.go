package daemon

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/nfqueue"
)

func TestIpsecCaptureStopFlushesVerdictRetriesBeforeClosingQueues20737(t *testing.T) {
	t.Run("recovered_writer_succeeds_before_queue_close", func(t *testing.T) {
		supervisor := newIpsecSupervisor()
		handle := allocateCaptureQueue9506(t, supervisor)
		actor, err := NewIpsecCapturePipeline(IpsecCapturePipelineConfig{
			Supervisor:  supervisor,
			Registry:    new(nfqueue.OriginRegistry),
			QueueEpochs: map[uint16]uint64{handle.Number: handle.Epoch},
			Pipeline:    nfqueue.CapturePipelineConfig{Phase: nfqueue.PipelineEnforcing, HandoffCap: 4, BatchCap: 4},
		})
		if err != nil {
			t.Fatalf("NewIpsecCapturePipeline: %v", err)
		}
		q := &nfqueue.Queue{}
		actor.queues = []IpsecCaptureQueue{{
			Queue:       q,
			QueueNumber: handle.Number,
			QueueEpoch:  handle.Epoch,
			Generation:  1,
		}}

		var (
			mu          sync.Mutex
			events      []string
			queueClosed atomic.Bool
			doneCh      chan struct{}
		)

		prevRecv := ipsecCaptureQueueRecv
		prevClose := ipsecCaptureQueueClose
		prevVerdict := ipsecCapturePacketVerdict
		t.Cleanup(func() {
			ipsecCaptureQueueRecv = prevRecv
			ipsecCaptureQueueClose = prevClose
			ipsecCapturePacketVerdict = prevVerdict
		})

		ipsecCaptureQueueRecv = func(_ *nfqueue.Queue, _ time.Time) (*nfqueue.Packet, error) {
			return nil, nfqueue.ErrTimeout
		}
		ipsecCaptureQueueClose = func(got *nfqueue.Queue) error {
			if got == q {
				queueClosed.Store(true)
			}
			mu.Lock()
			events = append(events, "queue_close")
			mu.Unlock()
			return nil
		}
		ipsecCapturePacketVerdict = func(_ *nfqueue.Packet, _ nfqueue.Verdict) error {
			// Keep the pending retry queued until Stop() has joined workers (closed doneCh).
			select {
			case <-doneCh:
				if queueClosed.Load() {
					return nfqueue.ErrClosed
				}
				mu.Lock()
				events = append(events, "final_verdict_ok")
				mu.Unlock()
				return nil
			default:
				return nfqueue.ErrVerdictTimeout
			}
		}

		if err := actor.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		actor.mu.Lock()
		doneCh = actor.done
		actor.mu.Unlock()

		// Unregistered queue fails provenance and attempts terminal DROP; initial
		// attempt returns ErrVerdictTimeout so the frame stays queued for final retry.
		if err := actor.Enqueue(nfqueue.CaptureFrame{
			Packet:             &nfqueue.Packet{},
			QueueNumber:        handle.Number,
			QueueEpoch:         handle.Epoch,
			SnapshotGeneration: 1,
		}); err == nil {
			t.Fatal("expected provenance error for unregistered queue")
		}

		if err := actor.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}

		if !queueClosed.Load() {
			t.Fatal("expected owned capture queue to be closed by Stop")
		}
		mu.Lock()
		gotEvents := append([]string(nil), events...)
		mu.Unlock()
		wantEvents := []string{"final_verdict_ok", "queue_close"}
		if !slices.Equal(gotEvents, wantEvents) {
			t.Fatalf("Stop event order = %v, want %v", gotEvents, wantEvents)
		}
		if got := actor.Status().Counters.Uncertain; got != 0 {
			t.Fatalf("pipeline Uncertain counter = %d, want 0", got)
		}
		supervisor.terminalMu.Lock()
		retained := len(supervisor.terminal)
		supervisor.terminalMu.Unlock()
		if retained != 0 {
			t.Fatalf("supervisor retained uncertain terminal records = %d, want 0", retained)
		}
	})

	t.Run("persistent_timeout_retains_uncertain_and_closes_queue", func(t *testing.T) {
		supervisor := newIpsecSupervisor()
		handle := allocateCaptureQueue9506(t, supervisor)
		actor, err := NewIpsecCapturePipeline(IpsecCapturePipelineConfig{
			Supervisor:  supervisor,
			Registry:    new(nfqueue.OriginRegistry),
			QueueEpochs: map[uint16]uint64{handle.Number: handle.Epoch},
			Pipeline:    nfqueue.CapturePipelineConfig{Phase: nfqueue.PipelineEnforcing, HandoffCap: 4, BatchCap: 4},
		})
		if err != nil {
			t.Fatalf("NewIpsecCapturePipeline: %v", err)
		}
		q := &nfqueue.Queue{}
		actor.queues = []IpsecCaptureQueue{{
			Queue:       q,
			QueueNumber: handle.Number,
			QueueEpoch:  handle.Epoch,
			Generation:  1,
		}}

		var queueClosed atomic.Bool
		prevRecv := ipsecCaptureQueueRecv
		prevClose := ipsecCaptureQueueClose
		prevVerdict := ipsecCapturePacketVerdict
		t.Cleanup(func() {
			ipsecCaptureQueueRecv = prevRecv
			ipsecCaptureQueueClose = prevClose
			ipsecCapturePacketVerdict = prevVerdict
		})

		ipsecCaptureQueueRecv = func(_ *nfqueue.Queue, _ time.Time) (*nfqueue.Packet, error) {
			return nil, nfqueue.ErrTimeout
		}
		ipsecCaptureQueueClose = func(got *nfqueue.Queue) error {
			if got == q {
				queueClosed.Store(true)
			}
			return nil
		}
		ipsecCapturePacketVerdict = func(_ *nfqueue.Packet, _ nfqueue.Verdict) error {
			return nfqueue.ErrVerdictTimeout
		}

		if err := actor.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		_ = actor.Enqueue(nfqueue.CaptureFrame{
			Packet:             &nfqueue.Packet{},
			QueueNumber:        handle.Number,
			QueueEpoch:         handle.Epoch,
			SnapshotGeneration: 1,
		})
		if err := actor.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		if !queueClosed.Load() {
			t.Fatal("expected queue to close even when final retry times out")
		}
		if got := actor.Status().Counters.Uncertain; got != 1 {
			t.Fatalf("pipeline Uncertain counter = %d, want 1", got)
		}
	})

	t.Run("closes_all_queues_and_preserves_first_error", func(t *testing.T) {
		supervisor := newIpsecSupervisor()
		handle := allocateCaptureQueue9506(t, supervisor)
		actor, err := NewIpsecCapturePipeline(IpsecCapturePipelineConfig{
			Supervisor:  supervisor,
			Registry:    new(nfqueue.OriginRegistry),
			QueueEpochs: map[uint16]uint64{handle.Number: handle.Epoch},
			Pipeline:    nfqueue.CapturePipelineConfig{Phase: nfqueue.PipelineEnforcing, HandoffCap: 4, BatchCap: 4},
		})
		if err != nil {
			t.Fatalf("NewIpsecCapturePipeline: %v", err)
		}
		q1, q2 := &nfqueue.Queue{}, &nfqueue.Queue{}
		actor.queues = []IpsecCaptureQueue{
			{Queue: q1, QueueNumber: handle.Number, QueueEpoch: handle.Epoch, Generation: 1},
			{Queue: q2, QueueNumber: handle.Number, QueueEpoch: handle.Epoch, Generation: 1},
		}

		var closedCount atomic.Int32
		wantErr := errors.New("close q1 failed")
		prevRecv := ipsecCaptureQueueRecv
		prevClose := ipsecCaptureQueueClose
		t.Cleanup(func() {
			ipsecCaptureQueueRecv = prevRecv
			ipsecCaptureQueueClose = prevClose
		})
		ipsecCaptureQueueRecv = func(_ *nfqueue.Queue, _ time.Time) (*nfqueue.Packet, error) {
			return nil, nfqueue.ErrTimeout
		}
		ipsecCaptureQueueClose = func(got *nfqueue.Queue) error {
			closedCount.Add(1)
			if got == q1 {
				return wantErr
			}
			return errors.New("close q2 failed")
		}

		if err := actor.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		if err := actor.Stop(); !errors.Is(err, wantErr) {
			t.Fatalf("Stop error = %v, want %v", err, wantErr)
		}
		if got := closedCount.Load(); got != 2 {
			t.Fatalf("closed %d queues, want all 2", got)
		}
	})
}
