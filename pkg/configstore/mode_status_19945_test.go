package configstore

import (
	"path/filepath"
	"sync"
	"testing"
)

// TestModeStatusSnapshotConsistent_19945 pins #19945: ModeStatus must capture
// InConfigMode, Dirty, and ConfirmPending under one read lock so concurrent
// enter/edit/exit activity can never produce {InConfigMode: false, Dirty: true},
// while legitimate pending confirmation after exit remains visible.
func TestModeStatusSnapshotConsistent_19945(t *testing.T) {
	s := newTestStoreAt(t, filepath.Join(t.TempDir(), "config"))

	// Baseline outside config mode.
	if got := s.ModeStatus(); got != (ModeStatus{}) {
		t.Fatalf("initial ModeStatus() = %+v, want zero", got)
	}

	// Legitimate pending confirmation survives exit from configuration mode.
	if err := s.EnterConfigureSession("sess-confirm"); err != nil {
		t.Fatalf("EnterConfigureSession: %v", err)
	}
	if err := s.SetFromInputAs("sess-confirm", "system host-name confirm-19945"); err != nil {
		t.Fatalf("SetFromInputAs: %v", err)
	}
	if got := s.ModeStatus(); !got.InConfigMode || !got.Dirty || got.ConfirmPending {
		t.Fatalf("dirty ModeStatus() = %+v, want {true true false}", got)
	}
	if _, err := s.CommitConfirmed(10); err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	s.ExitConfigureSession("sess-confirm")
	if got := s.ModeStatus(); got.InConfigMode || got.Dirty || !got.ConfirmPending {
		t.Fatalf("post-exit pending confirm ModeStatus() = %+v, want {false false true}", got)
	}
	if err := s.ConfirmCommit(); err != nil {
		t.Fatalf("ConfirmCommit: %v", err)
	}

	// Concurrent enter -> set -> exit loop while readers sample ModeStatus().
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 400; i++ {
			if err := s.EnterConfigureSession("sess-race"); err != nil {
				continue
			}
			_ = s.SetFromInputAs("sess-race", "system host-name race-19945")
			s.ExitConfigureSession("sess-race")
		}
		close(stop)
	}()

	for {
		select {
		case <-stop:
			wg.Wait()
			return
		default:
			st := s.ModeStatus()
			if !st.InConfigMode && st.Dirty {
				t.Fatalf("observed impossible torn ModeStatus: %+v", st)
			}
		}
	}
}
