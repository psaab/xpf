package configstore

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/fsatomic"
)

func waitCondition19954(t *testing.T, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
}

// TestPendingNewerArchiveDoesNotMaskCompletedFailure_19954 pins #19954:
//  1. If attempt A fails while a newer launched attempt B is still pending,
//     A must set ArchiveDegraded, increment ArchiveFailureCount, and journal
//     archive_persist_error immediately; when B later succeeds, B heals
//     ArchiveDegraded while keeping the monotonic failure count.
//  2. If newer attempt B settles healthy first and older attempt A later fails,
//     A's failure is still counted in ArchiveFailureCount but cannot regress B's
//     settled healthy state.
//  3. If newer attempt B settles failed first and older attempt A later succeeds,
//     A cannot clear B's settled degraded state.
func TestPendingNewerArchiveDoesNotMaskCompletedFailure_19954(t *testing.T) {
	t.Run("A fails while newer B is still pending, then B succeeds and heals", func(t *testing.T) {
		restoreArchiveDegradedSeams(t)
		prevBarrier := archiveWriteBarrier
		t.Cleanup(func() { archiveWriteBarrier = prevBarrier })

		s := newTestStoreAt(t, filepath.Join(t.TempDir(), "config"))
		dir := filepath.Join(t.TempDir(), "archive")
		s.SetArchiveConfig(dir, 10)
		if err := s.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}

		var seq atomic.Int32
		aEntered := make(chan struct{})
		releaseA := make(chan struct{})
		bEntered := make(chan struct{})
		releaseB := make(chan struct{})

		archiveWriteBarrier = func() {
			switch seq.Add(1) {
			case 1:
				close(aEntered)
				<-releaseA
			case 2:
				close(bEntered)
				<-releaseB
			}
		}

		origWrite := rbWriteFileAtomic
		rbWriteFileAtomic = func(path string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
			if strings.Contains(string(data), "host-name fail-a-19954") {
				return errors.New("injected write failure for A")
			}
			return origWrite(path, data, perm, opts...)
		}

		if err := s.SetFromInput("system host-name fail-a-19954"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("Commit A: %v", err)
		}
		<-aEntered

		if err := s.SetFromInput("system host-name pending-b-19954"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("Commit B: %v", err)
		}
		<-bEntered

		// Release A to fail while B stays pending at the barrier.
		close(releaseA)

		// Wait boundedly until A settles its result (FailureCount reaches 1).
		waitCondition19954(t, "attempt A failure to settle", func() bool {
			return s.ArchiveFailureCount() > 0
		})

		ah := s.ArchiveHealth()
		if !ah.Degraded || ah.FailureCount != 1 {
			t.Fatalf("while B is pending after A failed: ArchiveHealth = %+v, want Degraded=true FailureCount=1", ah)
		}
		entries, err := s.journal.Tail(0)
		if err != nil {
			t.Fatalf("journal Tail: %v", err)
		}
		foundJournal := false
		for _, e := range entries {
			if e.Action == "archive_persist_error" {
				foundJournal = true
				break
			}
		}
		if !foundJournal {
			t.Fatal("missing archive_persist_error journal entry when A failed while B was pending")
		}

		// Now let B finish and succeed -> must heal ArchiveDegraded while preserving count.
		close(releaseB)
		s.archiveWG.Wait()
		ah = s.ArchiveHealth()
		if ah.Degraded || ah.FailureCount != 1 {
			t.Fatalf("after B succeeded: ArchiveHealth = %+v, want Degraded=false FailureCount=1", ah)
		}
	})

	t.Run("reverse order: newer B settles healthy first, late A failure counted without regressing B", func(t *testing.T) {
		restoreArchiveDegradedSeams(t)
		prevBarrier := archiveWriteBarrier
		t.Cleanup(func() { archiveWriteBarrier = prevBarrier })

		s := newTestStoreAt(t, filepath.Join(t.TempDir(), "config"))
		dir := filepath.Join(t.TempDir(), "archive")
		s.SetArchiveConfig(dir, 10)
		if err := s.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}

		var seq atomic.Int32
		aEntered := make(chan struct{})
		releaseA := make(chan struct{})
		bDone := make(chan struct{})

		archiveWriteBarrier = func() {
			switch seq.Add(1) {
			case 1:
				close(aEntered)
				<-releaseA
			case 2:
				// B proceeds immediately.
			}
		}

		origWrite := rbWriteFileAtomic
		rbWriteFileAtomic = func(path string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
			if strings.Contains(string(data), "host-name late-fail-a-19954") {
				return errors.New("injected late failure for A")
			}
			err := origWrite(path, data, perm, opts...)
			if strings.Contains(string(data), "host-name fast-ok-b-19954") {
				select {
				case <-bDone:
				default:
					close(bDone)
				}
			}
			return err
		}

		if err := s.SetFromInput("system host-name late-fail-a-19954"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("Commit A: %v", err)
		}
		<-aEntered

		if err := s.SetFromInput("system host-name fast-ok-b-19954"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("Commit B: %v", err)
		}
		<-bDone
		// Wait boundedly until B settles archiveSettledAttempt == 2.
		waitCondition19954(t, "attempt B to settle", func() bool {
			s.mu.RLock()
			settled := s.archiveSettledAttempt
			s.mu.RUnlock()
			return settled >= 2
		})

		// Now release A to fail late.
		close(releaseA)
		s.archiveWG.Wait()

		ah := s.ArchiveHealth()
		if ah.Degraded {
			t.Fatalf("late A failure regressed settled healthy B: ArchiveHealth = %+v", ah)
		}
		if ah.FailureCount != 1 {
			t.Fatalf("late A failure was not counted: FailureCount = %d, want 1", ah.FailureCount)
		}
	})

	t.Run("reverse order: newer B fails first, late A success cannot heal B", func(t *testing.T) {
		restoreArchiveDegradedSeams(t)
		prevBarrier := archiveWriteBarrier
		t.Cleanup(func() { archiveWriteBarrier = prevBarrier })

		s := newTestStoreAt(t, filepath.Join(t.TempDir(), "config"))
		dir := filepath.Join(t.TempDir(), "archive")
		s.SetArchiveConfig(dir, 10)
		if err := s.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}

		var seq atomic.Int32
		aEntered := make(chan struct{})
		releaseA := make(chan struct{})

		archiveWriteBarrier = func() {
			if seq.Add(1) == 1 {
				close(aEntered)
				<-releaseA
			}
		}

		origWrite := rbWriteFileAtomic
		rbWriteFileAtomic = func(path string, data []byte, perm os.FileMode, opts ...fsatomic.Option) error {
			if strings.Contains(string(data), "host-name fast-fail-b-19954") {
				return errors.New("injected failure for B")
			}
			return origWrite(path, data, perm, opts...)
		}

		if err := s.SetFromInput("system host-name late-ok-a-19954"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("Commit A: %v", err)
		}
		<-aEntered

		if err := s.SetFromInput("system host-name fast-fail-b-19954"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Commit(); err != nil {
			t.Fatalf("Commit B: %v", err)
		}
		waitCondition19954(t, "attempt B failure to settle", func() bool {
			return s.ArchiveFailureCount() > 0
		})
		if !s.ArchiveDegraded() {
			t.Fatal("B failure did not set ArchiveDegraded")
		}

		close(releaseA)
		s.archiveWG.Wait()
		if !s.ArchiveDegraded() {
			t.Fatal("older A success falsely cleared newer B failure")
		}
	})
}
