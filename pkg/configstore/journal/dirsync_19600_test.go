package journal

import (
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// #19600: a second writer appending to a newly created segment must not return
// success before a directory fsync witnessing that segment name succeeds, while
// concurrent Tail readers still never stall behind the directory fsync (#4829).
func TestJournalConcurrentAppendWaitsForNamespaceBarrier_19600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".config.journal")
	j := New(path)

	dirSyncStarted := make(chan struct{})
	releaseDirSync := make(chan struct{})
	var dirSyncCalls atomic.Int32
	j.syncDir = func(string) error {
		if dirSyncCalls.Add(1) == 1 {
			close(dirSyncStarted)
			<-releaseDirSync
		}
		return nil
	}

	errA := make(chan error, 1)
	go func() {
		errA <- j.Log(&Entry{Action: "commit", Detail: "writer-a"})
	}()

	<-dirSyncStarted

	// Writer B appends to the same newly created segment while A's dirSync is blocked.
	errB := make(chan error, 1)
	go func() {
		errB <- j.Log(&Entry{Action: "commit", Detail: "writer-b"})
	}()

	// Wait until B's record is written and visible to Tail, proving Tail does not
	// block behind A's dirSync or B's namespace wait (#4829).
	deadline := time.Now().Add(2 * time.Second)
	for {
		entries, err := j.Tail(10)
		if err != nil {
			t.Fatalf("Tail while dirSync blocked: %v", err)
		}
		if len(entries) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for writer B to land in page cache; got %d entries", len(entries))
		}
		time.Sleep(5 * time.Millisecond)
	}

	// B MUST NOT return success while the namespace barrier is still pending.
	select {
	case err := <-errB:
		t.Fatalf("#19600: writer B returned (%v) before namespace dirSync succeeded", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseDirSync)

	if err := <-errA; err != nil {
		t.Fatalf("writer A error = %v, want nil", err)
	}
	if err := <-errB; err != nil {
		t.Fatalf("writer B error = %v, want nil", err)
	}
	if got := dirSyncCalls.Load(); got != 1 {
		t.Errorf("dirSyncCalls = %d, want 1 (shared witness)", got)
	}
}

// #19600: if the creating writer's directory fsync fails, subsequent appends
// to that segment must retry the directory barrier and fail if it still fails,
// only returning success once a directory fsync actually succeeds.
func TestJournalFailedDirSyncRetriedBySubsequentAppend_19600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".config.journal")
	j := New(path)

	errDirSync := errors.New("injected dir-sync failure")
	var calls atomic.Int32
	var failDirSync atomic.Bool
	failDirSync.Store(true)
	j.syncDir = func(string) error {
		calls.Add(1)
		if failDirSync.Load() {
			return errDirSync
		}
		return nil
	}

	if err := j.Log(&Entry{Action: "commit", Detail: "first"}); !errors.Is(err, errDirSync) {
		t.Fatalf("first append err = %v, want %v", err, errDirSync)
	}
	// Second append to the same segment must still require a directory barrier.
	if err := j.Log(&Entry{Action: "commit", Detail: "second"}); !errors.Is(err, errDirSync) {
		t.Fatalf("#19600: second append err = %v, want %v (must not succeed without dir barrier)", err, errDirSync)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("dirSync calls after two failures = %d, want 2", got)
	}

	// Once directory sync heals, the third append succeeds and establishes the barrier.
	failDirSync.Store(false)
	if err := j.Log(&Entry{Action: "commit", Detail: "third"}); err != nil {
		t.Fatalf("third append err = %v, want nil", err)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("dirSync calls after recovery = %d, want 3", got)
	}

	// Fourth append on the now-durable segment needs no redundant dirSync.
	if err := j.Log(&Entry{Action: "commit", Detail: "fourth"}); err != nil {
		t.Fatalf("fourth append err = %v, want nil", err)
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("dirSync calls after steady-state append = %d, want 3 (no redundant sync)", got)
	}
}

// #19600: a rotation that happens while an earlier create's dirSync is already
// in flight must trigger its own dirSync after the rotation; the earlier in-flight
// dirSync started before the rename and cannot certify the newer generation.
func TestJournalRotationDuringInflightDirSyncGetsFreshBarrier_19600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".config.journal")
	j := New(path, WithMaxSegmentBytes(1))

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var calls atomic.Int32
	j.syncDir = func(string) error {
		if calls.Add(1) == 1 {
			close(firstStarted)
			<-releaseFirst
		}
		return nil
	}

	errA := make(chan error, 1)
	go func() {
		errA <- j.Log(&Entry{Action: "commit", Detail: "creates-segment"})
	}()

	<-firstStarted

	// Writer B rotates the segment while A's dirSync (which started BEFORE B's
	// rename) is still in flight.
	errB := make(chan error, 1)
	go func() {
		errB <- j.Log(&Entry{Action: "commit", Detail: "rotates-segment"})
	}()

	// Wait until B's rotation has actually landed (.1 exists).
	deadline := time.Now().Add(2 * time.Second)
	for {
		entries, err := j.Tail(10)
		if err != nil {
			t.Fatalf("Tail: %v", err)
		}
		if len(entries) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for writer B rotation")
		}
		time.Sleep(5 * time.Millisecond)
	}

	close(releaseFirst)

	if err := <-errA; err != nil {
		t.Fatalf("writer A err = %v", err)
	}
	if err := <-errB; err != nil {
		t.Fatalf("writer B err = %v", err)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("#19600: dirSync calls = %d, want 2 (rotation after in-flight dirSync start needs fresh barrier)", got)
	}
}
