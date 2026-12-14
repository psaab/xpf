package userspace

import (
	"os/exec"
	"testing"
	"time"
)

func TestManagerHelperGenerationAndDepartureCallback19737(t *testing.T) {
	m := New()
	if got := m.HelperGeneration(); got != 0 {
		t.Fatalf("initial HelperGeneration() = %d, want 0", got)
	}

	ch := make(chan uint64, 4)
	m.SetOnHelperGenerationChanged(func(gen uint64) {
		ch <- gen
	})

	m.mu.Lock()
	m.proc = &exec.Cmd{}
	m.procGen = 7
	m.notifyHelperGenChangedLocked(m.procGen)
	m.mu.Unlock()

	if got := m.HelperGeneration(); got != 7 {
		t.Fatalf("live HelperGeneration() = %d, want 7", got)
	}
	select {
	case got := <-ch:
		if got != 7 {
			t.Fatalf("start callback gen = %d, want 7", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for start helper generation callback")
	}

	m.mu.Lock()
	m.proc = nil
	m.resetAfterHelperGoneLocked()
	m.mu.Unlock()

	if got := m.HelperGeneration(); got != 0 {
		t.Fatalf("post-departure HelperGeneration() = %d, want 0", got)
	}
	select {
	case got := <-ch:
		if got != 0 {
			t.Fatalf("departure callback gen = %d, want 0", got)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for departure helper generation callback")
	}
}
