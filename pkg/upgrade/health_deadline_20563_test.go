package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNegativeStartHealthDeadlineRefusedBeforeStop20563 pins that programmatic
// Runner.Run and Runner.RollbackTo refuse a negative StartHealthDeadline before
// acquiring the lock, creating/mutating any journal, or calling StopUnit.
func TestNegativeStartHealthDeadlineRefusedBeforeStop20563(t *testing.T) {
	root := t.TempDir()
	stopped := false
	sys := &fakeSystem{
		t: t,
		stopHook: func() {
			stopped = true
		},
	}
	journalPath := filepath.Join(root, "upgrade.journal")
	cfg := Config{
		StagedDir:           filepath.Join(root, "staged"),
		VersionsDir:         filepath.Join(root, "versions"),
		StagedGenDir:        filepath.Join(root, "staged-gen"),
		SbinDir:             filepath.Join(root, "sbin"),
		ConfigDBDir:         filepath.Join(root, "config.db"),
		JournalPath:         journalPath,
		BinaryFloorPath:     filepath.Join(root, "binary-floor"),
		NodeIDPath:          filepath.Join(root, "node-id"),
		StartHealthDeadline: -1 * time.Second,
		Sys:                 sys,
	}
	r, err := NewRunner(cfg)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	if err := r.Run(Options{LockAlreadyHeld: true}); err == nil || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("Run with negative StartHealthDeadline = %v; want negative error", err)
	} else {
		var beforeStop *cutBeforeStopError
		if !errors.As(err, &beforeStop) {
			t.Fatalf("Run error %v must wrap *cutBeforeStopError", err)
		}
	}
	if stopped {
		t.Fatal("Run called StopUnit despite negative StartHealthDeadline")
	}
	if _, statErr := os.Stat(journalPath); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Run mutated journal despite negative StartHealthDeadline (stat err=%v)", statErr)
	}

	if err := r.RollbackTo("", RollbackOptions{LockAlreadyHeld: true}); err == nil || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("RollbackTo with negative StartHealthDeadline = %v; want negative error", err)
	} else if !errors.Is(err, errRollbackRefusedBeforeStop) {
		t.Fatalf("RollbackTo error %v must wrap errRollbackRefusedBeforeStop", err)
	}
	if stopped {
		t.Fatal("RollbackTo called StopUnit despite negative StartHealthDeadline")
	}

	// Rolling forward and rolling rollback must also refuse negative StartHealthDeadline
	// before calling ForceSecondary (never draining the node on invalid config).
	cl := &fakeCluster{peerAlive: true, synced: true, peerReady: true}
	if err := runRollingWith(r, cl, RollingConfig{}); err == nil || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("runRollingWith with negative StartHealthDeadline = %v; want negative error", err)
	}
	if cl.forced || stopped {
		t.Fatalf("runRollingWith mutated HA/unit state on negative deadline: forced=%v stopped=%v", cl.forced, stopped)
	}

	if err := runRollingRollbackWith(r, cl, RollingConfig{}, ""); err == nil || !strings.Contains(err.Error(), "negative") {
		t.Fatalf("runRollingRollbackWith with negative StartHealthDeadline = %v; want negative error", err)
	}
	if cl.forced || stopped {
		t.Fatalf("runRollingRollbackWith mutated HA/unit state on negative deadline: forced=%v stopped=%v", cl.forced, stopped)
	}
}
