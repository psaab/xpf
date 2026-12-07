package cli

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// #19487: local CLI `show system rollback` must display each rollback slot's
// own commit timestamp (matching `show system commit history` slot labels)
// rather than the next-newer superseding commit's timestamp, and render the
// initial pre-first-commit empty tree explicitly instead of 0001-01-01.
//
// RED-on-revert: rollback 1 prints C3's timestamp (11:00:00) and rollback 2
// prints C2's timestamp (10:00:00), contradicting `show system commit history`.
func TestShowSystemRollbackMatchesCommitHistoryTimestamps19487(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	t1 := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 6, 1, 11, 0, 0, 0, time.UTC)
	now := t1
	store.SetCommitClockForTesting(func() time.Time { return now })

	if err := store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	c := &CLI{store: store}
	for _, step := range []struct {
		ts   time.Time
		host string
		desc string
	}{
		{t1, "cli-c1", "cmt-c1"},
		{t2, "cli-c2", "cmt-c2"},
		{t3, "cli-c3", "cmt-c3"},
	} {
		now = step.ts
		if _, err := store.LoadSet("set system host-name " + step.host); err != nil {
			t.Fatal(err)
		}
		if err := c.handleCommit([]string{"comment", step.desc}); err != nil {
			t.Fatalf("commit %s: %v", step.desc, err)
		}
	}

	var rbErr, chErr error
	rbOut := captureStdout(t, func() {
		rbErr = c.handleShowSystem([]string{"rollback"})
	})
	if rbErr != nil {
		t.Fatalf("show system rollback: %v", rbErr)
	}
	chOut := captureStdout(t, func() {
		chErr = c.handleShowSystem([]string{"commit", "history"})
	})
	if chErr != nil {
		t.Fatalf("show system commit history: %v", chErr)
	}

	// Commit history: slot 0 = 11:00:00 (cmt-c3), slot 1 = 10:00:00 (cmt-c2), slot 2 = 09:00:00 (cmt-c1).
	if !strings.Contains(chOut, "   1  2026-06-01 10:00:00") {
		t.Fatalf("commit history missing slot 1 at 10:00:00:\n%s", chOut)
	}
	if !strings.Contains(chOut, "   2  2026-06-01 09:00:00") {
		t.Fatalf("commit history missing slot 2 at 09:00:00:\n%s", chOut)
	}

	// Rollback list must match commit history slot 1 and slot 2 timestamps.
	if !strings.Contains(rbOut, "  rollback 1: 2026-06-01 10:00:00\n") {
		t.Errorf("show system rollback slot 1 mismatch:\n%s", rbOut)
	}
	if !strings.Contains(rbOut, "  rollback 2: 2026-06-01 09:00:00\n") {
		t.Errorf("show system rollback slot 2 mismatch:\n%s", rbOut)
	}
	if !strings.Contains(rbOut, "  rollback 3: initial (uncommitted)\n") {
		t.Errorf("show system rollback slot 3 should render initial (uncommitted):\n%s", rbOut)
	}
	if strings.Contains(rbOut, "2026-06-01 11:00:00") {
		t.Errorf("show system rollback must not stamp slot 1 with active C3's timestamp:\n%s", rbOut)
	}
	if strings.Contains(rbOut, "0001-01-01") {
		t.Errorf("show system rollback must not print Go zero time:\n%s", rbOut)
	}
}
