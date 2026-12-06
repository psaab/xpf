package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// #19480: after a `commit confirmed` times out, the CLI `show system commit
// history` must label the timed-out commit_confirmed row as rollback 1 (with
// auto_rollback blank and pre-confirm active as 0), and `rollback 1` must
// stage the timed-out configuration instead of a duplicate of active.
func TestShowCommitHistoryAndRollbackAfterConfirmTimeout19480(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	c := &CLI{store: store}
	if _, err := store.LoadSet("set system host-name base-cli"); err != nil {
		t.Fatal(err)
	}
	if err := c.handleCommit([]string{"comment", "set-base"}); err != nil {
		t.Fatalf("commit base: %v", err)
	}
	if _, err := store.LoadSet("set system host-name timedout-cli"); err != nil {
		t.Fatal(err)
	}
	if err := c.handleCommit([]string{"confirmed", "5"}); err != nil {
		t.Fatalf("commit confirmed: %v", err)
	}
	if _, ok := store.PromoteRollback(store.ConfirmGenForTesting()); !ok {
		t.Fatal("PromoteRollback ok=false")
	}

	var runErr error
	out := captureStdout(t, func() {
		runErr = c.handleShowSystem([]string{"commit", "history"})
	})
	if runErr != nil {
		t.Fatalf("handleShowSystem(commit history): %v", runErr)
	}
	if strings.Contains(out, "<rollback pending>") {
		t.Errorf("history after timeout must not show <rollback pending>: %q", out)
	}
	var sawAutoBlank, sawConfirmedSlot1, sawBaseSlot0 bool
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		switch {
		case strings.Contains(line, "  auto_rollback  "):
			if strings.HasPrefix(line, "     ") {
				sawAutoBlank = true
			} else {
				t.Errorf("auto_rollback must have blank label, got %q", line)
			}
		case strings.Contains(line, "  commit_confirmed  "):
			if strings.HasPrefix(line, "   1  ") {
				sawConfirmedSlot1 = true
			} else {
				t.Errorf("timed-out commit_confirmed must have label 1, got %q", line)
			}
		case strings.Contains(line, "set-base"):
			if strings.HasPrefix(line, "   0  ") {
				sawBaseSlot0 = true
			} else {
				t.Errorf("restored set-base must have label 0, got %q", line)
			}
		}
	}
	if !sawAutoBlank || !sawConfirmedSlot1 || !sawBaseSlot0 {
		t.Fatalf("missing expected rows (autoBlank=%v confirmed1=%v base0=%v):\n%s",
			sawAutoBlank, sawConfirmedSlot1, sawBaseSlot0, out)
	}

	// Operational CLI compare against rollback 1 must show the diff to timedout-cli,
	// not "[no changes]" from a duplicate active slot.
	compareOut := captureStdout(t, func() {
		runErr = c.handleShowSystem([]string{"rollback", "compare", "1"})
	})
	if runErr != nil {
		t.Fatalf("handleShowSystem(rollback compare 1): %v", runErr)
	}
	if strings.Contains(compareOut, "[no changes]") || !strings.Contains(compareOut, "timedout-cli") {
		t.Fatalf("show system rollback compare 1 = %q, want diff mentioning timedout-cli", compareOut)
	}

	// Config-mode CLI `rollback 1` stages the timed-out configuration, not a duplicate of base-cli.
	rbOut := captureStdout(t, func() {
		runErr = c.dispatchConfig("rollback 1")
	})
	if runErr != nil {
		t.Fatalf("dispatchConfig(rollback 1): %v", runErr)
	}
	if !strings.Contains(rbOut, "configuration rolled back") {
		t.Errorf("rollback 1 output = %q, want 'configuration rolled back'", rbOut)
	}
	if got := store.ShowCandidate(); !strings.Contains(got, "host-name timedout-cli") {
		t.Fatalf("CLI rollback 1 staged %q, want host-name timedout-cli", got)
	}
}
