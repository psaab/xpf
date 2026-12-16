package nfqueue

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/psaab/xpf/internal/testguard"
)

// TestRequireNetNSChildVerdictRejectsSkipAndNoMatch20564 verifies that
// requireNetNS judges its re-executed child via testguard.RequireChildPass so
// a child SKIP (such as M2's SO_SNDBUF check) or a zero-match -test.run with
// exit 0 can never become a parent PASS (#20564).
func TestRequireNetNSChildVerdictRejectsSkipAndNoMatch20564(t *testing.T) {
	harness, err := os.ReadFile("harness_test.go")
	if err != nil {
		t.Fatalf("read harness_test.go: %v", err)
	}
	src := string(harness)
	if !strings.Contains(src, "testguard.ReexecCommand(") || !strings.Contains(src, "testguard.RequireChildPass(") {
		t.Fatalf("requireNetNS must use testguard.ReexecCommand and testguard.RequireChildPass")
	}
	nfqTest, err := os.ReadFile("nfqueue_test.go")
	if err != nil {
		t.Fatalf("read nfqueue_test.go: %v", err)
	}
	if strings.Contains(string(nfqTest), `exec.Command("unshare"`) {
		t.Fatalf("nfqueue_test.go must route through requireNetNS instead of raw exec.Command(unshare)")
	}

	const name = "TestMeasureMemory9506"

	// 1. Child SKIP with exit 0 MUST be judged ChildSkipped (never ChildPassed).
	skipOut := []byte("=== RUN   " + name + "\n    measure_memory_test.go:48: M2 requires adequate SO_SNDBUF\n--- SKIP: " + name + " (0.00s)\nPASS\n")
	if v, _ := testguard.JudgeChild(name, skipOut, nil); v != testguard.ChildSkipped {
		t.Fatalf("JudgeChild(child SKIP, err=nil) = %v, want ChildSkipped", v)
	}

	// 2. Real zero-match -test.run subprocess exits 0 and MUST be judged ChildFailed.
	self, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	noMatchOut, noMatchErr := exec.Command(self, "-test.run", "^TestNoSuchNfqueueCell20564$", "-test.count=1", "-test.v").CombinedOutput()
	if noMatchErr != nil {
		t.Fatalf("expected zero-match subprocess to exit 0, got %v: %s", noMatchErr, noMatchOut)
	}
	if v, _ := testguard.JudgeChild(name, noMatchOut, noMatchErr); v != testguard.ChildFailed {
		t.Fatalf("JudgeChild(real no-match child, err=nil) = %v, want ChildFailed (out=%s)", v, noMatchOut)
	}

	// 3. Exact child PASS with exit 0 is ChildPassed.
	passOut := []byte("=== RUN   " + name + "\n--- PASS: " + name + " (0.01s)\nPASS\n")
	if v, _ := testguard.JudgeChild(name, passOut, nil); v != testguard.ChildPassed {
		t.Fatalf("JudgeChild(child PASS, err=nil) = %v, want ChildPassed", v)
	}
}
