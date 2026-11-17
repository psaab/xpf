package testguard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// recordingTB intercepts Fatalf and Skipf without calling runtime.Goexit, so
// tests can verify RequireGitCheckout calls exactly one of them and returns
// immediately after Fatalf without falling through to Skipf.
type recordingTB struct {
	testing.TB
	failed  bool
	skipped bool
	failMsg string
	skipMsg string
}

func (r *recordingTB) Helper() {}

func (r *recordingTB) Fatalf(format string, args ...any) {
	r.failed = true
	r.failMsg = fmt.Sprintf(format, args...)
}

func (r *recordingTB) Skipf(format string, args ...any) {
	r.skipped = true
	r.skipMsg = fmt.Sprintf(format, args...)
}

func initTestRepo(t *testing.T, withCommit bool) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git binary required for gitcheckout tests: %v", err)
	}
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.invalid"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, out)
		}
	}
	run("init", "-q")
	if withCommit {
		if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		run("add", "f.txt")
		run("commit", "-q", "-m", "init")
	}
	return dir
}

func TestRequireGitCheckoutValidRepo19080(t *testing.T) {
	repo := initTestRepo(t, true)
	for _, envVal := range []string{"", "1"} {
		t.Setenv(RequireGitEnv, envVal)
		rec := &recordingTB{TB: t}
		RequireGitCheckout(rec, repo)
		if rec.failed || rec.skipped {
			t.Fatalf("RequireGitEnv=%q on valid repo: failed=%v (%q) skipped=%v (%q)",
				envVal, rec.failed, rec.failMsg, rec.skipped, rec.skipMsg)
		}
	}
}

func TestRequireGitCheckoutMissingRepoSkipsOrFails19080(t *testing.T) {
	emptyDir := t.TempDir()

	t.Setenv(RequireGitEnv, "")
	recSkip := &recordingTB{TB: t}
	RequireGitCheckout(recSkip, emptyDir)
	if !recSkip.skipped || recSkip.failed {
		t.Fatalf("missing repo with %s unset: want skipped=true failed=false, got skipped=%v failed=%v",
			RequireGitEnv, recSkip.skipped, recSkip.failed)
	}
	if !strings.Contains(recSkip.skipMsg, GitLegReason) {
		t.Fatalf("skip message %q does not name GitLegReason", recSkip.skipMsg)
	}

	t.Setenv(RequireGitEnv, "1")
	recFail := &recordingTB{TB: t}
	RequireGitCheckout(recFail, emptyDir)
	if !recFail.failed || recFail.skipped {
		t.Fatalf("missing repo with %s=1: want failed=true skipped=false (must return after Fatalf), got failed=%v skipped=%v",
			RequireGitEnv, recFail.failed, recFail.skipped)
	}
	if !strings.Contains(recFail.failMsg, RequireGitEnv) || !strings.Contains(recFail.failMsg, GitLegReason) {
		t.Fatalf("fail message %q missing %s or GitLegReason", recFail.failMsg, RequireGitEnv)
	}
}

func TestRequireGitCheckoutUnbornHead19080(t *testing.T) {
	unborn := initTestRepo(t, false)
	t.Setenv(RequireGitEnv, "1")
	rec := &recordingTB{TB: t}
	RequireGitCheckout(rec, unborn)
	if !rec.failed || rec.skipped {
		t.Fatalf("unborn HEAD with %s=1: want failed=true skipped=false, got failed=%v skipped=%v",
			RequireGitEnv, rec.failed, rec.skipped)
	}
	if !strings.Contains(rec.failMsg, "no commit at HEAD") {
		t.Fatalf("unborn HEAD fail message %q should mention 'no commit at HEAD'", rec.failMsg)
	}
}
