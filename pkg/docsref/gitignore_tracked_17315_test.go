package docsref

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/psaab/xpf/internal/testguard"
)

// #17315 (R4-Q59-01): `.gitignore` previously ignored `docs/pr/` wholesale
// while `docs/engineering-style.md` step 2, `.claude/skills/triple-review/SKILL.md`,
// `docs/pr/README.md`, and `pkg/docsref` required plans to ship under
// `docs/pr/<N>-<name>/plan.md`. That contradiction made `git add` fail on new
// plans, hid 2,100+ tracked files from `rg`, and forced dangling citations into
// `testdata/known_dangling.txt`.
//
// Option A contract enforced here:
//   1. No git-tracked file may be matched by `.gitignore` (root or nested)
//      outside the explicit documented allowlist below, and NO `docs/pr/`
//      path may appear in that allowlist.
//   2. `docs/pr/<N>-<name>/plan.md` is NOT ignored (so `git add` succeeds in a
//      fresh checkout), while ephemeral review working paths (`*.draft.md`,
//      `followups/`, `scratch/`) under `docs/pr/` remain ignored.
//   3. `testdata/known_dangling.txt` carries zero `"gitignored"` annotations.

// trackedGitignoreAllowlist17315 enumerates the ONLY tracked paths permitted to
// match a `.gitignore` pattern. It is a two-way ratchet:
//   - any tracked-and-ignored file not listed here FAILS;
//   - any entry listed here that is no longer tracked-and-ignored FAILS.
var trackedGitignoreAllowlist17315 = map[string]string{
	"pkg/dataplane/userspace_xdp_bpfel.o": "deliberately tracked embedded Rust AF_XDP shim (`//go:embed userspace_xdp_bpfel.o`), while `*_bpfel.o` ignores other generated eBPF objects",
}

type trackedGitignoreAuditResult17315 struct {
	unexpected    []string
	staleAllow    []string
	trackedDocsPR int
}

// gitCmdIsolated17315 constructs a git command isolated from host/user global
// gitconfig and global excludesFile so ignore checks reflect only repo-tracked
// `.gitignore` files.
func gitCmdIsolated17315(dir string, args ...string) *exec.Cmd {
	fullArgs := make([]string, 0, len(args)+4)
	fullArgs = append(fullArgs, "-C", dir, "-c", "core.excludesFile=/dev/null")
	fullArgs = append(fullArgs, args...)
	cmd := exec.Command("git", fullArgs...)
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GIT_CONFIG_GLOBAL=") || strings.HasPrefix(kv, "GIT_CONFIG_NOSYSTEM=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	cmd.Env = env
	return cmd
}

func parseNulPaths17315(raw []byte) []string {
	var paths []string
	for _, entry := range bytes.Split(raw, []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		paths = append(paths, filepath.ToSlash(string(entry)))
	}
	sort.Strings(paths)
	return paths
}

// auditTrackedGitignored17315 inspects a git checkout for tracked files matched
// by any tracked `.gitignore` file (`--exclude-per-directory=.gitignore`,
// which checks root and nested `.gitignore` files without reading
// `.git/info/exclude` or global excludes).
func auditTrackedGitignored17315(repoDir string, allowlist map[string]string) (trackedGitignoreAuditResult17315, error) {
	var res trackedGitignoreAuditResult17315

	out, err := gitCmdIsolated17315(repoDir, "ls-files", "-z", "-ci", "--exclude-per-directory=.gitignore").Output()
	if err != nil {
		return res, fmt.Errorf("git ls-files -ci --exclude-per-directory=.gitignore: %w", err)
	}
	ignored := parseNulPaths17315(out)
	ignoredSet := make(map[string]bool, len(ignored))
	for _, p := range ignored {
		ignoredSet[p] = true
		if _, ok := allowlist[p]; !ok {
			res.unexpected = append(res.unexpected, p)
		}
	}
	for p := range allowlist {
		if !ignoredSet[p] {
			res.staleAllow = append(res.staleAllow, p)
		}
	}
	sort.Strings(res.unexpected)
	sort.Strings(res.staleAllow)

	docsPROut, err := gitCmdIsolated17315(repoDir, "ls-files", "-z", "--", "docs/pr").Output()
	if err != nil {
		return res, fmt.Errorf("git ls-files -- docs/pr: %w", err)
	}
	res.trackedDocsPR = len(parseNulPaths17315(docsPROut))
	return res, nil
}

// checkPathIgnored17315 runs `git check-ignore --no-index -v -- <relPath>` and
// reports whether the path is ignored along with the matching rule line.
func checkPathIgnored17315(repoDir, relPath string) (bool, string, error) {
	cmd := gitCmdIsolated17315(repoDir, "check-ignore", "--no-index", "-v", "--", relPath)
	out, err := cmd.CombinedOutput()
	if err == nil {
		return true, strings.TrimSpace(string(out)), nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, "", nil
	}
	return false, "", fmt.Errorf("git check-ignore %q: %w (%s)", relPath, err, strings.TrimSpace(string(out)))
}

// TestNoTrackedFileIgnoredByGitignore17315 enforces the #17315 (R4-Q59-01)
// Option A contract against the live repository checkout.
//
// Runs in git checkouts (`make test-git-leg`, #19080).
//
// FAIL-ON-REVERT: re-adding `docs/pr/` (or any pattern matching a tracked file
// outside trackedGitignoreAllowlist17315) to `.gitignore` fails this test.
func TestNoTrackedFileIgnoredByGitignore17315(t *testing.T) {
	root := sourceRepoRoot(t)
	testguard.RequireGitCheckout(t, root)

	for p := range trackedGitignoreAllowlist17315 {
		if strings.HasPrefix(p, "docs/pr/") || p == "docs/pr" {
			t.Errorf("#17315: docs/pr/ path %q must not be allowlisted as tracked-and-ignored", p)
		}
	}

	res, err := auditTrackedGitignored17315(root, trackedGitignoreAllowlist17315)
	if err != nil {
		t.Fatalf("audit tracked gitignored files: %v", err)
	}
	if res.trackedDocsPR == 0 {
		t.Fatal("#17315: git ls-files docs/pr returned 0 files — sweep is vacuous")
	}
	if len(res.unexpected) > 0 {
		t.Errorf("#17315: %d tracked file(s) are matched by .gitignore outside trackedGitignoreAllowlist17315 "+
			"(tracked files matched by .gitignore disappear from rg and break git add on new siblings):\n  %s",
			len(res.unexpected), strings.Join(res.unexpected, "\n  "))
	}
	if len(res.staleAllow) > 0 {
		t.Errorf("#17315: %d entry/entries in trackedGitignoreAllowlist17315 are no longer tracked-and-ignored "+
			"and must be removed:\n  %s",
			len(res.staleAllow), strings.Join(res.staleAllow, "\n  "))
	}

	// Verify docs/pr/<N>-<name>/plan.md is NOT ignored in the live repo.
	// Build synthetic probe paths with path.Join so pkg/docsref's literal
	// `docs/pr/.../*.md` grep gate does not mistake them for real doc citations.
	samplePlan := path.Join("docs", "pr", "99999-example", "plan.md")
	ignored, rule, err := checkPathIgnored17315(root, samplePlan)
	if err != nil {
		t.Fatalf("check-ignore %s: %v", samplePlan, err)
	}
	if ignored {
		t.Errorf("#17315: %s must NOT be ignored by .gitignore (matched %q)", samplePlan, rule)
	}
}

// TestGitignoreTrackedAuditSelfTest17315 pins the live `.gitignore` Option A
// rules, `known_dangling.txt` hygiene, and fail-on-revert behavior of the
// tracked-and-ignored auditor. Runs unconditionally in both no-git and
// `--with-git` lanes using isolated temporary git repos.
func TestGitignoreTrackedAuditSelfTest17315(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Fatalf("git binary required for #17315 self-test: %v", err)
	}

	writeFile := func(t *testing.T, base, rel, body string) {
		t.Helper()
		full := filepath.Join(base, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	initTempRepo := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		cmd := gitCmdIsolated17315(dir, "init", "-q")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git init in %s: %v\n%s", dir, err, out)
		}
		return dir
	}

	t.Run("LiveGitignoreAllowsPlanAddAndIgnoresEphemeral", func(t *testing.T) {
		root := sourceRepoRoot(t)
		rawIgnore, err := os.ReadFile(filepath.Join(root, ".gitignore"))
		if err != nil {
			t.Fatalf("read live .gitignore: %v", err)
		}
		dir := initTempRepo(t)
		writeFile(t, dir, ".gitignore", string(rawIgnore))

		planPath := path.Join("docs", "pr", "99999-example", "plan.md")
		writeFile(t, dir, planPath, "# Plan\n")

		ignored, rule, err := checkPathIgnored17315(dir, planPath)
		if err != nil {
			t.Fatalf("check-ignore %s: %v", planPath, err)
		}
		if ignored {
			t.Fatalf("live .gitignore ignores %s (%q); triple-review step 2 git add would fail", planPath, rule)
		}
		if out, err := gitCmdIsolated17315(dir, "add", planPath).CombinedOutput(); err != nil {
			t.Fatalf("git add %s failed under live .gitignore: %v\n%s", planPath, err, out)
		}

		ephemeral := []string{
			path.Join("docs", "pr", "99999-example", "plan.draft.md"),
			path.Join("docs", "pr", "99999-example", "followups", "round1.md"),
			path.Join("docs", "pr", "99999-example", "scratch", "notes.txt"),
		}
		for _, p := range ephemeral {
			writeFile(t, dir, p, "ephemeral\n")
			ign, _, err := checkPathIgnored17315(dir, p)
			if err != nil {
				t.Fatalf("check-ignore %s: %v", p, err)
			}
			if !ign {
				t.Errorf("live .gitignore should ignore ephemeral path %s, but did not", p)
			}
			if out, err := gitCmdIsolated17315(dir, "add", p).CombinedOutput(); err == nil {
				t.Errorf("git add %s succeeded without -f, want refusal for ignored ephemeral path (out=%q)", p, string(out))
			}
		}
	})

	t.Run("KnownDanglingHasNoGitignoredAnnotation", func(t *testing.T) {
		b, err := os.ReadFile(baselineFile)
		if err != nil {
			t.Fatalf("read %s: %v", baselineFile, err)
		}
		var hits []string
		for idx, line := range strings.Split(string(b), "\n") {
			if strings.Contains(strings.ToLower(line), "gitignored") {
				hits = append(hits, fmt.Sprintf("%s:%d: %s", baselineFile, idx+1, line))
			}
		}
		if len(hits) > 0 {
			t.Fatalf("#17315: %s must contain zero 'gitignored' annotations:\n  %s",
				baselineFile, strings.Join(hits, "\n  "))
		}
	})

	t.Run("FailOnRevertCatchesTrackedIgnoredFile", func(t *testing.T) {
		dir := initTempRepo(t)
		demoPlan := path.Join("docs", "pr", "1-demo", "plan.md")
		writeFile(t, dir, ".gitignore", "docs/pr/\n")
		writeFile(t, dir, demoPlan, "# Demo\n")
		if out, err := gitCmdIsolated17315(dir, "add", ".gitignore").CombinedOutput(); err != nil {
			t.Fatalf("git add .gitignore: %v\n%s", err, out)
		}
		if out, err := gitCmdIsolated17315(dir, "add", "-f", demoPlan).CombinedOutput(); err != nil {
			t.Fatalf("git add -f plan.md: %v\n%s", err, out)
		}

		res, err := auditTrackedGitignored17315(dir, map[string]string{})
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		if len(res.unexpected) != 1 || res.unexpected[0] != demoPlan {
			t.Fatalf("expected unexpected=[%s], got %v", demoPlan, res.unexpected)
		}
	})

	t.Run("FailOnRevertCatchesNestedGitignore", func(t *testing.T) {
		dir := initTempRepo(t)
		writeFile(t, dir, "sub/.gitignore", "*.snap\n")
		writeFile(t, dir, "sub/foo.snap", "snap\n")
		if out, err := gitCmdIsolated17315(dir, "add", "sub/.gitignore").CombinedOutput(); err != nil {
			t.Fatalf("git add sub/.gitignore: %v\n%s", err, out)
		}
		if out, err := gitCmdIsolated17315(dir, "add", "-f", "sub/foo.snap").CombinedOutput(); err != nil {
			t.Fatalf("git add -f sub/foo.snap: %v\n%s", err, out)
		}

		res, err := auditTrackedGitignored17315(dir, map[string]string{})
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		if len(res.unexpected) != 1 || res.unexpected[0] != "sub/foo.snap" {
			t.Fatalf("expected unexpected=[sub/foo.snap], got %v", res.unexpected)
		}
	})

	t.Run("FailOnRevertCatchesStaleAllowlistEntry", func(t *testing.T) {
		dir := initTempRepo(t)
		writeFile(t, dir, ".gitignore", "*.tmp\n")
		writeFile(t, dir, "kept.txt", "ok\n")
		if out, err := gitCmdIsolated17315(dir, "add", ".gitignore", "kept.txt").CombinedOutput(); err != nil {
			t.Fatalf("git add: %v\n%s", err, out)
		}

		res, err := auditTrackedGitignored17315(dir, map[string]string{"kept.txt": "stale"})
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		if len(res.unexpected) != 0 {
			t.Fatalf("expected no unexpected files, got %v", res.unexpected)
		}
		if len(res.staleAllow) != 1 || res.staleAllow[0] != "kept.txt" {
			t.Fatalf("expected staleAllow=[kept.txt], got %v", res.staleAllow)
		}
	})
}
