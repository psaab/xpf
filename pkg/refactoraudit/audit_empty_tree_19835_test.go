package refactoraudit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAuditGeneratorHandlesMissingEmptyAndExcludedOnlyTrees19835 pins #19835 (A37):
// an existing language root containing zero eligible files (empty or only
// excluded test/generated files) must NOT abort scripts/refactoring-audit.sh or
// suppress later language auditors, while genuine traversal and LOC-measurement
// errors remain fatal.
func TestAuditGeneratorHandlesMissingEmptyAndExcludedOnlyTrees19835(t *testing.T) {
	t.Run("missing Rust root still audits populated Go root", func(t *testing.T) {
		r := newFixtureRepo(t)
		r.writeFile("pkg/populated/big.go", 1600)
		r.commit("populated Go only")

		stdout, stderr, err := r.script(nil, "scripts/refactoring-audit.sh")
		if err != nil {
			t.Fatalf("refactoring-audit.sh failed on missing Rust root: %v\nstderr:\n%s", err, stderr)
		}
		rows := parseHeatmap(t, "missing Rust root", stdout)
		if len(rows) != 1 || rows[0].path != "pkg/populated/big.go" || rows[0].loc != 1600 {
			t.Fatalf("unexpected rows: %+v", rows)
		}
	})

	t.Run("empty Rust root still audits populated Go root", func(t *testing.T) {
		r := newFixtureRepo(t)
		if err := os.MkdirAll(filepath.Join(r.dir, "userspace-dp", "src"), 0o755); err != nil {
			t.Fatalf("mkdir empty Rust root: %v", err)
		}
		r.writeFile("pkg/populated/big.go", 1650)
		r.commit("empty Rust root + populated Go root")

		stdout, stderr, err := r.script(nil, "scripts/refactoring-audit.sh")
		if err != nil {
			t.Fatalf("refactoring-audit.sh failed on empty Rust root: %v\nstderr:\n%s", err, stderr)
		}
		rows := parseHeatmap(t, "empty Rust root", stdout)
		if len(rows) != 1 || rows[0].path != "pkg/populated/big.go" || rows[0].loc != 1650 {
			t.Fatalf("unexpected rows: %+v", rows)
		}
	})

	t.Run("excluded-only Rust root does not abort Go audit or refresh", func(t *testing.T) {
		r := newFixtureRepo(t)
		r.writeFile("userspace-dp/src/tests.rs", 2200)
		r.writeFile("userspace-dp/src/tests_pool.rs", 1800)
		r.writeFile("pkg/populated/big.go", 1700)
		r.writeFile("docs/refactoring-audit-current.txt", 1) // stale placeholder
		r.commit("excluded-only Rust root + populated Go root")

		stdout, stderr, err := r.script(nil, "scripts/refactoring-audit.sh")
		if err != nil {
			t.Fatalf("refactoring-audit.sh aborted on excluded-only Rust root: %v\nstderr:\n%s", err, stderr)
		}
		rows := parseHeatmap(t, "excluded-only Rust root", stdout)
		if len(rows) != 1 || rows[0].path != "pkg/populated/big.go" || rows[0].loc != 1700 {
			t.Fatalf("unexpected rows: %+v", rows)
		}

		// Refresh job must also converge the Go heatmap instead of aborting.
		refOut, refErr, err := r.script(nil, "scripts/refactoring-audit-refresh.sh")
		if err != nil {
			t.Fatalf("refactoring-audit-refresh.sh failed with excluded-only Rust root: %v\nstdout:\n%s\nstderr:\n%s",
				err, refOut, refErr)
		}
		artifact, err := os.ReadFile(filepath.Join(r.dir, "docs", "refactoring-audit-current.txt"))
		if err != nil {
			t.Fatalf("read refreshed artifact: %v", err)
		}
		if string(artifact) != stdout {
			t.Fatalf("refreshed artifact does not match generator:\n--- artifact ---\n%s\n--- generator ---\n%s",
				artifact, stdout)
		}
	})

	t.Run("tree containing only excluded Go test files succeeds with empty output", func(t *testing.T) {
		// Exact Class-U probe from #19835: pkg/only_test.go alone must exit 0
		// with empty stdout, never abort silently with rc=1.
		r := newFixtureRepo(t)
		r.writeFile("pkg/only_test.go", 1800)
		r.commit("only excluded test file")

		stdout, stderr, err := r.script(nil, "scripts/refactoring-audit.sh")
		if err != nil {
			t.Fatalf("refactoring-audit.sh exited non-zero on excluded-only tree: %v\nstderr:\n%s", err, stderr)
		}
		if strings.TrimSpace(stdout) != "" {
			t.Fatalf("expected empty stdout for excluded-only tree, got %q", stdout)
		}
	})

	t.Run("populated Rust and Go roots both appear in deterministic order", func(t *testing.T) {
		r := newFixtureRepo(t)
		r.writeFile("userspace-dp/src/tests.rs", 2500)
		r.writeFile("userspace-dp/src/worker.rs", 2100)
		r.writeFile("pkg/engine/big.go", 1600)
		r.writeFile("pkg/engine/big_test.go", 2500)
		r.commit("populated Rust and Go roots")

		stdout, stderr, err := r.script(nil, "scripts/refactoring-audit.sh")
		if err != nil {
			t.Fatalf("refactoring-audit.sh failed on populated roots: %v\nstderr:\n%s", err, stderr)
		}
		rows := parseHeatmap(t, "populated roots", stdout)
		if len(rows) != 2 {
			t.Fatalf("want 2 rows, got %+v", rows)
		}
		if rows[0] != (auditRow{tier: tierRefactor, loc: 2100, path: "userspace-dp/src/worker.rs"}) {
			t.Errorf("row[0] = %+v", rows[0])
		}
		if rows[1] != (auditRow{tier: tierWatch, loc: 1600, path: "pkg/engine/big.go"}) {
			t.Errorf("row[1] = %+v", rows[1])
		}
	})

	t.Run("unreadable directory traversal error remains fatal", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses DAC directory permissions")
		}
		r := newFixtureRepo(t)
		lockedDir := filepath.Join(r.dir, "userspace-dp", "src", "locked")
		if err := os.MkdirAll(lockedDir, 0o755); err != nil {
			t.Fatalf("mkdir locked: %v", err)
		}
		r.writeFile("pkg/populated/big.go", 1600)
		if err := os.Chmod(lockedDir, 0o000); err != nil {
			t.Fatalf("chmod 000 locked dir: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(lockedDir, 0o755) })

		_, stderr, err := r.script(nil, "scripts/refactoring-audit.sh")
		if err == nil {
			t.Fatal("expected non-zero exit when find hits an unreadable directory, got rc=0")
		}
		if strings.TrimSpace(stderr) == "" {
			t.Error("expected traversal diagnostic on stderr, got empty stderr")
		}
	})

	t.Run("unreadable eligible file LOC measurement error remains fatal", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses DAC file permissions")
		}
		r := newFixtureRepo(t)
		r.writeFile("pkg/populated/unreadable.go", 1600)
		r.writeFile("pkg/populated/readable.go", 1600)
		target := filepath.Join(r.dir, "pkg", "populated", "unreadable.go")
		if err := os.Chmod(target, 0o000); err != nil {
			t.Fatalf("chmod 000 file: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(target, 0o644) })

		_, stderr, err := r.script(nil, "scripts/refactoring-audit.sh")
		if err == nil {
			t.Fatal("expected non-zero exit when audit_loc cannot read an eligible file, got rc=0")
		}
		if strings.TrimSpace(stderr) == "" {
			t.Error("expected LOC-measurement error on stderr, got empty stderr")
		}
	})
}
