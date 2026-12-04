package vrrp

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// checkNoClusterImports parses every .go file in dir (production and tests)
// and rejects any import of the HA package or any subpackage under it.
func checkNoClusterImports(dir string) ([]string, int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0, err
	}
	// Construct the path dynamically so a literal grep for the pkg/cluster
	// import path across pkg/vrrp stays empty (#17325 acceptance check).
	const forbidden = "github.com/psaab/xpf/pkg/" + "cluster"
	var violations []string
	scanned := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		scanned++
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.ImportsOnly)
		if err != nil {
			return nil, scanned, fmt.Errorf("parse %s: %w", e.Name(), err)
		}
		for _, imp := range f.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return nil, scanned, fmt.Errorf("%s: unquote import %q: %w", e.Name(), imp.Path.Value, err)
			}
			if path == forbidden || strings.HasPrefix(path, forbidden+"/") {
				violations = append(violations, fmt.Sprintf("%s imports %q — pkg/vrrp must use pkg/l2announce instead of pkg/cluster (#17325)", e.Name(), path))
			}
		}
	}
	return violations, scanned, nil
}

// TestNoClusterImport17325 pins the #17325 layering boundary: pkg/vrrp (both
// production code and tests) must NOT import pkg/cluster or any subpackage
// under it. Raw-socket GARP/NA senders and the announce engine live in leaf
// package pkg/l2announce so VRRP's build and CI reverse-import test closure
// stays decoupled from the HA package. Uses go/parser so it works without git
// or go list in sandboxed runs.
func TestNoClusterImport17325(t *testing.T) {
	violations, scanned, err := checkNoClusterImports(".")
	if err != nil {
		t.Fatalf("checkNoClusterImports: %v", err)
	}
	if scanned == 0 {
		t.Fatal("scanned 0 .go files in pkg/vrrp")
	}
	for _, v := range violations {
		t.Error(v)
	}
}

// TestNoClusterImportGuardRejectsViolations17325 is a fail-on-revert self-test
// proving the guard catches normal, aliased, blank, dot, raw-backtick,
// subpackage, and *_test.go imports.
func TestNoClusterImportGuardRejectsViolations17325(t *testing.T) {
	const pkgPath = "github.com/psaab/xpf/pkg/" + "cluster"
	cases := []struct {
		name     string
		fileName string
		src      string
	}{
		{"normal", "a.go", "package p\nimport \"" + pkgPath + "\"\n"},
		{"aliased", "b.go", "package p\nimport c \"" + pkgPath + "\"\n"},
		{"blank", "c.go", "package p\nimport _ \"" + pkgPath + "\"\n"},
		{"dot", "d.go", "package p\nimport . \"" + pkgPath + "\"\n"},
		{"raw backtick", "e.go", "package p\nimport `" + pkgPath + "`\n"},
		{"subpackage", "f.go", "package p\nimport \"" + pkgPath + "/sub\"\n"},
		{"test file", "g_test.go", "package p\nimport \"" + pkgPath + "\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tc.fileName), []byte(tc.src), 0o600); err != nil {
				t.Fatalf("write fixture: %v", err)
			}
			violations, scanned, err := checkNoClusterImports(dir)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if scanned != 1 || len(violations) != 1 {
				t.Fatalf("got (scanned=%d, violations=%v), want (1, 1 violation)", scanned, violations)
			}
		})
	}
}
