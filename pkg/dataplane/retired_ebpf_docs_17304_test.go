package dataplane

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRetiredEBPFDocsAndDocComments17304 pins #17304 (R4-Q28-04):
//  1. recordUnarmedSurface and CompileConfig carry their own attached godoc
//     comments (not glued onto recordUnappliedFilterBinding or detached by a
//     helper type);
//  2. none of the retired-eBPF contract phrases reappear in pkg/dataplane
//     module docs, Go sources, userspace/manager.go, pkg/cli/apply.go, or
//     CLAUDE.md.
func TestRetiredEBPFDocsAndDocComments17304(t *testing.T) {
	t.Parallel()

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "compiler.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse compiler.go: %v", err)
	}

	var foundUnarmed, foundUnapplied, foundCompileConfig bool
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		switch fn.Name.Name {
		case "recordUnarmedSurface":
			foundUnarmed = true
			if fn.Doc == nil || !strings.HasPrefix(fn.Doc.Text(), "recordUnarmedSurface ") {
				t.Errorf("recordUnarmedSurface doc comment = %q, want attached doc starting with \"recordUnarmedSurface \"", fn.Doc.Text())
			}
		case "recordUnappliedFilterBinding":
			foundUnapplied = true
			if fn.Doc == nil || !strings.HasPrefix(fn.Doc.Text(), "recordUnappliedFilterBinding ") {
				t.Errorf("recordUnappliedFilterBinding doc comment = %q, want attached doc starting with \"recordUnappliedFilterBinding \"", fn.Doc.Text())
			}
			if fn.Doc != nil && strings.Contains(fn.Doc.Text(), "recordUnarmedSurface") {
				t.Errorf("recordUnappliedFilterBinding doc comment still absorbs recordUnarmedSurface text")
			}
		case "CompileConfig":
			foundCompileConfig = true
			if fn.Doc == nil || !strings.HasPrefix(fn.Doc.Text(), "CompileConfig ") {
				t.Errorf("CompileConfig doc comment = %q, want attached doc starting with \"CompileConfig \"", fn.Doc.Text())
			}
		}
	}
	if !foundUnarmed || !foundUnapplied || !foundCompileConfig {
		t.Fatalf("missing expected declarations in compiler.go: unarmed=%v unapplied=%v compileConfig=%v",
			foundUnarmed, foundUnapplied, foundCompileConfig)
	}

	// Build forbidden retired-eBPF phrases via concatenation so this guard file
	// itself never triggers raw text greps over pkg/dataplane/*.go.
	forbidden := []string{
		"14 BPF " + "programs",
		"9 XDP " + "+ 5 TC",
		"xdp_forward" + ".c",
		"eBPF or " + "DPDK",
		"into eBPF " + "map entries",
		"legacy program " + "loader",
		"Compile eBPF " + "dataplane",
		"explicit legacy eBPF " + "rollback",
	}

	files := []string{
		"README.md",
		filepath.Join("userspace", "manager.go"),
		filepath.Join("..", "cli", "apply.go"),
		filepath.Join("..", "..", "CLAUDE.md"),
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir(.): %v", err)
	}
	for _, entry := range entries {
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".go") {
			files = append(files, entry.Name())
		}
	}

	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		text := string(data)
		for _, needle := range forbidden {
			if strings.Contains(text, needle) {
				t.Errorf("%s contains retired-eBPF phrase %q (#17304)", path, needle)
			}
		}
	}
}
