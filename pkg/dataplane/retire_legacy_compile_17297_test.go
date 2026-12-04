package dataplane

import (
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestManagerCompileAndApplyConfigRetired17297 pins #17297 (R4-Q28-01):
// (*dataplane.Manager).Compile and (*dataplane.Manager).ApplyConfig are
// retired legacy eBPF entry points and must return (nil, ErrEBPFBackendRetired)
// unconditionally across fresh, loaded, and retained states without mutating
// manager apply/compile state.
func TestManagerCompileAndApplyConfigRetired17297(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		setup func(*Manager)
	}{
		{name: "fresh", setup: func(*Manager) {}},
		{name: "loaded", setup: func(m *Manager) { m.loaded.Store(true) }},
		{name: "retained", setup: func(m *Manager) { armedGateSentinel(m); m.loaded.Store(false) }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := New()
			tc.setup(m)

			if res, err := m.Compile(nil); res != nil || !errors.Is(err, ErrEBPFBackendRetired) {
				t.Fatalf("Compile(nil) = (%v, %v), want (nil, ErrEBPFBackendRetired)", res, err)
			}
			if res, err := m.Compile(&config.Config{}); res != nil || !errors.Is(err, ErrEBPFBackendRetired) {
				t.Fatalf("Compile(empty) = (%v, %v), want (nil, ErrEBPFBackendRetired)", res, err)
			}
			if res, err := m.ApplyConfig(context.Background(), &config.Config{}); res != nil || !errors.Is(err, ErrEBPFBackendRetired) {
				t.Fatalf("ApplyConfig(empty) = (%v, %v), want (nil, ErrEBPFBackendRetired)", res, err)
			}
			if got := m.LastCompileResult(); got != nil {
				t.Fatalf("LastCompileResult() = %+v, want nil", got)
			}
			if got := m.LastApplyResult(); got != nil {
				t.Fatalf("LastApplyResult() = %+v, want nil", got)
			}
		})
	}
}

// TestLegacyEBPFCompilePathCannotRecur17297 is the structural anti-regression
// guard for #17297:
//   - (*Manager).Compile and (*Manager).ApplyConfig remain <=3-line stubs
//     returning (nil, ErrEBPFBackendRetired);
//   - pendingTC, skipGenericAttachForVLANChild, and type assertions against
//     userspaceShimCompileDataplane stay absent from non-test Go files;
//   - AttachXDP is called in non-test pkg/dataplane code only from the single
//     occupancy-retried attach seam (attachWithin, backing attachUserspaceShimXDP).
func TestLegacyEBPFCompilePathCannotRecur17297(t *testing.T) {
	t.Parallel()

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir(.): %v", err)
	}

	fset := token.NewFileSet()
	foundCompile := false
	foundApplyConfig := false
	var attachXDPCallers []string

	isUserspaceShimCompileType := func(expr ast.Expr) bool {
		for {
			switch t := expr.(type) {
			case *ast.ParenExpr:
				expr = t.X
			case *ast.StarExpr:
				expr = t.X
			case *ast.Ident:
				return t.Name == "userspaceShimCompileDataplane"
			default:
				return false
			}
		}
	}

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(".", name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			if fn.Name.Name == "skipGenericAttachForVLANChild" {
				pos := fset.Position(fn.Pos())
				t.Errorf("%s:%d declares retired legacy function skipGenericAttachForVLANChild", name, pos.Line)
			}
			if fn.Body == nil {
				continue
			}
			recv := ""
			if fn.Recv != nil && len(fn.Recv.List) > 0 {
				if star, ok := fn.Recv.List[0].Type.(*ast.StarExpr); ok {
					if id, ok := star.X.(*ast.Ident); ok {
						recv = "*" + id.Name
					}
				} else if id, ok := fn.Recv.List[0].Type.(*ast.Ident); ok {
					recv = id.Name
				}
			}

			if recv == "*Manager" && (fn.Name.Name == "Compile" || fn.Name.Name == "ApplyConfig") {
				if fn.Name.Name == "Compile" {
					foundCompile = true
				} else {
					foundApplyConfig = true
				}
				startLine := fset.Position(fn.Pos()).Line
				endLine := fset.Position(fn.End()).Line
				if lines := endLine - startLine + 1; lines > 3 {
					t.Errorf("%s: (*Manager).%s spans %d lines, want <= 3 (retired stub)", name, fn.Name.Name, lines)
				}
				if len(fn.Body.List) != 1 {
					t.Errorf("%s: (*Manager).%s has %d statements, want 1", name, fn.Name.Name, len(fn.Body.List))
				} else if ret, ok := fn.Body.List[0].(*ast.ReturnStmt); !ok || len(ret.Results) != 2 {
					t.Errorf("%s: (*Manager).%s must be `return nil, ErrEBPFBackendRetired`", name, fn.Name.Name)
				} else if id, ok := ret.Results[1].(*ast.Ident); !ok || id.Name != "ErrEBPFBackendRetired" {
					t.Errorf("%s: (*Manager).%s returns %T, want ErrEBPFBackendRetired", name, fn.Name.Name, ret.Results[1])
				}
			}

			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.Ident:
					if node.Name == "pendingTC" || node.Name == "skipGenericAttachForVLANChild" {
						pos := fset.Position(node.Pos())
						t.Errorf("%s:%d references retired legacy symbol %s", name, pos.Line, node.Name)
					}
				case *ast.TypeAssertExpr:
					if isUserspaceShimCompileType(node.Type) {
						pos := fset.Position(node.Pos())
						t.Errorf("%s:%d type-asserts userspaceShimCompileDataplane (legacy mode branch)", name, pos.Line)
					}
				case *ast.TypeSwitchStmt:
					if node.Body != nil {
						for _, stmt := range node.Body.List {
							cc, ok := stmt.(*ast.CaseClause)
							if !ok {
								continue
							}
							for _, expr := range cc.List {
								if isUserspaceShimCompileType(expr) {
									pos := fset.Position(expr.Pos())
									t.Errorf("%s:%d type-switches on userspaceShimCompileDataplane (legacy mode branch)", name, pos.Line)
								}
							}
						}
					}
				case *ast.CallExpr:
					if sel, ok := node.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "AttachXDP" {
						// Ignore cilium/ebpf/link.AttachXDP inside (*Manager).AttachXDP itself.
						if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "link" {
							return true
						}
						attachXDPCallers = append(attachXDPCallers, name+":"+fn.Name.Name)
					}
				}
				return true
			})
		}

		// Also forbid pendingTC as a struct field declaration.
		ast.Inspect(file, func(n ast.Node) bool {
			if st, ok := n.(*ast.StructType); ok && st.Fields != nil {
				for _, field := range st.Fields.List {
					for _, id := range field.Names {
						if id.Name == "pendingTC" {
							pos := fset.Position(id.Pos())
							t.Errorf("%s:%d declares retired struct field pendingTC", name, pos.Line)
						}
					}
				}
			}
			return true
		})
	}

	if !foundCompile {
		t.Fatal("did not find (*Manager).Compile")
	}
	if !foundApplyConfig {
		t.Fatal("did not find (*Manager).ApplyConfig")
	}
	wantCallers := []string{"xdp_attach_occupancy_19110.go:attachWithin"}
	if len(attachXDPCallers) != len(wantCallers) || attachXDPCallers[0] != wantCallers[0] {
		t.Fatalf("non-test Manager.AttachXDP callers = %v, want %v (no duplicate attach loop)", attachXDPCallers, wantCallers)
	}
}
