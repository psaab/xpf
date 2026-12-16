package userspace

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

// TestSessionDeleteCompileTimeBeltsBindSingleCanonicalInterfaces20462 pins
// #20462 structurally and via reflection:
//  1. Both *LegacyDataPlaneAdapter and *Manager satisfy the exact exported
//     dataplane capability interfaces asserted by dataPlaneSessionStore.
//  2. The three userspace adapter belt files declare ZERO local interface
//     restatements and bind directly to dataplane.<Capability> via compile-time
//     var assertions.
//  3. The three parent published belt files declare ZERO duplicate restatement
//     interfaces, and pkg/dataplane/session_store.go runtime-asserts those
//     exact same exported interfaces.
func TestSessionDeleteCompileTimeBeltsBindSingleCanonicalInterfaces20462(t *testing.T) {
	t.Parallel()

	adapterType := reflect.TypeOf((*LegacyDataPlaneAdapter)(nil))
	managerType := reflect.TypeOf((*Manager)(nil))
	ifaces := []struct {
		name string
		typ  reflect.Type
	}{
		{"SessionDomainBatchDeleter", reflect.TypeOf((*dataplane.SessionDomainBatchDeleter)(nil)).Elem()},
		{"SessionScopedDeleter", reflect.TypeOf((*dataplane.SessionScopedDeleter)(nil)).Elem()},
		{"PeerSyncedSessionDeleter", reflect.TypeOf((*dataplane.PeerSyncedSessionDeleter)(nil)).Elem()},
	}
	for _, tc := range ifaces {
		if !adapterType.Implements(tc.typ) {
			t.Errorf("*LegacyDataPlaneAdapter does not implement dataplane.%s", tc.name)
		}
		if !managerType.Implements(tc.typ) {
			t.Errorf("*Manager does not implement dataplane.%s", tc.name)
		}
	}

	fset := token.NewFileSet()
	userspaceBelts := map[string]string{
		"scoped_batch_delete_adapter_9364.go":        "SessionDomainBatchDeleter",
		"scoped_singular_delete_adapter_14965.go":    "SessionScopedDeleter",
		"peer_synced_session_delete_adapter_9714.go": "PeerSyncedSessionDeleter",
	}
	for file, wantIface := range userspaceBelts {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		boundTypes := map[string]bool{}
		ast.Inspect(f, func(n ast.Node) bool {
			if _, isIface := n.(*ast.InterfaceType); isIface {
				t.Errorf("%s declares a local interface restatement instead of binding dataplane.%s directly", file, wantIface)
			}
			vs, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			sel, ok := vs.Type.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok || pkgIdent.Name != "dataplane" || sel.Sel.Name != wantIface {
				return true
			}
			for _, val := range vs.Values {
				ast.Inspect(val, func(vn ast.Node) bool {
					if id, ok := vn.(*ast.Ident); ok && (id.Name == "LegacyDataPlaneAdapter" || id.Name == "Manager") {
						boundTypes[id.Name] = true
					}
					return true
				})
			}
			return true
		})
		for _, wantConcrete := range []string{"LegacyDataPlaneAdapter", "Manager"} {
			if !boundTypes[wantConcrete] {
				t.Errorf("%s does not bind *%s directly against dataplane.%s", file, wantConcrete, wantIface)
			}
		}
	}

	parentBelts := []string{
		filepath.Join("..", "scoped_batch_delete_published_9364.go"),
		filepath.Join("..", "scoped_singular_delete_published_14965.go"),
		filepath.Join("..", "peer_synced_session_delete_published_9714.go"),
	}
	for _, file := range parentBelts {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if _, isIface := n.(*ast.InterfaceType); isIface {
				t.Errorf("%s declares a duplicate restatement interface", file)
			}
			return true
		})
	}

	// Verify session_store.go runtime-asserts the exact exported capability interfaces.
	storeFile := filepath.Join("..", "session_store.go")
	sf, err := parser.ParseFile(fset, storeFile, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", storeFile, err)
	}
	asserted := map[string]int{}
	ast.Inspect(sf, func(n ast.Node) bool {
		ta, ok := n.(*ast.TypeAssertExpr)
		if !ok {
			return true
		}
		if id, ok := ta.Type.(*ast.Ident); ok {
			asserted[id.Name]++
		}
		return true
	})
	for _, want := range []string{"SessionDomainBatchDeleter", "SessionScopedDeleter", "PeerSyncedSessionDeleter"} {
		if asserted[want] == 0 {
			t.Errorf("%s does not runtime-assert canonical exported interface %s", storeFile, want)
		}
	}
}
