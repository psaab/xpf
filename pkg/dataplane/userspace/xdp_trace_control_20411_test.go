package userspace

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

// TestXDPTraceControlWiredIntoProductionCtrlBuilders20411 pins #20411:
//   - XPF_DEBUG_XDP_TRACE is off by default (and for "0"/"false") so the XDP
//     hot path never pays trace/branch-counter overhead unintentionally.
//   - Setting XPF_DEBUG_XDP_TRACE=1 (or true/yes) sets userspaceCtrlFlagTrace
//     through production ctrl flag builders.
//   - Every userspaceCtrlFlag* constant defined in maps_sync.go has at least
//     one non-test production writer (|=), preventing dead control flags.
func TestXDPTraceControlWiredIntoProductionCtrlBuilders20411(t *testing.T) {
	m := &Manager{
		bpfShim: dataplane.New(),
		lastSnapshot: &ConfigSnapshot{
			Zones: []ZoneSnapshot{{Name: "trust", ID: 1}},
		},
	}

	for _, tc := range []struct {
		name string
		val  string
		want bool
	}{
		{"unset defaults off", "", false},
		{"zero stays off", "0", false},
		{"false stays off", "false", false},
		{"garbage stays off", "enabled", false},
		{"1 enables trace", "1", true},
		{"true enables trace", "true", true},
		{"YES enables trace", "YES", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(xdpTraceEnvVar, tc.val)
			flags, _, _ := m.helperCtrlFlagsLocked()
			got := flags&userspaceCtrlFlagTrace != 0
			if got != tc.want {
				t.Fatalf("XPF_DEBUG_XDP_TRACE=%q: helperCtrlFlagsLocked trace bit = %v (flags=%#x), want %v",
					tc.val, got, flags, tc.want)
			}
		})
	}

	// Census: every userspaceCtrlFlag* constant declared in maps_sync.go must
	// have at least one non-test bitwise-OR writer in pkg/dataplane/userspace,
	// and userspaceCtrlFlagTrace must be wired in both maps_sync.go and
	// helper_status_apply.go.
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatalf("glob *.go: %v", err)
	}
	declared := map[string]bool{}
	writers := map[string]map[string]int{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.ValueSpec:
				if name == "maps_sync.go" {
					for _, id := range node.Names {
						if strings.HasPrefix(id.Name, "userspaceCtrlFlag") {
							declared[id.Name] = true
						}
					}
				}
			case *ast.AssignStmt:
				if node.Tok == token.OR_ASSIGN {
					for _, rhs := range node.Rhs {
						ast.Inspect(rhs, func(rn ast.Node) bool {
							if id, ok := rn.(*ast.Ident); ok && strings.HasPrefix(id.Name, "userspaceCtrlFlag") {
								if writers[id.Name] == nil {
									writers[id.Name] = map[string]int{}
								}
								writers[id.Name][name]++
							}
							return true
						})
					}
				}
			}
			return true
		})
	}
	if len(declared) == 0 {
		t.Fatal("failed to discover userspaceCtrlFlag* constants in maps_sync.go")
	}
	for flagName := range declared {
		if len(writers[flagName]) == 0 {
			t.Errorf("%s has ZERO non-test production |= writers in pkg/dataplane/userspace", flagName)
		}
	}
	if writers["userspaceCtrlFlagTrace"]["maps_sync.go"] < 2 {
		t.Errorf("userspaceCtrlFlagTrace written %d time(s) in maps_sync.go, want >= 2 (bootstrap + fail-closed)",
			writers["userspaceCtrlFlagTrace"]["maps_sync.go"])
	}
	if writers["userspaceCtrlFlagTrace"]["helper_status_apply.go"] < 1 {
		t.Errorf("userspaceCtrlFlagTrace written %d time(s) in helper_status_apply.go, want >= 1 (helperCtrlFlagsLocked)",
			writers["userspaceCtrlFlagTrace"]["helper_status_apply.go"])
	}
}
