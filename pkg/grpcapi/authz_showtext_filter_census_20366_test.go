package grpcapi

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"testing"

	"github.com/psaab/xpf/pkg/argforms"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func exprReadsFilter20366(n ast.Node) bool {
	found := false
	ast.Inspect(n, func(cur ast.Node) bool {
		if found {
			return false
		}
		sel, ok := cur.(*ast.SelectorExpr)
		if ok && (sel.Sel.Name == "Filter" || sel.Sel.Name == "GetFilter") {
			found = true
			return false
		}
		return true
	})
	return found
}

func bodyCallsHelperReadingFilter20366(n ast.Node, filterHelpers map[string]bool) bool {
	found := false
	ast.Inspect(n, func(cur ast.Node) bool {
		if found {
			return false
		}
		call, ok := cur.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || !filterHelpers[sel.Sel.Name] {
			return true
		}
		for _, arg := range call.Args {
			if ident, ok := arg.(*ast.Ident); ok && ident.Name == "req" {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func extractExactTopicLiterals20366(cond ast.Expr) []string {
	var topics []string
	ast.Inspect(cond, func(n ast.Node) bool {
		bin, ok := n.(*ast.BinaryExpr)
		if !ok || bin.Op != token.EQL {
			return true
		}
		sel, ok := bin.X.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Topic" {
			return true
		}
		lit, ok := bin.Y.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if s, err := strconv.Unquote(lit.Value); err == nil {
			topics = append(topics, s)
		}
		return true
	})
	return topics
}

// discoverShowTextFilterTopics20366 statically inspects (*Server).ShowText in
// server_show.go and its helper methods across server_show*.go to enumerate
// every exact ShowText topic whose handler consumes req.Filter (#20366).
func discoverShowTextFilterTopics20366(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("server_show*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("glob server_show*.go: %v (matches=%d)", err, len(files))
	}
	fset := token.NewFileSet()
	filterHelpers := map[string]bool{}
	var showTextFunc *ast.FuncDecl

	for _, file := range files {
		if filepath.Ext(file) != ".go" || len(file) > 8 && file[len(file)-8:] == "_test.go" {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Recv == nil {
				continue
			}
			if fn.Name.Name == "showText" {
				showTextFunc = fn
				continue
			}
			if exprReadsFilter20366(fn.Body) {
				filterHelpers[fn.Name.Name] = true
			}
		}
	}
	if showTextFunc == nil {
		t.Fatal("could not locate (*Server).ShowText in server_show*.go")
	}

	seen := map[string]bool{}
	ast.Inspect(showTextFunc.Body, func(n ast.Node) bool {
		switch stmt := n.(type) {
		case *ast.IfStmt:
			topics := extractExactTopicLiterals20366(stmt.Cond)
			if len(topics) == 0 {
				return true
			}
			if exprReadsFilter20366(stmt.Body) || bodyCallsHelperReadingFilter20366(stmt.Body, filterHelpers) {
				for _, topic := range topics {
					seen[topic] = true
				}
			}
		case *ast.SwitchStmt:
			sel, ok := stmt.Tag.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Topic" {
				return true
			}
			for _, item := range stmt.Body.List {
				cc, ok := item.(*ast.CaseClause)
				if !ok || len(cc.List) == 0 {
					continue
				}
				usesFilter := false
				for _, bstmt := range cc.Body {
					if exprReadsFilter20366(bstmt) || bodyCallsHelperReadingFilter20366(bstmt, filterHelpers) {
						usesFilter = true
						break
					}
				}
				if !usesFilter {
					continue
				}
				for _, expr := range cc.List {
					if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil {
							seen[s] = true
						}
					}
				}
			}
		}
		return true
	})

	out := make([]string, 0, len(seen))
	for topic := range seen {
		out = append(out, topic)
	}
	sort.Strings(out)
	return out
}

// TestShowTextFilterConsumersCoveredByArgforms_20366 pins bidirectional parity
// between ShowText handlers that consume req.Filter in server_show*.go and the
// Filter argument decoders registered in pkg/argforms (#20366).
func TestShowTextFilterConsumersCoveredByArgforms_20366(t *testing.T) {
	discovered := discoverShowTextFilterTopics20366(t)
	if len(discovered) < 15 {
		t.Fatalf("AST census discovered only %d Filter-consuming ShowText topics (%v); expected >= 15", len(discovered), discovered)
	}
	registered := argforms.ShowTextFilterTopics()

	discSet := map[string]bool{}
	for _, topic := range discovered {
		discSet[topic] = true
	}
	regSet := map[string]bool{}
	for _, topic := range registered {
		regSet[topic] = true
	}

	for _, topic := range discovered {
		if !regSet[topic] {
			t.Errorf("ShowText topic %q consumes req.Filter in server_show*.go but has no Filter decoder in argforms.ShowTextFilterTopics() (#20366)", topic)
		}
	}
	for _, topic := range registered {
		if !discSet[topic] {
			t.Errorf("argforms.ShowTextFilterTopics() declares %q, which no longer consumes req.Filter in (*Server).ShowText (#20366)", topic)
		}
	}
}

// TestShowTextLossProbeAndInterfacesStatisticsCommandGate_20366 exercises the
// full gRPC command gate for loss-baseline, loss-since, malformed loss filters,
// and filtered interfaces-statistics (#20366).
func TestShowTextLossProbeAndInterfacesStatisticsCommandGate_20366(t *testing.T) {
	// Argument-scoped deny matching loss-probe operations fires over gRPC.
	denyLoss := cfg16067(t, `data-plane statistics loss-`, "")
	for _, tc := range []struct {
		name     string
		filter   string
		wantDeny bool
	}{
		{"bare_statistics_allowed", "", false},
		{"loss_baseline_denied", "loss-baseline", true},
		{"loss_since_denied", "loss-since tok123", true},
		{"malformed_filter_denied", "loss-since", true},
		{"bogus_filter_denied", "bogus", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := gateDecide7172(t, denyLoss, "ShowText", &pb.ShowTextRequest{
				Topic:  "chassis-cluster-data-plane-statistics",
				Filter: tc.filter,
			})
			if tc.wantDeny && err == nil {
				t.Fatalf("ShowText(chassis-cluster-data-plane-statistics, %q) ALLOWED, want denied", tc.filter)
			}
			if !tc.wantDeny && err != nil {
				t.Fatalf("ShowText(chassis-cluster-data-plane-statistics, %q) DENIED: %v", tc.filter, err)
			}
		})
	}

	// Targeted deny on interfaces-statistics for ge-0/0/0 fires on ge-0/0/0
	// and malformed filters, while permitting ge-0/0/1 and bare statistics.
	denyIface := cfg16067(t, `show interfaces statistics ge-0/0/0$`, "")
	for _, tc := range []struct {
		name     string
		filter   string
		wantDeny bool
	}{
		{"bare_allowed", "", false},
		{"denied_iface", "ge-0/0/0", true},
		{"allowed_other_iface", "ge-0/0/1", false},
		{"malformed_multiword", "ge-0/0/0 extra", true},
	} {
		t.Run("interfaces_statistics_"+tc.name, func(t *testing.T) {
			err := gateDecide7172(t, denyIface, "ShowText", &pb.ShowTextRequest{
				Topic:  "interfaces-statistics",
				Filter: tc.filter,
			})
			if tc.wantDeny && err == nil {
				t.Fatalf("ShowText(interfaces-statistics, %q) ALLOWED, want denied", tc.filter)
			}
			if !tc.wantDeny && err != nil {
				t.Fatalf("ShowText(interfaces-statistics, %q) DENIED: %v", tc.filter, err)
			}
		})
	}
}
