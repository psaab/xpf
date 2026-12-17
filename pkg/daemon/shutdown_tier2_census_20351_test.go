package daemon

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestShutdownTier2StepCensusAndReserveParity20351 AST-scans runShutdownSequence
// between the Tier-2 and Tier-3 headers in daemon_run_shutdown.go and pins:
//  1. Every Tier-2 budget.runStep / runStepWithDuration / observe step name
//     appears 1:1 in shutdownTier2StepCaps (no unbudgeted or omitted Tier-2
//     step can slip past the budget check).
//  2. No unbudgeted finishNICJournalOnShutdown(context.Background(), ...) call
//     appears in Tier 2.
//  3. The sum of all shutdownTier2StepCaps equals shutdownTier2Max and fits
//     within shutdownHACriticalReserve (13.0s).
//  4. Under worst-case sequential cap saturation of every preceding Tier-2
//     step, frr-stop, dataplane-stop (>= 4.2s), nic-journal-finish, and
//     reset-helper-state-sweep each still receive their full declared cap.
func TestShutdownTier2StepCensusAndReserveParity20351(t *testing.T) {
	srcBytes, err := os.ReadFile("daemon_run_shutdown.go")
	if err != nil {
		t.Fatalf("read daemon_run_shutdown.go: %v", err)
	}
	src := string(srcBytes)
	tier2Start := strings.Index(src, "// ── TIER 2:")
	tier3Start := strings.Index(src, "// ── TIER 3:")
	if tier2Start < 0 || tier3Start < 0 || tier3Start <= tier2Start {
		t.Fatalf("cannot locate Tier 2 / Tier 3 markers (tier2=%d tier3=%d)", tier2Start, tier3Start)
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "daemon_run_shutdown.go", srcBytes, parser.ParseComments)
	if err != nil {
		t.Fatalf("parse daemon_run_shutdown.go: %v", err)
	}
	tf := fset.File(file.Pos())
	tier2Pos := tf.Pos(tier2Start)
	tier3Pos := tf.Pos(tier3Start)

	foundSteps := make(map[string]bool)
	var budgetedSpans [][2]token.Pos
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if n.Pos() < tier2Pos || n.Pos() >= tier3Pos {
			// Still descend into enclosing declarations/blocks that span Tier 2.
			return n.End() >= tier2Pos && n.Pos() < tier3Pos
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name == "finishNICJournalOnShutdown" && len(call.Args) >= 1 {
			if argCall, ok := call.Args[0].(*ast.CallExpr); ok {
				if argSel, ok := argCall.Fun.(*ast.SelectorExpr); ok && argSel.Sel.Name == "Background" {
					t.Errorf("Tier 2 calls finishNICJournalOnShutdown with unbounded context.Background() at %s",
						fset.Position(call.Pos()))
				}
			}
		}
		recv, ok := sel.X.(*ast.Ident)
		if !ok || recv.Name != "budget" {
			return true
		}
		switch sel.Sel.Name {
		case "runStep", "runStepWithDuration", "observe":
			if len(call.Args) == 0 {
				t.Errorf("budget.%s missing step name at %s", sel.Sel.Name, fset.Position(call.Pos()))
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				t.Errorf("budget.%s step name must be string literal at %s", sel.Sel.Name, fset.Position(call.Pos()))
				return true
			}
			name, err := strconv.Unquote(lit.Value)
			if err != nil {
				t.Errorf("unquote step name %s: %v", lit.Value, err)
				return true
			}
			foundSteps[name] = true
			if sel.Sel.Name == "runStep" || sel.Sel.Name == "runStepWithDuration" {
				budgetedSpans = append(budgetedSpans, [2]token.Pos{call.Pos(), call.End()})
			}
		}
		return true
	})

	// #20723: verify no direct reset-handoff persistence call executes in Tier 2
	// outside a budgeted budget.runStep / budget.runStepWithDuration span.
	inBudgetedSpan := func(pos token.Pos) bool {
		for _, span := range budgetedSpans {
			if pos >= span[0] && pos <= span[1] {
				return true
			}
		}
		return false
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			return false
		}
		if n.Pos() < tier2Pos || n.Pos() >= tier3Pos {
			return n.End() >= tier2Pos && n.Pos() < tier3Pos
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		var persistName string
		switch fn := call.Fun.(type) {
		case *ast.SelectorExpr:
			switch fn.Sel.Name {
			case "MarkResetHandoffDirty", "WriteResetHandoff", "FlipResetHandoffClean", "ClearResetHandoff":
				persistName = fn.Sel.Name
			}
		case *ast.Ident:
			if fn.Name == "markResetHandoffDirtyFn" {
				persistName = fn.Name
			}
		}
		if persistName != "" && !inBudgetedSpan(call.Pos()) {
			t.Errorf("Tier 2 calls durable persistence %s outside any budget.runStep/runStepWithDuration at %s (#20723)",
				persistName, fset.Position(call.Pos()))
		}
		return true
	})

	declared := make(map[string]time.Duration, len(shutdownTier2StepCaps))
	var tableSum time.Duration
	for _, spec := range shutdownTier2StepCaps {
		if spec.cap <= 0 {
			t.Errorf("shutdownTier2StepCaps[%q] has non-positive cap %v", spec.name, spec.cap)
		}
		if _, dup := declared[spec.name]; dup {
			t.Errorf("duplicate step %q in shutdownTier2StepCaps", spec.name)
		}
		declared[spec.name] = spec.cap
		tableSum += spec.cap
	}

	for name := range foundSteps {
		if _, ok := declared[name]; !ok {
			t.Errorf("Tier-2 step %q executed in runShutdownSequence is omitted from shutdownTier2StepCaps (#20351)", name)
		}
	}
	for name := range declared {
		if !foundSteps[name] {
			t.Errorf("shutdownTier2StepCaps entry %q is not executed in Tier 2 of runShutdownSequence", name)
		}
	}

	if tableSum != shutdownTier2Max {
		t.Fatalf("sum(shutdownTier2StepCaps) = %v, want shutdownTier2Max (%v)", tableSum, shutdownTier2Max)
	}
	if tableSum > shutdownHACriticalReserve {
		t.Fatalf("sum(shutdownTier2StepCaps) = %v exceeds shutdownHACriticalReserve (%v)",
			tableSum, shutdownHACriticalReserve)
	}

	// Simulate worst-case sequential cap saturation starting with exact Tier-2
	// reserve remaining (13.0s) and verify every step receives its full cap.
	remaining := shutdownHACriticalReserve
	for _, spec := range shutdownTier2StepCaps {
		got := clampBudget(remaining, spec.cap)
		if got != spec.cap {
			t.Fatalf("under all-caps Tier-2 saturation, step %q got %v < declared cap %v (remaining=%v)",
				spec.name, got, spec.cap, remaining)
		}
		remaining -= got
	}
}
