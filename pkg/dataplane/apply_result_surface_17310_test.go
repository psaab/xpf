package dataplane

import (
	"reflect"
	"testing"
)

// TestApplyResultAndCompileResultSurface17310 pins the #17310 API boundary:
//   - ApplyResult no longer carries PoolIDs or FilterSpans (zero external
//     readers; operator NAT pool surfaces read helper live status by pool name
//     since #8606).
//   - CompileResult keeps its eight compile-internal scratch fields unexported
//     so external packages cannot couple to compiler-phase scratch state.
func TestApplyResultAndCompileResultSurface17310(t *testing.T) {
	applyType := reflect.TypeOf(ApplyResult{})

	// Non-vacuity: ensure we are inspecting the real ApplyResult struct.
	for _, keep := range []string{"ZoneIDs", "FilterIDs", "NATCounterIDs", "PolicyNames", "AppNames"} {
		f, ok := applyType.FieldByName(keep)
		if !ok || !f.IsExported() {
			t.Fatalf("ApplyResult missing expected exported field %q (non-vacuity guard)", keep)
		}
	}

	for _, dropped := range []string{"PoolIDs", "FilterSpans", "poolIDs", "filterSpans"} {
		if _, ok := applyType.FieldByName(dropped); ok {
			t.Errorf("ApplyResult must not have field %q (#17310)", dropped)
		}
	}

	compileType := reflect.TypeOf(CompileResult{})

	// Non-vacuity: ensure we are inspecting the real CompileResult struct.
	for _, keep := range []string{"ZoneIDs", "AppIDs", "PolicyNames", "AppNames", "FilterIDs", "NATCounterIDs"} {
		f, ok := compileType.FieldByName(keep)
		if !ok || !f.IsExported() {
			t.Fatalf("CompileResult missing expected exported field %q (non-vacuity guard)", keep)
		}
	}

	unexportedScratch := []struct {
		forbiddenExported string
		expectedPrivate   string
	}{
		{"ScreenIDs", "screenIDs"},
		{"AddrIDs", "addrIDs"},
		{"PoolIDs", "poolIDs"},
		{"NextPoolID", "nextPoolID"},
		{"PolicySets", "policySets"},
		{"FilterSpans", "filterSpans"},
		{"Lo0FilterV4", "lo0FilterV4"},
		{"Lo0FilterV6", "lo0FilterV6"},
	}
	for _, tc := range unexportedScratch {
		if f, ok := compileType.FieldByName(tc.forbiddenExported); ok && f.IsExported() {
			t.Errorf("CompileResult must not export scratch field %q (#17310)", tc.forbiddenExported)
		}
		f, ok := compileType.FieldByName(tc.expectedPrivate)
		if !ok {
			t.Errorf("CompileResult missing expected unexported scratch field %q (#17310)", tc.expectedPrivate)
			continue
		}
		if f.IsExported() {
			t.Errorf("CompileResult scratch field %q must remain unexported (#17310)", tc.expectedPrivate)
		}
	}
}
