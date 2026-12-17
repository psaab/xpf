package showaudit

import "testing"

// TestReachesPredicateSelectorResolutionAndOrderIndependence20874_20877 covers
// both #20874 (selector calls must not earn annotation credit from unrelated
// same-named local functions or methods on distinct receiver types) and #20877
// (reachability within hop depth must not depend on sibling callee order in a
// diamond call graph, while keeping the hop bound and cycle termination intact).
func TestReachesPredicateSelectorResolutionAndOrderIndependence20874_20877(t *testing.T) {
	preds := []string{"ZoneQuarantineExcludedReason"}

	t.Run("imported_selector_does_not_credit_local_same_name_20874", func(t *testing.T) {
		syn := parseSyntheticPkg19566(t, "pkg/syn", "collision.go", `package syn
func Format(x any) {
	_ = config.ZoneQuarantineExcludedReason(x)
}
func RenderViaOther(other any, x any) {
	other.Format(x)
}
func RenderViaLocal(x any) {
	Format(x)
}
`)
		if reachesPredicate(syn, "RenderViaOther", preds, 3, map[string]bool{}) {
			t.Fatal("RenderViaOther earned false annotation credit from unrelated local Format (#20874)")
		}
		if !reachesPredicate(syn, "RenderViaLocal", preds, 3, map[string]bool{}) {
			t.Fatal("RenderViaLocal failed to earn credit from genuine direct local Format call")
		}
	})

	t.Run("distinct_receiver_types_with_same_method_name_20874", func(t *testing.T) {
		syn := parseSyntheticPkg19566(t, "pkg/syn", "methods.go", `package syn
type A struct{}
type B struct{}

func (b *B) Format(x any) {
	_ = config.ZoneQuarantineExcludedReason(x)
}
func (a *A) Format(x any) {}

func (a *A) RenderOwn(x any) {
	a.Format(x)
}
func (a *A) RenderOther(b *B, x any) {
	b.Format(x)
}
func (b *B) RenderOwn(x any) {
	b.Format(x)
}
`)
		// Find keys for each method.
		keyOf := func(recvType, name string) string {
			for k, rec := range syn.funcs {
				_, rt := funcReceiverInfo(rec.fd)
				if rt == recvType && rec.fd.Name.Name == name {
					return k
				}
			}
			t.Fatalf("missing method (%s).%s", recvType, name)
			return ""
		}

		if reachesPredicate(syn, keyOf("A", "RenderOwn"), preds, 3, map[string]bool{}) {
			t.Fatal("(*A).RenderOwn earned credit from (*B).Format (#20874)")
		}
		if reachesPredicate(syn, keyOf("A", "RenderOther"), preds, 3, map[string]bool{}) {
			t.Fatal("(*A).RenderOther should not resolve arbitrary non-receiver selector b.Format by name alone (#20874)")
		}
		if !reachesPredicate(syn, keyOf("B", "RenderOwn"), preds, 3, map[string]bool{}) {
			t.Fatal("(*B).RenderOwn failed to earn credit from its own (*B).Format")
		}
	})

	t.Run("diamond_order_independent_with_hop_limit_and_cycle_guard_20877", func(t *testing.T) {
		syn := parseSyntheticPkg19566(t, "pkg/syn", "diamond.go", `package syn
func Annotate(x any) {
	_ = config.ZoneQuarantineExcludedReason(x)
}
func Shared(x any) {
	Annotate(x)
}
func B(x any) {
	Shared(x)
}
func A(x any) {
	B(x)
}
func RenderLongFirst(x any) {
	A(x)
	Shared(x)
}
func RenderShortFirst(x any) {
	Shared(x)
	A(x)
}
func RenderFourEdgesOnly(x any) {
	A(x)
}
func CycA(x any) {
	CycB(x)
}
func CycB(x any) {
	CycA(x)
}
func RenderCycle(x any) {
	CycA(x)
}
`)
		if !reachesPredicate(syn, "RenderLongFirst", preds, 3, map[string]bool{}) {
			t.Fatal("RenderLongFirst missed 2-hop Shared->Annotate because 3-hop A->B->Shared marked Shared seen at depth 0 (#20877)")
		}
		if !reachesPredicate(syn, "RenderShortFirst", preds, 3, map[string]bool{}) {
			t.Fatal("RenderShortFirst failed to find 2-hop Shared->Annotate")
		}
		if reachesPredicate(syn, "RenderFourEdgesOnly", preds, 3, map[string]bool{}) {
			t.Fatal("RenderFourEdgesOnly exceeded depth 3 (4 edges: R->A->B->Shared->Annotate) and must fail")
		}
		if reachesPredicate(syn, "RenderCycle", preds, 3, map[string]bool{}) {
			t.Fatal("RenderCycle must terminate and return false")
		}
	})
}
