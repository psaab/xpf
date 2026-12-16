package cmdtree

import (
	"slices"
	"strings"
	"testing"
)

// TestShowRouteTableBuiltinMPLS0CompletesForRestrictedClass20375 verifies #20375:
// `mpls.0` is a built-in routing table alongside `inet.0` and `inet6.0` and
// must remain visible to configuration-regex-restricted login classes while
// denied routing-instance tables stay hidden.
func TestShowRouteTableBuiltinMPLS0CompletesForRestrictedClass20375(t *testing.T) {
	cfg := fullTestConfig19371()
	confRules := compileRules19371(t, "", false, "vrf-secret", true)

	cands := CompleteFromTreeWithDescAuth(
		OperationalTree,
		[]string{"show", "route", "table"},
		"",
		cfg,
		confRules, true,
		compileRules19371(t, "", false, "", false), false,
	)

	var names []string
	for _, c := range cands {
		names = append(names, c.Name)
	}
	for _, want := range []string{"inet.0", "inet6.0", "mpls.0", "vrf-pub.inet.0", "vrf-pub.inet6.0"} {
		if !slices.Contains(names, want) {
			t.Fatalf("restricted show route table missing %q; got %v", want, names)
		}
	}
	for _, forbid := range []string{"vrf-secret.inet.0", "vrf-secret.inet6.0"} {
		if slices.Contains(names, forbid) {
			t.Fatalf("restricted show route table leaked denied RI table %q; got %v", forbid, names)
		}
	}
}

// TestDynamicFnCandidateValueParity20375 walks every classified DynamicFn node
// in OperationalTree and asserts that every candidate emitted against
// fullTestConfig19371() is recognized by dynamicCandidateConfigPaths (ok==true),
// catching value-level drift like adding a new built-in route table without
// updating the per-candidate authorizer (#20375).
func TestDynamicFnCandidateValueParity20375(t *testing.T) {
	cfg := fullTestConfig19371()
	var walk func(prefix []string, children map[string]*Node)
	walk = func(prefix []string, children map[string]*Node) {
		for word, node := range children {
			if node == nil {
				continue
			}
			path := append(append([]string(nil), prefix...), word)
			if node.HasDynamic() {
				kind := dynamicNodeRegistry[node]
				if kind == dynKindUnknown {
					t.Errorf("Dynamic node at %q is unclassified", strings.Join(path, " "))
				} else if kind != dynKindStatic {
					canonWords := path
					if kind == dynKindPolicy {
						canonWords = []string{"show", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"}
					}
					for _, cand := range node.DynamicValues(cfg, canonWords) {
						owning, _, isBuiltin, ok := dynamicCandidateConfigPaths(cfg, kind, canonWords, cand)
						if !ok {
							t.Errorf("DynamicFn at %q emitted candidate %q not recognized by dynamicCandidateConfigPaths (kind=%d)",
								strings.Join(path, " "), cand, kind)
						}
						if ok && !isBuiltin && len(owning) == 0 {
							t.Errorf("DynamicFn at %q emitted non-builtin candidate %q with empty owningPaths (kind=%d)",
								strings.Join(path, " "), cand, kind)
						}
					}
				}
			}
			walk(path, node.Children)
		}
	}
	walk(nil, OperationalTree)
}
