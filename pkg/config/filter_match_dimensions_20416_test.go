package config

import (
	"reflect"
	"testing"
)

// TestFirewallTermMatchDimensionsCensus20416 proves #20416 at the config-model
// layer: every field on FirewallFilterTerm MUST be explicitly classified as
// either a match field (and detected by both FirewallTermMatchDimensions and
// firewallTermFromUnconstrained when populated) or a non-match field (actions,
// metadata, modifiers). Adding a new match field to FirewallFilterTerm without
// wiring it into FirewallTermMatchDimensions fails this test immediately.
func TestFirewallTermMatchDimensionsCensus20416(t *testing.T) {
	nonMatchFields := map[string]string{
		"Name":                          "term identifier",
		"unknownChildren":               "term-level unknown child diagnostics",
		"nameless":                      "AST nameless-term flag",
		"Action":                        "then terminal action",
		"TerminalActions":               "then terminal action conflict history",
		"routingInstanceTargetFirst":    "then routing-instance first target",
		"routingInstanceTargetConflict": "then routing-instance conflict target",
		"UnknownActions":                "then unknown action diagnostics",
		"RejectMessageType":             "then reject message type",
		"NextTerm":                      "then next-term modifier",
		"RoutingInstance":               "then routing-instance FBF action",
		"Log":                           "then log modifier",
		"Syslog":                        "then syslog modifier",
		"Count":                         "then count modifier",
		"ForwardingClass":               "then forwarding-class modifier",
		"LossPriority":                  "then loss-priority modifier",
		"DSCPRewrite":                   "then dscp rewrite modifier",
		"Policer":                       "then policer modifier",
		"CrossFamilyMatchSpellings":     "cross-family spelling advisory metadata",
		"UncoveredFamilyExcept16001":    "derived uncovered-family-except marker",
	}

	termType := reflect.TypeOf(FirewallFilterTerm{})
	seen := make(map[string]bool, termType.NumField())
	for i := range termType.NumField() {
		f := termType.Field(i)
		seen[f.Name] = true
		if _, nonMatch := nonMatchFields[f.Name]; nonMatch {
			continue
		}

		// Populate ONLY this match field with a representative non-zero value
		// and verify FirewallTermMatchDimensions reports it.
		term := &FirewallFilterTerm{Name: "census"}
		fv := reflect.ValueOf(term).Elem().Field(i)
		if !populateMatchFieldForCensus(t, f.Name, fv) {
			t.Fatalf("unhandled match field type %s (%s) on FirewallFilterTerm — update census and FirewallTermMatchDimensions", f.Name, f.Type)
		}
		dims := FirewallTermMatchDimensions(term)
		if len(dims) == 0 {
			t.Fatalf("FirewallFilterTerm.%s is not reported by FirewallTermMatchDimensions — add it to FirewallTermMatchDimensions (#20416)", f.Name)
		}
		// Every match field except multi-range names (which requires >1 range
		// and pairs with FlexMatch) must also make firewallTermFromUnconstrained false.
		if f.Name != "FlexMatchRangeNames" && firewallTermFromUnconstrained(term) {
			t.Fatalf("FirewallFilterTerm.%s left firewallTermFromUnconstrained=true — update firewallTermFromUnconstrained (#20416)", f.Name)
		}
	}

	// Bidirectional check: no stale entries in nonMatchFields.
	for name := range nonMatchFields {
		if !seen[name] {
			t.Fatalf("stale entry %q in nonMatchFields (no longer on FirewallFilterTerm)", name)
		}
	}
}

func populateMatchFieldForCensus(t *testing.T, fieldName string, fv reflect.Value) bool {
	t.Helper()
	if fieldName == "FlexMatchRangeNames" {
		fv.Set(reflect.ValueOf([]string{"r1", "r2"}))
		return true
	}
	switch fv.Type() {
	case reflect.TypeOf([]string(nil)):
		fv.Set(reflect.ValueOf([]string{"sentinel"}))
		return true
	case reflect.TypeOf([]int(nil)):
		fv.Set(reflect.ValueOf([]int{1}))
		return true
	case reflect.TypeOf([]uint32(nil)):
		fv.Set(reflect.ValueOf([]uint32{65001}))
		return true
	case reflect.TypeOf([]PrefixListRef(nil)):
		fv.Set(reflect.ValueOf([]PrefixListRef{{Name: "pl1"}}))
		return true
	case reflect.TypeOf(false):
		fv.SetBool(true)
		return true
	case reflect.TypeOf((*FlexMatchConfig)(nil)):
		fv.Set(reflect.ValueOf(&FlexMatchConfig{
			MatchStart: "layer-3",
			ByteOffset: 0,
			BitLength:  8,
			Value:      1,
			Mask:       0xff,
			ValueSet:   true,
			MaskSet:    true,
		}))
		return true
	default:
		return false
	}
}
