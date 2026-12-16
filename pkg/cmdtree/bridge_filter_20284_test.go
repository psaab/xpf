package cmdtree

import (
	"slices"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestShowFirewallFilterBridgeCompletionAndAuthz20284 verifies #20284:
// `show firewall filter` dynamic values and per-candidate authorization must
// include `FiltersBridge` alongside `FiltersInet` and `FiltersInet6`, advertise
// `bridge` in the `family` help description, and enforce deny-configuration
// rules on `firewall family bridge filter <name>`.
func TestShowFirewallFilterBridgeCompletionAndAuthz20284(t *testing.T) {
	cfg := &config.Config{
		Firewall: config.FirewallConfig{
			FiltersBridge: map[string]*config.FirewallFilter{
				"l2-pub":    {Name: "l2-pub"},
				"l2-secret": {Name: "l2-secret"},
			},
		},
	}

	fltNode := lookupNodeByPath(OperationalTree, []string{"show", "firewall", "filter"})
	if fltNode == nil {
		t.Fatal("show firewall filter node missing from OperationalTree")
	}

	// Dynamic provider emits both bridge filters.
	allNames := fltNode.DynamicValues(cfg, []string{"show", "firewall", "filter"})
	for _, want := range []string{"l2-pub", "l2-secret"} {
		if !slices.Contains(allNames, want) {
			t.Fatalf("show firewall filter DynamicValues missing bridge filter %q; got %v", want, allNames)
		}
	}

	// Authorizer maps bridge filters to `firewall family bridge filter <name>`
	// and filters denied bridge filters out while retaining allowed ones.
	paths := firewallFilterConfigPaths(cfg, "l2-pub")
	if !slices.Contains(paths, "firewall family bridge filter l2-pub") {
		t.Fatalf("firewallFilterConfigPaths(l2-pub) = %v, want firewall family bridge filter l2-pub", paths)
	}
	confRules := compileRules19371(t, "", false, "^firewall family bridge filter l2-secret", true)
	noOp := compileRules19371(t, "", false, "", false)
	if !operationalDynamicCandidateAllowed(fltNode, []string{"show", "firewall", "filter"}, "l2-pub", cfg, confRules, true, noOp, false) {
		t.Fatalf("allowed bridge filter l2-pub unexpectedly denied")
	}
	if operationalDynamicCandidateAllowed(fltNode, []string{"show", "firewall", "filter"}, "l2-secret", cfg, confRules, true, noOp, false) {
		t.Fatalf("denied bridge filter l2-secret unexpectedly allowed")
	}

	// `family` option description advertises `bridge`.
	famNode := fltNode.Children["family"]
	if famNode == nil || !strings.Contains(famNode.Desc, "bridge") {
		t.Fatalf("show firewall filter family desc = %v, want bridge advertised", famNode)
	}
}
