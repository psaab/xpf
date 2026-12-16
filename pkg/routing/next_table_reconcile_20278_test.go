package routing

import (
	"fmt"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

type countingRuleOps20278 struct {
	*fakeRuleOps
	adds int
	dels int
}

func (c *countingRuleOps20278) RuleAdd(r *netlink.Rule) error {
	c.adds++
	return c.fakeRuleOps.RuleAdd(r)
}

func (c *countingRuleOps20278) RuleDel(r *netlink.Rule) error {
	c.dels++
	return c.fakeRuleOps.RuleDel(r)
}

// TestNextTableApplyUnchangedAvoidsFullBandReplacement20278 proves #20278:
// applying the exact same next-table leak set a second time performs zero
// RuleDel and zero RuleAdd netlink mutations (even for >100 routes × multiple
// ingress interfaces), while changing any route or ingress interface still
// reconciles the kernel ruleset cleanly.
func TestNextTableApplyUnchangedAvoidsFullBandReplacement20278(t *testing.T) {
	instances := []*config.RoutingInstanceConfig{{Name: "dmz-vr", TableID: 101}}
	iifs := []string{"ge-0-0-0", "ge-0-0-1"}
	routes := make([]*config.StaticRoute, 120)
	for i := range routes {
		routes[i] = &config.StaticRoute{
			Destination: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
			NextTable:   "dmz-vr",
		}
	}

	ops := &countingRuleOps20278{fakeRuleOps: newFakeRuleOps()}
	nt := &nextTableManager{ops: ops}

	// First apply installs 120 * 2 iifs * 2 rules (shadow+lookup) = 480 rules.
	if err := nt.Apply(routes, instances, iifs); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	if ops.adds != 480 {
		t.Fatalf("initial Apply adds = %d, want 480", ops.adds)
	}

	// Unchanged second apply must perform ZERO RuleAdd and ZERO RuleDel calls.
	ops.adds, ops.dels = 0, 0
	if err := nt.Apply(routes, instances, iifs); err != nil {
		t.Fatalf("unchanged Apply: %v", err)
	}
	if ops.adds != 0 || ops.dels != 0 {
		t.Fatalf("unchanged Apply performed full-band replacement: adds=%d dels=%d, want 0/0", ops.adds, ops.dels)
	}

	// Changing a route triggers reconciliation and installs the updated set.
	routes[0] = &config.StaticRoute{Destination: "10.99.0.0/24", NextTable: "dmz-vr"}
	if err := nt.Apply(routes, instances, iifs); err != nil {
		t.Fatalf("changed Apply: %v", err)
	}
	if ops.adds == 0 || ops.dels == 0 {
		t.Fatalf("changed Apply did not reconcile rules: adds=%d dels=%d", ops.adds, ops.dels)
	}
}

type dupListingRuleOps20278 struct {
	*countingRuleOps20278
	injectDupOnce bool
}

func (d *dupListingRuleOps20278) RuleList(family int) ([]netlink.Rule, error) {
	rules, err := d.countingRuleOps20278.RuleList(family)
	if err != nil || !d.injectDupOnce || len(rules) == 0 {
		return rules, err
	}
	d.injectDupOnce = false
	// Duplicate the first installed rule to simulate duplicate kernel FIB entries.
	dup := make([]netlink.Rule, 0, len(rules)+1)
	dup = append(dup, rules[0])
	dup = append(dup, rules...)
	return dup, nil
}

// TestNextTableApplyReconcilesDuplicateKernelRules20278 proves #20278 does not
// skip clear()+install when the kernel rule table contains duplicate next-table
// FIB rules matching the desired keys.
func TestNextTableApplyReconcilesDuplicateKernelRules20278(t *testing.T) {
	instances := []*config.RoutingInstanceConfig{{Name: "dmz-vr", TableID: 101}}
	iifs := []string{"ge-0-0-0"}
	routes := []*config.StaticRoute{
		{Destination: "10.1.0.0/24", NextTable: "dmz-vr"},
	}

	base := &countingRuleOps20278{fakeRuleOps: newFakeRuleOps()}
	ops := &dupListingRuleOps20278{countingRuleOps20278: base}
	nt := &nextTableManager{ops: ops}

	if err := nt.Apply(routes, instances, iifs); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}

	// Inject a duplicate kernel entry on the next RuleList; Apply must NOT
	// short-circuit and must invoke clear()+install.
	base.adds, base.dels = 0, 0
	ops.injectDupOnce = true
	if err := nt.Apply(routes, instances, iifs); err != nil {
		t.Fatalf("duplicate-rule Apply: %v", err)
	}
	if base.dels == 0 || base.adds == 0 {
		t.Fatalf("duplicate kernel rules must trigger reconciliation, got adds=%d dels=%d", base.adds, base.dels)
	}
}
