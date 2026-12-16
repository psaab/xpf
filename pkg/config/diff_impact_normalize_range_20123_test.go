package config

import (
	"reflect"
	"slices"
	"testing"
)

// TestPlanConfigImpactBraceElidedMatchesBraced20123 verifies that compact
// (brace-elided) interface and routing-instance spellings produce the exact
// same ImpactPlan as their equivalent braced spellings and never mutate caller
// trees (#20123).
func TestPlanConfigImpactBraceElidedMatchesBraced20123(t *testing.T) {
	t.Run("elided interface mtu change classifies port-restart", func(t *testing.T) {
		oldElided := mustParseTree(t, `interfaces ge-0/0/0 mtu 1500;`)
		newElided := mustParseTree(t, `interfaces ge-0/0/0 mtu 9000;`)
		oldBraced := mustParseTree(t, `interfaces { ge-0/0/0 { mtu 1500; } }`)
		newBraced := mustParseTree(t, `interfaces { ge-0/0/0 { mtu 9000; } }`)

		oldBefore := oldElided.Format()
		newBefore := newElided.Format()

		elidedPlan := PlanConfigImpact(oldElided, newElided)
		bracedPlan := PlanConfigImpact(oldBraced, newBraced)

		if oldElided.Format() != oldBefore || newElided.Format() != newBefore {
			t.Fatalf("PlanConfigImpact mutated caller elided tree")
		}
		if elidedPlan.MaxImpact != ImpactPortRestart {
			t.Fatalf("elided MaxImpact = %q, want %q (changes=%+v)", elidedPlan.MaxImpact, ImpactPortRestart, elidedPlan.Changes)
		}
		if !reflect.DeepEqual(elidedPlan, bracedPlan) {
			t.Fatalf("elided plan != braced plan:\nelided: %+v\nbraced: %+v", elidedPlan, bracedPlan)
		}
	})

	t.Run("elided routing-instance interface rebind classifies port-restart", func(t *testing.T) {
		oldElided := mustParseTree(t, `routing-instances vrf1 { instance-type virtual-router; interface ge-0/0/1.0; }`)
		newElided := mustParseTree(t, `routing-instances vrf1 { instance-type virtual-router; interface ge-0/0/2.0; }`)
		oldBraced := mustParseTree(t, `routing-instances { vrf1 { instance-type virtual-router; interface ge-0/0/1.0; } }`)
		newBraced := mustParseTree(t, `routing-instances { vrf1 { instance-type virtual-router; interface ge-0/0/2.0; } }`)

		elidedPlan := PlanConfigImpact(oldElided, newElided)
		bracedPlan := PlanConfigImpact(oldBraced, newBraced)

		if elidedPlan.MaxImpact != ImpactPortRestart {
			t.Fatalf("elided RI MaxImpact = %q, want %q (changes=%+v)", elidedPlan.MaxImpact, ImpactPortRestart, elidedPlan.Changes)
		}
		if !reflect.DeepEqual(elidedPlan, bracedPlan) {
			t.Fatalf("elided RI plan != braced RI plan:\nelided: %+v\nbraced: %+v", elidedPlan, bracedPlan)
		}
	})

	t.Run("equivalent braced vs elided tree yields no changes", func(t *testing.T) {
		braced := mustParseTree(t, `interfaces { ge-0/0/0 { mtu 1500; } }`)
		elided := mustParseTree(t, `interfaces ge-0/0/0 mtu 1500;`)
		plan := PlanConfigImpact(braced, elided)
		if plan.MaxImpact != ImpactNone || len(plan.Changes) != 0 {
			t.Fatalf("equivalent braced vs elided reported changes: %+v", plan)
		}
	})

	t.Run("declined packed interface tail preserves braced children", func(t *testing.T) {
		oldTree := mustParseTree(t, `interfaces { ge-0/0/0 bogus-unmodeled-token { mtu 1500; } }`)
		newTree := mustParseTree(t, `interfaces { ge-0/0/0 bogus-unmodeled-token { mtu 9000; } }`)
		plan := PlanConfigImpact(oldTree, newTree)
		if plan.MaxImpact != ImpactPortRestart {
			t.Fatalf("declined packed tail MaxImpact = %q, want %q (changes=%+v)", plan.MaxImpact, ImpactPortRestart, plan.Changes)
		}
		if !slices.Contains(plan.Ports, "ge-0/0/0") {
			t.Fatalf("declined packed tail Ports = %v, want ge-0/0/0", plan.Ports)
		}
	})
}

// TestPlanConfigImpactInterfaceRangeExpansion20123 verifies that adding a
// member to an existing interface-range or changing a port-restarting shared
// attribute on an interface-range reports port-restart naming the affected
// concrete member ports (#20123).
func TestPlanConfigImpactInterfaceRangeExpansion20123(t *testing.T) {
	t.Run("adding a member to an existing interface-range classifies port-restart for the new member", func(t *testing.T) {
		oldTree := mustParseTree(t, `
interfaces {
    interface-range wan-ports {
        member ge-0/0/0;
        mtu 1500;
    }
}
`)
		newTree := mustParseTree(t, `
interfaces {
    interface-range wan-ports {
        member ge-0/0/0;
        member ge-0/0/1;
        mtu 1500;
    }
}
`)
		plan := PlanConfigImpact(oldTree, newTree)
		if plan.MaxImpact != ImpactPortRestart {
			t.Fatalf("MaxImpact = %q, want %q (changes=%+v)", plan.MaxImpact, ImpactPortRestart, plan.Changes)
		}
		if !slices.Contains(plan.Ports, "ge-0/0/1") {
			t.Fatalf("Ports = %v, want ge-0/0/1", plan.Ports)
		}
		if slices.Contains(plan.Ports, "interface-range") {
			t.Fatalf("Ports unexpectedly contains phantom interface-range: %v", plan.Ports)
		}
	})

	t.Run("changing mtu on an interface-range classifies port-restart for all member ports", func(t *testing.T) {
		oldTree := mustParseTree(t, `
interfaces {
    interface-range lan-ports {
        member ge-0/0/2;
        member ge-0/0/3;
        mtu 1500;
    }
}
`)
		newTree := mustParseTree(t, `
interfaces {
    interface-range lan-ports {
        member ge-0/0/2;
        member ge-0/0/3;
        mtu 9000;
    }
}
`)
		plan := PlanConfigImpact(oldTree, newTree)
		if plan.MaxImpact != ImpactPortRestart {
			t.Fatalf("MaxImpact = %q, want %q (changes=%+v)", plan.MaxImpact, ImpactPortRestart, plan.Changes)
		}
		wantPorts := []string{"ge-0/0/2", "ge-0/0/3"}
		if !reflect.DeepEqual(plan.Ports, wantPorts) {
			t.Fatalf("Ports = %v, want %v", plan.Ports, wantPorts)
		}
	})
}
