package config

import (
	"testing"
)

// Regression tests for #19731:
// A valid routing-instance named `weight` referenced in bare or qualified form
// by a static route's `next-table` statement must pass strict commit across all
// AST shapes, while genuine missing, non-numeric, and out-of-range WCMP weights
// on next-hop / qualified-next-hop statements remain rejected.
func TestNextTableTargetNamedWeightAccepted19731(t *testing.T) {
	acceptCases := map[string]*ConfigTree{
		"flat bare next-table weight": flatTreeFromSets(t,
			"set routing-instances weight instance-type virtual-router",
			"set routing-options static route 10.0.0.0/8 next-table weight",
		),
		"flat qualified next-table weight.inet.0": flatTreeFromSets(t,
			"set routing-instances weight instance-type virtual-router",
			"set routing-options static route 10.0.0.0/8 next-table weight.inet.0",
		),
		"hier inline bare next-table weight": hierTree(t, `
routing-instances {
    weight {
        instance-type virtual-router;
    }
}
routing-options {
    static {
        route 10.0.0.0/8 next-table weight;
    }
}
`),
		"hier block bare next-table weight": hierTree(t, `
routing-instances {
    weight {
        instance-type virtual-router;
    }
}
routing-options {
    static {
        route 10.0.0.0/8 {
            next-table weight;
        }
    }
}
`),
		"flat ipv6 bare next-table weight": flatTreeFromSets(t,
			"set routing-instances weight instance-type virtual-router",
			"set routing-options rib inet6.0 static route 2001:db8::/32 next-table weight",
		),
	}

	for name, tree := range acceptCases {
		t.Run(name, func(t *testing.T) {
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("%s: expected strict commit to accept, got %v", name, err)
			}
			routes := cfg.RoutingOptions.StaticRoutes
			if len(routes) == 0 {
				routes = cfg.RoutingOptions.Inet6StaticRoutes
			}
			if len(routes) != 1 {
				t.Fatalf("%s: got %d static routes, want 1", name, len(routes))
			}
			if routes[0].NextTable != "weight" && routes[0].NextTable != "weight.inet.0" && routes[0].NextTable != "weight.inet6.0" {
				t.Fatalf("%s: NextTable = %q, want weight*", name, routes[0].NextTable)
			}
		})
	}
}

func TestFusedNextHopTrailingNextTableWeight19731(t *testing.T) {
	// Verify validateStaticNextHopModifierKeys stops at fused route-level
	// `next-table weight` tails rather than treating `weight` as a modifier,
	// while still validating weights that precede the fused tail.
	mkTree := func(keys ...string) *ConfigTree {
		tr := flatTreeFromSets(t, "set routing-instances weight instance-type virtual-router")
		nh := &Node{Keys: keys}
		rt := &Node{Keys: []string{"route", "10.0.0.0/8"}, Children: []*Node{nh}}
		st := &Node{Keys: []string{"static"}, Children: []*Node{rt}}
		ro := &Node{Keys: []string{"routing-options"}, Children: []*Node{st}}
		tr.Children = append(tr.Children, ro)
		return tr
	}

	if err := validateStaticNextHopWeightsAST(mkTree("next-hop", "192.0.2.1", "next-table", "weight")); err != nil {
		t.Fatalf("fused trailing `next-table weight` must not trigger WCMP weight error, got %v", err)
	}
	if err := validateStaticNextHopWeightsAST(mkTree("next-hop", "192.0.2.1", "weight", "256", "next-table", "weight")); err == nil {
		t.Fatalf("out-of-range weight before fused `next-table weight` must still be rejected")
	}
}

func TestInvalidStaticNextHopWeightsStillRejected19731(t *testing.T) {
	rejectCases := map[string]*ConfigTree{
		"flat next-hop weight 0": flatTreeFromSets(t,
			"set routing-options static route 10.1.0.0/24 next-hop 192.0.2.1 weight 0",
		),
		"flat next-hop weight 256": flatTreeFromSets(t,
			"set routing-options static route 10.1.0.0/24 next-hop 192.0.2.1 weight 256",
		),
		"flat next-hop weight non-numeric": flatTreeFromSets(t,
			"set routing-options static route 10.1.0.0/24 next-hop 192.0.2.1 weight abc",
		),
		"flat next-hop weight missing value": flatTreeFromSets(t,
			"set routing-options static route 10.1.0.0/24 next-hop 192.0.2.1 weight",
		),
		"flat qualified-next-hop weight 256": flatTreeFromSets(t,
			"set routing-options static route 10.1.0.0/24 qualified-next-hop 192.0.2.1 preference 10 weight 256",
		),
		"hier braced packed next-hop weight 256": hierTree(t, `
routing-options {
    static {
        route 10.1.0.0/24 {
            next-hop 192.0.2.1 {
                interface ge-0/0/0.0 weight 256;
            }
        }
    }
}
`),
		"hier braced weight child 0": hierTree(t, `
routing-options {
    static {
        route 10.1.0.0/24 {
            qualified-next-hop 192.0.2.1 {
                preference 10;
                weight 0;
            }
        }
    }
}
`),
		"hier inline route next-hop weight missing": hierTree(t, `
routing-options {
    static {
        route 10.1.0.0/24 next-hop 192.0.2.1 weight;
    }
}
`),
	}
	for name, tree := range rejectCases {
		t.Run(name, func(t *testing.T) {
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("%s: expected strict commit reject, got nil", name)
			}
		})
	}
}
