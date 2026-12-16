package config

import (
	"slices"
	"strings"
	"testing"
)

// TestPlanConfigImpactScopedGroups20140 verifies that scoped compare impact
// under `groups`, `groups <name>`, and subpaths within a group evaluates the
// effective impact of the group delta rather than returning "No configuration
// changes (impact: none)" after group expansion removes the `groups` stanza
// (#20140).
func TestPlanConfigImpactScopedGroups20140(t *testing.T) {
	t.Run("editing applied group mtu scoped at groups G matches unscoped port-restart", func(t *testing.T) {
		oldTree := mustParseTree(t, `
groups {
    wan-defaults {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
}
apply-groups wan-defaults;
system {
    host-name old-box;
}
`)
		newTree := mustParseTree(t, `
groups {
    wan-defaults {
        interfaces {
            ge-0/0/0 {
                mtu 9000;
            }
        }
    }
}
apply-groups wan-defaults;
system {
    host-name new-box;
}
`)
		oldBefore := oldTree.Format()
		newBefore := newTree.Format()

		scoped := PlanConfigImpactAtPath(oldTree, newTree, []string{"groups", "wan-defaults"})
		if oldTree.Format() != oldBefore || newTree.Format() != newBefore {
			t.Fatalf("PlanConfigImpactAtPath mutated caller trees")
		}
		if scoped.MaxImpact != ImpactPortRestart {
			t.Fatalf("scoped MaxImpact = %q, want %q (changes=%+v)", scoped.MaxImpact, ImpactPortRestart, scoped.Changes)
		}
		if !slices.Contains(scoped.Ports, "ge-0/0/0") {
			t.Fatalf("scoped Ports = %v, want ge-0/0/0", scoped.Ports)
		}
		// Must not leak the unrelated `system host-name` edit outside `groups wan-defaults`.
		for _, ch := range scoped.Changes {
			if strings.HasPrefix(ch.Path, "system") {
				t.Fatalf("scoped group plan leaked unrelated system delta: %+v", ch)
			}
		}
		if rendered := RenderImpactPlan(scoped); strings.Contains(rendered, "No configuration changes") {
			t.Fatalf("RenderImpactPlan falsely reported no changes:\n%s", rendered)
		}
	})

	t.Run("editing subpath inside group isolates only that subpath", func(t *testing.T) {
		oldTree := mustParseTree(t, `
groups {
    edge {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
            ge-0/0/1 {
                mtu 1500;
            }
        }
    }
}
apply-groups edge;
`)
		newTree := mustParseTree(t, `
groups {
    edge {
        interfaces {
            ge-0/0/0 {
                mtu 9000;
            }
            ge-0/0/1 {
                mtu 9000;
            }
        }
    }
}
apply-groups edge;
`)
		scoped := PlanConfigImpactAtPath(oldTree, newTree, []string{"groups", "edge", "interfaces", "ge-0/0/0"})
		if scoped.MaxImpact != ImpactPortRestart {
			t.Fatalf("scoped MaxImpact = %q, want %q", scoped.MaxImpact, ImpactPortRestart)
		}
		if !slices.Equal(scoped.Ports, []string{"ge-0/0/0"}) {
			t.Fatalf("scoped Ports = %v, want [ge-0/0/0] only", scoped.Ports)
		}
	})

	t.Run("newly added group with apply-groups scoped at groups G reports port-restart", func(t *testing.T) {
		oldTree := mustParseTree(t, `
interfaces {
    ge-0/0/0 {
        mtu 1500;
    }
}
`)
		newTree := mustParseTree(t, `
groups {
    jumbo {
        interfaces {
            ge-0/0/0 {
                mtu 9000;
            }
        }
    }
}
apply-groups jumbo;
interfaces {
    ge-0/0/0 {
        description "wan";
    }
}
`)
		scoped := PlanConfigImpactAtPath(oldTree, newTree, []string{"groups", "jumbo"})
		if scoped.MaxImpact != ImpactPortRestart {
			t.Fatalf("scoped MaxImpact = %q, want %q (changes=%+v)", scoped.MaxImpact, ImpactPortRestart, scoped.Changes)
		}
		if !slices.Contains(scoped.Ports, "ge-0/0/0") {
			t.Fatalf("scoped Ports = %v, want ge-0/0/0", scoped.Ports)
		}
	})

	t.Run("scoped at top-level groups stanza reports effective group edits", func(t *testing.T) {
		oldTree := mustParseTree(t, `
groups {
    g1 {
        protocols {
            bgp {
                group ext {
                    peer-as 65001;
                }
            }
        }
    }
}
apply-groups g1;
`)
		newTree := mustParseTree(t, `
groups {
    g1 {
        protocols {
            bgp {
                group ext {
                    peer-as 65002;
                }
            }
        }
    }
}
apply-groups g1;
`)
		scoped := PlanConfigImpactAtPath(oldTree, newTree, []string{"groups"})
		if scoped.MaxImpact != ImpactServiceRestart {
			t.Fatalf("scoped MaxImpact = %q, want %q (changes=%+v)", scoped.MaxImpact, ImpactServiceRestart, scoped.Changes)
		}
		if !slices.Contains(scoped.Services, "frr-bgpd") {
			t.Fatalf("scoped Services = %v, want frr-bgpd", scoped.Services)
		}
	})

	t.Run("node-scoped ${node} group respects nodeID", func(t *testing.T) {
		oldTree := mustParseTree(t, `
groups {
    node0 {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
    node1 {
        interfaces {
            ge-7/0/0 {
                mtu 1500;
            }
        }
    }
}
apply-groups "${node}";
`)
		newTree := mustParseTree(t, `
groups {
    node0 {
        interfaces {
            ge-0/0/0 {
                mtu 9000;
            }
        }
    }
    node1 {
        interfaces {
            ge-7/0/0 {
                mtu 1500;
            }
        }
    }
}
apply-groups "${node}";
`)
		n0 := PlanConfigImpactAtPathForNode(oldTree, newTree, []string{"groups", "node0"}, 0)
		if n0.MaxImpact != ImpactPortRestart || !slices.Contains(n0.Ports, "ge-0/0/0") {
			t.Fatalf("node0 scoped plan = (%q, ports=%v), want port-restart on ge-0/0/0", n0.MaxImpact, n0.Ports)
		}
		n1 := PlanConfigImpactAtPathForNode(oldTree, newTree, []string{"groups", "node0"}, 1)
		if n1.MaxImpact != ImpactNone {
			t.Fatalf("node1 scoped plan for node0 edit = %q, want none", n1.MaxImpact)
		}
	})

	t.Run("unchanged group reports none", func(t *testing.T) {
		tree := mustParseTree(t, `
groups {
    g1 {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
}
apply-groups g1;
`)
		plan := PlanConfigImpactAtPath(tree, tree, []string{"groups", "g1"})
		if plan.MaxImpact != ImpactNone || len(plan.Changes) != 0 {
			t.Fatalf("unchanged group reported changes: %+v", plan)
		}
	})
}
