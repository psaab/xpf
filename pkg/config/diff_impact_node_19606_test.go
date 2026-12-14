package config

import "testing"

// #19606: PlanConfigImpactForNode / PlanConfigImpactAtPathForNode must expand
// `${node}` groups for the actual cluster member instead of always falling back
// to node0, matching CompileConfigForNode on both node0 and node1 while
// preserving generic standalone fallback when nodeID < 0.
func TestPlanConfigImpactForNodeExpandsActualClusterMember_19606(t *testing.T) {
	baseText := `
groups {
    node0 {
        system {
            host-name fw-node0;
        }
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
    node1 {
        system {
            host-name fw-node1;
        }
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
}
apply-groups "${node}";
`
	node1MTUText := `
groups {
    node0 {
        system {
            host-name fw-node0;
        }
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
    node1 {
        system {
            host-name fw-node1;
        }
        interfaces {
            ge-0/0/0 {
                mtu 9000;
            }
        }
    }
}
apply-groups "${node}";
`
	node0MTUText := `
groups {
    node0 {
        system {
            host-name fw-node0;
        }
        interfaces {
            ge-0/0/0 {
                mtu 9000;
            }
        }
    }
    node1 {
        system {
            host-name fw-node1;
        }
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
}
apply-groups "${node}";
`

	base := mustParseTree(t, baseText)
	candNode1 := mustParseTree(t, node1MTUText)
	candNode0 := mustParseTree(t, node0MTUText)

	// Cross-check compiled configs agree with our node0/node1 expectation.
	c0, err := CompileConfigForNode(candNode1, 0)
	if err != nil {
		t.Fatalf("CompileConfigForNode(0): %v", err)
	}
	c1, err := CompileConfigForNode(candNode1, 1)
	if err != nil {
		t.Fatalf("CompileConfigForNode(1): %v", err)
	}
	if c0.Interfaces.Interfaces["ge-0/0/0"].MTU != 1486 {
		t.Fatalf("compiled node0 mtu = %d, want 1486 (1500 - 14 L2 overhead)", c0.Interfaces.Interfaces["ge-0/0/0"].MTU)
	}
	if c1.Interfaces.Interfaces["ge-0/0/0"].MTU != 8986 {
		t.Fatalf("compiled node1 mtu = %d, want 8986 (9000 - 14 L2 overhead)", c1.Interfaces.Interfaces["ge-0/0/0"].MTU)
	}

	// Node1-only MTU change:
	// - node1 MUST see port-restart (both global and interfaces-scoped)
	// - node0 MUST see ImpactNone (no false alarm)
	// - standalone (nodeID=-1) retains node0 fallback -> ImpactNone
	p1 := PlanConfigImpactForNode(base, candNode1, 1)
	if p1.MaxImpact != ImpactPortRestart || !p1.PortRestart {
		t.Fatalf("#19606: node1 plan for node1 MTU change = (%s, portRestart=%v), want (port-restart, true)", p1.MaxImpact, p1.PortRestart)
	}
	p1Scoped := PlanConfigImpactAtPathForNode(base, candNode1, []string{"interfaces"}, 1)
	if p1Scoped.MaxImpact != ImpactPortRestart || !p1Scoped.PortRestart {
		t.Fatalf("#19606: node1 scoped plan for node1 MTU change = (%s, portRestart=%v), want (port-restart, true)", p1Scoped.MaxImpact, p1Scoped.PortRestart)
	}
	p0 := PlanConfigImpactForNode(base, candNode1, 0)
	if p0.MaxImpact != ImpactNone || len(p0.Changes) != 0 {
		t.Fatalf("#19606: node0 plan for node1-only MTU change = (%s, %d changes), want (none, 0)", p0.MaxImpact, len(p0.Changes))
	}
	pGeneric := PlanConfigImpact(base, candNode1)
	if pGeneric.MaxImpact != ImpactNone || len(pGeneric.Changes) != 0 {
		t.Fatalf("standalone fallback plan for node1-only MTU change = (%s, %d changes), want (none, 0)", pGeneric.MaxImpact, len(pGeneric.Changes))
	}

	// Node0-only MTU change:
	// - node1 MUST see ImpactNone (no false alarm from node0's edit)
	// - node0 MUST see port-restart
	p1OnNode0Edit := PlanConfigImpactForNode(base, candNode0, 1)
	if p1OnNode0Edit.MaxImpact != ImpactNone || len(p1OnNode0Edit.Changes) != 0 {
		t.Fatalf("#19606: node1 plan for node0-only MTU change = (%s, %d changes), want (none, 0)", p1OnNode0Edit.MaxImpact, len(p1OnNode0Edit.Changes))
	}
	p0OnNode0Edit := PlanConfigImpactForNode(base, candNode0, 0)
	if p0OnNode0Edit.MaxImpact != ImpactPortRestart || !p0OnNode0Edit.PortRestart {
		t.Fatalf("#19606: node0 plan for node0 MTU change = (%s, portRestart=%v), want (port-restart, true)", p0OnNode0Edit.MaxImpact, p0OnNode0Edit.PortRestart)
	}
}
