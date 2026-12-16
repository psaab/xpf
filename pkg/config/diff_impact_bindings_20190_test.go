package config

import (
	"slices"
	"testing"
)

// TestPlanConfigImpactZoneAndBridgeBindings20190 verifies that zone-membership
// transitions (entering first zone or leaving only zone) and bridge-domain
// member additions/removals classify as ImpactPortRestart (matching the AF_XDP
// binding-plan key movement), while zone renames keeping interfaces zoned,
// zone policy/host-inbound edits, and non-member bridge-domain edits remain
// ImpactHotSnapshot (#20190).
func TestPlanConfigImpactZoneAndBridgeBindings20190(t *testing.T) {
	t.Run("adding interface to its first zone classifies port-restart", func(t *testing.T) {
		oldTree := mustParseTree(t, `
interfaces {
    ge-0/0/2 {
        unit 0 {
            family inet {
                address 10.0.2.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}
`)
		newTree := mustParseTree(t, `
interfaces {
    ge-0/0/2 {
        unit 0 {
            family inet {
                address 10.0.2.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/0.0;
                ge-0/0/2.0;
            }
        }
    }
}
`)
		plan := PlanConfigImpact(oldTree, newTree)
		if plan.MaxImpact != ImpactPortRestart || !plan.PortRestart {
			t.Fatalf("MaxImpact = %q (PortRestart=%v), want port-restart (changes=%+v)", plan.MaxImpact, plan.PortRestart, plan.Changes)
		}
		if !slices.Equal(plan.Ports, []string{"ge-0/0/2"}) {
			t.Fatalf("Ports = %v, want [ge-0/0/2]", plan.Ports)
		}
	})

	t.Run("removing interface from its only zone classifies port-restart", func(t *testing.T) {
		oldTree := mustParseTree(t, `
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/0.0;
                ge-0/0/2.0;
            }
        }
    }
}
`)
		newTree := mustParseTree(t, `
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}
`)
		plan := PlanConfigImpact(oldTree, newTree)
		if plan.MaxImpact != ImpactPortRestart || !plan.PortRestart {
			t.Fatalf("MaxImpact = %q (PortRestart=%v), want port-restart (changes=%+v)", plan.MaxImpact, plan.PortRestart, plan.Changes)
		}
		if !slices.Equal(plan.Ports, []string{"ge-0/0/2"}) {
			t.Fatalf("Ports = %v, want [ge-0/0/2]", plan.Ports)
		}
	})

	t.Run("moving already-zoned interface between zones remains hot-snapshot", func(t *testing.T) {
		oldTree := mustParseTree(t, `
security {
    zones {
        security-zone trust {
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}
`)
		newTree := mustParseTree(t, `
security {
    zones {
        security-zone dmz {
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}
`)
		plan := PlanConfigImpact(oldTree, newTree)
		if plan.MaxImpact != ImpactHotSnapshot || plan.PortRestart {
			t.Fatalf("zone rename MaxImpact = %q (PortRestart=%v), want hot-snapshot (changes=%+v)", plan.MaxImpact, plan.PortRestart, plan.Changes)
		}
	})

	t.Run("host-inbound-traffic edit on existing zone remains hot-snapshot", func(t *testing.T) {
		oldTree := mustParseTree(t, `
security {
    zones {
        security-zone trust {
            host-inbound-traffic {
                system-services {
                    ssh;
                }
            }
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}
`)
		newTree := mustParseTree(t, `
security {
    zones {
        security-zone trust {
            host-inbound-traffic {
                system-services {
                    ssh;
                    ping;
                }
            }
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}
`)
		plan := PlanConfigImpact(oldTree, newTree)
		if plan.MaxImpact != ImpactHotSnapshot || plan.PortRestart {
			t.Fatalf("HIB edit MaxImpact = %q (PortRestart=%v), want hot-snapshot", plan.MaxImpact, plan.PortRestart)
		}
	})

	t.Run("adding and removing bridge-domain member classifies port-restart", func(t *testing.T) {
		oldTree := mustParseTree(t, `
bridge-domains {
    bd100 {
        domain-type bridge;
        vlan-id-list 100;
        interface ge-0/0/0.0;
    }
}
`)
		addedTree := mustParseTree(t, `
bridge-domains {
    bd100 {
        domain-type bridge;
        vlan-id-list 100;
        interface ge-0/0/0.0;
        interface ge-0/0/1.0;
    }
}
`)
		addPlan := PlanConfigImpact(oldTree, addedTree)
		if addPlan.MaxImpact != ImpactPortRestart || !addPlan.PortRestart {
			t.Fatalf("bd member add MaxImpact = %q, want port-restart (changes=%+v)", addPlan.MaxImpact, addPlan.Changes)
		}
		if !slices.Equal(addPlan.Ports, []string{"ge-0/0/1"}) {
			t.Fatalf("bd member add Ports = %v, want [ge-0/0/1]", addPlan.Ports)
		}

		delPlan := PlanConfigImpact(addedTree, oldTree)
		if delPlan.MaxImpact != ImpactPortRestart || !delPlan.PortRestart {
			t.Fatalf("bd member remove MaxImpact = %q, want port-restart (changes=%+v)", delPlan.MaxImpact, delPlan.Changes)
		}
		if !slices.Equal(delPlan.Ports, []string{"ge-0/0/1"}) {
			t.Fatalf("bd member remove Ports = %v, want [ge-0/0/1]", delPlan.Ports)
		}
	})

	t.Run("bridge-domain non-member vlan-id-list edit remains hot-snapshot", func(t *testing.T) {
		oldTree := mustParseTree(t, `
bridge-domains {
    bd100 {
        domain-type bridge;
        vlan-id-list 100;
        interface ge-0/0/0.0;
    }
}
`)
		newTree := mustParseTree(t, `
bridge-domains {
    bd100 {
        domain-type bridge;
        vlan-id-list [ 100 200 ];
        interface ge-0/0/0.0;
    }
}
`)
		plan := PlanConfigImpact(oldTree, newTree)
		if plan.MaxImpact != ImpactHotSnapshot || plan.PortRestart {
			t.Fatalf("bd vlan-id-list edit MaxImpact = %q (PortRestart=%v), want hot-snapshot", plan.MaxImpact, plan.PortRestart)
		}
	})
}
