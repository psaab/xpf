package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// TestScopedLeafAddRemoveStaysHot20685 pins #20685: adding or deleting a
// description leaf on an existing interface (or unit) via scoped impact must
// stay ImpactHotSnapshot just like unscoped impact, while deleting the whole
// interface remains ImpactPortRestart.
func TestScopedLeafAddRemoveStaysHot20685(t *testing.T) {
	base := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        mtu 1500;
        unit 0 {
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
}`)
	withDesc := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        description "uplink";
        mtu 1500;
        unit 0 {
            description "u0";
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
}`)
	deletedIface := parseHierText(t, `
interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 10.0.1.1/24;
            }
        }
    }
}`)

	t.Run("scoped-iface-description-add-hot", func(t *testing.T) {
		full := PlanConfigImpact(base, withDesc)
		scoped := PlanConfigImpactAtPath(base, withDesc, []string{"interfaces", "ge-0/0/0", "description"})
		if full.MaxImpact != ImpactHotSnapshot {
			t.Fatalf("full impact = %v, want hot", full.MaxImpact)
		}
		if scoped.MaxImpact != ImpactHotSnapshot || len(scoped.Ports) != 0 {
			t.Fatalf("scoped description add impact = %v ports=%v, want hot with no port restart (#20685)",
				scoped.MaxImpact, scoped.Ports)
		}
	})

	t.Run("scoped-iface-description-delete-hot", func(t *testing.T) {
		full := PlanConfigImpact(withDesc, base)
		scoped := PlanConfigImpactAtPath(withDesc, base, []string{"interfaces", "ge-0/0/0", "description"})
		if full.MaxImpact != ImpactHotSnapshot {
			t.Fatalf("full impact = %v, want hot", full.MaxImpact)
		}
		if scoped.MaxImpact != ImpactHotSnapshot || len(scoped.Ports) != 0 {
			t.Fatalf("scoped description delete impact = %v ports=%v, want hot with no port restart (#20685)",
				scoped.MaxImpact, scoped.Ports)
		}
	})

	t.Run("scoped-unit-description-add-and-delete-hot", func(t *testing.T) {
		scopedAdd := PlanConfigImpactAtPath(base, withDesc, []string{"interfaces", "ge-0/0/0", "unit", "0", "description"})
		if scopedAdd.MaxImpact != ImpactHotSnapshot || len(scopedAdd.Ports) != 0 {
			t.Fatalf("scoped unit description add = %v ports=%v, want hot (#20685)", scopedAdd.MaxImpact, scopedAdd.Ports)
		}
		scopedDel := PlanConfigImpactAtPath(withDesc, base, []string{"interfaces", "ge-0/0/0", "unit", "0", "description"})
		if scopedDel.MaxImpact != ImpactHotSnapshot || len(scopedDel.Ports) != 0 {
			t.Fatalf("scoped unit description delete = %v ports=%v, want hot (#20685)", scopedDel.MaxImpact, scopedDel.Ports)
		}
	})

	t.Run("whole-interface-delete-remains-port-restart", func(t *testing.T) {
		scoped := PlanConfigImpactAtPath(withDesc, deletedIface, []string{"interfaces", "ge-0/0/0"})
		if scoped.MaxImpact != ImpactPortRestart || !reflect.DeepEqual(scoped.Ports, []string{"ge-0/0/0"}) {
			t.Fatalf("whole interface delete = %v ports=%v, want port-restart [ge-0/0/0]", scoped.MaxImpact, scoped.Ports)
		}
	})
}

// TestScopedAuthoredApplyGroupsAndInterfaceRange20690 pins #20690: scoping
// impact to authored `apply-groups` or `interfaces interface-range` surfaces
// their effective port impact without leaking unrelated simultaneous edits,
// and reports empty when the selector itself is unchanged.
func TestScopedAuthoredApplyGroupsAndInterfaceRange20690(t *testing.T) {
	t.Run("apply-groups-switch-surfaces-port-impact-isolated", func(t *testing.T) {
		oldTree := parseHierText(t, `
groups {
    grp-a {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
    grp-b {
        interfaces {
            ge-0/0/0 {
                mtu 9000;
            }
        }
    }
}
apply-groups grp-a;
system {
    host-name router-old;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet { address 10.0.0.1/24; }
        }
    }
}`)
		newTree := parseHierText(t, `
groups {
    grp-a {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
    grp-b {
        interfaces {
            ge-0/0/0 {
                mtu 9000;
            }
        }
    }
}
apply-groups grp-b;
system {
    host-name router-new;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet { address 10.0.0.1/24; }
        }
    }
}`)
		plan := PlanConfigImpactAtPath(oldTree, newTree, []string{"apply-groups"})
		if plan.MaxImpact != ImpactPortRestart || !reflect.DeepEqual(plan.Ports, []string{"ge-0/0/0"}) {
			t.Fatalf("apply-groups scoped impact = %v ports=%v, want port-restart [ge-0/0/0] (#20690)",
				plan.MaxImpact, plan.Ports)
		}
		for _, ch := range plan.Changes {
			if strings.HasPrefix(ch.Path, "system") {
				t.Fatalf("unrelated system change leaked into apply-groups scoped impact: %+v", ch)
			}
		}
		// Unchanged selector stays empty.
		unchanged := PlanConfigImpactAtPath(oldTree, oldTree, []string{"apply-groups"})
		if len(unchanged.Changes) != 0 {
			t.Fatalf("unchanged apply-groups selector reported changes: %+v", unchanged.Changes)
		}
	})

	t.Run("interface-range-mtu-edit-surfaces-member-ports-isolated", func(t *testing.T) {
		oldTree := parseHierText(t, `
system {
    host-name old-box;
}
interfaces {
    interface-range access {
        member ge-0/0/1;
        member ge-0/0/2;
        mtu 1500;
    }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}`)
		newTree := parseHierText(t, `
system {
    host-name new-box;
}
interfaces {
    interface-range access {
        member ge-0/0/1;
        member ge-0/0/2;
        mtu 9000;
    }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}`)
		plan := PlanConfigImpactAtPath(oldTree, newTree, []string{"interfaces", "interface-range", "access", "mtu"})
		if plan.MaxImpact != ImpactPortRestart || !reflect.DeepEqual(plan.Ports, []string{"ge-0/0/1", "ge-0/0/2"}) {
			t.Fatalf("interface-range scoped impact = %v ports=%v, want port-restart [ge-0/0/1 ge-0/0/2] (#20690)",
				plan.MaxImpact, plan.Ports)
		}
		for _, ch := range plan.Changes {
			if strings.HasPrefix(ch.Path, "system") {
				t.Fatalf("unrelated system change leaked into interface-range scoped impact: %+v", ch)
			}
		}
		// Unchanged interface-range selector with unrelated edit stays empty.
		onlySysEdit := parseHierText(t, `
system {
    host-name different-box;
}
interfaces {
    interface-range access {
        member ge-0/0/1;
        member ge-0/0/2;
        mtu 1500;
    }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}`)
		emptyPlan := PlanConfigImpactAtPath(oldTree, onlySysEdit, []string{"interfaces", "interface-range", "access"})
		if len(emptyPlan.Changes) != 0 {
			t.Fatalf("unchanged interface-range reported changes: %+v", emptyPlan.Changes)
		}
	})
}

// TestQinQVlanTagsPortRestartClassification20696 pins #20696: editing the
// inner VID via `vlan-tags` (braced or packed) must produce the exact same
// port-restart scope and ports as `inner-vlan-id`, while description-only
// edits remain hot.
func TestQinQVlanTagsPortRestartClassification20696(t *testing.T) {
	innerSeparateOld := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            vlan-id 100;
            inner-vlan-id 200;
            family inet { address 10.0.0.1/24; }
        }
    }
}`)
	innerSeparateNew := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            vlan-id 100;
            inner-vlan-id 300;
            family inet { address 10.0.0.1/24; }
        }
    }
}`)
	want := PlanConfigImpact(innerSeparateOld, innerSeparateNew)
	if want.MaxImpact != ImpactPortRestart || !reflect.DeepEqual(want.Ports, []string{"ge-0/0/0"}) {
		t.Fatalf("control inner-vlan-id impact = %v ports=%v", want.MaxImpact, want.Ports)
	}

	t.Run("braced-vlan-tags-inner-edit", func(t *testing.T) {
		oldT := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            vlan-tags {
                outer 0x88a8.100;
                inner 200;
            }
            family inet { address 10.0.0.1/24; }
        }
    }
}`)
		newT := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            vlan-tags {
                outer 0x88a8.100;
                inner 300;
            }
            family inet { address 10.0.0.1/24; }
        }
    }
}`)
		got := PlanConfigImpact(oldT, newT)
		if got.MaxImpact != want.MaxImpact || !reflect.DeepEqual(got.Ports, want.Ports) {
			t.Fatalf("braced vlan-tags inner edit = %v ports=%v, want %v ports=%v (#20696)",
				got.MaxImpact, got.Ports, want.MaxImpact, want.Ports)
		}
		if len(got.Changes) == 0 || got.Changes[0].RestartWhy != want.Changes[0].RestartWhy {
			t.Fatalf("braced vlan-tags RestartWhy = %+v, want %q", got.Changes, want.Changes[0].RestartWhy)
		}
	})

	t.Run("packed-vlan-tags-inner-edit", func(t *testing.T) {
		oldT := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            vlan-tags outer 0x88a8.100 inner 200;
            family inet { address 10.0.0.1/24; }
        }
    }
}`)
		newT := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            vlan-tags outer 0x88a8.100 inner 300;
            family inet { address 10.0.0.1/24; }
        }
    }
}`)
		got := PlanConfigImpact(oldT, newT)
		if got.MaxImpact != want.MaxImpact || !reflect.DeepEqual(got.Ports, want.Ports) {
			t.Fatalf("packed vlan-tags inner edit = %v ports=%v, want %v ports=%v (#20696)",
				got.MaxImpact, got.Ports, want.MaxImpact, want.Ports)
		}
	})

	t.Run("description-only-on-vlan-tags-unit-remains-hot", func(t *testing.T) {
		oldT := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            description "a";
            vlan-tags outer 0x88a8.100 inner 200;
        }
    }
}`)
		newT := parseHierText(t, `
interfaces {
    ge-0/0/0 {
        flexible-vlan-tagging;
        unit 100 {
            description "b";
            vlan-tags outer 0x88a8.100 inner 200;
        }
    }
}`)
		got := PlanConfigImpact(oldT, newT)
		if got.MaxImpact != ImpactHotSnapshot || len(got.Ports) != 0 {
			t.Fatalf("description-only edit = %v ports=%v, want hot", got.MaxImpact, got.Ports)
		}
	})
}

// TestSNMPProcessDisableImpact20701 pins #20701: toggling
// `system processes snmpd disable` with a configured SNMP agent classifies as
// ImpactServiceRestart naming `snmpd` (deduplicated with direct SNMP edits),
// while toggling it without any configured SNMP agent stays hot with no false
// service restart.
func TestSNMPProcessDisableImpact20701(t *testing.T) {
	snmpRunning := parseHierText(t, `
snmp {
    community public {
        authorization read-only;
    }
}`)
	snmpDisabled := parseHierText(t, `
system {
    processes {
        snmpd {
            disable;
        }
    }
}
snmp {
    community public {
        authorization read-only;
    }
}`)
	noSNMPEnabled := parseHierText(t, `
system {
    host-name r1;
}`)
	noSNMPDisabled := parseHierText(t, `
system {
    host-name r1;
    processes {
        snmpd {
            disable;
        }
    }
}`)

	t.Run("disable-live-agent-reports-snmpd-service-restart", func(t *testing.T) {
		plan := PlanConfigImpact(snmpRunning, snmpDisabled)
		if plan.MaxImpact != ImpactServiceRestart || !reflect.DeepEqual(plan.Services, []string{"snmpd"}) {
			t.Fatalf("disable live snmpd = %v services=%v, want service-restart [snmpd] (#20701)",
				plan.MaxImpact, plan.Services)
		}
		// Scoped preview on system processes snmpd must agree.
		scoped := PlanConfigImpactAtPath(snmpRunning, snmpDisabled, []string{"system", "processes", "snmpd"})
		if scoped.MaxImpact != ImpactServiceRestart || !reflect.DeepEqual(scoped.Services, []string{"snmpd"}) {
			t.Fatalf("scoped disable live snmpd = %v services=%v, want service-restart [snmpd] (#20701)",
				scoped.MaxImpact, scoped.Services)
		}
	})

	t.Run("reenable-agent-reports-snmpd-service-restart", func(t *testing.T) {
		plan := PlanConfigImpact(snmpDisabled, snmpRunning)
		if plan.MaxImpact != ImpactServiceRestart || !reflect.DeepEqual(plan.Services, []string{"snmpd"}) {
			t.Fatalf("re-enable live snmpd = %v services=%v, want service-restart [snmpd] (#20701)",
				plan.MaxImpact, plan.Services)
		}
	})

	t.Run("toggle-without-configured-agent-stays-hot", func(t *testing.T) {
		plan := PlanConfigImpact(noSNMPEnabled, noSNMPDisabled)
		if plan.MaxImpact != ImpactHotSnapshot || len(plan.Services) != 0 {
			t.Fatalf("unconfigured snmpd disable = %v services=%v, want hot with no services (#20701)",
				plan.MaxImpact, plan.Services)
		}
	})

	t.Run("direct-snmp-edit-and-process-disable-deduplicated", func(t *testing.T) {
		bothChanged := parseHierText(t, `
system {
    processes {
        snmpd {
            disable;
        }
    }
}
snmp {
    community private {
        authorization read-only;
    }
}`)
		plan := PlanConfigImpact(snmpRunning, bothChanged)
		if plan.MaxImpact != ImpactServiceRestart || !reflect.DeepEqual(plan.Services, []string{"snmpd"}) {
			t.Fatalf("combined snmp edit = %v services=%v, want single [snmpd]", plan.MaxImpact, plan.Services)
		}
		snmpChangeCount := 0
		for _, ch := range plan.Changes {
			if ch.Kind == "services-snmp" {
				snmpChangeCount++
			}
		}
		if snmpChangeCount != 1 {
			t.Fatalf("expected 1 deduplicated services-snmp change, got %d: %+v", snmpChangeCount, plan.Changes)
		}
	})
}

// TestAllGroupsImpactLinearScaling20903 pins #20903: all-groups scoped impact
// preparation must scale linearly O(G) in group-child visits rather than
// quadratically O(G^2), while preserving plans for unchanged, added, removed,
// and repeated group definitions.
func TestAllGroupsImpactLinearScaling20903(t *testing.T) {
	buildGroups := func(n int, changeLast bool) *ConfigTree {
		var b strings.Builder
		b.WriteString("groups {\n")
		for i := 0; i < n; i++ {
			mtu := 1500
			if changeLast && i == n-1 {
				mtu = 9000
			}
			fmt.Fprintf(&b, "    g%03d { interfaces { ge-0/0/0 { mtu %d; } } }\n", i, mtu)
		}
		b.WriteString("}\n")
		fmt.Fprintf(&b, "apply-groups g%03d;\n", n-1)
		b.WriteString("interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } } }\n")
		return parseHierText(t, b.String())
	}

	measure := func(n int) (int64, *ImpactPlan) {
		oldT := buildGroups(n, false)
		newT := buildGroups(n, true)
		before := groupImpactChildVisits.Load()
		plan := PlanConfigImpactAtPath(oldT, newT, []string{"groups"})
		return groupImpactChildVisits.Load() - before, plan
	}

	visits100, plan100 := measure(100)
	visits200, plan200 := measure(200)
	if plan100.MaxImpact != ImpactPortRestart || plan200.MaxImpact != ImpactPortRestart {
		t.Fatalf("expected port-restart for changed applied group: 100=%v 200=%v", plan100.MaxImpact, plan200.MaxImpact)
	}
	// Linear scaling: visits200 / visits100 should be ~2.0 (quadratic would be ~4.0).
	if visits100 == 0 || visits200 > visits100*2+20 {
		t.Fatalf("all-groups child visits grew superlinearly: G=100 -> %d, G=200 -> %d (#20903)", visits100, visits200)
	}

	t.Run("repeated-added-and-removed-groups-preserved", func(t *testing.T) {
		oldT := parseHierText(t, `
groups {
    g1 { interfaces { ge-0/0/0 { description "part1"; } } }
    g1 { interfaces { ge-0/0/0 { mtu 1500; } } }
    g-del { interfaces { ge-0/0/1 { mtu 1500; } } }
}
apply-groups [ g1 g-del ];
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}`)
		newT := parseHierText(t, `
groups {
    g1 { interfaces { ge-0/0/0 { description "part1"; } } }
    g1 { interfaces { ge-0/0/0 { mtu 9000; } } }
    g-add { interfaces { ge-0/0/2 { mtu 1500; } } }
}
apply-groups [ g1 g-add ];
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}`)
		plan := PlanConfigImpactAtPath(oldT, newT, []string{"groups"})
		if plan.MaxImpact != ImpactPortRestart {
			t.Fatalf("impact = %v, want port-restart", plan.MaxImpact)
		}
		if !reflect.DeepEqual(plan.Ports, []string{"ge-0/0/0", "ge-0/0/1", "ge-0/0/2"}) {
			t.Fatalf("ports = %v, want [ge-0/0/0 ge-0/0/1 ge-0/0/2]", plan.Ports)
		}
	})
}
