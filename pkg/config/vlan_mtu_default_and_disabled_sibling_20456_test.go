package config

import (
	"strings"
	"testing"
)

func TestVlanUnitMTUDefaultParentAndDisabledSibling20456(t *testing.T) {
	// Arm 1: zoned tagged unit with jumbo family MTU and NO parent interface mtu
	// must be rejected against planner's materialized default parent MTU (1500).
	zonedNoParentMTU := flatTreeFromSets(t,
		"set interfaces ge-0-0-2 vlan-tagging",
		"set interfaces ge-0-0-2 unit 50 vlan-id 50",
		"set interfaces ge-0-0-2 unit 50 family inet address 172.16.50.8/24",
		"set interfaces ge-0-0-2 unit 50 family inet mtu 9000",
		"set security zones security-zone trust interfaces ge-0-0-2.50",
	)
	if _, err := CompileConfig(zonedNoParentMTU); err == nil ||
		!strings.Contains(err.Error(), "default parent mtu 1500") ||
		!strings.Contains(err.Error(), "#20456") {
		t.Fatalf("zoned tagged unit with no parent mtu: expected #20456 default-1500 refusal, got %v", err)
	}
	// Lenient mode must warn rather than brick.
	if cfg, err := CompileConfigLenient(zonedNoParentMTU); err != nil {
		t.Fatalf("lenient zonedNoParentMTU must not brick: %v", err)
	} else {
		found := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "default parent mtu 1500") && strings.Contains(w, "#20456") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("lenient zonedNoParentMTU missing #20456 warning; warnings=%v", cfg.Warnings)
		}
	}

	// Arm 1 boundary control: zoned tagged unit at 1500 (equal to default 1500) passes.
	assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0-0-2 vlan-tagging",
		"set interfaces ge-0-0-2 unit 50 vlan-id 50",
		"set interfaces ge-0-0-2 unit 50 family inet address 172.16.50.8/24",
		"set interfaces ge-0-0-2 unit 50 family inet mtu 1500",
		"set security zones security-zone trust interfaces ge-0-0-2.50",
	))

	// Arm 2a: disabled, zone-referenced untagged sibling with MTU 9000 must NOT
	// raise the effective parent ceiling above default 1500.
	assertCommitRejects(t, flatTreeFromSets(t,
		"set interfaces ge-0-0-2 vlan-tagging",
		"set interfaces ge-0-0-2 unit 0 disable",
		"set interfaces ge-0-0-2 unit 0 family inet address 10.0.9.1/24",
		"set interfaces ge-0-0-2 unit 0 family inet mtu 9000",
		"set interfaces ge-0-0-2 unit 50 vlan-id 50",
		"set interfaces ge-0-0-2 unit 50 family inet address 172.16.50.8/24",
		"set interfaces ge-0-0-2 unit 50 family inet mtu 9000",
		"set security zones security-zone trust interfaces ge-0-0-2.0",
		"set security zones security-zone trust interfaces ge-0-0-2.50",
	), "default parent mtu 1500")

	// Arm 2b: disabled, zone-referenced untagged sibling with MTU 9000 must NOT
	// raise the effective parent ceiling above explicit interface mtu 1418 (L3 1400).
	assertCommitRejects(t, flatTreeFromSets(t,
		"set interfaces ge-0-0-2 vlan-tagging",
		"set interfaces ge-0-0-2 mtu 1418",
		"set interfaces ge-0-0-2 unit 0 disable",
		"set interfaces ge-0-0-2 unit 0 family inet address 10.0.9.1/24",
		"set interfaces ge-0-0-2 unit 0 family inet mtu 9000",
		"set interfaces ge-0-0-2 unit 50 vlan-id 50",
		"set interfaces ge-0-0-2 unit 50 family inet address 172.16.50.8/24",
		"set interfaces ge-0-0-2 unit 50 family inet mtu 1500",
		"set security zones security-zone trust interfaces ge-0-0-2.0",
		"set security zones security-zone trust interfaces ge-0-0-2.50",
	), "family mtu 1500 exceeds interface mtu 1400")

	// Control: enabled, zone-referenced untagged sibling with MTU 2000 (above
	// default 1500 and within the #16244 3566B userspace budget) still raises
	// the effective parent ceiling to 2000 so tagged unit 50 MTU 2000 is accepted.
	assertCommitAccepts(t, flatTreeFromSets(t,
		"set interfaces ge-0-0-2 vlan-tagging",
		"set interfaces ge-0-0-2 unit 0 family inet address 10.0.9.1/24",
		"set interfaces ge-0-0-2 unit 0 family inet mtu 2000",
		"set interfaces ge-0-0-2 unit 50 vlan-id 50",
		"set interfaces ge-0-0-2 unit 50 family inet address 172.16.50.8/24",
		"set interfaces ge-0-0-2 unit 50 family inet mtu 2000",
		"set security zones security-zone trust interfaces ge-0-0-2.0",
		"set security zones security-zone trust interfaces ge-0-0-2.50",
	))
}
