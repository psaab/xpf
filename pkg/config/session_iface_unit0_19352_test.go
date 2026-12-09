package config

import (
	"fmt"
	"testing"
)

// session_iface_unit0_19352_test.go — #19352 unit tests for the SSOT session
// interface filter matcher and SessionIfaceTable.UntaggedUnitZero tracking.
//
// FAIL-ON-REVERT:
//   - Removing UntaggedUnitZero or the ".0" match branch in SessionIfaceNameMatches
//     turns the untagged unit-0 and declared dotted IFD assertions RED.
//   - Broadening SessionAmbiguousParentMatches to accept ".0" turns the #16065
//     shared-TUN refusal assertions RED.

func TestSessionIfaceTableUntaggedUnitZeroSet_19352(t *testing.T) {
	cfg := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"reth1": {
					Name: "reth1",
					Units: map[int]*InterfaceUnit{
						0:  {Number: 0},
						50: {Number: 50, VlanID: 50},
					},
				},
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*InterfaceUnit{
						0: {Number: 0, VlanID: 100}, // tagged unit 0
					},
				},
				"eth0.10": {
					Name: "eth0.10",
					Units: map[int]*InterfaceUnit{
						0: {Number: 0}, // declared dotted IFD untagged unit 0
					},
				},
				"eth0": {
					Name: "eth0",
					Units: map[int]*InterfaceUnit{
						10: {Number: 10, VlanID: 10}, // plain IFD unit 10
					},
				},
				"wg0": {
					Name:   "wg0",
					Tunnel: &TunnelConfig{Mode: "wireguard", Name: "wg0"},
					Units: map[int]*InterfaceUnit{
						0: {Number: 0},
						1: {Number: 1},
					},
				},
			},
		},
	}
	lookup := func(name string) (int, error) {
		switch name {
		case "reth1":
			return 11, nil
		case "reth1.50":
			return 15, nil
		case "ge-0-0-0":
			return 40, nil
		case "ge-0-0-0.100":
			return 41, nil
		case "eth0.10":
			return 50, nil
		case "eth0":
			return 60, nil
		case "wg0":
			return 20, nil
		}
		return 0, fmt.Errorf("no device %q", name)
	}

	table := SessionIfaceTableFor(cfg, lookup)

	// Untagged unit 0 on normal IFD: bare display name + UntaggedUnitZero set.
	if got := table.Names[SessionIfaceKey{Ifindex: 11, VlanID: 0}]; got != "reth1" {
		t.Fatalf("{11,0} = %q, want reth1", got)
	}
	if _, ok := table.UntaggedUnitZero[SessionIfaceKey{Ifindex: 11, VlanID: 0}]; !ok {
		t.Error("{11,0} (reth1 untagged unit 0) must be marked UntaggedUnitZero")
	}

	// Tagged unit 50 on same trunk parent: NOT UntaggedUnitZero.
	if got := table.Names[SessionIfaceKey{Ifindex: 11, VlanID: 50}]; got != "reth1.50" {
		t.Fatalf("{11,50} = %q, want reth1.50", got)
	}
	if _, ok := table.UntaggedUnitZero[SessionIfaceKey{Ifindex: 11, VlanID: 50}]; ok {
		t.Error("{11,50} (reth1.50) must not be marked UntaggedUnitZero")
	}

	// Tagged unit 0: display keeps ".0", NOT UntaggedUnitZero.
	if got := table.Names[SessionIfaceKey{Ifindex: 40, VlanID: 100}]; got != "ge-0/0/0.0" {
		t.Fatalf("{40,100} = %q, want ge-0/0/0.0", got)
	}
	if _, ok := table.UntaggedUnitZero[SessionIfaceKey{Ifindex: 40, VlanID: 100}]; ok {
		t.Error("{40,100} (tagged unit 0) must not be marked UntaggedUnitZero")
	}

	// Declared dotted IFD eth0.10 untagged unit 0: marked UntaggedUnitZero,
	// whereas plain eth0 unit 10 ({60,10}) is NOT.
	if got := table.Names[SessionIfaceKey{Ifindex: 50, VlanID: 0}]; got != "eth0.10" {
		t.Fatalf("{50,0} = %q, want eth0.10", got)
	}
	if _, ok := table.UntaggedUnitZero[SessionIfaceKey{Ifindex: 50, VlanID: 0}]; !ok {
		t.Error("{50,0} (declared dotted IFD eth0.10 untagged unit 0) must be marked UntaggedUnitZero")
	}
	if got := table.Names[SessionIfaceKey{Ifindex: 60, VlanID: 10}]; got != "eth0.10" {
		t.Fatalf("{60,10} = %q, want eth0.10", got)
	}
	if _, ok := table.UntaggedUnitZero[SessionIfaceKey{Ifindex: 60, VlanID: 10}]; ok {
		t.Error("{60,10} (plain eth0 unit 10) must not be marked UntaggedUnitZero")
	}

	// Shared/ambiguous wg0 TUN: refused and NOT in UntaggedUnitZero.
	if !table.IsAmbiguous(SessionIfaceKey{Ifindex: 20, VlanID: 0}) {
		t.Fatal("{20,0} must be ambiguous")
	}
	if _, ok := table.UntaggedUnitZero[SessionIfaceKey{Ifindex: 20, VlanID: 0}]; ok {
		t.Error("ambiguous {20,0} must not be marked UntaggedUnitZero")
	}
}

func TestSessionIfaceNameMatchesAndAmbiguousParent_19352(t *testing.T) {
	cases := []struct {
		name      string
		filter    string
		ifName    string
		untagged0 bool
		want      bool
	}{
		{"empty filter", "", "reth1", true, false},
		{"empty candidate", "reth1.0", "", true, false},
		{"untagged unit0 exact bare", "reth1", "reth1", true, true},
		{"untagged unit0 explicit .0", "reth1.0", "reth1", true, true},
		{"untagged unit0 bare fallback no flag", "reth1.0", "reth1", false, true},
		{"untagged unit0 rejects .1", "reth1.1", "reth1", true, false},
		{"untagged unit0 rejects .10", "reth1.10", "reth1", true, false},
		{"untagged unit0 rejects .00", "reth1.00", "reth1", true, false},
		{"untagged unit0 rejects .0.0", "reth1.0.0", "reth1", true, false},
		{"untagged unit0 rejects sibling IFD", "reth10.0", "reth1", true, false},
		{"untagged unit0 rejects prefix IFD", "reth1", "reth10", true, false},
		{"tagged unit0 exact .0", "ge-0/0/0.0", "ge-0/0/0.0", false, true},
		{"tagged unit0 bare IFD", "ge-0/0/0", "ge-0/0/0.0", false, true},
		{"tagged unit0 rejects .0.0", "ge-0/0/0.0.0", "ge-0/0/0.0", false, false},
		{"vlan unit 50 exact", "ge-0/0/3.50", "ge-0/0/3.50", false, true},
		{"vlan unit 50 bare IFD", "ge-0/0/3", "ge-0/0/3.50", false, true},
		{"vlan unit 50 rejects .0", "ge-0/0/3.0", "ge-0/0/3.50", false, false},
		{"vlan unit 50 rejects .5", "ge-0/0/3.5", "ge-0/0/3.50", false, false},
		{"vlan unit 50 rejects .50.0", "ge-0/0/3.50.0", "ge-0/0/3.50", false, false},
		{"sibling unit .1 vs .10", "ge-0/0/3.1", "ge-0/0/3.10", false, false},
		{"sibling IFD ge-0/0/0.0 vs ge-0/0/00", "ge-0/0/0.0", "ge-0/0/00", true, false},
		{"declared dotted IFD untagged unit0 matches .0", "eth0.10.0", "eth0.10", true, true},
		{"declared dotted IFD untagged unit0 matches bare", "eth0.10", "eth0.10", true, true},
		{"declared dotted IFD untagged unit0 rejects .20", "eth0.10.20", "eth0.10", true, false},
		{"plain IFD unit 10 rejects .10.0", "eth0.10.0", "eth0.10", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := SessionIfaceNameMatches(tc.filter, tc.ifName, tc.untagged0); got != tc.want {
				t.Errorf("SessionIfaceNameMatches(%q, %q, %v) = %v, want %v",
					tc.filter, tc.ifName, tc.untagged0, got, tc.want)
			}
		})
	}

	// Ambiguous parent matching is exact-only (#16065 F2).
	if !SessionAmbiguousParentMatches("wg0", "wg0") {
		t.Error("exact parent wg0 must match ambiguous parent wg0")
	}
	for _, reject := range []string{"wg0.0", "wg0.1", "wg", ""} {
		if SessionAmbiguousParentMatches(reject, "wg0") {
			t.Errorf("SessionAmbiguousParentMatches(%q, wg0) = true, want false", reject)
		}
	}
	if got := NarrowedSessionAmbiguousParent([]string{"wg0.0", "wg0.1"}); got != "wg0" {
		t.Errorf("NarrowedSessionAmbiguousParent([wg0.0 wg0.1]) = %q, want wg0", got)
	}
	if got := NarrowedSessionAmbiguousParent([]string{"wg0.0", "ge-0/0/0.0"}); got != "" {
		t.Errorf("NarrowedSessionAmbiguousParent(multi-parent) = %q, want empty", got)
	}
}

func TestSessionIfaceMatchesIngressAndEgressZeroAlloc_19352(t *testing.T) {
	zoneIfaces := map[uint16][]string{
		1: {"reth1.0", "reth1.50"},
		2: {"ge-0/0/1.0"},
		3: {"wg0.0", "wg0.1"},
		4: {"reth1.50"}, // trunk zone binding ONLY .50, NOT unit 0
	}
	names := map[SessionIfaceKey]string{
		{Ifindex: 11, VlanID: 0}:  "reth1",
		{Ifindex: 11, VlanID: 50}: "reth1.50",
		{Ifindex: 12, VlanID: 0}:  "ge-0/0/1",
	}
	amb := map[SessionIfaceKey]struct{}{
		{Ifindex: 20, VlanID: 0}: {},
	}
	u0 := map[SessionIfaceKey]struct{}{
		{Ifindex: 11, VlanID: 0}: {},
		{Ifindex: 12, VlanID: 0}: {},
	}

	// Corroboration boundary: zone 4 binds ONLY reth1.50, so a stale {11,0}
	// ("reth1" untagged unit 0) must NOT corroborate against zone 4.
	if SessionIfaceMatchesIngress("reth1.0", 11, 0, 4, zoneIfaces, names, amb, u0) {
		t.Fatal("stale untagged unit-0 {11,0} falsely corroborated against zone binding only reth1.50")
	}

	// Zero-allocation guarantee across ingress, egress, and ambiguous paths (#8597).
	if allocs := testing.AllocsPerRun(200, func() {
		if !SessionIfaceMatchesIngress("reth1.0", 11, 0, 1, zoneIfaces, names, amb, u0) {
			t.Fatal("expected ingress untagged unit0 match")
		}
		if SessionIfaceMatchesIngress("wg0.0", 20, 0, 3, zoneIfaces, names, amb, u0) {
			t.Fatal("expected ambiguous wg0.0 mismatch")
		}
		if !SessionIfaceMatchesEgress("ge-0/0/1.0", 12, 0, 2, zoneIfaces, names, amb, u0) {
			t.Fatal("expected egress untagged unit0 match")
		}
	}); allocs != 0 {
		t.Fatalf("session interface matching allocated %.1f times per run, want 0", allocs)
	}
}
