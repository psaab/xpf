package config

import (
	"testing"
)

// TestInterfaceZoneBindingsPartialContestMatchesRuntimeMap20331 proves #20331:
// on tolerant load, a bare zone claim (`trust ge-0/0/1`) contested on only one
// logical unit (`untrust ge-0/0/1.2`) must keep the base row (`ge-0/0/1`,
// covering unit 0) and every uncontested unit (`ge-0/0/1.1`) bound to `trust`
// in InterfaceZoneBindings — matching InterfaceZoneMap — while quarantining
// ONLY the contested unit (`ge-0/0/1.2`).
func TestInterfaceZoneBindingsPartialContestMatchesRuntimeMap20331(t *testing.T) {
	tree := buildTree(t, []string{
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/24",
		"set interfaces ge-0/0/1 unit 1 family inet address 10.0.1.1/24",
		"set interfaces ge-0/0/1 unit 2 family inet address 10.0.2.1/24",
		"set security zones security-zone trust interfaces ge-0/0/1",
		"set security zones security-zone untrust interfaces ge-0/0/1.2",
	})
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}

	zoneMap := InterfaceZoneMap(cfg)
	bindings := InterfaceZoneBindings(cfg)

	// Runtime InterfaceZoneMap keeps base + unit 0 + unit 1 in trust, drops .2.
	if zoneMap["ge-0/0/1"] != "trust" || zoneMap["ge-0/0/1.0"] != "trust" || zoneMap["ge-0/0/1.1"] != "trust" {
		t.Fatalf("unexpected InterfaceZoneMap baseline: %v", zoneMap)
	}
	if _, contestedPresent := zoneMap["ge-0/0/1.2"]; contestedPresent {
		t.Fatalf("contested ge-0/0/1.2 must not be bound in InterfaceZoneMap: %v", zoneMap)
	}

	// InterfaceZoneBindings must agree with InterfaceZoneMap on every row:
	baseRow := bindings["ge-0/0/1"]
	if baseRow.Zone != "trust" || baseRow.QuarantineKind != InterfaceZoneNotQuarantined {
		t.Fatalf("base row ge-0/0/1 = %+v, want Zone=trust NotQuarantined", baseRow)
	}
	u1Row := bindings["ge-0/0/1.1"]
	if u1Row.Zone != "trust" || u1Row.QuarantineKind != InterfaceZoneNotQuarantined {
		t.Fatalf("uncontested unit row ge-0/0/1.1 = %+v, want Zone=trust NotQuarantined", u1Row)
	}
	u2Row := bindings["ge-0/0/1.2"]
	if u2Row.Zone != "" || u2Row.QuarantineKind != InterfaceZoneQuarantinedDuplicateMembership {
		t.Fatalf("contested unit row ge-0/0/1.2 = %+v, want Zone=\"\" QuarantinedDuplicateMembership", u2Row)
	}
	if len(u2Row.Claimants) != 2 || u2Row.Claimants[0] != "trust" || u2Row.Claimants[1] != "untrust" {
		t.Fatalf("contested unit ge-0/0/1.2 Claimants = %v, want [trust untrust]", u2Row.Claimants)
	}
}
