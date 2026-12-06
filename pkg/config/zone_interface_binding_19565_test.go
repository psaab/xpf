package config

import (
	"reflect"
	"strings"
	"testing"
)

func compileLenient19565(t *testing.T, text string) *Config {
	t.Helper()
	tree, errs := NewParser(text).Parse()
	if len(errs) != 0 {
		t.Fatalf("Parse() errors = %v", errs)
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	return cfg
}

func TestInterfaceZoneBindingsDuplicateAndUnitSeparation19565(t *testing.T) {
	cfg := compileLenient19565(t, `
interfaces {
    ge-0/0/0 {
        unit 0 { family inet { address 10.0.0.1/24; } }
        unit 100 { vlan-id 100; family inet { address 10.0.100.1/24; } }
    }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}
security {
    zones {
        security-zone trust { interfaces [ ge-0/0/0.0 ge-0/0/0.100 ge-0/0/1 ge-0/0/9.0 ]; }
        security-zone untrust { interfaces [ ge-0/0/0.100 ge-0/0/1.0 ge-0/0/9.0 ]; }
    }
}
`)

	for iter := 0; iter < 50; iter++ {
		got := InterfaceZoneBindings(cfg)

		// ge-0/0/0.0 is only in trust; unit 100 conflict must NOT taint unit 0 row.
		u0 := got["ge-0/0/0"]
		if u0.Zone != "trust" || u0.QuarantineKind != InterfaceZoneNotQuarantined || len(u0.Claimants) != 0 || u0.Reason != "" {
			t.Fatalf("iter %d: ge-0/0/0 = %+v, want bound trust / not quarantined", iter, u0)
		}

		// ge-0/0/0.100 is claimed by trust and untrust.
		u100 := got["ge-0/0/0.100"]
		if u100.Zone != "" || u100.QuarantineKind != InterfaceZoneQuarantinedDuplicateMembership ||
			!reflect.DeepEqual(u100.Claimants, []string{"trust", "untrust"}) || u100.Reason == "" {
			t.Fatalf("iter %d: ge-0/0/0.100 = %+v, want duplicate membership [trust untrust]", iter, u100)
		}

		// Bare ge-0/0/1 vs ge-0/0/1.0 both collapse to ge-0/0/1 and conflict.
		bare := got["ge-0/0/1"]
		if bare.Zone != "" || bare.QuarantineKind != InterfaceZoneQuarantinedDuplicateMembership ||
			!reflect.DeepEqual(bare.Claimants, []string{"trust", "untrust"}) || bare.Reason == "" {
			t.Fatalf("iter %d: ge-0/0/1 = %+v, want duplicate membership [trust untrust]", iter, bare)
		}

		// Zone-only ge-0/0/9.0 (absent from cfg.Interfaces) still detects conflict.
		zoneOnly := got["ge-0/0/9"]
		if zoneOnly.Zone != "" || zoneOnly.QuarantineKind != InterfaceZoneQuarantinedDuplicateMembership ||
			!reflect.DeepEqual(zoneOnly.Claimants, []string{"trust", "untrust"}) || zoneOnly.Reason == "" {
			t.Fatalf("iter %d: zone-only ge-0/0/9 = %+v, want duplicate membership [trust untrust]", iter, zoneOnly)
		}

		// Unzoned ge-0/0/2 is absent from bindings (zero value = not quarantined, Zone="").
		if b, ok := got["ge-0/0/2"]; ok {
			t.Fatalf("iter %d: unzoned ge-0/0/2 unexpectedly present: %+v", iter, b)
		}
	}
}

func TestInterfaceZoneBindingsQuarantinedZoneCollisionPoisonAndReserved19565(t *testing.T) {
	if StableZoneID("zzq17760") != StableZoneID("zzq8100") {
		t.Fatal("test premise broken: zzq17760/zzq8100 no longer collide")
	}
	cfg := compileLenient19565(t, `
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
    ge-0/0/3 { unit 0 { family inet { address 10.0.3.1/24; } } }
    ge-0/0/4 { unit 0 { family inet { address 10.0.4.1/24; } } }
    ge-0/0/5 { unit 0 { family inet { address 10.0.5.1/24; } } }
}
security {
    zones {
        security-zone zzq17760 { interfaces [ ge-0/0/0.0 ]; }
        security-zone zzq8100 { interfaces [ ge-0/0/1.0 ge-0/0/4.0 ]; }
        security-zone poisoned {
            unknown-enforcement-knob 1;
            interfaces [ ge-0/0/2.0 ge-0/0/3.0 ];
        }
        security-zone trust { interfaces [ ge-0/0/3.0 ge-0/0/4.0 ]; }
        security-zone junos-host { interfaces [ ge-0/0/5.0 ]; }
    }
}
`)

	for iter := 0; iter < 50; iter++ {
		got := InterfaceZoneBindings(cfg)

		// Survivor binds cleanly.
		if b := got["ge-0/0/0"]; b.Zone != "zzq17760" || b.QuarantineKind != InterfaceZoneNotQuarantined {
			t.Fatalf("iter %d: survivor ge-0/0/0 = %+v, want bound zzq17760", iter, b)
		}

		// Collision loser is quarantined and unbound; reason names survivor.
		loser := got["ge-0/0/1"]
		if loser.Zone != "" || loser.QuarantineKind != InterfaceZoneQuarantinedZone ||
			!reflect.DeepEqual(loser.Claimants, []string{"zzq8100"}) ||
			!strings.Contains(loser.Reason, "zzq17760") {
			t.Fatalf("iter %d: collision-loser ge-0/0/1 = %+v, want quarantined_zone [zzq8100] naming zzq17760", iter, loser)
		}

		// Sole poisoned-zone interface reports quarantined_zone via retained DroppedEnforcementInterfaces.
		poisonOnly := got["ge-0/0/2"]
		if poisonOnly.Zone != "" || poisonOnly.QuarantineKind != InterfaceZoneQuarantinedZone ||
			!reflect.DeepEqual(poisonOnly.Claimants, []string{"poisoned"}) ||
			!strings.Contains(poisonOnly.Reason, "DroppedEnforcementChild") {
			t.Fatalf("iter %d: poisoned ge-0/0/2 = %+v, want quarantined_zone [poisoned]", iter, poisonOnly)
		}

		// Interface claimed by poisoned zone + healthy trust is duplicate-membership quarantined.
		poisonContested := got["ge-0/0/3"]
		if poisonContested.Zone != "" || poisonContested.QuarantineKind != InterfaceZoneQuarantinedDuplicateMembership ||
			!reflect.DeepEqual(poisonContested.Claimants, []string{"poisoned", "trust"}) || poisonContested.Reason == "" {
			t.Fatalf("iter %d: poisoned-contested ge-0/0/3 = %+v, want duplicate_membership [poisoned trust]", iter, poisonContested)
		}

		// Interface claimed by healthy trust + collision-loser zzq8100 binds to trust (matches dataplane).
		if b := got["ge-0/0/4"]; b.Zone != "trust" || b.QuarantineKind != InterfaceZoneNotQuarantined {
			t.Fatalf("iter %d: healthy+collision-loser ge-0/0/4 = %+v, want bound trust", iter, b)
		}

		// Reserved context zone name is quarantined.
		reserved := got["ge-0/0/5"]
		if reserved.Zone != "" || reserved.QuarantineKind != InterfaceZoneQuarantinedZone ||
			!reflect.DeepEqual(reserved.Claimants, []string{"junos-host"}) ||
			!strings.Contains(reserved.Reason, "reserved") {
			t.Fatalf("iter %d: reserved ge-0/0/5 = %+v, want quarantined_zone [junos-host]", iter, reserved)
		}
	}
}

func TestInterfaceZoneBindingsNilSafe19565(t *testing.T) {
	if got := InterfaceZoneBindings(nil); got != nil {
		t.Fatalf("InterfaceZoneBindings(nil) = %+v, want nil", got)
	}
	cfg := &Config{
		Security: SecurityConfig{
			Zones: map[string]*ZoneConfig{
				"nil-zone": nil,
				"trust":    {Name: "trust", Interfaces: []string{"ge-0/0/0.0"}},
			},
		},
	}
	got := InterfaceZoneBindings(cfg)
	if b := got["ge-0/0/0"]; b.Zone != "trust" || b.QuarantineKind != InterfaceZoneNotQuarantined {
		t.Fatalf("nil-zone sibling ge-0/0/0 = %+v, want bound trust", b)
	}
}

func TestInterfaceZoneBindingsCollisionLoserBareAndHealthyBareFanDown19565(t *testing.T) {
	if StableZoneID("zzq17760") != StableZoneID("zzq8100") {
		t.Fatal("test premise broken: zzq17760/zzq8100 no longer collide")
	}

	// Case 1 (Seat 1 MAJOR-1): collision-loser bare ref must NOT fan into
	// unit 100's duplicate conflict and taint live unit-0 trust binding.
	cfgLoserBare := compileLenient19565(t, `
interfaces {
    ge-0/0/0 {
        unit 0 { family inet { address 10.0.0.1/24; } }
        unit 100 { vlan-id 100; family inet { address 10.0.100.1/24; } }
    }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
security {
    zones {
        security-zone trust { interfaces [ ge-0/0/0.0 ge-0/0/0.100 ]; }
        security-zone untrust { interfaces [ ge-0/0/0.100 ]; }
        security-zone zzq17760 { interfaces [ ge-0/0/1.0 ]; }
        security-zone zzq8100 { interfaces [ ge-0/0/0 ]; }
    }
}
`)
	for iter := 0; iter < 50; iter++ {
		got := InterfaceZoneBindings(cfgLoserBare)
		u0 := got["ge-0/0/0"]
		if u0.Zone != "trust" || u0.QuarantineKind != InterfaceZoneNotQuarantined ||
			len(u0.Claimants) != 0 || u0.Reason != "" {
			t.Fatalf("iter %d: collision-loser bare ref tainted unit-0 ge-0/0/0 = %+v, want trust / not_quarantined", iter, u0)
		}
		u100 := got["ge-0/0/0.100"]
		if u100.Zone != "" || u100.QuarantineKind != InterfaceZoneQuarantinedDuplicateMembership ||
			!reflect.DeepEqual(u100.Claimants, []string{"trust", "untrust"}) {
			t.Fatalf("iter %d: ge-0/0/0.100 = %+v, want duplicate_membership [trust untrust]", iter, u100)
		}
	}

	// Case 2 (Seat 1 MAJOR-2): healthy bare ref fans down onto configured unit
	// rows, outranking a non-poisoned collision-loser's claim on unit 100
	// (matching InterfaceZoneMap / authoredZoneRefs).
	cfgHealthyBare := compileLenient19565(t, `
interfaces {
    ge-0/0/0 {
        unit 0 { family inet { address 10.0.0.1/24; } }
        unit 100 { vlan-id 100; family inet { address 10.0.100.1/24; } }
    }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
security {
    zones {
        security-zone trust { interfaces [ ge-0/0/0 ]; }
        security-zone zzq17760 { interfaces [ ge-0/0/1.0 ]; }
        security-zone zzq8100 { interfaces [ ge-0/0/0.100 ]; }
    }
}
`)
	for iter := 0; iter < 50; iter++ {
		got := InterfaceZoneBindings(cfgHealthyBare)
		for _, row := range []string{"ge-0/0/0", "ge-0/0/0.100"} {
			b := got[row]
			if b.Zone != "trust" || b.QuarantineKind != InterfaceZoneNotQuarantined ||
				len(b.Claimants) != 0 || b.Reason != "" {
				t.Fatalf("iter %d: healthy bare fan-down %s = %+v, want trust / not_quarantined", iter, row, b)
			}
		}
	}

	// Case 3 (Seat 1 MINOR-3 + Seat 2 MINOR-2): zero-padded unit ref
	// canonicalization ("ge-0/0/0.0100" -> "ge-0/0/0.100") and multi-quarantined-
	// zone joined reasons.
	cfgZeroPadAndMultiQ := compileLenient19565(t, `
interfaces {
    ge-0/0/0 {
        unit 100 { vlan-id 100; family inet { address 10.0.100.1/24; } }
    }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}
security {
    zones {
        security-zone trust { interfaces [ ge-0/0/0.0100 ]; }
        security-zone zzq17760 { interfaces [ ge-0/0/1.0 ]; }
        security-zone zzq8100 { interfaces [ ge-0/0/2.0 ]; }
        security-zone poisoned {
            unknown-enforcement-knob 1;
            interfaces [ ge-0/0/2.0 ];
        }
    }
}
`)
	if got := CanonicalInterfaceRowName(cfgZeroPadAndMultiQ, "ge-0/0/0.0100"); got != "ge-0/0/0.100" {
		t.Fatalf("CanonicalInterfaceRowName(ge-0/0/0.0100) = %q, want ge-0/0/0.100", got)
	}
	got := InterfaceZoneBindings(cfgZeroPadAndMultiQ)
	if b := got["ge-0/0/0.100"]; b.Zone != "trust" || b.QuarantineKind != InterfaceZoneNotQuarantined {
		t.Fatalf("zero-padded ge-0/0/0.100 = %+v, want trust / not_quarantined", b)
	}
	multiQ := got["ge-0/0/2"]
	if multiQ.Zone != "" || multiQ.QuarantineKind != InterfaceZoneQuarantinedZone ||
		!reflect.DeepEqual(multiQ.Claimants, []string{"poisoned", "zzq8100"}) ||
		!strings.Contains(multiQ.Reason, "DroppedEnforcementChild") ||
		!strings.Contains(multiQ.Reason, "zzq17760") {
		t.Fatalf("multi-quarantined ge-0/0/2 = %+v, want both poisoned and zzq8100 reasons", multiQ)
	}
}
