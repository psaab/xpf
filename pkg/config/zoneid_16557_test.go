package config

import (
	"fmt"
	"strings"
	"testing"
)

// #16557 acceptance: the former u16 collision pairs commit under the u32 fold.
func TestZoneID16557FormerCollisionPairsCommit(t *testing.T) {
	for _, pair := range [][2]string{{"vlan163", "vlan364"}, {"zone109", "zone237"}} {
		if StableZoneID(pair[0]) == StableZoneID(pair[1]) {
			t.Fatalf("premise: %q/%q still collide under u32 fold", pair[0], pair[1])
		}
		tree := buildTree(t, []string{
			"set security zones security-zone " + pair[0],
			"set security zones security-zone " + pair[1],
		})
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("pair %v strict commit rejected: %v", pair, err)
		}
		if len(cfg.Security.Zones) != 2 {
			t.Fatalf("pair %v zones = %d, want 2", pair, len(cfg.Security.Zones))
		}
	}
}

// #16557: ids are stable across unrelated add/remove.
func TestZoneID16557StableAcrossUnrelatedAddRemove(t *testing.T) {
	before := StableZoneID("vlan163")
	tree := buildTree(t, []string{
		"set security zones security-zone aaa-unrelated",
		"set security zones security-zone vlan163",
		"set security zones security-zone vlan364",
		"set security zones security-zone zzz-unrelated",
	})
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if cfg.Security.Zones["vlan163"] == nil {
		t.Fatal("vlan163 missing")
	}
	if got := StableZoneID("vlan163"); got != before {
		t.Fatalf("StableZoneID changed with unrelated zones: %d != %d", got, before)
	}
}

// #16557 residual: a single-fold u32 collision is still strict-rejected and
// lenient-quarantined (zzq17760/zzq8100 both fold to 1679679597).
func TestZoneID16557ResidualCollisionGate(t *testing.T) {
	if StableZoneID("zzq17760") != 1679679597 || StableZoneID("zzq8100") != 1679679597 {
		t.Fatalf("premise: residual pair no longer collides: %d/%d", StableZoneID("zzq17760"), StableZoneID("zzq8100"))
	}
	tree := buildTree(t, []string{
		"set security zones security-zone zzq17760",
		"set security zones security-zone zzq8100",
	})
	if _, err := CompileConfig(tree); err == nil || !strings.Contains(err.Error(), "collision") {
		t.Fatalf("strict residual collision not rejected: %v", err)
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("lenient residual collision bricked: %v", err)
	}
	found := false
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "QUARANTINED") {
			found = true
		}
	}
	if !found {
		t.Fatalf("lenient warning missing QUARANTINED: %v", cfg.Warnings)
	}
	q := QuarantinedZoneNames([]string{"zzq8100", "zzq17760"})
	if _, ok := q["zzq8100"]; !ok {
		t.Fatalf("later-sorting zzq8100 not quarantined: %v", q)
	}
	_ = fmt.Sprintf
}

func TestSurvivorZoneNames16Canonical19506(t *testing.T) {
	if StableZoneID("zzq17760") != StableZoneID("zzq8100") {
		t.Fatal("premise: zzq17760/zzq8100 no longer collide")
	}
	collidingID := StableZoneID("zzq17760")
	trustID := StableZoneID("trust")
	cfg := &Config{
		Security: SecurityConfig{
			Zones: map[string]*ZoneConfig{
				"alpha":    {Name: "alpha"},
				"beta":     {Name: "beta"},
				"gamma":    {Name: "gamma"},
				"lowzero":  {Name: "lowzero"},
				"rawzero":  {Name: "rawzero"},
				"trust":    {Name: "trust"},
				"zzq17760": {Name: "zzq17760"},
				"zzq8100":  {Name: "zzq8100"},
			},
		},
	}
	zoneIDs := map[string]uint32{
		"beta":     0x00011234,
		"alpha":    0x00021234,
		"gamma":    0x00031234,
		"lowzero":  0x00010000,
		"rawzero":  0,
		"trust":    trustID,
		"zzq17760": collidingID,
		"zzq8100":  collidingID,
	}
	for i := range 200 {
		got := SurvivorZoneNames16(zoneIDs, cfg)
		if got[0x1234] != "alpha" {
			t.Fatalf("iter %d: alias 0x1234 = %q, want sorted-first \"alpha\"", i, got[0x1234])
		}
		if name, ok := got[0]; ok {
			t.Fatalf("iter %d: key 0 mapped to %q, want absent", i, name)
		}
		if got[uint16(trustID)] != "trust" {
			t.Fatalf("iter %d: trust = %q, want \"trust\"", i, got[uint16(trustID)])
		}
		if got[uint16(collidingID)] != "zzq17760" {
			t.Fatalf("iter %d: colliding survivor = %q, want \"zzq17760\"", i, got[uint16(collidingID)])
		}
	}
}

func TestResolveSessionZoneFilter19351(t *testing.T) {
	trustID := StableZoneID("trust")
	cfg := &Config{
		Interfaces: InterfacesConfig{
			Interfaces: map[string]*InterfaceConfig{
				"eth0.10": {Name: "eth0.10", Units: map[int]*InterfaceUnit{0: {Number: 0}, 20: {Number: 20, VlanID: 20}}},
			},
		},
		Security: SecurityConfig{
			Zones: map[string]*ZoneConfig{
				"trust":   {Name: "trust", Interfaces: []string{"ge-0/0/0.0"}},
				"alpha":   {Name: "alpha", Interfaces: []string{"ge-0/0/1.0", "shared0.0", "ge-0/0/5", "ge-0/0/6.010", "ge-0/0/3.0"}},
				"beta":    {Name: "beta", Interfaces: []string{"ge-0/0/2.0", "shared0.0", "ge-0/0/5.20", "ge-0/0/6.10", "ge-0/0/3.20"}},
				"lowzero": {Name: "lowzero", Interfaces: []string{"ge-0/0/4.0"}},
			},
		},
	}
	zoneIDs := map[string]uint32{
		"trust":   trustID,
		"alpha":   0x0001_1234,
		"beta":    0x0002_1234,
		"lowzero": 0x0002_0000,
	}

	// Wildcard 0.
	if r := ResolveSessionZoneFilter(0, zoneIDs, cfg); r.Active || !r.Valid {
		t.Fatalf("zone 0: %+v, want Active=false Valid=true", r)
	}
	// Reserved band rejected.
	for _, reserved := range []uint32{ZoneIDReservedMin, 0xFFFFFFFF} {
		if r := ResolveSessionZoneFilter(reserved, zoneIDs, cfg); !r.Active || r.Valid {
			t.Fatalf("reserved zone %d: %+v, want Valid=false", reserved, r)
		}
	}
	// Exact u32 > 65535 without collision.
	if r := ResolveSessionZoneFilter(trustID, zoneIDs, cfg); !r.Active || !r.Valid || r.FullID != trustID || r.WireID != uint16(trustID) || r.Ambiguous16 {
		t.Fatalf("trust: %+v, want Valid=true Ambiguous16=false", r)
	}
	// Unknown u32 > 65535 (including low-16 alias of trust) rejected.
	if r := ResolveSessionZoneFilter(trustID^0x0001_0000, zoneIDs, cfg); !r.Active || r.Valid {
		t.Fatalf("unknown u32 sharing low-16: %+v, want Valid=false", r)
	}
	if r := ResolveSessionZoneFilter(65536, zoneIDs, cfg); !r.Active || r.Valid {
		t.Fatalf("unknown 65536: %+v, want Valid=false", r)
	}
	// Colliding low-16 surviving zones: Ambiguous16=true; exact duplicate
	// ("shared0.0"), parent-vs-unit ("ge-0/0/5" vs "ge-0/0/5.20"), and
	// leading-zero duplicate ("ge-0/0/6.010" vs "ge-0/0/6.10") are all stripped,
	// while disjoint sibling explicit units ("ge-0/0/3.0" vs "ge-0/0/3.20") stay.
	rA := ResolveSessionZoneFilter(0x0001_1234, zoneIDs, cfg)
	if !rA.Valid || !rA.Ambiguous16 || len(rA.TargetIfaces) != 2 || rA.TargetIfaces[0] != "ge-0/0/1.0" || rA.TargetIfaces[1] != "ge-0/0/3.0" {
		t.Fatalf("alpha colliding resolution = %+v, want Ambiguous16=true TargetIfaces=[ge-0/0/1.0 ge-0/0/3.0]", rA)
	}
	rB := ResolveSessionZoneFilter(0x0002_1234, zoneIDs, cfg)
	if !rB.Valid || !rB.Ambiguous16 || len(rB.TargetIfaces) != 2 || rB.TargetIfaces[0] != "ge-0/0/2.0" || rB.TargetIfaces[1] != "ge-0/0/3.20" {
		t.Fatalf("beta colliding resolution = %+v, want Ambiguous16=true TargetIfaces=[ge-0/0/2.0 ge-0/0/3.20]", rB)
	}
	// Parent vs explicit unit-0 ("ge-0/0/7" vs "ge-0/0/7.0") must also overlap and strip.
	cfgParentUnit0 := &Config{
		Security: SecurityConfig{
			Zones: map[string]*ZoneConfig{
				"alpha": {Name: "alpha", Interfaces: []string{"ge-0/0/7"}},
				"beta":  {Name: "beta", Interfaces: []string{"ge-0/0/7.0"}},
			},
		},
	}
	if r := ResolveSessionZoneFilter(0x0001_1234, map[string]uint32{"alpha": 0x0001_1234, "beta": 0x0002_1234}, cfgParentUnit0); len(r.TargetIfaces) != 0 {
		t.Fatalf("parent ge-0/0/7 vs unit-0 ge-0/0/7.0: TargetIfaces=%v, want empty", r.TargetIfaces)
	}
	// Low-16 == 0 surviving zone: Valid=true, Ambiguous16=true, WireID=0.
	rZ := ResolveSessionZoneFilter(0x0002_0000, zoneIDs, cfg)
	if !rZ.Valid || !rZ.Ambiguous16 || rZ.WireID != 0 || len(rZ.TargetIfaces) != 1 || rZ.TargetIfaces[0] != "ge-0/0/4.0" {
		t.Fatalf("lowzero resolution = %+v, want Valid=true Ambiguous16=true WireID=0 TargetIfaces=[ge-0/0/4.0]", rZ)
	}
	// Legacy u16 ID: non-colliding succeeds unambiguously; colliding fails closed.
	if r := ResolveSessionZoneFilter(77, zoneIDs, cfg); !r.Valid || r.Ambiguous16 || r.WireID != 77 {
		t.Fatalf("legacy u16 77 = %+v, want Valid=true Ambiguous16=false WireID=77", r)
	}
	if r := ResolveSessionZoneFilter(0x1234, zoneIDs, cfg); !r.Valid || !r.Ambiguous16 || len(r.TargetIfaces) != 0 {
		t.Fatalf("ambiguous legacy u16 0x1234 = %+v, want Ambiguous16=true empty TargetIfaces", r)
	}

	// Trunk untagged unit-0 bare name must NOT match sibling tagged VLAN unit.
	if ZoneMemberMatchesSessionIface([]string{"ge-0/0/0.20"}, "ge-0/0/0") {
		t.Fatalf("bare untagged unit 0 matched sibling ge-0/0/0.20")
	}
	if !ZoneMemberMatchesSessionIface([]string{"ge-0/0/0.0"}, "ge-0/0/0") {
		t.Fatalf("bare untagged unit 0 did not match ge-0/0/0.0")
	}
	if !ZoneMemberMatchesSessionIface([]string{"ge-0/0/0"}, "ge-0/0/0.20") {
		t.Fatalf("parent member ge-0/0/0 did not match ge-0/0/0.20")
	}
	// Declared dotted interface name (e.g. "eth0.10") untagged unit-0 matches
	// "eth0.10.0" without cross-matching sibling "eth0.10.20".
	if !ZoneMemberMatchesSessionIface([]string{"eth0.10.0"}, "eth0.10") {
		t.Fatalf("declared dotted untagged unit 0 eth0.10 did not match eth0.10.0")
	}
	if ZoneMemberMatchesSessionIface([]string{"eth0.10.20"}, "eth0.10") {
		t.Fatalf("declared dotted untagged unit 0 eth0.10 cross-matched sibling eth0.10.20")
	}
	if !ZoneMemberMatchesSessionIface([]string{"eth0.10"}, "eth0.10.20") {
		t.Fatalf("declared dotted parent eth0.10 did not match eth0.10.20")
	}
}
