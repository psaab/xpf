package config

import (
	"strings"
	"testing"
)

// #19256: unit-level output-traffic-control-profile was silently overridden by
// interface-level direct shaping-rate/scheduler-map because
// applyCoSInterfaceLevelBindings ran before resolveCoSTrafficControlProfiles.
// Every test below pins per-knob Junos precedence:
//
//	unit direct > unit profile > interface-level direct > interface-level profile
//
// along with the #hb166 G-10 coupled (rate, burst) invariant,
// warnShapingPercentInert, cosUnitRefsResolve, and interface-range / reth /
// apply-groups interactions.

func baseCoSPrecedenceLines19256() []string {
	return []string{
		"set class-of-service forwarding-classes queue 0 best-effort",
		"set class-of-service schedulers be-sched transmit-rate 5g",
		"set class-of-service scheduler-maps SM-PORT forwarding-class best-effort scheduler be-sched",
		"set class-of-service scheduler-maps SM-CUST forwarding-class best-effort scheduler be-sched",
		"set class-of-service scheduler-maps SM-UNIT forwarding-class best-effort scheduler be-sched",
		"set system dataplane-type userspace",
	}
}

// Acceptance test for #19256: interface-level shaping-rate 1g burst-size 200k +
// scheduler-map SM-PORT alongside unit 50 output-traffic-control-profile
// CUST-10M (10m + SM-CUST) and sibling unit 80 with no unit CoS binding.
func TestCoSUnitProfileBeatsInterfaceLevelDirectKnobs19256(t *testing.T) {
	lines := append(baseCoSPrecedenceLines19256(),
		"set interfaces ge-0/0/2 vlan-tagging",
		"set interfaces ge-0/0/2 unit 50 vlan-id 50",
		"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
		"set interfaces ge-0/0/2 unit 80 vlan-id 80",
		"set interfaces ge-0/0/2 unit 80 family inet address 172.16.80.1/24",
		"set class-of-service traffic-control-profiles CUST-10M shaping-rate 10m",
		"set class-of-service traffic-control-profiles CUST-10M scheduler-map SM-CUST",
		"set class-of-service interfaces ge-0/0/2 shaping-rate 1g burst-size 200k",
		"set class-of-service interfaces ge-0/0/2 scheduler-map SM-PORT",
		"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile CUST-10M",
	)
	cfg := compileSetStrict(t, lines...)

	iface := cfg.ClassOfService.Interfaces["ge-0/0/2"]
	if iface == nil {
		t.Fatal("expected ge-0/0/2 CoS interface")
	}

	u50 := iface.Units[50]
	if u50 == nil {
		t.Fatal("expected ge-0/0/2 unit 50 CoS binding")
	}
	if got, want := u50.ShapingRateBytes, uint64(1_250_000); got != want {
		t.Fatalf("unit 50 ShapingRateBytes = %d, want %d (unit profile 10m must beat port 1g)", got, want)
	}
	if got, want := u50.SchedulerMap, "SM-CUST"; got != want {
		t.Fatalf("unit 50 SchedulerMap = %q, want %q (unit profile must beat port SM-PORT)", got, want)
	}
	if u50.BurstSizeBytes != 0 {
		t.Fatalf("unit 50 BurstSizeBytes = %d, want 0 (must not leak port burst-size onto unit profile rate, #hb166 G-10)", u50.BurstSizeBytes)
	}
	if got, want := u50.OutputTrafficControlProfile, "CUST-10M"; got != want {
		t.Fatalf("unit 50 OutputTrafficControlProfile = %q, want %q", got, want)
	}

	u80 := iface.Units[80]
	if u80 == nil {
		t.Fatal("expected ge-0/0/2 unit 80 to inherit interface-level CoS")
	}
	if got, want := u80.ShapingRateBytes, uint64(125_000_000); got != want {
		t.Fatalf("unit 80 ShapingRateBytes = %d, want %d (must inherit port 1g)", got, want)
	}
	if got, want := u80.BurstSizeBytes, parseBurstSizeLimit("200k"); got != want {
		t.Fatalf("unit 80 BurstSizeBytes = %d, want %d (must inherit port 200k burst with port rate)", got, want)
	}
	if got, want := u80.SchedulerMap, "SM-PORT"; got != want {
		t.Fatalf("unit 80 SchedulerMap = %q, want %q (must inherit port SM-PORT)", got, want)
	}
}

// Combination (a): partial unit profiles (rate-only, map-only, percent with
// speed, percent without speed) combined with interface-level direct knobs.
func TestCoSUnitPartialProfilesWithInterfaceLevelDirectKnobs19256(t *testing.T) {
	t.Run("rate-only unit profile inherits port scheduler-map without leaking port burst", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces ge-0/0/2 vlan-tagging",
			"set interfaces ge-0/0/2 unit 50 vlan-id 50",
			"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
			"set class-of-service traffic-control-profiles RATE-ONLY shaping-rate 10m",
			"set class-of-service interfaces ge-0/0/2 shaping-rate 1g burst-size 200k",
			"set class-of-service interfaces ge-0/0/2 scheduler-map SM-PORT",
			"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile RATE-ONLY",
		)
		cfg := compileSetStrict(t, lines...)
		u50 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[50]
		if got, want := u50.ShapingRateBytes, uint64(1_250_000); got != want {
			t.Fatalf("ShapingRateBytes = %d, want %d", got, want)
		}
		if u50.BurstSizeBytes != 0 {
			t.Fatalf("BurstSizeBytes = %d, want 0 (#hb166 G-10)", u50.BurstSizeBytes)
		}
		if got, want := u50.SchedulerMap, "SM-PORT"; got != want {
			t.Fatalf("SchedulerMap = %q, want %q (unset knob must inherit interface-level direct)", got, want)
		}
	})

	t.Run("map-only unit profile inherits port rate and burst as coupled pair", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces ge-0/0/2 vlan-tagging",
			"set interfaces ge-0/0/2 unit 50 vlan-id 50",
			"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
			"set class-of-service traffic-control-profiles MAP-ONLY scheduler-map SM-CUST",
			"set class-of-service interfaces ge-0/0/2 shaping-rate 1g burst-size 200k",
			"set class-of-service interfaces ge-0/0/2 scheduler-map SM-PORT",
			"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile MAP-ONLY",
		)
		cfg := compileSetStrict(t, lines...)
		u50 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[50]
		if got, want := u50.ShapingRateBytes, uint64(125_000_000); got != want {
			t.Fatalf("ShapingRateBytes = %d, want %d (must inherit port 1g)", got, want)
		}
		if got, want := u50.BurstSizeBytes, parseBurstSizeLimit("200k"); got != want {
			t.Fatalf("BurstSizeBytes = %d, want %d (coupled rate+burst must inherit together)", got, want)
		}
		if got, want := u50.SchedulerMap, "SM-CUST"; got != want {
			t.Fatalf("SchedulerMap = %q, want %q", got, want)
		}
	})

	t.Run("percent unit profile with interface speed resolves and beats port rate without burst leak", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces ge-0/0/2 speed 10g",
			"set interfaces ge-0/0/2 vlan-tagging",
			"set interfaces ge-0/0/2 unit 50 vlan-id 50",
			"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
			"set class-of-service traffic-control-profiles PCT-50 shaping-rate percent 50",
			"set class-of-service interfaces ge-0/0/2 shaping-rate 1g burst-size 200k",
			"set class-of-service interfaces ge-0/0/2 scheduler-map SM-PORT",
			"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile PCT-50",
		)
		cfg := compileSetStrict(t, lines...)
		u50 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[50]
		// 50% of 10g = 5g = 625_000_000 bytes/sec.
		if got, want := u50.ShapingRateBytes, uint64(625_000_000); got != want {
			t.Fatalf("ShapingRateBytes = %d, want %d (50%% of 10g)", got, want)
		}
		if u50.BurstSizeBytes != 0 {
			t.Fatalf("BurstSizeBytes = %d, want 0 (#hb166 G-10)", u50.BurstSizeBytes)
		}
		if got, want := u50.SchedulerMap, "SM-PORT"; got != want {
			t.Fatalf("SchedulerMap = %q, want %q", got, want)
		}
		if hasWarningContaining(ValidateConfig(cfg), "shaping-rate percent") {
			t.Fatalf("resolved percent profile must not emit inert warning, got %v", ValidateConfig(cfg))
		}
	})

	t.Run("percent unit profile on speedless interface does not inherit port rate/burst and still warns", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces ge-0/0/2 vlan-tagging",
			"set interfaces ge-0/0/2 unit 50 vlan-id 50",
			"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
			"set class-of-service traffic-control-profiles PCT-50 shaping-rate percent 50",
			"set class-of-service interfaces ge-0/0/2 shaping-rate 1g burst-size 200k",
			"set class-of-service interfaces ge-0/0/2 scheduler-map SM-PORT",
			"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile PCT-50",
		)
		cfg := compileSetStrict(t, lines...)
		u50 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[50]
		if u50.ShapingRateBytes != 0 {
			t.Fatalf("ShapingRateBytes = %d, want 0 (port rate must not silently override unit percent profile)", u50.ShapingRateBytes)
		}
		if u50.BurstSizeBytes != 0 {
			t.Fatalf("BurstSizeBytes = %d, want 0 (port burst must not leak onto unit percent profile)", u50.BurstSizeBytes)
		}
		if got, want := u50.SchedulerMap, "SM-PORT"; got != want {
			t.Fatalf("SchedulerMap = %q, want %q (unset scheduler-map still inherits port)", got, want)
		}
		warnings := ValidateConfig(cfg)
		if !hasWarningContaining(warnings, "shaping-rate percent 50%") || !hasWarningContaining(warnings, "no configured speed/bandwidth") {
			t.Fatalf("expected warnShapingPercentInert advisory for unresolved unit percent profile, got %v", warnings)
		}
	})
}

// Combination (b): unit-level direct knob + unit-level profile (+ interface-level direct).
func TestCoSUnitDirectBeatsUnitProfileAndInterfaceLevel19256(t *testing.T) {
	lines := append(baseCoSPrecedenceLines19256(),
		"set interfaces ge-0/0/2 vlan-tagging",
		"set interfaces ge-0/0/2 unit 50 vlan-id 50",
		"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
		"set interfaces ge-0/0/2 unit 60 vlan-id 60",
		"set interfaces ge-0/0/2 unit 60 family inet address 172.16.60.1/24",
		"set class-of-service traffic-control-profiles CUST-10M shaping-rate 10m",
		"set class-of-service traffic-control-profiles CUST-10M scheduler-map SM-CUST",
		"set class-of-service interfaces ge-0/0/2 shaping-rate 1g burst-size 200k",
		"set class-of-service interfaces ge-0/0/2 scheduler-map SM-PORT",
		// Unit 50: direct rate+burst wins over unit profile; unit profile wins scheduler-map over port.
		"set class-of-service interfaces ge-0/0/2 unit 50 shaping-rate 20m burst-size 64k",
		"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile CUST-10M",
		// Unit 60: direct scheduler-map wins over unit profile; unit profile wins rate over port (no burst leak).
		"set class-of-service interfaces ge-0/0/2 unit 60 scheduler-map SM-UNIT",
		"set class-of-service interfaces ge-0/0/2 unit 60 output-traffic-control-profile CUST-10M",
	)
	cfg := compileSetStrict(t, lines...)

	u50 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[50]
	if got, want := u50.ShapingRateBytes, parseBandwidthLimit("20m"); got != want {
		t.Fatalf("unit 50 ShapingRateBytes = %d, want %d (unit direct > unit profile)", got, want)
	}
	if got, want := u50.BurstSizeBytes, parseBurstSizeLimit("64k"); got != want {
		t.Fatalf("unit 50 BurstSizeBytes = %d, want %d", got, want)
	}
	if got, want := u50.SchedulerMap, "SM-CUST"; got != want {
		t.Fatalf("unit 50 SchedulerMap = %q, want %q (unit profile > level direct)", got, want)
	}

	u60 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[60]
	if got, want := u60.ShapingRateBytes, parseBandwidthLimit("10m"); got != want {
		t.Fatalf("unit 60 ShapingRateBytes = %d, want %d (unit profile > level direct)", got, want)
	}
	if u60.BurstSizeBytes != 0 {
		t.Fatalf("unit 60 BurstSizeBytes = %d, want 0 (#hb166 G-10)", u60.BurstSizeBytes)
	}
	if got, want := u60.SchedulerMap, "SM-UNIT"; got != want {
		t.Fatalf("unit 60 SchedulerMap = %q, want %q (unit direct > unit profile)", got, want)
	}
}

// Combinations (c), (d), (e): interface-level profile inheritance, interface-level
// direct beating interface-level profile, and unit-level profile beating
// interface-level profile.
func TestCoSInterfaceLevelProfilePrecedence19256(t *testing.T) {
	t.Run("(c) interface-level profile inherited by units with no unit CoS", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces ge-0/0/2 vlan-tagging",
			"set interfaces ge-0/0/2 unit 50 vlan-id 50",
			"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
			"set interfaces ge-0/0/2 unit 80 vlan-id 80",
			"set interfaces ge-0/0/2 unit 80 family inet address 172.16.80.1/24",
			"set class-of-service traffic-control-profiles PORT-TCP shaping-rate 1g",
			"set class-of-service traffic-control-profiles PORT-TCP scheduler-map SM-PORT",
			"set class-of-service interfaces ge-0/0/2 output-traffic-control-profile PORT-TCP",
		)
		cfg := compileSetStrict(t, lines...)
		for _, unitNum := range []int{50, 80} {
			u := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[unitNum]
			if u == nil {
				t.Fatalf("unit %d missing", unitNum)
			}
			if got, want := u.ShapingRateBytes, parseBandwidthLimit("1g"); got != want {
				t.Fatalf("unit %d ShapingRateBytes = %d, want %d", unitNum, got, want)
			}
			if got, want := u.SchedulerMap, "SM-PORT"; got != want {
				t.Fatalf("unit %d SchedulerMap = %q, want %q", unitNum, got, want)
			}
			if got, want := u.OutputTrafficControlProfile, "PORT-TCP"; got != want {
				t.Fatalf("unit %d OutputTrafficControlProfile = %q, want %q", unitNum, got, want)
			}
		}
	})

	t.Run("(d) interface-level direct beats interface-level profile and folds into units", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces ge-0/0/2 vlan-tagging",
			"set interfaces ge-0/0/2 unit 50 vlan-id 50",
			"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
			"set interfaces ge-0/0/2 unit 80 vlan-id 80",
			"set interfaces ge-0/0/2 unit 80 family inet address 172.16.80.1/24",
			"set class-of-service traffic-control-profiles PORT-TCP shaping-rate 1g",
			"set class-of-service traffic-control-profiles PORT-TCP scheduler-map SM-PORT",
			"set class-of-service traffic-control-profiles CUST-RATE shaping-rate 10m",
			"set class-of-service interfaces ge-0/0/2 output-traffic-control-profile PORT-TCP",
			"set class-of-service interfaces ge-0/0/2 shaping-rate 500m burst-size 100k",
			"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile CUST-RATE",
		)
		cfg := compileSetStrict(t, lines...)

		// Unit 80 inherits interface-level direct rate+burst and interface-level profile scheduler-map.
		u80 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[80]
		if got, want := u80.ShapingRateBytes, parseBandwidthLimit("500m"); got != want {
			t.Fatalf("unit 80 ShapingRateBytes = %d, want %d (level direct > level profile)", got, want)
		}
		if got, want := u80.BurstSizeBytes, parseBurstSizeLimit("100k"); got != want {
			t.Fatalf("unit 80 BurstSizeBytes = %d, want %d", got, want)
		}
		if got, want := u80.SchedulerMap, "SM-PORT"; got != want {
			t.Fatalf("unit 80 SchedulerMap = %q, want %q (from level profile)", got, want)
		}

		// Unit 50 keeps its profile rate, drops level burst, and inherits level profile scheduler-map.
		u50 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[50]
		if got, want := u50.ShapingRateBytes, parseBandwidthLimit("10m"); got != want {
			t.Fatalf("unit 50 ShapingRateBytes = %d, want %d (unit profile > level direct)", got, want)
		}
		if u50.BurstSizeBytes != 0 {
			t.Fatalf("unit 50 BurstSizeBytes = %d, want 0 (#hb166 G-10)", u50.BurstSizeBytes)
		}
		if got, want := u50.SchedulerMap, "SM-PORT"; got != want {
			t.Fatalf("unit 50 SchedulerMap = %q, want %q (inherited from level profile)", got, want)
		}
	})

	t.Run("(e) unit-level profile beats interface-level profile per knob", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces ge-0/0/2 vlan-tagging",
			"set interfaces ge-0/0/2 unit 50 vlan-id 50",
			"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
			"set interfaces ge-0/0/2 unit 60 vlan-id 60",
			"set interfaces ge-0/0/2 unit 60 family inet address 172.16.60.1/24",
			"set interfaces ge-0/0/2 unit 80 vlan-id 80",
			"set interfaces ge-0/0/2 unit 80 family inet address 172.16.80.1/24",
			"set class-of-service traffic-control-profiles PORT-TCP shaping-rate 1g",
			"set class-of-service traffic-control-profiles PORT-TCP scheduler-map SM-PORT",
			"set class-of-service traffic-control-profiles CUST-FULL shaping-rate 10m",
			"set class-of-service traffic-control-profiles CUST-FULL scheduler-map SM-CUST",
			"set class-of-service traffic-control-profiles CUST-RATE shaping-rate 25m",
			"set class-of-service interfaces ge-0/0/2 output-traffic-control-profile PORT-TCP",
			"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile CUST-FULL",
			"set class-of-service interfaces ge-0/0/2 unit 60 output-traffic-control-profile CUST-RATE",
		)
		cfg := compileSetStrict(t, lines...)

		u50 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[50]
		if got, want := u50.ShapingRateBytes, parseBandwidthLimit("10m"); got != want {
			t.Fatalf("unit 50 ShapingRateBytes = %d, want %d", got, want)
		}
		if got, want := u50.SchedulerMap, "SM-CUST"; got != want {
			t.Fatalf("unit 50 SchedulerMap = %q, want %q", got, want)
		}
		if got, want := u50.OutputTrafficControlProfile, "CUST-FULL"; got != want {
			t.Fatalf("unit 50 OutputTrafficControlProfile = %q, want %q", got, want)
		}

		// Unit 60 overrides rate via CUST-RATE and inherits SM-PORT from PORT-TCP.
		u60 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[60]
		if got, want := u60.ShapingRateBytes, parseBandwidthLimit("25m"); got != want {
			t.Fatalf("unit 60 ShapingRateBytes = %d, want %d", got, want)
		}
		if got, want := u60.SchedulerMap, "SM-PORT"; got != want {
			t.Fatalf("unit 60 SchedulerMap = %q, want %q (must inherit level profile scheduler-map)", got, want)
		}

		u80 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[80]
		if got, want := u80.ShapingRateBytes, parseBandwidthLimit("1g"); got != want {
			t.Fatalf("unit 80 ShapingRateBytes = %d, want %d", got, want)
		}
		if got, want := u80.SchedulerMap, "SM-PORT"; got != want {
			t.Fatalf("unit 80 SchedulerMap = %q, want %q", got, want)
		}
	})
}

// Combination (f): interface-range, reth, and apply-groups wildcard interactions.
func TestCoSUnitProfilePrecedenceRangeRethApplyGroups19256(t *testing.T) {
	t.Run("interface-range expanded members", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces interface-range EDGE member ge-0/0/2",
			"set interfaces interface-range EDGE vlan-tagging",
			"set interfaces interface-range EDGE unit 50 vlan-id 50",
			"set interfaces interface-range EDGE unit 50 family inet address 172.16.50.1/24",
			"set interfaces interface-range EDGE unit 80 vlan-id 80",
			"set interfaces interface-range EDGE unit 80 family inet address 172.16.80.1/24",
			"set class-of-service traffic-control-profiles CUST-10M shaping-rate 10m",
			"set class-of-service traffic-control-profiles CUST-10M scheduler-map SM-CUST",
			"set class-of-service interfaces ge-0/0/2 shaping-rate 1g burst-size 200k",
			"set class-of-service interfaces ge-0/0/2 scheduler-map SM-PORT",
			"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile CUST-10M",
		)
		cfg := compileSetStrict(t, lines...)
		u50 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[50]
		u80 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[80]
		if u50 == nil || u80 == nil {
			t.Fatalf("expected units 50 and 80 on interface-range member ge-0/0/2: u50=%v u80=%v", u50, u80)
		}
		if u50.ShapingRateBytes != 1_250_000 || u50.BurstSizeBytes != 0 || u50.SchedulerMap != "SM-CUST" {
			t.Fatalf("unit 50 = %+v, want rate=1250000 burst=0 map=SM-CUST", u50)
		}
		if u80.ShapingRateBytes != 125_000_000 || u80.BurstSizeBytes != parseBurstSizeLimit("200k") || u80.SchedulerMap != "SM-PORT" {
			t.Fatalf("unit 80 = %+v, want rate=125000000 burst=200000 map=SM-PORT", u80)
		}
	})

	t.Run("reth interface", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set chassis cluster cluster-id 1 node 0",
			"set chassis cluster no-private-rg-election",
			"set chassis cluster authentication-key test-cluster-psk-19256",
			"set chassis cluster reth-count 1",
			"set chassis cluster redundancy-group 1 node 0 priority 200",
			"set interfaces ge-0/0/2 gigether-options redundant-parent reth0",
			"set interfaces reth0 redundant-ether-options redundancy-group 1",
			"set interfaces reth0 vlan-tagging",
			"set interfaces reth0 unit 50 vlan-id 50",
			"set interfaces reth0 unit 50 family inet address 172.16.50.1/24",
			"set interfaces reth0 unit 80 vlan-id 80",
			"set interfaces reth0 unit 80 family inet address 172.16.80.1/24",
			"set class-of-service traffic-control-profiles CUST-10M shaping-rate 10m",
			"set class-of-service traffic-control-profiles CUST-10M scheduler-map SM-CUST",
			"set class-of-service interfaces reth0 shaping-rate 1g burst-size 200k",
			"set class-of-service interfaces reth0 scheduler-map SM-PORT",
			"set class-of-service interfaces reth0 unit 50 output-traffic-control-profile CUST-10M",
		)
		cfg := compileSetStrict(t, lines...)
		u50 := cfg.ClassOfService.Interfaces["reth0"].Units[50]
		u80 := cfg.ClassOfService.Interfaces["reth0"].Units[80]
		if u50 == nil || u80 == nil {
			t.Fatalf("expected units 50 and 80 on reth0: u50=%v u80=%v", u50, u80)
		}
		if u50.ShapingRateBytes != 1_250_000 || u50.BurstSizeBytes != 0 || u50.SchedulerMap != "SM-CUST" {
			t.Fatalf("reth0 unit 50 = %+v, want rate=1250000 burst=0 map=SM-CUST", u50)
		}
		if u80.ShapingRateBytes != 125_000_000 || u80.BurstSizeBytes != parseBurstSizeLimit("200k") || u80.SchedulerMap != "SM-PORT" {
			t.Fatalf("reth0 unit 80 = %+v, want rate=125000000 burst=200000 map=SM-PORT", u80)
		}
	})

	t.Run("apply-groups wildcard interface-level defaults", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces ge-0/0/2 vlan-tagging",
			"set interfaces ge-0/0/2 unit 50 vlan-id 50",
			"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
			"set interfaces ge-0/0/2 unit 80 vlan-id 80",
			"set interfaces ge-0/0/2 unit 80 family inet address 172.16.80.1/24",
			"set class-of-service traffic-control-profiles CUST-10M shaping-rate 10m",
			"set class-of-service traffic-control-profiles CUST-10M scheduler-map SM-CUST",
			"set groups cos-port-defaults class-of-service interfaces <*> shaping-rate 1g burst-size 200k",
			"set groups cos-port-defaults class-of-service interfaces <*> scheduler-map SM-PORT",
			"set apply-groups cos-port-defaults",
			"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile CUST-10M",
		)
		cfg := compileSetStrict(t, lines...)
		u50 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[50]
		u80 := cfg.ClassOfService.Interfaces["ge-0/0/2"].Units[80]
		if u50 == nil || u80 == nil {
			t.Fatalf("expected units 50 and 80 via apply-groups: u50=%v u80=%v", u50, u80)
		}
		if u50.ShapingRateBytes != 1_250_000 || u50.BurstSizeBytes != 0 || u50.SchedulerMap != "SM-CUST" {
			t.Fatalf("apply-groups unit 50 = %+v, want rate=1250000 burst=0 map=SM-CUST", u50)
		}
		if u80.ShapingRateBytes != 125_000_000 || u80.BurstSizeBytes != parseBurstSizeLimit("200k") || u80.SchedulerMap != "SM-PORT" {
			t.Fatalf("apply-groups unit 80 = %+v, want rate=125000000 burst=200000 map=SM-PORT", u80)
		}
	})
}

// cosUnitRefsResolve interaction: a dangling unit-level profile or a unit-level
// profile referencing an undefined scheduler-map must NOT be masked by valid
// interface-level knobs.
func TestCoSUnitProfileRefValidationNotMaskedByInterfaceLevel19256(t *testing.T) {
	t.Run("undefined unit profile still rejects strict and warns lenient", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces ge-0/0/2 vlan-tagging",
			"set interfaces ge-0/0/2 unit 50 vlan-id 50",
			"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
			"set class-of-service interfaces ge-0/0/2 shaping-rate 1g",
			"set class-of-service interfaces ge-0/0/2 scheduler-map SM-PORT",
			"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile MISSING-TCP",
		)
		tree := parseSetCommands(t, lines...)
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), `undefined output-traffic-control-profile "MISSING-TCP"`) {
			t.Fatalf("expected strict reject for undefined unit profile, got %v", err)
		}
		cfg := compileSetLenient(t, lines...)
		if !hasWarningContaining(ValidateConfig(cfg), `undefined output-traffic-control-profile "MISSING-TCP"`) {
			t.Fatalf("expected lenient ValidateConfig warning for undefined unit profile, got %v", ValidateConfig(cfg))
		}
	})

	t.Run("unit profile with undefined scheduler-map is not masked by interface-level scheduler-map", func(t *testing.T) {
		lines := append(baseCoSPrecedenceLines19256(),
			"set interfaces ge-0/0/2 vlan-tagging",
			"set interfaces ge-0/0/2 unit 50 vlan-id 50",
			"set interfaces ge-0/0/2 unit 50 family inet address 172.16.50.1/24",
			"set class-of-service traffic-control-profiles BAD-MAP shaping-rate 10m",
			"set class-of-service traffic-control-profiles BAD-MAP scheduler-map MISSING-SM",
			"set class-of-service interfaces ge-0/0/2 shaping-rate 1g",
			"set class-of-service interfaces ge-0/0/2 scheduler-map SM-PORT",
			"set class-of-service interfaces ge-0/0/2 unit 50 output-traffic-control-profile BAD-MAP",
		)
		tree := parseSetCommands(t, lines...)
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), `undefined scheduler-map "MISSING-SM"`) {
			t.Fatalf("expected strict reject for undefined scheduler-map in unit profile (not masked by port SM-PORT), got %v", err)
		}
	})
}
