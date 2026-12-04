package config

import (
	"strings"
	"testing"
)

func warningsFor18793(warnings []string) []string {
	var out []string
	for _, w := range warnings {
		if strings.Contains(w, "#18793") {
			out = append(out, w)
		}
	}
	return out
}

// TestControlPlaneNetdevNameClass18793 pins the SSOT predicate shared between
// pkg/config (#18793), pkg/dataplane (#18740), and pkg/dataplane/userspace,
// including empty/short non-matches, no-whitespace-trim parity with Rust
// planning.rs:277, and raw-prefix look-alikes.
func TestControlPlaneNetdevNameClass18793(t *testing.T) {
	for name, want := range map[string]string{
		"fxp0": "fxp name", "fxp0.0": "fxp name", "fxp1": "fxp name", "fxp1.100": "fxp name",
		"em0": "em name", "em0.100": "em name", "em1": "em name",
		// Raw prefix semantics match Rust planning.rs & dataplane ingress exclusions:
		"emily0": "em name", "fxpfoo": "fxp name",
		// No TrimSpace (strict parity with Rust planning.rs:277):
		" em0.100 ": "", " fxp0": "",
		// Empty / short / non-matching names:
		"": "", "e0": "", "f0": "", "fx0": "",
		"ge-0/0/0": "", "ge-0-0-0": "", "fab0": "", "fab0.0": "", "reth0": "", "lo0": "", "gr-0/0/0": "",
	} {
		got, ok := ControlPlaneNetdevNameClass(name)
		if got != want || ok != (want != "") {
			t.Errorf("ControlPlaneNetdevNameClass(%q) = (%q, %v), want (%q, %v)", name, got, ok, want, want != "")
		}
	}
}

// TestDeviceMapDataNICNamedFxpOrEmWarnsAtCommit18793 pins acceptance leg (a):
// a data NIC device-mapped to fxp1 or em1 without a management/control role
// emits a commit-time #18793 warning naming the interface and forward-fence
// transit drop, even when unzoned or paired with a data zone.
func TestDeviceMapDataNICNamedFxpOrEmWarnsAtCommit18793(t *testing.T) {
	for _, tc := range []struct {
		name  string
		iface string
		lines []string
	}{
		{
			name:  "unzoned data NIC device-mapped to fxp1",
			iface: "fxp1",
			lines: []string{
				"set chassis device-map interface fxp1 pci 0000:01:00.0",
			},
		},
		{
			name:  "data NIC device-mapped to fxp1 in trust zone",
			iface: "fxp1",
			lines: []string{
				"set chassis device-map interface fxp1 pci 0000:01:00.0",
				"set interfaces fxp1 unit 0 family inet address 192.0.2.1/24",
				"set security zones security-zone trust interfaces fxp1.0",
			},
		},
		{
			name:  "unzoned data NIC device-mapped to em1",
			iface: "em1",
			lines: []string{
				"set chassis device-map interface em1 pci 0000:02:00.0",
				"set interfaces em1 unit 0 family inet address 198.51.100.1/24",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := CompileConfig(buildTree(t, tc.lines))
			if err != nil {
				t.Fatalf("CompileConfig returned unexpected error: %v", err)
			}
			got := warningsFor18793(cfg.Warnings)
			if len(got) == 0 {
				t.Fatalf("expected #18793 warning for %s, got warnings=%v", tc.iface, cfg.Warnings)
			}
			foundDM := false
			for _, w := range got {
				if strings.Contains(w, "chassis device-map") &&
					strings.Contains(w, tc.iface) &&
					strings.Contains(w, "forward fence") {
					foundDM = true
					break
				}
			}
			if !foundDM {
				t.Errorf("expected device-map #18793 warning naming %q and forward fence; got %v", tc.iface, got)
			}
		})
	}
}

// TestControlPlaneVLANChildInDataZoneWarnsAtCommit18793 pins acceptance leg
// (b): placing em0.100 (or fxp0.100) in a non-management data security zone
// emits a commit-time #18793 warning, even when the parent em0 is the real
// cluster control-interface (whose own device-map entry stays quiet).
func TestControlPlaneVLANChildInDataZoneWarnsAtCommit18793(t *testing.T) {
	cfg, err := CompileConfig(buildTree(t, []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster control-interface em0",
		"set chassis device-map interface em0 pci 0000:01:00.0",
		"set interfaces em0 vlan-tagging",
		"set interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"set interfaces em0 unit 100 vlan-id 100",
		"set interfaces em0 unit 100 family inet address 10.100.0.1/24",
		"set security zones security-zone control interfaces em0.0",
		"set security zones security-zone trust interfaces em0.100",
	}))
	if err != nil {
		t.Fatalf("CompileConfig returned unexpected error: %v", err)
	}
	got := warningsFor18793(cfg.Warnings)
	if len(got) != 1 {
		t.Fatalf("want exactly 1 #18793 warning (for em0.100 in trust, not control-link em0); got %d: %v", len(got), got)
	}
	for _, want := range []string{`security zone "trust"`, `member "em0.100"`, "em name", "forward fence", "#18793"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("warning %q missing %q", got[0], want)
		}
	}

	// Same for fxp0.100 in a data zone: warns on the zone member while keeping
	// fxp0's canonical management device-map binding quiet.
	cfg2, err := CompileConfig(buildTree(t, []string{
		"set chassis device-map interface fxp0 pci 0000:05:00.0",
		"set interfaces fxp0 vlan-tagging",
		"set interfaces fxp0 unit 100 vlan-id 100",
		"set interfaces fxp0 unit 100 family inet address 10.200.0.1/24",
		"set security zones security-zone dmz interfaces fxp0.100",
	}))
	if err != nil {
		t.Fatalf("CompileConfig (fxp0.100) returned unexpected error: %v", err)
	}
	got2 := warningsFor18793(cfg2.Warnings)
	if len(got2) != 1 {
		t.Fatalf("want exactly 1 #18793 warning (for fxp0.100 in dmz); got %d: %v", len(got2), got2)
	}
	for _, want := range []string{`security zone "dmz"`, `member "fxp0.100"`, "fxp name", "forward fence", "#18793"} {
		if !strings.Contains(got2[0], want) {
			t.Errorf("warning %q missing %q", got2[0], want)
		}
	}
}

// TestMixedZoneStandaloneDeviceMapWarnsBothArms18793 pins that a standalone
// (non-fxp0, non-control-interface) em0 or fxp1 in chassis device-map with
// unit 0 in functional-zone management AND unit 100 in a data zone (trust)
// emits BOTH the zone warning AND the chassis device-map warning (it is NOT
// exclusively in management/control zones).
func TestMixedZoneStandaloneDeviceMapWarnsBothArms18793(t *testing.T) {
	for _, iface := range []string{"em0", "fxp1"} {
		t.Run(iface, func(t *testing.T) {
			cfg, err := CompileConfig(buildTree(t, []string{
				"set chassis device-map interface " + iface + " pci 0000:06:00.0",
				"set interfaces " + iface + " vlan-tagging",
				"set interfaces " + iface + " unit 0 family inet address 192.168.2.1/24",
				"set interfaces " + iface + " unit 100 vlan-id 100",
				"set interfaces " + iface + " unit 100 family inet address 10.100.0.1/24",
				"set security zones functional-zone management interfaces " + iface + ".0",
				"set security zones security-zone trust interfaces " + iface + ".100",
			}))
			if err != nil {
				t.Fatalf("CompileConfig returned unexpected error: %v", err)
			}
			got := warningsFor18793(cfg.Warnings)
			if len(got) != 2 {
				t.Fatalf("want 2 #18793 warnings (zone + device-map), got %d: %v", len(got), got)
			}
			var hasZone, hasDM bool
			for _, w := range got {
				if strings.Contains(w, `security zone "trust"`) && strings.Contains(w, iface+".100") {
					hasZone = true
				}
				if strings.Contains(w, `chassis device-map interface "`+iface+`"`) {
					hasDM = true
				}
			}
			if !hasZone || !hasDM {
				t.Fatalf("want both zone and device-map #18793 warnings (hasZone=%v, hasDM=%v); got %v", hasZone, hasDM, got)
			}
		})
	}
}

// TestControlPlaneRETHAndFabricMembersWarn18793 pins Round-1 P2: an em*/fxp*
// physical interface backing a RETH in a non-management zone (even without
// device-map, and even if named fxp0/em0) or listed in fabric-options
// member-interfaces (even when fab0 sits in the control zone) is excluded
// from XDP attach by ControlPlaneNetdevNameClass and MUST emit #18793 warnings.
func TestControlPlaneRETHAndFabricMembersWarn18793(t *testing.T) {
	t.Run("RETH member em1 in trust zone without device-map", func(t *testing.T) {
		cfg, err := CompileConfig(buildTree(t, []string{
			"set chassis cluster cluster-id 1",
			"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"set chassis cluster no-private-rg-election",
			"set chassis cluster redundancy-group 1 node 0 priority 200",
			"set chassis cluster redundancy-group 1 node 1 priority 100",
			"set interfaces em1 gigether-options redundant-parent reth0",
			"set interfaces ge-7/0/2 gigether-options redundant-parent reth0",
			"set interfaces reth0 redundant-ether-options redundancy-group 1",
			"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
			"set security zones security-zone trust interfaces reth0.0",
		}))
		if err != nil {
			t.Fatalf("CompileConfig returned unexpected error: %v", err)
		}
		got := warningsFor18793(cfg.Warnings)
		if len(got) != 1 {
			t.Fatalf("want 1 #18793 warning for RETH member em1, got %d: %v", len(got), got)
		}
		for _, want := range []string{`interface "em1"`, `RETH member of "reth0"`, `security zone "trust"`, "em name", "forward fence", "#18793"} {
			if !strings.Contains(got[0], want) {
				t.Errorf("warning %q missing %q", got[0], want)
			}
		}
	})

	t.Run("RETH member fxp0 in trust zone with device-map warns both RETH and device-map", func(t *testing.T) {
		cfg, err := CompileConfig(buildTree(t, []string{
			"set chassis cluster cluster-id 1",
			"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"set chassis cluster no-private-rg-election",
			"set chassis cluster redundancy-group 1 node 0 priority 200",
			"set chassis cluster redundancy-group 1 node 1 priority 100",
			"set chassis device-map interface fxp0 pci 0000:05:00.0",
			"set interfaces fxp0 gigether-options redundant-parent reth0",
			"set interfaces ge-7/0/2 gigether-options redundant-parent reth0",
			"set interfaces reth0 redundant-ether-options redundancy-group 1",
			"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
			"set security zones security-zone trust interfaces reth0.0",
		}))
		if err != nil {
			t.Fatalf("CompileConfig returned unexpected error: %v", err)
		}
		got := warningsFor18793(cfg.Warnings)
		var hasRETH, hasDM bool
		for _, w := range got {
			if strings.Contains(w, `RETH member of "reth0"`) && strings.Contains(w, `"fxp0"`) {
				hasRETH = true
			}
			if strings.Contains(w, `chassis device-map interface "fxp0"`) {
				hasDM = true
			}
		}
		if !hasRETH || !hasDM {
			t.Fatalf("want both RETH and device-map #18793 warnings for fxp0 RETH member (hasRETH=%v, hasDM=%v); got %v", hasRETH, hasDM, got)
		}
	})

	t.Run("fabric member em-0/0/0 under fab0 in control zone", func(t *testing.T) {
		cfg, err := CompileConfig(buildTree(t, []string{
			"set chassis cluster cluster-id 1",
			"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"set chassis cluster no-private-rg-election",
			"set interfaces fab0 fabric-options member-interfaces em-0/0/0",
			"set interfaces fab0 unit 0 family inet address 10.99.1.1/24",
			"set security zones security-zone control interfaces fab0.0",
		}))
		if err != nil {
			t.Fatalf("CompileConfig returned unexpected error: %v", err)
		}
		got := warningsFor18793(cfg.Warnings)
		if len(got) != 1 {
			t.Fatalf("want 1 #18793 warning for fabric member em-0/0/0, got %d: %v", len(got), got)
		}
		for _, want := range []string{`interface "fab0"`, `fabric member "em-0/0/0"`, "em name", "forward fence", "#18793"} {
			if !strings.Contains(got[0], want) {
				t.Errorf("warning %q missing %q", got[0], want)
			}
		}
	})
}

// TestLegitimateManagementAndControlRolesStayQuiet18793 pins the positive
// controls: canonical fxp0/em0 in functional-zone management, security-zone
// mgmt/control, configured cluster control-interface (bare and unit-qualified
// em0.0) device-map roles, fxp1 exclusively in functional-zone management, and
// ordinary data NICs (ge-*) and fab0 with ge-* members emit zero #18793 warnings.
func TestLegitimateManagementAndControlRolesStayQuiet18793(t *testing.T) {
	for _, tc := range []struct {
		name  string
		lines []string
	}{
		{
			name: "fxp0 in functional-zone management with device-map",
			lines: []string{
				"set chassis device-map interface fxp0 pci 0000:05:00.0",
				"set interfaces fxp0 unit 0 family inet address 192.168.1.1/24",
				"set security zones functional-zone management interfaces fxp0.0",
			},
		},
		{
			name: "fxp0 in security-zone mgmt and em0 cluster control-interface in security-zone control",
			lines: []string{
				"set chassis cluster cluster-id 1",
				"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"set chassis cluster no-private-rg-election",
				"set chassis cluster control-interface em0",
				"set chassis device-map interface fxp0 pci 0000:05:00.0",
				"set chassis device-map interface em0 pci 0000:06:00.0",
				"set interfaces fxp0 unit 0 family inet address 192.168.1.1/24",
				"set interfaces em0 unit 0 family inet address 10.99.0.1/24",
				"set security zones security-zone mgmt interfaces fxp0.0",
				"set security zones security-zone control interfaces em0.0",
			},
		},
		{
			name: "unit-qualified cluster control-interface em0.0 with device-map em0",
			lines: []string{
				"set chassis cluster cluster-id 1",
				"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"set chassis cluster no-private-rg-election",
				"set chassis cluster control-interface em0.0",
				"set chassis device-map interface em0 pci 0000:06:00.0",
				"set interfaces em0 unit 0 family inet address 10.99.0.1/24",
				"set security zones security-zone control interfaces em0.0",
			},
		},
		{
			name: "standalone em0 mapped in device-map and placed only in functional-zone management",
			lines: []string{
				"set chassis device-map interface em0 pci 0000:06:00.0",
				"set interfaces em0 unit 0 family inet address 192.168.2.1/24",
				"set security zones functional-zone management interfaces em0.0",
			},
		},
		{
			name: "fxp1 mapped in device-map and placed exclusively in functional-zone management",
			lines: []string{
				"set chassis device-map interface fxp1 pci 0000:06:00.0",
				"set interfaces fxp1 unit 0 family inet address 192.168.3.1/24",
				"set security zones functional-zone management interfaces fxp1.0",
			},
		},
		{
			name: "ordinary data NIC ge-0/0/1 and fab0 with ge-0/0/0 member in trust/control zones",
			lines: []string{
				"set chassis device-map interface ge-0/0/1 pci 0000:07:00.0",
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
				"set interfaces fab0 fabric-options member-interfaces ge-0/0/0",
				"set interfaces fab0 unit 0 family inet address 10.0.2.1/24",
				"set security zones security-zone trust interfaces ge-0/0/1.0",
				"set security zones security-zone trust interfaces fab0.0",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := CompileConfig(buildTree(t, tc.lines))
			if err != nil {
				t.Fatalf("CompileConfig returned unexpected error: %v", err)
			}
			if got := warningsFor18793(cfg.Warnings); len(got) != 0 {
				t.Fatalf("legitimate config drew unexpected #18793 warnings: %v", got)
			}
		})
	}
}
