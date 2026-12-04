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
// pkg/config (#18793), pkg/dataplane (#18740), and pkg/dataplane/userspace.
func TestControlPlaneNetdevNameClass18793(t *testing.T) {
	for name, want := range map[string]string{
		"fxp0": "fxp name", "fxp0.0": "fxp name", "fxp1": "fxp name", "fxp1.100": "fxp name",
		"em0": "em name", "em0.100": "em name", "em1": "em name", " em0.100 ": "em name",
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

// TestLegitimateManagementAndControlRolesStayQuiet18793 pins the positive
// controls: canonical fxp0/em0 in functional-zone management, security-zone
// mgmt/control, or configured cluster control-interface device-map roles, as
// well as ordinary data NICs (ge-*) and fab0, emit zero #18793 warnings.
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
			name: "standalone em0 mapped in device-map and placed only in functional-zone management",
			lines: []string{
				"set chassis device-map interface em0 pci 0000:06:00.0",
				"set interfaces em0 unit 0 family inet address 192.168.2.1/24",
				"set security zones functional-zone management interfaces em0.0",
			},
		},
		{
			name: "ordinary data NIC ge-0/0/1 and fab0 in trust zone",
			lines: []string{
				"set chassis device-map interface ge-0/0/1 pci 0000:07:00.0",
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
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
