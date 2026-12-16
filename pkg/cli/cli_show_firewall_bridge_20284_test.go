package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestCLIShowFirewallBridgeOnlyConfig20284 verifies #20284 on the local CLI:
// a bridge-only firewall configuration must render its bridge filter and L2
// match criteria under both `show firewall` and `show firewall filter <name>`
// (with or without explicit `family bridge`) instead of printing the false
// "No firewall filters configured" notice.
func TestCLIShowFirewallBridgeOnlyConfig20284(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"firewall family bridge filter l2-in term drop-oui from source-mac-address 02:de:ad:00:00:00/24",
		"firewall family bridge filter l2-in term drop-oui from destination-mac-address ff:ff:ff:ff:ff:ff",
		"firewall family bridge filter l2-in term drop-oui from ether-type arp",
		"firewall family bridge filter l2-in term drop-oui from vlan-id 100",
		"firewall family bridge filter l2-in term drop-oui from dot1p 3",
		"firewall family bridge filter l2-in term drop-oui then count drop-cnt",
		"firewall family bridge filter l2-in term drop-oui then discard",
		"firewall family bridge filter l2-in term allow-all then accept",
	}
	for _, cmd := range cmds {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	c := &CLI{store: store}
	wantSubstrings := []string{
		"Filter: l2-in (family bridge)",
		"Term: drop-oui",
		"from source-mac-address 02:de:ad:00:00:00/24",
		"from destination-mac-address ff:ff:ff:ff:ff:ff",
		"from ether-type arp",
		"from vlan-id 100",
		"from vlan-pcp 3",
		"then count drop-cnt",
		"then discard",
		"Term: allow-all",
		"then accept",
	}

	allOut := captureStdout(t, func() {
		if err := c.showFirewallFilters(); err != nil {
			t.Fatalf("showFirewallFilters: %v", err)
		}
	})
	if strings.Contains(allOut, "No firewall filters configured") {
		t.Fatalf("bridge-only showFirewallFilters printed false empty notice:\n%s", allOut)
	}
	for _, want := range wantSubstrings {
		if !strings.Contains(allOut, want) {
			t.Fatalf("showFirewallFilters output missing %q:\n%s", want, allOut)
		}
	}

	for _, tc := range []struct {
		name   string
		family string
	}{
		{name: "auto_family", family: ""},
		{name: "explicit_bridge", family: "bridge"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := captureStdout(t, func() {
				if err := c.showFirewallFilter("l2-in", tc.family); err != nil {
					t.Fatalf("showFirewallFilter(l2-in, %q): %v", tc.family, err)
				}
			})
			if strings.Contains(out, "Filter not found") || strings.Contains(out, "invalid family") {
				t.Fatalf("showFirewallFilter(l2-in, %q) unexpectedly failed:\n%s", tc.family, out)
			}
			for _, want := range wantSubstrings {
				if !strings.Contains(out, want) {
					t.Fatalf("showFirewallFilter(l2-in, %q) missing %q:\n%s", tc.family, want, out)
				}
			}
		})
	}
}
