package config

import (
	"strings"
	"testing"
)

// TestRPMDestinationInterfaceStrictRejects19339 pins the #19339 strict commit
// gate: an RPM test whose `destination-interface` names an undeclared
// interface, an undeclared logical unit, a bare interface with no untagged
// kernel device (bare irb, RETH member, vlan-tagged-only parent, unit-0-tagged
// parent, unit-1-only tunnel, dotted-bound bare st0, unbound st*), a malformed
// unit suffix, or a Linux-spelled bare structural RETH / dotted-base alias
// that ResolveKernelIfName cannot resolve is hard-rejected on CompileConfig.
func TestRPMDestinationInterfaceStrictRejects19339(t *testing.T) {
	baseLines := []string{
		"set interfaces ge-0/0/1 vlan-tagging",
		"set interfaces ge-0/0/1 unit 5 vlan-id 80 family inet address 192.0.2.2/24",
		"set interfaces ge-0/0/4 vlan-tagging",
		"set interfaces ge-0/0/4 unit 0 vlan-id 100 family inet address 192.0.2.4/24",
		"set interfaces ge-0/0/2 gigether-options redundant-parent reth0",
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 unit 5 vlan-id 80 family inet address 198.51.100.2/24",
		"set interfaces ge-0/0/7 gigether-options redundant-parent lag/0",
		"set interfaces lag/0 unit 0 family inet address 198.51.100.7/24",
		"set interfaces ge-0/0/5.0 vlan-tagging",
		"set interfaces ge-0/0/5.0 unit 10 vlan-id 200 family inet address 203.0.113.2/24",
		"set interfaces irb unit 10 family inet address 10.10.10.1/24",
		"set interfaces gr-0/0/0 unit 1 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 1 tunnel source 198.51.100.1",
		"set interfaces gr-0/0/0 unit 1 tunnel destination 198.51.100.9",
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key 21a8e89546569ec63441fbc82a72e6a59c0528cb39896d0adf84e77c4758e6b3",
		"set interfaces wg0 tunnel wireguard peer 258ca6d9d6515c4e5b2166b183d9cd1efacfb2ee6d1337cf525843c940b022ff allowed-ips 10.100.0.0/24",
		"set interfaces lo0 unit 0 family inet address 127.0.0.1/32",
		"set interfaces st0 unit 0 family inet address 10.255.0.1/30",
		"set interfaces st9 unit 0 family inet address 10.255.9.1/30",
		"set security ipsec vpn vpn0 bind-interface st0.0",
		"set security ipsec vpn vpn0 gateway 198.51.100.9",
		"set security ipsec vpn vpn0 pre-shared-key ascii-text test-secret-19339",
	}

	cases := []struct {
		name      string
		destIface string
		wantErr   string
	}{
		{"undeclared bare interface", "ge-0/0/9", "does not exist under `interfaces`"},
		{"undeclared dotted interface", "ge-0/0/9.0", "undeclared interface"},
		{"undeclared logical unit 0 when only unit 5 exists", "ge-0/0/1.0", "undeclared logical unit 0"},
		{"undeclared logical unit using vlan-id instead of unit number", "ge-0/0/1.80", "undeclared logical unit 80"},
		{"undeclared reth logical unit", "reth0.99", "undeclared logical unit 99"},
		{"undeclared unit on declared dotted base", "ge-0/0/5.0.99", "undeclared logical unit 99"},
		{"linux-spelled unit on declared dotted base disagrees with resolver", "ge-0-0-5.0.10", "invalid logical unit"},
		{"bare interface with only unit 5 vlan-id 80", "ge-0/0/1", "no untagged bare kernel device"},
		{"bare interface with tagged unit 0 vlan-id 100", "ge-0/0/4", "no untagged bare kernel device"},
		{"bare declared dotted interface with no untagged unit 0", "ge-0/0/5.0", "no untagged bare kernel device"},
		{"zero-padded alias of dotted interface with no untagged unit 0", "ge-0/0/5.00", "no untagged bare kernel device"},
		{"bare irb interface", "irb", "IRB logical unit"},
		{"unbound irb logical unit without bridge-domain", "irb.10", "bridge-domain routing-interface"},
		{"unbound zero-padded irb logical unit", "irb.010", "bridge-domain routing-interface"},
		{"bare reth member port", "ge-0/0/2", "redundant-ethernet member"},
		{"bare per-unit tunnel with only unit 1", "gr-0/0/0", "no untagged bare kernel device"},
		{"non-zero unit on unitless interface-level tunnel", "wg0.1", "undeclared logical unit 1"},
		{"bare st0 when IPsec binds dotted st0.0", "st0", "no bare secure-tunnel binding"},
		{"unbound st9.0 even when interface stanza exists", "st9.0", "unbound secure-tunnel unit"},
		{"unbound bare st9", "st9", "no bare secure-tunnel binding"},
		{"linux-spelled bare structural reth disagrees with resolver", "lag-0", "does not exist under `interfaces`"},
		{"malformed non-numeric unit", "ge-0/0/1.foo", "invalid logical unit"},
		{"malformed negative unit", "ge-0/0/1.-1", "invalid logical unit"},
		{"malformed empty trailing dot", "ge-0/0/1.", "invalid logical unit"},
		{"malformed leading dot", ".0", "empty interface base"},
		{"loopback bare lo0 rejected (no lo0 kernel netdev)", "lo0", "loopback interface"},
		{"loopback lo0.0 rejected", "lo0.0", "loopback interface"},
		{"loopback lo0.00 rejected", "lo0.00", "loopback interface"},
		{"loopback lo rejected", "lo", "loopback interface"},
		{"loopback lo0 non-zero unit rejected", "lo0.5", "loopback interface"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lines := append(append([]string(nil), baseLines...),
				"set services rpm probe WAN test t target 1.1.1.1",
				"set services rpm probe WAN test t destination-interface "+tc.destIface,
			)
			tree := buildTree(t, lines)
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("CompileConfig accepted undeclared/invalid destination-interface %q; want strict reject (#19339)", tc.destIface)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

// TestRPMDestinationInterfaceAccepted19339 verifies legitimate declared
// destination-interface references remain accepted on strict CompileConfig and
// resolve to their real kernel device via cfg.ResolveKernelIfName: untagged
// unit 0, tagged units (unit != vlan-id, unit 0 vlan-id > 0, swapped pairs),
// RETH and structural RETH units, ae0 tagged units, bridge-bound irb.<n>
// (including zero-padded irb.010 -> br-<bd>), per-unit and unitless
// interface-level tunnels (wg0/wg0.0/wg0.00, gr-0/0/1/gr-0/0/1.0), bare
// declared interfaces with untagged unit 0, declared dotted interfaces and
// their units, Linux-spelled unit aliases, bare-bound and dotted-bound IPsec
// st* tunnels, and apply-groups expansion.
func TestRPMDestinationInterfaceAccepted19339(t *testing.T) {
	baseLines := []string{
		"set interfaces ge-0/0/1 vlan-tagging",
		"set interfaces ge-0/0/1 unit 0 vlan-id 100 family inet address 192.0.2.1/24",
		"set interfaces ge-0/0/1 unit 5 vlan-id 80 family inet address 192.0.2.5/24",
		"set interfaces ge-0/0/1 unit 80 vlan-id 5 family inet address 192.0.2.80/24",
		"set interfaces ge-0/0/3 unit 0 family inet address 198.51.100.1/24",
		"set interfaces ge-0/0/2 gigether-options redundant-parent reth0",
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 unit 0 vlan-id 100 family inet address 203.0.113.1/24",
		"set interfaces reth0 unit 5 vlan-id 80 family inet address 203.0.113.5/24",
		"set interfaces ge-0/0/7 gigether-options redundant-parent bond0",
		"set interfaces bond0 vlan-tagging",
		"set interfaces bond0 unit 0 family inet address 198.18.1.1/24",
		"set interfaces bond0 unit 5 vlan-id 55 family inet address 198.18.5.1/24",
		"set interfaces ge-0/0/8 gigether-options redundant-parent lag/0",
		"set interfaces lag/0 vlan-tagging",
		"set interfaces lag/0 unit 0 family inet address 198.18.2.1/24",
		"set interfaces lag/0 unit 5 vlan-id 65 family inet address 198.18.6.1/24",
		"set interfaces ae0 vlan-tagging",
		"set interfaces ae0 unit 5 vlan-id 75 family inet address 198.18.7.1/24",
		"set interfaces ge-0/0/5.0 vlan-tagging",
		"set interfaces ge-0/0/5.0 unit 10 vlan-id 200 family inet address 198.18.0.1/24",
		"set interfaces ge-0/0/6.0 unit 0 family inet address 198.18.0.6/24",
		"set interfaces irb unit 10 family inet address 10.10.10.1/24",
		"set bridge-domains bd10 vlan-id 10",
		"set bridge-domains bd10 routing-interface irb.10",
		"set interfaces gr-0/0/0 unit 0 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 0 tunnel source 198.51.100.1",
		"set interfaces gr-0/0/0 unit 0 tunnel destination 198.51.100.9",
		"set interfaces gr-0/0/0 unit 1 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 1 tunnel source 198.51.100.1",
		"set interfaces gr-0/0/0 unit 1 tunnel destination 198.51.100.10",
		"set interfaces gr-0/0/1 tunnel mode gre",
		"set interfaces gr-0/0/1 tunnel source 198.51.100.1",
		"set interfaces gr-0/0/1 tunnel destination 198.51.100.11",
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key 21a8e89546569ec63441fbc82a72e6a59c0528cb39896d0adf84e77c4758e6b3",
		"set interfaces wg0 tunnel wireguard peer 258ca6d9d6515c4e5b2166b183d9cd1efacfb2ee6d1337cf525843c940b022ff allowed-ips 10.100.0.0/24",
		"set security ipsec vpn vpn0 bind-interface st0.0",
		"set security ipsec vpn vpn0 gateway 198.51.100.9",
		"set security ipsec vpn vpn0 pre-shared-key ascii-text test-secret-19339",
		"set security ipsec vpn vpn1 bind-interface st1",
		"set security ipsec vpn vpn1 gateway 198.51.100.10",
		"set security ipsec vpn vpn1 pre-shared-key ascii-text test-secret-19339",
	}

	accepted := []struct {
		name      string
		destIface string
		wantDev   string
	}{
		{"tagged unit 0 vlan-id 100", "ge-0/0/1.0", "ge-0-0-1.100"},
		{"tagged unit 5 vlan-id 80", "ge-0/0/1.5", "ge-0-0-1.80"},
		{"swapped unit 80 vlan-id 5", "ge-0/0/1.80", "ge-0-0-1.5"},
		{"untagged unit 0", "ge-0/0/3.0", "ge-0-0-3"},
		{"bare declared interface with untagged unit 0", "ge-0/0/3", "ge-0-0-3"},
		{"linux-spelled unit alias", "ge-0-0-1.5", "ge-0-0-1.80"},
		{"reth tagged unit 0", "reth0.0", "ge-0-0-2.100"},
		{"reth tagged unit 5", "reth0.5", "ge-0-0-2.80"},
		{"structural reth bare with untagged unit 0", "bond0", "ge-0-0-7"},
		{"structural reth tagged unit", "bond0.5", "ge-0-0-7.55"},
		{"structural reth slash bare", "lag/0", "ge-0-0-8"},
		{"structural reth slash unit", "lag/0.5", "ge-0-0-8.65"},
		{"structural reth linux-spelled unit alias", "lag-0.5", "ge-0-0-8.65"},
		{"ae0 tagged unit", "ae0.5", "ae0.75"},
		{"declared dotted interface with untagged unit 0", "ge-0/0/6.0", "ge-0-0-6.0"},
		{"zero-padded alias of declared dotted interface", "ge-0/0/6.00", "ge-0-0-6.0"},
		{"declared dotted interface tagged unit", "ge-0/0/5.0.10", "ge-0-0-5.0.200"},
		{"bridge-bound irb logical unit", "irb.10", "br-bd10"},
		{"bridge-bound zero-padded irb logical unit", "irb.010", "br-bd10"},
		{"gre bare with unit 0 tunnel", "gr-0/0/0", "gr-0-0-0"},
		{"gre unit 0 tunnel", "gr-0/0/0.0", "gr-0-0-0"},
		{"gre unit 1 tunnel", "gr-0/0/0.1", "gr-0-0-0u1"},
		{"unitless interface-level gre bare", "gr-0/0/1", "gr-0-0-1"},
		{"unitless interface-level gre implicit .0", "gr-0/0/1.0", "gr-0-0-1"},
		{"unitless interface-level gre implicit .00", "gr-0/0/1.00", "gr-0-0-1"},
		{"unitless interface-level gre linux-spelled .0", "gr-0-0-1.0", "gr-0-0-1"},
		{"unitless wireguard bare", "wg0", "wg0"},
		{"unitless wireguard implicit .0", "wg0.0", "wg0"},
		{"unitless wireguard implicit .00", "wg0.00", "wg0"},
		{"dotted-bound ipsec secure tunnel st0.0", "st0.0", "st0.0"},
		{"bare-bound ipsec secure tunnel st1", "st1", "st1"},
		{"bare-bound ipsec secure tunnel unit st1.0", "st1.0", "st1"},
	}

	for _, tc := range accepted {
		t.Run(tc.name, func(t *testing.T) {
			lines := append(append([]string(nil), baseLines...),
				"set services rpm probe WAN test t target 1.1.1.1",
				"set services rpm probe WAN test t destination-interface "+tc.destIface,
			)
			tree := buildTree(t, lines)
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig rejected valid destination-interface %q: %v", tc.destIface, err)
			}
			if got := cfg.ResolveKernelIfName(tc.destIface); got != tc.wantDev {
				t.Fatalf("ResolveKernelIfName(%q) = %q, want %q (#19339 strict/runtime parity)", tc.destIface, got, tc.wantDev)
			}
		})
	}

	t.Run("apply-groups expanded destination-interface accepted", func(t *testing.T) {
		lines := []string{
			"set groups wan-probe services rpm probe WAN test t target 1.1.1.1",
			"set groups wan-probe services rpm probe WAN test t destination-interface ge-0/0/1.5",
			"set apply-groups wan-probe",
			"set interfaces ge-0/0/1 vlan-tagging",
			"set interfaces ge-0/0/1 unit 5 vlan-id 80 family inet address 192.0.2.5/24",
		}
		tree := buildTree(t, lines)
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("CompileConfig rejected apply-groups destination-interface: %v", err)
		}
	})
}

// TestRPMDestinationInterfaceLenientWarns19339 pins the #1960 no-brick
// contract on both CompileConfigLenient and CompileConfigForNodeLenient: an
// undeclared interface or logical unit rejected on strict commit is downgraded
// to a warning so persisted or peer-synced configs still boot (while runtime
// holds state on ENODEV).
func TestRPMDestinationInterfaceLenientWarns19339(t *testing.T) {
	for _, tc := range []struct {
		name      string
		destIface string
	}{
		{"undeclared interface", "ge-0/0/9.0"},
		{"undeclared unit", "ge-0/0/1.99"},
		{"bare irb", "irb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := []string{
				"set interfaces ge-0/0/1 vlan-tagging",
				"set interfaces ge-0/0/1 unit 5 vlan-id 80 family inet address 192.0.2.2/24",
				"set services rpm probe WAN test t target 1.1.1.1",
				"set services rpm probe WAN test t destination-interface " + tc.destIface,
			}
			tree := buildTree(t, lines)
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient must not fail on %q: %v", tc.destIface, err)
			}
			if !hasWarningSubstr(cfg.Warnings, "rpm destination-interface") {
				t.Fatalf("CompileConfigLenient expected downgraded rpm destination-interface warning, warnings=%v", cfg.Warnings)
			}
			nodeCfg, err := CompileConfigForNodeLenient(tree, 0)
			if err != nil {
				t.Fatalf("CompileConfigForNodeLenient must not fail on %q: %v", tc.destIface, err)
			}
			if !hasWarningSubstr(nodeCfg.Warnings, "rpm destination-interface") {
				t.Fatalf("CompileConfigForNodeLenient expected downgraded rpm destination-interface warning, warnings=%v", nodeCfg.Warnings)
			}
		})
	}
}
