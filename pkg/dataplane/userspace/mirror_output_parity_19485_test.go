package userspace

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19485 end-to-end commit/runtime parity proof:
//
//  1. Every output-interface spelling admitted by strict config.CompileConfig
//     must materialize a row in buildInterfaceSnapshotsFrom whose ifindex
//     resolves cleanly in buildMirrorConfigSnapshots (OutputIfindex > 0, zero
//     MirrorExclusions).
//  2. The unmaterialized shapes rejected at strict commit (undeclared/declared
//     lo0.0, irb.0, unitless tunnel implicit .0, unzoned bind-interface-only
//     st0.0, bare st0 under bind-interface st0.0) deterministically drop with
//     `has no ifindex` when forced through lenient compile into
//     buildInterfaceSnapshotsFrom + buildMirrorConfigSnapshots.
func TestPortMirroringOutputCommitRuntimeParity19485(t *testing.T) {
	compileStrict := func(t *testing.T, cmds []string) *config.Config {
		t.Helper()
		tree := &config.ConfigTree{}
		for _, c := range cmds {
			p, err := config.ParseSetCommand(c)
			if err != nil {
				t.Fatalf("ParseSetCommand(%q): %v", c, err)
			}
			if err := tree.SetPath(p); err != nil {
				t.Fatalf("SetPath(%q): %v", c, err)
			}
		}
		if err := config.SchemaValidate(tree); err != nil {
			t.Fatalf("SchemaValidate: %v", err)
		}
		cfg, err := config.CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		return cfg
	}

	compileLenient := func(t *testing.T, cmds []string) (*config.Config, error) {
		t.Helper()
		tree := &config.ConfigTree{}
		for _, c := range cmds {
			p, err := config.ParseSetCommand(c)
			if err != nil {
				t.Fatalf("ParseSetCommand(%q): %v", c, err)
			}
			if err := tree.SetPath(p); err != nil {
				t.Fatalf("SetPath(%q): %v", c, err)
			}
		}
		strictErr := func() error {
			_, err := config.CompileConfig(tree)
			return err
		}()
		lcfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		return lcfg, strictErr
	}

	// Realistic Linux netdev table: maps ONLY actual Linux kernel netdev names
	// (e.g. `ge-0-0-0`, `ge-0-0-1.100`, `gr-0-0-0`, `st0`, `st0.0`, `lo` — NOT
	// `lo0` and NOT `irb.0`).
	stubKernelLinks := func(t *testing.T, links map[string]int) {
		t.Helper()
		prev := buildLinkSnapshot
		t.Cleanup(func() { buildLinkSnapshot = prev })
		buildLinkSnapshot = func(linuxName string) (int, int, string, []InterfaceAddressSnapshot) {
			if idx, ok := links[linuxName]; ok {
				return idx, 1500, "02:00:00:00:00:01", nil
			}
			return 0, 0, "", nil
		}
	}

	ipsecBindSetup := func(bindIf string, extra ...string) []string {
		cmds := []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike policy ike-pol pre-shared-key ascii-text secret123",
			"set security ike gateway gw1 ike-policy ike-pol",
			"set security ike gateway gw1 address 198.51.100.1",
			"set security ipsec vpn v ike gateway gw1",
			"set security ipsec vpn v bind-interface " + bindIf,
		}
		return append(cmds, extra...)
	}

	accepted := []struct {
		name      string
		setup     []string
		out       string
		links     map[string]int
		wantOutIf int
	}{
		{
			name: "junos_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			},
			out:       "ge-0/0/1.0",
			links:     map[string]int{"ge-0-0-0": 10, "ge-0-0-1": 11},
			wantOutIf: 11,
		},
		{
			name: "linux_dash_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			},
			out:       "ge-0-0-1.0",
			links:     map[string]int{"ge-0-0-0": 10, "ge-0-0-1": 11},
			wantOutIf: 11,
		},
		{
			name: "bare_span_interface",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/9 description analyzer",
			},
			out:       "ge-0/0/9",
			links:     map[string]int{"ge-0-0-0": 10, "ge-0-0-9": 19},
			wantOutIf: 19,
		},
		{
			name: "bare_linux_dash_interface",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/9 description analyzer",
			},
			out:       "ge-0-0-9",
			links:     map[string]int{"ge-0-0-0": 10, "ge-0-0-9": 19},
			wantOutIf: 19,
		},
		{
			name: "vlan_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 vlan-tagging",
				"set interfaces ge-0/0/1 unit 100 vlan-id 100",
				"set interfaces ge-0/0/1 unit 100 family inet address 10.0.100.1/24",
			},
			out:       "ge-0/0/1.100",
			links:     map[string]int{"ge-0-0-0": 10, "ge-0-0-1": 11, "ge-0-0-1.100": 110},
			wantOutIf: 110,
		},
		{
			name: "reth_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 gigether-options redundant-parent reth0",
				"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
			},
			out:       "reth0.0",
			links:     map[string]int{"ge-0-0-0": 10, "ge-0-0-1": 11},
			wantOutIf: 11,
		},
		{
			name: "reth_bare",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 gigether-options redundant-parent reth0",
				"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
			},
			out:       "reth0",
			links:     map[string]int{"ge-0-0-0": 10, "ge-0-0-1": 11},
			wantOutIf: 11,
		},
		{
			name: "ipv6_only_interfaces",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
				"set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:1::1/64",
			},
			out:       "ge-0/0/1.0",
			links:     map[string]int{"ge-0-0-0": 10, "ge-0-0-1": 11},
			wantOutIf: 11,
		},
		{
			name: "bare_interface_level_tunnel",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces gr-0/0/0 tunnel source 10.0.0.1",
				"set interfaces gr-0/0/0 tunnel destination 10.0.0.2",
			},
			out:       "gr-0/0/0",
			links:     map[string]int{"ge-0-0-0": 10, "gr-0-0-0": 30},
			wantOutIf: 30,
		},
		{
			name: "unitless_tunnel_implicit_unit_0",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces gr-0/0/0 tunnel source 10.0.0.1",
				"set interfaces gr-0/0/0 tunnel destination 10.0.0.2",
			},
			out:       "gr-0/0/0.0",
			links:     map[string]int{"ge-0-0-0": 10, "gr-0-0-0": 30},
			wantOutIf: 30,
		},
		{
			name: "authored_unit_tunnel",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces gr-0/0/0 unit 0 tunnel source 10.0.0.1",
				"set interfaces gr-0/0/0 unit 0 tunnel destination 10.0.0.2",
			},
			out:       "gr-0/0/0.0",
			links:     map[string]int{"ge-0-0-0": 10, "gr-0-0-0": 30},
			wantOutIf: 30,
		},
		{
			name:      "zoned_bind_only_st0_unit",
			setup:     ipsecBindSetup("st0.0", "set security zones security-zone vpn interfaces st0.0"),
			out:       "st0.0",
			links:     map[string]int{"ge-0-0-0": 10, "st0.0": 42},
			wantOutIf: 42,
		},
		{
			name:      "zoned_bind_only_st0_bare",
			setup:     ipsecBindSetup("st0", "set security zones security-zone vpn interfaces st0"),
			out:       "st0",
			links:     map[string]int{"ge-0-0-0": 10, "st0": 43},
			wantOutIf: 43,
		},
	}

	for _, tc := range accepted {
		t.Run("accepted_"+tc.name, func(t *testing.T) {
			cmds := append(append([]string{}, tc.setup...),
				"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
				"set forwarding-options port-mirroring instance pm1 output interface "+tc.out,
			)
			cfg := compileStrict(t, cmds)
			stubKernelLinks(t, tc.links)
			rows := buildInterfaceSnapshotsFrom(cfg, nil)
			mirrors, excl := buildMirrorConfigSnapshots(cfg, rows)
			if len(excl) != 0 {
				t.Fatalf("%s: unexpected MirrorExclusions = %+v (strict commit accepted an output that runtime dropped!)", tc.name, excl)
			}
			if len(mirrors) != 1 || mirrors[0].OutputIfindex != tc.wantOutIf {
				t.Fatalf("%s: mirrors = %+v, want 1 row with OutputIfindex=%d", tc.name, mirrors, tc.wantOutIf)
			}
		})
	}

	// Negative parity: every rejected unmaterialized shape would ALSO have
	// produced a runtime `has no ifindex` drop under lenient load.
	rejected := []struct {
		name  string
		setup []string
		out   string
		links map[string]int
	}{
		{
			name: "undeclared_lo0_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			},
			out:   "lo0.0",
			links: map[string]int{"ge-0-0-0": 10, "lo": 1},
		},
		{
			name: "declared_lo0_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces lo0 unit 0 family inet address 127.0.0.1/32",
			},
			out:   "lo0.0",
			links: map[string]int{"ge-0-0-0": 10, "lo": 1},
		},
		{
			name: "declared_irb_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces irb unit 0 family inet address 10.0.10.1/24",
			},
			out:   "irb.0",
			links: map[string]int{"ge-0-0-0": 10, "br-bd0": 50},
		},
		{
			name: "unitless_tunnel_non_zero_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces gr-0/0/0 tunnel source 10.0.0.1",
				"set interfaces gr-0/0/0 tunnel destination 10.0.0.2",
			},
			out:   "gr-0/0/0.1",
			links: map[string]int{"ge-0-0-0": 10, "gr-0-0-0": 30},
		},
		{
			name:  "unzoned_bind_only_st0_unit",
			setup: ipsecBindSetup("st0.0"),
			out:   "st0.0",
			links: map[string]int{"ge-0-0-0": 10, "st0.0": 42},
		},
		{
			name:  "zoned_bind_only_dotted_st0_referenced_bare",
			setup: ipsecBindSetup("st0.0", "set security zones security-zone vpn interfaces st0.0"),
			out:   "st0",
			links: map[string]int{"ge-0-0-0": 10, "st0.0": 42},
		},
	}

	for _, tc := range rejected {
		t.Run("rejected_"+tc.name, func(t *testing.T) {
			cmds := append(append([]string{}, tc.setup...),
				"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
				"set forwarding-options port-mirroring instance pm1 output interface "+tc.out,
			)
			lcfg, strictErr := compileLenient(t, cmds)
			if strictErr == nil {
				t.Fatalf("%s: strict CompileConfig accepted output %q that drops at runtime", tc.name, tc.out)
			}
			stubKernelLinks(t, tc.links)
			rows := buildInterfaceSnapshotsFrom(lcfg, nil)
			mirrors, excl := buildMirrorConfigSnapshots(lcfg, rows)
			if len(mirrors) != 0 || len(excl) != 1 || !strings.Contains(excl[0].Reason, "has no ifindex") {
				t.Fatalf("%s: mirrors=%+v excl=%+v, want 0 mirrors and 1 has-no-ifindex exclusion", tc.name, mirrors, excl)
			}
		})
	}
}
