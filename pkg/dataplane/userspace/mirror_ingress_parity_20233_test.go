package userspace

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestPortMirroringIngressCommitRuntimeParity_20233 verifies that the
// port-mirroring ingress gate (#19202/#20233) shares the exact
// materialization predicate of buildInterfaceSnapshotsFrom +
// buildMirrorConfigSnapshots: unmaterialized shapes (lo0, lo0.0, irb.0,
// unzoned bind-only st0.0, bare st0 under dotted bind-interface st0.0)
// are rejected at strict commit and drop with `has no ifindex` on lenient
// load, while zoned bind-only secure tunnels matching their synthesized
// row name commit cleanly and install mirror rows.
func TestPortMirroringIngressCommitRuntimeParity_20233(t *testing.T) {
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
		_, strictErr := config.CompileConfig(tree)
		lcfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		return lcfg, strictErr
	}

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
			"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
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
		name     string
		setup    []string
		in       string
		links    map[string]int
		wantInIf int
	}{
		{
			name:     "zoned_bind_only_dotted_st0_unit",
			setup:    ipsecBindSetup("st0.0", "set security zones security-zone vpn interfaces st0.0"),
			in:       "st0.0",
			links:    map[string]int{"ge-0-0-1": 11, "st0.0": 42},
			wantInIf: 42,
		},
		{
			name:     "zoned_bind_only_bare_st0",
			setup:    ipsecBindSetup("st0", "set security zones security-zone vpn interfaces st0"),
			in:       "st0",
			links:    map[string]int{"ge-0-0-1": 11, "st0": 43},
			wantInIf: 43,
		},
	}

	for _, tc := range accepted {
		t.Run("accepted_"+tc.name, func(t *testing.T) {
			cmds := append(append([]string{}, tc.setup...),
				"set forwarding-options port-mirroring instance pm1 input ingress interface "+tc.in,
				"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.0",
			)
			cfg := compileStrict(t, cmds)
			stubKernelLinks(t, tc.links)
			rows := buildInterfaceSnapshotsFrom(cfg, nil)
			mirrors, excl := buildMirrorConfigSnapshots(cfg, rows)
			if len(excl) != 0 {
				t.Fatalf("%s: unexpected mirror exclusions: %+v", tc.name, excl)
			}
			if len(mirrors) != 1 || mirrors[0].IngressIfindex != tc.wantInIf {
				t.Fatalf("%s: mirrors=%+v, want 1 mirror with IngressIfindex=%d", tc.name, mirrors, tc.wantInIf)
			}
		})
	}

	rejected := []struct {
		name  string
		setup []string
		in    string
		links map[string]int
	}{
		{
			name: "undeclared_lo0_bare",
			setup: []string{
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			},
			in:    "lo0",
			links: map[string]int{"ge-0-0-1": 11, "lo": 1},
		},
		{
			name: "undeclared_lo0_unit",
			setup: []string{
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			},
			in:    "lo0.0",
			links: map[string]int{"ge-0-0-1": 11, "lo": 1},
		},
		{
			name: "declared_lo0_unit",
			setup: []string{
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
				"set interfaces lo0 unit 0 family inet address 127.0.0.1/32",
			},
			in:    "lo0.0",
			links: map[string]int{"ge-0-0-1": 11, "lo": 1},
		},
		{
			name: "declared_irb_unit",
			setup: []string{
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
				"set interfaces irb unit 0 family inet address 10.0.10.1/24",
			},
			in:    "irb.0",
			links: map[string]int{"ge-0-0-1": 11, "br-bd0": 50},
		},
		{
			name:  "unzoned_bind_only_st0_unit",
			setup: ipsecBindSetup("st0.0"),
			in:    "st0.0",
			links: map[string]int{"ge-0-0-1": 11, "st0.0": 42},
		},
		{
			name:  "zoned_bind_only_dotted_st0_referenced_bare",
			setup: ipsecBindSetup("st0.0", "set security zones security-zone vpn interfaces st0.0"),
			in:    "st0",
			links: map[string]int{"ge-0-0-1": 11, "st0.0": 42},
		},
	}

	for _, tc := range rejected {
		t.Run("rejected_"+tc.name, func(t *testing.T) {
			cmds := append(append([]string{}, tc.setup...),
				"set forwarding-options port-mirroring instance pm1 input ingress interface "+tc.in,
				"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.0",
			)
			lcfg, strictErr := compileLenient(t, cmds)
			if strictErr == nil {
				t.Fatalf("%s: strict CompileConfig accepted ingress %q that drops at runtime", tc.name, tc.in)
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
