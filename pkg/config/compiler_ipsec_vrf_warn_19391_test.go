package config

import (
	"strings"
	"testing"
)

func vrfIpsecWarnings19391(cfg *Config) []string {
	var out []string
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "#19391") {
			out = append(out, w)
		}
	}
	return out
}

func vrfIPsecFixtureTree19391(t *testing.T, extra ...string) *ConfigTree {
	t.Helper()
	// Include a default-instance outer interface and local-address so the
	// #12089/#14139/#15989 strict IPsec gates are satisfied and only the
	// #19391 VRF advisory behavior is under test.
	lines := []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 198.18.0.1/24",
		"set security zones security-zone untrust interfaces ge-0/0/0.0",
	}
	lines = append(lines, extra...)
	tree := &ConfigTree{}
	for _, line := range lines {
		path, err := ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	return tree
}

func TestIpsecVRFDroppedAdvisoryFiresOnEveryCompilePath19391(t *testing.T) {
	lines := []string{
		"set interfaces st0 unit 0 family inet address 10.255.0.1/30",
		"set routing-instances blue instance-type vrf",
		"set routing-instances blue interface st0.0",
		"set security ipsec vpn vpn-blue gateway 203.0.113.1",
		"set security ipsec vpn vpn-blue local-address 198.18.0.1",
		"set security ipsec vpn vpn-blue pre-shared-key ascii-text fixture-secret",
		"set security ipsec vpn vpn-blue bind-interface st0.0",
		"set security zones security-zone vpn interfaces st0.0",
	}

	for _, tc := range []struct {
		name    string
		compile func(*ConfigTree) (*Config, error)
	}{
		{"strict", CompileConfig},
		{"lenient", CompileConfigLenient},
		{"node0", func(tr *ConfigTree) (*Config, error) { return CompileConfigForNode(tr, 0) }},
		{"node1", func(tr *ConfigTree) (*Config, error) { return CompileConfigForNode(tr, 1) }},
		{"node0_lenient", func(tr *ConfigTree) (*Config, error) { return CompileConfigForNodeLenient(tr, 0) }},
		{"node1_lenient", func(tr *ConfigTree) (*Config, error) { return CompileConfigForNodeLenient(tr, 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := tc.compile(vrfIPsecFixtureTree19391(t, lines...))
			if err != nil {
				t.Fatalf("compile(%s): %v (advisory must never brick commit)", tc.name, err)
			}
			got := vrfIpsecWarnings19391(cfg)
			if len(got) != 1 {
				t.Fatalf("compile(%s): want 1 #19391 advisory, got %d: %v", tc.name, len(got), cfg.Warnings)
			}
			for _, want := range []string{
				"D11 OTHER_DOMAIN",
				"st0.0 (security ipsec vpn vpn-blue)",
				`routing-instance "blue" (vrf-blue)`,
				"xpf-usp1",
				"main routing table",
			} {
				if !strings.Contains(got[0], want) {
					t.Errorf("advisory missing %q: %s", want, got[0])
				}
			}
		})
	}
}

func TestIpsecVRFDroppedAdvisoryAggregatesAndMatchesBareBind19391(t *testing.T) {
	cfg, err := CompileConfig(vrfIPsecFixtureTree19391(t,
		"set interfaces st0 unit 0 family inet address 10.255.0.1/30",
		"set interfaces st1 unit 0 family inet address 10.255.1.1/30",
		"set interfaces st2 unit 0 family inet address 10.255.2.1/30",
		"set routing-instances alpha instance-type vrf",
		"set routing-instances alpha interface st0.0",
		"set routing-instances beta instance-type virtual-router",
		"set routing-instances beta interface st1.0",
		"set security ipsec vpn vpn-a gateway 203.0.113.1",
		"set security ipsec vpn vpn-a local-address 198.18.0.1",
		"set security ipsec vpn vpn-a pre-shared-key ascii-text secret-a",
		"set security ipsec vpn vpn-a bind-interface st0",
		"set security ipsec vpn vpn-b gateway 203.0.113.2",
		"set security ipsec vpn vpn-b local-address 198.18.0.1",
		"set security ipsec vpn vpn-b pre-shared-key ascii-text secret-b",
		"set security ipsec vpn vpn-b bind-interface st1.0",
		"set security ipsec vpn vpn-main gateway 203.0.113.3",
		"set security ipsec vpn vpn-main local-address 198.18.0.1",
		"set security ipsec vpn vpn-main pre-shared-key ascii-text secret-m",
		"set security ipsec vpn vpn-main bind-interface st2.0",
	))
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	got := vrfIpsecWarnings19391(cfg)
	if len(got) != 1 {
		t.Fatalf("want 1 aggregated #19391 advisory, got %d: %v", len(got), cfg.Warnings)
	}
	for _, want := range []string{
		"st0 (security ipsec vpn vpn-a)",
		`routing-instance "alpha" (vrf-alpha)`,
		"st1.0 (security ipsec vpn vpn-b)",
		`routing-instance "beta" (vrf-beta)`,
	} {
		if !strings.Contains(got[0], want) {
			t.Errorf("aggregated advisory missing %q: %s", want, got[0])
		}
	}
	if strings.Contains(got[0], "vpn-main") || strings.Contains(got[0], "st2.0") {
		t.Errorf("main-table VPN should not appear in VRF advisory: %s", got[0])
	}
}

func TestIpsecVRFDroppedAdvisoryQuietForMainAndForwardingInstances19391(t *testing.T) {
	cfg, err := CompileConfig(vrfIPsecFixtureTree19391(t,
		"set interfaces st0 unit 0 family inet address 10.255.0.1/30",
		"set routing-instances fwd instance-type forwarding",
		"set security ipsec vpn vpn-main gateway 203.0.113.1",
		"set security ipsec vpn vpn-main local-address 198.18.0.1",
		"set security ipsec vpn vpn-main pre-shared-key ascii-text secret-m",
		"set security ipsec vpn vpn-main bind-interface st0.0",
		"set security zones security-zone vpn interfaces st0.0",
	))
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	if got := vrfIpsecWarnings19391(cfg); len(got) != 0 {
		t.Fatalf("unexpected #19391 advisory for main-table VPN / forwarding instance: %v", got)
	}

	// Non-vacuous check on the forwarding-instance exclusion: attach st0.0 as
	// an explicit member of a forwarding instance and verify no #19391 warning
	// fires, while switching the identical instance to vrf DOES fire one.
	fwdCfg := &Config{
		RoutingInstances: []*RoutingInstanceConfig{{
			Name: "fwd", InstanceType: "forwarding", Interfaces: []string{"st0.0"},
		}},
		Security: SecurityConfig{
			IPsec: IPsecConfig{
				VPNs: map[string]*IPsecVPN{"vpn-main": {Name: "vpn-main", BindInterface: "st0.0"}},
			},
		},
	}
	appendIpsecVRFDroppedAdvisory19391Locked(fwdCfg)
	if got := vrfIpsecWarnings19391(fwdCfg); len(got) != 0 {
		t.Fatalf("forwarding instance with st0.0 member emitted #19391 warning: %v", got)
	}
	fwdCfg.RoutingInstances[0].InstanceType = "vrf"
	appendIpsecVRFDroppedAdvisory19391Locked(fwdCfg)
	if got := vrfIpsecWarnings19391(fwdCfg); len(got) != 1 {
		t.Fatalf("control vrf instance with st0.0 member emitted %d #19391 warnings, want 1", len(got))
	}
}
