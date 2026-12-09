package frr

import (
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func compileStaticNextHopIfNameConfig19366(t *testing.T) *config.Config {
	t.Helper()
	tree := &config.ConfigTree{}
	lines := []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster authentication-key test-cluster-psk-19366",
		"set chassis cluster reth-count 2",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-0/0/1 vlan-tagging",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.1.0.1/24",
		"set interfaces ge-0/0/1 unit 100 vlan-id 50 family inet address 10.50.0.1/24",
		"set interfaces ge-0/0/1 unit 100 family inet6 address 2001:db8:50::1/64",
		"set interfaces ge-0/0/3 vlan-tagging",
		"set interfaces ge-0/0/3 unit 0 vlan-id 100 family inet address 10.100.0.1/24",
		"set interfaces ge-0/0/2 gigether-options redundant-parent reth0",
		"set interfaces reth0 redundant-ether-options redundancy-group 1",
		"set interfaces reth0 vlan-tagging",
		"set interfaces reth0 unit 0 family inet address 10.2.0.1/24",
		"set interfaces reth0 unit 50 vlan-id 99 family inet address 10.99.0.1/24",
		"set interfaces reth0 unit 100 vlan-id 50 family inet address 10.52.0.1/24",
		"set interfaces reth0 unit 100 family inet6 address 2001:db8:52::1/64",
		"set interfaces eth0.0 unit 0 family inet address 10.10.0.1/24",
		"set interfaces eth0.100 unit 0 family inet address 10.11.0.1/24",
		"set interfaces ge-0/0/5.0 unit 0 family inet address 10.15.0.1/24",
		"set interfaces wan0 description unmodeled-unit0-control",
		"set interfaces st0 unit 0 family inet address 169.254.0.1/30",
		"set interfaces st1 unit 0 family inet address 169.254.1.1/30",
		"set interfaces gr-0/0/0 unit 0 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 0 tunnel source 198.51.100.1",
		"set interfaces gr-0/0/0 unit 0 tunnel destination 198.51.100.2",
		"set interfaces gr-0/0/0 unit 0 family inet address 169.254.10.1/30",
		"set interfaces gr-0/0/0 unit 1 tunnel mode gre",
		"set interfaces gr-0/0/0 unit 1 tunnel source 198.51.100.1",
		"set interfaces gr-0/0/0 unit 1 tunnel destination 198.51.100.3",
		"set interfaces gr-0/0/0 unit 1 family inet address 169.254.11.1/30",
		"set security ipsec vpn vpn-bare bind-interface st0",
		"set security ipsec vpn vpn-bare ike gateway 198.51.100.10",
		"set security ipsec vpn vpn-bare pre-shared-key test-psk-bare-19366",
		"set security ipsec vpn vpn-dotted bind-interface st1.0",
		"set security ipsec vpn vpn-dotted ike gateway 198.51.100.11",
		"set security ipsec vpn vpn-dotted pre-shared-key test-psk-dotted-19366",
	}
	for _, l := range lines {
		path, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		tree.SetPath(path)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	return cfg
}

func TestGenerateStaticRouteKernelIfName19366(t *testing.T) {
	cfg := compileStaticNextHopIfNameConfig19366(t)
	// Include a route referencing st0.0 and st1.0 so DeclaredNetdevsForConfig
	// populates secure-tunnel bindings identically to production assembly.
	cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{{
		Destination: "10.200.0.0/16",
		NextHops: []config.NextHopEntry{
			{Interface: "st0.0"},
			{Interface: "st1.0"},
		},
	}}
	declared := DeclaredNetdevsForConfig(cfg, nil)
	rethMap := cfg.RethToPhysical()
	m := New()

	cases := []struct {
		name     string
		sr       *config.StaticRoute
		declared map[string]string
		rethMap  map[string]string
		want     string
	}{
		{
			name: "junos unit 0 untagged",
			sr: &config.StaticRoute{
				Destination: "10.99.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.1.0.254", Interface: "ge-0/0/1.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.99.0.0/16 10.1.0.254 ge-0-0-1 5\n",
		},
		{
			name: "junos unit 0 with vlan-id 100",
			sr: &config.StaticRoute{
				Destination: "10.100.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.100.0.254", Interface: "ge-0/0/3.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.100.0.0/16 10.100.0.254 ge-0-0-3.100 5\n",
		},
		{
			name: "junos unit 100 with vlan-id 50",
			sr: &config.StaticRoute{
				Destination: "10.50.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.50.0.254", Interface: "ge-0/0/1.100"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.50.0.0/16 10.50.0.254 ge-0-0-1.50 5\n",
		},
		{
			name: "cross-spelled linux base unit 100 with vlan-id 50",
			sr: &config.StaticRoute{
				Destination: "10.51.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.50.0.254", Interface: "ge-0-0-1.100"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.51.0.0/16 10.50.0.254 ge-0-0-1.50 5\n",
		},
		{
			name: "reth unit 100 with vlan-id 50",
			sr: &config.StaticRoute{
				Destination: "10.52.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.52.0.254", Interface: "reth0.100"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.52.0.0/16 10.52.0.254 ge-0-0-2.50 5\n",
		},
		{
			name: "reth unit 0 untagged",
			sr: &config.StaticRoute{
				Destination: "10.53.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.2.0.254", Interface: "reth0.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.53.0.0/16 10.2.0.254 ge-0-0-2 5\n",
		},
		{
			name: "reth bare with nil rethMap (standalone CLI apply parity)",
			sr: &config.StaticRoute{
				Destination: "10.54.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.2.0.254", Interface: "reth0"}},
			},
			declared: declared,
			rethMap:  nil,
			want:     "ip route 10.54.0.0/16 10.2.0.254 ge-0-0-2 5\n",
		},
		{
			name: "declared dotted eth0.0 preserved verbatim (#9821)",
			sr: &config.StaticRoute{
				Destination: "10.10.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.10.0.254", Interface: "eth0.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.10.0.0/16 10.10.0.254 eth0.0 5\n",
		},
		{
			name: "declared dotted eth0.0 preserved even with nil declaredNetdevs",
			sr: &config.StaticRoute{
				Destination: "10.10.1.0/24",
				NextHops:    []config.NextHopEntry{{Address: "10.10.0.254", Interface: "eth0.0"}},
			},
			declared: nil,
			rethMap:  rethMap,
			want:     "ip route 10.10.1.0/24 10.10.0.254 eth0.0 5\n",
		},
		{
			name: "declared dotted eth0.100 preserved verbatim (#9821)",
			sr: &config.StaticRoute{
				Destination: "10.11.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.11.0.254", Interface: "eth0.100"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.11.0.0/16 10.11.0.254 eth0.100 5\n",
		},
		{
			name: "declared dotted ge-0/0/5.0 in slash spelling",
			sr: &config.StaticRoute{
				Destination: "10.15.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.15.0.254", Interface: "ge-0/0/5.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.15.0.0/16 10.15.0.254 ge-0-0-5.0 5\n",
		},
		{
			name: "dash-spelled declared dotted ge-0-0-5.0",
			sr: &config.StaticRoute{
				Destination: "10.15.2.0/24",
				NextHops:    []config.NextHopEntry{{Address: "10.15.0.254", Interface: "ge-0-0-5.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.15.2.0/24 10.15.0.254 ge-0-0-5.0 5\n",
		},
		{
			name: "unmodeled unit-0 collapse wan0.0 -> wan0 with resolver and declaredNetdevs",
			sr: &config.StaticRoute{
				Destination: "10.16.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.16.0.1", Interface: "wan0.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.16.0.0/16 10.16.0.1 wan0 5\n",
		},
		{
			name: "declared dotted ge-0/0/5.0 unit-0 ref ge-0/0/5.0.0",
			sr: &config.StaticRoute{
				Destination: "10.15.1.0/24",
				NextHops:    []config.NextHopEntry{{Address: "10.15.0.254", Interface: "ge-0/0/5.0.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.15.1.0/24 10.15.0.254 ge-0-0-5.0 5\n",
		},
		{
			name: "secure tunnel bare bind st0.0 -> st0",
			sr: &config.StaticRoute{
				Destination: "10.200.0.0/16",
				NextHops:    []config.NextHopEntry{{Interface: "st0.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.200.0.0/16 st0 5\n",
		},
		{
			name: "secure tunnel dotted bind st1.0 -> st1.0 (#9942)",
			sr: &config.StaticRoute{
				Destination: "10.201.0.0/16",
				NextHops:    []config.NextHopEntry{{Interface: "st1.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.201.0.0/16 st1.0 5\n",
		},
		{
			name: "gre tunnel unit 0 -> gr-0-0-0",
			sr: &config.StaticRoute{
				Destination: "10.210.0.0/16",
				NextHops:    []config.NextHopEntry{{Interface: "gr-0/0/0.0"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.210.0.0/16 gr-0-0-0 5\n",
		},
		{
			name: "gre tunnel unit 1 -> gr-0-0-0u1",
			sr: &config.StaticRoute{
				Destination: "10.211.0.0/16",
				NextHops:    []config.NextHopEntry{{Interface: "gr-0/0/0.1"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.211.0.0/16 gr-0-0-0u1 5\n",
		},
		{
			name: "undeclared kernel device verbatim",
			sr: &config.StaticRoute{
				Destination: "10.220.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.220.0.1", Interface: "ge-0-0-9.50"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ip route 10.220.0.0/16 10.220.0.1 ge-0-0-9.50 5\n",
		},
		{
			name: "ipv6 link-local with junos unit!=vlan-id",
			sr: &config.StaticRoute{
				Destination: "2001:db8:200::/48",
				NextHops:    []config.NextHopEntry{{Address: "fe80::1", Interface: "ge-0/0/1.100"}},
			},
			declared: declared,
			rethMap:  rethMap,
			want:     "ipv6 route 2001:db8:200::/48 fe80::1 ge-0-0-1.50 5\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := m.generateStaticRouteInTable(tc.sr, "", 0, tc.rethMap, nil, tc.declared, cfg.ResolveKernelIfName)
			if got != tc.want {
				t.Fatalf("render = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestBuildManagedSectionStaticNextHopIfName19366(t *testing.T) {
	cfg := compileStaticNextHopIfNameConfig19366(t)
	m := New()
	fc := &FullConfig{
		RethMap:         cfg.RethToPhysical(),
		DeclaredNetdevs: DeclaredNetdevsForConfig(cfg, nil),
		IfNameResolver:  cfg.ResolveKernelIfName,
		// Inferred IPv6 gateway on reth0 unit 100 (vlan-id 50) arrives as
		// "reth0.50" from inferIPv6StaticNextHopInterfaces. Even though reth0
		// also defines unit 50 with vlan-id 99, the inferred suffix is already
		// the VLAN ID and must resolve to ge-0-0-2.50, never ge-0-0-2.99.
		IPv6NextHopInterfaces: map[string]map[string]string{
			"": {"fe80::52": "reth0.50"},
		},
		OSPF: &config.OSPFConfig{
			Areas: []*config.OSPFArea{{
				ID:         "0.0.0.0",
				Interfaces: []*config.OSPFInterface{{Name: "ge-0/0/1.0"}},
			}},
			Export: []string{"static"},
		},
		StaticRoutes: []*config.StaticRoute{
			{
				Destination: "10.60.0.0/16",
				NextHops: []config.NextHopEntry{
					{Address: "10.50.0.254", Interface: "ge-0/0/1.100"},
					{Address: "10.52.0.254", Interface: "reth0.100", Preference: 25, HasPreference: true, Metric: 40, HasMetric: true},
				},
			},
			{
				Destination: "10.61.0.0/16",
				NextHops: []config.NextHopEntry{
					{Address: "10.10.0.254", Interface: "eth0.0", Preference: 30, HasPreference: true, Metric: 50, HasMetric: true},
				},
			},
		},
		Inet6StaticRoutes: []*config.StaticRoute{
			{
				Destination: "2001:db8:60::/48",
				NextHops: []config.NextHopEntry{
					{Address: "fe80::1", Interface: "ge-0/0/1.100"},
					{Address: "fe80::52"},
				},
			},
		},
		Instances: []InstanceConfig{
			{
				Name:    "BLUE",
				VRFName: "vrf-BLUE",
				StaticRoutes: []*config.StaticRoute{{
					Destination: "10.70.0.0/16",
					NextHops:    []config.NextHopEntry{{Interface: "ge-0/0/1.0"}},
				}},
				Inet6StaticRoutes: []*config.StaticRoute{{
					Destination: "2001:db8:70::/48",
					NextHops:    []config.NextHopEntry{{Address: "fe80::2", Interface: "reth0.100"}},
				}},
			},
			{
				Name:    "FBF",
				TableID: 120,
				StaticRoutes: []*config.StaticRoute{{
					Destination: "10.80.0.0/16",
					NextHops:    []config.NextHopEntry{{Address: "10.100.0.254", Interface: "ge-0/0/3.0"}},
				}},
			},
		},
	}

	section := m.buildManagedSection(fc)
	wantLines := []string{
		"ip route 10.60.0.0/16 10.50.0.254 ge-0-0-1.50 5\n",
		"ip route 10.60.0.0/16 10.52.0.254 ge-0-0-2.50 25\n",
		"ip route 10.61.0.0/16 10.10.0.254 eth0.0 30\n",
		"ipv6 route 2001:db8:60::/48 fe80::1 ge-0-0-1.50 5\n",
		"ipv6 route 2001:db8:60::/48 fe80::52 ge-0-0-2.50 5\n",
		"ip route 10.70.0.0/16 ge-0-0-1 5 vrf vrf-BLUE\n",
		"ipv6 route 2001:db8:70::/48 fe80::2 ge-0-0-2.50 5 vrf vrf-BLUE\n",
		"ip route 10.80.0.0/16 10.100.0.254 ge-0-0-3.100 5 table 120\n",
		// QNH metric redistribution route-maps must match the same resolved
		// kernel devices (including preserving declared dotted eth0.0).
		" match interface ge-0-0-2.50\n",
		" match interface eth0.0\n",
	}
	for _, want := range wantLines {
		if !strings.Contains(section, want) {
			t.Errorf("managed section missing %q:\n%s", want, section)
		}
	}
	if strings.Contains(section, "ge-0-0-2.99") {
		t.Errorf("inferred IPv6 interface reth0.50 was wrongly re-parsed as unit 50 (vlan-id 99):\n%s", section)
	}

	// RenderStaticLines (fast install) must match buildManagedSection line-for-line
	// and never emit a slash in any interface operand.
	fastLines := m.RenderStaticLines(fc)
	wantFast := []string{
		"ip route 10.60.0.0/16 10.50.0.254 ge-0-0-1.50 5",
		"ip route 10.60.0.0/16 10.52.0.254 ge-0-0-2.50 25",
		"ip route 10.61.0.0/16 10.10.0.254 eth0.0 30",
		"ipv6 route 2001:db8:60::/48 fe80::1 ge-0-0-1.50 5",
		"ipv6 route 2001:db8:60::/48 fe80::52 ge-0-0-2.50 5",
		"ip route 10.70.0.0/16 ge-0-0-1 5 vrf vrf-BLUE",
		"ipv6 route 2001:db8:70::/48 fe80::2 ge-0-0-2.50 5 vrf vrf-BLUE",
		"ip route 10.80.0.0/16 10.100.0.254 ge-0-0-3.100 5 table 120",
	}
	if len(fastLines) != len(wantFast) {
		t.Fatalf("RenderStaticLines = %q (len %d), want %q (len %d)", fastLines, len(fastLines), wantFast, len(wantFast))
	}
	for i, want := range wantFast {
		if fastLines[i] != want {
			t.Errorf("RenderStaticLines[%d] = %q, want %q", i, fastLines[i], want)
		}
		fields := strings.Fields(fastLines[i])
		// fields[2] is the CIDR prefix; no subsequent operand may contain '/'.
		for _, tok := range fields[3:] {
			if strings.Contains(tok, "/") {
				t.Errorf("rendered static route operand %q carries illegal slash in %q", tok, fastLines[i])
			}
		}
	}
}

func TestStaticNextHopIfNameNilResolverFallback19366(t *testing.T) {
	m := New()
	declared := declaredNetdevs9821("eth0.0", "ge-0/0/5.0")
	rethMap := map[string]string{"reth0": "ge-0/0/2"}

	cases := []struct {
		name  string
		iface string
		want  string
	}{
		{"junos unit 0 slash converted", "ge-0/0/1.0", "ip route 10.99.0.0/16 10.0.0.1 ge-0-0-1 5\n"},
		{"junos unit 100 slash converted", "ge-0/0/1.100", "ip route 10.99.0.0/16 10.0.0.1 ge-0-0-1.100 5\n"},
		{"reth unit 50 translated", "reth0.50", "ip route 10.99.0.0/16 10.0.0.1 ge-0-0-2.50 5\n"},
		{"declared dotted eth0.0 preserved", "eth0.0", "ip route 10.99.0.0/16 10.0.0.1 eth0.0 5\n"},
		{"declared dotted ge-0/0/5.0 preserved", "ge-0/0/5.0", "ip route 10.99.0.0/16 10.0.0.1 ge-0-0-5.0 5\n"},
		{"whitespace operand dropped by belt", "ge-0/0/1.0 injected", ""},
		{"newline operand dropped by belt", "ge-0/0/1.0\ninjected", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sr := &config.StaticRoute{
				Destination: "10.99.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.0.0.1", Interface: tc.iface}},
			}
			got := m.generateStaticRouteInTable(sr, "", 0, rethMap, nil, declared, nil)
			if got != tc.want {
				t.Fatalf("nil-resolver render(%q) = %q, want %q", tc.iface, got, tc.want)
			}
		})
	}

	// Nil-IfNameResolver QNH metric route-map must still apply RethMap so
	// `match interface` agrees with the rendered static route.
	qnhFC := &FullConfig{
		RethMap:         rethMap,
		DeclaredNetdevs: declared,
		OSPF: &config.OSPFConfig{
			Areas: []*config.OSPFArea{{
				ID:         "0.0.0.0",
				Interfaces: []*config.OSPFInterface{{Name: "ge-0-0-1"}},
			}},
			Export: []string{"static"},
		},
		StaticRoutes: []*config.StaticRoute{{
			Destination: "10.99.0.0/16",
			NextHops: []config.NextHopEntry{{
				Address: "10.0.0.1", Interface: "reth0.50",
				Preference: 25, HasPreference: true, Metric: 40, HasMetric: true,
			}},
		}},
	}
	section := m.buildManagedSection(qnhFC)
	for _, want := range []string{
		"ip route 10.99.0.0/16 10.0.0.1 ge-0-0-2.50 25\n",
		" match interface ge-0-0-2.50\n",
	} {
		if !strings.Contains(section, want) {
			t.Errorf("nil-resolver QNH section missing %q:\n%s", want, section)
		}
	}
}

// TestDeclaredDottedAlongsideStructuralReth19366 pins #8994/#19437 exact-
// declared-first precedence when a declared dotted interface (bond0.0,
// bond0.0.50) shares a prefix with a structural RETH owner (bond0 -> ge-0/0/1),
// plus a declared dotted structural RETH owner (bond1.0 -> ge-0/0/2), across
// explicit (with and without RethMap), inferred IPv6, and nil-resolver paths.
func TestDeclaredDottedAlongsideStructuralReth19366(t *testing.T) {
	tree := &config.ConfigTree{}
	for _, l := range []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster authentication-key test-cluster-psk-19366-reth",
		"set chassis cluster reth-count 2",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set chassis cluster redundancy-group 2 node 0 priority 200",
		"set chassis cluster redundancy-group 2 node 1 priority 100",
		"set interfaces ge-0/0/1 gigether-options redundant-parent bond0",
		"set interfaces bond0 redundant-ether-options redundancy-group 1",
		"set interfaces bond0 vlan-tagging",
		"set interfaces bond0 unit 0 family inet address 10.1.0.1/24",
		"set interfaces bond0 unit 50 vlan-id 50 family inet address 10.50.0.1/24",
		// Independent declared dotted interface whose prefix matches RETH bond0.
		"set interfaces bond0.0 vlan-tagging",
		"set interfaces bond0.0 unit 0 family inet address 10.2.0.1/24",
		"set interfaces bond0.0 unit 50 vlan-id 50 family inet address 10.51.0.1/24",
		"set interfaces bond0.0 unit 100 vlan-id 60 family inet address 10.60.0.1/24",
		// Declared dotted structural RETH owner itself (vlan-tagged unit 50).
		"set interfaces ge-0/0/2 gigether-options redundant-parent bond1.0",
		"set interfaces bond1.0 redundant-ether-options redundancy-group 2",
		"set interfaces bond1.0 vlan-tagging",
		"set interfaces bond1.0 unit 50 vlan-id 50 family inet address 10.52.0.1/24",
	} {
		path, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		tree.SetPath(path)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	declared := DeclaredNetdevsForConfig(cfg, nil)
	rethMap := cfg.RethToPhysical()
	m := New()

	explicitCases := []struct {
		name    string
		iface   string
		rethMap map[string]string
		want    string
	}{
		{"bare structural reth bond0", "bond0", rethMap, "ge-0-0-1"},
		{"structural reth vlan bond0.50", "bond0.50", rethMap, "ge-0-0-1.50"},
		{"declared dotted bond0.0 not split as reth", "bond0.0", rethMap, "bond0.0"},
		{"declared dotted bond0.0 unit 0", "bond0.0.0", rethMap, "bond0.0"},
		{"declared dotted bond0.0 unit 50 not split as reth", "bond0.0.50", rethMap, "bond0.0.50"},
		{"declared dotted bond0.0 unit 100 vlan-id 60", "bond0.0.100", rethMap, "bond0.0.60"},
		{"declared dotted structural reth bond1.0 with rethMap", "bond1.0", rethMap, "ge-0-0-2"},
		{"declared dotted structural reth bond1.0 with nil rethMap", "bond1.0", nil, "ge-0-0-2"},
		{"declared dotted structural reth unit bond1.0.50", "bond1.0.50", rethMap, "ge-0-0-2.50"},
	}
	for _, tc := range explicitCases {
		t.Run("explicit/"+tc.name, func(t *testing.T) {
			sr := &config.StaticRoute{
				Destination: "10.99.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.0.0.1", Interface: tc.iface}},
			}
			got := m.generateStaticRouteInTable(sr, "", 0, tc.rethMap, nil, declared, cfg.ResolveKernelIfName)
			want := "ip route 10.99.0.0/16 10.0.0.1 " + tc.want + " 5\n"
			if got != want {
				t.Fatalf("render(%q) = %q, want %q", tc.iface, got, want)
			}
		})
	}

	inferredCases := []struct {
		name     string
		inferred string
		want     string
	}{
		{"inferred bond0.50 -> ge-0-0-1.50", "bond0.50", "ge-0-0-1.50"},
		{"inferred bond0.0 stays bond0.0", "bond0.0", "bond0.0"},
		{"inferred bond0.0.50 stays bond0.0.50", "bond0.0.50", "bond0.0.50"},
		{"inferred bond1.0 -> ge-0-0-2", "bond1.0", "ge-0-0-2"},
		{"inferred bond1.0.50 -> ge-0-0-2.50", "bond1.0.50", "ge-0-0-2.50"},
	}
	for _, tc := range inferredCases {
		t.Run("inferred/"+tc.name, func(t *testing.T) {
			sr := &config.StaticRoute{
				Destination: "2001:db8:99::/48",
				NextHops:    []config.NextHopEntry{{Address: "fe80::1"}},
			}
			nhIfaces := map[string]map[string]string{"": {"fe80::1": tc.inferred}}
			got := m.generateStaticRouteInTable(sr, "", 0, rethMap, nhIfaces, declared, cfg.ResolveKernelIfName)
			want := "ipv6 route 2001:db8:99::/48 fe80::1 " + tc.want + " 5\n"
			if got != want {
				t.Fatalf("inferred render(%q) = %q, want %q", tc.inferred, got, want)
			}
			// Nil-resolver explicit fallback uses the same applyStaticRethMap
			// precedence and must agree identically.
			nilSR := &config.StaticRoute{
				Destination: "10.99.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.0.0.1", Interface: tc.inferred}},
			}
			gotNil := m.generateStaticRouteInTable(nilSR, "", 0, rethMap, nil, declared, nil)
			wantNil := "ip route 10.99.0.0/16 10.0.0.1 " + tc.want + " 5\n"
			if gotNil != wantNil {
				t.Fatalf("nil-resolver render(%q) = %q, want %q", tc.inferred, gotNil, wantNil)
			}
		})
	}

	// Tolerant-load dash-spelled declared dotted collision: both ge-0/0/5
	// (with unit 0 vlan-id 100) and declared dotted ge-0/0/5.0 exist in
	// config.Interfaces; dash-spelled ge-0-0-5.0 must still resolve to the
	// declared dotted device ge-0-0-5.0, never ge-0-0-5.100 or ge-0-0-5.
	t.Run("dash-spelled declared dotted collision alongside undotted base", func(t *testing.T) {
		colCfg := &config.Config{Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
			"ge-0/0/5": {
				Name: "ge-0/0/5",
				Units: map[int]*config.InterfaceUnit{
					0: {Number: 0, VlanID: 100},
				},
			},
			"ge-0/0/5.0": {
				Name: "ge-0/0/5.0",
				Units: map[int]*config.InterfaceUnit{
					0: {Number: 0},
				},
			},
		}}}
		colDecl := DeclaredNetdevsForConfig(colCfg, nil)
		sr := &config.StaticRoute{
			Destination: "10.15.3.0/24",
			NextHops:    []config.NextHopEntry{{Address: "10.15.0.254", Interface: "ge-0-0-5.0"}},
		}
		got := m.generateStaticRouteInTable(sr, "", 0, nil, nil, colDecl, colCfg.ResolveKernelIfName)
		want := "ip route 10.15.3.0/24 10.15.0.254 ge-0-0-5.0 5\n"
		if got != want {
			t.Fatalf("collision render(ge-0-0-5.0) = %q, want %q", got, want)
		}
	})
}

// TestQNHMetricNextHopPrefixListSpellingInvariant19366 pins that QNH
// next-hop prefix-list names hash the resolved kernel interface rather than
// the raw authored spelling, so slash and dash spellings produce identical
// FRR object names.
func TestQNHMetricNextHopPrefixListSpellingInvariant19366(t *testing.T) {
	cfg := compileStaticNextHopIfNameConfig19366(t)
	build := func(iface string) *qnhMetricSet11447 {
		fc := &FullConfig{
			RethMap:         cfg.RethToPhysical(),
			DeclaredNetdevs: DeclaredNetdevsForConfig(cfg, nil),
			IfNameResolver:  cfg.ResolveKernelIfName,
			StaticRoutes: []*config.StaticRoute{{
				Destination: "10.60.0.0/16",
				NextHops: []config.NextHopEntry{{
					Address: "10.50.0.254", Interface: iface,
					Preference: 25, HasPreference: true, Metric: 40, HasMetric: true,
				}},
			}},
		}
		return buildQNHMetricSet11447(fc, nil)
	}
	slashSet := build("ge-0/0/1.100")
	dashSet := build("ge-0-0-1.100")
	if slashSet == nil || dashSet == nil || slashSet.global == nil || dashSet.global == nil {
		t.Fatalf("expected non-nil QNH metric sets: slash=%v dash=%v", slashSet, dashSet)
	}
	if len(slashSet.global.routes) != 1 || len(dashSet.global.routes) != 1 {
		t.Fatalf("unexpected QNH route counts: slash=%d dash=%d", len(slashSet.global.routes), len(dashSet.global.routes))
	}
	sr, dr := slashSet.global.routes[0], dashSet.global.routes[0]
	if sr.interfaceName != "ge-0-0-1.50" || dr.interfaceName != "ge-0-0-1.50" {
		t.Fatalf("resolved interfaces = (%q, %q), want ge-0-0-1.50", sr.interfaceName, dr.interfaceName)
	}
	if sr.nextHopList != dr.nextHopList {
		t.Fatalf("nextHopList differs across slash/dash spellings: %q vs %q", sr.nextHopList, dr.nextHopList)
	}
}

// TestDashSpelledDeclaredDottedPrecedence19366 pins exact authored-key
// resolution without the legacy baseNoZero heuristic (#19366 review fold):
//   - ge-0-0-5.100 alongside ge-0/0/5 (unit 100 vlan-id 50) -> ge-0-0-5.100
//   - ge-0-0-5.0 alongside structural RETH ge-0/0/5 -> ge-0/0/2 -> ge-0-0-5.0
//   - gr-0-0-0.1 alongside gr-0/0/0 unit 1 GRE (gr-0-0-0u1) -> gr-0-0-0.1
//   - ge-0-0-9.0 referencing declared dotted structural RETH ge-0/0/9.0 -> ge-0/0/2
//     resolves to ge-0-0-2 across wired-rethMap, nil-rethMap, nil-resolver, and
//     inferred IPv6 paths (including VLAN suffix ge-0-0-9.0.50 -> ge-0-0-2.50).
//   - unknown unit fallback ge-0/0/1.999 -> ge-0-0-1.999.
func TestDashSpelledDeclaredDottedPrecedence19366(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
				"ge-0/0/2": {
					Name:            "ge-0/0/2",
					RedundantParent: "ge-0/0/5",
				},
				"ge-0/0/3": {
					Name:            "ge-0/0/3",
					RedundantParent: "ge-0/0/9.0",
				},
				"ge-0/0/5": {
					Name: "ge-0/0/5",
					Units: map[int]*config.InterfaceUnit{
						0:   {Number: 0},
						100: {Number: 100, VlanID: 50},
					},
				},
				"ge-0/0/5.0": {
					Name: "ge-0/0/5.0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
				"ge-0/0/5.100": {
					Name: "ge-0/0/5.100",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
				"gr-0/0/0": {
					Name: "gr-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						1: {Number: 1, Tunnel: &config.TunnelConfig{Name: "gr-0-0-0u1", Mode: "gre"}},
					},
				},
				"gr-0/0/0.1": {
					Name: "gr-0/0/0.1",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0},
					},
				},
				"ge-0/0/9.0": {
					Name: "ge-0/0/9.0",
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0},
						50: {Number: 50, VlanID: 50},
					},
				},
			},
		},
	}
	declared := DeclaredNetdevsForConfig(cfg, nil)
	rethMap := cfg.RethToPhysical()
	m := New()

	cases := []struct {
		name     string
		iface    string
		rethMap  map[string]string
		resolver func(string) string
		inferred bool
		want     string
	}{
		{
			name:     "dash-spelled ge-0-0-5.100 alongside unit 100 vlan-id 50 stays ge-0-0-5.100",
			iface:    "ge-0-0-5.100",
			rethMap:  rethMap,
			resolver: cfg.ResolveKernelIfName,
			want:     "ge-0-0-5.100",
		},
		{
			name:     "dash-spelled ge-0-0-5.0 alongside structural RETH ge-0/0/5 stays ge-0-0-5.0",
			iface:    "ge-0-0-5.0",
			rethMap:  rethMap,
			resolver: cfg.ResolveKernelIfName,
			want:     "ge-0-0-5.0",
		},
		{
			name:     "dash-spelled gr-0-0-0.1 alongside GRE unit 1 stays gr-0-0-0.1",
			iface:    "gr-0-0-0.1",
			rethMap:  rethMap,
			resolver: cfg.ResolveKernelIfName,
			want:     "gr-0-0-0.1",
		},
		{
			name:     "dash-spelled declared dotted structural RETH ge-0-0-9.0 with rethMap",
			iface:    "ge-0-0-9.0",
			rethMap:  rethMap,
			resolver: cfg.ResolveKernelIfName,
			want:     "ge-0-0-3",
		},
		{
			name:     "dash-spelled declared dotted structural RETH ge-0-0-9.0 with nil rethMap",
			iface:    "ge-0-0-9.0",
			rethMap:  nil,
			resolver: cfg.ResolveKernelIfName,
			want:     "ge-0-0-3",
		},
		{
			name:     "dash-spelled declared dotted structural RETH ge-0-0-9.0 with nil resolver",
			iface:    "ge-0-0-9.0",
			rethMap:  rethMap,
			resolver: nil,
			want:     "ge-0-0-3",
		},
		{
			name:     "slash-spelled declared dotted structural RETH ge-0/0/9.0 with nil resolver",
			iface:    "ge-0/0/9.0",
			rethMap:  rethMap,
			resolver: nil,
			want:     "ge-0-0-3",
		},
		{
			name:     "inferred VLAN on dash-spelled declared dotted structural RETH ge-0-0-9.0.50",
			iface:    "ge-0-0-9.0.50",
			rethMap:  rethMap,
			resolver: cfg.ResolveKernelIfName,
			inferred: true,
			want:     "ge-0-0-3.50",
		},
		{
			name:     "unknown unit fallback ge-0/0/1.999 -> ge-0-0-1.999",
			iface:    "ge-0/0/1.999",
			rethMap:  rethMap,
			resolver: cfg.ResolveKernelIfName,
			want:     "ge-0-0-1.999",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.inferred {
				sr := &config.StaticRoute{
					Destination: "2001:db8:99::/48",
					NextHops:    []config.NextHopEntry{{Address: "fe80::1"}},
				}
				nhIfaces := map[string]map[string]string{"": {"fe80::1": tc.iface}}
				got := m.generateStaticRouteInTable(sr, "", 0, tc.rethMap, nhIfaces, declared, tc.resolver)
				want := "ipv6 route 2001:db8:99::/48 fe80::1 " + tc.want + " 5\n"
				if got != want {
					t.Fatalf("inferred render(%q) = %q, want %q", tc.iface, got, want)
				}
				return
			}
			sr := &config.StaticRoute{
				Destination: "10.99.0.0/16",
				NextHops:    []config.NextHopEntry{{Address: "10.0.0.1", Interface: tc.iface}},
			}
			got := m.generateStaticRouteInTable(sr, "", 0, tc.rethMap, nil, declared, tc.resolver)
			want := "ip route 10.99.0.0/16 10.0.0.1 " + tc.want + " 5\n"
			if got != want {
				t.Fatalf("render(%q) = %q, want %q", tc.iface, got, want)
			}
		})
	}
}

// TestDualMemberClusterRethNode0AndNode1StaticNextHop19366 verifies that a
// dual-member cluster RETH (ge-0/0/2 on node 0, ge-7/0/2 on node 1) resolves
// static next-hops consistently across buildManagedSection, RenderStaticLines
// (#19050), and buildQNHMetricSet11447 on BOTH NodeID=0 and NodeID=1, while
// keeping #19083 cluster static NHT coverage intact with wired IfNameResolver.
func TestDualMemberClusterRethNode0AndNode1StaticNextHop19366(t *testing.T) {
	compileForNode := func(nodeID int) *config.Config {
		tree := &config.ConfigTree{}
		for _, l := range []string{
			"set chassis cluster cluster-id 1",
			"set chassis cluster authentication-key test-cluster-psk-19366-ha",
			"set chassis cluster reth-count 2",
			"set chassis cluster no-private-rg-election",
			"set chassis cluster redundancy-group 1 node 0 priority 200",
			"set chassis cluster redundancy-group 1 node 1 priority 100",
			"set interfaces ge-0/0/2 gigether-options redundant-parent reth0",
			"set interfaces ge-7/0/2 gigether-options redundant-parent reth0",
			"set interfaces reth0 redundant-ether-options redundancy-group 1",
			"set interfaces reth0 vlan-tagging",
			"set interfaces reth0 unit 0 family inet address 10.2.0.1/24",
			"set interfaces reth0 unit 100 vlan-id 50 family inet address 10.52.0.1/24",
		} {
			path, err := config.ParseSetCommand(l)
			if err != nil {
				t.Fatalf("parse %q: %v", l, err)
			}
			tree.SetPath(path)
		}
		cfg, err := config.CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		cfg.Chassis.Cluster.NodeID = nodeID
		return cfg
	}

	m := New()
	for _, tc := range []struct {
		nodeID   int
		wantBase string
		wantVLAN string
	}{
		{nodeID: 0, wantBase: "ge-0-0-2", wantVLAN: "ge-0-0-2.50"},
		{nodeID: 1, wantBase: "ge-7-0-2", wantVLAN: "ge-7-0-2.50"},
	} {
		t.Run(fmt.Sprintf("node%d", tc.nodeID), func(t *testing.T) {
			cfg := compileForNode(tc.nodeID)
			fc := &FullConfig{
				ClusterMode:     true,
				RethMap:         cfg.RethToPhysical(),
				DeclaredNetdevs: DeclaredNetdevsForConfig(cfg, nil),
				IfNameResolver:  cfg.ResolveKernelIfName,
				StaticRoutes: []*config.StaticRoute{
					// Unqualified gateway-only route stays covered by #19083 NHT map.
					{
						Destination: "198.51.100.0/24",
						NextHops:    []config.NextHopEntry{{Address: "10.2.0.254"}},
					},
					{
						Destination: "10.80.0.0/16",
						NextHops:    []config.NextHopEntry{{Address: "10.2.0.254", Interface: "reth0.0"}},
					},
					{
						Destination: "10.81.0.0/16",
						NextHops: []config.NextHopEntry{{
							Address: "10.52.0.254", Interface: "reth0.100",
							Preference: 20, HasPreference: true, Metric: 35, HasMetric: true,
						}},
					},
				},
			}

			section := m.buildManagedSection(fc)
			wantNHT := "ip route 198.51.100.0/24 10.2.0.254 5"
			wantBaseLine := fmt.Sprintf("ip route 10.80.0.0/16 10.2.0.254 %s 5", tc.wantBase)
			wantVLANLine := fmt.Sprintf("ip route 10.81.0.0/16 10.52.0.254 %s 20", tc.wantVLAN)
			for _, want := range []string{
				wantNHT + "\n",
				wantBaseLine + "\n",
				wantVLANLine + "\n",
				" match interface " + tc.wantVLAN + "\n",
				"ip nht static route-map xpf-static-nht-xpf-redist\n",
				"ipv6 nht static route-map xpf-static-nht-xpf-redist\n",
			} {
				if !strings.Contains(section, want) {
					t.Errorf("node %d buildManagedSection missing %q:\n%s", tc.nodeID, want, section)
				}
			}

			fastLines := m.RenderStaticLines(fc)
			wantFast := []string{wantNHT, wantBaseLine, wantVLANLine}
			if len(fastLines) != len(wantFast) {
				t.Fatalf("node %d RenderStaticLines = %v, want %v", tc.nodeID, fastLines, wantFast)
			}
			for i := range wantFast {
				if fastLines[i] != wantFast[i] {
					t.Errorf("node %d RenderStaticLines[%d] = %q, want %q", tc.nodeID, i, fastLines[i], wantFast[i])
				}
			}

			qnh := buildQNHMetricSet11447(fc, nil)
			if qnh == nil || qnh.global == nil || len(qnh.global.routes) != 1 {
				t.Fatalf("node %d unexpected QNH metric set: %+v", tc.nodeID, qnh)
			}
			if qnh.global.routes[0].interfaceName != tc.wantVLAN {
				t.Errorf("node %d QNH interfaceName = %q, want %q", tc.nodeID, qnh.global.routes[0].interfaceName, tc.wantVLAN)
			}
		})
	}
}

// TestIfNameResolverMemoizedPerRender19366 pins that buildManagedSection,
// RenderStaticLines (#19050 HA fast-install), and buildQNHMetricSet11447 each
// memoize fc.IfNameResolver per render so repeated next-hop interfaces invoke
// the underlying resolver only once per unique ref instead of O(routes).
func TestIfNameResolverMemoizedPerRender19366(t *testing.T) {
	cfg := compileStaticNextHopIfNameConfig19366(t)
	routes := make([]*config.StaticRoute, 0, 50)
	for i := 0; i < 50; i++ {
		routes = append(routes, &config.StaticRoute{
			Destination: fmt.Sprintf("10.200.%d.0/24", i),
			NextHops: []config.NextHopEntry{{
				Address: "10.50.0.254", Interface: "ge-0/0/1.100",
				Preference: 20, HasPreference: true, Metric: 10, HasMetric: true,
			}},
		})
	}
	makeFC := func(calls *int) *FullConfig {
		return &FullConfig{
			RethMap:         cfg.RethToPhysical(),
			DeclaredNetdevs: DeclaredNetdevsForConfig(cfg, nil),
			IfNameResolver: func(ref string) string {
				*calls++
				return cfg.ResolveKernelIfName(ref)
			},
			StaticRoutes: routes,
		}
	}

	m := New()

	var fastCalls int
	if got := m.RenderStaticLines(makeFC(&fastCalls)); len(got) != 50 {
		t.Fatalf("RenderStaticLines returned %d lines, want 50", len(got))
	}
	if fastCalls != 1 {
		t.Errorf("RenderStaticLines invoked IfNameResolver %d times for 50 identical refs, want 1", fastCalls)
	}

	var qnhCalls int
	if got := buildQNHMetricSet11447(makeFC(&qnhCalls), nil); got == nil || got.global == nil || len(got.global.routes) != 50 {
		t.Fatalf("buildQNHMetricSet11447 returned unexpected set: %+v", got)
	}
	if qnhCalls != 1 {
		t.Errorf("buildQNHMetricSet11447 invoked IfNameResolver %d times for 50 identical refs, want 1", qnhCalls)
	}

	// buildManagedSection invokes both the static-route pass and QNH pass;
	// each pass memoizes independently, so at most 2 calls (not 100).
	var sectionCalls int
	_ = m.buildManagedSection(makeFC(&sectionCalls))
	if sectionCalls > 2 {
		t.Errorf("buildManagedSection invoked IfNameResolver %d times for 50 identical refs, want <= 2", sectionCalls)
	}
}
