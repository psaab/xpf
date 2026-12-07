package config

import (
	"strings"
	"testing"
)

// #19444 (G02-R1-F1, H30-R2-F4, FL10-R5-F2):
//  1. G02-R1-F1: IPv4-mapped IPv6 literals (::ffff:10.0.0.1, ::ffff:0a00:0001)
//     must be rejected at strict commit on all six FRR A.B.C.D leaves:
//     routing-options router-id, ospf/ospf3/bgp router-id, bgp cluster-id,
//     and ospf virtual-link neighbor.
//  2. H30-R2-F4: BGP neighbor identity must be canonicalized via netip so two
//     spellings of one IPv6 peer merge within one group (#9192) and reject
//     across groups (#9007) in both global and routing-instance scopes.
//  3. FL10-R5-F2: #16625 RIP group-export conflict detection must resolve
//     neighbor interface names via ResolveKernelIfNameWith (matching pkg/frr's
//     resolveRIPIfNames) so cross-spelled references to one kernel device
//     reject at strict commit rather than silently withholding RIP at render.

func TestIPv4MappedRouterIDClusterIDVirtualLinkRejected19444(t *testing.T) {
	mapped := []string{"::ffff:10.0.0.1", "::ffff:0a00:0001"}

	// Leaf 1-4: router-id (routing-options, ospf, ospf3, bgp; global + RI).
	routerIDCases := []struct {
		name      string
		cmds      func(val string) []string
		wantParts []string
	}{
		{
			name: "routing-options router-id",
			cmds: func(val string) []string {
				return []string{
					"set routing-options router-id " + val,
					"set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
				}
			},
			wantParts: []string{"routing-options", "router-id", "IPv4-mapped"},
		},
		{
			name: "protocols ospf router-id",
			cmds: func(val string) []string {
				return []string{
					"set protocols ospf router-id " + val,
					"set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
				}
			},
			wantParts: []string{"ospf", "router-id", "IPv4-mapped"},
		},
		{
			name: "routing-instance protocols ospf router-id",
			cmds: func(val string) []string {
				return []string{
					"set routing-instances VR1 instance-type virtual-router",
					"set routing-instances VR1 protocols ospf router-id " + val,
					"set routing-instances VR1 protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
				}
			},
			wantParts: []string{"routing-instance VR1", "ospf", "router-id", "IPv4-mapped"},
		},
		{
			name: "protocols ospf3 router-id",
			cmds: func(val string) []string {
				return []string{
					"set protocols ospf3 router-id " + val,
					"set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0",
				}
			},
			wantParts: []string{"ospf3", "router-id", "IPv4-mapped"},
		},
		{
			name: "routing-instance protocols ospf3 router-id",
			cmds: func(val string) []string {
				return []string{
					"set routing-instances VR1 instance-type virtual-router",
					"set routing-instances VR1 protocols ospf3 router-id " + val,
					"set routing-instances VR1 protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0",
				}
			},
			wantParts: []string{"routing-instance VR1", "ospf3", "router-id", "IPv4-mapped"},
		},
		{
			name: "protocols bgp router-id",
			cmds: func(val string) []string {
				return []string{
					"set protocols bgp local-as 65001",
					"set protocols bgp router-id " + val,
					"set protocols bgp group EXT neighbor 10.0.2.1 peer-as 65002",
				}
			},
			wantParts: []string{"bgp", "router-id", "IPv4-mapped"},
		},
		{
			name: "routing-instance protocols bgp router-id",
			cmds: func(val string) []string {
				return []string{
					"set routing-instances VR1 instance-type virtual-router",
					"set routing-instances VR1 protocols bgp local-as 65001",
					"set routing-instances VR1 protocols bgp router-id " + val,
					"set routing-instances VR1 protocols bgp group EXT neighbor 10.0.2.1 peer-as 65002",
				}
			},
			wantParts: []string{"routing-instance VR1", "bgp", "router-id", "IPv4-mapped"},
		},
	}

	for _, tc := range routerIDCases {
		t.Run(tc.name, func(t *testing.T) {
			// Positive control: dotted-quad IPv4 commits clean.
			if _, err := CompileConfig(flatTreeFromSets(t, tc.cmds("10.0.0.1")...)); err != nil {
				t.Fatalf("positive control 10.0.0.1 rejected: %v", err)
			}
			for _, bad := range mapped {
				_, err := CompileConfig(flatTreeFromSets(t, tc.cmds(bad)...))
				if err == nil {
					t.Fatalf("CompileConfig accepted IPv4-mapped %s for %s", bad, tc.name)
				}
				for _, want := range tc.wantParts {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("error %q missing %q", err.Error(), want)
					}
				}
				// #1960 lenient load must warn, never hard-fail.
				cfg, lenErr := CompileConfigLenient(flatTreeFromSets(t, tc.cmds(bad)...))
				if lenErr != nil {
					t.Fatalf("CompileConfigLenient hard-failed on %s: %v", bad, lenErr)
				}
				var warned bool
				for _, w := range cfg.Warnings {
					if strings.Contains(w, bad) && strings.Contains(w, "router-id") {
						warned = true
						break
					}
				}
				if !warned {
					t.Errorf("lenient compile omitted router-id warning for %s; warnings=%v", bad, cfg.Warnings)
				}
			}
		})
	}

	// Leaf 5: protocols bgp cluster-id (global + RI).
	clusterPrefixes := []string{
		"set protocols bgp cluster-id ",
		"set routing-instances VR1 protocols bgp cluster-id ",
	}
	for _, p := range clusterPrefixes {
		t.Run("cluster-id/"+strings.TrimSpace(p), func(t *testing.T) {
			for _, good := range []string{"10.0.0.1", "42"} {
				if err := SchemaValidate(flatTreeFromSets(t, p+good)); err != nil {
					t.Fatalf("positive control %q rejected: %v", good, err)
				}
			}
			for _, bad := range mapped {
				err := SchemaValidate(flatTreeFromSets(t, p+bad))
				if err == nil {
					t.Fatalf("SchemaValidate accepted IPv4-mapped cluster-id %q under %q", bad, p)
				}
				if !strings.Contains(err.Error(), "IPv4-mapped") {
					t.Errorf("cluster-id error should name IPv4-mapped, got: %v", err)
				}
			}
		})
	}

	// Leaf 6: protocols ospf area <id> virtual-link <neighbor> (global + RI).
	vlPrefixes := []string{
		"set protocols ospf area 0.0.0.1 virtual-link ",
		"set routing-instances VR1 protocols ospf area 0.0.0.1 virtual-link ",
	}
	for _, p := range vlPrefixes {
		t.Run("virtual-link/"+strings.TrimSpace(p), func(t *testing.T) {
			if err := SchemaValidate(flatTreeFromSets(t, p+"10.0.0.2 transit-area 0.0.0.1")); err != nil {
				t.Fatalf("positive control virtual-link 10.0.0.2 rejected: %v", err)
			}
			for _, bad := range mapped {
				err := SchemaValidate(flatTreeFromSets(t, p+bad+" transit-area 0.0.0.1"))
				if err == nil {
					t.Fatalf("SchemaValidate accepted IPv4-mapped virtual-link neighbor %q under %q", bad, p)
				}
				if !strings.Contains(err.Error(), "IPv4-mapped") {
					t.Errorf("virtual-link error should name IPv4-mapped, got: %v", err)
				}
			}
		})
	}

	// #1960 lenient-load boot checks for bgp cluster-id and ospf virtual-link.
	t.Run("lenient-boot-cluster-id-and-virtual-link", func(t *testing.T) {
		for _, bad := range mapped {
			cfg, err := CompileConfigLenient(flatTreeFromSets(t,
				"set protocols bgp local-as 65001",
				"set protocols bgp cluster-id "+bad,
				"set protocols bgp group EXT neighbor 10.0.2.1 peer-as 65002",
				"set protocols ospf area 0.0.0.1 interface ge-0/0/0.0",
				"set protocols ospf area 0.0.0.1 virtual-link "+bad+" transit-area 0.0.0.1",
			))
			if err != nil {
				t.Fatalf("CompileConfigLenient must boot (#1960) with mapped %s: %v", bad, err)
			}
			if cfg.Protocols.BGP == nil || cfg.Protocols.BGP.ClusterID != bad {
				t.Fatalf("expected leniently-loaded cluster-id %q, got %+v", bad, cfg.Protocols.BGP)
			}
			if cfg.Protocols.OSPF == nil || len(cfg.Protocols.OSPF.Areas) != 1 ||
				len(cfg.Protocols.OSPF.Areas[0].VirtualLinks) != 1 ||
				cfg.Protocols.OSPF.Areas[0].VirtualLinks[0].NeighborID != bad {
				t.Fatalf("expected leniently-loaded virtual-link neighbor %q, got %+v", bad, cfg.Protocols.OSPF)
			}
		}
	})
}

func TestValidFRRRouterIDAndCanonicalBGPNeighborIdentityUnit19444(t *testing.T) {
	for _, good := range []string{"10.0.0.1", "0.0.0.0", "255.255.255.255"} {
		if !ValidFRRRouterID(good) {
			t.Errorf("ValidFRRRouterID(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{
		"",
		"not-an-ip",
		"300.1.2.3",
		" 10.0.0.1 ",
		"10.0.0.1/32",
		"2001:db8::1",
		"::ffff:10.0.0.1",
		"::ffff:0a00:0001",
		"::FFFF:192.0.2.1",
		"::ffff:192.0.2.1%eth0",
	} {
		if ValidFRRRouterID(bad) {
			t.Errorf("ValidFRRRouterID(%q) = true, want false", bad)
		}
	}

	// CanonicalBGPNeighborIdentity: zoneless IPs canonicalize; zoned and
	// malformed tolerant-load tokens return raw verbatim without colliding.
	canonCases := []struct {
		in   string
		want string
	}{
		{"192.0.2.1", "192.0.2.1"},
		{"2001:db8::1", "2001:db8::1"},
		{"2001:DB8::1", "2001:db8::1"},
		{"2001:0db8::0001", "2001:db8::1"},
		{"2001:db8:0::1", "2001:db8::1"},
		{"::ffff:c000:209", "::ffff:192.0.2.9"},
		{"::FFFF:192.0.2.9", "::ffff:192.0.2.9"},
		{"FE80::1%ge-0-0-1", "FE80::1%ge-0-0-1"},
		{"peer-a", "peer-a"},
		{"peer-b", "peer-b"},
		{"", ""},
	}
	for _, tc := range canonCases {
		if got := CanonicalBGPNeighborIdentity(tc.in); got != tc.want {
			t.Errorf("CanonicalBGPNeighborIdentity(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// Distinct malformed tolerant-load neighbor tokens must not false-collide
	// in validateBGPDuplicateNeighborStrict or findBGPNeighbor9192.
	lenCfg, err := CompileConfigLenient(flatTreeFromSets(t,
		"set protocols bgp local-as 65001",
		"set protocols bgp group ga peer-as 65002",
		"set protocols bgp group ga neighbor peer-a",
		"set protocols bgp group gb peer-as 65003",
		"set protocols bgp group gb neighbor peer-b",
	))
	if err != nil {
		t.Fatalf("CompileConfigLenient on distinct malformed tokens failed: %v", err)
	}
	if lenCfg.Protocols.BGP == nil || len(lenCfg.Protocols.BGP.Neighbors) != 2 {
		t.Fatalf("distinct malformed tokens must remain 2 entries, got %+v", lenCfg.Protocols.BGP)
	}
	for _, w := range lenCfg.Warnings {
		if strings.Contains(w, "duplicate neighbor") {
			t.Errorf("distinct malformed tokens false-collided as duplicate neighbor: %v", lenCfg.Warnings)
		}
	}
}

func TestBGPNeighborCanonicalIdentitySameGroupMerge19444(t *testing.T) {
	pairs := [][2]string{
		{"2001:db8::1", "2001:DB8::1"},
		{"2001:db8::1", "2001:0db8::0001"},
		{"2001:db8::1", "2001:db8:0::1"},
		{"2001:DB8::1", "2001:0db8:0000:0000::1"},
		{"::ffff:192.0.2.9", "::ffff:c000:209"},
		{"::ffff:c000:209", "::ffff:192.0.2.9"},
	}
	for _, pair := range pairs {
		t.Run(pair[0]+"_vs_"+pair[1], func(t *testing.T) {
			cmds := []string{
				"set policy-options policy-statement PS term t1 then accept",
				"set protocols bgp local-as 65001",
				"set protocols bgp group G type external",
				"set protocols bgp group G peer-as 65002",
				"set protocols bgp group G neighbor " + pair[0] + " description first-half",
				"set protocols bgp group G neighbor " + pair[1] + " import PS",
			}
			cfg, err := CompileConfig(flatTreeFromSets(t, cmds...))
			if err != nil {
				t.Fatalf("same-group IPv6 spelling variants must commit clean: %v", err)
			}
			if cfg.Protocols.BGP == nil || len(cfg.Protocols.BGP.Neighbors) != 1 {
				t.Fatalf("expected 1 merged BGPNeighbor, got %+v", cfg.Protocols.BGP)
			}
			n := cfg.Protocols.BGP.Neighbors[0]
			// Pin #12185 contract: first-authored spelling is preserved verbatim.
			if n.Address != pair[0] {
				t.Errorf("merged neighbor Address = %q, want authored %q", n.Address, pair[0])
			}
			if n.Description != "first-half" {
				t.Errorf("merged neighbor lost description: got %q", n.Description)
			}
			if len(n.Import) != 1 || n.Import[0] != "PS" {
				t.Errorf("merged neighbor lost import policy: got %v", n.Import)
			}
		})
	}
}

func TestBGPDuplicateNeighborCanonicalIPv6Rejected19444(t *testing.T) {
	pairs := []struct {
		name string
		a, b string
		want string
	}{
		{"uppercase", "2001:db8::1", "2001:DB8::1", "2001:db8::1"},
		{"leading-zeros", "2001:db8::1", "2001:0db8::0001", "2001:db8::1"},
		{"uncompressed-zero-group", "2001:db8::1", "2001:db8:0::1", "2001:db8::1"},
		{"both-non-canonical", "2001:0DB8::1", "2001:db8:0:0::0001", "2001:db8::1"},
		{"mapped-hex-vs-dotted", "::ffff:192.0.2.9", "::ffff:c000:209", "::ffff:192.0.2.9"},
	}

	for _, p := range pairs {
		t.Run("global/"+p.name, func(t *testing.T) {
			cmds := []string{
				"set protocols bgp local-as 65001",
				"set protocols bgp group ga peer-as 65002",
				"set protocols bgp group ga neighbor " + p.a + " authentication-key secretA",
				"set protocols bgp group gb peer-as 65003",
				"set protocols bgp group gb neighbor " + p.b + " authentication-key secretB",
			}
			_, err := CompileConfig(flatTreeFromSets(t, cmds...))
			if err == nil {
				t.Fatalf("CompileConfig accepted cross-group duplicate IPv6 peer %s vs %s", p.a, p.b)
			}
			for _, sub := range []string{p.a, p.b, p.want, "ga", "gb", "more than one group"} {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("strict error %q missing %q", err.Error(), sub)
				}
			}
			cfg, lenErr := CompileConfigLenient(flatTreeFromSets(t, cmds...))
			if lenErr != nil {
				t.Fatalf("CompileConfigLenient must boot (#1960): %v", lenErr)
			}
			var warned bool
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "duplicate neighbor") && strings.Contains(w, p.want) {
					warned = true
					break
				}
			}
			if !warned {
				t.Errorf("lenient compile missed duplicate neighbor warning for %s/%s; warnings=%v", p.a, p.b, cfg.Warnings)
			}
		})

		t.Run("routing-instance/"+p.name, func(t *testing.T) {
			cmds := []string{
				"set routing-instances VR1 instance-type virtual-router",
				"set routing-instances VR1 protocols bgp local-as 65010",
				"set routing-instances VR1 protocols bgp group gv peer-as 65011",
				"set routing-instances VR1 protocols bgp group gv neighbor " + p.a + " authentication-key secretC",
				"set routing-instances VR1 protocols bgp group gw peer-as 65012",
				"set routing-instances VR1 protocols bgp group gw neighbor " + p.b + " authentication-key secretD",
			}
			_, err := CompileConfig(flatTreeFromSets(t, cmds...))
			if err == nil {
				t.Fatalf("CompileConfig accepted RI cross-group duplicate IPv6 peer %s vs %s", p.a, p.b)
			}
			for _, sub := range []string{"routing-instance VR1", p.a, p.b, p.want, "gv", "gw"} {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("strict RI error %q missing %q", err.Error(), sub)
				}
			}
		})
	}

	// Positive controls: distinct IPv6 peers across groups and same IPv6 peer
	// with different spellings across DIFFERENT routing instances must pass.
	t.Run("positive-controls", func(t *testing.T) {
		distinct := []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group ga peer-as 65002",
			"set protocols bgp group ga neighbor 2001:db8::1",
			"set protocols bgp group gb peer-as 65003",
			"set protocols bgp group gb neighbor 2001:DB8::2",
		}
		if _, err := CompileConfig(flatTreeFromSets(t, distinct...)); err != nil {
			t.Fatalf("distinct IPv6 neighbors must commit clean: %v", err)
		}
		crossRI := []string{
			"set protocols bgp local-as 65001",
			"set protocols bgp group ga peer-as 65002",
			"set protocols bgp group ga neighbor 2001:db8::1",
			"set routing-instances VR1 instance-type virtual-router",
			"set routing-instances VR1 protocols bgp local-as 65010",
			"set routing-instances VR1 protocols bgp group gv peer-as 65011",
			"set routing-instances VR1 protocols bgp group gv neighbor 2001:DB8::1",
		}
		if _, err := CompileConfig(flatTreeFromSets(t, crossRI...)); err != nil {
			t.Fatalf("same IPv6 peer in different routing instances must commit clean: %v", err)
		}
	})
}

func TestRIPGroupExportCrossSpelledConflictRejected19444(t *testing.T) {
	basePolicies := []string{
		"set policy-options policy-statement P1 term t1 then accept",
		"set policy-options policy-statement P2 term t1 then accept",
	}

	conflictCases := []struct {
		name      string
		setup     []string
		ifA, ifB  string
		wantParts []string
		ri        string
	}{
		{
			name: "global-slash-unit0-vs-dash-unit0-declared",
			setup: []string{
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			},
			ifA:       "ge-0/0/1.0",
			ifB:       "ge-0-0-1.0",
			wantParts: []string{"ge-0/0/1.0", "ge-0-0-1.0", "ge-0-0-1", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name:      "global-slash-unit0-vs-dash-unit0-undeclared",
			ifA:       "ge-0/0/1.0",
			ifB:       "ge-0-0-1.0",
			wantParts: []string{"ge-0/0/1.0", "ge-0-0-1.0", "ge-0-0-1.0", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name: "global-slash-unit0-vs-bare-declared",
			setup: []string{
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			},
			ifA:       "ge-0/0/1.0",
			ifB:       "ge-0/0/1",
			wantParts: []string{"ge-0/0/1.0", "ge-0/0/1", "ge-0-0-1", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name: "global-vlan-slash-vs-dash",
			setup: []string{
				"set interfaces ge-0/0/1 vlan-tagging",
				"set interfaces ge-0/0/1 unit 100 vlan-id 100 family inet address 10.0.100.1/24",
			},
			ifA:       "ge-0/0/1.100",
			ifB:       "ge-0-0-1.100",
			wantParts: []string{"ge-0/0/1.100", "ge-0-0-1.100", "ge-0-0-1.100", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name: "global-vlan-unit-vs-vlan-id-device",
			setup: []string{
				"set interfaces ge-0/0/1 vlan-tagging",
				"set interfaces ge-0/0/1 unit 80 vlan-id 180 family inet address 10.0.180.1/24",
			},
			ifA:       "ge-0/0/1.80",
			ifB:       "ge-0-0-1.180",
			wantParts: []string{"ge-0/0/1.80", "ge-0-0-1.180", "ge-0-0-1.180", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name: "global-reth-unit0-vs-local-member",
			setup: []string{
				"set chassis cluster cluster-id 1 node 0",
				"set chassis cluster no-private-rg-election",
				"set chassis cluster authentication-key secret-cluster-key",
				"set chassis cluster reth-count 1",
				"set chassis cluster redundancy-group 1 node 0 priority 100",
				"set interfaces ge-0/0/1 gigether-options redundant-parent reth0",
				"set interfaces reth0 redundant-ether-options redundancy-group 1",
				"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
			},
			ifA:       "reth0.0",
			ifB:       "ge-0/0/1",
			wantParts: []string{"reth0.0", "ge-0/0/1", "ge-0-0-1", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name: "global-reth-vlan-vs-local-member-vlan",
			setup: []string{
				"set chassis cluster cluster-id 1 node 0",
				"set chassis cluster no-private-rg-election",
				"set chassis cluster authentication-key secret-cluster-key",
				"set chassis cluster reth-count 1",
				"set chassis cluster redundancy-group 1 node 0 priority 100",
				"set interfaces ge-0/0/1 gigether-options redundant-parent reth0",
				"set interfaces reth0 vlan-tagging",
				"set interfaces reth0 redundant-ether-options redundancy-group 1",
				"set interfaces reth0 unit 100 vlan-id 100 family inet address 10.0.100.1/24",
			},
			ifA:       "reth0.100",
			ifB:       "ge-0/0/1.100",
			wantParts: []string{"reth0.100", "ge-0/0/1.100", "ge-0-0-1.100", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name: "global-gre-tunnel-unit-vs-bare-interface-tunnel",
			setup: []string{
				"set interfaces gr-0/0/0 tunnel source 198.51.100.1",
				"set interfaces gr-0/0/0 tunnel destination 198.51.100.2",
				"set interfaces gr-0/0/0 unit 1 family inet address 10.255.0.1/30",
			},
			ifA:       "gr-0/0/0.1",
			ifB:       "gr-0/0/0",
			wantParts: []string{"gr-0/0/0.1", "gr-0/0/0", "gr-0-0-0", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name: "global-gre-tunnel-slash-vs-dash",
			setup: []string{
				"set interfaces gr-0/0/0 tunnel source 198.51.100.1",
				"set interfaces gr-0/0/0 tunnel destination 198.51.100.2",
				"set interfaces gr-0/0/0 unit 1 family inet address 10.255.0.1/30",
			},
			ifA:       "gr-0/0/0.1",
			ifB:       "gr-0-0-0.1",
			wantParts: []string{"gr-0/0/0.1", "gr-0-0-0.1", "gr-0-0-0", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name: "global-loopback-bare-vs-unit0",
			setup: []string{
				"set interfaces lo0 unit 0 family inet address 192.0.2.1/32",
			},
			ifA:       "lo0",
			ifB:       "lo0.0",
			wantParts: []string{"lo0", "lo0.0", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name: "routing-instance-slash-vs-dash",
			setup: []string{
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
				"set routing-instances VRF-A instance-type vrf",
				"set routing-instances VRF-A interface ge-0/0/1.0",
			},
			ri:        "VRF-A",
			ifA:       "ge-0/0/1.0",
			ifB:       "ge-0-0-1.0",
			wantParts: []string{"VRF-A", "ge-0/0/1.0", "ge-0-0-1.0", "ge-0-0-1", "CUSTOMERS", "CORE", "#16625"},
		},
		{
			name: "routing-instance-unit0-vs-bare",
			setup: []string{
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
				"set routing-instances VRF-A instance-type vrf",
				"set routing-instances VRF-A interface ge-0/0/1.0",
			},
			ri:        "VRF-A",
			ifA:       "ge-0/0/1.0",
			ifB:       "ge-0/0/1",
			wantParts: []string{"VRF-A", "ge-0/0/1.0", "ge-0/0/1", "ge-0-0-1", "CUSTOMERS", "CORE", "#16625"},
		},
	}

	for _, tc := range conflictCases {
		t.Run(tc.name, func(t *testing.T) {
			prefix := "set protocols rip "
			if tc.ri != "" {
				prefix = "set routing-instances " + tc.ri + " protocols rip "
			}
			cmds := append([]string{}, basePolicies...)
			cmds = append(cmds, tc.setup...)
			cmds = append(cmds,
				prefix+"group CUSTOMERS export P1",
				prefix+"group CUSTOMERS neighbor "+tc.ifA,
				prefix+"group CORE export P2",
				prefix+"group CORE neighbor "+tc.ifB,
			)
			_, err := CompileConfig(flatTreeFromSets(t, cmds...))
			if err == nil {
				t.Fatalf("CompileConfig accepted cross-spelled RIP conflict %s vs %s", tc.ifA, tc.ifB)
			}
			for _, want := range tc.wantParts {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("strict error %q missing %q", err.Error(), want)
				}
			}
			// #1960: lenient load must warn and boot.
			lenCfg, lenErr := CompileConfigLenient(flatTreeFromSets(t, cmds...))
			if lenErr != nil {
				t.Fatalf("CompileConfigLenient must boot (#1960): %v", lenErr)
			}
			var warned bool
			for _, w := range lenCfg.Warnings {
				if strings.Contains(w, "#16625") && strings.Contains(w, tc.ifB) {
					warned = true
					break
				}
			}
			if !warned {
				t.Errorf("lenient compile missed #16625 warning for %s vs %s; warnings=%v", tc.ifA, tc.ifB, lenCfg.Warnings)
			}
		})
	}

	// Positive controls.
	t.Run("positive-controls", func(t *testing.T) {
		// Same resolved interface in two groups with IDENTICAL export -> OK.
		sameExport := append(append([]string{}, basePolicies...),
			"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			"set protocols rip group CUSTOMERS export P1",
			"set protocols rip group CUSTOMERS neighbor ge-0/0/1.0",
			"set protocols rip group CORE export P1",
			"set protocols rip group CORE neighbor ge-0-0-1.0",
		)
		if _, err := CompileConfig(flatTreeFromSets(t, sameExport...)); err != nil {
			t.Fatalf("cross-spelled identical exports must commit clean: %v", err)
		}

		// Distinct VLAN units on same physical interface with different exports -> OK.
		distinctVLAN := append(append([]string{}, basePolicies...),
			"set interfaces ge-0/0/1 vlan-tagging",
			"set interfaces ge-0/0/1 unit 100 vlan-id 100 family inet address 10.0.100.1/24",
			"set interfaces ge-0/0/1 unit 200 vlan-id 200 family inet address 10.0.200.1/24",
			"set protocols rip group CUSTOMERS export P1",
			"set protocols rip group CUSTOMERS neighbor ge-0/0/1.100",
			"set protocols rip group CORE export P2",
			"set protocols rip group CORE neighbor ge-0-0-1.200",
		)
		if _, err := CompileConfig(flatTreeFromSets(t, distinctVLAN...)); err != nil {
			t.Fatalf("distinct VLAN units with different exports must commit clean: %v", err)
		}
	})

	// Lenient load must report ALL contested interfaces in a scope, not stop
	// after the first conflict.
	t.Run("lenient-warns-all-contested-interfaces", func(t *testing.T) {
		cmds := append(append([]string{}, basePolicies...),
			"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			"set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24",
			"set protocols rip group CUSTOMERS export P1",
			"set protocols rip group CUSTOMERS neighbor ge-0/0/1.0",
			"set protocols rip group CUSTOMERS neighbor ge-0/0/2.0",
			"set protocols rip group CORE export P2",
			"set protocols rip group CORE neighbor ge-0-0-1.0",
			"set protocols rip group CORE neighbor ge-0-0-2.0",
		)
		lenCfg, err := CompileConfigLenient(flatTreeFromSets(t, cmds...))
		if err != nil {
			t.Fatalf("CompileConfigLenient must boot (#1960): %v", err)
		}
		var saw1, saw2 bool
		for _, w := range lenCfg.Warnings {
			if strings.Contains(w, "#16625") && strings.Contains(w, "ge-0-0-1.0") {
				saw1 = true
			}
			if strings.Contains(w, "#16625") && strings.Contains(w, "ge-0-0-2.0") {
				saw2 = true
			}
		}
		if !saw1 || !saw2 {
			t.Fatalf("lenient compile must warn on BOTH contested interfaces (saw1=%v saw2=%v); warnings=%v", saw1, saw2, lenCfg.Warnings)
		}
	})
}

func TestRIPGroupExportTunnelNameMapLazyHoist19444(t *testing.T) {
	orig := tunnelNameMapFn
	defer func() { tunnelNameMapFn = orig }()

	var calls int
	tunnelNameMapFn = func(c *Config) map[string]string {
		calls++
		return orig(c)
	}

	// Zero calls when no RIP groups exist.
	noGroupCfg := &Config{
		Protocols: ProtocolsConfig{
			RIP: &RIPConfig{Interfaces: []string{"ge-0/0/1.0"}},
		},
	}
	if _, err := validateRIPGroupExportStrict(noGroupCfg, false); err != nil {
		t.Fatalf("validateRIPGroupExportStrict(no groups): %v", err)
	}
	if calls != 0 {
		t.Fatalf("tunnelNameMapFn called %d times with no RIP groups, want 0", calls)
	}

	// Exactly 1 hoisted call across multiple groups, multiple interfaces, and
	// a routing instance.
	multiCfg := &Config{
		Protocols: ProtocolsConfig{
			RIP: &RIPConfig{
				Groups: []*RIPGroup{
					{Name: "A", Interfaces: []string{"ge-0/0/1.0", "ge-0/0/2.0"}, Export: []string{"P1"}},
					{Name: "B", Interfaces: []string{"ge-0/0/3.0"}, Export: []string{"P2"}},
				},
			},
		},
		RoutingInstances: []*RoutingInstanceConfig{{
			Name: "VRF-A",
			RIP: &RIPConfig{
				Groups: []*RIPGroup{
					{Name: "C", Interfaces: []string{"ge-0/0/4.0", "ge-0/0/5.0"}, Export: []string{"P1"}},
				},
			},
		}},
	}
	if _, err := validateRIPGroupExportStrict(multiCfg, false); err != nil {
		t.Fatalf("validateRIPGroupExportStrict(multi groups): %v", err)
	}
	if calls != 1 {
		t.Fatalf("tunnelNameMapFn called %d times across multi-group RIP config, want 1", calls)
	}
}

func TestBGPNeighborCanonicalIdentityApplyGroups19444(t *testing.T) {
	compileHier := func(t *testing.T, text string) *Config {
		t.Helper()
		tree, perrs := NewParser(text).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse errors: %v", perrs)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		return cfg
	}

	assertMergedPeer := func(t *testing.T, bgp *BGPConfig, wantKey string, wantPeerAS uint32, wantHold int, wantDesc string) {
		t.Helper()
		if bgp == nil || len(bgp.Neighbors) != 1 {
			t.Fatalf("expected 1 merged BGPNeighbor, got %+v", bgp)
		}
		n := bgp.Neighbors[0]
		if got := n.AuthPassword.Reveal(); got != wantKey {
			t.Errorf("authentication-key = %q, want %q (inline override must beat cross-spelled group)", got, wantKey)
		}
		if n.PeerAS != wantPeerAS {
			t.Errorf("peer-as = %d, want %d", n.PeerAS, wantPeerAS)
		}
		if n.HoldTime != wantHold {
			t.Errorf("hold-time = %d, want %d", n.HoldTime, wantHold)
		}
		if n.Description != wantDesc {
			t.Errorf("description = %q, want %q", n.Description, wantDesc)
		}
	}

	// 1. Braced inline vs braced group (global): inline authentication-key,
	// peer-as, and hold-time must win; group-only description must inherit.
	t.Run("braced-inline-wins-global", func(t *testing.T) {
		cfg := compileHier(t, `
groups {
    BGP-TMPL {
        protocols {
            bgp {
                group G {
                    neighbor 2001:DB8::1 {
                        peer-as 65999;
                        authentication-key old-group-secret;
                        hold-time 90;
                        description from-group;
                    }
                }
            }
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group G {
            apply-groups BGP-TMPL;
            neighbor 2001:db8::1 {
                peer-as 65002;
                authentication-key new-inline-secret;
                hold-time 30;
            }
        }
    }
}`)
		assertMergedPeer(t, cfg.Protocols.BGP, "new-inline-secret", 65002, 30, "from-group")
	})

	// 2. Braced inline vs braced group in routing-instance.
	t.Run("braced-inline-wins-routing-instance", func(t *testing.T) {
		cfg := compileHier(t, `
groups {
    BGP-TMPL {
        routing-instances {
            VR1 {
                protocols {
                    bgp {
                        group G {
                            neighbor 2001:0db8::0001 {
                                peer-as 65999;
                                authentication-key old-group-secret;
                                hold-time 90;
                                description from-ri-group;
                            }
                        }
                    }
                }
            }
        }
    }
}
routing-instances {
    VR1 {
        instance-type virtual-router;
        protocols {
            bgp {
                local-as 65010;
                group G {
                    apply-groups BGP-TMPL;
                    neighbor 2001:db8::1 {
                        peer-as 65011;
                        authentication-key new-inline-secret;
                        hold-time 30;
                    }
                }
            }
        }
    }
}`)
		if len(cfg.RoutingInstances) != 1 {
			t.Fatalf("expected 1 routing instance, got %d", len(cfg.RoutingInstances))
		}
		assertMergedPeer(t, cfg.RoutingInstances[0].BGP, "new-inline-secret", 65011, 30, "from-ri-group")
	})

	// 3. Flat-set apply-groups (global + RI).
	t.Run("flat-set-inline-wins", func(t *testing.T) {
		cfg, err := CompileConfig(flatTreeFromSets(t,
			"set groups BGP-TMPL protocols bgp group G neighbor 2001:DB8::1 peer-as 65999",
			"set groups BGP-TMPL protocols bgp group G neighbor 2001:DB8::1 authentication-key old-group-secret",
			"set groups BGP-TMPL protocols bgp group G neighbor 2001:DB8::1 hold-time 90",
			"set groups BGP-TMPL protocols bgp group G neighbor 2001:DB8::1 description from-set-group",
			"set protocols bgp local-as 65001",
			"set protocols bgp group G apply-groups BGP-TMPL",
			"set protocols bgp group G neighbor 2001:db8::1 peer-as 65002",
			"set protocols bgp group G neighbor 2001:db8::1 authentication-key new-inline-secret",
			"set protocols bgp group G neighbor 2001:db8::1 hold-time 30",
		))
		if err != nil {
			t.Fatalf("CompileConfig(flat-set): %v", err)
		}
		assertMergedPeer(t, cfg.Protocols.BGP, "new-inline-secret", 65002, 30, "from-set-group")
	})

	// 4. Mixed shapes: packed inline leaves (both #8662-folded and unscoped
	// `passive` which stays IsLeaf=true) vs braced group container.
	t.Run("packed-inline-leaf-vs-braced-group", func(t *testing.T) {
		cfg := compileHier(t, `
groups {
    BGP-TMPL {
        protocols {
            bgp {
                group G {
                    neighbor 2001:DB8::1 {
                        peer-as 65999;
                        authentication-key old-group-secret;
                        hold-time 90;
                        description from-braced-group;
                    }
                }
            }
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group G {
            apply-groups BGP-TMPL;
            neighbor 2001:db8::1 peer-as 65002;
            neighbor 2001:db8::1 authentication-key new-inline-secret;
            neighbor 2001:db8::1 hold-time 30;
            neighbor 2001:db8::1 passive;
        }
    }
}`)
		assertMergedPeer(t, cfg.Protocols.BGP, "new-inline-secret", 65002, 30, "from-braced-group")
		if !cfg.Protocols.BGP.Neighbors[0].Passive {
			t.Errorf("unscoped inline packed leaf `passive` was lost during braced group merge")
		}
	})

	// 5. Mixed shapes: bare inline leaf vs braced group container.
	t.Run("bare-inline-leaf-vs-braced-group", func(t *testing.T) {
		cfg := compileHier(t, `
groups {
    BGP-TMPL {
        protocols {
            bgp {
                group G {
                    neighbor 2001:DB8::1 {
                        peer-as 65002;
                        authentication-key group-secret;
                        hold-time 90;
                        description from-braced-group;
                    }
                }
            }
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group G {
            apply-groups BGP-TMPL;
            neighbor 2001:db8::1;
        }
    }
}`)
		assertMergedPeer(t, cfg.Protocols.BGP, "group-secret", 65002, 90, "from-braced-group")
	})

	// 6. Mixed shapes: braced inline container vs packed group leaves (both
	// #8662-folded scalar leaves and unscoped `passive` leaf).
	t.Run("braced-inline-vs-packed-group-leaf", func(t *testing.T) {
		cfg := compileHier(t, `
groups {
    BGP-TMPL {
        protocols {
            bgp {
                group G {
                    neighbor 2001:DB8::1 peer-as 65999;
                    neighbor 2001:DB8::1 authentication-key old-group-secret;
                    neighbor 2001:DB8::1 hold-time 90;
                    neighbor 2001:DB8::1 description from-packed-group;
                    neighbor 2001:DB8::1 passive;
                }
            }
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group G {
            apply-groups BGP-TMPL;
            neighbor 2001:db8::1 {
                peer-as 65002;
                authentication-key new-inline-secret;
                hold-time 30;
            }
        }
    }
}`)
		assertMergedPeer(t, cfg.Protocols.BGP, "new-inline-secret", 65002, 30, "from-packed-group")
		if !cfg.Protocols.BGP.Neighbors[0].Passive {
			t.Errorf("unscoped group packed leaf `passive` was not inherited into braced inline peer")
		}
	})

	// 7. Mixed shapes: unscoped packed inline leaf vs unscoped packed group
	// leaf (both remain IsLeaf=true past #8662, exercising leaf-vs-leaf promotion).
	t.Run("packed-inline-leaf-vs-packed-group-leaf", func(t *testing.T) {
		cfg := compileHier(t, `
groups {
    BGP-TMPL {
        protocols {
            bgp {
                group G {
                    neighbor 2001:DB8::1 peer-as 65999;
                    neighbor 2001:DB8::1 authentication-key old-group-secret;
                    neighbor 2001:DB8::1 hold-time 90;
                    neighbor 2001:DB8::1 description from-packed-group;
                    neighbor 2001:DB8::1 default-originate;
                }
            }
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group G {
            apply-groups BGP-TMPL;
            neighbor 2001:db8::1 peer-as 65002;
            neighbor 2001:db8::1 authentication-key new-inline-secret;
            neighbor 2001:db8::1 hold-time 30;
            neighbor 2001:db8::1 passive;
        }
    }
}`)
		assertMergedPeer(t, cfg.Protocols.BGP, "new-inline-secret", 65002, 30, "from-packed-group")
		n := cfg.Protocols.BGP.Neighbors[0]
		if !n.Passive || !n.DefaultOriginate {
			t.Errorf("expected both Passive=true and DefaultOriginate=true, got passive=%v default-originate=%v", n.Passive, n.DefaultOriginate)
		}
	})

	// 8. apply-groups-except on neighbor 2001:db8::1 must block BGP-TMPL's
	// cross-spelled neighbor 2001:DB8::1 (braced, folded-packed, and unscoped-leaf).
	t.Run("apply-groups-except-blocks-cross-spelled-peer", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			groupBody string
		}{
			{
				name: "braced-group",
				groupBody: `neighbor 2001:DB8::1 {
                        authentication-key blocked-secret;
                        hold-time 90;
                        description should-not-inherit;
                        passive;
                    }`,
			},
			{
				name: "packed-group",
				groupBody: `neighbor 2001:DB8::1 authentication-key blocked-secret;
                    neighbor 2001:DB8::1 hold-time 90;
                    neighbor 2001:DB8::1 description should-not-inherit;
                    neighbor 2001:DB8::1 passive;`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := compileHier(t, `
groups {
    BGP-TMPL {
        protocols {
            bgp {
                group G {
                    `+tc.groupBody+`
                }
            }
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group G {
            apply-groups BGP-TMPL;
            neighbor 2001:db8::1 {
                apply-groups-except BGP-TMPL;
                peer-as 65002;
                authentication-key inline-only-secret;
            }
        }
    }
}`)
				assertMergedPeer(t, cfg.Protocols.BGP, "inline-only-secret", 65002, 0, "")
				if cfg.Protocols.BGP.Neighbors[0].Passive {
					t.Errorf("apply-groups-except failed to block cross-spelled group `passive`")
				}
			})
		}
	})

	// 9. Neighbor-scoped apply-groups on 2001:db8::1 must descend into
	// BGP-TMPL's cross-spelled neighbor 2001:DB8::1 (global + RI).
	t.Run("neighbor-scoped-apply-groups-descends", func(t *testing.T) {
		cfg := compileHier(t, `
groups {
    BGP-TMPL {
        protocols {
            bgp {
                group G {
                    neighbor 2001:DB8::1 {
                        peer-as 65999;
                        authentication-key group-secret;
                        hold-time 90;
                        description inherited-via-scoped-apply;
                    }
                }
            }
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group G {
            neighbor 2001:db8::1 {
                apply-groups BGP-TMPL;
                peer-as 65002;
                authentication-key inline-secret;
            }
        }
    }
}`)
		assertMergedPeer(t, cfg.Protocols.BGP, "inline-secret", 65002, 90, "inherited-via-scoped-apply")
	})

	// 10. Positive control: distinct IPv6 peers in group vs inline stay separate.
	t.Run("distinct-peers-stay-separate", func(t *testing.T) {
		cfg := compileHier(t, `
groups {
    BGP-TMPL {
        protocols {
            bgp {
                group G {
                    neighbor 2001:DB8::2 {
                        peer-as 65003;
                        description peer-two;
                    }
                }
            }
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group G {
            apply-groups BGP-TMPL;
            neighbor 2001:db8::1 {
                peer-as 65002;
                description peer-one;
            }
        }
    }
}`)
		if cfg.Protocols.BGP == nil || len(cfg.Protocols.BGP.Neighbors) != 2 {
			t.Fatalf("expected 2 distinct BGPNeighbors, got %+v", cfg.Protocols.BGP)
		}
	})
}
