package config

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// TestProxyARPPrefixBoundsAllLengths19253 pins inclusive IPv4 prefix expansion
// across /32, /31, /30, /29, /26, /24 and cap enforcement at /23 (#19253).
//
// Pre-#19253, expandProxyARPPrefix unconditionally skipped the first and last
// address for every v4 prefix < /31 (cur = cur.Next(); total -= 2), diverging
// from expandAddressRange (`address <low> to <high>`) and from every NAT pool
// expander (Rust SNAT expand.rs, Go deterministic.go, static_nat.rs,
// destination.rs), which all enumerate 2^(32-prefix_len) addresses inclusively.
func TestProxyARPPrefixBoundsAllLengths19253(t *testing.T) {
	cases := []struct {
		name      string
		prefix    string
		rangeLow  string
		rangeHigh string
		wantCount int
		wantFirst string
		wantLast  string
	}{
		{
			name:      "slash32",
			prefix:    "203.0.113.128/32",
			rangeLow:  "203.0.113.128",
			rangeHigh: "203.0.113.128",
			wantCount: 1,
			wantFirst: "203.0.113.128/32",
			wantLast:  "203.0.113.128/32",
		},
		{
			name:      "slash31",
			prefix:    "203.0.113.128/31",
			rangeLow:  "203.0.113.128",
			rangeHigh: "203.0.113.129",
			wantCount: 2,
			wantFirst: "203.0.113.128/32",
			wantLast:  "203.0.113.129/32",
		},
		{
			name:      "slash30",
			prefix:    "203.0.113.128/30",
			rangeLow:  "203.0.113.128",
			rangeHigh: "203.0.113.131",
			wantCount: 4,
			wantFirst: "203.0.113.128/32",
			wantLast:  "203.0.113.131/32",
		},
		{
			name:      "slash29",
			prefix:    "203.0.113.128/29",
			rangeLow:  "203.0.113.128",
			rangeHigh: "203.0.113.135",
			wantCount: 8,
			wantFirst: "203.0.113.128/32",
			wantLast:  "203.0.113.135/32",
		},
		{
			name:      "slash26",
			prefix:    "203.0.113.128/26",
			rangeLow:  "203.0.113.128",
			rangeHigh: "203.0.113.191",
			wantCount: 64,
			wantFirst: "203.0.113.128/32",
			wantLast:  "203.0.113.191/32",
		},
		{
			name:      "slash24_fits_256_cap",
			prefix:    "198.51.100.0/24",
			rangeLow:  "198.51.100.0",
			rangeHigh: "198.51.100.255",
			wantCount: 256,
			wantFirst: "198.51.100.0/32",
			wantLast:  "198.51.100.255/32",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := expandProxyARPPrefix(tc.prefix)
			if len(got) != tc.wantCount {
				t.Fatalf("expandProxyARPPrefix(%q): len=%d, want %d (got %v)",
					tc.prefix, len(got), tc.wantCount, got)
			}
			if got[0] != tc.wantFirst || got[len(got)-1] != tc.wantLast {
				t.Fatalf("expandProxyARPPrefix(%q): endpoints=%q..%q, want %q..%q",
					tc.prefix, got[0], got[len(got)-1], tc.wantFirst, tc.wantLast)
			}
			// Parity with `address <low> to <high>` sibling spelling.
			fromRange, err := expandAddressRange(tc.rangeLow, tc.rangeHigh)
			if err != nil {
				t.Fatalf("expandAddressRange(%q, %q): %v", tc.rangeLow, tc.rangeHigh, err)
			}
			if !reflect.DeepEqual(got, fromRange) {
				t.Fatalf("prefix %q and range %q to %q diverged:\n prefix=%v\n range =%v",
					tc.prefix, tc.rangeLow, tc.rangeHigh, got, fromRange)
			}
			// Parity with full-prefix NAT pool enumeration (2^(32-bits) inclusive).
			p := netip.MustParsePrefix(tc.prefix).Masked()
			wantCount := 1 << uint(32-p.Bits())
			if len(got) != wantCount {
				t.Fatalf("prefix %q len=%d != full NAT pool count %d", tc.prefix, len(got), wantCount)
			}
		})
	}

	t.Run("slash23_exceeds_cap_at_512_hosts", func(t *testing.T) {
		got := expandProxyARPPrefix("198.51.100.0/23")
		if !reflect.DeepEqual(got, []string{"198.51.100.0/23"}) {
			t.Fatalf("/23 must stay authored for commit gate, got %d entries", len(got))
		}
		err := proxyARPNonHostPrefixError("ge-0/0/0.0", "198.51.100.0/23")
		if err == nil || !strings.Contains(err.Error(), "512 hosts") {
			t.Fatalf("/23 gate error = %v, want mention of 512 hosts", err)
		}
	})

	t.Run("v4_mapped_slash120_fits_and_slash119_rejects", func(t *testing.T) {
		got := expandProxyARPPrefix("::ffff:198.51.100.0/120")
		if len(got) != 256 || got[0] != "198.51.100.0/32" || got[255] != "198.51.100.255/32" {
			t.Fatalf("::ffff:/120 got len=%d endpoints=%q..%q, want 256 v4 /32s",
				len(got), got[0], got[len(got)-1])
		}
		if got119 := expandProxyARPPrefix("::ffff:198.51.100.0/119"); !reflect.DeepEqual(got119, []string{"198.51.100.0/23"}) {
			t.Fatalf("::ffff:/119 got %q, want normalized over-cap 198.51.100.0/23", got119)
		}
		err := proxyARPNonHostPrefixError("ge-0/0/0.0", "::ffff:198.51.100.0/119")
		if err == nil || !strings.Contains(err.Error(), "512 hosts") {
			t.Fatalf("::ffff:/119 gate error = %v, want 512 hosts", err)
		}
	})
}

// TestProxyARPConnectedSubnetVsRoutedPoolBoundaries19253 exercises full
// CompileConfig end-to-end across connected-subnet sub-blocks, full connected
// subnets, RFC 3021 /31 interfaces, routed/non-connected NAT pools, and
// interface isolation (#19253).
func TestProxyARPConnectedSubnetVsRoutedPoolBoundaries19253(t *testing.T) {
	compileBothOrders := func(t *testing.T, ifacesBlock, proxyBlock string) *Config {
		t.Helper()
		cfgA, err := CompileConfig(parseHierText(t, ifacesBlock+"\n"+proxyBlock))
		if err != nil {
			t.Fatalf("CompileConfig(interfaces-first): %v", err)
		}
		cfgB, err := CompileConfig(parseHierText(t, proxyBlock+"\n"+ifacesBlock))
		if err != nil {
			t.Fatalf("CompileConfig(security-first): %v", err)
		}
		if !reflect.DeepEqual(cfgA.Security.NAT.ProxyARP, cfgB.Security.NAT.ProxyARP) {
			t.Fatalf("authoring order changed compiled ProxyARP:\n interfaces-first=%+v\n security-first  =%+v",
				cfgA.Security.NAT.ProxyARP, cfgB.Security.NAT.ProxyARP)
		}
		return cfgA
	}

	t.Run("carved_sub_blocks_on_connected_slash24_keep_block_edges", func(t *testing.T) {
		// Exact #19253 scenario: WAN is 203.0.113.1/24; SNAT pool + proxy-arp
		// are carved as sub-prefixes inside the /24 (.128/26, .128/29, .128/30).
		// Both block endpoints are ordinary hosts on the /24 and MUST be present.
		ifaces := `interfaces { ge-0/0/0 { unit 0 { family inet { address 203.0.113.1/24; } } } }`
		for _, tc := range []struct {
			cidr  string
			count int
			first string
			last  string
		}{
			{"203.0.113.128/26", 64, "203.0.113.128/32", "203.0.113.191/32"},
			{"203.0.113.130/26", 64, "203.0.113.128/32", "203.0.113.191/32"}, // non-canonical
			{"203.0.113.128/29", 8, "203.0.113.128/32", "203.0.113.135/32"},
			{"203.0.113.128/30", 4, "203.0.113.128/32", "203.0.113.131/32"},
			{"203.0.113.128/31", 2, "203.0.113.128/32", "203.0.113.129/32"},
			{"203.0.113.128/32", 1, "203.0.113.128/32", "203.0.113.128/32"},
		} {
			proxy := fmt.Sprintf(`security { nat { proxy-arp { interface ge-0/0/0.0 { address %s; } } } }`, tc.cidr)
			cfg := compileBothOrders(t, ifaces, proxy)
			got := cfg.Security.NAT.ProxyARP[0].Addresses
			if len(got) != tc.count || got[0] != tc.first || got[len(got)-1] != tc.last {
				t.Fatalf("carved %s on /24 WAN: got len=%d (%q..%q), want len=%d (%q..%q)",
					tc.cidr, len(got), got[0], got[len(got)-1], tc.count, tc.first, tc.last)
			}
		}
	})

	t.Run("sub_blocks_touching_connected_slash24_edges_prune_only_connected_edge", func(t *testing.T) {
		ifaces := `interfaces { ge-0/0/0 { unit 0 { family inet { address 203.0.113.1/24; } } } }`

		// First /26 (.0..63): .0 is the connected /24 network (pruned), .63 is a normal host (kept).
		cfgLow := compileBothOrders(t, ifaces,
			`security { nat { proxy-arp { interface ge-0/0/0.0 { address 203.0.113.0/26; } } } }`)
		gotLow := cfgLow.Security.NAT.ProxyARP[0].Addresses
		if len(gotLow) != 63 || gotLow[0] != "203.0.113.1/32" || gotLow[62] != "203.0.113.63/32" {
			t.Fatalf("first /26 on /24 WAN: got len=%d (%q..%q), want 63 (.1..63)",
				len(gotLow), gotLow[0], gotLow[len(gotLow)-1])
		}

		// Last /26 (.192..255): .192 is a normal host (kept), .255 is the connected /24 broadcast (pruned).
		cfgHigh := compileBothOrders(t, ifaces,
			`security { nat { proxy-arp { interface ge-0/0/0.0 { address 203.0.113.192/26; } } } }`)
		gotHigh := cfgHigh.Security.NAT.ProxyARP[0].Addresses
		if len(gotHigh) != 63 || gotHigh[0] != "203.0.113.192/32" || gotHigh[62] != "203.0.113.254/32" {
			t.Fatalf("last /26 on /24 WAN: got len=%d (%q..%q), want 63 (.192..254)",
				len(gotHigh), gotHigh[0], gotHigh[len(gotHigh)-1])
		}

		// Full connected /24: excludes .0 and .255 -> 254 usable hosts.
		cfgFull := compileBothOrders(t, ifaces,
			`security { nat { proxy-arp { interface ge-0/0/0.0 { address 203.0.113.0/24; } } } }`)
		gotFull := cfgFull.Security.NAT.ProxyARP[0].Addresses
		if len(gotFull) != 254 || gotFull[0] != "203.0.113.1/32" || gotFull[253] != "203.0.113.254/32" {
			t.Fatalf("full connected /24: got len=%d (%q..%q), want 254 (.1..254)",
				len(gotFull), gotFull[0], gotFull[len(gotFull)-1])
		}

		// Explicit `to` range covering the full connected /24 agrees identically.
		cfgRange := compileBothOrders(t, ifaces,
			`security { nat { proxy-arp { interface ge-0/0/0.0 { address 203.0.113.0 to 203.0.113.255; } } } }`)
		if !reflect.DeepEqual(cfgRange.Security.NAT.ProxyARP[0].Addresses, gotFull) {
			t.Fatalf("connected /24 range and prefix diverged: range=%d prefix=%d",
				len(cfgRange.Security.NAT.ProxyARP[0].Addresses), len(gotFull))
		}
	})

	t.Run("exact_connected_slash29_and_slash30_exclude_own_network_and_broadcast", func(t *testing.T) {
		cfg29 := compileBothOrders(t,
			`interfaces { ge-0/0/0 { unit 0 { family inet { address 203.0.113.1/29; } } } }`,
			`security { nat { proxy-arp { interface ge-0/0/0.0 { address 203.0.113.0/29; } } } }`)
		want29 := []string{
			"203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32",
			"203.0.113.4/32", "203.0.113.5/32", "203.0.113.6/32",
		}
		if got := cfg29.Security.NAT.ProxyARP[0].Addresses; !reflect.DeepEqual(got, want29) {
			t.Fatalf("connected /29 = %q, want %q", got, want29)
		}

		cfg30 := compileBothOrders(t,
			`interfaces { ge-0/0/0 { unit 0 { family inet { address 203.0.113.1/30; } } } }`,
			`security { nat { proxy-arp { interface ge-0/0/0.0 { address 203.0.113.0/30; } } } }`)
		want30 := []string{"203.0.113.1/32", "203.0.113.2/32"}
		if got := cfg30.Security.NAT.ProxyARP[0].Addresses; !reflect.DeepEqual(got, want30) {
			t.Fatalf("connected /30 = %q, want %q", got, want30)
		}
	})

	t.Run("connected_slash31_and_slash32_keep_all_addresses", func(t *testing.T) {
		cfg31 := compileBothOrders(t,
			`interfaces { ge-0/0/0 { unit 0 { family inet { address 203.0.113.0/31; } } } }`,
			`security { nat { proxy-arp { interface ge-0/0/0.0 { address 203.0.113.0/31; } } } }`)
		want31 := []string{"203.0.113.0/32", "203.0.113.1/32"}
		if got := cfg31.Security.NAT.ProxyARP[0].Addresses; !reflect.DeepEqual(got, want31) {
			t.Fatalf("connected /31 = %q, want %q", got, want31)
		}

		cfg32 := compileBothOrders(t,
			`interfaces { ge-0/0/0 { unit 0 { family inet { address 203.0.113.1/32; } } } }`,
			`security { nat { proxy-arp { interface ge-0/0/0.0 { address 203.0.113.1/32; } } } }`)
		want32 := []string{"203.0.113.1/32"}
		if got := cfg32.Security.NAT.ProxyARP[0].Addresses; !reflect.DeepEqual(got, want32) {
			t.Fatalf("connected /32 = %q, want %q", got, want32)
		}
	})

	t.Run("routed_non_connected_nat_pool_blocks_keep_all_addresses", func(t *testing.T) {
		ifaces := `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } } }`
		for _, tc := range []struct {
			cidr  string
			count int
			first string
			last  string
		}{
			{"198.51.100.0/30", 4, "198.51.100.0/32", "198.51.100.3/32"},
			{"198.51.100.0/29", 8, "198.51.100.0/32", "198.51.100.7/32"},
			{"198.51.100.0/24", 256, "198.51.100.0/32", "198.51.100.255/32"},
		} {
			proxy := fmt.Sprintf(`security { nat { proxy-arp { interface ge-0/0/0.0 { address %s; } } } }`, tc.cidr)
			cfg := compileBothOrders(t, ifaces, proxy)
			got := cfg.Security.NAT.ProxyARP[0].Addresses
			if len(got) != tc.count || got[0] != tc.first || got[len(got)-1] != tc.last {
				t.Fatalf("routed %s on 10.0.0.1/24 WAN: got len=%d (%q..%q), want len=%d (%q..%q)",
					tc.cidr, len(got), got[0], got[len(got)-1], tc.count, tc.first, tc.last)
			}
		}
	})

	t.Run("cross_interface_and_vlan_unit_isolation", func(t *testing.T) {
		// ge-0/0/0.0 has 10.0.0.1/24, ge-0/0/0.80 (vlan 80) has 203.0.113.1/24,
		// ge-0/0/1.0 has 198.51.100.1/24.
		// Proxying 198.51.100.0/29 on ge-0/0/0.0 must NOT be pruned by ge-0/0/1.0,
		// and proxying 203.0.113.0/29 on ge-0/0/0.0 must NOT be pruned by unit 80.
		ifaces := `interfaces {
			ge-0/0/0 {
				vlan-tagging;
				unit 0 { family inet { address 10.0.0.1/24; } }
				unit 80 { vlan-id 80; family inet { address 203.0.113.1/24; } }
			}
			ge-0/0/1 {
				unit 0 { family inet { address 198.51.100.1/24; } }
			}
		}`
		proxy := `security { nat { proxy-arp {
			interface ge-0/0/0.0 { address 198.51.100.0/29; address 203.0.113.0/29; }
			interface ge-0/0/0.80 { address 203.0.113.0/29; }
		} } }`
		cfg := compileBothOrders(t, ifaces, proxy)
		if got := cfg.Security.NAT.ProxyARP[0].Addresses; len(got) != 16 {
			t.Fatalf("ge-0/0/0.0 (non-connected to both blocks) got %d addrs, want 16: %v", len(got), got)
		}
		// On ge-0/0/0.80, 203.0.113.0 is the connected /24 network (pruned),
		// while 203.0.113.7 is an ordinary /24 host (kept) -> 7 addresses.
		got80 := cfg.Security.NAT.ProxyARP[1].Addresses
		if len(got80) != 7 || got80[0] != "203.0.113.1/32" || got80[6] != "203.0.113.7/32" {
			t.Fatalf("ge-0/0/0.80 got len=%d (%v), want 7 (.1..7)", len(got80), got80)
		}
	})

	t.Run("reth_and_bare_interface_aliases_resolve_connected_subnet", func(t *testing.T) {
		ifaces := `
		chassis {
			cluster {
				cluster-id 1;
				node 0;
				control-interface em0;
				peer-address 10.99.0.2;
				authentication-key test-cluster-psk-19253;
				redundancy-group 1 { node 0 priority 200; node 1 priority 100; }
			}
		}
		interfaces {
			em0 { unit 0 { family inet { address 10.99.0.1/24; } } }
			ge-0/0/0 { gigether-options { redundant-parent reth0; } }
			ge-7/0/0 { gigether-options { redundant-parent reth0; } }
			reth0 {
				redundant-ether-options { redundancy-group 1; }
				unit 0 { family inet { address 203.0.113.1/24; } }
			}
		}`
		for _, ref := range []string{"reth0.0", "reth0", "ge-0/0/0.0", "ge-0/0/0"} {
			proxy := fmt.Sprintf(`security { nat { proxy-arp { interface %s { address 203.0.113.0/24; } } } }`, ref)
			cfg := compileBothOrders(t, ifaces, proxy)
			got := cfg.Security.NAT.ProxyARP[0].Addresses
			if len(got) != 254 || got[0] != "203.0.113.1/32" || got[253] != "203.0.113.254/32" {
				t.Fatalf("ref %q on reth0.0 /24: got len=%d (%q..%q), want 254 (.1..254)",
					ref, len(got), got[0], got[len(got)-1])
			}
		}
	})

	t.Run("set_syntax_range_and_prefix_parity_on_connected_and_routed_interfaces", func(t *testing.T) {
		compileSet := func(lines ...string) *Config {
			tree := &ConfigTree{}
			for _, line := range lines {
				p, err := ParseSetCommand(line)
				if err != nil {
					t.Fatalf("ParseSetCommand(%q): %v", line, err)
				}
				if err := tree.SetPath(p); err != nil {
					t.Fatalf("SetPath(%q): %v", line, err)
				}
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			return cfg
		}
		// Carved /26 on connected /24: prefix and set-syntax range produce identical 64 addresses.
		cfgPrefix := compileSet(
			"set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
			"set security nat proxy-arp interface ge-0/0/0.0 address 203.0.113.128/26",
		)
		cfgRange := compileSet(
			"set interfaces ge-0/0/0 unit 0 family inet address 203.0.113.1/24",
			"set security nat proxy-arp interface ge-0/0/0.0 address 203.0.113.128 to 203.0.113.191",
		)
		if !reflect.DeepEqual(cfgPrefix.Security.NAT.ProxyARP[0].Addresses, cfgRange.Security.NAT.ProxyARP[0].Addresses) {
			t.Fatalf("set-syntax carved /26 prefix vs range diverged")
		}
		if len(cfgPrefix.Security.NAT.ProxyARP[0].Addresses) != 64 {
			t.Fatalf("set-syntax carved /26 len=%d, want 64", len(cfgPrefix.Security.NAT.ProxyARP[0].Addresses))
		}
		// Routed /29 on disjoint WAN: prefix and set-syntax range produce identical 8 addresses (.0..7).
		cfgRoutedPrefix := compileSet(
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set security nat proxy-arp interface ge-0/0/0.0 address 198.51.100.0/29",
		)
		cfgRoutedRange := compileSet(
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set security nat proxy-arp interface ge-0/0/0.0 address 198.51.100.0 to 198.51.100.7",
		)
		if !reflect.DeepEqual(cfgRoutedPrefix.Security.NAT.ProxyARP[0].Addresses, cfgRoutedRange.Security.NAT.ProxyARP[0].Addresses) {
			t.Fatalf("set-syntax routed /29 prefix vs range diverged")
		}
		if len(cfgRoutedPrefix.Security.NAT.ProxyARP[0].Addresses) != 8 {
			t.Fatalf("set-syntax routed /29 len=%d, want 8", len(cfgRoutedPrefix.Security.NAT.ProxyARP[0].Addresses))
		}
	})

	t.Run("ipv6_and_v4_mapped_on_connected_interface", func(t *testing.T) {
		ifaces := `interfaces { ge-0/0/0 { unit 0 {
			family inet { address 203.0.113.1/24; }
			family inet6 { address 2001:db8::1/64; }
		} } }`
		proxy := `security { nat { proxy-arp { interface ge-0/0/0.0 {
			address 2001:db8::/126;
			address ::ffff:203.0.113.0/126;
		} } } }`
		cfg := compileBothOrders(t, ifaces, proxy)
		want := []string{
			"2001:db8::/128", "2001:db8::1/128", "2001:db8::2/128", "2001:db8::3/128",
			"203.0.113.1/32", "203.0.113.2/32", "203.0.113.3/32",
		}
		if got := cfg.Security.NAT.ProxyARP[0].Addresses; !reflect.DeepEqual(got, want) {
			t.Fatalf("v6 + v4-mapped on connected iface = %q, want %q", got, want)
		}
	})

	t.Run("over_cap_prefix_on_connected_interface_stays_unpruned_and_rejected", func(t *testing.T) {
		cfgText := `
		interfaces { ge-0/0/0 { unit 0 { family inet { address 203.0.113.1/24; } } } }
		security { nat { proxy-arp { interface ge-0/0/0.0 { address 203.0.113.0/23; } } } }`
		if _, err := CompileConfig(parseHierText(t, cfgText)); err == nil || !strings.Contains(err.Error(), "512 hosts") {
			t.Fatalf("strict over-cap /23 on connected /24: err=%v, want rejection naming 512 hosts", err)
		}
		cfg, err := CompileConfigLenient(parseHierText(t, cfgText))
		if err != nil {
			t.Fatalf("lenient over-cap /23: %v", err)
		}
		if got := cfg.Security.NAT.ProxyARP[0].Addresses; !reflect.DeepEqual(got, []string{"203.0.113.0/23"}) {
			t.Fatalf("lenient over-cap /23 must stay authored, got %q", got)
		}
	})
}
