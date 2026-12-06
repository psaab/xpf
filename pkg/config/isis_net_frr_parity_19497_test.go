package config

import (
	"regexp"
	"strings"
	"testing"
)

// #19497: ValidISISNET must match FRR's exact acceptance boundary so a green
// commit never emits a `net <WORD>` line that FRR's frr-isisd.yang
// (`typedef net-address`: `[a-fA-F0-9]{2}(\.[a-fA-F0-9]{4}){3,9}\.[a-fA-F0-9]{2}`)
// or isisd's northbound validate callback (`nsel byte (last byte) in area
// address must be 0`) rejects during frr-reload.py.

// frrISISNETRegex19497 pins the exact intersection of frr-isisd.yang's
// `typedef net-address` pattern and isisd's NSEL==00 validation.
var frrISISNETRegex19497 = regexp.MustCompile(`^[a-fA-F0-9]{2}(\.[a-fA-F0-9]{4}){3,9}\.00$`)

func TestValidISISNETMatchesFRRContract19497(t *testing.T) {
	valid := []struct {
		name      string
		net       string
		wantSysID string
	}{
		{"8-octet min (YANG example)", "49.0123.6452.1972.00", "012364521972"},
		{"8-octet min standard", "49.0001.1921.6800.00", "000119216800"},
		{"10-octet canonical", "49.0001.1921.6800.1001.00", "192168001001"},
		{"12-octet canonical", "49.0001.0002.1921.6800.1001.00", "192168001001"},
		{"14-octet canonical", "49.0001.0002.0003.1921.6800.1001.00", "192168001001"},
		{"16-octet canonical", "49.0001.0002.0003.0004.1921.6800.1001.00", "192168001001"},
		{"18-octet canonical", "49.0001.0002.0003.0004.0005.1921.6800.1001.00", "192168001001"},
		{"20-octet max", "49.0001.0002.0003.0004.0005.0006.0007.0008.0009.00", "000700080009"},
		{"uppercase hex", "49.0001.ABCD.EF01.2345.00", "abcdef012345"},
		{"lowercase hex", "49.0001.abcd.ef01.2345.00", "abcdef012345"},
		{"mixed-case hex and alpha AFI", "Af.0aB1.Cd23.Ef45.6789.00", "cd23ef456789"},
		{"zero AFI and zero sysid", "00.0000.0000.0000.0000.00", "000000000000"},
	}
	for _, tc := range valid {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			if !frrISISNETRegex19497.MatchString(tc.net) {
				t.Fatalf("fixture %q does not match pinned FRR regex", tc.net)
			}
			if !ValidISISNET(tc.net) {
				t.Errorf("ValidISISNET(%q) = false, want true", tc.net)
			}
			if err := ValidateISISNET(tc.net); err != nil {
				t.Errorf("ValidateISISNET(%q) = %v, want nil", tc.net, err)
			}
			if sysID := CanonicalISISSystemID(tc.net); sysID != tc.wantSysID {
				t.Errorf("CanonicalISISSystemID(%q) = %q, want %q", tc.net, sysID, tc.wantSysID)
			}
		})
	}

	invalid := []struct {
		name string
		net  string
	}{
		// Non-zero NSEL (accepted by YANG pattern, rejected by isisd northbound validate).
		{"non-zero NSEL 01", "49.0001.1921.6800.1001.01"},
		{"non-zero NSEL 10", "49.0001.1921.6800.1001.10"},
		{"non-zero NSEL 0a", "49.0001.1921.6800.1001.0a"},
		{"non-zero NSEL ff", "49.0001.1921.6800.1001.ff"},
		{"non-zero NSEL FF", "49.0001.1921.6800.1001.FF"},
		{"non-zero NSEL on 8-octet", "49.0001.1921.6800.01"},
		{"non-zero NSEL on 20-octet", "49.0001.0002.0003.0004.0005.0006.0007.0008.0009.01"},

		// Non-canonical dot grouping (rejected by frr-isisd.yang and dotformat2buff).
		{"2-hex groups", "49.00.01.19.21.68.00.10.01.00"},
		{"6-hex leading group", "490001.1921.6800.1001.00"},
		{"4-hex uniform groups", "4900.0101.0000.0000.0100"},
		{"no dots at all", "49000119216800100100"},
		{"merged trailing sysid+nsel", "49.0001.1921.6800.100100"},
		{"4-hex trailing group", "49.0001.1921.6800.1001.0000"},
		{"swapped 2/4 groups", "49.0001.19.2168.0010.01.00"},
		{"8-hex middle group", "49.00011921.6800.1001.00"},

		// Odd-octet lengths (rejected by frr-isisd.yang {3,9} 4-hex groups).
		{"9-octet (2-hex second group)", "49.00.1921.6800.1001.00"},
		{"9-octet alt (2-hex second group)", "49.01.1921.6800.1001.00"},
		{"9-octet (2-hex penultimate group)", "49.0001.1921.6800.10.00"},
		{"11-octet", "49.0001.1921.6800.1001.02.00"},
		{"19-octet", "49.0001.0002.0003.0004.0005.0006.0007.0008.09.00"},

		// Out-of-range even octet counts.
		{"6-octet too short", "49.0001.1921.00"},
		{"4-octet too short", "49.0001.00"},
		{"22-octet too long", "49.0001.0002.0003.0004.0005.0006.0007.0008.0009.000a.00"},

		// Whitespace, control characters, syntax errors, non-ASCII hex.
		{"empty", ""},
		{"leading space", " 49.0001.1921.6800.1001.00"},
		{"trailing space", "49.0001.1921.6800.1001.00 "},
		{"trailing newline", "49.0001.1921.6800.1001.00\n"},
		{"trailing tab", "49.0001.1921.6800.1001.00\t"},
		{"extra token poison", "49.0001.1921.6800.1001.00 POISON"},
		{"leading dot", ".49.0001.1921.6800.1001.00"},
		{"trailing dot", "49.0001.1921.6800.1001.00."},
		{"double dot", "49..0001.1921.6800.1001.00"},
		{"non-hex g", "49.0001.1921.6800.100g.00"},
		{"non-hex Z", "49.0001.ZZZZ.6800.1001.00"},
		{"hyphen separator", "49-0001-1921-6800-1001-00"},
		{"odd hex digits in group", "49.001.1921.6800.1001.00"},
		{"fullwidth unicode digits", "49.0001.１９２１.6800.1001.00"},
	}
	for _, tc := range invalid {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			if frrISISNETRegex19497.MatchString(tc.net) {
				t.Fatalf("negative fixture %q unexpectedly matched FRR regex", tc.net)
			}
			if ValidISISNET(tc.net) {
				t.Errorf("ValidISISNET(%q) = true, want false (FRR rejects it)", tc.net)
			}
			if err := ValidateISISNET(tc.net); err == nil {
				t.Errorf("ValidateISISNET(%q) = nil, want error", tc.net)
			}
			if sysID := CanonicalISISSystemID(tc.net); sysID != "" {
				t.Errorf("CanonicalISISSystemID(%q) = %q, want empty for invalid NET", tc.net, sysID)
			}
		})
	}
}

// TestValidISISNETBytePositionEquivalence19497 exhaustively pins byte-level
// equivalence between ValidISISNET and frrISISNETRegex19497 across every valid
// length (20..50 in steps of 5), every byte offset 0..n-1, and all 256 byte
// values 0x00..0xFF, plus length/insert/delete mutations across lengths 0..60.
func TestValidISISNETBytePositionEquivalence19497(t *testing.T) {
	bases := []string{
		"49.0123.6452.1972.00",                               // 20 bytes (8 octets)
		"49.0001.1921.6800.1001.00",                          // 25 bytes (10 octets)
		"49.0001.0002.1921.6800.1001.00",                     // 30 bytes (12 octets)
		"49.0001.0002.0003.1921.6800.1001.00",                // 35 bytes (14 octets)
		"49.0001.0002.0003.0004.1921.6800.1001.00",           // 40 bytes (16 octets)
		"49.0001.0002.0003.0004.0005.1921.6800.1001.00",      // 45 bytes (18 octets)
		"49.0001.0002.0003.0004.0005.0006.0007.0008.0009.00", // 50 bytes (20 octets)
	}
	check := func(s string) {
		got := ValidISISNET(s)
		want := frrISISNETRegex19497.MatchString(s)
		if got != want {
			t.Fatalf("ValidISISNET(%q) = %v, want %v (FRR regex parity mismatch)", s, got, want)
		}
	}
	for _, base := range bases {
		check(base)
		buf := []byte(base)
		for pos := 0; pos < len(buf); pos++ {
			orig := buf[pos]
			for b := 0; b <= 0xff; b++ {
				buf[pos] = byte(b)
				check(string(buf))
			}
			buf[pos] = orig
		}
		// Single-byte insert/delete mutations around boundaries and middle.
		for _, pos := range []int{0, 1, 2, len(base) / 2, len(base) - 3, len(base) - 1} {
			check(base[:pos] + base[pos+1:])
			check(base[:pos] + "0" + base[pos:])
			check(base[:pos] + "." + base[pos:])
		}
		check(base + "0")
		check(base + ".00")
		check("0" + base)
	}
	// Length sweep 0..60 with canonical prefixes, all-zero, and dot-padded shapes.
	longCanonical := "49.0001.0002.0003.0004.0005.0006.0007.0008.0009.000a.000b.00"
	for l := 0; l <= len(longCanonical); l++ {
		s := longCanonical[:l]
		check(s)
		if l >= 3 {
			check(s[:l-3] + ".00")
		}
		check(strings.Repeat("0", l))
	}
}

func TestISISNETStrictCommitRejectsFRRInvalidShapes19497(t *testing.T) {
	badNETs := []struct {
		name string
		net  string
	}{
		{"non-zero NSEL", "49.0001.1921.6800.1001.01"},
		{"2-hex grouping", "49.00.01.19.21.68.00.10.01.00"},
		{"6-hex grouping", "490001.1921.6800.1001.00"},
		{"4-hex grouping", "4900.0101.0000.0000.0100"},
		{"9-octet odd length", "49.00.1921.6800.1001.00"},
		{"6-octet short", "49.0001.1921.00"},
		{"22-octet long", "49.0001.0002.0003.0004.0005.0006.0007.0008.0009.000a.00"},
	}

	has16865Warning := func(warnings []string) bool {
		for _, w := range warnings {
			if strings.Contains(w, "#16865") {
				return true
			}
		}
		return false
	}

	for _, tc := range badNETs {
		t.Run("protocols-isis-net/"+tc.name, func(t *testing.T) {
			tree := buildTree(t, []string{
				"set protocols isis net " + tc.net,
				"set protocols isis interface ge-0/0/1.0",
			})
			if err := SchemaValidate(tree); err == nil {
				t.Fatalf("SchemaValidate accepted FRR-rejected protocols isis net %q", tc.net)
			}
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig accepted FRR-rejected protocols isis net %q", tc.net)
			}
			// Tolerant load must stay bootable (#1960) and warn via #16865.
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient failed on persisted NET %q: %v", tc.net, err)
			}
			if !has16865Warning(cfg.Warnings) {
				t.Errorf("CompileConfigLenient warnings missing #16865 for bad NET %q: %v", tc.net, cfg.Warnings)
			}
		})

		t.Run("family-iso-address/"+tc.name, func(t *testing.T) {
			tree := buildTree(t, []string{
				"set interfaces lo0 unit 0 family iso address " + tc.net,
				"set protocols isis interface ge-0/0/1.0",
			})
			if err := SchemaValidate(tree); err == nil {
				t.Fatalf("SchemaValidate accepted FRR-rejected family iso address %q", tc.net)
			}
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig accepted FRR-rejected family iso address %q", tc.net)
			}
			// Tolerant load must stay bootable (#1960), NOT derive the invalid NET, and warn via #16865.
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient failed on persisted ISO address %q: %v", tc.net, err)
			}
			if cfg.Protocols.ISIS != nil && cfg.Protocols.ISIS.NET != "" {
				t.Errorf("CompileConfigLenient derived FRR-invalid ISO NET %q into ISISConfig.NET", cfg.Protocols.ISIS.NET)
			}
			if !has16865Warning(cfg.Warnings) {
				t.Errorf("CompileConfigLenient warnings missing #16865 for bad ISO NET %q: %v", tc.net, cfg.Warnings)
			}
		})

		t.Run("routing-instance-isis-net/"+tc.name, func(t *testing.T) {
			tree := buildTree(t, []string{
				"set routing-instances tenant instance-type virtual-router",
				"set routing-instances tenant interface ge-0/0/1.0",
				"set routing-instances tenant protocols isis net " + tc.net,
				"set routing-instances tenant protocols isis interface ge-0/0/1.0",
			})
			if err := SchemaValidate(tree); err == nil {
				t.Fatalf("SchemaValidate accepted FRR-rejected RI protocols isis net %q", tc.net)
			}
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig accepted FRR-rejected RI protocols isis net %q", tc.net)
			}
			// Tolerant load must stay bootable (#1960) and warn via #16865.
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient failed on persisted RI NET %q: %v", tc.net, err)
			}
			if !has16865Warning(cfg.Warnings) {
				t.Errorf("CompileConfigLenient warnings missing #16865 for bad RI NET %q: %v", tc.net, cfg.Warnings)
			}
		})
	}

	// Positive controls across min/max/case boundaries on global and routing-instance leaves.
	goodNETs := []string{
		"49.0123.6452.1972.00",                               // 8-octet min
		"49.0001.1921.6800.1001.00",                          // 10-octet standard
		"49.0001.ABCD.EF01.2345.00",                          // uppercase hex
		"49.0001.0002.0003.0004.0005.0006.0007.0008.0009.00", // 20-octet max
	}
	for _, net := range goodNETs {
		t.Run("accept-explicit/"+net, func(t *testing.T) {
			tree := buildTree(t, []string{
				"set protocols isis net " + net,
				"set protocols isis interface ge-0/0/1.0",
			})
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate rejected valid FRR NET %q: %v", net, err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig rejected valid FRR NET %q: %v", net, err)
			}
			if cfg.Protocols.ISIS.NET != net {
				t.Fatalf("compiled NET = %q, want %q", cfg.Protocols.ISIS.NET, net)
			}
		})
		t.Run("accept-iso/"+net, func(t *testing.T) {
			tree := buildTree(t, []string{
				"set interfaces lo0 unit 0 family iso address " + net,
				"set protocols isis interface ge-0/0/1.0",
			})
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate rejected valid FRR ISO NET %q: %v", net, err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig rejected valid FRR ISO NET %q: %v", net, err)
			}
			if cfg.Protocols.ISIS.NET != net {
				t.Fatalf("derived ISO NET = %q, want %q", cfg.Protocols.ISIS.NET, net)
			}
		})
		t.Run("accept-ri-explicit/"+net, func(t *testing.T) {
			tree := buildTree(t, []string{
				"set routing-instances tenant instance-type virtual-router",
				"set routing-instances tenant interface ge-0/0/1.0",
				"set routing-instances tenant protocols isis net " + net,
				"set routing-instances tenant protocols isis interface ge-0/0/1.0",
			})
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate rejected valid RI FRR NET %q: %v", net, err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig rejected valid RI FRR NET %q: %v", net, err)
			}
			if len(cfg.RoutingInstances) != 1 || cfg.RoutingInstances[0].ISIS == nil || cfg.RoutingInstances[0].ISIS.NET != net {
				t.Fatalf("compiled RI NET = %+v, want %q", cfg.RoutingInstances, net)
			}
		})
	}
}

// TestClusterISISIGPIdentityBoundaryAndFailClosed19497 pins the #16810 / #17874
// cluster node-group IGP identity interaction with the tightened ValidISISNET:
//   - igpIdentityScopes16810 records the lowercased dotted NET (valid input to
//     CanonicalISISSystemID, never dot-stripped bytes);
//   - distinct per-node 8-octet, 20-octet, and uppercase/mixed-case NETs earn
//     the #16810 exemption via both `protocols isis net` and `family iso address`;
//   - a node1 #19497-invalid NET with a distinct system ID fails closed instead
//     of earning the #16810 exemption.
func TestClusterISISIGPIdentityBoundaryAndFailClosed19497(t *testing.T) {
	// Direct unit check on igpIdentityScopes16810 output shape.
	cfgScope := &Config{
		Protocols: ProtocolsConfig{
			ISIS: &ISISConfig{
				NET:        "49.0001.ABCD.EF01.2345.00",
				Interfaces: []*ISISInterface{{Name: "reth0.0"}, {Name: "reth1.0"}},
			},
		},
	}
	scopes := igpIdentityScopes16810(cfgScope)
	if len(scopes) != 1 {
		t.Fatalf("igpIdentityScopes16810 len = %d, want 1", len(scopes))
	}
	if want := "49.0001.abcd.ef01.2345.00"; scopes[0].identity != want {
		t.Fatalf("igpIdentityScopes16810 identity = %q, want lowercased dotted %q", scopes[0].identity, want)
	}
	if sysID := CanonicalISISSystemID(scopes[0].identity); sysID != "abcdef012345" {
		t.Fatalf("CanonicalISISSystemID(scope.identity=%q) = %q, want %q", scopes[0].identity, sysID, "abcdef012345")
	}

	const clusterTail = `
apply-groups "${node}";
chassis { cluster { cluster-id 1; authentication-key test-cluster-psk-19497-long; node 0; reth-count 2; no-private-rg-election;
  redundancy-group 0 { node 0 priority 200; node 1 priority 100; }
  redundancy-group 1 { node 0 priority 200; node 1 priority 100; }
  redundancy-group 2 { node 0 priority 100; node 1 priority 200; } } }
interfaces {
  ge-0/0/1 { gigether-options { redundant-parent reth0; } }
  ge-7/0/1 { gigether-options { redundant-parent reth0; } }
  reth0 { redundant-ether-options { redundancy-group 1; } unit 0 { family inet { address 198.51.100.1/24; } } }
  ge-0/0/2 { gigether-options { redundant-parent reth1; } }
  ge-7/0/2 { gigether-options { redundant-parent reth1; } }
  reth1 { redundant-ether-options { redundancy-group 2; } unit 0 { family inet { address 203.0.113.1/24; } } }
}
protocols { isis { interface reth0.0; interface reth1.0; } }
`
	buildExplicit := func(net0, net1 string) string {
		return "groups {\n  node0 { protocols { isis { net " + net0 + "; } } }\n  node1 { protocols { isis { net " + net1 + "; } } }\n}" + clusterTail
	}
	buildISO := func(net0, net1 string) string {
		return "groups {\n  node0 { interfaces { lo0 { unit 0 { family iso { address " + net0 + "; } } } } }\n  node1 { interfaces { lo0 { unit 0 { family iso { address " + net1 + "; } } } } }\n}" + clusterTail
	}

	accepted := []struct {
		name, net0, net1 string
	}{
		{"8-octet distinct", "49.0123.6452.1972.00", "49.0123.6452.1973.00"},
		{"20-octet distinct", "49.0001.0002.0003.0004.0005.0006.0007.0008.0001.00", "49.0001.0002.0003.0004.0005.0006.0007.0008.0002.00"},
		{"8-octet vs 20-octet distinct", "49.0123.6452.1972.00", "49.0001.0002.0003.0004.0005.0006.0007.0008.0009.00"},
		{"uppercase and mixed-case distinct", "49.0001.ABCD.EF01.0001.00", "49.0001.AbCd.Ef01.0002.00"},
	}
	for _, tc := range accepted {
		t.Run("accept-explicit/"+tc.name, func(t *testing.T) {
			tree := parseHierText(t, buildExplicit(tc.net0, tc.net1))
			if !igpIdentityNodeViewsDistinct16810(tree) {
				t.Fatalf("igpIdentityNodeViewsDistinct16810 = false for distinct explicit NETs %q / %q", tc.net0, tc.net1)
			}
			if _, err := CompileConfig(tree); err != nil {
				t.Fatalf("CompileConfig rejected distinct explicit NETs %q / %q: %v", tc.net0, tc.net1, err)
			}
		})
		t.Run("accept-iso/"+tc.name, func(t *testing.T) {
			tree := parseHierText(t, buildISO(tc.net0, tc.net1))
			if !igpIdentityNodeViewsDistinct16810(tree) {
				t.Fatalf("igpIdentityNodeViewsDistinct16810 = false for distinct ISO NETs %q / %q", tc.net0, tc.net1)
			}
			if _, err := CompileConfig(tree); err != nil {
				t.Fatalf("CompileConfig rejected distinct ISO NETs %q / %q: %v", tc.net0, tc.net1, err)
			}
		})
	}

	// Node1 carrying a #19497-invalid NET with a distinct system ID must fail
	// closed: never earn the #16810 exemption and always reject at CompileConfig.
	rejected := []struct {
		name, net1 string
	}{
		{"non-zero NSEL distinct sysid", "49.0001.0100.0000.0002.01"},
		{"odd-octet distinct sysid", "49.00.0100.0000.0002.00"},
		{"2-hex grouping distinct sysid", "49.00.01.01.00.00.00.00.02.00"},
	}
	const validNode0 = "49.0001.0100.0000.0001.00"
	for _, tc := range rejected {
		t.Run("fail-closed-explicit/"+tc.name, func(t *testing.T) {
			tree := parseHierText(t, buildExplicit(validNode0, tc.net1))
			if igpIdentityNodeViewsDistinct16810(tree) {
				t.Fatalf("igpIdentityNodeViewsDistinct16810 excused #19497-invalid explicit node1 NET %q", tc.net1)
			}
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig accepted #19497-invalid explicit node1 NET %q", tc.net1)
			}
		})
		t.Run("fail-closed-iso/"+tc.name, func(t *testing.T) {
			tree := parseHierText(t, buildISO(validNode0, tc.net1))
			if igpIdentityNodeViewsDistinct16810(tree) {
				t.Fatalf("igpIdentityNodeViewsDistinct16810 excused #19497-invalid ISO node1 NET %q", tc.net1)
			}
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig accepted #19497-invalid ISO node1 NET %q", tc.net1)
			}
		})
	}
}
