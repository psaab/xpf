package config

import (
	"strings"
	"testing"
)

func ospf3IfTypeHier19365(t *testing.T, scope, val string) *ConfigTree {
	t.Helper()
	var src string
	if scope == "" {
		src = `protocols { ospf3 { area 0.0.0.0 { interface ge-0/0/0.0 { interface-type ` + val + `; } } } }`
	} else {
		src = `routing-instances { ` + scope + ` { instance-type virtual-router; protocols { ospf3 { area 0.0.0.0 { interface ge-0/0/0.0 { interface-type ` + val + `; } } } } } }`
	}
	tree, perrs := NewParser(src).Parse()
	if len(perrs) > 0 {
		t.Fatalf("fixture did not parse: %v", perrs)
	}
	return tree
}

// TestOSPFv3InterfaceTypeSchemaAndCompile19365 pins the OSPFv3 interface-type
// leaf across global and routing-instance scopes, braced and flat-set shapes,
// FRR ospf6d validation (rejecting NBMA/non-broadcast), canonicalization, and
// tolerant-load drop behavior (#19365).
func TestOSPFv3InterfaceTypeSchemaAndCompile19365(t *testing.T) {
	validRows := []struct {
		authored string
		canon    string
	}{
		{"broadcast", "broadcast"},
		{"point-to-point", "point-to-point"},
		{"point-to-multipoint", "point-to-multipoint"},
		{"p2p", "point-to-point"},
		{"p2mp", "point-to-multipoint"},
	}
	for _, scope := range []string{"", "blue"} {
		scopeName := "global"
		if scope != "" {
			scopeName = "vrf-" + scope
		}
		for _, row := range validRows {
			t.Run(scopeName+"/valid/"+row.authored, func(t *testing.T) {
				hier := ospf3IfTypeHier19365(t, scope, row.authored)
				if err := SchemaValidate(hier); err != nil {
					t.Fatalf("hier SchemaValidate(%q): %v", row.authored, err)
				}
				cfgHier, err := CompileConfig(hier)
				if err != nil {
					t.Fatalf("hier CompileConfig(%q): %v", row.authored, err)
				}

				var setCmds []string
				if scope == "" {
					setCmds = []string{
						"set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type " + row.authored,
					}
				} else {
					setCmds = []string{
						"set routing-instances " + scope + " instance-type virtual-router",
						"set routing-instances " + scope + " protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type " + row.authored,
					}
				}
				flat := parseSetCommands(t, setCmds...)
				if err := SchemaValidate(flat); err != nil {
					t.Fatalf("flat SchemaValidate(%q): %v", row.authored, err)
				}
				cfgFlat, err := CompileConfig(flat)
				if err != nil {
					t.Fatalf("flat CompileConfig(%q): %v", row.authored, err)
				}

				var gotHier, gotFlat string
				if scope == "" {
					gotHier = cfgHier.Protocols.OSPFv3.Areas[0].Interfaces[0].NetworkType
					gotFlat = cfgFlat.Protocols.OSPFv3.Areas[0].Interfaces[0].NetworkType
				} else {
					gotHier = cfgHier.RoutingInstances[0].OSPFv3.Areas[0].Interfaces[0].NetworkType
					gotFlat = cfgFlat.RoutingInstances[0].OSPFv3.Areas[0].Interfaces[0].NetworkType
				}
				if gotHier != row.canon || gotFlat != row.canon {
					t.Fatalf("NetworkType hier=%q flat=%q, want %q", gotHier, gotFlat, row.canon)
				}
				if _, ok := CanonicalOSPFv3NetworkType(gotHier); !ok {
					t.Fatalf("canonical token %q is not idempotent", gotHier)
				}
			})
		}
	}

	// Compact inline spelling must also compile identically.
	compactSrc := `protocols { ospf3 { area 0.0.0.0 { interface ge-0/0/0.0 interface-type p2p; } } }`
	compactTree, perrs := NewParser(compactSrc).Parse()
	if len(perrs) > 0 {
		t.Fatalf("compact parse: %v", perrs)
	}
	if err := SchemaValidate(compactTree); err != nil {
		t.Fatalf("compact SchemaValidate: %v", err)
	}
	compactCfg, err := CompileConfig(compactTree)
	if err != nil {
		t.Fatalf("compact CompileConfig: %v", err)
	}
	if got := compactCfg.Protocols.OSPFv3.Areas[0].Interfaces[0].NetworkType; got != "point-to-point" {
		t.Fatalf("compact NetworkType = %q, want point-to-point", got)
	}

	// Reject unsupported and invalid spellings at strict commit, and drop them
	// on tolerant load rather than passing an invalid token to ospf6d.
	invalidRows := []struct {
		val        string
		wantSubstr []string
	}{
		{"nbma", []string{"ospf6d", "point-to-point", "p2p", "p2mp"}},
		{"non-broadcast", []string{"ospf6d", "broadcast", "p2p"}},
		{"p2P", []string{"point-to-point", "p2p", "p2mp"}},
		{"pointtopoint", []string{"point-to-point", "broadcast"}},
		{"bogus", []string{"point-to-point", "broadcast"}},
	}
	for _, row := range invalidRows {
		t.Run("invalid/"+row.val, func(t *testing.T) {
			tree := ospf3IfTypeHier19365(t, "", row.val)
			err := SchemaValidate(tree)
			if err == nil {
				t.Fatalf("SchemaValidate(%q) succeeded, want rejection", row.val)
			}
			for _, sub := range row.wantSubstr {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("error %q missing %q", err.Error(), sub)
				}
			}
			riTree := ospf3IfTypeHier19365(t, "blue", row.val)
			if riErr := SchemaValidate(riTree); riErr == nil {
				t.Fatalf("routing-instance SchemaValidate(%q) succeeded, want rejection", row.val)
			}
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient(%q): %v", row.val, err)
			}
			if got := cfg.Protocols.OSPFv3.Areas[0].Interfaces[0].NetworkType; got != "" {
				t.Fatalf("lenient NetworkType(%q) = %q, want empty (dropped)", row.val, got)
			}
		})
	}
}

// TestOSPFv3InterfaceTypeUnionConflictAndFingerprint19365 pins #12186 alias
// conflict rejection and ConfigFingerprint visibility for OSPFv3 NetworkType.
func TestOSPFv3InterfaceTypeUnionConflictAndFingerprint19365(t *testing.T) {
	conflictTree := parseSetCommands(t,
		"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
		"set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
		"set protocols ospf3 area 0.0.0.0 interface ge-0-0-0 interface-type broadcast",
	)
	if _, err := CompileConfig(conflictTree); err == nil || !strings.Contains(err.Error(), "interface-type") {
		t.Fatalf("conflicting OSPFv3 interface-type aliases: err = %v, want interface-type conflict", err)
	}

	agreeTree := parseSetCommands(t,
		"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
		"set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
		"set protocols ospf3 area 0.0.0.0 interface ge-0-0-0 interface-type point-to-point",
	)
	if _, err := CompileConfig(agreeTree); err != nil {
		t.Fatalf("agreeing OSPFv3 interface-type aliases must compile: %v", err)
	}

	baseCfg, err := CompileConfig(parseSetCommands(t,
		"set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0",
	))
	if err != nil {
		t.Fatalf("compile base: %v", err)
	}
	p2pCfg, err := CompileConfig(parseSetCommands(t,
		"set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0 interface-type p2p",
	))
	if err != nil {
		t.Fatalf("compile p2p: %v", err)
	}
	if ConfigsIdentical(baseCfg, p2pCfg) {
		t.Fatal("OSPFv3Interface.NetworkType must change ConfigFingerprint")
	}
}

// TestISISInterfacePointToPointSchemaAndCompile19365 pins `protocols isis
// interface <if> point-to-point` across global and routing-instance scopes,
// braced, flat-set, packed, duplicate-merge, and fingerprint paths (#19365).
func TestISISInterfacePointToPointSchemaAndCompile19365(t *testing.T) {
	for _, scope := range []string{"", "blue"} {
		scopeName := "global"
		if scope != "" {
			scopeName = "vrf-" + scope
		}
		t.Run(scopeName, func(t *testing.T) {
			var hierSrc, packedSrc string
			var setCmds []string
			if scope == "" {
				hierSrc = `protocols { isis { net 49.0001.0100.0000.0001.00; interface ge-0/0/0.0 { point-to-point; metric 10; } } }`
				packedSrc = `protocols { isis { net 49.0001.0100.0000.0001.00; interface ge-0/0/0.0 point-to-point passive; } }`
				setCmds = []string{
					"set protocols isis net 49.0001.0100.0000.0001.00",
					"set protocols isis interface ge-0/0/0.0 point-to-point",
					"set protocols isis interface ge-0/0/0.0 metric 10",
				}
			} else {
				hierSrc = `routing-instances { ` + scope + ` { instance-type virtual-router; protocols { isis { net 49.0001.0100.0000.0001.00; interface ge-0/0/0.0 { point-to-point; metric 10; } } } } }`
				packedSrc = `routing-instances { ` + scope + ` { instance-type virtual-router; protocols { isis { net 49.0001.0100.0000.0001.00; interface ge-0/0/0.0 point-to-point passive; } } } }`
				setCmds = []string{
					"set routing-instances " + scope + " instance-type virtual-router",
					"set routing-instances " + scope + " protocols isis net 49.0001.0100.0000.0001.00",
					"set routing-instances " + scope + " protocols isis interface ge-0/0/0.0 point-to-point",
					"set routing-instances " + scope + " protocols isis interface ge-0/0/0.0 metric 10",
				}
			}

			extractISIS := func(cfg *Config) *ISISInterface {
				if scope == "" {
					return cfg.Protocols.ISIS.Interfaces[0]
				}
				return cfg.RoutingInstances[0].ISIS.Interfaces[0]
			}

			hierTree, perrs := NewParser(hierSrc).Parse()
			if len(perrs) > 0 {
				t.Fatalf("hier parse: %v", perrs)
			}
			if err := SchemaValidate(hierTree); err != nil {
				t.Fatalf("hier SchemaValidate: %v", err)
			}
			hierCfg, err := CompileConfig(hierTree)
			if err != nil {
				t.Fatalf("hier CompileConfig: %v", err)
			}
			if ifc := extractISIS(hierCfg); !ifc.PointToPoint || ifc.Metric != 10 {
				t.Fatalf("hier compiled = %+v, want PointToPoint=true Metric=10", ifc)
			}

			flatTree := parseSetCommands(t, setCmds...)
			if err := SchemaValidate(flatTree); err != nil {
				t.Fatalf("flat SchemaValidate: %v", err)
			}
			flatCfg, err := CompileConfig(flatTree)
			if err != nil {
				t.Fatalf("flat CompileConfig: %v", err)
			}
			if ifc := extractISIS(flatCfg); !ifc.PointToPoint || ifc.Metric != 10 {
				t.Fatalf("flat compiled = %+v, want PointToPoint=true Metric=10", ifc)
			}

			packedTree, perrs := NewParser(packedSrc).Parse()
			if len(perrs) > 0 {
				t.Fatalf("packed parse: %v", perrs)
			}
			if err := SchemaValidate(packedTree); err != nil {
				t.Fatalf("packed SchemaValidate: %v", err)
			}
			packedCfg, err := CompileConfig(packedTree)
			if err != nil {
				t.Fatalf("packed CompileConfig: %v", err)
			}
			if ifc := extractISIS(packedCfg); !ifc.PointToPoint || !ifc.Passive {
				t.Fatalf("packed compiled = %+v, want PointToPoint=true Passive=true", ifc)
			}
		})
	}

	// Regression: a packed authentication-key literally valued "point-to-point"
	// must NOT flip PointToPoint (schema-driven packedBodyChildren/expandFlatRun
	// skips value slots; an unguarded child.Keys[2:] scan corrupts it).
	authValPackedSrc := `protocols { isis { net 49.0001.0100.0000.0001.00; interface ge-0/0/0.0 passive authentication-key "point-to-point" authentication-type md5; } }`
	authValBracedSrc := `protocols { isis { net 49.0001.0100.0000.0001.00; interface ge-0/0/0.0 { passive; authentication-key "point-to-point"; authentication-type md5; } } }`
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"packed", authValPackedSrc},
		{"braced", authValBracedSrc},
	} {
		t.Run("auth-key-value-point-to-point/"+tc.name, func(t *testing.T) {
			tree, perrs := NewParser(tc.src).Parse()
			if len(perrs) > 0 {
				t.Fatalf("parse: %v", perrs)
			}
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate: %v", err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			ifc := cfg.Protocols.ISIS.Interfaces[0]
			if ifc.PointToPoint {
				t.Fatalf("%s: authentication-key value %q spuriously set PointToPoint=true", tc.name, "point-to-point")
			}
			if !ifc.Passive || ifc.AuthType != "md5" || ifc.AuthKey.Reveal() != "point-to-point" {
				t.Fatalf("%s: compiled = %+v, want Passive=true AuthType=md5 AuthKey=point-to-point", tc.name, ifc)
			}
		})
	}

	// Duplicate blocks for the same IS-IS interface must merge PointToPoint.
	dupSrc := `protocols { isis { net 49.0001.0100.0000.0001.00; interface ge-0/0/0.0 { metric 20; } interface ge-0/0/0.0 { point-to-point; } } }`
	dupTree, perrs := NewParser(dupSrc).Parse()
	if len(perrs) > 0 {
		t.Fatalf("dup parse: %v", perrs)
	}
	if err := SchemaValidate(dupTree); err != nil {
		t.Fatalf("dup SchemaValidate: %v", err)
	}
	dupCfg, err := CompileConfig(dupTree)
	if err != nil {
		t.Fatalf("dup CompileConfig: %v", err)
	}
	if len(dupCfg.Protocols.ISIS.Interfaces) != 1 || !dupCfg.Protocols.ISIS.Interfaces[0].PointToPoint || dupCfg.Protocols.ISIS.Interfaces[0].Metric != 20 {
		t.Fatalf("dup merged = %+v, want 1 interface with PointToPoint=true Metric=20", dupCfg.Protocols.ISIS.Interfaces)
	}

	baseCfg, err := CompileConfig(parseSetCommands(t,
		"set protocols isis net 49.0001.0100.0000.0001.00",
		"set protocols isis interface ge-0/0/0.0",
	))
	if err != nil {
		t.Fatalf("compile base: %v", err)
	}
	p2pCfg, err := CompileConfig(parseSetCommands(t,
		"set protocols isis net 49.0001.0100.0000.0001.00",
		"set protocols isis interface ge-0/0/0.0 point-to-point",
	))
	if err != nil {
		t.Fatalf("compile p2p: %v", err)
	}
	if ConfigsIdentical(baseCfg, p2pCfg) {
		t.Fatal("ISISInterface.PointToPoint must change ConfigFingerprint")
	}
}
