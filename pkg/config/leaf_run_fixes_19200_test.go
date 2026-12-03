package config

import (
	"reflect"
	"strings"
	"testing"
)

// #19200: direct regression tests for all five one-line leaf-run containers
// caught by TestLeafRunDifferentialGate9156:
//  1. forwarding-options dhcp-relay [active-server-group -> server-group] ({flat} {strict-admits})
//  2. routing-options static route <r> [next-table -> preference] ({braced+flat})
//  3. routing-instances <ri> routing-options static route <r> [next-table -> preference] ({braced+flat})
//  4. security pki ca-profile <c> enrollment [retry -> retry-interval] ({braced+flat} {lenient-only})
//  5. security pki ca-profile <c> revocation-check crl [refresh-interval -> url] ({braced+flat} {lenient-only})

func TestDHCPRelayActiveServerGroupFlatRun19200(t *testing.T) {
	withGroupOracle := compileTreeStrictKit(t, parseSetCommands(t,
		"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
		"set forwarding-options dhcp-relay active-server-group G1",
		"set forwarding-options dhcp-relay server-group G2 10.0.0.2",
		"set forwarding-options dhcp-relay group R interface ge-0/0/1.0",
	)).ForwardingOptions.DHCPRelay

	withoutGroupOracle := compileTreeStrictKit(t, parseSetCommands(t,
		"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
		"set forwarding-options dhcp-relay active-server-group G1",
		"set forwarding-options dhcp-relay server-group G2 10.0.0.2",
	)).ForwardingOptions.DHCPRelay

	cases := []struct {
		name      string
		cmds      []string
		withGroup bool
		oracle    *DHCPRelayConfig
	}{
		{
			name: "with group",
			cmds: []string{
				"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
				"set forwarding-options dhcp-relay active-server-group G1 server-group G2 10.0.0.2",
				"set forwarding-options dhcp-relay group R interface ge-0/0/1.0",
			},
			withGroup: true,
			oracle:    withGroupOracle,
		},
		{
			name: "without group",
			cmds: []string{
				"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
				"set forwarding-options dhcp-relay active-server-group G1 server-group G2 10.0.0.2",
			},
			withGroup: false,
			oracle:    withoutGroupOracle,
		},
		{
			name: "single line with group",
			cmds: []string{
				"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
				"set forwarding-options dhcp-relay active-server-group G1 server-group G2 10.0.0.2 group R interface ge-0/0/1.0",
			},
			withGroup: true,
			oracle:    withGroupOracle,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := SchemaValidate(parseSetCommands(t, tc.cmds...)); err != nil {
				t.Fatalf("SchemaValidate failed: %v", err)
			}
			for _, lenient := range []bool{false, true} {
				tree := parseSetCommands(t, tc.cmds...)
				var (
					cfg *Config
					err error
				)
				if lenient {
					cfg, err = CompileConfigLenient(tree)
				} else {
					cfg, err = CompileConfig(tree)
				}
				if err != nil {
					t.Fatalf("lenient=%v compile failed: %v", lenient, err)
				}
				relay := cfg.ForwardingOptions.DHCPRelay
				if relay == nil {
					t.Fatalf("lenient=%v DHCPRelay is nil", lenient)
				}
				if len(relay.ServerGroups) != 2 {
					t.Errorf("lenient=%v len(ServerGroups) = %d, want 2", lenient, len(relay.ServerGroups))
				}
				if tc.withGroup {
					if len(relay.Groups) != 1 {
						t.Errorf("lenient=%v len(Groups) = %d, want 1", lenient, len(relay.Groups))
					}
				} else if len(relay.Groups) != 0 {
					t.Errorf("lenient=%v len(Groups) = %d, want 0", lenient, len(relay.Groups))
				}
				if !reflect.DeepEqual(relay, tc.oracle) {
					t.Errorf("lenient=%v DHCPRelay differs from separate-line oracle:\n got: %+v\nwant: %+v", lenient, relay, tc.oracle)
				}
				for _, w := range cfg.Warnings {
					if strings.Contains(w, "#11693") || strings.Contains(w, "#9552") {
						t.Errorf("lenient=%v unexpected relay warning: %q", lenient, w)
					}
				}
			}
		})
	}

	// Negative controls: malformed braced children and fail-open bypass shapes
	// (unknown trailing tokens on active-server-group Keys or nested under an
	// active-server-group grandchild) must stay UNEXPANDED — strict fails
	// #11693 and lenient compiles neither ActiveServerGroup nor a nested
	// server-group G2.
	for _, tc := range []struct {
		name string
		tree func(t *testing.T) *ConfigTree
	}{
		{
			name: "valueless braced block",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, "forwarding-options { dhcp-relay { server-group G1 { 10.0.0.1; } active-server-group { G1; } group R { interface ge-0/0/1.0; } } }")
			},
		},
		{
			name: "unknown nested child",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, "forwarding-options { dhcp-relay { server-group G1 { 10.0.0.1; } active-server-group G1 { bogus foo; } group R { interface ge-0/0/1.0; } } }")
			},
		},
		{
			name: "bypass1 unknown trailing tokens on active-server-group head with known child",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, "forwarding-options { dhcp-relay { server-group G1 { 10.0.0.1; } active-server-group G1 bogus foo { server-group G2 10.0.0.2; } group R { interface ge-0/0/1.0; } } }")
			},
		},
		{
			name: "bypass2a nested valueless active-server-group grandchild",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, "forwarding-options { dhcp-relay { server-group G1 { 10.0.0.1; } active-server-group G1 { active-server-group { bogus foo; } } group R { interface ge-0/0/1.0; } } }")
			},
		},
		{
			name: "bypass2b nested active-server-group grandchild with unknown child",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, "forwarding-options { dhcp-relay { server-group G1 { 10.0.0.1; } active-server-group G1 { active-server-group G2 { bogus foo; } } group R { interface ge-0/0/1.0; } } }")
			},
		},
		{
			name: "bypass3 flat-set nested active-server-group with unknown trailing tokens",
			tree: func(t *testing.T) *ConfigTree {
				return parseSetCommands(t,
					"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
					"set forwarding-options dhcp-relay active-server-group G1 active-server-group G2 bogus foo",
					"set forwarding-options dhcp-relay group R interface ge-0/0/1.0",
				)
			},
		},
		{
			name: "flat-set active-server-group with unknown tail",
			tree: func(t *testing.T) *ConfigTree {
				return parseSetCommands(t,
					"set forwarding-options dhcp-relay server-group G1 10.0.0.1",
					"set forwarding-options dhcp-relay active-server-group G1 bogus foo",
					"set forwarding-options dhcp-relay group R interface ge-0/0/1.0",
				)
			},
		},
		{
			name: "braced childless active-server-group with unknown trailing tokens",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, "forwarding-options { dhcp-relay { server-group G1 { 10.0.0.1; } active-server-group G1 bogus foo; group R { interface ge-0/0/1.0; } } }")
			},
		},
	} {
		t.Run("negative/"+tc.name, func(t *testing.T) {
			if _, err := CompileConfig(tc.tree(t)); err == nil || !strings.Contains(err.Error(), "#11693") {
				t.Fatalf("expected #11693 refusal for malformed %s, got %v", tc.name, err)
			}
			lenientCfg, err := CompileConfigLenient(tc.tree(t))
			if err != nil {
				t.Fatalf("CompileConfigLenient(%s): %v", tc.name, err)
			}
			relay := lenientCfg.ForwardingOptions.DHCPRelay
			if relay == nil {
				t.Fatalf("lenient DHCPRelay is nil for %s", tc.name)
			}
			if relay.ActiveServerGroup != "" {
				t.Errorf("%s: malformed active-server-group expanded fail-open to %q", tc.name, relay.ActiveServerGroup)
			}
			if relay.ServerGroups["G2"] != nil {
				t.Errorf("%s: malformed active-server-group hoisted server-group G2 fail-open: %+v", tc.name, relay.ServerGroups["G2"])
			}
		})
	}
}

func TestStaticRouteAndPKILeafRuns19200(t *testing.T) {
	t.Run("global static route next-table preference", func(t *testing.T) {
		oracle := compileTreeStrictKit(t, parseSetCommands(t,
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set routing-instances blue instance-type virtual-router",
			"set routing-options static route 10.20.0.0/24 next-table blue.inet.0",
			"set routing-options static route 10.20.0.0/24 preference 120",
		)).RoutingOptions.StaticRoutes

		// Flat-set next-table -> preference is strict-admitted (next-table is
		// an untyped admission head) and must match the separate-line oracle
		// on BOTH strict and lenient paths.
		flatTree := parseSetCommands(t,
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set routing-instances blue instance-type virtual-router",
			"set routing-options static route 10.20.0.0/24 next-table blue.inet.0 preference 120",
		)
		if err := SchemaValidate(flatTree); err != nil {
			t.Fatalf("SchemaValidate(flat static route): %v", err)
		}
		strictFlat := compileTreeStrictKit(t, flatTree)
		if !reflect.DeepEqual(strictFlat.RoutingOptions.StaticRoutes, oracle) {
			t.Errorf("strict flat static routes differ from oracle:\n got: %+v\nwant: %+v",
				strictFlat.RoutingOptions.StaticRoutes, oracle)
		}
		lenientFlat := compileTreeLenientKit(t, flatTree)
		if !reflect.DeepEqual(lenientFlat.RoutingOptions.StaticRoutes, oracle) {
			t.Errorf("lenient flat static routes differ from oracle:\n got: %+v\nwant: %+v",
				lenientFlat.RoutingOptions.StaticRoutes, oracle)
		}

		// Braced fused spelling is rejected by strict SchemaValidate (#8437)
		// and compiles identically to the oracle on the lenient load path.
		bracedTree := parseHierText(t, `interfaces { ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } } }
routing-instances { blue { instance-type virtual-router; } }
routing-options { static { route 10.20.0.0/24 { next-table blue.inet.0 preference 120; } } }`)
		if err := SchemaValidate(bracedTree); err == nil {
			t.Fatal("expected SchemaValidate to reject braced fused static route statement (#8437)")
		}
		lenientBraced := compileTreeLenientKit(t, bracedTree)
		if !reflect.DeepEqual(lenientBraced.RoutingOptions.StaticRoutes, oracle) {
			t.Errorf("lenient braced static routes differ from oracle:\n got: %+v\nwant: %+v",
				lenientBraced.RoutingOptions.StaticRoutes, oracle)
		}

		// Negative control: unknown trailing token under next-table must not expand.
		bogusFlat := parseSetCommands(t,
			"set routing-instances blue instance-type virtual-router",
			"set routing-options static route 10.20.0.0/24 next-table blue.inet.0 bogus 120",
		)
		bogusCfg := compileTreeLenientKit(t, bogusFlat)
		if len(bogusCfg.RoutingOptions.StaticRoutes) != 1 || bogusCfg.RoutingOptions.StaticRoutes[0].HasPreference {
			t.Errorf("unknown trailing token under next-table unexpectedly set preference: %+v", bogusCfg.RoutingOptions.StaticRoutes)
		}
	})

	t.Run("routing-instance static route next-table preference", func(t *testing.T) {
		findRI := func(t *testing.T, cfg *Config, name string) []*StaticRoute {
			t.Helper()
			for _, r := range cfg.RoutingInstances {
				if r.Name == name {
					return r.StaticRoutes
				}
			}
			t.Fatalf("routing-instance %q missing", name)
			return nil
		}
		oracle := findRI(t, compileTreeLenientKit(t, parseSetCommands(t,
			"set routing-instances blue instance-type virtual-router",
			"set routing-instances ri1 instance-type virtual-router",
			"set routing-instances ri1 routing-options static route 10.21.0.0/24 next-table blue.inet.0",
			"set routing-instances ri1 routing-options static route 10.21.0.0/24 preference 130",
		)), "ri1")

		for _, tc := range []struct {
			name   string
			braced bool
			tree   func(t *testing.T) *ConfigTree
		}{
			{
				name:   "braced",
				braced: true,
				tree: func(t *testing.T) *ConfigTree {
					return parseHierText(t, `routing-instances {
	blue { instance-type virtual-router; }
	ri1 {
		instance-type virtual-router;
		routing-options { static { route 10.21.0.0/24 { next-table blue.inet.0 preference 130; } } }
	}
}`)
				},
			},
			{
				name: "flat",
				tree: func(t *testing.T) *ConfigTree {
					return parseSetCommands(t,
						"set routing-instances blue instance-type virtual-router",
						"set routing-instances ri1 instance-type virtual-router",
						"set routing-instances ri1 routing-options static route 10.21.0.0/24 next-table blue.inet.0 preference 130",
					)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tree := tc.tree(t)
				if tc.braced {
					if err := SchemaValidate(tree); err == nil {
						t.Fatal("expected SchemaValidate to reject braced fused routing-instance static route (#8437)")
					}
				}
				got := findRI(t, compileTreeLenientKit(t, tree), "ri1")
				if !reflect.DeepEqual(got, oracle) {
					t.Errorf("ri1 StaticRoutes differ from separate-line oracle:\n got: %+v\nwant: %+v", got, oracle)
				}
			})
		}
	})

	t.Run("pki ca-profile enrollment retry retry-interval", func(t *testing.T) {
		oracle := compileTreeLenientKit(t, parseSetCommands(t,
			"set security pki ca-profile corp enrollment retry 5",
			"set security pki ca-profile corp enrollment retry-interval 30",
		)).Security.PKI.CAProfiles["corp"]

		for _, tc := range []struct {
			name string
			tree func(t *testing.T) *ConfigTree
		}{
			{
				name: "braced",
				tree: func(t *testing.T) *ConfigTree {
					return parseHierText(t, `security { pki { ca-profile corp { enrollment { retry 5 retry-interval 30; } } } }`)
				},
			},
			{
				name: "flat",
				tree: func(t *testing.T) *ConfigTree {
					return parseSetCommands(t,
						"set security pki ca-profile corp enrollment retry 5 retry-interval 30",
					)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tree := tc.tree(t)
				if err := SchemaValidate(tree); err == nil {
					t.Fatalf("expected closed-world SchemaValidate to reject %s enrollment leaf run", tc.name)
				}
				prof := compileTreeLenientKit(t, tree).Security.PKI.CAProfiles["corp"]
				if !reflect.DeepEqual(prof, oracle) {
					t.Errorf("PKICAProfile differs from separate-line oracle:\n got: %+v\nwant: %+v", prof, oracle)
				}
			})
		}

		// Negative control: unknown keyword under closed-world enrollment stays refused.
		badTree := parseSetCommands(t, "set security pki ca-profile corp enrollment bogus 1")
		if err := SchemaValidate(badTree); err == nil {
			t.Fatal("expected closed-world SchemaValidate to reject unknown enrollment keyword")
		}
	})

	t.Run("pki ca-profile revocation-check crl refresh-interval url", func(t *testing.T) {
		oracle := compileTreeLenientKit(t, parseSetCommands(t,
			"set security pki ca-profile corp revocation-check crl refresh-interval 12",
			"set security pki ca-profile corp revocation-check crl url http://crl.example.com/ca.crl",
		)).Security.PKI.CAProfiles["corp"]

		for _, tc := range []struct {
			name string
			tree func(t *testing.T) *ConfigTree
		}{
			{
				name: "braced",
				tree: func(t *testing.T) *ConfigTree {
					return parseHierText(t, `security { pki { ca-profile corp { revocation-check { crl { refresh-interval 12 url http://crl.example.com/ca.crl; } } } } }`)
				},
			},
			{
				name: "flat",
				tree: func(t *testing.T) *ConfigTree {
					return parseSetCommands(t,
						"set security pki ca-profile corp revocation-check crl refresh-interval 12 url http://crl.example.com/ca.crl",
					)
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tree := tc.tree(t)
				if err := SchemaValidate(tree); err == nil {
					t.Fatalf("expected closed-world SchemaValidate to reject %s crl leaf run", tc.name)
				}
				prof := compileTreeLenientKit(t, tree).Security.PKI.CAProfiles["corp"]
				if !reflect.DeepEqual(prof, oracle) {
					t.Errorf("PKICAProfile differs from separate-line oracle:\n got: %+v\nwant: %+v", prof, oracle)
				}
			})
		}

		// Negative control: unknown keyword under closed-world revocation-check crl stays refused.
		badTree := parseSetCommands(t, "set security pki ca-profile corp revocation-check crl bogus 1")
		if err := SchemaValidate(badTree); err == nil {
			t.Fatal("expected closed-world SchemaValidate to reject unknown crl keyword")
		}
	})
}
