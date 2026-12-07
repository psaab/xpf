package config

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// #19422: top-level brace-elided `routing-instances <name> { ... }` (len(Keys)==2)
// bypassed normalizeElidedWildcardContainer18771 because compact_normalize_8662.go
// gated `routing-instances` on `len(node.Keys) > 2` to preserve #9657's
// `routing-instances extra { apply-groups-except G; ri7 { instance-type ...; } }`.
// That left braced elided forms mis-normalized into phantom VRFs (`instance-type`,
// `interface`, `routing-options`) on lenient compile, false-rejected with
// phantom-instance errors on strict compile, and stripped of `Keys[1]` by
// mergeDuplicateRoutingInstanceContainers9023.

var elidedTopRoutingInstanceCells19422 = []struct {
	name   string
	elided string
	braced string
	check  func(*testing.T, *Config)
}{
	{
		name:   "instance-type and interface",
		elided: `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } } routing-instances ri1 { instance-type virtual-router; interface ge-0/0/1.0; }`,
		braced: `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } } routing-instances { ri1 { instance-type virtual-router; interface ge-0/0/1.0; } }`,
		check: func(t *testing.T, cfg *Config) {
			t.Helper()
			if len(cfg.RoutingInstances) != 1 {
				t.Fatalf("got %d routing-instances (%+v), want 1 (ri1)", len(cfg.RoutingInstances), cfg.RoutingInstances)
			}
			ri := cfg.RoutingInstances[0]
			if ri.Name != "ri1" || ri.InstanceType != "virtual-router" || !reflect.DeepEqual(ri.Interfaces, []string{"ge-0/0/1.0"}) {
				t.Fatalf("unexpected ri1: %+v", ri)
			}
		},
	},
	{
		name:   "empty routing-options child",
		elided: `routing-instances ri1 { routing-options { } }`,
		braced: `routing-instances { ri1 { routing-options { } } }`,
		check: func(t *testing.T, cfg *Config) {
			t.Helper()
			if len(cfg.RoutingInstances) != 1 || cfg.RoutingInstances[0].Name != "ri1" {
				t.Fatalf("got routing-instances %+v, want single instance ri1 (no phantom routing-options)", cfg.RoutingInstances)
			}
		},
	},
	{
		name:   "nested elided routing-options static route",
		elided: `routing-instances ri1 { instance-type virtual-router; routing-options static route 10.9.0.0/16 next-hop 10.0.0.2; }`,
		braced: `routing-instances { ri1 { instance-type virtual-router; routing-options { static { route 10.9.0.0/16 next-hop 10.0.0.2; } } } }`,
		check: func(t *testing.T, cfg *Config) {
			t.Helper()
			if len(cfg.RoutingInstances) != 1 || cfg.RoutingInstances[0].Name != "ri1" || len(cfg.RoutingInstances[0].StaticRoutes) != 1 {
				t.Fatalf("unexpected ri1 static routes: %+v", cfg.RoutingInstances)
			}
		},
	},
	{
		name:   "description and protocols bgp",
		elided: `routing-instances ri1 { description "edge-vrf"; instance-type virtual-router; protocols { bgp { local-as 65001; group g1 { peer-as 65002; neighbor 10.0.0.1; } } } }`,
		braced: `routing-instances { ri1 { description "edge-vrf"; instance-type virtual-router; protocols { bgp { local-as 65001; group g1 { peer-as 65002; neighbor 10.0.0.1; } } } } }`,
		check: func(t *testing.T, cfg *Config) {
			t.Helper()
			if len(cfg.RoutingInstances) != 1 {
				t.Fatalf("got %d routing-instances, want 1", len(cfg.RoutingInstances))
			}
			ri := cfg.RoutingInstances[0]
			if ri.Name != "ri1" || ri.Description != "edge-vrf" || ri.BGP == nil || len(ri.BGP.Neighbors) != 1 {
				t.Fatalf("unexpected ri1 bgp: %+v", ri)
			}
		},
	},
	{
		name:   "quoted instance name",
		elided: `routing-instances "ri 1" { instance-type forwarding; }`,
		braced: `routing-instances { "ri 1" { instance-type forwarding; } }`,
		check: func(t *testing.T, cfg *Config) {
			t.Helper()
			if len(cfg.RoutingInstances) != 1 || cfg.RoutingInstances[0].Name != "ri 1" || cfg.RoutingInstances[0].InstanceType != "forwarding" {
				t.Fatalf("unexpected quoted ri: %+v", cfg.RoutingInstances)
			}
		},
	},
	{
		name:   "empty braced instance body",
		elided: `routing-instances ri1 { }`,
		braced: `routing-instances { ri1 { } }`,
		check: func(t *testing.T, cfg *Config) {
			t.Helper()
			if len(cfg.RoutingInstances) != 1 || cfg.RoutingInstances[0].Name != "ri1" {
				t.Fatalf("got routing-instances %+v, want single ri1", cfg.RoutingInstances)
			}
		},
	},
	{
		name:   "one-line leaf form still folds",
		elided: `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } } routing-instances ri1 instance-type virtual-router interface ge-0/0/1.0;`,
		braced: `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } } routing-instances { ri1 { instance-type virtual-router; interface ge-0/0/1.0; } }`,
		check: func(t *testing.T, cfg *Config) {
			t.Helper()
			if len(cfg.RoutingInstances) != 1 || cfg.RoutingInstances[0].Name != "ri1" || len(cfg.RoutingInstances[0].Interfaces) != 1 {
				t.Fatalf("unexpected one-line ri1: %+v", cfg.RoutingInstances)
			}
		},
	},
}

func riNamesSorted19422(cfg *Config) []string {
	names := make([]string, 0, len(cfg.RoutingInstances))
	for _, ri := range cfg.RoutingInstances {
		names = append(names, ri.Name)
	}
	sort.Strings(names)
	return names
}

func assertNoPhantomVRFs19422(t *testing.T, cfg *Config) {
	t.Helper()
	for _, ri := range cfg.RoutingInstances {
		switch ri.Name {
		case "instance-type", "interface", "routing-options", "protocols", "description", "security", "bogus-kw":
			t.Fatalf("compiled phantom routing-instance %q (#19422): %+v", ri.Name, cfg.RoutingInstances)
		}
	}
}

func TestElidedTopRoutingInstancesNormalizesToBraced19422(t *testing.T) {
	treeCases := []struct {
		name   string
		elided string
		braced string
	}{
		{
			name:   "braced body",
			elided: `routing-instances ri1 { instance-type virtual-router; interface ge-0/0/1.0; }`,
			braced: `routing-instances { ri1 { instance-type virtual-router; interface ge-0/0/1.0; } }`,
		},
		{
			name:   "empty routing-options",
			elided: `routing-instances ri1 { routing-options { } }`,
			braced: `routing-instances { ri1 { routing-options { } } }`,
		},
		{
			name:   "apply-groups alongside body",
			elided: `routing-instances ri1 { apply-groups G; instance-type virtual-router; }`,
			braced: `routing-instances { ri1 { apply-groups G; instance-type virtual-router; } }`,
		},
		{
			name:   "apply-groups-except alongside body",
			elided: `routing-instances ri1 { apply-groups-except G; instance-type virtual-router; }`,
			braced: `routing-instances { ri1 { apply-groups-except G; instance-type virtual-router; } }`,
		},
		{
			name:   "apply-groups only",
			elided: `routing-instances ri1 { apply-groups G; }`,
			braced: `routing-instances { ri1 { apply-groups G; } }`,
		},
		{
			name:   "apply-groups-except only",
			elided: `routing-instances ri1 { apply-groups-except G; }`,
			braced: `routing-instances { ri1 { apply-groups-except G; } }`,
		},
		{
			name:   "braced apply-macro",
			elided: `routing-instances apply-macro M { k v; }`,
			braced: `routing-instances { apply-macro M { k v; } }`,
		},
		{
			name:   "braced apply-groups block",
			elided: `routing-instances apply-groups { G; }`,
			braced: `routing-instances { apply-groups { G; } }`,
		},
		{
			name:   "braced apply-groups-except block",
			elided: `routing-instances apply-groups-except { G; }`,
			braced: `routing-instances { apply-groups-except { G; } }`,
		},
		{
			name:   "quoted instance name",
			elided: `routing-instances "ri 1" { instance-type virtual-router; }`,
			braced: `routing-instances { "ri 1" { instance-type virtual-router; } }`,
		},
		{
			name:   "empty body",
			elided: `routing-instances ri1 { }`,
			braced: `routing-instances { ri1 { } }`,
		},
	}

	for _, tc := range treeCases {
		for _, wrap := range []struct{ name, pre, post string }{
			{"top level", ``, ``},
			{"inside groups", `groups { G { `, ` } }`},
		} {
			t.Run(tc.name+"/"+wrap.name, func(t *testing.T) {
				elided := parse8921(t, "elided", wrap.pre+tc.elided+wrap.post)
				braced := parse8921(t, "braced", wrap.pre+tc.braced+wrap.post)
				if elided == nil || braced == nil {
					return
				}
				normalizeCompactStanzas(elided)
				normalizeCompactStanzas(braced)
				if !sameTree8921(elided, braced) {
					t.Errorf("elided %q normalizes differently from braced %q (#19422)\nelided:\n%sbraced:\n%s",
						tc.elided, tc.braced, treeText8921(elided), treeText8921(braced))
				}
			})
		}
	}
}

func TestElidedTopRoutingInstancesCompilesIdentically19422(t *testing.T) {
	compileBoth := func(t *testing.T, src string) (strictCfg, lenientCfg *Config) {
		t.Helper()
		trS := parseHierText(t, src)
		if err := SchemaValidate(trS); err != nil {
			t.Fatalf("SchemaValidate(%s): %v", src, err)
		}
		var err error
		strictCfg, err = CompileConfig(trS)
		if err != nil {
			t.Fatalf("CompileConfig(%s): %v", src, err)
		}
		lenientCfg, err = CompileConfigLenient(parseHierText(t, src))
		if err != nil {
			t.Fatalf("CompileConfigLenient(%s): %v", src, err)
		}
		return strictCfg, lenientCfg
	}

	for _, tc := range elidedTopRoutingInstanceCells19422 {
		t.Run(tc.name, func(t *testing.T) {
			elidedS, elidedL := compileBoth(t, tc.elided)
			bracedS, bracedL := compileBoth(t, tc.braced)

			assertNoPhantomVRFs19422(t, elidedS)
			assertNoPhantomVRFs19422(t, elidedL)
			tc.check(t, elidedS)
			tc.check(t, elidedL)

			if !reflect.DeepEqual(elidedS, bracedS) {
				t.Errorf("strict elided != braced (#19422)\nelided: %+v\nbraced: %+v", elidedS, bracedS)
			}
			if !reflect.DeepEqual(elidedL, bracedL) {
				t.Errorf("lenient elided != braced (#19422)\nelided: %+v\nbraced: %+v", elidedL, bracedL)
			}
		})
	}
}

func TestElidedTopRoutingInstancesMixedContainerMerge19422(t *testing.T) {
	const ifaces = `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } } `

	cases := []struct {
		name      string
		src       string
		wantNames []string
		checkRI1  func(*testing.T, *RoutingInstanceConfig)
	}{
		{
			name:      "braced_then_elided_distinct",
			src:       ifaces + `routing-instances { ri2 { instance-type virtual-router; } } routing-instances ri1 { instance-type virtual-router; interface ge-0/0/1.0; }`,
			wantNames: []string{"ri1", "ri2"},
			checkRI1: func(t *testing.T, ri *RoutingInstanceConfig) {
				if ri.InstanceType != "virtual-router" || !reflect.DeepEqual(ri.Interfaces, []string{"ge-0/0/1.0"}) {
					t.Fatalf("ri1 = %+v, want virtual-router + ge-0/0/1.0", ri)
				}
			},
		},
		{
			name:      "elided_then_braced_distinct",
			src:       ifaces + `routing-instances ri1 { instance-type virtual-router; interface ge-0/0/1.0; } routing-instances { ri2 { instance-type virtual-router; } }`,
			wantNames: []string{"ri1", "ri2"},
			checkRI1: func(t *testing.T, ri *RoutingInstanceConfig) {
				if ri.InstanceType != "virtual-router" || !reflect.DeepEqual(ri.Interfaces, []string{"ge-0/0/1.0"}) {
					t.Fatalf("ri1 = %+v, want virtual-router + ge-0/0/1.0", ri)
				}
			},
		},
		{
			name:      "braced_then_elided_same_instance",
			src:       ifaces + `routing-instances { ri1 { instance-type virtual-router; } } routing-instances ri1 { interface ge-0/0/1.0; }`,
			wantNames: []string{"ri1"},
			checkRI1: func(t *testing.T, ri *RoutingInstanceConfig) {
				if ri.InstanceType != "virtual-router" || !reflect.DeepEqual(ri.Interfaces, []string{"ge-0/0/1.0"}) {
					t.Fatalf("merged ri1 = %+v, want virtual-router + ge-0/0/1.0", ri)
				}
			},
		},
		{
			name:      "elided_then_braced_same_instance",
			src:       ifaces + `routing-instances ri1 { instance-type virtual-router; } routing-instances { ri1 { interface ge-0/0/1.0; } }`,
			wantNames: []string{"ri1"},
			checkRI1: func(t *testing.T, ri *RoutingInstanceConfig) {
				if ri.InstanceType != "virtual-router" || !reflect.DeepEqual(ri.Interfaces, []string{"ge-0/0/1.0"}) {
					t.Fatalf("merged ri1 = %+v, want virtual-router + ge-0/0/1.0", ri)
				}
			},
		},
		{
			name:      "elided_then_elided_same_instance",
			src:       ifaces + `routing-instances ri1 { instance-type virtual-router; } routing-instances ri1 { interface ge-0/0/1.0; }`,
			wantNames: []string{"ri1"},
			checkRI1: func(t *testing.T, ri *RoutingInstanceConfig) {
				if ri.InstanceType != "virtual-router" || !reflect.DeepEqual(ri.Interfaces, []string{"ge-0/0/1.0"}) {
					t.Fatalf("merged ri1 = %+v, want virtual-router + ge-0/0/1.0", ri)
				}
			},
		},
	}

	verify := func(t *testing.T, cfg *Config, wantNames []string, checkRI1 func(*testing.T, *RoutingInstanceConfig)) {
		t.Helper()
		assertNoPhantomVRFs19422(t, cfg)
		if got := riNamesSorted19422(cfg); !reflect.DeepEqual(got, wantNames) {
			t.Fatalf("routing-instances = %v, want %v", got, wantNames)
		}
		for _, ri := range cfg.RoutingInstances {
			if ri.Name == "ri1" {
				checkRI1(t, ri)
				return
			}
		}
		t.Fatalf("ri1 missing from %+v", cfg.RoutingInstances)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			strictCfg, err := CompileConfig(parseHierText(t, tc.src))
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			verify(t, strictCfg, tc.wantNames, tc.checkRI1)

			lenientCfg, err := CompileConfigLenient(parseHierText(t, tc.src))
			if err != nil {
				t.Fatalf("CompileConfigLenient: %v", err)
			}
			verify(t, lenientCfg, tc.wantNames, tc.checkRI1)

			// Also exercise mergeDuplicateRoutingInstanceContainers9023 directly
			// without normalizeCompactStanzas (skipCompactNormalize=true) to pin
			// that dup_block_merge_9023.go itself never drops Keys[1].
			opts := strictCompileOpts()
			opts.skipCompactNormalize = true
			noNormCfg, err := compileTree(parseHierText(t, tc.src), opts, nil)
			if err != nil {
				t.Fatalf("compileTree(skipCompactNormalize): %v", err)
			}
			verify(t, noNormCfg, tc.wantNames, tc.checkRI1)
		})
	}
}

func TestElidedTopRoutingInstancesGroupsAndInactive19422(t *testing.T) {
	t.Run("inside_groups_applied", func(t *testing.T) {
		src := `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } }
groups {
    G {
        routing-instances ri1 {
            instance-type virtual-router;
            interface ge-0/0/1.0;
        }
    }
}
apply-groups G;`
		for _, lenient := range []bool{false, true} {
			var (
				cfg *Config
				err error
			)
			if lenient {
				cfg, err = CompileConfigLenient(parseHierText(t, src))
			} else {
				cfg, err = CompileConfig(parseHierText(t, src))
			}
			if err != nil {
				t.Fatalf("lenient=%v compile: %v", lenient, err)
			}
			assertNoPhantomVRFs19422(t, cfg)
			if len(cfg.RoutingInstances) != 1 || cfg.RoutingInstances[0].Name != "ri1" ||
				cfg.RoutingInstances[0].InstanceType != "virtual-router" ||
				!reflect.DeepEqual(cfg.RoutingInstances[0].Interfaces, []string{"ge-0/0/1.0"}) {
				t.Fatalf("lenient=%v unexpected instances: %+v", lenient, cfg.RoutingInstances)
			}
		}
	})

	t.Run("wildcard_group_applied_to_elided_instance", func(t *testing.T) {
		src := `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } }
groups {
    G {
        routing-instances <*> {
            instance-type virtual-router;
        }
    }
}
apply-groups G;
routing-instances ri1 {
    interface ge-0/0/1.0;
}`
		cfg, err := CompileConfig(parseHierText(t, src))
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		assertNoPhantomVRFs19422(t, cfg)
		if len(cfg.RoutingInstances) != 1 || cfg.RoutingInstances[0].Name != "ri1" ||
			cfg.RoutingInstances[0].InstanceType != "virtual-router" ||
			!reflect.DeepEqual(cfg.RoutingInstances[0].Interfaces, []string{"ge-0/0/1.0"}) {
			t.Fatalf("unexpected wildcard-inherited ri1: %+v", cfg.RoutingInstances)
		}
	})

	t.Run("mixed_braced_and_elided_inside_groups", func(t *testing.T) {
		src := `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } }
groups {
    G {
        routing-instances { ri2 { instance-type virtual-router; } }
        routing-instances ri1 { instance-type virtual-router; interface ge-0/0/1.0; }
    }
}
apply-groups G;`
		cfg, err := CompileConfig(parseHierText(t, src))
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		assertNoPhantomVRFs19422(t, cfg)
		if got := riNamesSorted19422(cfg); !reflect.DeepEqual(got, []string{"ri1", "ri2"}) {
			t.Fatalf("got instances %v, want [ri1 ri2]", got)
		}
	})

	t.Run("inactive_root_compiles_no_instances", func(t *testing.T) {
		src := `inactive: routing-instances ri1 {
    instance-type virtual-router;
    interface ge-0/0/1.0;
}`
		for _, lenient := range []bool{false, true} {
			var (
				cfg *Config
				err error
			)
			if lenient {
				cfg, err = CompileConfigLenient(parseHierText(t, src))
			} else {
				cfg, err = CompileConfig(parseHierText(t, src))
			}
			if err != nil {
				t.Fatalf("lenient=%v compile: %v", lenient, err)
			}
			if len(cfg.RoutingInstances) != 0 {
				t.Fatalf("lenient=%v inactive elided root compiled %+v, want 0", lenient, cfg.RoutingInstances)
			}
		}
	})

	t.Run("inactive_child_inside_elided_root", func(t *testing.T) {
		src := `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } }
routing-instances ri1 {
    instance-type virtual-router;
    inactive: interface ge-0/0/1.0;
}`
		cfg, err := CompileConfig(parseHierText(t, src))
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		assertNoPhantomVRFs19422(t, cfg)
		if len(cfg.RoutingInstances) != 1 || cfg.RoutingInstances[0].Name != "ri1" ||
			cfg.RoutingInstances[0].InstanceType != "virtual-router" ||
			len(cfg.RoutingInstances[0].Interfaces) != 0 {
			t.Fatalf("unexpected ri1 with inactive interface: %+v", cfg.RoutingInstances)
		}
	})
}

func TestElidedTopRoutingInstancesGatesAndNeighbours19422(t *testing.T) {
	t.Run("unknown_keyword_rejected_naming_real_instance_9323", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
			kw   string
		}{
			{"security_nat", `routing-instances ri1 { security { nat { } } }`, `"security"`},
			{"security_description", `routing-instances ri1 { security { description "foo"; } }`, `"security"`},
			{"bogus_leaf", `routing-instances ri1 { bogus-kw foo; }`, `"bogus-kw"`},
			{"instance_import_11314", `routing-instances ri1 { instance-import pol1; }`, `"instance-import"`},
			{"nested_without_apply_except", `routing-instances ri1 { ri7 { instance-type virtual-router; } }`, `"ri7"`},
			{"apply_except_with_security_nat", `routing-instances ri1 { apply-groups-except G; security { nat { } } }`, `"security"`},
			{"apply_except_with_bogus_leaf", `routing-instances ri1 { apply-groups-except G; bogus-kw foo; }`, `"bogus-kw"`},
			{"apply_except_with_nested_bogus", `routing-instances ri1 { apply-groups-except G; ri7 { instance-type virtual-router; bogus-kw foo; } }`, `"ri7"`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := CompileConfig(parseHierText(t, tc.src))
				if err == nil {
					t.Fatalf("strict CompileConfig accepted %s", tc.src)
				}
				if !strings.Contains(err.Error(), "routing-instances ri1:") || !strings.Contains(err.Error(), tc.kw) {
					t.Fatalf("strict error = %q, want routing-instances ri1 + %s", err.Error(), tc.kw)
				}
				lcfg, lerr := CompileConfigLenient(parseHierText(t, tc.src))
				if lerr != nil {
					t.Fatalf("lenient compile failed: %v", lerr)
				}
				assertNoPhantomVRFs19422(t, lcfg)
				if got := riNamesSorted19422(lcfg); !reflect.DeepEqual(got, []string{"ri1"}) {
					t.Fatalf("lenient instances = %v, want [ri1]", got)
				}
			})
		}
	})

	t.Run("reserved_name_mgmt_rejected_9622", func(t *testing.T) {
		src := `routing-instances mgmt { instance-type virtual-router; }`
		if _, err := CompileConfig(parseHierText(t, src)); err == nil || !strings.Contains(err.Error(), "#9622") {
			t.Fatalf("expected #9622 reserved-name rejection for elided mgmt, got %v", err)
		}
	})

	t.Run("table_id_collision_rejected_3855", func(t *testing.T) {
		assertFixtureCollides9657(t)
		src := `routing-instances ri7 { instance-type virtual-router; } routing-instances ri116 { instance-type virtual-router; }`
		if _, err := CompileConfig(parseHierText(t, src)); err == nil || !strings.Contains(err.Error(), "table-id collision") {
			t.Fatalf("expected table-id collision rejection for elided ri7+ri116, got %v", err)
		}
	})

	t.Run("neighbour_shapes_and_9657_root_untouched", func(t *testing.T) {
		for _, txt := range []string{
			`routing-instances ri1;`,
			`routing-instances apply-groups G;`,
			`routing-instances apply-groups-except G;`,
			`routing-instances apply-macro M;`,
			"routing-instances extra {\n    apply-groups-except G;\n    ri7 {\n        instance-type virtual-router;\n    }\n}\n",
		} {
			tree := parse8921(t, "neighbour", txt)
			if tree == nil {
				return
			}
			before := treeText8921(tree)
			normalizeCompactStanzas(tree)
			if got := treeText8921(tree); got != before {
				t.Errorf("neighbour shape %q was rewritten (#19422)\nbefore:\n%safter:\n%s", txt, before, got)
			}
		}
	})
}

func TestElidedTopRoutingInstancesBracedApplyRoots19422(t *testing.T) {
	t.Run("apply_macro_braced_no_phantom_vrf", func(t *testing.T) {
		elided := `routing-instances apply-macro M { k v; }`
		braced := `routing-instances { apply-macro M { k v; } }`
		for _, lenient := range []bool{false, true} {
			var (
				eCfg, bCfg *Config
				eErr, bErr error
			)
			if lenient {
				eCfg, eErr = CompileConfigLenient(parseHierText(t, elided))
				bCfg, bErr = CompileConfigLenient(parseHierText(t, braced))
			} else {
				eCfg, eErr = CompileConfig(parseHierText(t, elided))
				bCfg, bErr = CompileConfig(parseHierText(t, braced))
			}
			if eErr != nil || bErr != nil {
				t.Fatalf("lenient=%v unexpected err: elided=%v braced=%v", lenient, eErr, bErr)
			}
			if len(eCfg.RoutingInstances) != 0 {
				t.Fatalf("lenient=%v elided apply-macro minted phantom VRFs: %+v", lenient, eCfg.RoutingInstances)
			}
			if !reflect.DeepEqual(eCfg, bCfg) {
				t.Fatalf("lenient=%v elided != braced\nelided: %+v\nbraced: %+v", lenient, eCfg, bCfg)
			}
		}
	})

	t.Run("apply_groups_block_inherits", func(t *testing.T) {
		const groupsDef = `groups { G { routing-instances { ri1 { instance-type virtual-router; } } } } `
		elided := groupsDef + `routing-instances apply-groups { G; }`
		braced := groupsDef + `routing-instances { apply-groups { G; } }`
		for _, lenient := range []bool{false, true} {
			var (
				eCfg, bCfg *Config
				eErr, bErr error
			)
			if lenient {
				eCfg, eErr = CompileConfigLenient(parseHierText(t, elided))
				bCfg, bErr = CompileConfigLenient(parseHierText(t, braced))
			} else {
				eCfg, eErr = CompileConfig(parseHierText(t, elided))
				bCfg, bErr = CompileConfig(parseHierText(t, braced))
			}
			if eErr != nil || bErr != nil {
				t.Fatalf("lenient=%v err: elided=%v braced=%v", lenient, eErr, bErr)
			}
			if got := riNamesSorted19422(eCfg); !reflect.DeepEqual(got, []string{"ri1"}) {
				t.Fatalf("lenient=%v got instances %v, want [ri1]", lenient, got)
			}
			if !reflect.DeepEqual(eCfg, bCfg) {
				t.Fatalf("lenient=%v elided != braced\nelided: %+v\nbraced: %+v", lenient, eCfg, bCfg)
			}
		}
	})

	t.Run("apply_groups_except_block_excludes", func(t *testing.T) {
		const prefix = `groups { G { routing-instances { ri1 { instance-type virtual-router; } } } } apply-groups G; `
		elided := prefix + `routing-instances { ri2 { instance-type virtual-router; } } routing-instances apply-groups-except { G; }`
		braced := prefix + `routing-instances { ri2 { instance-type virtual-router; } apply-groups-except { G; } }`
		for _, lenient := range []bool{false, true} {
			var (
				eCfg, bCfg *Config
				eErr, bErr error
			)
			if lenient {
				eCfg, eErr = CompileConfigLenient(parseHierText(t, elided))
				bCfg, bErr = CompileConfigLenient(parseHierText(t, braced))
			} else {
				eCfg, eErr = CompileConfig(parseHierText(t, elided))
				bCfg, bErr = CompileConfig(parseHierText(t, braced))
			}
			if eErr != nil || bErr != nil {
				t.Fatalf("lenient=%v err: elided=%v braced=%v", lenient, eErr, bErr)
			}
			if got := riNamesSorted19422(eCfg); !reflect.DeepEqual(got, []string{"ri2"}) {
				t.Fatalf("lenient=%v got instances %v, want [ri2] (G excluded)", lenient, got)
			}
			if gotB := riNamesSorted19422(bCfg); !reflect.DeepEqual(gotB, []string{"ri2"}) {
				t.Fatalf("lenient=%v braced control got %v, want [ri2]", lenient, gotB)
			}
		}
	})

	t.Run("apply_groups_except_with_ri_keyword_warns_no_phantom", func(t *testing.T) {
		elided := `routing-instances apply-groups-except { instance-type virtual-router; }`
		braced := `routing-instances { apply-groups-except { instance-type virtual-router; } }`
		for _, lenient := range []bool{false, true} {
			var (
				eCfg, bCfg *Config
				eErr, bErr error
			)
			if lenient {
				eCfg, eErr = CompileConfigLenient(parseHierText(t, elided))
				bCfg, bErr = CompileConfigLenient(parseHierText(t, braced))
			} else {
				eCfg, eErr = CompileConfig(parseHierText(t, elided))
				bCfg, bErr = CompileConfig(parseHierText(t, braced))
			}
			if eErr != nil || bErr != nil {
				t.Fatalf("lenient=%v unexpected err: elided=%v braced=%v", lenient, eErr, bErr)
			}
			if len(eCfg.RoutingInstances) != 0 {
				t.Fatalf("lenient=%v minted phantom VRFs: %+v", lenient, eCfg.RoutingInstances)
			}
			if !strings.Contains(strings.Join(eCfg.Warnings, "\n"), `"apply-groups-except" is a statement keyword`) {
				t.Fatalf("lenient=%v missing #9657 statement-keyword warning: %v", lenient, eCfg.Warnings)
			}
			if !reflect.DeepEqual(eCfg, bCfg) {
				t.Fatalf("lenient=%v elided != braced\nelided: %+v\nbraced: %+v", lenient, eCfg, bCfg)
			}
		}
	})

	t.Run("apply_groups_with_routing_options_block_rejects_undefined_group", func(t *testing.T) {
		elided := `routing-instances apply-groups { routing-options { } }`
		braced := `routing-instances { apply-groups { routing-options { } } }`
		for _, lenient := range []bool{false, true} {
			var eErr, bErr error
			if lenient {
				_, eErr = CompileConfigLenient(parseHierText(t, elided))
				_, bErr = CompileConfigLenient(parseHierText(t, braced))
			} else {
				_, eErr = CompileConfig(parseHierText(t, elided))
				_, bErr = CompileConfig(parseHierText(t, braced))
			}
			if eErr == nil || !strings.Contains(eErr.Error(), `undefined group "routing-options"`) {
				t.Fatalf("lenient=%v elided err = %v, want undefined group routing-options", lenient, eErr)
			}
			if bErr == nil || !strings.Contains(bErr.Error(), `undefined group "routing-options"`) {
				t.Fatalf("lenient=%v braced control err = %v, want undefined group routing-options", lenient, bErr)
			}
		}
	})

	t.Run("apply_groups_except_with_routing_options_inherits_instance_type", func(t *testing.T) {
		src := `groups {
    G { routing-instances { <*> { description "excluded"; } } }
    H { routing-instances { <*> { instance-type virtual-router; } } }
}
apply-groups [ G H ];
routing-instances ri1 {
    apply-groups-except G;
    routing-options { static { route 10.9.0.0/16 next-hop 10.0.0.2; } }
}`
		for _, lenient := range []bool{false, true} {
			var (
				cfg *Config
				err error
			)
			if lenient {
				cfg, err = CompileConfigLenient(parseHierText(t, src))
			} else {
				cfg, err = CompileConfig(parseHierText(t, src))
			}
			if err != nil {
				t.Fatalf("lenient=%v compile: %v", lenient, err)
			}
			assertNoPhantomVRFs19422(t, cfg)
			if len(cfg.RoutingInstances) != 1 {
				t.Fatalf("lenient=%v got %+v, want single ri1", lenient, cfg.RoutingInstances)
			}
			ri := cfg.RoutingInstances[0]
			if ri.Name != "ri1" || ri.InstanceType != "virtual-router" || ri.Description != "" || len(ri.StaticRoutes) != 1 {
				t.Fatalf("lenient=%v unexpected ri1: %+v", lenient, ri)
			}
		}
	})
}

func TestMergeDuplicateRoutingInstanceContainersEdgeCases19422(t *testing.T) {
	t.Run("inactive_roots_never_merge_in_either_order", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "active_braced_then_inactive_elided",
				src: `routing-instances { ri2 { instance-type virtual-router; } }
inactive: routing-instances ri1 { instance-type virtual-router; }`,
			},
			{
				name: "inactive_elided_then_active_braced",
				src: `inactive: routing-instances ri1 { instance-type virtual-router; }
routing-instances { ri2 { instance-type virtual-router; } }`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tree := parseHierText(t, tc.src)
				merges := mergeDuplicateBlocks9023(tree)
				if len(merges) != 0 {
					t.Fatalf("inactive root was merged with active root: merges=%+v", merges)
				}
				if len(tree.Children) != 2 {
					t.Fatalf("expected 2 separate roots, got %d", len(tree.Children))
				}
				activeTree := tree.WithoutInactive()
				if len(activeTree.Children) != 1 {
					t.Fatalf("WithoutInactive left %d roots, want 1 active root", len(activeTree.Children))
				}
				cfg, err := CompileConfig(tree)
				if err != nil {
					t.Fatalf("CompileConfig: %v", err)
				}
				if got := riNamesSorted19422(cfg); !reflect.DeepEqual(got, []string{"ri2"}) {
					t.Fatalf("compiled instances = %v, want [ri2] (inactive ri1 must stay pruned)", got)
				}
			})
		}
	})

	t.Run("skip_compact_normalize_packed_leaves_and_tails", func(t *testing.T) {
		const ifaces = `interfaces { ge-0/0/1 { unit 0 { family inet { address 10.9.0.1/24; } } } } `
		compileNoNorm := func(t *testing.T, src string) *Config {
			t.Helper()
			opts := strictCompileOpts()
			opts.skipCompactNormalize = true
			cfg, err := compileTree(parseHierText(t, src), opts, nil)
			if err != nil {
				t.Fatalf("compileTree(skipCompactNormalize): %v", err)
			}
			assertNoPhantomVRFs19422(t, cfg)
			return cfg
		}

		// (a) Braced + packed one-line leaf (both orders).
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "braced_then_packed_leaf",
				src:  `routing-instances { ri2 { instance-type virtual-router; } } routing-instances ri1 instance-type forwarding;`,
			},
			{
				name: "packed_leaf_then_braced",
				src:  `routing-instances ri1 instance-type forwarding; routing-instances { ri2 { instance-type virtual-router; } }`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := compileNoNorm(t, tc.src)
				byName := map[string]*RoutingInstanceConfig{}
				for _, ri := range cfg.RoutingInstances {
					byName[ri.Name] = ri
				}
				if byName["ri1"] == nil || byName["ri1"].InstanceType != "forwarding" {
					t.Fatalf("ri1 = %+v, want instance-type forwarding", byName["ri1"])
				}
				if byName["ri2"] == nil || byName["ri2"].InstanceType != "virtual-router" {
					t.Fatalf("ri2 = %+v, want instance-type virtual-router", byName["ri2"])
				}
			})
		}

		// (b) Multi-statement packed one-line + braced for the same instance.
		t.Run("multi_stmt_packed_plus_braced_same_instance", func(t *testing.T) {
			src := ifaces + `routing-instances ri1 instance-type virtual-router interface ge-0/0/1.0; routing-instances { ri1 { description "edge"; } }`
			cfg := compileNoNorm(t, src)
			if len(cfg.RoutingInstances) != 1 {
				t.Fatalf("got %d instances (%+v), want 1 merged ri1", len(cfg.RoutingInstances), cfg.RoutingInstances)
			}
			ri := cfg.RoutingInstances[0]
			if ri.Name != "ri1" || ri.InstanceType != "virtual-router" ||
				ri.Description != "edge" || !reflect.DeepEqual(ri.Interfaces, []string{"ge-0/0/1.0"}) {
				t.Fatalf("merged ri1 = %+v", ri)
			}
		})

		// (c) Braced container with packed tail + braced.
		t.Run("packed_container_tail_plus_braced", func(t *testing.T) {
			src := `routing-instances ri1 routing-options { static { route 10.9.0.0/16 next-hop 10.0.0.2; } } routing-instances { ri2 { instance-type virtual-router; } }`
			cfg := compileNoNorm(t, src)
			byName := map[string]*RoutingInstanceConfig{}
			for _, ri := range cfg.RoutingInstances {
				byName[ri.Name] = ri
			}
			if byName["ri1"] == nil || len(byName["ri1"].StaticRoutes) != 1 {
				t.Fatalf("ri1 = %+v, want 1 static route", byName["ri1"])
			}
			if byName["ri2"] == nil || byName["ri2"].InstanceType != "virtual-router" {
				t.Fatalf("ri2 = %+v, want virtual-router", byName["ri2"])
			}
		})

		// (d) Braced + bare leaf stays unmerged.
		t.Run("braced_plus_bare_leaf_stays_unmerged", func(t *testing.T) {
			tree := parseHierText(t, `routing-instances { ri2 { instance-type virtual-router; } } routing-instances ri1;`)
			merges := mergeDuplicateBlocks9023(tree)
			if len(merges) != 0 || len(tree.Children) != 2 {
				t.Fatalf("bare leaf must stay unmerged: merges=%+v roots=%d", merges, len(tree.Children))
			}
		})
	})

	t.Run("leaf_apply_and_9657_root_stay_unmerged", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			src  string
		}{
			{
				name: "braced_plus_leaf_apply_groups",
				src:  `routing-instances { ri1 { instance-type virtual-router; } } routing-instances apply-groups G;`,
			},
			{
				name: "braced_plus_9657_named_root",
				src: `routing-instances { ri2 { instance-type virtual-router; } }
routing-instances extra {
    apply-groups-except G;
    ri7 { instance-type virtual-router; }
}`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tree := parseHierText(t, tc.src)
				merges := mergeDuplicateBlocks9023(tree)
				if len(merges) != 0 || len(tree.Children) != 2 {
					t.Fatalf("%s must stay unmerged: merges=%+v roots=%d", tc.name, merges, len(tree.Children))
				}
			})
		}
	})

	t.Run("group_scoped_merge_marker_targets_merged_container_not_skipped_root", func(t *testing.T) {
		const groupBody = `groups {
    G {
        routing-instances extra {
            apply-groups-except H;
            ri7 { instance-type virtual-router; }
        }
        routing-instances { ri2 { instance-type virtual-router; } }
        routing-instances ri1 { instance-type virtual-router; }
    }
    H {
        system { host-name from-h; }
    }
}
apply-groups G;
`
		excludedSrc := groupBody + `routing-instances { apply-groups-except G; ri3 { instance-type virtual-router; } }`
		for _, lenient := range []bool{false, true} {
			var (
				cfg *Config
				err error
			)
			if lenient {
				cfg, err = CompileConfigLenient(parseHierText(t, excludedSrc))
			} else {
				cfg, err = CompileConfig(parseHierText(t, excludedSrc))
			}
			if err != nil {
				t.Fatalf("lenient=%v excluded compile: %v", lenient, err)
			}
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "duplicate `routing-instances`") && strings.Contains(w, "under groups G") {
					t.Fatalf("lenient=%v leaked spurious group-G container merge warning onto excluded container: %q", lenient, w)
				}
			}
		}

		// Positive control: without apply-groups-except G, the merged container
		// from G lands and its duplicate-container warning IS emitted.
		appliedSrc := groupBody + `routing-instances { ri3 { instance-type virtual-router; } }`
		cfg, err := CompileConfig(parseHierText(t, appliedSrc))
		if err != nil {
			t.Fatalf("applied control compile: %v", err)
		}
		foundWarn := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "duplicate `routing-instances`") && strings.Contains(w, "under groups G") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("positive control: expected group-G duplicate routing-instances warning, got %v", cfg.Warnings)
		}
	})
}
