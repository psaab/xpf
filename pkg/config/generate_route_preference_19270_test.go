package config

import (
	"reflect"
	"strings"
	"testing"
)

// #19270: `routing-options generate route` must default to Junos preference
// 130 (never 0) and support explicit `preference <1..254>` across all config
// spellings (hierarchical, inline, peeled, flat-set separate, flat-set packed)
// and both global and routing-instance scopes.
func TestGenerateRouteDefaultPreference19270(t *testing.T) {
	tree := buildTree(t, []string{
		"set routing-options generate route 0.0.0.0/0 discard",
		"set routing-options generate route ::/0 discard",
		"set routing-instances edge instance-type virtual-router",
		"set routing-instances edge routing-options generate route 10.0.0.0/8 discard",
		"set routing-instances edge routing-options generate route 2001:db8::/32 discard",
	})
	if err := SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate: %v", err)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	if len(cfg.RoutingOptions.GenerateRoutes) != 2 {
		t.Fatalf("global GenerateRoutes = %+v, want 2", cfg.RoutingOptions.GenerateRoutes)
	}
	for _, gr := range cfg.RoutingOptions.GenerateRoutes {
		if gr.Preference != DefaultGenerateRoutePreference || gr.HasPreference {
			t.Errorf("global generate route %s: Preference=%d HasPreference=%v, want %d/false",
				gr.Prefix, gr.Preference, gr.HasPreference, DefaultGenerateRoutePreference)
		}
	}
	if len(cfg.RoutingInstances) != 1 || len(cfg.RoutingInstances[0].GenerateRoutes) != 2 {
		t.Fatalf("instance GenerateRoutes = %+v, want 2", cfg.RoutingInstances)
	}
	for _, gr := range cfg.RoutingInstances[0].GenerateRoutes {
		if gr.Preference != DefaultGenerateRoutePreference || gr.HasPreference {
			t.Errorf("instance generate route %s: Preference=%d HasPreference=%v, want %d/false",
				gr.Prefix, gr.Preference, gr.HasPreference, DefaultGenerateRoutePreference)
		}
	}
}

func TestGenerateRoutePreferenceSpellings19270(t *testing.T) {
	want := &GenerateRoute{
		Prefix:        "0.0.0.0/0",
		Discard:       true,
		Preference:    210,
		HasPreference: true,
	}
	cases := []struct {
		name string
		tree func(*testing.T) *ConfigTree
	}{
		{
			name: "hier braced",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, `routing-options { generate { route 0.0.0.0/0 { discard; preference 210; } } }`)
			},
		},
		{
			name: "hier inline discard then preference",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, `routing-options { generate { route 0.0.0.0/0 discard preference 210; } }`)
			},
		},
		{
			name: "hier inline preference then discard",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, `routing-options { generate { route 0.0.0.0/0 preference 210 discard; } }`)
			},
		},
		{
			name: "hier peeled braced",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, `routing-options { generate { route { 0.0.0.0/0 { discard; preference 210; } } } }`)
			},
		},
		{
			name: "hier peeled packed",
			tree: func(t *testing.T) *ConfigTree {
				return parseHierText(t, `routing-options { generate { route { 0.0.0.0/0 discard preference 210; } } }`)
			},
		},
		{
			name: "set separate lines",
			tree: func(t *testing.T) *ConfigTree {
				return buildTree(t, []string{
					"set routing-options generate route 0.0.0.0/0 discard",
					"set routing-options generate route 0.0.0.0/0 preference 210",
				})
			},
		},
		{
			name: "set packed discard then preference",
			tree: func(t *testing.T) *ConfigTree {
				return buildTree(t, []string{
					"set routing-options generate route 0.0.0.0/0 discard preference 210",
				})
			},
		},
		{
			name: "set packed preference then discard",
			tree: func(t *testing.T) *ConfigTree {
				return buildTree(t, []string{
					"set routing-options generate route 0.0.0.0/0 preference 210 discard",
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := tc.tree(t)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate: %v", err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig: %v", err)
			}
			if len(cfg.RoutingOptions.GenerateRoutes) != 1 {
				t.Fatalf("GenerateRoutes = %+v, want 1", cfg.RoutingOptions.GenerateRoutes)
			}
			got := cfg.RoutingOptions.GenerateRoutes[0]
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got %+v, want %+v", got, want)
			}
		})
	}

	// Per-instance parity for explicit preference (IPv6 + flat/hier).
	riSet := buildTree(t, []string{
		"set routing-instances edge instance-type virtual-router",
		"set routing-instances edge routing-options generate route ::/0 discard preference 180",
	})
	riHier := parseHierText(t, `routing-instances {
		edge {
			instance-type virtual-router;
			routing-options {
				generate { route ::/0 { discard; preference 180; } }
			}
		}
	}`)
	for name, tree := range map[string]*ConfigTree{"ri-set": riSet, "ri-hier": riHier} {
		if err := SchemaValidate(tree); err != nil {
			t.Fatalf("%s SchemaValidate: %v", name, err)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("%s CompileConfig: %v", name, err)
		}
		if len(cfg.RoutingInstances) != 1 || len(cfg.RoutingInstances[0].GenerateRoutes) != 1 {
			t.Fatalf("%s instance GenerateRoutes = %+v", name, cfg.RoutingInstances)
		}
		got := cfg.RoutingInstances[0].GenerateRoutes[0]
		wantV6 := &GenerateRoute{Prefix: "::/0", Discard: true, Preference: 180, HasPreference: true}
		if !reflect.DeepEqual(got, wantV6) {
			t.Errorf("%s got %+v, want %+v", name, got, wantV6)
		}
	}
}

func TestGenerateRoutePreferenceSchemaRange19270(t *testing.T) {
	for _, val := range []string{"0", "-1", "255", "256", "notanumber"} {
		tree := flatTreeFromSets(t,
			"set routing-options generate route 0.0.0.0/0 preference "+val)
		if err := SchemaValidate(tree); err == nil {
			t.Errorf("preference %q: expected SchemaValidate to reject, got nil", val)
		}
	}
	// Packed flat-run, inline tail, and peeled tail must enforce the same range.
	for _, tc := range []struct {
		name string
		tree *ConfigTree
	}{
		{
			name: "packed flat-run preference 0",
			tree: flatTreeFromSets(t, "set routing-options generate route 0.0.0.0/0 discard preference 0"),
		},
		{
			name: "inline tail preference 255",
			tree: parseHierText(t, `routing-options { generate { route 0.0.0.0/0 discard preference 255; } }`),
		},
		{
			name: "peeled tail preference 255",
			tree: parseHierText(t, `routing-options { generate { route { 0.0.0.0/0 discard preference 255; } } }`),
		},
	} {
		if err := SchemaValidate(tc.tree); err == nil {
			t.Errorf("%s: expected SchemaValidate to reject, got nil", tc.name)
		}
	}
	for _, val := range []string{"1", "130", "210", "254"} {
		tree := flatTreeFromSets(t,
			"set routing-options generate route 0.0.0.0/0 preference "+val)
		if err := SchemaValidate(tree); err != nil {
			t.Errorf("preference %q: expected SchemaValidate to accept, got %v", val, err)
		}
	}
}

func TestGenerateRoutePreferenceEdgeSpellingsAndLenient19270(t *testing.T) {
	// 1) policy + preference in both orders (flat-set packed and inline).
	wantPol := &GenerateRoute{
		Prefix:        "10.0.0.0/8",
		Policy:        "p1",
		Preference:    150,
		HasPreference: true,
	}
	for name, tree := range map[string]*ConfigTree{
		"set policy then preference": buildTree(t, []string{
			"set policy-options policy-statement p1 term t then accept",
			"set routing-options generate route 10.0.0.0/8 policy p1 preference 150",
		}),
		"set preference then policy": buildTree(t, []string{
			"set policy-options policy-statement p1 term t then accept",
			"set routing-options generate route 10.0.0.0/8 preference 150 policy p1",
		}),
		"inline policy then preference": parseHierText(t, `
			policy-options { policy-statement p1 { term t { then accept; } } }
			routing-options { generate { route 10.0.0.0/8 policy p1 preference 150; } }`),
		"inline preference then policy": parseHierText(t, `
			policy-options { policy-statement p1 { term t { then accept; } } }
			routing-options { generate { route 10.0.0.0/8 preference 150 policy p1; } }`),
	} {
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("%s CompileConfigLenient: %v", name, err)
		}
		if len(cfg.RoutingOptions.GenerateRoutes) != 1 || !reflect.DeepEqual(cfg.RoutingOptions.GenerateRoutes[0], wantPol) {
			t.Errorf("%s got %+v, want %+v", name, cfg.RoutingOptions.GenerateRoutes, wantPol)
		}
	}

	// 2) Hybrid inline tail + braced child: inner/later child (200) overrides outer inline tail (150).
	hybridTree := parseHierText(t, `routing-options {
		generate {
			route 10.0.0.0/8 preference 150 {
				discard;
				preference 200;
			}
		}
	}`)
	hybridCfg, err := CompileConfigLenient(hybridTree)
	if err != nil {
		t.Fatalf("hybrid CompileConfigLenient: %v", err)
	}
	if len(hybridCfg.RoutingOptions.GenerateRoutes) != 1 {
		t.Fatalf("hybrid GenerateRoutes = %+v, want 1", hybridCfg.RoutingOptions.GenerateRoutes)
	}
	if got := hybridCfg.RoutingOptions.GenerateRoutes[0]; got.Preference != 200 || !got.HasPreference || !got.Discard {
		t.Errorf("hybrid route = %+v, want inner child Preference=200 HasPreference=true Discard=true", got)
	}

	// 3) inactive: preference is ignored; route keeps default 130 with HasPreference=false.
	inactiveTree := parseHierText(t, `routing-options {
		generate {
			route 0.0.0.0/0 {
				discard;
				inactive: preference 210;
			}
		}
	}`)
	if err := SchemaValidate(inactiveTree); err != nil {
		t.Fatalf("inactive SchemaValidate: %v", err)
	}
	inactiveCfg, err := CompileConfig(inactiveTree)
	if err != nil {
		t.Fatalf("inactive CompileConfig: %v", err)
	}
	if len(inactiveCfg.RoutingOptions.GenerateRoutes) != 1 {
		t.Fatalf("inactive GenerateRoutes = %+v, want 1", inactiveCfg.RoutingOptions.GenerateRoutes)
	}
	if got := inactiveCfg.RoutingOptions.GenerateRoutes[0]; got.Preference != DefaultGenerateRoutePreference || got.HasPreference || !got.Discard {
		t.Errorf("inactive preference route = %+v, want default 130 / HasPreference=false / Discard=true", got)
	}

	// 4) CompileConfigLenient on invalid preferences: <=0 / non-numeric keep default 130;
	// 255 is preserved for EffectiveGenerateRoutePreference to clamp to 254.
	for _, tc := range []struct {
		val     string
		want    int
		wantHas bool
		wantEff int
	}{
		{"0", DefaultGenerateRoutePreference, false, 130},
		{"-1", DefaultGenerateRoutePreference, false, 130},
		{"abc", DefaultGenerateRoutePreference, false, 130},
		{"255", 255, true, 254},
	} {
		tree := flatTreeFromSets(t,
			"set routing-options generate route 0.0.0.0/0 discard",
			"set routing-options generate route 0.0.0.0/0 preference "+tc.val)
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("lenient preference %q: %v", tc.val, err)
		}
		if len(cfg.RoutingOptions.GenerateRoutes) != 1 {
			t.Fatalf("lenient preference %q routes = %+v", tc.val, cfg.RoutingOptions.GenerateRoutes)
		}
		got := cfg.RoutingOptions.GenerateRoutes[0]
		if got.Preference != tc.want || got.HasPreference != tc.wantHas || EffectiveGenerateRoutePreference(got.Preference) != tc.wantEff {
			t.Errorf("lenient preference %q: got pref=%d has=%v eff=%d, want %d/%v/%d",
				tc.val, got.Preference, got.HasPreference, EffectiveGenerateRoutePreference(got.Preference),
				tc.want, tc.wantHas, tc.wantEff)
		}
	}
}

func TestGenerateRoutePreferenceMerge19270(t *testing.T) {
	// Explicit preference survives a later block without preference.
	tree1 := parseHierText(t, `routing-options {
		generate {
			route 0.0.0.0/0 { preference 210; }
			route 0.0.0.0/0 { discard; }
		}
	}`)
	cfg1, err := CompileConfig(tree1)
	if err != nil {
		t.Fatalf("CompileConfig(tree1): %v", err)
	}
	if len(cfg1.RoutingOptions.GenerateRoutes) != 1 {
		t.Fatalf("tree1 GenerateRoutes = %+v", cfg1.RoutingOptions.GenerateRoutes)
	}
	if got := cfg1.RoutingOptions.GenerateRoutes[0]; got.Preference != 210 || !got.HasPreference || !got.Discard {
		t.Errorf("tree1 merged = %+v, want Preference=210 HasPreference=true Discard=true", got)
	}

	// Merge case (b): omitted-preference block followed by explicit-preference block.
	tree1b := parseHierText(t, `routing-options {
		generate {
			route 0.0.0.0/0 { discard; }
			route 0.0.0.0/0 { preference 210; }
		}
	}`)
	cfg1b, err := CompileConfig(tree1b)
	if err != nil {
		t.Fatalf("CompileConfig(tree1b): %v", err)
	}
	if len(cfg1b.RoutingOptions.GenerateRoutes) != 1 {
		t.Fatalf("tree1b GenerateRoutes = %+v", cfg1b.RoutingOptions.GenerateRoutes)
	}
	if got := cfg1b.RoutingOptions.GenerateRoutes[0]; got.Preference != 210 || !got.HasPreference || !got.Discard {
		t.Errorf("tree1b merged = %+v, want Preference=210 HasPreference=true Discard=true", got)
	}

	// Explicit default (130) overrides an earlier explicit non-default (210).
	tree2 := parseHierText(t, `routing-options {
		generate {
			route 0.0.0.0/0 { discard; preference 210; }
			route 0.0.0.0/0 { preference 130; }
		}
	}`)
	cfg2, err := CompileConfig(tree2)
	if err != nil {
		t.Fatalf("CompileConfig(tree2): %v", err)
	}
	if got := cfg2.RoutingOptions.GenerateRoutes[0]; got.Preference != 130 || !got.HasPreference || !got.Discard {
		t.Errorf("tree2 merged = %+v, want Preference=130 HasPreference=true Discard=true", got)
	}
}

func TestGenerateRoutePreferenceISISConflict19270(t *testing.T) {
	baseISIS := []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
		"set interfaces ge-0/0/0 unit 0 family iso",
		"set interfaces lo0 unit 0 family iso address 49.0001.0000.0000.0001.00",
		"set protocols isis interface ge-0/0/0.0",
	}
	// Default preference 130 is >= FRR fixed IS-IS distance 115: no conflict.
	defaultTree := buildTree(t, append(append([]string(nil), baseISIS...),
		"set routing-options generate route 198.51.100.0/24 discard"))
	if _, err := CompileConfig(defaultTree); err != nil {
		t.Fatalf("default generate route (130) must not conflict with active IS-IS: %v", err)
	}

	// Explicit preference 20 falls in 15..114: strict compile rejects, lenient warns.
	conflictTree := buildTree(t, append(append([]string(nil), baseISIS...),
		"set routing-options generate route 198.51.100.0/24 discard preference 20"))
	if _, err := CompileConfig(conflictTree); err == nil || !strings.Contains(err.Error(), "generate route") {
		t.Fatalf("strict compile expected IS-IS generate conflict error, got %v", err)
	}
	lenientCfg, err := CompileConfigLenient(conflictTree)
	if err != nil {
		t.Fatalf("lenient compile failed: %v", err)
	}
	foundWarn := false
	for _, w := range lenientCfg.Warnings {
		if strings.Contains(w, "generate route") && strings.Contains(w, "IS-IS") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Errorf("lenient compile missing IS-IS generate conflict warning: %v", lenientCfg.Warnings)
	}

	// #19083 anchor warning alignment: an IS-IS-withheld generate blackhole
	// (preference 20) is not rendered by FRR, so it must not be treated as a
	// covering blackhole anchor; a non-conflicting default (130) still warns.
	anchorCfg := func(genPref int) *Config {
		c := &Config{}
		c.Chassis.Cluster = &ClusterConfig{ClusterID: 1}
		c.Protocols.ISIS = &ISISConfig{
			NET:        "49.0001.0000.0000.0001.00",
			Interfaces: []*ISISInterface{{Name: "ge-0-0-0"}},
		}
		c.RoutingOptions.GenerateRoutes = []*GenerateRoute{{
			Prefix:        "198.18.0.0/16",
			Discard:       true,
			Preference:    genPref,
			HasPreference: genPref != DefaultGenerateRoutePreference,
		}}
		c.RoutingOptions.StaticRoutes = []*StaticRoute{{
			Destination: "203.0.113.0/24",
			Preference:  5,
			NextHops:    []NextHopEntry{{Address: "198.18.1.1"}},
		}}
		return c
	}
	if ws := validateStaticDiscardAnchorWarnings19083(anchorCfg(20)); len(ws) != 0 {
		t.Errorf("IS-IS-withheld generate route (pref 20) must not trigger #19083 anchor warning: %v", ws)
	}
	if ws := validateStaticDiscardAnchorWarnings19083(anchorCfg(DefaultGenerateRoutePreference)); len(ws) != 1 {
		t.Errorf("non-conflicting generate route (pref 130) must still trigger #19083 anchor warning, got: %v", ws)
	}
}

func TestEffectiveGenerateRoutePreference19270(t *testing.T) {
	cases := []struct {
		in, want int
	}{
		{-5, DefaultGenerateRoutePreference},
		{0, DefaultGenerateRoutePreference},
		{1, 1},
		{130, 130},
		{210, 210},
		{254, 254},
		{255, 254},
		{999, 254},
	}
	for _, tc := range cases {
		if got := EffectiveGenerateRoutePreference(tc.in); got != tc.want {
			t.Errorf("EffectiveGenerateRoutePreference(%d) = %d, want %d", tc.in, got, tc.want)
		}
	}
}
