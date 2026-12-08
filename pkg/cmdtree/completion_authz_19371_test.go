package cmdtree

import (
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func compileRules19371(t *testing.T, allow string, allowSet bool, deny string, denySet bool) config.CompiledLoginRegexes {
	t.Helper()
	r, err := config.CompileLoginRegexes(config.LoginRegexPlainFamily, allow, allowSet, deny, denySet)
	if err != nil {
		t.Fatalf("CompileLoginRegexes: %v", err)
	}
	return r
}

func fullTestConfig19371() *config.Config {
	return &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"trust":   {Name: "trust"},
				"untrust": {Name: "untrust"},
				"mgmt":    {Name: "mgmt"},
			},
			Policies: []*config.ZonePairPolicies{
				{
					FromZone: "trust",
					ToZone:   "untrust",
					Policies: []*config.Policy{
						{Name: "pol-pub"},
						{Name: "pol-secret"},
					},
				},
			},
			Screen: map[string]*config.ScreenProfile{
				"scr-pub":    {Name: "scr-pub"},
				"scr-secret": {Name: "scr-secret"},
			},
			NAT: config.NATConfig{
				SourcePools: map[string]*config.NATPool{
					"pub-pool": {Name: "pub-pool"},
					"cgn-pool": {Name: "cgn-pool"},
				},
				Source: []*config.NATRuleSet{
					{Name: "rs-pub", Rules: []*config.NATRule{{Name: "sr-pub"}}},
					{Name: "rs-secret", Rules: []*config.NATRule{{Name: "sr-secret"}}},
				},
				Destination: &config.DestinationNATConfig{
					Pools: map[string]*config.NATPool{
						"dst-pub":    {Name: "dst-pub"},
						"dst-secret": {Name: "dst-secret"},
					},
					RuleSets: []*config.NATRuleSet{
						{Name: "drs-pub", Rules: []*config.NATRule{{Name: "dr-pub"}}},
						{Name: "drs-secret", Rules: []*config.NATRule{{Name: "dr-secret"}}},
					},
				},
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true},
					},
				},
				"fxp0": {
					Name: "fxp0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, DHCP: true},
					},
				},
			},
		},
		Firewall: config.FirewallConfig{
			FiltersInet: map[string]*config.FirewallFilter{
				"flt-pub":    {Name: "flt-pub"},
				"flt-secret": {Name: "flt-secret"},
			},
			FiltersInet6: map[string]*config.FirewallFilter{
				"flt6-secret": {Name: "flt6-secret"},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "vrf-pub"},
			{Name: "vrf-secret"},
		},
		ClassOfService: &config.ClassOfServiceConfig{
			DSCPClassifiers: map[string]*config.CoSDSCPClassifier{
				"clf-pub":    {Name: "clf-pub"},
				"clf-secret": {Name: "clf-secret"},
			},
			SchedulerMaps: map[string]*config.CoSSchedulerMap{
				"sm-pub":    {Name: "sm-pub"},
				"sm-secret": {Name: "sm-secret"},
			},
			DSCPRewriteRules: map[string]*config.CoSDSCPRewriteRule{
				"rw-pub":    {Name: "rw-pub"},
				"rw-secret": {Name: "rw-secret"},
			},
		},
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				RedundancyGroups: []*config.RedundancyGroup{
					{ID: 0},
					{ID: 1},
				},
			},
		},
	}
}

// TestDynamicNodeRegistryCensus19371 walks every node in OperationalTree and
// verifies 100% classification coverage: no DynamicFn / ContextDynamicFn may
// exist unclassified, no registry spec may dangle, and every dynKindStatic
// node must ignore cfg.
func TestDynamicNodeRegistryCensus19371(t *testing.T) {
	cfg := fullTestConfig19371()

	// 1. Every spec in dynamicNodePathSpecs must resolve to a live dynamic node.
	specNodes := make(map[*Node]string, len(dynamicNodePathSpecs))
	for _, spec := range dynamicNodePathSpecs {
		n := lookupNodeByPath(OperationalTree, spec.path)
		if n == nil {
			t.Errorf("dynamicNodePathSpecs entry %q does not resolve in OperationalTree", strings.Join(spec.path, " "))
			continue
		}
		if !n.HasDynamic() {
			t.Errorf("dynamicNodePathSpecs entry %q resolves to non-dynamic node", strings.Join(spec.path, " "))
			continue
		}
		if spec.kind == dynKindUnknown {
			t.Errorf("dynamicNodePathSpecs entry %q has dynKindUnknown", strings.Join(spec.path, " "))
		}
		if prev, dup := specNodes[n]; dup {
			t.Errorf("duplicate dynamicNodePathSpecs entry for node: %q and %q", prev, strings.Join(spec.path, " "))
		}
		specNodes[n] = strings.Join(spec.path, " ")
		if spec.kind == dynKindStatic {
			nilVals := append([]string(nil), n.DynamicValues(nil, spec.path)...)
			cfgVals := append([]string(nil), n.DynamicValues(cfg, spec.path)...)
			sort.Strings(nilVals)
			sort.Strings(cfgVals)
			if !reflect.DeepEqual(nilVals, cfgVals) {
				t.Errorf("static dynamic node %q changed output with cfg: nil=%v cfg=%v",
					strings.Join(spec.path, " "), nilVals, cfgVals)
			}
		}
	}

	// 2. Walk every node in OperationalTree and verify every dynamic node is classified.
	var walk func(m map[string]*Node, prefix []string)
	visited := make(map[*Node]bool)
	dynamicCount := 0
	walk = func(m map[string]*Node, prefix []string) {
		for k, n := range m {
			if n == nil || visited[n] {
				continue
			}
			visited[n] = true
			p := append(append([]string(nil), prefix...), k)
			if n.HasDynamic() {
				dynamicCount++
				if kind, ok := dynamicNodeRegistry[n]; !ok || kind == dynKindUnknown {
					t.Errorf("OperationalTree dynamic node %q is missing from dynamicNodePathSpecs (#19371)", strings.Join(p, " "))
				}
			}
			if n.Children != nil {
				walk(n.Children, p)
			}
		}
	}
	walk(OperationalTree, nil)
	if dynamicCount < 40 {
		t.Fatalf("walk found only %d dynamic nodes (census looks vacuous)", dynamicCount)
	}
}

func TestCompleteFromTreeWithDescAuthPerCandidate19371(t *testing.T) {
	cfg := fullTestConfig19371()
	noOp := config.CompiledLoginRegexes{}

	namesOf := func(cands []Candidate) map[string]bool {
		m := make(map[string]bool, len(cands))
		for _, c := range cands {
			m[c.Name] = true
		}
		return m
	}

	cases := []struct {
		name       string
		words      []string
		denyConf   string
		wantHave   []string
		wantAbsent []string
	}{
		{
			name:       "show interfaces denies fxp0 keeps ge-0/0/0",
			words:      []string{"show", "interfaces"},
			denyConf:   "^interfaces fxp0",
			wantHave:   []string{"ge-0/0/0"},
			wantAbsent: []string{"fxp0"},
		},
		{
			name:       "show security zones denies mgmt keeps trust",
			words:      []string{"show", "security", "zones"},
			denyConf:   "^security zones security-zone mgmt",
			wantHave:   []string{"trust", "untrust"},
			wantAbsent: []string{"mgmt"},
		},
		{
			name:       "show security policies from-zone denies mgmt keeps trust",
			words:      []string{"show", "security", "policies", "from-zone"},
			denyConf:   "^security zones security-zone mgmt",
			wantHave:   []string{"trust", "untrust"},
			wantAbsent: []string{"mgmt"},
		},
		{
			name:       "show security policies policy denies pol-secret keeps pol-pub",
			words:      []string{"show", "security", "policies", "from-zone", "trust", "to-zone", "untrust", "policy"},
			denyConf:   "^security policies from-zone trust to-zone untrust policy pol-secret",
			wantHave:   []string{"pol-pub"},
			wantAbsent: []string{"pol-secret"},
		},
		{
			name:       "show security nat source pool denies cgn- keeps pub-pool",
			words:      []string{"show", "security", "nat", "source", "pool"},
			denyConf:   "^security nat source pool cgn-",
			wantHave:   []string{"pub-pool"},
			wantAbsent: []string{"cgn-pool"},
		},
		{
			name:       "show security nat source rule denies rs-secret keeps sr-pub",
			words:      []string{"show", "security", "nat", "source", "rule"},
			denyConf:   "^security nat source rule-set rs-secret",
			wantHave:   []string{"sr-pub"},
			wantAbsent: []string{"sr-secret"},
		},
		{
			name:       "show security nat destination pool denies dst-secret keeps dst-pub",
			words:      []string{"show", "security", "nat", "destination", "pool"},
			denyConf:   "^security nat destination pool dst-secret",
			wantHave:   []string{"dst-pub"},
			wantAbsent: []string{"dst-secret"},
		},
		{
			name:       "show security nat destination rule denies drs-secret keeps dr-pub",
			words:      []string{"show", "security", "nat", "destination", "rule"},
			denyConf:   "^security nat destination rule-set drs-secret",
			wantHave:   []string{"dr-pub"},
			wantAbsent: []string{"dr-secret"},
		},
		{
			name:       "show security screen ids-option denies scr-secret keeps scr-pub",
			words:      []string{"show", "security", "screen", "ids-option"},
			denyConf:   "^security screen ids-option scr-secret",
			wantHave:   []string{"scr-pub"},
			wantAbsent: []string{"scr-secret"},
		},
		{
			name:       "show route instance denies vrf-secret keeps vrf-pub",
			words:      []string{"show", "route", "instance"},
			denyConf:   "^routing-instances vrf-secret",
			wantHave:   []string{"vrf-pub"},
			wantAbsent: []string{"vrf-secret"},
		},
		{
			name:       "show route table denies vrf-secret keeps inet.0 and vrf-pub",
			words:      []string{"show", "route", "table"},
			denyConf:   "^routing-instances vrf-secret",
			wantHave:   []string{"inet.0", "inet6.0", "vrf-pub.inet.0"},
			wantAbsent: []string{"vrf-secret.inet.0", "vrf-secret.inet6.0"},
		},
		{
			name:       "show class-of-service classifier denies clf-secret keeps clf-pub",
			words:      []string{"show", "class-of-service", "classifier"},
			denyConf:   "^class-of-service classifiers dscp clf-secret",
			wantHave:   []string{"clf-pub"},
			wantAbsent: []string{"clf-secret"},
		},
		{
			name:       "show class-of-service scheduler-map denies sm-secret keeps sm-pub",
			words:      []string{"show", "class-of-service", "scheduler-map"},
			denyConf:   "^class-of-service scheduler-maps sm-secret",
			wantHave:   []string{"sm-pub"},
			wantAbsent: []string{"sm-secret"},
		},
		{
			name:       "show class-of-service rewrite-rule denies rw-secret keeps rw-pub",
			words:      []string{"show", "class-of-service", "rewrite-rule"},
			denyConf:   "^class-of-service rewrite-rules dscp rw-secret",
			wantHave:   []string{"rw-pub"},
			wantAbsent: []string{"rw-secret"},
		},
		{
			name:       "request dhcp renew denies fxp0.0 keeps ge-0/0/0.0",
			words:      []string{"request", "dhcp", "renew"},
			denyConf:   "^interfaces fxp0",
			wantHave:   []string{"ge-0/0/0.0"},
			wantAbsent: []string{"fxp0.0"},
		},
		{
			name:       "clear dhcp client-identifier interface denies fxp0 unit 0 keeps ge-0/0/0.0",
			words:      []string{"clear", "dhcp", "client-identifier", "interface"},
			denyConf:   "^interfaces fxp0 unit 0",
			wantHave:   []string{"ge-0/0/0.0"},
			wantAbsent: []string{"fxp0.0"},
		},
		{
			name:       "request chassis cluster failover redundancy-group denies RG 1 keeps 0",
			words:      []string{"request", "chassis", "cluster", "failover", "redundancy-group"},
			denyConf:   "^chassis cluster redundancy-group 1",
			wantHave:   []string{"0"},
			wantAbsent: []string{"1"},
		},
		{
			name:       "monitor traffic interface denies fxp0 keeps ge-0/0/0",
			words:      []string{"monitor", "traffic", "interface"},
			denyConf:   "^interfaces fxp0",
			wantHave:   []string{"ge-0/0/0"},
			wantAbsent: []string{"fxp0"},
		},
		{
			name:       "clear security flow session source-nat-pool denies cgn- keeps pub-pool",
			words:      []string{"clear", "security", "flow", "session", "source-nat-pool"},
			denyConf:   "^security nat source pool cgn-",
			wantHave:   []string{"pub-pool"},
			wantAbsent: []string{"cgn-pool"},
		},
		{
			name:       "ping routing-instance denies vrf-secret keeps vrf-pub",
			words:      []string{"ping", "192.0.2.1", "routing-instance"},
			denyConf:   "^routing-instances vrf-secret",
			wantHave:   []string{"vrf-pub"},
			wantAbsent: []string{"vrf-secret"},
		},
		{
			name:       "test policy from-zone denies mgmt keeps trust",
			words:      []string{"test", "policy", "from-zone"},
			denyConf:   "^security zones security-zone mgmt",
			wantHave:   []string{"trust", "untrust"},
			wantAbsent: []string{"mgmt"},
		},
		{
			name:       "show security policies from-zone with Options-reordered hit-count denies mgmt",
			words:      []string{"show", "security", "policies", "hit-count", "from-zone"},
			denyConf:   "^security zones security-zone mgmt",
			wantHave:   []string{"trust", "untrust"},
			wantAbsent: []string{"mgmt"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			confRules := compileRules19371(t, "", false, tc.denyConf, true)
			got := namesOf(CompleteFromTreeWithDescAuth(OperationalTree, tc.words, "", cfg, confRules, true, noOp, false))
			for _, w := range tc.wantHave {
				if !got[w] {
					t.Errorf("words=%v deny=%q missing allowed candidate %q; got=%v", tc.words, tc.denyConf, w, got)
				}
			}
			for _, a := range tc.wantAbsent {
				if got[a] {
					t.Errorf("words=%v deny=%q leaked denied candidate %q; got=%v", tc.words, tc.denyConf, a, got)
				}
			}
		})
	}

	// Direct check for firewall filter pricing (inet, inet6, and family any).
	cfg.Firewall.FiltersInet["flt-any"] = &config.FirewallFilter{Name: "flt-any", OriginFamily: "any"}
	fltNode := lookupNodeByPath(OperationalTree, []string{"show", "firewall", "filter"})
	fltRules := compileRules19371(t, "", false, "(^firewall family inet filter flt-secret)|(^firewall family inet6)|(^firewall family any filter flt-any)", true)
	if !operationalDynamicCandidateAllowed(fltNode, []string{"show", "firewall", "filter"}, "flt-pub", cfg, fltRules, true, noOp, false) {
		t.Errorf("flt-pub unexpectedly denied")
	}
	for _, denied := range []string{"flt-secret", "flt6-secret", "flt-any"} {
		if operationalDynamicCandidateAllowed(fltNode, []string{"show", "firewall", "filter"}, denied, cfg, fltRules, true, noOp, false) {
			t.Errorf("firewall filter %q unexpectedly allowed", denied)
		}
	}

	// Operational deny-commands filters dynamic candidates per-candidate too.
	opRules := compileRules19371(t, "", false, "^show interfaces fxp0", true)
	gotOp := namesOf(CompleteFromTreeWithDescAuth(OperationalTree, []string{"show", "interfaces"}, "", cfg, noOp, false, opRules, true))
	if !gotOp["ge-0/0/0"] || gotOp["fxp0"] {
		t.Errorf("opRules deny ^show interfaces fxp0 got=%v, want ge-0/0/0 without fxp0", gotOp)
	}

	// Fail closed on an unclassified dynamic node when confRestricted is true.
	customTree := map[string]*Node{
		"custom": {Desc: "custom", DynamicFn: func(*config.Config) []string { return []string{"secret-val"} }},
	}
	confRules := compileRules19371(t, "", false, "^nothing-matches", true)
	if got := CompleteFromTreeWithDescAuth(customTree, []string{"custom"}, "", cfg, confRules, true, noOp, false); len(got) != 0 {
		t.Errorf("unclassified dynamic node leaked %v, want fail-closed empty", got)
	}
}

// TestCompleteFromTreeWithDescAuthR2Findings19371 pins R2 fixes for:
//   - Finding #6: show security match-policies context & OperationalConfigPaths.
//   - Finding #7: reversed Options ordering (to-zone Y from-zone <TAB>) and
//     repeated from-zone / to-zone keys.
//   - Finding #8: dynKindInterfaceUnit split on last '.' immune to shadowing
//     by an unrelated dotted interface stanza (interfaces eth0.100).
func TestCompleteFromTreeWithDescAuthR2Findings19371(t *testing.T) {
	cfg := fullTestConfig19371()
	cfg.Security.Zones["dmz"] = &config.ZoneConfig{Name: "dmz"}
	cfg.Interfaces.Interfaces["eth0"] = &config.InterfaceConfig{
		Name: "eth0",
		Units: map[int]*config.InterfaceUnit{
			100: {Number: 100, DHCP: true},
		},
	}
	// Separate top-level dotted interface stanza that must NOT shadow
	// `interfaces eth0 unit 100` for DHCP completion candidates.
	cfg.Interfaces.Interfaces["eth0.100"] = &config.InterfaceConfig{
		Name: "eth0.100",
		Units: map[int]*config.InterfaceUnit{
			0: {Number: 0, DHCP: true},
		},
	}
	noOp := config.CompiledLoginRegexes{}

	namesOf := func(cands []Candidate) map[string]bool {
		m := make(map[string]bool, len(cands))
		for _, c := range cands {
			m[c.Name] = true
		}
		return m
	}

	// Finding #6: OperationalConfigPaths includes show security match-policies.
	mpRoots := OperationalConfigPaths([]string{"show", "security", "match-policies", "from-zone"})
	if !reflect.DeepEqual(mpRoots, []string{"security zones", "security policies"}) {
		t.Errorf("OperationalConfigPaths(show security match-policies) = %v, want [security zones security policies]", mpRoots)
	}
	// deny ^security policies blocks show security match-policies from-zone and ingress-interface.
	denyPol := compileRules19371(t, "", false, "^security policies", true)
	for _, words := range [][]string{
		{"show", "security", "match-policies", "from-zone"},
		{"show", "security", "match-policies", "ingress-interface"},
	} {
		got := namesOf(CompleteFromTreeWithDescAuth(OperationalTree, words, "", cfg, denyPol, true, noOp, false))
		for _, leaked := range []string{"trust", "untrust", "ge-0/0/0", "fxp0"} {
			if got[leaked] {
				t.Errorf("%v with deny ^security policies leaked %q: %v", words, leaked, got)
			}
		}
	}

	// Finding #7: Reversed Options order (to-zone untrust from-zone <TAB>)
	// denies trust under ^security policies from-zone trust to-zone untrust
	// while keeping dmz offered.
	denyPair := compileRules19371(t, "", false, "^security policies from-zone trust to-zone untrust", true)
	for _, words := range [][]string{
		{"show", "security", "match-policies", "to-zone", "untrust", "from-zone"},
		{"test", "policy", "to-zone", "untrust", "from-zone"},
		{"show", "security", "policies", "hit-count", "to-zone", "untrust", "from-zone"},
	} {
		ctrl := namesOf(CompleteFromTreeWithDesc(OperationalTree, words, "", cfg))
		if !ctrl["trust"] || !ctrl["dmz"] {
			t.Fatalf("control %v missing trust/dmz (got %v); vacuous", words, ctrl)
		}
		got := namesOf(CompleteFromTreeWithDescAuth(OperationalTree, words, "", cfg, denyPair, true, noOp, false))
		if got["trust"] {
			t.Errorf("reversed options %v leaked denied pair source zone trust: %v", words, got)
		}
		if !got["dmz"] {
			t.Errorf("reversed options %v over-denied allowed sibling dmz: %v", words, got)
		}
	}

	// Finding #7: Repeated from-zone keys (from-zone dmz from-zone trust to-zone <TAB>)
	// must evaluate ALL from-zone occurrences fail-closed, omitting untrust.
	for _, words := range [][]string{
		{"test", "policy", "from-zone", "dmz", "from-zone", "trust", "to-zone"},
		{"show", "security", "match-policies", "from-zone", "dmz", "from-zone", "trust", "to-zone"},
	} {
		got := namesOf(CompleteFromTreeWithDescAuth(OperationalTree, words, "", cfg, denyPair, true, noOp, false))
		if got["untrust"] {
			t.Errorf("repeated from-zone %v leaked denied pair target zone untrust: %v", words, got)
		}
		if !got["dmz"] {
			t.Errorf("repeated from-zone %v over-denied allowed zone dmz: %v", words, got)
		}
	}

	// Finding #8: dynKindInterfaceUnit splits on last '.' even when an
	// unrelated top-level `interfaces eth0.100` stanza exists.
	denyEth0Exact := compileRules19371(t, "", false, "^interfaces eth0$", true)
	for _, words := range [][]string{
		{"request", "dhcp", "renew"},
		{"clear", "dhcp", "client-identifier", "interface"},
	} {
		ctrl := namesOf(CompleteFromTreeWithDesc(OperationalTree, words, "", cfg))
		if !ctrl["eth0.100"] || !ctrl["eth0.100.0"] || !ctrl["ge-0/0/0.0"] {
			t.Fatalf("control %v missing eth0.100 / eth0.100.0 / ge-0/0/0.0 (got %v); vacuous", words, ctrl)
		}
		got := namesOf(CompleteFromTreeWithDescAuth(OperationalTree, words, "", cfg, denyEth0Exact, true, noOp, false))
		if got["eth0.100"] {
			t.Errorf("%v with deny ^interfaces eth0$ leaked eth0.100 (shadowed by dotted stanza): %v", words, got)
		}
		if !got["ge-0/0/0.0"] || !got["eth0.100.0"] {
			t.Errorf("%v with deny ^interfaces eth0$ over-denied ge-0/0/0.0 or eth0.100.0: %v", words, got)
		}
	}
	if _, ok := interfaceUnitConfigPaths("bare-iface-no-dot"); ok {
		t.Errorf("interfaceUnitConfigPaths(bare-iface-no-dot) succeeded, want fail-closed false")
	}

	// R3 NB: deny-configuration "^security policies$" + allow exception on
	// "from-zone trust to-zone untrust$" must offer untrust at to-zone when
	// from-zone trust is already supplied, while omitting mgmt/dmz.
	denyPolExceptPair := compileRules19371(t, "(^security zones)|(^security policies from-zone trust to-zone untrust$)", true, "^security policies$", true)
	gotPair := namesOf(CompleteFromTreeWithDescAuth(OperationalTree, []string{"show", "security", "policies", "from-zone", "trust", "to-zone"}, "", cfg, denyPolExceptPair, true, noOp, false))
	if !gotPair["untrust"] {
		t.Errorf("deny ^security policies$ + allow trust->untrust over-denied untrust: %v", gotPair)
	}
	if gotPair["mgmt"] || gotPair["dmz"] {
		t.Errorf("deny ^security policies$ + allow trust->untrust leaked non-exception zones: %v", gotPair)
	}
}
