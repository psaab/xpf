package frr

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func compileConfig19331(t *testing.T, text string) *config.Config {
	t.Helper()
	p := config.NewParser(text)
	tree, errs := p.Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	return cfg
}

func compileSetConfig19331(t *testing.T, cmds ...string) *config.Config {
	t.Helper()
	tree := &config.ConfigTree{}
	for _, cmd := range cmds {
		path, err := config.ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	return cfg
}

func TestTermlessNextHopSelfRendersSetAndFallthrough19331(t *testing.T) {
	cfg := compileConfig19331(t, `
policy-options {
    policy-statement NHS {
        then {
            next-hop self;
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group ibgp {
            peer-as 65001;
            export NHS;
            neighbor 192.0.2.2;
        }
    }
}`)
	fc := &FullConfig{
		PolicyOptions: &cfg.PolicyOptions,
		BGP:           cfg.Protocols.BGP,
	}
	got := New().buildManagedSection(fc)
	rm := routeMapBlock15157(got, "NHS")
	if rm == "" {
		t.Fatalf("route-map NHS missing:\n%s", got)
	}
	for _, want := range []string{
		"route-map NHS permit 10\n",
		" set ip next-hop peer-address\n",
		" set ipv6 next-hop peer-address\n",
		" on-match next\n",
		"route-map NHS permit 20\n",
	} {
		if !strings.Contains(rm, want) {
			t.Errorf("NHS route-map missing %q:\n%s", want, rm)
		}
	}
	// Non-terminating statement-level `then { next-hop self; }` must NOT
	// falsely originate static/connected routes into BGP.
	if strings.Contains(got, "redistribute static") || strings.Contains(got, "redistribute connected") {
		t.Errorf("termless next-hop self must not enroll redistribution:\n%s", got)
	}
}

func TestTermlessAllModifiersWithAcceptRender19331(t *testing.T) {
	cfg := compileConfig19331(t, `
policy-options {
    community NO-EXP members no-export;
    community OLD-TAG members [ 65000:1 65000:2 ];
    policy-statement SET-ALL {
        then {
            next-hop 192.0.2.1;
            local-preference 200;
            metric 50;
            metric-type 1;
            community delete OLD-TAG;
            community add NO-EXP;
            as-path-prepend "65001 65001";
            origin igp;
            accept;
        }
    }
}`)
	fc := &FullConfig{PolicyOptions: &cfg.PolicyOptions}
	got := New().buildManagedSection(fc)
	rm := routeMapBlock15157(got, "SET-ALL")
	if rm == "" {
		t.Fatalf("route-map SET-ALL missing:\n%s", got)
	}
	for _, want := range []string{
		"route-map SET-ALL permit 10\n",
		" set ip next-hop 192.0.2.1\n",
		" set local-preference 200\n",
		" set metric 50\n",
		" set metric-type type-1\n",
		" set comm-list " + communityDeleteListName("OLD-TAG") + " delete\n",
		" set community no-export additive\n",
		" set as-path prepend 65001 65001\n",
		" set origin igp\n",
	} {
		if !strings.Contains(rm, want) {
			t.Errorf("SET-ALL route-map missing %q:\n%s", want, rm)
		}
	}
	if strings.Contains(rm, "on-match next") {
		t.Errorf("terminating statement-level accept must not emit on-match next:\n%s", rm)
	}
	if strings.Contains(rm, "route-map SET-ALL permit 20") || strings.Contains(rm, "route-map SET-ALL deny 20") {
		t.Errorf("terminating statement-level accept must not emit extra sequence:\n%s", rm)
	}
}

func TestTermlessLoadBalanceResolveECMP19331(t *testing.T) {
	t.Run("consistent-hash set syntax", func(t *testing.T) {
		cfg := compileSetConfig19331(t,
			"set policy-options policy-statement lb then load-balance consistent-hash",
			"set routing-options forwarding-table export lb",
		)
		fc := &FullConfig{
			PolicyOptions:         &cfg.PolicyOptions,
			ForwardingTableExport: cfg.RoutingOptions.ForwardingTableExport,
		}
		if got := resolveECMP(fc); got != 64 {
			t.Fatalf("resolveECMP = %d, want 64", got)
		}
		if !fc.ConsistentHash {
			t.Fatalf("fc.ConsistentHash = false, want true for termless consistent-hash")
		}
	})

	t.Run("per-packet hier syntax", func(t *testing.T) {
		cfg := compileConfig19331(t, `
policy-options {
    policy-statement lb-pp {
        then {
            load-balance per-packet;
        }
    }
}
routing-options {
    forwarding-table {
        export lb-pp;
    }
}`)
		fc := &FullConfig{
			PolicyOptions:         &cfg.PolicyOptions,
			ForwardingTableExport: cfg.RoutingOptions.ForwardingTableExport,
		}
		if got := resolveECMP(fc); got != 64 {
			t.Fatalf("resolveECMP = %d, want 64", got)
		}
		if fc.ConsistentHash {
			t.Fatalf("fc.ConsistentHash = true, want false for per-packet")
		}
	})
}

func TestNamedTermsWithTrailingDefaultModifiersAndNextPolicy19331(t *testing.T) {
	cfg := compileConfig19331(t, `
policy-options {
    policy-statement P {
        term t1 {
            from { protocol bgp; }
            then next policy;
        }
        then {
            local-preference 50;
            accept;
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group g {
            peer-as 65002;
            export P;
            neighbor 192.0.2.1;
        }
    }
}`)
	fc := &FullConfig{
		PolicyOptions: &cfg.PolicyOptions,
		BGP:           cfg.Protocols.BGP,
	}
	got := New().buildManagedSection(fc)
	rm := routeMapBlock15157(got, "P")
	for _, want := range []string{
		"route-map P permit 10\n match source-protocol bgp\n on-match goto 30\nexit\n",
		"route-map P permit 20\n set local-preference 50\nexit\n",
		"route-map P permit 30\nexit\n",
	} {
		if !strings.Contains(rm, want) {
			t.Errorf("P route-map missing %q:\n%s", want, rm)
		}
	}
}

func TestComposedChainTermlessNonTerminatingFallthrough19331(t *testing.T) {
	cfg := compileConfig19331(t, `
policy-options {
    policy-statement NHS {
        then {
            next-hop self;
        }
    }
    policy-statement SET-LP {
        then {
            local-preference 150;
            accept;
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group ibgp {
            peer-as 65001;
            export [ NHS SET-LP ];
            neighbor 192.0.2.2;
        }
    }
}`)
	fc := &FullConfig{
		PolicyOptions: &cfg.PolicyOptions,
		BGP:           cfg.Protocols.BGP,
	}
	got := New().buildManagedSection(fc)
	chainName := "NHS-SET-LP" + config.ReservedChainSuffix
	rm := routeMapBlock15157(got, chainName)
	if rm == "" {
		t.Fatalf("composed route-map %s missing:\n%s", chainName, got)
	}
	for _, want := range []string{
		"route-map " + chainName + " permit 10\n set ip next-hop peer-address\n set ipv6 next-hop peer-address\n on-match next\nexit\n",
		"route-map " + chainName + " permit 20\n set local-preference 150\nexit\n",
	} {
		if !strings.Contains(rm, want) {
			t.Errorf("composed route-map missing %q:\n%s", want, rm)
		}
	}
	if strings.Contains(rm, "route-map "+chainName+" permit 30") {
		t.Errorf("terminating SET-LP must terminate composed chain without extra sequence:\n%s", rm)
	}
}

func TestNamedTermsWithNonTerminatingDefaultAndNextPolicy19331(t *testing.T) {
	cfg := compileConfig19331(t, `
policy-options {
    policy-statement P {
        term t1 {
            from { protocol static; }
            then next policy;
        }
        then {
            next-hop self;
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group ibgp {
            peer-as 65001;
            export P;
            neighbor 192.0.2.2;
        }
    }
}`)
	fc := &FullConfig{
		PolicyOptions: &cfg.PolicyOptions,
		BGP:           cfg.Protocols.BGP,
	}
	got := New().buildManagedSection(fc)
	rm := routeMapBlock15157(got, "P")
	for _, want := range []string{
		"route-map P permit 10\n match source-protocol static\n on-match goto 30\nexit\n",
		"route-map P permit 20\n set ip next-hop peer-address\n set ipv6 next-hop peer-address\n on-match next\nexit\n",
		"route-map P permit 30\n match source-protocol bgp\nexit\n",
		"route-map P deny 40\nexit\n",
	} {
		if !strings.Contains(rm, want) {
			t.Errorf("P route-map missing %q:\n%s", want, rm)
		}
	}
}

func TestTermlessNextHopSelfCarvedExport19331(t *testing.T) {
	cfg := compileConfig19331(t, `
policy-options {
    policy-statement NHS {
        then {
            next-hop self;
        }
    }
    policy-statement ORIG {
        term t1 {
            from { protocol static; }
            then accept;
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group ibgp {
            peer-as 65001;
            neighbor 192.0.2.2 { export NHS; }
            neighbor 192.0.2.3 { export ORIG; }
        }
    }
}`)
	fc := &FullConfig{
		PolicyOptions: &cfg.PolicyOptions,
		BGP:           cfg.Protocols.BGP,
	}
	got := New().buildManagedSection(fc)
	rm := routeMapBlock15157(got, "NHS")
	for _, want := range []string{
		"route-map NHS permit 10\n set ip next-hop peer-address\n set ipv6 next-hop peer-address\n on-match next\nexit\n",
		"route-map NHS permit 20\n match source-protocol bgp\nexit\n",
		"route-map NHS deny 30\nexit\n",
	} {
		if !strings.Contains(rm, want) {
			t.Errorf("carved NHS route-map missing %q:\n%s", want, rm)
		}
	}
	ps := cfg.PolicyOptions.PolicyStatements["NHS"]
	// Base count = 1 (non-terminating DefaultThen) + carved reserve = 1 -> 2 pre-fallback (max seq 30).
	base := config.RouteMapSequenceCount(&cfg.PolicyOptions, ps)
	reserve := config.CarvedSingleExtraSequences16869(true, ps)
	if base != 1 || reserve != 1 {
		t.Fatalf("NHS sequence count base=%d reserve=%d, want 1 and 1", base, reserve)
	}
}

func TestTermlessZeroLocalPrefAndMetric19331(t *testing.T) {
	cfg := compileConfig19331(t, `
policy-options {
    policy-statement ZERO {
        then {
            local-preference 0;
            metric 0;
            accept;
        }
    }
}`)
	fc := &FullConfig{PolicyOptions: &cfg.PolicyOptions}
	got := New().buildManagedSection(fc)
	rm := routeMapBlock15157(got, "ZERO")
	for _, want := range []string{
		"route-map ZERO permit 10\n",
		" set local-preference 0\n",
		" set metric 0\n",
	} {
		if !strings.Contains(rm, want) {
			t.Errorf("ZERO route-map missing %q:\n%s", want, rm)
		}
	}
}

func TestRIPNativeExportFailsClosedOnStatementLevelNextHop19331(t *testing.T) {
	cfg := compileConfig19331(t, `
policy-options {
    policy-statement P {
        then {
            next-hop 192.0.2.1;
            accept;
        }
    }
}`)
	_, _, ok := ripGroupAcceptedPrefixes16625([]string{"P"}, &cfg.PolicyOptions)
	if ok {
		t.Fatal("ripGroupAcceptedPrefixes16625 must fail closed (ok=false) when statement-level DefaultThen rewrites next-hop")
	}
}

func TestRIPNativeExportFailsClosedOnStatementLevelUnknownThen19331(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PolicyStatements: map[string]*config.PolicyStatement{
			"P": {
				Name:          "P",
				DefaultAction: "accept",
				DefaultThen:   &config.PolicyTerm{UnknownThen: []string{"preference"}},
			},
		},
	}
	_, _, ok := ripGroupAcceptedPrefixes16625([]string{"P"}, po)
	if ok {
		t.Fatal("ripGroupAcceptedPrefixes16625 must fail closed (ok=false) when statement-level DefaultThen has UnknownThen")
	}
}

func TestStatementLevelRejectEmitsNoSetClausesAcrossAllRenderers19331(t *testing.T) {
	cfg := compileConfig19331(t, `
policy-options {
    community C1 members 65001:100;
    policy-statement REJ-MOD {
        then {
            next-hop self;
            local-preference 200;
            metric 50;
            community add C1;
            as-path-prepend "65001";
            origin igp;
            reject;
        }
    }
    policy-statement PASS {
        then {
            local-preference 150;
            accept;
        }
    }
}
protocols {
    bgp {
        local-as 65001;
        group G {
            type external;
            export [ REJ-MOD PASS ];
            neighbor 192.0.2.2 { peer-as 65002; }
        }
    }
}`)
	fc := &FullConfig{
		PolicyOptions: &cfg.PolicyOptions,
		BGP:           cfg.Protocols.BGP,
	}
	m := New()
	got := m.buildManagedSection(fc)

	// 1. Standalone route-map for REJ-MOD: deny sequence must have ZERO set clauses.
	rm := routeMapBlock15157(got, "REJ-MOD")
	if !strings.Contains(rm, "route-map REJ-MOD deny 10\nexit\n") {
		t.Fatalf("standalone REJ-MOD must emit bare deny without set clauses:\n%s", rm)
	}
	if strings.Contains(rm, " set ") {
		t.Fatalf("standalone REJ-MOD must NOT emit any set clause on deny sequence:\n%s", rm)
	}

	// 2. Composed multi-policy chain [ REJ-MOD PASS ]: REJ-MOD deny seq must have ZERO set clauses.
	chainName := "REJ-MOD-PASS" + config.ReservedChainSuffix
	chainRM := routeMapBlock15157(got, chainName)
	if !strings.Contains(chainRM, "route-map "+chainName+" deny 10\nexit\n") {
		t.Fatalf("chain %s must emit bare deny without set clauses:\n%s", chainName, chainRM)
	}
	if strings.Contains(chainRM, " set ") {
		t.Fatalf("chain %s terminated by REJ-MOD must NOT emit set clauses on deny:\n%s", chainName, chainRM)
	}

	// 3. QNH metric policy variant: REJ-MOD deny seq must have ZERO set clauses;
	//    PASS (accept + local-preference 150) and non-terminating DefaultThen MUST emit sets.
	scope := &qnhMetricScope11447{
		routes: []qnhMetricRoute11447{{destination: "10.0.0.0/24", destinationList: "QNH-DST", metric: 5}},
	}
	qnhRej := m.renderQNHMetricPolicyVariantCluster15158(
		&cfg.PolicyOptions, "QNH-REJ", cfg.PolicyOptions.PolicyStatements["REJ-MOD"],
		scope, redistVariantBGP16864, false,
	)
	if strings.Contains(qnhRej, "set local-preference") || strings.Contains(qnhRej, "set ip next-hop") {
		t.Fatalf("QNH metric variant REJ-MOD must NOT emit set clauses on deny sequence:\n%s", qnhRej)
	}
	if !strings.Contains(qnhRej, "route-map QNH-REJ deny 20\nexit\n") {
		t.Fatalf("QNH metric variant REJ-MOD missing bare deny 20:\n%s", qnhRej)
	}

	qnhAccept := m.renderQNHMetricPolicyVariantCluster15158(
		&cfg.PolicyOptions, "QNH-ACC", cfg.PolicyOptions.PolicyStatements["PASS"],
		scope, redistVariantBGP16864, false,
	)
	if !strings.Contains(qnhAccept, "route-map QNH-ACC permit 20\n set local-preference 150\nexit\n") {
		t.Fatalf("QNH metric variant PASS missing set local-preference 150:\n%s", qnhAccept)
	}

	nonTermPS := &config.PolicyStatement{
		Name:        "QNH-NT",
		DefaultThen: &config.PolicyTerm{NextHop: "self"},
	}
	qnhNT := m.renderQNHMetricPolicyVariantCluster15158(
		&cfg.PolicyOptions, "QNH-NT", nonTermPS,
		scope, redistVariantBGP16864, false,
	)
	if !strings.Contains(qnhNT, "route-map QNH-NT permit 20\n set ip next-hop peer-address\n set ipv6 next-hop peer-address\n on-match next\nexit\nroute-map QNH-NT deny 30\nexit\n") {
		t.Fatalf("QNH metric variant non-terminating DefaultThen unexpected:\n%s", qnhNT)
	}
}

func TestResolveECMPExcludesRejectAndNilPolicy19331(t *testing.T) {
	t.Run("statement-level reject with load-balance does not enable ECMP", func(t *testing.T) {
		cfg := compileConfig19331(t, `
policy-options {
    policy-statement REJ-LB {
        then {
            load-balance consistent-hash;
            reject;
        }
    }
}
routing-options {
    forwarding-table {
        export REJ-LB;
    }
}`)
		fc := &FullConfig{
			ForwardingTableExport: cfg.RoutingOptions.ForwardingTableExport,
			PolicyOptions:         &cfg.PolicyOptions,
		}
		if got := resolveECMP(fc); got != 0 || fc.ConsistentHash {
			t.Fatalf("resolveECMP(statement reject) = (%d, consistent=%v), want (0, false)", got, fc.ConsistentHash)
		}
	})

	t.Run("term-level reject with load-balance does not enable ECMP", func(t *testing.T) {
		fc := &FullConfig{
			ForwardingTableExport: "TERM-REJ",
			PolicyOptions: &config.PolicyOptionsConfig{
				PolicyStatements: map[string]*config.PolicyStatement{
					"TERM-REJ": {
						Name: "TERM-REJ",
						Terms: []*config.PolicyTerm{
							{Name: "t1", LoadBalance: "consistent-hash", Action: "reject"},
						},
					},
				},
			},
		}
		if got := resolveECMP(fc); got != 0 || fc.ConsistentHash {
			t.Fatalf("resolveECMP(term reject) = (%d, consistent=%v), want (0, false)", got, fc.ConsistentHash)
		}
	})

	t.Run("nil policy statement entry does not panic", func(t *testing.T) {
		fc := &FullConfig{
			ForwardingTableExport: "NIL-PS",
			PolicyOptions: &config.PolicyOptionsConfig{
				PolicyStatements: map[string]*config.PolicyStatement{
					"NIL-PS": nil,
				},
			},
		}
		if got := resolveECMP(fc); got != 0 || fc.ConsistentHash {
			t.Fatalf("resolveECMP(nil ps) = (%d, consistent=%v), want (0, false)", got, fc.ConsistentHash)
		}
	})
}

func TestNarrowedSurvivorShapeTreatsDefaultThenAsFallThrough19331(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PolicyStatements: map[string]*config.PolicyStatement{
			"MOD-ONLY": {
				Name:        "MOD-ONLY",
				DefaultThen: &config.PolicyTerm{NextHop: "self"},
			},
			"EMPTY": {
				Name: "EMPTY",
			},
		},
	}
	if got := narrowedSurvivorShape10129([]string{"MOD-ONLY"}, po); got != "fall-through" {
		t.Fatalf("narrowedSurvivorShape10129(DefaultThen) = %q, want fall-through", got)
	}
	if got := narrowedSurvivorShape10129([]string{"EMPTY"}, po); got != "empty" {
		t.Fatalf("narrowedSurvivorShape10129(EMPTY) = %q, want empty", got)
	}
}
