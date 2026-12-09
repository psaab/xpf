package config

import (
	"strings"
	"testing"
)

func compileHier19331(t *testing.T, text string) (*Config, error) {
	t.Helper()
	return CompileConfig(parseHierText(t, text))
}

func compileSet19331(t *testing.T, cmds ...string) (*Config, error) {
	t.Helper()
	tree := &ConfigTree{}
	for _, cmd := range cmds {
		path, err := ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			return nil, err
		}
	}
	return CompileConfig(tree)
}

func TestPolicyStatementTermlessThenPackedAccept19331(t *testing.T) {
	cfg, err := compileHier19331(t, `policy-options {
    policy-statement P then local-preference 200 accept;
}`)
	if err != nil {
		t.Fatalf("CompileConfig packed statement-level then: %v", err)
	}
	ps := cfg.PolicyOptions.PolicyStatements["P"]
	if ps == nil {
		t.Fatal("policy-statement P missing")
	}
	if ps.DefaultAction != "accept" {
		t.Fatalf("packed statement-level then lost trailing accept: DefaultAction=%q, want accept", ps.DefaultAction)
	}
	if ps.DefaultThen == nil || !ps.DefaultThen.HasLocalPreference || ps.DefaultThen.LocalPreference != 200 {
		t.Fatalf("packed statement-level then lost local-preference: DefaultThen=%+v", ps.DefaultThen)
	}
	if ps.HasNonTerminatingDefaultThen() {
		t.Fatalf("terminating statement-level then reported HasNonTerminatingDefaultThen()=true")
	}
}

func TestPolicyStatementTermlessThenSpellingsParity19331(t *testing.T) {
	checkNextHopSelf := func(t *testing.T, cfg *Config) {
		t.Helper()
		ps := cfg.PolicyOptions.PolicyStatements["NHS"]
		if ps == nil {
			t.Fatal("NHS missing")
		}
		if ps.DefaultAction != "" {
			t.Fatalf("DefaultAction=%q, want empty (non-terminating)", ps.DefaultAction)
		}
		if ps.DefaultThen == nil || ps.DefaultThen.NextHop != "self" {
			t.Fatalf("DefaultThen=%+v, want NextHop=self", ps.DefaultThen)
		}
		if !ps.HasNonTerminatingDefaultThen() {
			t.Fatal("HasNonTerminatingDefaultThen()=false, want true")
		}
		if got := RouteMapSequenceCount(&cfg.PolicyOptions, ps); got != 1 {
			t.Fatalf("RouteMapSequenceCount=%d, want 1", got)
		}
	}

	t.Run("next-hop self/hier-braced", func(t *testing.T) {
		cfg, err := compileHier19331(t, `policy-options { policy-statement NHS { then { next-hop self; } } }`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		checkNextHopSelf(t, cfg)
	})
	t.Run("next-hop self/hier-compact", func(t *testing.T) {
		cfg, err := compileHier19331(t, `policy-options { policy-statement NHS { then next-hop self; } }`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		checkNextHopSelf(t, cfg)
	})
	t.Run("next-hop self/hier-packed", func(t *testing.T) {
		cfg, err := compileHier19331(t, `policy-options { policy-statement NHS then next-hop self; }`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		checkNextHopSelf(t, cfg)
	})
	t.Run("next-hop self/flat-set", func(t *testing.T) {
		cfg, err := compileSet19331(t, "set policy-options policy-statement NHS then next-hop self")
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		checkNextHopSelf(t, cfg)
	})

	t.Run("all modifiers + zero values + forward community", func(t *testing.T) {
		hierCfg, err := compileHier19331(t, `policy-options {
    policy-statement P {
        then {
            next-hop 192.0.2.1;
            local-preference 0;
            metric 0;
            metric-type 2;
            community delete OLD;
            community add FWD;
            as-path-prepend "65001 65001";
            origin incomplete;
            load-balance per-packet;
            accept;
        }
    }
    community FWD members 65001:100;
    community OLD members 65001:200;
}`)
		if err != nil {
			t.Fatalf("CompileConfig hier: %v", err)
		}
		setCfg, err := compileSet19331(t,
			"set policy-options policy-statement P then next-hop 192.0.2.1",
			"set policy-options policy-statement P then local-preference 0",
			"set policy-options policy-statement P then metric 0",
			"set policy-options policy-statement P then metric-type 2",
			"set policy-options policy-statement P then community delete OLD",
			"set policy-options policy-statement P then community add FWD",
			`set policy-options policy-statement P then as-path-prepend "65001 65001"`,
			"set policy-options policy-statement P then origin incomplete",
			"set policy-options policy-statement P then load-balance per-packet",
			"set policy-options policy-statement P then accept",
			"set policy-options community FWD members 65001:100",
			"set policy-options community OLD members 65001:200",
		)
		if err != nil {
			t.Fatalf("CompileConfig set: %v", err)
		}
		for label, cfg := range map[string]*Config{"hier": hierCfg, "set": setCfg} {
			ps := cfg.PolicyOptions.PolicyStatements["P"]
			if ps == nil || ps.DefaultThen == nil {
				t.Fatalf("%s: P or DefaultThen nil", label)
			}
			dt := ps.DefaultThen
			if ps.DefaultAction != "accept" || dt.Action != "accept" {
				t.Errorf("%s: DefaultAction=%q dt.Action=%q, want accept", label, ps.DefaultAction, dt.Action)
			}
			if dt.NextHop != "192.0.2.1" || !dt.HasLocalPreference || dt.LocalPreference != 0 ||
				!dt.HasMetric || dt.Metric != 0 || dt.MetricType != 2 ||
				dt.CommunityAdd != "65001:100" || len(dt.CommunityDelete) != 1 || dt.CommunityDelete[0] != "OLD" ||
				strings.Join(dt.ASPathPrepend, " ") != "65001 65001" ||
				dt.Origin != "incomplete" || dt.LoadBalance != "per-packet" {
				t.Errorf("%s: unexpected DefaultThen=%+v", label, dt)
			}
			if got := RouteMapSequenceCount(&cfg.PolicyOptions, ps); got != 0 {
				t.Errorf("%s: RouteMapSequenceCount=%d, want 0 (terminating default uses fallback slot)", label, got)
			}
		}
	})

	t.Run("bare accept leaves DefaultThen nil", func(t *testing.T) {
		cfg, err := compileHier19331(t, `policy-options { policy-statement BARE { then accept; } }`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		ps := cfg.PolicyOptions.PolicyStatements["BARE"]
		if ps == nil || ps.DefaultAction != "accept" || ps.DefaultThen != nil {
			t.Fatalf("bare accept unexpectedly populated DefaultThen: %+v", ps)
		}
	})

	t.Run("named terms + trailing modifiers preserve order and seq count", func(t *testing.T) {
		cfg, err := compileHier19331(t, `policy-options {
    policy-statement P {
        term t1 {
            from { protocol static; }
            then next policy;
        }
        term t2 {
            from { protocol direct; }
            then accept;
        }
        then {
            local-preference 50;
        }
    }
}`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		ps := cfg.PolicyOptions.PolicyStatements["P"]
		if len(ps.Terms) != 2 || ps.Terms[0].Name != "t1" || ps.Terms[1].Name != "t2" {
			t.Fatalf("terms order broken: %+v", ps.Terms)
		}
		if !ps.HasNonTerminatingDefaultThen() || ps.DefaultThen.LocalPreference != 50 {
			t.Fatalf("DefaultThen=%+v", ps.DefaultThen)
		}
		// 2 terms + 1 non-terminating DefaultThen = 3 pre-fallback sequences.
		if got := RouteMapSequenceCount(&cfg.PolicyOptions, ps); got != 3 {
			t.Fatalf("RouteMapSequenceCount=%d, want 3", got)
		}
	})

	t.Run("statement-level next policy and next term", func(t *testing.T) {
		cfg, err := compileHier19331(t, `policy-options {
    policy-statement NP { then { next-hop self; next policy; } }
    policy-statement NT { then { local-preference 150; next term; } }
}`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		np := cfg.PolicyOptions.PolicyStatements["NP"]
		if np == nil || np.DefaultThen == nil || !np.DefaultThen.NextPolicy || np.DefaultThen.NextHop != "self" || np.DefaultAction != "" {
			t.Fatalf("NP DefaultThen=%+v DefaultAction=%q", np.DefaultThen, np.DefaultAction)
		}
		nt := cfg.PolicyOptions.PolicyStatements["NT"]
		if nt == nil || nt.DefaultThen == nil || !nt.DefaultThen.NextTerm || nt.DefaultThen.LocalPreference != 150 || nt.DefaultAction != "" {
			t.Fatalf("NT DefaultThen=%+v DefaultAction=%q", nt.DefaultThen, nt.DefaultAction)
		}
	})

	t.Run("community literally named from", func(t *testing.T) {
		cfg, err := compileSet19331(t,
			"set policy-options community from members 65001:42",
			"set policy-options policy-statement P then community add from accept",
		)
		if err != nil {
			t.Fatalf("community named 'from' at statement level should compile: %v", err)
		}
		ps := cfg.PolicyOptions.PolicyStatements["P"]
		if ps == nil || ps.DefaultAction != "accept" || ps.DefaultThen == nil || ps.DefaultThen.CommunityAdd != "65001:42" {
			t.Fatalf("unexpected P=%+v DefaultThen=%+v", ps, ps.DefaultThen)
		}
	})
}

func TestPolicyStatementThenStrictRejectsInvalidOperands19331(t *testing.T) {
	cases := []struct {
		name string
		hier string
		set  []string
		want string
	}{
		{
			name: "invalid next-hop discard",
			hier: `policy-options { policy-statement P { then { next-hop discard; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then next-hop discard", "set policy-options policy-statement P then accept"},
			want: "next-hop",
		},
		{
			name: "invalid local-preference non-numeric",
			hier: `policy-options { policy-statement P { then { local-preference abc; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then local-preference abc", "set policy-options policy-statement P then accept"},
			want: "local-preference",
		},
		{
			name: "invalid local-preference overflow",
			hier: `policy-options { policy-statement P { then { local-preference 4294967296; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then local-preference 4294967296", "set policy-options policy-statement P then accept"},
			want: "local-preference",
		},
		{
			name: "invalid metric overflow",
			hier: `policy-options { policy-statement P { then { metric 4294967296; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then metric 4294967296", "set policy-options policy-statement P then accept"},
			want: "metric",
		},
		{
			name: "invalid metric non-numeric",
			hier: `policy-options { policy-statement P { then { metric abc; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then metric abc", "set policy-options policy-statement P then accept"},
			want: "metric",
		},
		{
			name: "invalid metric-type 3",
			hier: `policy-options { policy-statement P { then { metric-type 3; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then metric-type 3", "set policy-options policy-statement P then accept"},
			want: "metric-type",
		},
		{
			name: "invalid metric-type 0",
			hier: `policy-options { policy-statement P { then { metric-type 0; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then metric-type 0", "set policy-options policy-statement P then accept"},
			want: "metric-type",
		},
		{
			name: "invalid origin",
			hier: `policy-options { policy-statement P { then { origin bogus; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then origin bogus", "set policy-options policy-statement P then accept"},
			want: "origin",
		},
		{
			name: "invalid as-path-prepend zero ASN",
			hier: `policy-options { policy-statement P { then { as-path-prepend 0; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then as-path-prepend 0", "set policy-options policy-statement P then accept"},
			want: "as-path-prepend",
		},
		{
			name: "undefined community add",
			hier: `policy-options { policy-statement P { then { community add UNDEF; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then community add UNDEF", "set policy-options policy-statement P then accept"},
			want: "UNDEF",
		},
		{
			name: "undefined community delete",
			hier: `policy-options { policy-statement P { then { community delete UNDEF; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then community delete UNDEF", "set policy-options policy-statement P then accept"},
			want: "UNDEF",
		},
		{
			name: "known unmodelled Junos then action preference (#16569)",
			hier: `policy-options { policy-statement P { then { preference 10; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then preference 10", "set policy-options policy-statement P then accept"},
			want: "preference",
		},
		{
			name: "known unmodelled Junos then action tag (#16569)",
			hier: `policy-options { policy-statement P { then { tag 100; } } }`,
			set:  []string{"set policy-options policy-statement P then tag 100"},
			want: "tag",
		},
		{
			name: "conflicting next policy and accept",
			hier: `policy-options { policy-statement P { then { next policy; accept; } } }`,
			set:  []string{"set policy-options policy-statement P then next policy", "set policy-options policy-statement P then accept"},
			want: "next policy",
		},
		{
			name: "conflicting next term and reject",
			hier: `policy-options { policy-statement P { then { next term; reject; } } }`,
			set:  []string{"set policy-options policy-statement P then next term", "set policy-options policy-statement P then reject"},
			want: "next term",
		},
		{
			name: "malformed next bogus",
			hier: `policy-options { policy-statement P { then { next bogus; } } }`,
			set:  []string{"set policy-options policy-statement P then next bogus"},
			want: "next",
		},
		{
			name: "conflicting accept and reject with modifiers (#14433)",
			hier: `policy-options { policy-statement P { then { local-preference 200; accept; reject; } } }`,
			set:  []string{"set policy-options policy-statement P then local-preference 200", "set policy-options policy-statement P then accept", "set policy-options policy-statement P then reject"},
			want: "conflicting",
		},
		{
			name: "policy-level from after modifier-carrying then (#12674)",
			hier: `policy-options { policy-statement P then local-preference 200 accept from protocol static; }`,
			set:  []string{"set policy-options policy-statement P then local-preference 200 accept from protocol static"},
			want: "from",
		},
		{
			name: "packed invalid local-preference",
			hier: `policy-options { policy-statement P then local-preference abc accept; }`,
			want: "local-preference",
		},
		{
			name: "packed undefined community add",
			hier: `policy-options { policy-statement P then community add UNDEF accept; }`,
			want: "UNDEF",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+"/hier", func(t *testing.T) {
			if _, err := compileHier19331(t, tc.hier); err == nil {
				t.Fatalf("strict CompileConfig accepted invalid statement-level then (%s); want error naming %q", tc.name, tc.want)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("strict error = %v, want substring %q", err, tc.want)
			}
		})
		if len(tc.set) > 0 {
			t.Run(tc.name+"/set", func(t *testing.T) {
				if _, err := compileSet19331(t, tc.set...); err == nil {
					t.Fatalf("strict CompileConfig (set) accepted invalid statement-level then (%s); want error naming %q", tc.name, tc.want)
				} else if !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("strict error (set) = %v, want substring %q", err, tc.want)
				}
			})
		}
	}
}

func TestPolicyStatementThenTolerantFailsClosed19331(t *testing.T) {
	cases := []struct {
		name string
		text string
	}{
		{"unmodelled preference", `policy-options { policy-statement P { then { preference 10; accept; } } }`},
		{"unmodelled packed preference", `policy-options { policy-statement P then preference 10; }`},
		{"conflicting next policy + accept", `policy-options { policy-statement P { then { next policy; accept; } } }`},
		{"malformed next bogus", `policy-options { policy-statement P { then { next bogus; } } }`},
		{"conflicting accept + reject with modifier", `policy-options { policy-statement P { then { local-preference 200; accept; reject; } } }`},
		{"policy-level from with modifier", `policy-options { policy-statement P { from protocol static; then { next-hop self; accept; } } }`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := CompileConfigLenient(parseHierText(t, tc.text))
			if err != nil {
				t.Fatalf("CompileConfigLenient: %v", err)
			}
			ps := cfg.PolicyOptions.PolicyStatements["P"]
			if ps == nil {
				t.Fatal("P missing")
			}
			if ps.DefaultAction != "reject" {
				t.Fatalf("tolerant DefaultAction=%q, want reject", ps.DefaultAction)
			}
			if ps.DefaultThen != nil && (ps.DefaultThen.Action != "reject" || ps.DefaultThen.NextPolicy || ps.DefaultThen.NextTerm) {
				t.Fatalf("tolerant DefaultThen did not fail closed: %+v", ps.DefaultThen)
			}
		})
	}
}

func TestPolicyStatementThenApplyGroupsPreserveModifiers19331(t *testing.T) {
	t.Run("group accept beside inline modifier+accept keeps modifier", func(t *testing.T) {
		cfg, err := compileHier19331(t, `groups {
    G { policy-options { policy-statement P { then accept; } } }
}
policy-options {
    policy-statement P {
        then {
            local-preference 200;
            accept;
        }
    }
}
apply-groups G;`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		ps := cfg.PolicyOptions.PolicyStatements["P"]
		if ps == nil || ps.DefaultAction != "accept" || ps.DefaultThen == nil || ps.DefaultThen.LocalPreference != 200 {
			t.Fatalf("group accept wiped inline modifier: ps=%+v DefaultThen=%+v", ps, ps.DefaultThen)
		}
	})

	t.Run("group modifier merges with inline modifier+accept", func(t *testing.T) {
		cfg, err := compileHier19331(t, `groups {
    G { policy-options { policy-statement P { then { metric 50; } } } }
}
policy-options {
    policy-statement P {
        then {
            local-preference 200;
            accept;
        }
    }
}
apply-groups G;`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		ps := cfg.PolicyOptions.PolicyStatements["P"]
		if ps == nil || ps.DefaultAction != "accept" || ps.DefaultThen == nil ||
			ps.DefaultThen.LocalPreference != 200 || !ps.DefaultThen.HasMetric || ps.DefaultThen.Metric != 50 {
			t.Fatalf("group modifier merge failed: ps=%+v DefaultThen=%+v", ps, ps.DefaultThen)
		}
	})

	t.Run("group accept beside inline modifier+reject still rejects conflict", func(t *testing.T) {
		if _, err := compileHier19331(t, `groups {
    G { policy-options { policy-statement P { then accept; } } }
}
policy-options {
    policy-statement P {
        then {
            local-preference 200;
            reject;
        }
    }
}
apply-groups G;`); err == nil || !strings.Contains(err.Error(), "conflicting") {
			t.Fatalf("expected #14433 conflict rejection, got err=%v", err)
		}
	})
}

func TestPolicyStatementThenNoOpenWorldWarning19331(t *testing.T) {
	cfg, err := compileHier19331(t, `policy-options {
    community NO-EXP members no-export;
    policy-statement P {
        then {
            next-hop self;
            local-preference 200;
            metric 50;
            metric-type 1;
            community add NO-EXP;
            as-path-prepend "65001 65001";
            origin igp;
            load-balance per-packet;
            accept;
        }
    }
}`)
	if err != nil {
		t.Fatalf("CompileConfig valid termless policy: %v", err)
	}
	for _, w := range cfg.Warnings {
		t.Errorf("unexpected warning on valid statement-level then modifiers: %s", w)
	}
}

func TestPolicyStatementThenApplyGroupsPackedAndBracedFold1_19331(t *testing.T) {
	t.Run("packed group accept+local-preference keeps modifier beside inline accept", func(t *testing.T) {
		cfg, err := compileHier19331(t, `groups {
    G { policy-options { policy-statement P { then accept local-preference 200; } } }
}
policy-options {
    policy-statement P { then accept; }
}
apply-groups G;`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		ps := cfg.PolicyOptions.PolicyStatements["P"]
		if ps == nil || ps.DefaultAction != "accept" || ps.DefaultThen == nil ||
			!ps.DefaultThen.HasLocalPreference || ps.DefaultThen.LocalPreference != 200 {
			t.Fatalf("packed group modifier lost: ps=%+v DefaultThen=%+v", ps, ps.DefaultThen)
		}
	})

	t.Run("packed group accept+local-preference beside inline reject rejects #14433", func(t *testing.T) {
		if _, err := compileHier19331(t, `groups {
    G { policy-options { policy-statement P { then accept local-preference 200; } } }
}
policy-options {
    policy-statement P { then reject; }
}
apply-groups G;`); err == nil || !strings.Contains(err.Error(), "conflicting") {
			t.Fatalf("expected #14433 conflict rejection, got err=%v", err)
		}
	})

	t.Run("packed group accept+reject beside inline accept rejects #14433", func(t *testing.T) {
		if _, err := compileHier19331(t, `groups {
    G { policy-options { policy-statement P { then accept reject; } } }
}
policy-options {
    policy-statement P { then accept; }
}
apply-groups G;`); err == nil || !strings.Contains(err.Error(), "conflicting") {
			t.Fatalf("expected #14433 conflict rejection for packed accept reject, got err=%v", err)
		}
	})

	t.Run("packed group accept+from beside inline accept rejects #11779 and fails closed", func(t *testing.T) {
		src := `groups {
    G { policy-options { policy-statement P { then accept from protocol bgp; } } }
}
policy-options {
    policy-statement P { then accept; }
}
apply-groups G;`
		if _, err := compileHier19331(t, src); err == nil {
			t.Fatal("expected strict rejection for group packed then accept from protocol bgp")
		}
		cfg, err := CompileConfigLenient(parseHierText(t, src))
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		if ps := cfg.PolicyOptions.PolicyStatements["P"]; ps == nil || ps.DefaultAction != "reject" {
			t.Fatalf("lenient must fail closed to reject, got %+v", ps)
		}
	})

	t.Run("packed group local-preference+from beside inline local-preference rejects #11779", func(t *testing.T) {
		src := `groups {
    G { policy-options { policy-statement P { then local-preference 200 from protocol bgp; } } }
}
policy-options {
    policy-statement P { then local-preference 100; }
}
apply-groups G;`
		if _, err := compileHier19331(t, src); err == nil {
			t.Fatal("expected strict rejection for group packed then local-preference 200 from protocol bgp")
		}
		cfg, err := CompileConfigLenient(parseHierText(t, src))
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		if ps := cfg.PolicyOptions.PolicyStatements["P"]; ps == nil || ps.DefaultAction != "reject" {
			t.Fatalf("lenient must fail closed to reject, got %+v", ps)
		}
	})

	t.Run("packed group local-preference+accept beside inline local-preference keeps inline LP and group accept", func(t *testing.T) {
		cfg, err := compileHier19331(t, `groups {
    G { policy-options { policy-statement P { then local-preference 200 accept; } } }
}
policy-options {
    policy-statement P { then local-preference 100; }
}
apply-groups G;`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		ps := cfg.PolicyOptions.PolicyStatements["P"]
		if ps == nil || ps.DefaultAction != "accept" || ps.DefaultThen == nil ||
			!ps.DefaultThen.HasLocalPreference || ps.DefaultThen.LocalPreference != 100 {
			t.Fatalf("want DefaultAction=accept and inline LocalPreference=100, got ps=%+v dt=%+v", ps, ps.DefaultThen)
		}
	})

	t.Run("packed inline local-preference+metric beats group metric (inline-wins)", func(t *testing.T) {
		cfg, err := compileHier19331(t, `groups {
    G { policy-options { policy-statement P { then metric 20; } } }
}
policy-options {
    policy-statement P { then local-preference 100 metric 50; }
}
apply-groups G;`)
		if err != nil {
			t.Fatalf("CompileConfig: %v", err)
		}
		ps := cfg.PolicyOptions.PolicyStatements["P"]
		if ps == nil || ps.DefaultThen == nil ||
			!ps.DefaultThen.HasLocalPreference || ps.DefaultThen.LocalPreference != 100 ||
			!ps.DefaultThen.HasMetric || ps.DefaultThen.Metric != 50 {
			t.Fatalf("inline metric 50 must win over group metric 20, got ps=%+v dt=%+v", ps, ps.DefaultThen)
		}
	})

	t.Run("braced group next policy beside inline next term rejects #11780/#15259", func(t *testing.T) {
		for _, groupNext := range []string{"next policy;", "next bogus;"} {
			src := `groups {
    G { policy-options { policy-statement P { then { local-preference 200; ` + groupNext + ` } } } }
}
policy-options {
    policy-statement P { then { next term; } }
}
apply-groups G;`
			if _, err := compileHier19331(t, src); err == nil {
				t.Fatalf("expected #11780 rejection for braced group %q beside inline next term", groupNext)
			}
		}
	})
}

func TestPolicyStatementThenCommunitySetMissingOperandsAndEditRefusal19331(t *testing.T) {
	t.Run("community set compiles and resolves", func(t *testing.T) {
		cfg, err := compileHier19331(t, `policy-options {
    community CSET members 65001:42;
    policy-statement P {
        then {
            community set CSET;
            accept;
        }
    }
}`)
		if err != nil {
			t.Fatalf("CompileConfig community set: %v", err)
		}
		dt := cfg.PolicyOptions.PolicyStatements["P"].DefaultThen
		if dt == nil || dt.CommunityOp != "set" || dt.Community != "65001:42" {
			t.Fatalf("DefaultThen community set = %+v, want op=set val=65001:42", dt)
		}
	})

	t.Run("missing or empty operands strict-rejected without SchemaValidate", func(t *testing.T) {
		cases := []struct {
			name string
			src  string
		}{
			{"bare community", `policy-options { policy-statement P { then { community; } } }`},
			{"community add missing value", `policy-options { policy-statement P { then { community add; } } }`},
			{"community delete missing value", `policy-options { policy-statement P { then { community delete; } } }`},
			{"community set missing value", `policy-options { policy-statement P { then { community set; } } }`},
			{"bare origin", `policy-options { policy-statement P { then { origin; } } }`},
			{"bare load-balance", `policy-options { policy-statement P { then { load-balance; } } }`},
			{"inline empty load-balance", `policy-options { policy-statement P { then load-balance ""; } }`},
			{"inline empty origin", `policy-options { policy-statement P { then origin ""; } }`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := CompileConfig(parseHierText(t, tc.src)); err == nil {
					t.Fatalf("%s: expected CompileConfig error, got nil", tc.name)
				}
			})
		}
	})

	t.Run("tolerant trailing from/to after bogus tail, as-path-prepend, and community fails closed", func(t *testing.T) {
		cases := []string{
			`policy-options { policy-statement P { then { local-preference 200 bogus from protocol bgp; accept; } } }`,
			`policy-options { policy-statement P { then { as-path-prepend 65001 from protocol bgp; accept; } } }`,
			`policy-options { community C1 members 65001:1; policy-statement P { then { community add C1 from protocol bgp; accept; } } }`,
			`policy-options { policy-statement P { then { community none to protocol bgp; accept; } } }`,
		}
		for _, src := range cases {
			if _, err := CompileConfig(parseHierText(t, src)); err == nil {
				t.Fatalf("expected strict reject for %s", src)
			}
			cfg, err := CompileConfigLenient(parseHierText(t, src))
			if err != nil {
				t.Fatalf("CompileConfigLenient(%s): %v", src, err)
			}
			if ps := cfg.PolicyOptions.PolicyStatements["P"]; ps == nil || ps.DefaultAction != "reject" {
				t.Fatalf("lenient must fail closed to reject for %s, got %+v", src, ps)
			}
		}
	})

	t.Run("delete/deactivate/activate refuse statement-level #12674 then-first from lines", func(t *testing.T) {
		tree := &ConfigTree{}
		path := []string{"policy-options", "policy-statement", "P", "then", "local-preference", "200", "accept", "from", "protocol", "bgp"}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath: %v", err)
		}
		if err := tree.DeletePathGrouped(path, nil); err == nil || !strings.Contains(err.Error(), "#12674") {
			t.Fatalf("DeletePathGrouped expected #12674 refusal, got %v", err)
		}
		if err := tree.DeactivatePathGrouped(path, nil); err == nil || !strings.Contains(err.Error(), "#12674") {
			t.Fatalf("DeactivatePathGrouped expected #12674 refusal, got %v", err)
		}
		if err := tree.ActivatePathGrouped(path, nil); err == nil || !strings.Contains(err.Error(), "#12674") {
			t.Fatalf("ActivatePathGrouped expected #12674 refusal, got %v", err)
		}
		// Control: community literally named "from" is NOT refused by edit verbs.
		commTree := &ConfigTree{}
		commPath := []string{"policy-options", "policy-statement", "P", "then", "community", "add", "from"}
		if err := commTree.SetPath(commPath); err != nil {
			t.Fatalf("SetPath community from: %v", err)
		}
		if err := commTree.DeactivatePathGrouped(commPath, nil); err != nil {
			t.Fatalf("DeactivatePathGrouped community add from must succeed, got %v", err)
		}
		if err := commTree.ActivatePathGrouped(commPath, nil); err != nil {
			t.Fatalf("ActivatePathGrouped community add from must succeed, got %v", err)
		}
		if err := commTree.DeletePathGrouped(commPath, nil); err != nil {
			t.Fatalf("DeletePathGrouped community add from must succeed, got %v", err)
		}
	})
}
