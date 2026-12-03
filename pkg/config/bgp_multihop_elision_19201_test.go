package config

import (
	"strings"
	"testing"
)

// #19201: doubly-elided `protocols bgp multihop { ttl N; }` compiled
// MultihopTTL=64 (bare-multihop default) instead of N because `(bgp, multihop)`
// was not folded before validation/merge and mergeDuplicateUnnamedRoutingChildrenRecursion9023
// detached `{ ttl N; }` from the packed `multihop` key tail as a sibling under `bgp`.

func TestBGPMultihopDoublyElided19201(t *testing.T) {
	const baseBGP = `protocols { bgp { local-as 65001; group g { type external; peer-as 65002; neighbor 192.0.2.2; } } } `

	compileTTL := func(t *testing.T, src string, ri string) (strictTTL, lenientTTL int) {
		t.Helper()
		tr, perrs := NewParser(src).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse(%q): %v", src, perrs)
		}
		if err := SchemaValidate(tr); err != nil {
			t.Fatalf("SchemaValidate(%q): %v", src, err)
		}
		strictCfg, err := CompileConfig(tr)
		if err != nil {
			t.Fatalf("CompileConfig(%q): %v", src, err)
		}
		trL, _ := NewParser(src).Parse()
		lenientCfg, err := CompileConfigLenient(trL)
		if err != nil {
			t.Fatalf("CompileConfigLenient(%q): %v", src, err)
		}
		readTTL := func(cfg *Config) int {
			var bgp *BGPConfig
			if ri == "" {
				bgp = cfg.Protocols.BGP
			} else {
				for _, inst := range cfg.RoutingInstances {
					if inst.Name == ri {
						bgp = inst.BGP
						break
					}
				}
			}
			if bgp == nil || len(bgp.Neighbors) != 1 {
				t.Fatalf("expected 1 BGP neighbor (ri=%q), got bgp=%+v", ri, bgp)
			}
			return bgp.Neighbors[0].MultihopTTL
		}
		return readTTL(strictCfg), readTTL(lenientCfg)
	}

	// EMPTY row (non-vacuous baseline): no multihop -> TTL 0.
	if s, l := compileTTL(t, baseBGP, ""); s != 0 || l != 0 {
		t.Fatalf("EMPTY row MultihopTTL = (strict=%d, lenient=%d), want (0, 0)", s, l)
	}

	rows := []struct {
		name string
		src  string
		ri   string
		want int
	}{
		{
			name: "braced bgp multihop ttl 3",
			src:  `protocols { bgp { local-as 65001; multihop { ttl 3; } group g { type external; peer-as 65002; neighbor 192.0.2.2; } } }`,
			want: 3,
		},
		{
			name: "doubly-elided protocols bgp multihop { ttl 3; } after base",
			src:  baseBGP + `protocols bgp multihop { ttl 3; }`,
			want: 3,
		},
		{
			name: "doubly-elided protocols bgp multihop { ttl 3; } before base",
			src:  `protocols bgp multihop { ttl 3; } ` + baseBGP,
			want: 3,
		},
		{
			name: "singly-elided bgp multihop { ttl 3; } inside protocols",
			src:  `protocols { bgp { local-as 65001; group g { type external; peer-as 65002; neighbor 192.0.2.2; } } bgp multihop { ttl 3; } }`,
			want: 3,
		},
		{
			name: "triply-elided leaf protocols bgp multihop ttl 3;",
			src:  baseBGP + `protocols bgp multihop ttl 3;`,
			want: 3,
		},
		{
			name: "doubly-elided bare protocols bgp multihop; default 64",
			src:  baseBGP + `protocols bgp multihop;`,
			want: 64,
		},
		{
			name: "routing-instance doubly-elided protocols bgp multihop { ttl 7; }",
			src: `routing-instances { VR1 { instance-type virtual-router; ` +
				`protocols { bgp { local-as 65001; group g { type external; peer-as 65002; neighbor 192.0.2.2; } } } ` +
				`protocols bgp multihop { ttl 7; } } }`,
			ri:   "VR1",
			want: 7,
		},
		{
			name: "apply-groups with doubly-elided protocols bgp multihop { ttl 5; }",
			src: `groups { G { ` + baseBGP + `} } apply-groups G; ` +
				`protocols bgp multihop { ttl 5; }`,
			want: 5,
		},
		{
			name: "group-level braced multihop { ttl 9; } overrides bgp doubly-elided",
			src:  `protocols { bgp { local-as 65001; group g { type external; peer-as 65002; multihop { ttl 9; } neighbor 192.0.2.2; } } } protocols bgp multihop { ttl 3; }`,
			want: 9,
		},
		{
			name: "group-level elided multihop { ttl 3; } with apply-groups",
			src:  `groups { G { ` + baseBGP + `} } apply-groups G; protocols { bgp { group g multihop { ttl 3; } } }`,
			want: 3,
		},
		{
			name: "neighbor-level elided multihop { ttl 4; }",
			src:  `protocols { bgp { local-as 65001; group g { type external; peer-as 65002; neighbor 192.0.2.2 multihop { ttl 4; } } } }`,
			want: 4,
		},
	}

	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			gotStrict, gotLenient := compileTTL(t, tc.src, tc.ri)
			if gotStrict != tc.want {
				t.Fatalf("strict MultihopTTL = %d, want %d (#19201)", gotStrict, tc.want)
			}
			if gotLenient != tc.want {
				t.Fatalf("lenient MultihopTTL = %d, want %d (#19201)", gotLenient, tc.want)
			}
		})
	}

	// Duplicate-block merge preservation without compact normalizer: even when
	// skipCompactNormalize=true, mergeDuplicateBlocks9023 must attach `{ ttl 3; }`
	// under `multihop` instead of detaching it as a sibling under `bgp`.
	for _, tc := range []struct {
		name string
		src  string
	}{
		{"merge_second_elided", `protocols { bgp { local-as 65001; group g { type external; peer-as 65002; neighbor 192.0.2.2; } } bgp multihop { ttl 3; } }`},
		{"merge_first_elided", `protocols { bgp multihop { ttl 3; } bgp { local-as 65001; group g { type external; peer-as 65002; neighbor 192.0.2.2; } } }`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, perrs := NewParser(tc.src).Parse()
			if len(perrs) > 0 {
				t.Fatalf("parse: %v", perrs)
			}
			opts := strictCompileOpts()
			opts.skipCompactNormalize = true
			cfg, err := compileTree(tr, opts, nil)
			if err != nil {
				t.Fatalf("compileTree(skipCompactNormalize): %v", err)
			}
			if cfg.Protocols.BGP == nil || len(cfg.Protocols.BGP.Neighbors) != 1 {
				t.Fatalf("unexpected BGP config: %+v", cfg.Protocols.BGP)
			}
			if got := cfg.Protocols.BGP.Neighbors[0].MultihopTTL; got != 3 {
				t.Fatalf("MultihopTTL without compact normalizer = %d, want 3", got)
			}
		})
	}

	// Negative controls: SchemaValidate must reject invalid TTLs and refused
	// `no-nexthop-change` in doubly-elided `protocols bgp multihop { ... }`.
	for _, tc := range []struct {
		name string
		src  string
		sub  string
	}{
		{"invalid_ttl_999", baseBGP + `protocols bgp multihop { ttl 999; }`, "255"},
		{"invalid_ttl_0", baseBGP + `protocols bgp multihop { ttl 0; }`, "1"},
		{"invalid_leaf_ttl_300", baseBGP + `protocols bgp multihop ttl 300;`, "255"},
		{"unknown_child_bogus", baseBGP + `protocols bgp multihop { bogus 1; }`, "unknown statement"},
		{"refused_no_nexthop_change", baseBGP + `protocols bgp multihop { no-nexthop-change; }`, "no-nexthop-change"},
	} {
		t.Run("refused/"+tc.name, func(t *testing.T) {
			tr, perrs := NewParser(tc.src).Parse()
			if len(perrs) > 0 {
				t.Fatalf("parse: %v", perrs)
			}
			err := SchemaValidate(tr)
			if err == nil {
				t.Fatalf("SchemaValidate accepted invalid doubly-elided multihop %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.sub) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.sub)
			}
		})
	}
}
