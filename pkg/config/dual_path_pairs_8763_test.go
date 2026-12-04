package config

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
)

// #8763: which ADMITTED (container, head) pairs are reachable BOTH below a
// `family` compound-key node and on a path crossing none.
//
// WHY THIS SET IS THE THING TO BIND. #8763's plan of record is "land the
// traversal with the compoundKey path admitting nothing". That is not
// expressible: `compactNormalizeInScope(kw, head)` is a pair predicate with no
// path context, so switching a pair off to hold the compound path shut also
// switches it off at every site that folds TODAY. The pairs where that trade
// exists are exactly the ones below, and enumerating them is the whole
// question — which is why it must not be a list somebody keeps by hand.
//
// It was kept by hand once and it was wrong in both directions. The list in
// circulation named five pairs; three of them (`dynamic-dns provider`,
// `dynamic-dns source-address`, `dynamic-dns ttl`) are genuinely dual-path but
// are NOT ADMITTED, so switching them off costs nothing and they were never
// part of the blocker; and four admitted dual-path pairs were missing from it
// (`then count`, `then log`, `version-ipfix template`, `version9 template`).
// A hand-kept population is wrong in the direction nobody checks: the members
// that are absent.
//
// THE DUAL-PATH PROPERTY IS A SCHEMA FACT, NOT AN INVENTORY FACT. The #2419
// inventory is a census of DIVERGENT SITES; a pair rule applies to the whole
// grammar, so "no other inventory line carries this head" answers a different
// question. This walks setSchema.
func TestDualPathAdmittedPairsArePinned8763(t *testing.T) {
	underFam, noFam, paths := walkPairsByFamilyReach8763(setSchema)

	var dualAdmitted, dualUnadmitted, famOnlyAdmitted []string
	for pair := range underFam {
		kw, head, ok := splitPair8763(pair)
		if !ok {
			continue
		}
		admitted := compactNormalizeInScope(kw, head)
		switch {
		case noFam[pair] && admitted:
			dualAdmitted = append(dualAdmitted, pair)
		case noFam[pair]:
			dualUnadmitted = append(dualUnadmitted, pair)
		case admitted:
			famOnlyAdmitted = append(famOnlyAdmitted, pair)
		}
	}
	sort.Strings(dualAdmitted)
	sort.Strings(dualUnadmitted)

	// MEASURED at the real compoundKey shape (`family inet { … }`, one node)
	// with the traversal fix applied, each against its BRACED reference and
	// with the fold count recorded so an inert cell cannot pass as a verdict:
	//
	//	pair                       folds  elided(off) vs braced  elided(ON) vs braced
	//	dynamic-dns provider         1     SAME                   SAME    reads-but-inert
	//	filter interface-specific    1     DIFF                   SAME    clean recovery
	//	from protocol                1     SAME                   SAME    reads-but-inert
	//	then count                   1     SAME                   SAME    reads-but-inert
	//	then forwarding-class        1     SAME                   SAME    reads-but-inert
	//	then log                     1     SAME                   SAME    reads-but-inert
	//	then loss-priority           1     SAME                   SAME    reads-but-inert
	//	version-ipfix template       1     DIFF                   SAME    clean recovery
	//	version9 template            1     DIFF                   SAME    clean recovery
	//
	// The six `reads-but-inert` rows are already read out of the packed tail at
	// their under-family sites — five by the firewall filter compiler
	// (packedBodyChildren) and `dynamic-dns provider` by
	// compileInterfaceDynamicDNS (whose no-family site
	// `system/services/dynamic-dns/provider` is the #18771 Slice B recovery) —
	// so the fold fires and changes nothing under `family`. The three `clean
	// recovery` rows (`filter interface-specific`, `version-ipfix template`,
	// `version9 template`) are genuine #8755-class silent drops under
	// `family inet` that the fold repairs exactly.
	//
	// #9899 adds nineteen: every other admitted pair in the firewall filter
	// subtree (`filter term`, `flexible-match-range range`, the twelve
	// remaining `from` match leaves, the five remaining `then` actions).
	// They were FAMILY-ONLY before -- the walk below names them as the
	// boundary this measurement did not cover -- and are DUAL now because
	// the same subtree exists at `firewall filter` with no `family`
	// ancestor. Derived from the admitted scope, not measured anew here:
	// the family-shape fold behaviour is unchanged, and the new no-family
	// site compiles into the same inet pool.
	//
	// Every pair in this list is BENIGN at the family shape, so the blocker
	// dissolves and no path context is needed. If this list changes, that
	// conclusion does not carry to the new member and the measurement has
	// to be retaken.
	//
	// #9882 added the `then forwarding-class` row: declaring the head under
	// the policer and three-color-policer `then` containers moved the pair
	// from family-only to dual-path. Its measurement was retaken from scratch
	// (elided `then forwarding-class fcprobe77;` vs braced vs a baseline with
	// the statement removed, at `family inet filter f1 term t1`, pass off and
	// on): folds=1, SAME/SAME, braced delivers — the reads-but-inert twin of
	// the `then loss-priority` row, whose under-family sites are the same
	// filter-term shape. The famOnly case that used to carry this experiment
	// is deleted (the pair left that population); this row is where it lives
	// now.
	//
	// #18771 Slice A added the `filter interface-specific` row: admitting
	// ("filter", "interface-specific") in compactNormalizeInScope moved it
	// from dual-unadmitted into dual-admitted because the filter subtree
	// exists both without a `family` ancestor (`firewall filter`) and under
	// `family {any,inet,inet6}`. Measured from scratch in
	// TestFilterInterfaceSpecificDualPath8763 (elided
	// `firewall { family inet { filter f1 interface-specific; } }` vs braced
	// vs baseline with `interface-specific` removed, plus `family inet6`,
	// `family any`, and no-family `firewall { filter f0 interface-specific; }`,
	// pass off and on): folds=1, DIFF/SAME, braced delivers
	// (`InterfaceSpecific: true` vs baseline `false`; elided(off) silently
	// drops to `false` == baseline; elided(ON) matches braced exactly,
	// including the #4316 advisory warning) — clean recovery across every
	// site.
	//
	// #18771 Slice B added the `dynamic-dns provider` row: admitting
	// ("dynamic-dns", "provider") in compactNormalizeInScope moved it from
	// dual-unadmitted into dual-admitted because `dynamic-dns` exists both
	// without a `family` ancestor (`system services dynamic-dns`) and under
	// `interfaces * unit * family {inet,inet6} dynamic-dns`. Measured from
	// scratch in TestDynamicDNSProviderDualPath8763 across all three sites:
	//   - `family inet` and `family inet6`: folds=1, braced delivers
	//     (`Provider: "p1"` vs baseline `""`), `elided(off)` == `braced`
	//     (`SAME`, compileInterfaceDynamicDNS already reads packed Keys),
	//     `elided(ON)` == `braced` (`SAME`, reads-but-inert).
	//   - `system services dynamic-dns`: folds=1, braced delivers
	//     (`Providers["p1"].Backend == "rfc2136"` vs baseline absent),
	//     `elided(off)` silently drops (`DIFF == baseline`), `elided(ON)` ==
	//     `braced` (`SAME`, clean recovery).
	//
	want := []string{
		"dynamic-dns provider",
		"filter interface-specific",
		"filter term",
		"flexible-match-range range",
		"from destination-address",
		"from destination-port",
		"from destination-port-except",
		"from dscp",
		"from icmp-code",
		"from icmp-type",
		"from next-header",
		"from protocol",
		"from source-address",
		"from source-port",
		"from source-port-except",
		"from tcp-flags",
		"from traffic-class",
		"then count",
		"then dscp",
		"then forwarding-class",
		"then log",
		"then loss-priority",
		"then policer",
		"then routing-instance",
		"then traffic-class",
		"version-ipfix template",
		"version9 template",
	}
	if strings.Join(dualAdmitted, "\n") != strings.Join(want, "\n") {
		t.Errorf("the DUAL-PATH ADMITTED pair set has moved.\n got: %v\nwant: %v\n\n"+
			"Each of these pairs folds at a site with no `family` ancestor TODAY and would "+
			"also fold below `family` once #8763's traversal lands. A pair predicate cannot "+
			"tell the two apart, so a new member needs the family-shape measurement (elided vs "+
			"BRACED reference, with the fold count, at `family inet { … }`) before the traversal "+
			"is widened -- do not delete it from this list to make the cell green (#8763).",
			dualAdmitted, want)
	}

	t.Logf("#8763 dual-path ADMITTED (the blocker set): %v", dualAdmitted)
	for _, p := range dualAdmitted {
		t.Logf("    %-24s %v", p, paths[p])
	}
	// Recorded, not asserted: dual-path but NOT admitted. These fold nothing
	// today, so excluding them under the compound path costs nothing -- the
	// three `dynamic-dns` pairs the circulated list named are all here.
	t.Logf("#8763 dual-path but NOT admitted (excluding these costs nothing today): %v", dualUnadmitted)

	// THE BOUNDARY OF WHAT WAS MEASURED, stated so it is not read as covered.
	// These pairs are admitted and sit ONLY below a `family`, so they fold
	// nothing today and go live the moment the traversal lands. They are NOT
	// covered by the measurement above; lane-8015's spot-check named
	// several of them (VRRP authentication and the interface-unit family
	// bindings -- the firewall filter match/action leaves left this set
	// for the dual list in #9899) and they remain separate work.
	t.Logf("#8763 admitted and FAMILY-ONLY -- goes live with the traversal, NOT measured here: %d pairs",
		len(famOnlyAdmitted))
	if len(famOnlyAdmitted) == 0 {
		t.Errorf("no admitted family-only pairs found: the walk is not reaching below `family` at all, " +
			"so the dual-path split above is measuring nothing (#8763)")
	}
}

// walkPairsByFamilyReach8763 returns, for every (container, head) pair the
// grammar offers, whether it is reachable with a compoundKey ancestor
// (underFam) and whether it is reachable without one (noFam).
//
// The visited set is keyed on (node, crossed) rather than on node alone. A
// shared subtree -- `routing-instances <n> protocols ospf` re-hosting the same
// schema the top-level `protocols` uses -- is reached under both conditions,
// and a node-only key would record whichever arrived first and silently drop
// the other. That is the defect this whole issue is about, one level up.
func walkPairsByFamilyReach8763(root *schemaNode) (underFam, noFam map[string]bool, paths map[string][]string) {
	underFam, noFam, paths = map[string]bool{}, map[string]bool{}, map[string][]string{}
	type key struct {
		n       *schemaNode
		crossed bool
	}
	seen := map[key]bool{}

	var walk func(n *schemaNode, crossed bool, path []string)
	walk = func(n *schemaNode, crossed bool, path []string) {
		if n == nil || seen[key{n, crossed}] {
			return
		}
		seen[key{n, crossed}] = true
		for kw, c := range n.children {
			if c == nil {
				continue
			}
			for head := range c.children {
				pair := kw + " " + head
				tag := "no-family: "
				if crossed {
					underFam[pair] = true
					tag = "under-family: "
				} else {
					noFam[pair] = true
				}
				p := tag + strings.Join(append(append([]string(nil), path...), kw, head), " ")
				if !contains8763(paths[pair], p) {
					paths[pair] = append(paths[pair], p)
					sort.Strings(paths[pair])
				}
			}
			next := crossed || c.compoundKey
			walk(c, next, append(append([]string(nil), path...), kw))
			walk(c.wildcard, next, append(append([]string(nil), path...), kw, "*"))
		}
		walk(n.wildcard, crossed, append(append([]string(nil), path...), "*"))
	}
	walk(root, false, nil)
	return underFam, noFam, paths
}

func splitPair8763(pair string) (kw, head string, ok bool) {
	i := strings.IndexByte(pair, ' ')
	if i <= 0 || i == len(pair)-1 {
		return "", "", false
	}
	return pair[:i], pair[i+1:], true
}

func contains8763(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}

// The walk's own arithmetic, exercised against a SYNTHETIC schema.
//
// Every branch that matters here -- the compoundKey flag setting `crossed`, the
// (node, crossed) visit key, the dual/family-only/no-family split -- is
// unreachable in the live walk's failure direction: production has exactly
// seven compoundKey nodes and they are all named `family`, so a mutation that
// broke the propagation would still produce a plausible-looking set. A guard's
// arithmetic cannot be tested against data that never reaches the branch, which
// is why this builds inputs that do.
func TestFamilyReachWalkSeparatesTheThreeClasses8763(t *testing.T) {
	leaf := func() *schemaNode { return &schemaNode{} }
	// dualHost offers (c, h) with no family above it; famHost offers the same
	// pair below one. shared is reached BOTH ways, which is the case a
	// node-only visit key loses.
	shared := &schemaNode{children: map[string]*schemaNode{
		"c": {children: map[string]*schemaNode{"h": leaf()}},
	}}
	famOnly := &schemaNode{children: map[string]*schemaNode{
		"f": {children: map[string]*schemaNode{"g": leaf()}},
	}}
	root := &schemaNode{children: map[string]*schemaNode{
		"plain": shared,
		"family": {compoundKey: true, children: map[string]*schemaNode{
			"inet": {children: map[string]*schemaNode{
				"viaFamily": shared,
				"only":      famOnly,
			}},
		}},
	}}
	underFam, noFam, _ := walkPairsByFamilyReach8763(root)

	for _, tc := range []struct {
		pair              string
		wantUnder, wantNo bool
		why               string
	}{
		{"c h", true, true, "reached through `plain` AND through `family inet`: DUAL"},
		{"f g", true, false, "reached only under `family inet`: FAMILY-ONLY"},
		{"plain c", false, true, "container above the family node: NO-FAMILY"},
		{"family inet", false, true, "the compound node's own pair sits ABOVE the descent"},
		{"inet only", true, false, "the compound sub-key's children are already under the family"},
	} {
		if underFam[tc.pair] != tc.wantUnder || noFam[tc.pair] != tc.wantNo {
			t.Errorf("pair %q: under-family=%v no-family=%v, want %v/%v (%s)",
				tc.pair, underFam[tc.pair], noFam[tc.pair], tc.wantUnder, tc.wantNo, tc.why)
		}
	}
	if underFam["c h"] && noFam["c h"] {
		t.Logf("shared subtree recorded under BOTH conditions -- the (node, crossed) visit key holds")
	}
}

// TestFilterInterfaceSpecificDualPath8763 measures and pins the #8763
// family-shape parity of `("filter", "interface-specific")` admitted by #18771
// Slice A across all four schema reach sites (`family inet`, `family inet6`,
// `family any`, and no-family `firewall filter`).
//
// Each site runs the full three-way #8763 instrument:
//   - baseline (statement removed) proves `braced` delivers (`InterfaceSpecific: true` vs `false`),
//   - braced(off) == braced(ON) proves the pass does not disturb braced input,
//   - elided(off) != braced && elided(off) == baseline proves the un-folded tail silently drops,
//   - elided(ON) == braced with folds == 1 proves clean recovery (including warning parity).
func TestFilterInterfaceSpecificDualPath8763(t *testing.T) {
	compileMeasured := func(t *testing.T, text string, skipNormalize bool) (*Config, string, []string) {
		t.Helper()
		tree, perrs := NewParser(text).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse %q failed: %v", text, perrs)
		}
		opts := strictCompileOpts()
		opts.skipCompactNormalize = skipNormalize
		cfg, err := compileTree(tree, opts, nil)
		if err != nil {
			t.Fatalf("compileTree(%q, skipNormalize=%v) failed: %v", text, skipNormalize, err)
		}
		if cfg == nil {
			t.Fatalf("compileTree(%q, skipNormalize=%v) returned nil config", text, skipNormalize)
		}
		warnings := append([]string(nil), cfg.Warnings...)
		clone := *cfg
		clone.Warnings = nil
		b, err := json.Marshal(&clone)
		if err != nil {
			t.Fatalf("marshal %q failed: %v", text, err)
		}
		return cfg, string(b), warnings
	}

	cases := []struct {
		name     string
		baseline string
		braced   string
		elided   string
		hasFlag  func(*Config) bool
		hasObj   func(*Config) bool
	}{
		{
			name:     "family_inet",
			baseline: `firewall { family inet { filter f1 { } } }`,
			braced:   `firewall { family inet { filter f1 { interface-specific; } } }`,
			elided:   `firewall { family inet { filter f1 interface-specific; } }`,
			hasObj:   func(c *Config) bool { return c.Firewall.FiltersInet["f1"] != nil },
			hasFlag: func(c *Config) bool {
				f := c.Firewall.FiltersInet["f1"]
				return f != nil && f.InterfaceSpecific
			},
		},
		{
			name:     "family_inet6",
			baseline: `firewall { family inet6 { filter f6 { } } }`,
			braced:   `firewall { family inet6 { filter f6 { interface-specific; } } }`,
			elided:   `firewall { family inet6 { filter f6 interface-specific; } }`,
			hasObj:   func(c *Config) bool { return c.Firewall.FiltersInet6["f6"] != nil },
			hasFlag: func(c *Config) bool {
				f := c.Firewall.FiltersInet6["f6"]
				return f != nil && f.InterfaceSpecific
			},
		},
		{
			name:     "family_any",
			baseline: `firewall { family any { filter fa { } } }`,
			braced:   `firewall { family any { filter fa { interface-specific; } } }`,
			elided:   `firewall { family any { filter fa interface-specific; } }`,
			hasObj: func(c *Config) bool {
				return c.Firewall.FiltersInet["fa"] != nil && c.Firewall.FiltersInet6["fa"] != nil
			},
			hasFlag: func(c *Config) bool {
				f4 := c.Firewall.FiltersInet["fa"]
				f6 := c.Firewall.FiltersInet6["fa"]
				return f4 != nil && f4.InterfaceSpecific && f6 != nil && f6.InterfaceSpecific
			},
		},
		{
			name:     "no_family_implicit_inet",
			baseline: `firewall { filter f0 { } }`,
			braced:   `firewall { filter f0 { interface-specific; } }`,
			elided:   `firewall { filter f0 interface-specific; }`,
			hasObj:   func(c *Config) bool { return c.Firewall.FiltersInet["f0"] != nil },
			hasFlag: func(c *Config) bool {
				f := c.Firewall.FiltersInet["f0"]
				return f != nil && f.InterfaceSpecific
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			baseCfg, baseJS, baseWarn := compileMeasured(t, tc.baseline, true)
			brOffCfg, brOffJS, brOffWarn := compileMeasured(t, tc.braced, true)
			brOnCfg, brOnJS, brOnWarn := compileMeasured(t, tc.braced, false)
			elOffCfg, elOffJS, elOffWarn := compileMeasured(t, tc.elided, true)
			elOnCfg, elOnJS, elOnWarn := compileMeasured(t, tc.elided, false)
			folds := foldCount8763(t, tc.elided)

			if !tc.hasObj(baseCfg) || !tc.hasObj(brOffCfg) || !tc.hasObj(brOnCfg) || !tc.hasObj(elOffCfg) || !tc.hasObj(elOnCfg) {
				t.Fatalf("filter object missing in one of the compiled views")
			}
			if tc.hasFlag(baseCfg) {
				t.Fatalf("baseline unexpectedly set InterfaceSpecific=true")
			}
			if !tc.hasFlag(brOffCfg) || !tc.hasFlag(brOnCfg) {
				t.Fatalf("braced did not deliver InterfaceSpecific=true (off=%v on=%v)", tc.hasFlag(brOffCfg), tc.hasFlag(brOnCfg))
			}
			if brOffJS == baseJS {
				t.Fatalf("braced compiled identically to baseline — reader defect")
			}
			if brOffJS != brOnJS {
				t.Fatalf("compact normalization disturbed braced output")
			}
			if folds != 1 {
				t.Fatalf("folds = %d, want 1", folds)
			}
			if tc.hasFlag(elOffCfg) {
				t.Fatalf("elided(off) unexpectedly set InterfaceSpecific=true")
			}
			if elOffJS == brOffJS {
				t.Fatalf("elided(off) unexpectedly matched braced (expected silent drop DIFF)")
			}
			if elOffJS != baseJS {
				t.Fatalf("elided(off) differed from baseline:\n  elOff: %s\n  base:  %s", elOffJS, baseJS)
			}
			if !tc.hasFlag(elOnCfg) {
				t.Fatalf("elided(ON) did not deliver InterfaceSpecific=true")
			}
			if elOnJS != brOffJS {
				t.Fatalf("elided(ON) did not match braced:\n  elOn:   %s\n  braced: %s", elOnJS, brOffJS)
			}
			if strings.Join(elOnWarn, "\n") != strings.Join(brOnWarn, "\n") ||
				strings.Join(brOffWarn, "\n") != strings.Join(brOnWarn, "\n") {
				t.Fatalf("warning parity mismatch: brOff=%v brOn=%v elOn=%v", brOffWarn, brOnWarn, elOnWarn)
			}
			if len(elOnWarn) != 1 || !strings.Contains(elOnWarn[0], "interface-specific is accepted for compatibility") {
				t.Fatalf("elided(ON) did not emit the #4316 interface-specific advisory: %v", elOnWarn)
			}
			if len(baseWarn) != 0 || len(elOffWarn) != 0 {
				t.Fatalf("expected zero warnings on baseline/elided(off), got base=%v elOff=%v", baseWarn, elOffWarn)
			}
			t.Logf("#8763/%s: folds=%d braced_delivers=true elided(off)_vs_braced=DIFF(==baseline) elided(ON)_vs_braced=SAME warnings(braced/elidedON)=%d warnings(base/elidedOFF)=%d",
				tc.name, folds, len(elOnWarn), len(baseWarn))
		})
	}
}

// TestDynamicDNSProviderDualPath8763 measures and pins the #8763 family-shape
// parity of `("dynamic-dns", "provider")` admitted by #18771 Slice B across
// all three schema reach sites (`interfaces ... family inet dynamic-dns`,
// `interfaces ... family inet6 dynamic-dns`, and `system services dynamic-dns`).
func TestDynamicDNSProviderDualPath8763(t *testing.T) {
	compileMeasured := func(t *testing.T, text string, skipNormalize bool) (*Config, string, []string) {
		t.Helper()
		tree, perrs := NewParser(text).Parse()
		if len(perrs) > 0 {
			t.Fatalf("parse %q failed: %v", text, perrs)
		}
		opts := strictCompileOpts()
		opts.skipCompactNormalize = skipNormalize
		cfg, err := compileTree(tree, opts, nil)
		if err != nil {
			t.Fatalf("compileTree(%q, skipNormalize=%v) failed: %v", text, skipNormalize, err)
		}
		if cfg == nil {
			t.Fatalf("compileTree(%q, skipNormalize=%v) returned nil config", text, skipNormalize)
		}
		warnings := append([]string(nil), cfg.Warnings...)
		clone := *cfg
		clone.Warnings = nil
		b, err := json.Marshal(&clone)
		if err != nil {
			t.Fatalf("marshal %q failed: %v", text, err)
		}
		return cfg, string(b), warnings
	}

	const prov = `system { services { dynamic-dns { provider p1 { backend rfc2136; update-server 192.0.2.53; } } } } `

	cases := []struct {
		name              string
		baseline          string
		braced            string
		elided            string
		expectOffRecovery bool // true when elided(off) drops (clean recovery), false when reads-but-inert
		hasValue          func(*Config) bool
	}{
		{
			name:     "family_inet",
			baseline: prov + `interfaces { ge-0/0/0 { unit 0 { family inet { address 198.51.100.1/24; dynamic-dns { } } } } }`,
			braced:   prov + `interfaces { ge-0/0/0 { unit 0 { family inet { address 198.51.100.1/24; dynamic-dns { provider p1; } } } } }`,
			elided:   prov + `interfaces { ge-0/0/0 { unit 0 { family inet { address 198.51.100.1/24; dynamic-dns provider p1; } } } }`,
			hasValue: func(c *Config) bool {
				u := c.Interfaces.Interfaces["ge-0/0/0"].Units[0]
				return u != nil && u.DynamicDNSInet != nil && u.DynamicDNSInet.Provider == "p1"
			},
		},
		{
			name:     "family_inet6",
			baseline: prov + `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::1/64; dynamic-dns { } } } } }`,
			braced:   prov + `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::1/64; dynamic-dns { provider p1; } } } } }`,
			elided:   prov + `interfaces { ge-0/0/0 { unit 0 { family inet6 { address 2001:db8::1/64; dynamic-dns provider p1; } } } }`,
			hasValue: func(c *Config) bool {
				u := c.Interfaces.Interfaces["ge-0/0/0"].Units[0]
				return u != nil && u.DynamicDNSInet6 != nil && u.DynamicDNSInet6.Provider == "p1"
			},
		},
		{
			name:              "no_family_system_services",
			baseline:          `system { services { dynamic-dns { } } }`,
			braced:            `system { services { dynamic-dns { provider p1 { backend rfc2136; } } } }`,
			elided:            `system { services { dynamic-dns provider p1 backend rfc2136; } }`,
			expectOffRecovery: true,
			hasValue: func(c *Config) bool {
				if c.System.Services == nil || c.System.Services.DynamicDNS == nil {
					return false
				}
				p := c.System.Services.DynamicDNS.Providers["p1"]
				return p != nil && p.Backend == "rfc2136"
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			baseCfg, baseJS, _ := compileMeasured(t, tc.baseline, true)
			brOffCfg, brOffJS, brOffWarn := compileMeasured(t, tc.braced, true)
			brOnCfg, brOnJS, brOnWarn := compileMeasured(t, tc.braced, false)
			elOffCfg, elOffJS, _ := compileMeasured(t, tc.elided, true)
			elOnCfg, elOnJS, elOnWarn := compileMeasured(t, tc.elided, false)
			folds := foldCount8763(t, tc.elided)

			if tc.hasValue(baseCfg) {
				t.Fatalf("baseline unexpectedly delivered provider value")
			}
			if !tc.hasValue(brOffCfg) || !tc.hasValue(brOnCfg) {
				t.Fatalf("braced did not deliver provider value (off=%v on=%v)", tc.hasValue(brOffCfg), tc.hasValue(brOnCfg))
			}
			if brOffJS == baseJS {
				t.Fatalf("braced compiled identically to baseline — reader defect")
			}
			if brOffJS != brOnJS {
				t.Fatalf("compact normalization disturbed braced output")
			}
			if folds != 1 {
				t.Fatalf("folds = %d, want 1", folds)
			}
			if tc.expectOffRecovery {
				if tc.hasValue(elOffCfg) || elOffJS == brOffJS || elOffJS != baseJS {
					t.Fatalf("expected elided(off) silent drop == baseline, got hasValue=%v", tc.hasValue(elOffCfg))
				}
			} else {
				if !tc.hasValue(elOffCfg) || elOffJS != brOffJS {
					t.Fatalf("expected elided(off) reads-but-inert == braced, got hasValue=%v", tc.hasValue(elOffCfg))
				}
			}
			if !tc.hasValue(elOnCfg) || elOnJS != brOffJS {
				t.Fatalf("elided(ON) did not match braced:\n  elOn:   %s\n  braced: %s", elOnJS, brOffJS)
			}
			if strings.Join(elOnWarn, "\n") != strings.Join(brOnWarn, "\n") ||
				strings.Join(brOffWarn, "\n") != strings.Join(brOnWarn, "\n") {
				t.Fatalf("warning parity mismatch: brOff=%v brOn=%v elOn=%v", brOffWarn, brOnWarn, elOnWarn)
			}
			t.Logf("#8763/dynamic-dns-provider/%s: folds=%d braced_delivers=true recovery=%v elided(ON)_vs_braced=SAME",
				tc.name, folds, tc.expectOffRecovery)
		})
	}
}
