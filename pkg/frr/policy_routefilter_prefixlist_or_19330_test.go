package frr

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19330: In Junos routing-policy semantics, combining `from route-filter` and
// `from prefix-list` within the same term's `from` stanza is evaluated as a
// single destination-prefix radix-tree lookup (logical OR / longest-match,
// with each prefix-list entry acting as `exact`), NEVER logical AND.

type evalRoute19330 struct {
	prefix      string
	protocol    string
	communities map[string]bool
	asPath      string
}

type evalSeq19330 struct {
	action     string // "permit" or "deny"
	seq        int
	ipPL       string
	ipv6PL     string
	ipACL      string
	ipv6ACL    string
	protocol   string
	community  string
	asPath     string
	onMatchNxt bool
	gotoSeq    int
	prepends   int
}

// evalRouteMap19330 parses rendered FRR prefix-lists, access-lists, and a
// named route-map, then evaluates r with FRR's real semantics:
//   - within a sequence, all match clauses are ANDed;
//   - a match against an undefined list returns NOMATCH;
//   - an ip matcher NOMATCHes an IPv6 route and an ipv6 matcher NOMATCHes an
//     IPv4 route;
//   - prefix-lists evaluate first-match via simulatePrefixList16762;
//   - access-lists with exact-match evaluate exact CIDR match;
//   - permit without continuation terminates with ("permit", prepends);
//   - deny terminates with ("deny", prepends);
//   - permit with `on-match next` or `on-match goto N` applies prepends and
//     continues evaluation.
func evalRouteMap19330(t *testing.T, rendered, mapName string, r evalRoute19330) (verdict string, prepends int) {
	t.Helper()
	ipPLs := map[string][]string{}
	ipv6PLs := map[string][]string{}
	ipACLs := map[string]map[string]bool{}
	ipv6ACLs := map[string]map[string]bool{}
	var seqs []evalSeq19330

	var cur *evalSeq19330
	headerPrefix := "route-map " + mapName + " "
	for _, rawLine := range strings.Split(rendered, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if cur != nil {
			if line == "exit" {
				seqs = append(seqs, *cur)
				cur = nil
				continue
			}
			trimmed := strings.TrimSpace(line)
			f := strings.Fields(trimmed)
			switch {
			case len(f) == 5 && f[0] == "match" && f[1] == "ip" && f[2] == "address" && f[3] == "prefix-list":
				cur.ipPL = f[4]
			case len(f) == 5 && f[0] == "match" && f[1] == "ipv6" && f[2] == "address" && f[3] == "prefix-list":
				cur.ipv6PL = f[4]
			case len(f) == 4 && f[0] == "match" && f[1] == "ip" && f[2] == "address":
				cur.ipACL = f[3]
			case len(f) == 4 && f[0] == "match" && f[1] == "ipv6" && f[2] == "address":
				cur.ipv6ACL = f[3]
			case len(f) == 3 && f[0] == "match" && f[1] == "source-protocol":
				cur.protocol = f[2]
			case len(f) == 3 && f[0] == "match" && f[1] == "community":
				cur.community = f[2]
			case len(f) == 3 && f[0] == "match" && f[1] == "as-path":
				cur.asPath = f[2]
			case trimmed == "on-match next":
				cur.onMatchNxt = true
			case len(f) == 3 && f[0] == "on-match" && f[1] == "goto":
				n, err := strconv.Atoi(f[2])
				if err != nil {
					t.Fatalf("bad goto seq in %q: %v", trimmed, err)
				}
				cur.gotoSeq = n
			case strings.HasPrefix(trimmed, "set as-path prepend "):
				cur.prepends += len(f) - 3
			}
			continue
		}
		if strings.HasPrefix(line, headerPrefix) {
			f := strings.Fields(line)
			if len(f) >= 4 {
				n, err := strconv.Atoi(f[3])
				if err != nil {
					t.Fatalf("bad route-map seq in %q: %v", line, err)
				}
				cur = &evalSeq19330{action: f[2], seq: n, gotoSeq: -1}
			}
			continue
		}
		f := strings.Fields(line)
		switch {
		case len(f) >= 7 && f[0] == "ip" && f[1] == "prefix-list" && f[3] == "seq":
			ipPLs[f[2]] = append(ipPLs[f[2]], line)
		case len(f) >= 7 && f[0] == "ipv6" && f[1] == "prefix-list" && f[3] == "seq":
			ipv6PLs[f[2]] = append(ipv6PLs[f[2]], line)
		case len(f) >= 6 && f[0] == "access-list" && f[2] == "seq" && f[4] == "permit":
			if ipACLs[f[1]] == nil {
				ipACLs[f[1]] = map[string]bool{}
			}
			ipACLs[f[1]][f[5]] = true
		case len(f) >= 7 && f[0] == "ipv6" && f[1] == "access-list" && f[3] == "seq" && f[5] == "permit":
			if ipv6ACLs[f[2]] == nil {
				ipv6ACLs[f[2]] = map[string]bool{}
			}
			ipv6ACLs[f[2]][f[6]] = true
		}
	}
	if len(seqs) == 0 {
		t.Fatalf("route-map %q not found in:\n%s", mapName, rendered)
	}

	isV6 := strings.Contains(r.prefix, ":")
	for idx := 0; idx < len(seqs); {
		s := seqs[idx]
		matched := true
		if s.ipPL != "" {
			if isV6 {
				matched = false
			} else {
				lines := ipPLs[s.ipPL]
				if len(lines) == 0 || simulatePrefixList16762(lines, r.prefix) != "permit" {
					matched = false
				}
			}
		}
		if matched && s.ipv6PL != "" {
			if !isV6 {
				matched = false
			} else {
				lines := ipv6PLs[s.ipv6PL]
				if len(lines) == 0 || simulatePrefixList16762(lines, r.prefix) != "permit" {
					matched = false
				}
			}
		}
		if matched && s.ipACL != "" {
			if isV6 || !ipACLs[s.ipACL][r.prefix] {
				matched = false
			}
		}
		if matched && s.ipv6ACL != "" {
			if !isV6 || !ipv6ACLs[s.ipv6ACL][r.prefix] {
				matched = false
			}
		}
		if matched && s.protocol != "" && r.protocol != s.protocol {
			matched = false
		}
		if matched && s.community != "" && !r.communities[s.community] {
			matched = false
		}
		if matched && s.asPath != "" && r.asPath != s.asPath {
			matched = false
		}
		if !matched {
			idx++
			continue
		}
		prepends += s.prepends
		if s.action == "deny" {
			return "deny", prepends
		}
		if s.gotoSeq >= 0 {
			nextIdx := len(seqs)
			for j := idx + 1; j < len(seqs); j++ {
				if seqs[j].seq >= s.gotoSeq {
					nextIdx = j
					break
				}
			}
			idx = nextIdx
			continue
		}
		if s.onMatchNxt {
			idx++
			continue
		}
		return "permit", prepends
	}
	return "deny", prepends
}

// TestMartiansRejectRouteFilterAndPrefixListOR_19330 is the decisive #19330
// acceptance fixture: a Junos martian reject term combining `from prefix-list
// RFC1918` and `from route-filter 0.0.0.0/0 prefix-length-range /25-/32` with
// BGP default-accept.
//
// FAIL-ON-REVERT: under the pre-#19330 AND rendering, RFC1918 (/8,/12,/16) AND
// (/25-/32) is empty, so BOTH 10.0.0.0/8 and 203.0.113.7/32 fall through to
// permit (fail-open).
func TestMartiansRejectRouteFilterAndPrefixListOR_19330(t *testing.T) {
	src := `policy-options {
  prefix-list RFC1918 {
    10.0.0.0/8;
    172.16.0.0/12;
    192.168.0.0/16;
  }
  policy-statement BGP-IN {
    term martians {
      from {
        prefix-list RFC1918;
        route-filter 0.0.0.0/0 prefix-length-range /25-/32;
      }
      then reject;
    }
  }
}`
	tree, errs := config.NewParser(src).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse: %v", errs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	got := New().buildManagedSection(&FullConfig{
		PolicyOptions: &cfg.PolicyOptions,
		BGP: &config.BGPConfig{
			LocalAS:  65001,
			RouterID: "1.1.1.1",
			Neighbors: []*config.BGPNeighbor{{
				Address:    "192.0.2.1",
				PeerAS:     65002,
				FamilyInet: true,
				Import:     []string{"BGP-IN"},
			}},
		},
	})

	if strings.Contains(got, "access-list ") || strings.Contains(got, "xpf-rf-") {
		t.Fatalf("combined route-filter + prefix-list must not emit legacy AND access-lists:\n%s", got)
	}
	if !strings.Contains(got, "route-map BGP-IN permit 20\nexit\n") {
		t.Fatalf("expected BGP default-accept trailing permit 20:\n%s", got)
	}

	cases := []struct {
		prefix string
		want   string
		why    string
	}{
		{"10.0.0.0/8", "deny", "RFC1918 exact entry must be rejected (OR)"},
		{"172.16.0.0/12", "deny", "RFC1918 exact entry must be rejected (OR)"},
		{"192.168.0.0/16", "deny", "RFC1918 exact entry must be rejected (OR)"},
		{"203.0.113.7/32", "deny", "/25-/32 route-filter must reject host route (OR)"},
		{"198.51.100.128/25", "deny", "/25-/32 route-filter must reject /25 (OR)"},
		{"198.51.100.0/24", "permit", "normal /24 outside RFC1918 passes to BGP default accept"},
		{"10.1.2.0/24", "permit", "under 10/8 exact longest-match boundary; fails exact and stops"},
		{"10.1.2.3/32", "permit", "Junos longest-match: 10.0.0.0/8 exact from RFC1918 is more specific than 0.0.0.0/0 /25-/32, fails exact, and stops"},
	}
	for _, tc := range cases {
		verdict, _ := evalRouteMap19330(t, got, "BGP-IN", evalRoute19330{prefix: tc.prefix})
		if verdict != tc.want {
			t.Errorf("route %s: got %s, want %s (%s)\nrendered:\n%s", tc.prefix, verdict, tc.want, tc.why, got)
		}
	}

	t.Run("vtysh-oracle", func(t *testing.T) {
		bgpdOracleConfig16723(t, got)
	})
}

// TestCombinedRouteFilterPrefixListLongestMatchPrecedence_19330 verifies
// longest-match precedence when a route-filter and prefix-list overlap, same-
// base unions, and deduplication of duplicate exact entries across route-filter
// and multiple prefix-lists.
func TestCombinedRouteFilterPrefixListLongestMatchPrecedence_19330(t *testing.T) {
	t.Run("prefix-list exact overrides broader route-filter via longest-match", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"SUB": {Name: "SUB", Prefixes: []string{"192.168.100.0/24"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {
					Name: "P",
					Terms: []*config.PolicyTerm{{
						Name:         "t1",
						PrefixList:   []string{"SUB"},
						RouteFilters: []*config.RouteFilter{{Prefix: "192.168.0.0/16", MatchType: "orlonger"}},
						Action:       "accept",
					}},
					DefaultAction: "reject",
				},
			},
		}
		got := New().generatePolicyOptions(po)
		for route, want := range map[string]string{
			"192.168.100.0/24":   "permit", // exact from SUB wins longest-match
			"192.168.100.128/25": "deny",   // /24 exact fails for /25 and stops (no fall-through to /16 orlonger)
			"192.168.5.0/24":     "permit", // /16 orlonger matches
			"10.0.0.0/8":         "deny",
		} {
			if verdict, _ := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: route}); verdict != want {
				t.Errorf("route %s = %s, want %s\n%s", route, verdict, want, got)
			}
		}
		t.Run("vtysh-oracle", func(t *testing.T) { bgpdOracleConfig16723(t, got) })
	})

	t.Run("same-base prefix-list exact and route-filter longer union", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"BASE": {Name: "BASE", Prefixes: []string{"192.168.100.0/24"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {
					Name: "P",
					Terms: []*config.PolicyTerm{{
						Name:         "t1",
						PrefixList:   []string{"BASE"},
						RouteFilters: []*config.RouteFilter{{Prefix: "192.168.100.0/24", MatchType: "longer"}},
						Action:       "accept",
					}},
					DefaultAction: "reject",
				},
			},
		}
		got := New().generatePolicyOptions(po)
		for route, want := range map[string]string{
			"192.168.100.0/24":   "permit",
			"192.168.100.128/25": "permit",
			"192.168.101.0/24":   "deny",
		} {
			if verdict, _ := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: route}); verdict != want {
				t.Errorf("route %s = %s, want %s\n%s", route, verdict, want, got)
			}
		}
		t.Run("vtysh-oracle", func(t *testing.T) { bgpdOracleConfig16723(t, got) })
	})

	t.Run("duplicate exact prefix across route-filter and multiple prefix-lists deduplicated", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"PL1": {Name: "PL1", Prefixes: []string{"10.0.0.0/8", "172.16.0.0/12"}},
				"PL2": {Name: "PL2", Prefixes: []string{"10.0.0.0/8", "192.168.0.0/16"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {
					Name: "P",
					Terms: []*config.PolicyTerm{{
						Name:         "t1",
						PrefixList:   []string{"PL1", "PL2"},
						RouteFilters: []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "exact"}},
						Action:       "accept",
					}},
					DefaultAction: "reject",
				},
			},
		}
		got := New().generatePolicyOptions(po)
		inlineName := inlinePrefixListName("P", "P", "t1", "")
		lines := prefixListLines16762(t, got, inlineName)
		if len(lines) != 3 {
			t.Fatalf("expected 3 deduplicated inline prefix-list entries, got %d:\n%s", len(lines), got)
		}
		for route, want := range map[string]string{
			"10.0.0.0/8":     "permit",
			"172.16.0.0/12":  "permit",
			"192.168.0.0/16": "permit",
			"203.0.113.0/24": "deny",
		} {
			if verdict, _ := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: route}); verdict != want {
				t.Errorf("route %s = %s, want %s\n%s", route, verdict, want, got)
			}
		}
		t.Run("vtysh-oracle", func(t *testing.T) { bgpdOracleConfig16723(t, got) })
	})
}

// TestCombinedRouteFilterPrefixListDualStack_19330 verifies opposite-family
// and mixed-family combinations evaluate as per-family OR / longest-match,
// never cross-family AND-NOMATCH.
func TestCombinedRouteFilterPrefixListDualStack_19330(t *testing.T) {
	t.Run("v4 route-filter plus v6-only prefix-list accepts both families", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"V6ONLY": {Name: "V6ONLY", Prefixes: []string{"2001:db8:ffff::/48"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"DUAL": {
					Name: "DUAL",
					Terms: []*config.PolicyTerm{{
						Name:         "t1",
						RouteFilters: []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "orlonger"}},
						PrefixList:   []string{"V6ONLY"},
						Action:       "accept",
					}},
					DefaultAction: "reject",
				},
			},
		}
		got := New().generatePolicyOptions(po)
		for route, want := range map[string]string{
			"10.1.0.0/16":          "permit",
			"192.0.2.0/24":         "deny",
			"2001:db8:ffff::/48":   "permit",
			"2001:db8:ffff:1::/64": "deny",
			"2001:db8:1::/48":      "deny",
		} {
			if verdict, _ := evalRouteMap19330(t, got, "DUAL", evalRoute19330{prefix: route}); verdict != want {
				t.Errorf("route %s = %s, want %s\n%s", route, verdict, want, got)
			}
		}
		t.Run("vtysh-oracle", func(t *testing.T) { bgpdOracleConfig16723(t, got) })
	})

	t.Run("mixed route-filters plus v6-only prefix-list reject denies both families with v6 longest-match", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"V6ONLY": {Name: "V6ONLY", Prefixes: []string{"2001:db8:aaaa::/48"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"MIX": {
					Name: "MIX",
					Terms: []*config.PolicyTerm{{
						Name: "t1",
						RouteFilters: []*config.RouteFilter{
							{Prefix: "10.0.0.0/8", MatchType: "orlonger"},
							{Prefix: "2001:db8::/32", MatchType: "orlonger"},
						},
						PrefixList: []string{"V6ONLY"},
						Action:     "reject",
					}},
					DefaultAction: "accept",
				},
			},
		}
		got := New().generatePolicyOptions(po)
		for route, want := range map[string]string{
			"10.1.0.0/16":          "deny",   // v4 RF matches -> reject
			"192.0.2.0/24":         "permit", // outside v4 RF -> default accept
			"2001:db8:aaaa::/48":   "deny",   // V6ONLY exact matches -> reject
			"2001:db8:aaaa:1::/64": "permit", // longest-match /48 exact fails -> stops, falls through to default accept
			"2001:db8:1::/48":      "deny",   // v6 /32 orlonger matches -> reject
		} {
			if verdict, _ := evalRouteMap19330(t, got, "MIX", evalRoute19330{prefix: route}); verdict != want {
				t.Errorf("route %s = %s, want %s\n%s", route, verdict, want, got)
			}
		}
		t.Run("vtysh-oracle", func(t *testing.T) { bgpdOracleConfig16723(t, got) })
	})
}

// TestCombinedRouteFilterPrefixListWithOtherMatchesAndFallthrough_19330 verifies
// ANDing the unified destination-prefix match with protocol/community/as-path
// and non-terminating `on-match goto` single-execution semantics (#19481).
func TestCombinedRouteFilterPrefixListWithOtherMatchesAndFallthrough_19330(t *testing.T) {
	po := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"V4PL": {Name: "V4PL", Prefixes: []string{"172.16.0.0/12"}},
			"V6PL": {Name: "V6PL", Prefixes: []string{"2001:db8:1::/48"}},
		},
		Communities: map[string]*config.CommunityDef{
			"C1": {Name: "C1", Members: []string{"65000:1"}},
			"C2": {Name: "C2", Members: []string{"65000:2"}},
		},
		ASPaths: map[string]*config.ASPathDef{
			"A1": {Name: "A1", Regex: "65002"},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"P": {
				Name: "P",
				Terms: []*config.PolicyTerm{
					{
						Name:          "prepend-combined",
						PrefixList:    []string{"V4PL", "V6PL"},
						RouteFilters:  []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "exact"}},
						FromProtocols: []string{"bgp", "ospf"},
						FromCommunity: []string{"C1", "C2"},
						FromASPath:    []string{"A1"},
						ASPathPrepend: []string{"65001"},
						NextTerm:      true,
					},
					{
						Name:   "allow-all",
						Action: "accept",
					},
				},
				DefaultAction: "reject",
			},
		},
	}
	got := New().generatePolicyOptions(po)

	// Non-terminating goto targets must all be valid and skip sibling variants.
	seqs, _ := parseNamedRouteMap19481(t, got, "P")
	assertValidGotoTargets19481(t, got, seqs)

	// Route matching destination (via RF or PL) AND protocol AND community AND
	// as-path executes prepend ONCE and jumps to allow-all.
	for _, tc := range []struct {
		name         string
		route        evalRoute19330
		wantPrepends int
	}{
		{
			name: "v4 via route-filter matches",
			route: evalRoute19330{
				prefix: "10.0.0.0/8", protocol: "bgp",
				communities: map[string]bool{"C1": true}, asPath: "A1",
			},
			wantPrepends: 1,
		},
		{
			name: "v4 via prefix-list matches with both communities (prepend once)",
			route: evalRoute19330{
				prefix: "172.16.0.0/12", protocol: "ospf",
				communities: map[string]bool{"C1": true, "C2": true}, asPath: "A1",
			},
			wantPrepends: 1,
		},
		{
			name: "v6 via prefix-list matches",
			route: evalRoute19330{
				prefix: "2001:db8:1::/48", protocol: "bgp",
				communities: map[string]bool{"C2": true}, asPath: "A1",
			},
			wantPrepends: 1,
		},
		{
			name: "wrong community does not match combined term",
			route: evalRoute19330{
				prefix: "10.0.0.0/8", protocol: "bgp",
				communities: map[string]bool{"OTHER": true}, asPath: "A1",
			},
			wantPrepends: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			verdict, prepends := evalRouteMap19330(t, got, "P", tc.route)
			if verdict != "permit" || prepends != tc.wantPrepends {
				t.Errorf("eval = (%s, prepends=%d), want (permit, %d)\n%s", verdict, prepends, tc.wantPrepends, got)
			}
		})
	}
}

// TestCombinedRouteFilterPrefixListDanglingFailClosed_19330 pins #14136 /
// #14137 / #14700 fail-closed behavior for combined terms.
func TestCombinedRouteFilterPrefixListDanglingFailClosed_19330(t *testing.T) {
	t.Run("reject with valid route-filter and undefined prefix-list renders deny-all", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {
					Name: "P",
					Terms: []*config.PolicyTerm{{
						Name:         "t1",
						RouteFilters: []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "exact"}},
						PrefixList:   []string{"MISSING"},
						Action:       "reject",
					}},
					DefaultAction: "accept",
				},
			},
		}
		got := New().generatePolicyOptions(po)
		if !strings.Contains(got, "route-map P deny 10\nexit\n") {
			t.Fatalf("reject with undefined prefix-list must fail closed to deny-all:\n%s", got)
		}
	})

	t.Run("accept with valid route-filter and undefined prefix-list keeps valid route-filter", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {
					Name: "P",
					Terms: []*config.PolicyTerm{{
						Name:         "t1",
						RouteFilters: []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "exact"}},
						PrefixList:   []string{"MISSING"},
						Action:       "accept",
					}},
					DefaultAction: "reject",
				},
			},
		}
		got := New().generatePolicyOptions(po)
		if verdict, _ := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: "10.0.0.0/8"}); verdict != "permit" {
			t.Fatalf("accept OR with undefined prefix-list dropped the valid route-filter:\n%s", got)
		}
		if verdict, _ := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: "192.0.2.0/24"}); verdict != "deny" {
			t.Fatalf("accept OR with undefined prefix-list widened past valid route-filter:\n%s", got)
		}
	})

	t.Run("reject with v4 route-filter and partially-malformed mixed prefix-list denies dropped v6 family", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"PARTIAL": {Name: "PARTIAL", Prefixes: []string{"172.16.0.0/12", "2001:db8::/999"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {
					Name: "P",
					Terms: []*config.PolicyTerm{{
						Name:         "t1",
						RouteFilters: []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "exact"}},
						PrefixList:   []string{"PARTIAL"},
						Action:       "reject",
					}},
					DefaultAction: "accept",
				},
			},
		}
		got := New().generatePolicyOptions(po)
		if !strings.Contains(got, "route-map P deny 20\nexit\n") {
			t.Fatalf("dropped v6 family in combined reject must render bare deny-all:\n%s", got)
		}
		if verdict, _ := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: "2001:db8:1::/48"}); verdict != "deny" {
			t.Fatalf("v6 route escaped dropped v6 family in combined reject:\n%s", got)
		}
	})

	t.Run("accept with v4 route-filter and partially-malformed mixed prefix-list skips bad v6 and keeps v4 union", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"PARTIAL": {Name: "PARTIAL", Prefixes: []string{"172.16.0.0/12", "2001:db8::/999"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {
					Name: "P",
					Terms: []*config.PolicyTerm{{
						Name:         "t1",
						RouteFilters: []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "exact"}},
						PrefixList:   []string{"PARTIAL"},
						Action:       "accept",
					}},
					DefaultAction: "reject",
				},
			},
		}
		got := New().generatePolicyOptions(po)
		for route, want := range map[string]string{
			"10.0.0.0/8":      "permit",
			"172.16.0.0/12":   "permit",
			"2001:db8:1::/48": "deny",
		} {
			if verdict, _ := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: route}); verdict != want {
				t.Errorf("route %s = %s, want %s\n%s", route, verdict, want, got)
			}
		}
	})
}

// TestCombinedRouteFilterPrefixListSequenceBoundAgreement_19330 verifies exact
// lockstep between config.RouteMapSequenceCount and rendered sequence count
// across every combined route-filter + prefix-list shape.
func TestCombinedRouteFilterPrefixListSequenceBoundAgreement_19330(t *testing.T) {
	poBase := func() *config.PolicyOptionsConfig {
		return &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"V4A": {Name: "V4A", Prefixes: []string{"10.0.0.0/8"}},
				"V4B": {Name: "V4B", Prefixes: []string{"172.16.0.0/12"}},
				"V6A": {Name: "V6A", Prefixes: []string{"2001:db8:1::/48"}},
				"MIX": {Name: "MIX", Prefixes: []string{"192.168.0.0/16", "2001:db8:2::/48"}},
			},
			Communities: map[string]*config.CommunityDef{
				"C1": {Name: "C1", Members: []string{"65000:1"}},
				"C2": {Name: "C2", Members: []string{"65000:2"}},
				"SH": {Name: "SH", Members: []string{"65000:.*", ".*:100"}},
			},
		}
	}

	cases := []struct {
		name string
		term *config.PolicyTerm
		want uint64
	}{
		{
			name: "v4 rf + single v4 pl collapses to 1",
			term: &config.PolicyTerm{
				Name: "t1", Action: "accept",
				RouteFilters: []*config.RouteFilter{{Prefix: "198.51.100.0/24", MatchType: "exact"}},
				PrefixList:   []string{"V4A"},
			},
			want: 1,
		},
		{
			name: "v4 rf + two v4 pls collapses to 1",
			term: &config.PolicyTerm{
				Name: "t1", Action: "accept",
				RouteFilters: []*config.RouteFilter{{Prefix: "198.51.100.0/24", MatchType: "exact"}},
				PrefixList:   []string{"V4A", "V4B"},
			},
			want: 1,
		},
		{
			name: "v4 rf + v6 pl splits to 2",
			term: &config.PolicyTerm{
				Name: "t1", Action: "accept",
				RouteFilters: []*config.RouteFilter{{Prefix: "198.51.100.0/24", MatchType: "exact"}},
				PrefixList:   []string{"V6A"},
			},
			want: 2,
		},
		{
			name: "v4 rf + mixed pl splits to 2",
			term: &config.PolicyTerm{
				Name: "t1", Action: "accept",
				RouteFilters: []*config.RouteFilter{{Prefix: "198.51.100.0/24", MatchType: "exact"}},
				PrefixList:   []string{"MIX"},
			},
			want: 2,
		},
		{
			name: "mixed rf + multiple pls + 2 communities + 2 protocols = 2*2*2 = 8",
			term: &config.PolicyTerm{
				Name: "t1", Action: "accept",
				RouteFilters: []*config.RouteFilter{
					{Prefix: "198.51.100.0/24", MatchType: "exact"},
					{Prefix: "2001:db8::/32", MatchType: "orlonger"},
				},
				PrefixList:    []string{"V4A", "V6A", "MIX"},
				FromCommunity: []string{"C1", "C2"},
				FromProtocols: []string{"bgp", "ospf2"},
			},
			want: 8,
		},
		{
			name: "mixed rf + mixed pl + lowered community chain = 4 chain + 2 body = 6",
			term: &config.PolicyTerm{
				Name: "t1", Action: "accept",
				RouteFilters: []*config.RouteFilter{
					{Prefix: "198.51.100.0/24", MatchType: "exact"},
				},
				PrefixList:    []string{"V6A", "MIX"},
				FromCommunity: []string{"SH"},
			},
			want: 6,
		},
	}

	re := regexp.MustCompile(`(?m)^route-map P (permit|deny) (\d+)`)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			po := poBase()
			ps := &config.PolicyStatement{Name: "P", Terms: []*config.PolicyTerm{tc.term}}
			po.PolicyStatements = map[string]*config.PolicyStatement{"P": ps}

			predicted := config.RouteMapSequenceCount(po, ps)
			_, body, _ := New().renderPolicyTermSequencesWithDefinitions(po, "P", "P", ps, 10)
			rendered := uint64(len(re.FindAllStringSubmatch(body, -1)))

			if predicted != tc.want {
				t.Errorf("RouteMapSequenceCount = %d, want %d", predicted, tc.want)
			}
			if rendered != predicted {
				t.Errorf("rendered %d sequences != RouteMapSequenceCount %d\n%s", rendered, predicted, body)
			}
		})
	}
}

// TestCombinedRouteFilterPrefixListRIPAndRedistDaemon_19330 verifies the two
// sibling consumers: RIP per-group distribute-list lowering and per-daemon AF
// redistribute variant filtering.
func TestCombinedRouteFilterPrefixListRIPAndRedistDaemon_19330(t *testing.T) {
	t.Run("RIP disjoint prefix-list plus route-filter permits union", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"PL": {Name: "PL", Prefixes: []string{"192.0.2.0/24"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {Name: "P", Terms: []*config.PolicyTerm{{
					Name:         "t1",
					Action:       "accept",
					PrefixList:   []string{"PL"},
					RouteFilters: []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "exact"}},
				}}},
			},
		}
		rip := &config.RIPConfig{
			Interfaces:   []string{"ge-0-0-1"},
			Redistribute: []string{"P"},
			Groups:       []*config.RIPGroup{{Name: "G", Interfaces: []string{"ge-0-0-1"}, Export: []string{"P"}}},
		}
		got := New().generateProtocols(nil, nil, nil, rip, nil, "", 0, po, nil)
		list := listForIface16625(t, got, "ge-0-0-1")
		for route, want := range map[string]string{
			"192.0.2.0/24": "permit",
			"10.0.0.0/8":   "permit",
			"10.1.0.0/16":  "NOMATCH",
		} {
			if a := rip16866Candidate(got, list, route); a != want {
				t.Errorf("RIP gate candidate %s = %s, want %s\n%s", route, a, want, got)
			}
		}
	})

	t.Run("RIP boundary check preserves disjoint combined later term and fails closed on matching OR later term", func(t *testing.T) {
		// Term 1 has empty boundary 10.0.0.1/32 longer inside 10.0.0.0/8 orlonger.
		// Term 2 combines disjoint prefix-list OTHER (192.0.2.0/24) + route-filter
		// 198.51.100.0/24 exact, neither of which matches 10.0.0.1/32, so term 1's
		// host exclusion survives alongside term 2's permits.
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"OTHER": {Name: "OTHER", Prefixes: []string{"192.0.2.0/24"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {Name: "P", Terms: []*config.PolicyTerm{
					{
						Name: "empty-boundary",
						RouteFilters: []*config.RouteFilter{
							{Prefix: "10.0.0.1/32", MatchType: "longer"},
							{Prefix: "10.0.0.0/8", MatchType: "orlonger"},
						},
						Action: "accept",
					},
					{
						Name:         "disjoint-combined",
						PrefixList:   []string{"OTHER"},
						RouteFilters: []*config.RouteFilter{{Prefix: "198.51.100.0/24", MatchType: "exact"}},
						Action:       "accept",
					},
				}},
			},
		}
		rip := &config.RIPConfig{
			Interfaces:   []string{"ge-0-0-1"},
			Redistribute: []string{"P"},
			Groups:       []*config.RIPGroup{{Name: "G", Interfaces: []string{"ge-0-0-1"}, Export: []string{"P"}}},
		}
		got := New().generateProtocols(nil, nil, nil, rip, nil, "", 0, po, nil)
		list := listForIface16625(t, got, "ge-0-0-1")
		if a := rip16866Candidate(got, list, "10.0.0.1/32"); a != "deny" {
			t.Errorf("10.0.0.1/32 = %s, want deny (disjoint combined later term must not collapse boundary):\n%s", a, got)
		}
		for _, wantPermit := range []string{"10.0.0.2/32", "192.0.2.0/24", "198.51.100.0/24"} {
			if a := rip16866Candidate(got, list, wantPermit); a != "permit" {
				t.Errorf("%s = %s, want permit:\n%s", wantPermit, a, got)
			}
		}

		// Companion positive OR-match case: a later combined term carrying
		// PrefixList: ["HOST"] (10.0.0.1/32) + RouteFilters: [198.51.100.0/24 exact]
		// DOES match 10.0.0.1/32 via PrefixList OR, so a single destination-only
		// distribute-list cannot represent fall-through to that later accept and
		// must fail closed to deny-all.
		poMatch := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"HOST": {Name: "HOST", Prefixes: []string{"10.0.0.1/32"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {Name: "P", Terms: []*config.PolicyTerm{
					{
						Name: "empty-boundary",
						RouteFilters: []*config.RouteFilter{
							{Prefix: "10.0.0.1/32", MatchType: "longer"},
							{Prefix: "10.0.0.0/8", MatchType: "orlonger"},
						},
						Action: "accept",
					},
					{
						Name:         "later-or-host-accept",
						PrefixList:   []string{"HOST"},
						RouteFilters: []*config.RouteFilter{{Prefix: "198.51.100.0/24", MatchType: "exact"}},
						Action:       "accept",
					},
				}},
			},
		}
		gotMatch := New().generateProtocols(nil, nil, nil, rip, nil, "", 0, poMatch, nil)
		listMatch := listForIface16625(t, gotMatch, "ge-0-0-1")
		if permits := listPermits16625(gotMatch, listMatch); len(permits) != 0 {
			t.Errorf("later combined term matching boundary host via PrefixList OR must fail RIP gate closed, got permits=%v:\n%s", permits, gotMatch)
		}
		if !strings.Contains(gotMatch, "ip prefix-list "+listMatch+" seq 5 deny 0.0.0.0/0 le 32") {
			t.Errorf("expected explicit deny-all for unrepresentable later combined OR accept:\n%s", gotMatch)
		}
	})

	t.Run("RIP /32 prefix-list inside broader orlonger route-filter permits instead of failing closed", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"HOST": {Name: "HOST", Prefixes: []string{"10.0.0.1"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {Name: "P", Terms: []*config.PolicyTerm{{
					Name:         "t1",
					Action:       "accept",
					PrefixList:   []string{"HOST"},
					RouteFilters: []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "orlonger"}},
				}}},
			},
		}
		rip := &config.RIPConfig{
			Interfaces:   []string{"ge-0-0-1"},
			Redistribute: []string{"P"},
			Groups:       []*config.RIPGroup{{Name: "G", Interfaces: []string{"ge-0-0-1"}, Export: []string{"P"}}},
		}
		got := New().generateProtocols(nil, nil, nil, rip, nil, "", 0, po, nil)
		list := listForIface16625(t, got, "ge-0-0-1")
		for _, wantPermit := range []string{"10.0.0.1/32", "10.2.0.0/16"} {
			if a := rip16866Candidate(got, list, wantPermit); a != "permit" {
				t.Errorf("RIP /32 PL inside /8 orlonger: %s = %s, want permit (must not spuriously blackhole):\n%s", wantPermit, a, got)
			}
		}
		if strings.Contains(got, "deny 10.0.0.1/32") || strings.Contains(got, "deny 0.0.0.0/0 le 32") {
			t.Errorf("RIP /32 PL inside /8 orlonger emitted spurious deny:\n%s", got)
		}
	})

	t.Run("redistribute daemon AF variant keeps surviving family of opposite-family combined term", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"V6NETS":   {Name: "V6NETS", Prefixes: []string{"2001:db8:1::/48"}},
				"ALLBAD4":  {Name: "ALLBAD4", Prefixes: []string{"999.0.0.0/8"}},
				"ALLBAD6":  {Name: "ALLBAD6", Prefixes: []string{"2001:db8::/999"}},
				"PARTIAL6": {Name: "PARTIAL6", Prefixes: []string{"172.16.0.0/12", "2001:db8::/999"}},
			},
		}
		term := &config.PolicyTerm{
			Name:         "dual",
			RouteFilters: []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "orlonger"}},
			PrefixList:   []string{"V6NETS"},
			Action:       "accept",
		}
		v4Keep, v4Drop, v4Deny := redistVariantTerm16864(po, term, "static", redistVariantContext16864{daemon: "ospfd", variant: "v4", v6: false})
		if v4Drop || v4Deny || v4Keep == nil || len(v4Keep.RouteFilters) != 1 || len(v4Keep.PrefixList) != 0 {
			t.Fatalf("ospfd v4 variant must keep v4 route-filter and drop off-family v6 prefix-list, got keep=%+v drop=%v deny=%v", v4Keep, v4Drop, v4Deny)
		}
		v6Keep, v6Drop, v6Deny := redistVariantTerm16864(po, term, "static", redistVariantContext16864{daemon: "ospf6d", variant: "v6", v6: true})
		if v6Drop || v6Deny || v6Keep == nil || len(v6Keep.RouteFilters) != 0 || len(v6Keep.PrefixList) != 1 || v6Keep.PrefixList[0] != "V6NETS" {
			t.Fatalf("ospf6d v6 variant must keep v6 prefix-list and drop off-family v4 route-filter, got keep=%+v drop=%v deny=%v", v6Keep, v6Drop, v6Deny)
		}
		// Reject term with undefined, all-malformed, or locally-malformed
		// prefix-list OR-branch must fail closed to bare deny-all on IGP daemons.
		for _, tc := range []struct {
			name string
			ctx  redistVariantContext16864
			rf   *config.RouteFilter
			pl   string
		}{
			{"undefined on ospf6d", redistVariantContext16864{daemon: "ospf6d", variant: "v6", v6: true}, &config.RouteFilter{Prefix: "2001:db8::/32", MatchType: "orlonger"}, "NOSUCH"},
			{"all-malformed v4 on ospf6d", redistVariantContext16864{daemon: "ospf6d", variant: "v6", v6: true}, &config.RouteFilter{Prefix: "2001:db8::/32", MatchType: "orlonger"}, "ALLBAD4"},
			{"all-malformed v6 on ospfd", redistVariantContext16864{daemon: "ospfd", variant: "v4", v6: false}, &config.RouteFilter{Prefix: "10.0.0.0/8", MatchType: "orlonger"}, "ALLBAD6"},
			{"partially-malformed bad-v6 on ospf6d", redistVariantContext16864{daemon: "ospf6d", variant: "v6", v6: true}, &config.RouteFilter{Prefix: "2001:db8:1::/48", MatchType: "exact"}, "PARTIAL6"},
		} {
			rejectTerm := &config.PolicyTerm{
				Name:         "rej",
				RouteFilters: []*config.RouteFilter{tc.rf},
				PrefixList:   []string{tc.pl},
				Action:       "reject",
			}
			rk, rDrop, rDeny := redistVariantTerm16864(po, rejectTerm, "static", tc.ctx)
			if !rDrop || !rDeny || rk == nil || rk.Action != "reject" || len(rk.RouteFilters) != 0 || len(rk.PrefixList) != 0 {
				t.Errorf("%s: reject with dangling/malformed prefix-list OR branch must become bare deny-all, got keep=%+v drop=%v deny=%v", tc.name, rk, rDrop, rDeny)
			}
		}
	})
}

// TestCombinedRejectPartialMalformedSameFamilyRF19330 pins the #14700/#19330
// fail-closed invariant when a combined `then reject` carries a partially-
// malformed mixed `from prefix-list` alongside a VALID `from route-filter` of
// the SAME family as the malformed half.
//
// FAIL-ON-REVERT: without propagating prefixListDanglingFamilies into
// v4Dangling/v6Dangling on deny terms, the valid same-family route-filter
// masks the malformed prefix-list family so unmatched routes of that family
// fall through to `accept` (fail-open).
func TestCombinedRejectPartialMalformedSameFamilyRF19330(t *testing.T) {
	re := regexp.MustCompile(`(?m)^route-map P (permit|deny) (\d+)`)
	cases := []struct {
		name       string
		prefixes   []string
		rf         *config.RouteFilter
		probeRoute string
		wantDenyAt string
	}{
		{
			name:       "bad-v6 PARTIAL plus valid v6 RF renders bare deny-all for v6",
			prefixes:   []string{"172.16.0.0/12", "2001:db8::/999"},
			rf:         &config.RouteFilter{Prefix: "2001:db8:1::/48", MatchType: "exact"},
			probeRoute: "2001:db8:dead::/48",
			wantDenyAt: "route-map P deny 20\nexit\n",
		},
		{
			name:       "bad-v4 PARTIAL plus valid v4 RF renders bare deny-all for v4",
			prefixes:   []string{"10.0.0.0/33", "2001:db8:2::/48"},
			rf:         &config.RouteFilter{Prefix: "192.0.2.0/24", MatchType: "exact"},
			probeRoute: "198.51.100.0/24",
			wantDenyAt: "route-map P deny 10\nexit\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			po := &config.PolicyOptionsConfig{
				PrefixLists: map[string]*config.PrefixList{
					"PARTIAL": {Name: "PARTIAL", Prefixes: tc.prefixes},
				},
				PolicyStatements: map[string]*config.PolicyStatement{
					"P": {
						Name: "P",
						Terms: []*config.PolicyTerm{{
							Name:         "t1",
							RouteFilters: []*config.RouteFilter{tc.rf},
							PrefixList:   []string{"PARTIAL"},
							Action:       "reject",
						}},
						DefaultAction: "accept",
					},
				},
			}
			got := New().generatePolicyOptions(po)
			if !strings.Contains(got, tc.wantDenyAt) {
				t.Fatalf("missing fail-closed bare deny-all %q:\n%s", tc.wantDenyAt, got)
			}
			if verdict, _ := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: tc.probeRoute}); verdict != "deny" {
				t.Fatalf("unmatched probe %s escaped dropped-family reject (verdict=%s):\n%s", tc.probeRoute, verdict, got)
			}
			predicted := config.RouteMapSequenceCount(po, po.PolicyStatements["P"])
			_, body, _ := New().renderPolicyTermSequencesWithDefinitions(po, "P", "P", po.PolicyStatements["P"], 10)
			rendered := uint64(len(re.FindAllStringSubmatch(body, -1)))
			if rendered > predicted {
				t.Fatalf("rendered %d term sequences exceeds RouteMapSequenceCount %d:\n%s", rendered, predicted, body)
			}
		})
	}

	t.Run("accept and non-terminating controls keep both valid families and exact goto target", func(t *testing.T) {
		po := &config.PolicyOptionsConfig{
			PrefixLists: map[string]*config.PrefixList{
				"PARTIAL": {Name: "PARTIAL", Prefixes: []string{"172.16.0.0/12", "2001:db8::/999"}},
			},
			PolicyStatements: map[string]*config.PolicyStatement{
				"P": {
					Name: "P",
					Terms: []*config.PolicyTerm{
						{
							Name:          "t1",
							RouteFilters:  []*config.RouteFilter{{Prefix: "2001:db8:1::/48", MatchType: "exact"}},
							PrefixList:    []string{"PARTIAL"},
							ASPathPrepend: []string{"65001"},
							NextTerm:      true,
						},
						{Name: "t2", Action: "accept"},
					},
					DefaultAction: "reject",
				},
			},
		}
		got := New().generatePolicyOptions(po)
		seqs, _ := parseNamedRouteMap19481(t, got, "P")
		assertValidGotoTargets19481(t, got, seqs)
		for _, route := range []string{"172.16.0.0/12", "2001:db8:1::/48"} {
			v, prep := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: route})
			if v != "permit" || prep != 1 {
				t.Errorf("non-terminating partial accept route %s = (%s, prep=%d), want (permit, 1):\n%s", route, v, prep, got)
			}
		}
	})

	t.Run("explicitly empty PrefixList with valid route-filter", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			action      string
			defAction   string
			wantVerdict string
			probe       string
		}{
			{"reject fails closed to deny-all", "reject", "accept", "deny", "198.51.100.0/24"},
			{"accept skips empty list and keeps valid route-filter", "accept", "reject", "permit", "10.0.0.0/8"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				po := &config.PolicyOptionsConfig{
					PrefixLists: map[string]*config.PrefixList{
						"EMPTY": {Name: "EMPTY", Prefixes: nil},
					},
					PolicyStatements: map[string]*config.PolicyStatement{
						"P": {
							Name: "P",
							Terms: []*config.PolicyTerm{{
								Name:         "t1",
								RouteFilters: []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "exact"}},
								PrefixList:   []string{"EMPTY"},
								Action:       tc.action,
							}},
							DefaultAction: tc.defAction,
						},
					},
				}
				got := New().generatePolicyOptions(po)
				if v, _ := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: tc.probe}); v != tc.wantVerdict {
					t.Errorf("probe %s = %s, want %s:\n%s", tc.probe, v, tc.wantVerdict, got)
				}
			})
		}
	})
}

// TestCombinedExactCollapsingUptoDedupAndNoSpuriousStop19330 pins:
//  1. Exact-collapsing `upto` route-filters (`/24 upto /24`, `/32 upto /32`,
//     `/128 upto /128`) deduplicate against overlapping `from prefix-list`
//     entries (including bare hosts) so FRR never sees duplicate identical
//     permit lines at different seq numbers.
//  2. No spurious `#16762` stop-deny is emitted after `/32`/`/128` permits,
//     after `orlonger`/`upto /maxLen` permits, or under outer exact-only
//     entries.
func TestCombinedExactCollapsingUptoDedupAndNoSpuriousStop19330(t *testing.T) {
	t.Run("upto exact-collapsing forms deduplicate against prefix-list", func(t *testing.T) {
		cases := []struct {
			name     string
			plEntry  string
			rf       *config.RouteFilter
			wantLine string
		}{
			{
				name:     "v4 /24 upto /24",
				plEntry:  "10.0.0.0/24",
				rf:       &config.RouteFilter{Prefix: "10.0.0.0/24", MatchType: "upto", UptoLen: 24},
				wantLine: "ip prefix-list %s seq 5 permit 10.0.0.0/24",
			},
			{
				name:     "v4 bare host + /32 upto /32",
				plEntry:  "10.0.0.1",
				rf:       &config.RouteFilter{Prefix: "10.0.0.1/32", MatchType: "upto", UptoLen: 32},
				wantLine: "ip prefix-list %s seq 5 permit 10.0.0.1/32",
			},
			{
				name:     "v6 bare host + /128 upto /128",
				plEntry:  "2001:db8::1",
				rf:       &config.RouteFilter{Prefix: "2001:db8::1/128", MatchType: "upto", UptoLen: 128},
				wantLine: "ipv6 prefix-list %s seq 5 permit 2001:db8::1/128",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				po := &config.PolicyOptionsConfig{
					PrefixLists: map[string]*config.PrefixList{
						"PL": {Name: "PL", Prefixes: []string{tc.plEntry}},
					},
					PolicyStatements: map[string]*config.PolicyStatement{
						"P": {
							Name: "P",
							Terms: []*config.PolicyTerm{{
								Name:         "t1",
								PrefixList:   []string{"PL"},
								RouteFilters: []*config.RouteFilter{tc.rf},
								Action:       "accept",
							}},
							DefaultAction: "reject",
						},
					},
				}
				got := New().generatePolicyOptions(po)
				inlineName := inlinePrefixListName("P", "P", "t1", "")
				lines := prefixListLines16762(t, got, inlineName)
				if len(lines) != 1 {
					t.Fatalf("expected 1 deduplicated inline line, got %d (%v):\n%s", len(lines), lines, got)
				}
				want := strings.ReplaceAll(tc.wantLine, "%s", inlineName)
				if lines[0] != want {
					t.Errorf("line = %q, want %q", lines[0], want)
				}
				t.Run("vtysh-oracle", func(t *testing.T) { bgpdOracleConfig16723(t, got) })
			})
		}
	})

	t.Run("no spurious stop-deny after /32 permit or orlonger permit or under outer exact", func(t *testing.T) {
		cases := []struct {
			name   string
			pl     []string
			rfs    []*config.RouteFilter
			checks map[string]string
		}{
			{
				name: "/32 prefix-list inside /8 orlonger",
				pl:   []string{"10.0.0.1"},
				rfs:  []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "orlonger"}},
				checks: map[string]string{
					"10.0.0.1/32":  "permit",
					"10.1.0.0/16":  "permit",
					"192.0.2.0/24": "deny",
				},
			},
			{
				name: "0.0.0.0/0 prefix-list plus 10.0.0.0/8 orlonger",
				pl:   []string{"0.0.0.0/0"},
				rfs:  []*config.RouteFilter{{Prefix: "10.0.0.0/8", MatchType: "orlonger"}},
				checks: map[string]string{
					"0.0.0.0/0":    "permit",
					"10.0.0.0/8":   "permit",
					"10.1.2.0/24":  "permit",
					"192.0.2.0/24": "deny",
				},
			},
			{
				name: "10.0.0.0/8 orlonger inside 0.0.0.0/0 prefix-length-range /25-/32",
				pl:   []string{"192.0.2.0/24"},
				rfs: []*config.RouteFilter{
					{Prefix: "0.0.0.0/0", MatchType: "prefix-length-range", RangeLow: 25, RangeHigh: 32},
					{Prefix: "10.0.0.0/8", MatchType: "orlonger"},
				},
				checks: map[string]string{
					"10.0.0.0/8":     "permit",
					"10.1.2.3/32":    "permit",
					"192.0.2.0/24":   "permit",
					"192.0.2.1/32":   "deny", // /24 exact fails for /32 and stops (does NOT fall through to /0 /25-/32)
					"203.0.113.7/32": "permit",
				},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				po := &config.PolicyOptionsConfig{
					PrefixLists: map[string]*config.PrefixList{
						"PL": {Name: "PL", Prefixes: tc.pl},
					},
					PolicyStatements: map[string]*config.PolicyStatement{
						"P": {
							Name: "P",
							Terms: []*config.PolicyTerm{{
								Name:         "t1",
								PrefixList:   []string{"PL"},
								RouteFilters: tc.rfs,
								Action:       "accept",
							}},
							DefaultAction: "reject",
						},
					},
				}
				got := New().generatePolicyOptions(po)
				inlineName := inlinePrefixListName("P", "P", "t1", "")
				lines := prefixListLines16762(t, got, inlineName)
				for _, line := range lines {
					if strings.Contains(line, " deny 10.0.0.1/32") || strings.Contains(line, " deny 10.0.0.0/8 le 32") {
						t.Errorf("spurious stop-deny %q emitted after full-base permit:\n%s", line, got)
					}
				}
				for route, want := range tc.checks {
					if v, _ := evalRouteMap19330(t, got, "P", evalRoute19330{prefix: route}); v != want {
						t.Errorf("route %s = %s, want %s:\n%s", route, v, want, got)
					}
				}
				t.Run("vtysh-oracle", func(t *testing.T) { bgpdOracleConfig16723(t, got) })
			})
		}
	})
}
