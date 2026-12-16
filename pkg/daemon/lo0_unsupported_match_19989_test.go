package daemon

import (
	"errors"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestLo0UnsupportedMatchesRefuseBothRenderers19989 proves #19989:
// packet-length, GeoIP country/ASN (positive and except), dynamic-application,
// and application-category predicates on a lo0 filter term are never dropped to
// produce a widened accept or family-wide discard lockout. Both the production
// netlink DTO (toNftLo0Term -> FromUnrepresentable) and the retained text
// oracle (nftRulesFromTerm -> nftRefuseUnrepresentableFrom) fail closed.
func TestLo0UnsupportedMatchesRefuseBothRenderers19989(t *testing.T) {
	cases := []struct {
		name   string
		family string
		cmds   []string
	}{
		{
			name:   "packet-length-accept",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from packet-length 64-128",
				"set firewall family inet filter re-in term t1 then accept",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "packet-length-discard",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from packet-length 64-128",
				"set firewall family inet filter re-in term t1 then discard",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "source-country-accept",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from source-country US",
				"set firewall family inet filter re-in term t1 then accept",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "destination-country-discard",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from destination-country DE",
				"set firewall family inet filter re-in term t1 then discard",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "source-country-except-accept",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from source-country-except US",
				"set firewall family inet filter re-in term t1 then accept",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "destination-country-except-discard",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from destination-country-except DE",
				"set firewall family inet filter re-in term t1 then discard",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "source-asn-accept",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from source-asn 65001",
				"set firewall family inet filter re-in term t1 then accept",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "destination-asn-discard",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from destination-asn 65002",
				"set firewall family inet filter re-in term t1 then discard",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "source-asn-except-accept",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from source-asn-except 65001",
				"set firewall family inet filter re-in term t1 then accept",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "destination-asn-except-discard",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from destination-asn-except 65002",
				"set firewall family inet filter re-in term t1 then discard",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "dynamic-application-accept",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from dynamic-application junos:SSH",
				"set firewall family inet filter re-in term t1 then accept",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "application-category-discard",
			family: "ip",
			cmds: []string{
				"set firewall family inet filter re-in term t1 from application-category web",
				"set firewall family inet filter re-in term t1 then discard",
				"set interfaces lo0 unit 0 family inet filter input re-in",
			},
		},
		{
			name:   "inet6-source-country-accept",
			family: "ip6",
			cmds: []string{
				"set firewall family inet6 filter re-in term t1 from source-country US",
				"set firewall family inet6 filter re-in term t1 then accept",
				"set interfaces lo0 unit 0 family inet6 filter input re-in",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := &config.ConfigTree{}
			for _, cmd := range tc.cmds {
				if err := tree.SetPath(strings.Fields(cmd)[1:]); err != nil {
					t.Fatalf("SetPath(%q): %v", cmd, err)
				}
			}
			cfg, err := config.CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient: %v", err)
			}
			var filter *config.FirewallFilter
			if tc.family == "ip6" {
				filter = cfg.Firewall.FiltersInet6["re-in"]
			} else {
				filter = cfg.Firewall.FiltersInet["re-in"]
			}
			if filter == nil || len(filter.Terms) != 1 {
				t.Fatalf("expected 1 compiled term, got %+v", filter)
			}
			term := filter.Terms[0]

			// Netlink DTO path must mark FromUnrepresentable so netlink_lo0
			// refuses the whole plan atomically and retains prior-good state.
			dto := toNftLo0Term(term, cfg.PolicyOptions.PrefixLists)
			if !dto.FromUnrepresentable {
				t.Fatalf("toNftLo0Term dropped unsupported predicate: FromUnrepresentable=false (dto=%+v)", dto)
			}

			// Text oracle path must emit the refusal sentinel rather than a
			// bare family+verdict rule.
			rules := nftRulesFromTerm(term, tc.family, cfg.PolicyOptions.PrefixLists)
			if len(rules) != 1 || rules[0] != nftRefuseUnrepresentableFrom {
				t.Fatalf("nftRulesFromTerm = %q, want refusal sentinel %q", rules, nftRefuseUnrepresentableFrom)
			}
		})
	}
}

func TestLo0SupportedMatchControlNotRefused19989(t *testing.T) {
	cmds := []string{
		"set firewall family inet filter re-in term allow-ssh from source-address 192.0.2.0/24",
		"set firewall family inet filter re-in term allow-ssh from protocol tcp",
		"set firewall family inet filter re-in term allow-ssh from destination-port 22",
		"set firewall family inet filter re-in term allow-ssh then accept",
		"set interfaces lo0 unit 0 family inet filter input re-in",
	}
	tree := &config.ConfigTree{}
	for _, cmd := range cmds {
		if err := tree.SetPath(strings.Fields(cmd)[1:]); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	term := cfg.Firewall.FiltersInet["re-in"].Terms[0]
	if dto := toNftLo0Term(term, cfg.PolicyOptions.PrefixLists); dto.FromUnrepresentable {
		t.Fatalf("supported lo0 term unexpectedly set FromUnrepresentable: %+v", dto)
	}
	rules := nftRulesFromTerm(term, "ip", cfg.PolicyOptions.PrefixLists)
	if len(rules) != 1 || rules[0] == nftRefuseUnrepresentableFrom {
		t.Fatalf("supported lo0 term unexpectedly refused: %q", rules)
	}
}

// TestLo0UnsupportedMatchRollbackTargetPreflight19989 proves #19989 integrates
// with the #6707/#9615 commit-confirmed rollback-target preflight and its
// feed-only / DNS-only deferral classifiers.
func TestLo0UnsupportedMatchRollbackTargetPreflight19989(t *testing.T) {
	compileLenient := func(t *testing.T, cmds []string) *config.Config {
		t.Helper()
		tree := &config.ConfigTree{}
		for _, cmd := range cmds {
			if err := tree.SetPath(strings.Fields(cmd)[1:]); err != nil {
				t.Fatalf("SetPath(%q): %v", cmd, err)
			}
		}
		cfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		return cfg
	}

	t.Run("inet-source-country-lo0-refused-by-preflight-and-not-feed-or-dns-only", func(t *testing.T) {
		cfg := compileLenient(t, []string{
			"set security dynamic-address feed-server fs url https://feeds.example.invalid/list.txt",
			"set security dynamic-address address-name bad-feed profile fs",
			"set security address-book global address dyn-host dns-name unresolved.example.invalid",
			"set firewall family inet filter re-in term t1 from source-country US",
			"set firewall family inet filter re-in term t1 then accept",
			"set interfaces lo0 unit 0 family inet filter input re-in",
		})
		err := rollbackTargetAppliablePreflight(cfg, nil)
		if err == nil {
			t.Fatalf("expected rollbackTargetAppliablePreflight to reject lo0 source-country target")
		}
		if !errors.Is(err, errRollbackTargetUnappliable) {
			t.Fatalf("expected errRollbackTargetUnappliable, got %v", err)
		}
		if !strings.Contains(err.Error(), "source-country") {
			t.Fatalf("preflight error %q must name source-country", err.Error())
		}
		if rollbackTargetRefusedOnlyForFeeds(cfg) {
			t.Fatalf("lo0 unsupported match target must not classify as feed-only")
		}
		if rollbackTargetRefusedOnlyForDNSRefreshed(cfg, cfg) {
			t.Fatalf("lo0 unsupported match target must not classify as DNS-only")
		}
	})

	t.Run("inet6-packet-length-lo0-refused-by-preflight", func(t *testing.T) {
		cfg := compileLenient(t, []string{
			"set firewall family inet6 filter re-in6 term t1 from packet-length 1280",
			"set firewall family inet6 filter re-in6 then discard",
			"set firewall family inet6 filter re-in6 term t1 then discard",
			"set interfaces lo0 unit 0 family inet6 filter input re-in6",
		})
		err := rollbackTargetAppliablePreflight(cfg, nil)
		if err == nil || !errors.Is(err, errRollbackTargetUnappliable) {
			t.Fatalf("expected errRollbackTargetUnappliable for inet6 lo0 packet-length, got %v", err)
		}
		if !strings.Contains(err.Error(), "packet-length") {
			t.Fatalf("preflight error %q must name packet-length", err.Error())
		}
	})

	t.Run("supported-lo0-and-transit-advanced-matches-pass-preflight", func(t *testing.T) {
		cfg := compileLenient(t, []string{
			"set firewall family inet filter re-ok term allow-ssh from protocol tcp",
			"set firewall family inet filter re-ok term allow-ssh from destination-port 22",
			"set firewall family inet filter re-ok term allow-ssh then accept",
			"set interfaces lo0 unit 0 family inet filter input re-ok",
			"set firewall family inet filter transit-in term t1 from source-country US",
			"set firewall family inet filter transit-in term t1 then accept",
			"set interfaces ge-0/0/0 unit 0 family inet filter input transit-in",
		})
		if err := rollbackTargetAppliablePreflight(cfg, nil); err != nil {
			t.Fatalf("supported lo0 + transit advanced filter must pass preflight, got %v", err)
		}
	})
}
