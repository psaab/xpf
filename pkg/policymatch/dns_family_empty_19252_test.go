package policymatch

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19252 — verify policymatch agrees with userspace dataplane lowering for
// successful family-empty dns-name entries: accepted (not ContentRejected),
// non-excluded permit/deny matches nothing, mixed set matches valid CIDR only,
// excluded permit fails closed (matches nothing), excluded deny/reject fails
// closed (matches all on purely family-empty side, enforcing `addr ∉ ∅`), and
// mixed excluded sides containing resolved DNS / range / wildcard / unavailable
// DNS siblings do NOT falsely trigger the purely-family-empty shortcut.
func TestSuccessfulFamilyEmptyDNSMatchParity19252(t *testing.T) {
	baseCfg := func(policies ...*config.Policy) *config.Config {
		return cfgWith(config.SecurityConfig{
			DefaultPolicy: config.PolicyDeny,
			AddressBook: &config.AddressBook{
				Addresses: map[string]*config.Address{
					"svc-v6":       {Name: "svc-v6", DNSName: "pm-19252.example", DNSFamily: "ipv6-only"},
					"net10":        {Name: "net10", Value: "10.0.0.0/24"},
					"resolved-dns": {Name: "resolved-dns", DNSName: "res-pm-19252.example", DNSAddresses: []string{"203.0.113.10/32"}},
					"range-net":    {Name: "range-net", RangeSpec: "10.2.0.1 to 10.2.0.2", ExpandedPrefixes: []string{"10.2.0.1/32", "10.2.0.2/32"}},
					"wc-net":       {Name: "wc-net", WildcardSpec: "10.3.0.1/255.255.255.0", ExpandedPrefixes: []string{"10.3.0.0/24"}},
					"failed-dns":   {Name: "failed-dns", DNSName: "fail-pm-19252.example", DNSFamily: "ipv6-only", DNSLookupFailed: true},
				},
				AddressSets: map[string]*config.AddressSet{
					"mixed":         {Name: "mixed", Addresses: []string{"svc-v6", "net10"}},
					"cycle-with-fe": {Name: "cycle-with-fe", Addresses: []string{"svc-v6"}, AddressSets: []string{"cycle-with-fe"}},
				},
			},
			Policies: []*config.ZonePairPolicies{
				zonePair("trust", "untrust", policies...),
			},
		}, config.ApplicationsConfig{})
	}

	t.Run("permit pure family-empty matches nothing and falls through", func(t *testing.T) {
		cfg := baseCfg(
			permit("permit-svc", config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"svc-v6"}, Applications: []string{"any"}}),
		)
		res := Match(cfg, Query{
			FromZone: "trust", ToZone: "untrust",
			SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("198.51.100.1"),
			Protocol: "tcp", DstPort: PortPtr(443),
		})
		if res.ContentRejected {
			t.Fatalf("unexpected ContentRejected: %v", res.ContentRejectionReasons)
		}
		if res.Matched || !res.DefaultUsed || res.Action != config.PolicyDeny {
			t.Fatalf("expected fallthrough to default-deny, got %+v", res)
		}
	})

	t.Run("deny pure family-empty matches nothing and reaches sibling permit", func(t *testing.T) {
		cfg := baseCfg(
			deny("deny-svc", config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"svc-v6"}, Applications: []string{"any"}}),
			permit("permit-all", config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}}),
		)
		res := Match(cfg, Query{
			FromZone: "trust", ToZone: "untrust",
			SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2"),
			Protocol: "tcp", DstPort: PortPtr(443),
		})
		if res.ContentRejected {
			t.Fatalf("unexpected ContentRejected: %v", res.ContentRejectionReasons)
		}
		if !res.Matched || res.PolicyName != "permit-all" || res.Action != config.PolicyPermit {
			t.Fatalf("expected deny-svc to match nothing and permit-all to match, got %+v", res)
		}
	})

	t.Run("mixed set matches valid CIDR only", func(t *testing.T) {
		cfg := baseCfg(
			permit("permit-mixed", config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"mixed"}, Applications: []string{"any"}}),
		)
		hit := Match(cfg, Query{
			FromZone: "trust", ToZone: "untrust",
			SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("10.0.0.42"),
			Protocol: "tcp", DstPort: PortPtr(443),
		})
		if hit.ContentRejected || !hit.Matched || hit.PolicyName != "permit-mixed" {
			t.Fatalf("expected hit on 10.0.0.42, got %+v", hit)
		}
		miss := Match(cfg, Query{
			FromZone: "trust", ToZone: "untrust",
			SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("198.51.100.42"),
			Protocol: "tcp", DstPort: PortPtr(443),
		})
		if miss.ContentRejected || miss.Matched {
			t.Fatalf("expected miss on 198.51.100.42, got %+v", miss)
		}
	})

	t.Run("excluded deny and reject fail closed on dst, src, and cycle while excluded permit matches nothing", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			pol    *config.Policy
			action config.PolicyAction
		}{
			{
				name: "deny dst excluded",
				pol: deny("deny-excl", config.PolicyMatch{
					SourceAddresses:            []string{"any"},
					DestinationAddresses:       []string{"svc-v6"},
					DestinationAddressExcluded: true,
					Applications:               []string{"any"},
				}),
				action: config.PolicyDeny,
			},
			{
				name: "reject src excluded",
				pol: &config.Policy{
					Name: "reject-excl-src",
					Match: config.PolicyMatch{
						SourceAddresses:       []string{"svc-v6"},
						SourceAddressExcluded: true,
						DestinationAddresses:  []string{"any"},
						Applications:          []string{"any"},
					},
					Action: config.PolicyReject,
				},
				action: config.PolicyReject,
			},
			{
				name: "deny dst excluded cycle",
				pol: deny("deny-excl-cycle", config.PolicyMatch{
					SourceAddresses:            []string{"any"},
					DestinationAddresses:       []string{"cycle-with-fe"},
					DestinationAddressExcluded: true,
					Applications:               []string{"any"},
				}),
				action: config.PolicyDeny,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := baseCfg(
					tc.pol,
					permit("permit-all", config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}}),
				)
				res := Match(cfg, Query{
					FromZone: "trust", ToZone: "untrust",
					SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2"),
					Protocol: "tcp", DstPort: PortPtr(443),
				})
				if res.ContentRejected || !res.Matched || res.PolicyName != tc.pol.Name || res.Action != tc.action {
					t.Fatalf("expected %s (%v), got %+v", tc.pol.Name, tc.action, res)
				}
			})
		}

		cfgPermit := baseCfg(
			permit("permit-excl", config.PolicyMatch{
				SourceAddresses:            []string{"any"},
				DestinationAddresses:       []string{"svc-v6"},
				DestinationAddressExcluded: true,
				Applications:               []string{"any"},
			}),
		)
		notPermitted := Match(cfgPermit, Query{
			FromZone: "trust", ToZone: "untrust",
			SrcIP: net.ParseIP("2001:db8::1"), DstIP: net.ParseIP("2001:db8::2"),
			Protocol: "tcp", DstPort: PortPtr(443),
		})
		if notPermitted.ContentRejected || notPermitted.Matched || !notPermitted.DefaultUsed {
			t.Fatalf("expected excluded permit on purely family-empty side to fail closed (match nothing), got %+v", notPermitted)
		}
	})

	t.Run("excluded deny/reject with resolved-dns, range, wildcard, or failed-dns sibling does not trigger pure-empty shortcut", func(t *testing.T) {
		for _, tc := range []struct {
			name               string
			sibling            string
			action             config.PolicyAction
			srcIP              string
			dstIP              string
			wantQuarantineDeny bool
		}{
			{"resolved-dns sibling", "resolved-dns", config.PolicyDeny, "192.0.2.1", "203.0.113.10", false},
			{"range-address sibling", "range-net", config.PolicyDeny, "192.0.2.1", "10.2.0.1", false},
			{"wildcard-address sibling", "wc-net", config.PolicyDeny, "192.0.2.1", "10.3.0.42", false},
			{"failed-dns sibling on reject", "failed-dns", config.PolicyReject, "2001:db8::1", "2001:db8::2", true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := baseCfg(
					&config.Policy{
						Name: "rule-excl-mixed",
						Match: config.PolicyMatch{
							SourceAddresses:            []string{"any"},
							DestinationAddresses:       []string{"svc-v6", tc.sibling},
							DestinationAddressExcluded: true,
							Applications:               []string{"any"},
						},
						Action: tc.action,
					},
					permit("permit-fallback", config.PolicyMatch{SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"}}),
				)
				if cfg.Security.AddressBook.SideIsPureSuccessfulFamilyEmptyDNS([]string{"svc-v6", tc.sibling}, nil, nil) {
					t.Fatalf("SideIsPureSuccessfulFamilyEmptyDNS must be false when paired with %q", tc.sibling)
				}
				res := Match(cfg, Query{
					FromZone: "trust", ToZone: "untrust",
					SrcIP: net.ParseIP(tc.srcIP), DstIP: net.ParseIP(tc.dstIP),
					Protocol: "tcp", DstPort: PortPtr(443),
				})
				if res.ContentRejected {
					t.Fatalf("unexpected ContentRejected: %v", res.ContentRejectionReasons)
				}
				if tc.wantQuarantineDeny {
					// #17722/#19292: unavailable DNS sibling quarantines the
					// reject rule to PolicyDeny (never PolicyReject).
					if !res.Matched || res.PolicyName != "rule-excl-mixed" || res.Action != config.PolicyDeny {
						t.Fatalf("expected #17722 quarantine PolicyDeny for %q, got %+v", tc.sibling, res)
					}
					return
				}
				if res.PolicyName == "rule-excl-mixed" {
					t.Fatalf("pure-empty shortcut must not fire when paired with %q, got %+v", tc.sibling, res)
				}
			})
		}
	})
}
