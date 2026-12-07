package policymatch

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19445 — verify policymatch parity with userspace dataplane lowering for
// unscoped authoritative-empty dns-name entries (NXDOMAIN / NODATA): accepted
// without ContentRejected, positive permit/deny matches nothing, excluded
// deny/reject matches all fail-closed (`addr ∉ ∅`), and excluded permit stays
// fail-closed match-none.
func TestUnscopedAuthoritativeEmptyDNSMatchParity19445(t *testing.T) {
	baseCfg := func(policies ...*config.Policy) *config.Config {
		return cfgWith(config.SecurityConfig{
			DefaultPolicy: config.PolicyDeny,
			AddressBook: &config.AddressBook{
				Addresses: map[string]*config.Address{
					"gone": {Name: "gone", DNSName: "gone-pm-19445.example.invalid"},
				},
			},
			Policies: []*config.ZonePairPolicies{
				zonePair("trust", "untrust", policies...),
			},
		}, config.ApplicationsConfig{})
	}
	q := Query{
		FromZone: "trust", ToZone: "untrust",
		SrcIP: net.ParseIP("192.0.2.1"), DstIP: net.ParseIP("198.51.100.1"),
		Protocol: "tcp", DstPort: PortPtr(443),
	}

	t.Run("positive permit matches nothing", func(t *testing.T) {
		cfg := baseCfg(permit("permit-gone", config.PolicyMatch{
			SourceAddresses: []string{"any"}, DestinationAddresses: []string{"gone"}, Applications: []string{"any"},
		}))
		res := Match(cfg, q)
		if res.ContentRejected || res.Matched || !res.DefaultUsed || res.Action != config.PolicyDeny {
			t.Fatalf("expected fallthrough default-deny, got %+v", res)
		}
	})

	t.Run("excluded deny fails closed", func(t *testing.T) {
		cfg := baseCfg(
			deny("deny-excl-gone", config.PolicyMatch{
				SourceAddresses:            []string{"any"},
				DestinationAddresses:       []string{"gone"},
				DestinationAddressExcluded: true,
				Applications:               []string{"any"},
			}),
			permit("permit-all", config.PolicyMatch{
				SourceAddresses: []string{"any"}, DestinationAddresses: []string{"any"}, Applications: []string{"any"},
			}),
		)
		res := Match(cfg, q)
		if res.ContentRejected || !res.Matched || res.PolicyName != "deny-excl-gone" || res.Action != config.PolicyDeny {
			t.Fatalf("expected deny-excl-gone fail-closed match, got %+v", res)
		}
	})

	t.Run("excluded permit stays match-none fail-closed", func(t *testing.T) {
		cfg := baseCfg(permit("permit-excl-gone", config.PolicyMatch{
			SourceAddresses:            []string{"any"},
			DestinationAddresses:       []string{"gone"},
			DestinationAddressExcluded: true,
			Applications:               []string{"any"},
		}))
		res := Match(cfg, q)
		if res.ContentRejected || res.Matched || !res.DefaultUsed || res.Action != config.PolicyDeny {
			t.Fatalf("expected excluded permit to match nothing (default-deny), got %+v", res)
		}
	})
}
