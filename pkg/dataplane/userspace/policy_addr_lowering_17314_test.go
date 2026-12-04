package userspace

import (
	"slices"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestPolicyAddressLoweringEmptyAndSentinel17314 verifies the #17314 lowering
// contract after deleting the dead legacy policy address expander:
//   - an empty address slice (len == 0) remains representable and lowers to nil
//     on both v3 and legacy fields (Rust EmptyMeans::MatchAny);
//   - explicit empty-string or whitespace tokens fail closed via
//     unsupportedAddressSentinel on both v3 literals and legacy addresses;
//   - wildcard keywords, literals, and address-book references lower exclusively
//     through classifyPolicyAddresses + snap.AddressBooks with nil legacy fields.
func TestPolicyAddressLoweringEmptyAndSentinel17314(t *testing.T) {
	makeCfg := func(src, dst []string) *config.Config {
		return &config.Config{
			Security: config.SecurityConfig{
				Zones: map[string]*config.ZoneConfig{
					"trust":   {Name: "trust"},
					"untrust": {Name: "untrust"},
				},
				AddressBook: &config.AddressBook{
					Addresses: map[string]*config.Address{
						"web": {Name: "web", Value: "10.10.0.10/32"},
					},
					AddressSets: map[string]*config.AddressSet{},
				},
				Policies: []*config.ZonePairPolicies{{
					FromZone: "trust",
					ToZone:   "untrust",
					Policies: []*config.Policy{{
						Name: "p1",
						Match: config.PolicyMatch{
							SourceAddresses:      src,
							DestinationAddresses: dst,
							Applications:         []string{"any"},
						},
						Action: config.PolicyPermit,
					}},
				}},
			},
		}
	}

	t.Run("empty slice lowers to nil match-any", func(t *testing.T) {
		cfg := makeCfg(nil, []string{})
		snap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
		if err != nil {
			t.Fatalf("buildSnapshot: %v", err)
		}
		if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
			t.Fatalf("unexpected content rejection for empty address slices: %v", reasons)
		}
		rule := snap.Policies[0]
		if len(rule.SourceBookIDs) != 0 || len(rule.SourceLiterals) != 0 || len(rule.SourceAddresses) != 0 {
			t.Fatalf("empty source slice lowered non-empty: ids=%v lits=%v legacy=%v",
				rule.SourceBookIDs, rule.SourceLiterals, rule.SourceAddresses)
		}
		if len(rule.DestinationBookIDs) != 0 || len(rule.DestinationLiterals) != 0 || len(rule.DestinationAddresses) != 0 {
			t.Fatalf("empty destination slice lowered non-empty: ids=%v lits=%v legacy=%v",
				rule.DestinationBookIDs, rule.DestinationLiterals, rule.DestinationAddresses)
		}
	})

	for _, tc := range []struct {
		name string
		src  []string
	}{
		{name: "single empty-string token", src: []string{""}},
		{name: "multiple empty-string tokens", src: []string{"", ""}},
		{name: "empty-string mixed with valid CIDR", src: []string{"", "10.0.0.1/32"}},
		{name: "empty-string mixed with book reference", src: []string{"", "web"}},
		{name: "whitespace token", src: []string{"   "}},
	} {
		t.Run(tc.name+" fails closed", func(t *testing.T) {
			cfg := makeCfg(tc.src, []string{"any"})
			snap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
			if err != nil {
				t.Fatalf("buildSnapshot: %v", err)
			}
			rule := snap.Policies[0]
			if len(rule.SourceBookIDs) != 0 {
				t.Fatalf("unrepresentable source retained book IDs: %v", rule.SourceBookIDs)
			}
			if !slices.Equal(rule.SourceLiterals, []string{unsupportedAddressSentinel}) ||
				!slices.Equal(rule.SourceAddresses, []string{unsupportedAddressSentinel}) {
				t.Fatalf("expected fail-closed sentinel, got literals=%v legacy=%v",
					rule.SourceLiterals, rule.SourceAddresses)
			}
			if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) == 0 {
				t.Fatal("expected PolicyContentRejectionReasons to flag unrepresentable token")
			}
		})
	}

	t.Run("keywords books and literals lower via v3 fields only", func(t *testing.T) {
		cfg := makeCfg([]string{"web", "192.0.2.0/24"}, []string{"any-ipv4", "any6"})
		snap, err := buildSnapshot(cfg, config.UserspaceConfig{}, 1, 0)
		if err != nil {
			t.Fatalf("buildSnapshot: %v", err)
		}
		if reasons := PolicyContentRejectionReasons(cfg, nil); len(reasons) != 0 {
			t.Fatalf("unexpected rejection: %v", reasons)
		}
		rule := snap.Policies[0]
		if len(rule.SourceAddresses) != 0 || len(rule.DestinationAddresses) != 0 {
			t.Fatalf("legacy address fields must stay empty for representable rules: src=%v dst=%v",
				rule.SourceAddresses, rule.DestinationAddresses)
		}
		if len(rule.SourceBookIDs) != 1 {
			t.Fatalf("SourceBookIDs = %v, want 1 book ID for web", rule.SourceBookIDs)
		}
		if !slices.Equal(rule.SourceLiterals, []string{"192.0.2.0/24"}) {
			t.Fatalf("SourceLiterals = %v, want [192.0.2.0/24]", rule.SourceLiterals)
		}
		if !slices.Equal(rule.DestinationLiterals, []string{"0.0.0.0/0", "::/0"}) {
			t.Fatalf("DestinationLiterals = %v, want [0.0.0.0/0 ::/0]", rule.DestinationLiterals)
		}
	})
}
