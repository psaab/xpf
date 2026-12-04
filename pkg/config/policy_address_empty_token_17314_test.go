package config

import "testing"

// TestPolicyMatchAddressEmptyTokenRejected17314 pins parity between the strict
// commit-gate policy address validator and userspace snapshot lowering (#17314):
// an explicit empty-string address token (`""`) is rejected (and flagged by
// policyMatchAddressTokenRecognized), while an empty address slice (len == 0)
// remains accepted as match-any.
func TestPolicyMatchAddressEmptyTokenRejected17314(t *testing.T) {
	named := map[string]bool{"web": true}
	if policyMatchAddressTokenRecognized("", named) {
		t.Fatal("policyMatchAddressTokenRecognized accepted explicit empty-string token")
	}
	if !policyMatchAddressTokenRecognized("any", named) ||
		!policyMatchAddressTokenRecognized("any-ipv4", named) ||
		!policyMatchAddressTokenRecognized("web", named) ||
		!policyMatchAddressTokenRecognized("10.0.0.1/32", named) {
		t.Fatal("policyMatchAddressTokenRecognized rejected a valid wildcard/book/literal token")
	}

	makeZonePairCfg := func(src, dst []string) *Config {
		return &Config{
			Security: SecurityConfig{
				AddressBook: &AddressBook{
					Addresses: map[string]*Address{
						"web": {Name: "web", Value: "10.10.0.10/32"},
					},
					AddressSets: map[string]*AddressSet{},
				},
				Policies: []*ZonePairPolicies{{
					FromZone: "trust",
					ToZone:   "untrust",
					Policies: []*Policy{{
						Name: "p1",
						Match: PolicyMatch{
							SourceAddresses:      src,
							DestinationAddresses: dst,
							Applications:         []string{"any"},
						},
						Action: PolicyPermit,
					}},
				}},
			},
		}
	}

	t.Run("empty slices accepted as match-any", func(t *testing.T) {
		cfg := makeZonePairCfg(nil, []string{})
		if err := validatePolicyMatchAddressesStrict(cfg); err != nil {
			t.Fatalf("empty slices must remain accepted, got: %v", err)
		}
		if err := validatePolicyMatchAddressSetMembersStrict(cfg, false); err != nil {
			t.Fatalf("empty slices must remain accepted by member gate, got: %v", err)
		}
	})

	for _, tc := range []struct {
		name string
		cfg  *Config
	}{
		{name: "zone-pair source empty token", cfg: makeZonePairCfg([]string{""}, []string{"any"})},
		{name: "zone-pair destination empty token", cfg: makeZonePairCfg([]string{"any"}, []string{""})},
		{name: "zone-pair mixed empty token and valid book", cfg: makeZonePairCfg([]string{"", "web"}, []string{"any"})},
		{
			name: "global policy source empty token",
			cfg: &Config{
				Security: SecurityConfig{
					GlobalPolicies: []*Policy{{
						Name: "g1",
						Match: PolicyMatch{
							SourceAddresses:      []string{""},
							DestinationAddresses: []string{"any"},
							Applications:         []string{"any"},
						},
						Action: PolicyPermit,
					}},
				},
			},
		},
	} {
		t.Run(tc.name+" rejected", func(t *testing.T) {
			if err := validatePolicyMatchAddressesStrict(tc.cfg); err == nil {
				t.Fatalf("expected validatePolicyMatchAddressesStrict to reject %s", tc.name)
			}
		})
	}
}
