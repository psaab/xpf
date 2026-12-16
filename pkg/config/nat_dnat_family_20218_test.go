package config

import (
	"strings"
	"testing"
)

// TestDNATDestinationAddressNameFamilyMismatch20218 proves #20218:
// DNAT rules matching via `destination-address-name` (direct address or
// address-set) must enforce the #13922 same-family pool contract in both
// directions (v6 name + v4 pool, v4 name + v6 pool), matching literal spelling.
func TestDNATDestinationAddressNameFamilyMismatch20218(t *testing.T) {
	cases := []struct {
		name      string
		cmds      []string
		wantError bool
	}{
		{
			name: "v6-address-name-with-v4-pool-rejected",
			cmds: []string{
				"set security zones security-zone untrust",
				"set security address-book global address vip6 2001:db8::1/128",
				"set security nat destination pool dp4 address 10.0.0.5/32",
				"set security nat destination rule-set rs1 from zone untrust",
				"set security nat destination rule-set rs1 rule r1 match destination-address-name vip6",
				"set security nat destination rule-set rs1 rule r1 then destination-nat pool dp4",
			},
			wantError: true,
		},
		{
			name: "v4-address-name-with-v6-pool-rejected",
			cmds: []string{
				"set security zones security-zone untrust",
				"set security address-book global address vip4 203.0.113.1/32",
				"set security nat destination pool dp6 address 2001:db8:1::5/128",
				"set security nat destination rule-set rs1 from zone untrust",
				"set security nat destination rule-set rs1 rule r1 match destination-address-name vip4",
				"set security nat destination rule-set rs1 rule r1 then destination-nat pool dp6",
			},
			wantError: true,
		},
		{
			name: "address-set-containing-other-family-rejected",
			cmds: []string{
				"set security zones security-zone untrust",
				"set security address-book global address vip4 203.0.113.1/32",
				"set security address-book global address vip6 2001:db8::1/128",
				"set security address-book global address-set mixed address vip4",
				"set security address-book global address-set mixed address vip6",
				"set security nat destination pool dp4 address 10.0.0.5/32",
				"set security nat destination rule-set rs1 from zone untrust",
				"set security nat destination rule-set rs1 rule r1 match destination-address-name mixed",
				"set security nat destination rule-set rs1 rule r1 then destination-nat pool dp4",
			},
			wantError: true,
		},
		{
			name: "v4-address-name-with-v4-pool-allowed",
			cmds: []string{
				"set security zones security-zone untrust",
				"set security address-book global address vip4 203.0.113.1/32",
				"set security nat destination pool dp4 address 10.0.0.5/32",
				"set security nat destination rule-set rs1 from zone untrust",
				"set security nat destination rule-set rs1 rule r1 match destination-address-name vip4",
				"set security nat destination rule-set rs1 rule r1 then destination-nat pool dp4",
			},
			wantError: false,
		},
		{
			name: "v6-address-name-with-v6-pool-allowed",
			cmds: []string{
				"set security zones security-zone untrust",
				"set security address-book global address vip6 2001:db8::1/128",
				"set security nat destination pool dp6 address 2001:db8:1::5/128",
				"set security nat destination rule-set rs1 from zone untrust",
				"set security nat destination rule-set rs1 rule r1 match destination-address-name vip6",
				"set security nat destination rule-set rs1 rule r1 then destination-nat pool dp6",
			},
			wantError: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := buildTree(t, tc.cmds)
			_, err := CompileConfig(tree)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected strict CompileConfig family-mismatch error, got nil")
				}
				if !strings.Contains(err.Error(), "address family mismatch") {
					t.Fatalf("error %q missing 'address family mismatch'", err.Error())
				}
			} else if err != nil {
				t.Fatalf("expected clean compile, got: %v", err)
			}
		})
	}

	// Pin validateDNATDestinationAddressNameFamily20218 directly when a
	// dynamic-address feed shares a name with an opposite-family static
	// address-book entry (bypassing the earlier namespace-collision gate).
	t.Run("same-named-feed-and-opposite-family-static-entry-direct-gate", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set security zones security-zone untrust",
			"set security dynamic-address feed-server fs url https://feeds.example.invalid/list.txt",
			"set security dynamic-address address-name vip6 profile fs",
			"set security address-book global address vip6 2001:db8::1/128",
			"set security nat destination pool dp4 address 10.0.0.5/32",
			"set security nat destination rule-set rs1 from zone untrust",
			"set security nat destination rule-set rs1 rule r1 match destination-address-name vip6",
			"set security nat destination rule-set rs1 rule r1 then destination-nat pool dp4",
		})
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		err = validateDestinationNATAddressesStrict(cfg)
		if err == nil || !strings.Contains(err.Error(), "address family mismatch") {
			t.Fatalf("validateDestinationNATAddressesStrict = %v, want address family mismatch", err)
		}
	})
}
