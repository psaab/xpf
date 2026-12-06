package cli

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #9523: the CLI renderers resolve a policy address token the way the dataplane
// does. A match-all keyword is never looked up as a name, so a tolerant-loaded
// object carrying the keyword's name cannot make `show security policies` display
// a narrowing the dataplane does not enforce.
func TestAddressResolversNeverResolveAKeywordAsAName9523(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.AddressBook = &config.AddressBook{
		Addresses: map[string]*config.Address{
			"any4":     {Name: "any4", Value: "10.98.0.0/16"},
			"any-ipv6": {Name: "any-ipv6", Value: "2001:db8:97::/48"},
			"corp":     {Name: "corp", Value: "10.0.0.0/8"},
		},
		AddressSets: map[string]*config.AddressSet{},
	}
	for _, kw := range []string{"any", "any4", "any-ipv6"} {
		if got := resolveAddressDetail(cfg, kw); got != kw {
			t.Errorf("resolveAddressDetail(%q) = %q: the keyword was resolved as a name", kw, got)
		}
	}
	if got := resolveAddressDetail(cfg, "corp"); got != "10.0.0.0/8" {
		t.Errorf("control: an ordinary name must still resolve, got %q", got)
	}
}

func TestResolveAddressDetailDisplaysAddressForms19292(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.AddressBook = &config.AddressBook{
		Addresses: map[string]*config.Address{
			"rng": {Name: "rng", RangeSpec: "10.0.1.10 to 10.0.1.11", ExpandedPrefixes: []string{"10.0.1.10/31"}},
			"wc":  {Name: "wc", WildcardSpec: "10.1.2.3/255.255.255.0", ExpandedPrefixes: []string{"10.1.2.0/24"}},
			"dns": {Name: "dns", DNSName: "svc.example.com", DNSAddresses: []string{"198.51.100.20/32"}},
			"nil": nil,
		},
	}
	for _, tc := range []struct {
		name string
		want string
	}{
		{"rng", "range-address 10.0.1.10 to 10.0.1.11 => 10.0.1.10/31"},
		{"wc", "wildcard-address 10.1.2.3/255.255.255.0 => 10.1.2.0/24"},
		{"dns", "dns-name svc.example.com => 198.51.100.20/32"},
		{"nil", "nil"},
	} {
		if got := resolveAddressDetail(cfg, tc.name); got != tc.want {
			t.Errorf("resolveAddressDetail(%q) = %q, want %q", tc.name, got, tc.want)
		}
	}
	if got := resolveAddressDetail(nil, "rng"); got != "rng" {
		t.Errorf("resolveAddressDetail(nil, \"rng\") = %q, want \"rng\"", got)
	}
}
