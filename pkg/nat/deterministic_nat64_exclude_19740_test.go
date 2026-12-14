package nat

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestDeterministicMode2NAT64LookupHonorsPoolExclusions19740(t *testing.T) {
	view := AppliedView{
		Generation: 1,
		Available:  true,
		Config: &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					SourcePools: map[string]*config.NATPool{
						"nat64-det-excl": {
							Name:             "nat64-det-excl",
							Addresses:        []string{"203.0.113.1/32", "203.0.113.2/32"},
							ExcludeAddresses: []string{"203.0.113.1/32"},
							PortLow:          1024,
							PortHigh:         2047,
							Deterministic: &config.DeterministicNATConfig{
								BlockSize:   512,
								HostAddress: "2001:db8:1::/64",
							},
						},
					},
					NAT64: []*config.NAT64RuleSet{
						{Name: "n1", Prefix: "64:ff9b::/96", SourcePool: "nat64-det-excl"},
					},
				},
			},
		},
	}

	fwd, lerr := LookupForward(view, "nat64-det-excl", "2001:db8:1::")
	if lerr != nil {
		t.Fatalf("LookupForward(2001:db8:1::): %v", lerr)
	}
	if fwd.ExternalIP != "203.0.113.2" || fwd.PortLow != 1024 || fwd.PortHigh != 1535 {
		t.Fatalf("NAT64 subscriber 0 mapped to %s:%d-%d, want 203.0.113.2:1024-1535", fwd.ExternalIP, fwd.PortLow, fwd.PortHigh)
	}

	rev, lerr := LookupReverse(view, "nat64-det-excl", "203.0.113.2", 1024)
	if lerr != nil {
		t.Fatalf("LookupReverse(203.0.113.2:1024): %v", lerr)
	}
	if rev.InternalHost != "2001:db8:1::" {
		t.Fatalf("NAT64 reverse subscriber = %s, want 2001:db8:1::", rev.InternalHost)
	}
	if _, lerr := LookupReverse(view, "nat64-det-excl", "203.0.113.1", 1024); lerr == nil {
		t.Fatal("LookupReverse accepted excluded NAT64 address 203.0.113.1; want error")
	}
}
