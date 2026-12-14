package nat

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestDeterministicMode1LookupHonorsPoolExclusions19739(t *testing.T) {
	// Two-address pool excluding its first address: subscriber 0 MUST map onto
	// the second address (.2), reverse lookup of .2 MUST name subscriber 0, and
	// reverse lookup of excluded .1 MUST fail.
	view := AppliedView{
		Generation: 1,
		Available:  true,
		Config: &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					SourcePools: map[string]*config.NATPool{
						"det-excl": {
							Name:             "det-excl",
							Addresses:        []string{"203.0.113.1/32", "203.0.113.2/32"},
							ExcludeAddresses: []string{"203.0.113.1/32"},
							PortLow:          1024,
							PortHigh:         2047,
							Deterministic: &config.DeterministicNATConfig{
								BlockSize:   512,
								HostAddress: "100.64.0.0/31",
							},
						},
					},
				},
			},
		},
	}

	fwd, lerr := LookupForward(view, "det-excl", "100.64.0.0")
	if lerr != nil {
		t.Fatalf("LookupForward(100.64.0.0): %v", lerr)
	}
	if fwd.ExternalIP != "203.0.113.2" || fwd.PortLow != 1024 || fwd.PortHigh != 1535 {
		t.Fatalf("subscriber 0 mapped to %s:%d-%d, want 203.0.113.2:1024-1535", fwd.ExternalIP, fwd.PortLow, fwd.PortHigh)
	}

	rev, lerr := LookupReverse(view, "det-excl", "203.0.113.2", 1024)
	if lerr != nil {
		t.Fatalf("LookupReverse(203.0.113.2:1024): %v", lerr)
	}
	if rev.InternalHost != "100.64.0.0" {
		t.Fatalf("reverse subscriber = %s, want 100.64.0.0", rev.InternalHost)
	}

	if _, lerr := LookupReverse(view, "det-excl", "203.0.113.1", 1024); lerr == nil {
		t.Fatal("LookupReverse accepted excluded external address 203.0.113.1; want error")
	}

	// Middle CIDR exclusion using "lo to hi" range: .0 and .3 survive; .1 and .2 excluded.
	viewMid := AppliedView{
		Generation: 2,
		Available:  true,
		Config: &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					SourcePools: map[string]*config.NATPool{
						"det-mid": {
							Name:             "det-mid",
							Address:          "203.0.113.0/30",
							ExcludeAddresses: []string{"203.0.113.1 to 203.0.113.2"},
							PortLow:          1024,
							PortHigh:         2047,
							Deterministic: &config.DeterministicNATConfig{
								BlockSize:   1024,
								HostAddress: "100.64.1.0/31",
							},
						},
					},
				},
			},
		},
	}
	fwd0, lerr := LookupForward(viewMid, "det-mid", "100.64.1.0")
	if lerr != nil || fwd0.ExternalIP != "203.0.113.0" {
		t.Fatalf("mid sub 0 = %+v err=%v, want 203.0.113.0", fwd0, lerr)
	}
	fwd1, lerr := LookupForward(viewMid, "det-mid", "100.64.1.1")
	if lerr != nil || fwd1.ExternalIP != "203.0.113.3" {
		t.Fatalf("mid sub 1 = %+v err=%v, want 203.0.113.3", fwd1, lerr)
	}
	rev1, lerr := LookupReverse(viewMid, "det-mid", "203.0.113.3", 1024)
	if lerr != nil || rev1.InternalHost != "100.64.1.1" {
		t.Fatalf("mid reverse .3 = %+v err=%v, want 100.64.1.1", rev1, lerr)
	}

	// All-excluded pool fails closed.
	viewAll := AppliedView{
		Generation: 3,
		Available:  true,
		Config: &config.Config{
			Security: config.SecurityConfig{
				NAT: config.NATConfig{
					SourcePools: map[string]*config.NATPool{
						"det-empty": {
							Name:             "det-empty",
							Addresses:        []string{"203.0.113.1/32"},
							ExcludeAddresses: []string{"203.0.113.1/32"},
							PortLow:          1024,
							PortHigh:         2047,
							Deterministic: &config.DeterministicNATConfig{
								BlockSize:   512,
								HostAddress: "100.64.2.0/32",
							},
						},
					},
				},
			},
		},
	}
	if _, lerr := LookupForward(viewAll, "det-empty", "100.64.2.0"); lerr == nil {
		t.Fatal("all-excluded deterministic pool succeeded; want fail-closed error")
	}
}
