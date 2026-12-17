package nat

import (
	"fmt"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func testPoolV4Config20636(name string) *config.NATPool {
	return &config.NATPool{
		Name:      name,
		Addresses: []string{"198.51.100.0/29"},
		PortLow:   1024,
		PortHigh:  65535,
		Deterministic: &config.DeterministicNATConfig{
			BlockSize:   1024,
			HostAddress: "100.64.0.0/24",
		},
	}
}

func testPoolV6Config20636(name string) *config.NATPool {
	return &config.NATPool{
		Name:      name,
		Addresses: []string{"203.0.113.1", "203.0.113.2", "203.0.113.3", "203.0.113.4"},
		Deterministic: &config.DeterministicNATConfig{
			BlockSize:   512,
			HostAddress: "2001:db8::/32",
		},
	}
}

// #20636: unscoped LookupForward for a valid out-of-range IPv4 subscriber must
// consistently return ErrCodeOutOfRange regardless of the lexical sort order
// of an unrelated IPv6 deterministic pool, while preserving ErrCodeMalformedInput
// for named wrong-family and all-incompatible queries.
func TestLookupForwardUnscopedOutOfRangeIndependentOfPoolNames_20636(t *testing.T) {
	cases := []struct {
		name   string
		v4Name string
		v6Name string
	}{
		{name: "v4_before_v6", v4Name: "aaa-v4", v6Name: "zzz-v6"},
		{name: "v6_before_v4", v4Name: "zzz-v4", v6Name: "aaa-v6"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Security: config.SecurityConfig{
					NAT: config.NATConfig{
						SourcePools: map[string]*config.NATPool{
							tc.v4Name: testPoolV4Config20636(tc.v4Name),
							tc.v6Name: testPoolV6Config20636(tc.v6Name),
						},
						NAT64: []*config.NAT64RuleSet{{
							Name:       "v6-to-v4",
							Prefix:     "64:ff9b::/96",
							SourcePool: tc.v6Name,
						}},
					},
				},
			}
			view := AppliedView{Config: cfg, Generation: 1, Available: true}

			// Valid IPv4 subscriber outside 100.64.0.0/24 must yield ErrCodeOutOfRange in both orders.
			_, lerr := LookupForward(view, "", "100.64.99.1")
			if lerr == nil || lerr.Code != ErrCodeOutOfRange {
				t.Fatalf("unscoped out-of-range v4 err = %+v, want ErrCodeOutOfRange (#20636)", lerr)
			}

			// Named wrong-family query must still yield ErrCodeMalformedInput.
			_, namedErr := LookupForward(view, tc.v6Name, "100.64.99.1")
			if namedErr == nil || namedErr.Code != ErrCodeMalformedInput {
				t.Fatalf("named wrong-family err = %+v, want ErrCodeMalformedInput", namedErr)
			}
		})
	}

	// All-incompatible control: only a v6 pool exists -> valid v4 query returns ErrCodeMalformedInput.
	v6Only := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				SourcePools: map[string]*config.NATPool{
					"only-v6": testPoolV6Config20636("only-v6"),
				},
				NAT64: []*config.NAT64RuleSet{{
					Name:       "v6-to-v4",
					Prefix:     "64:ff9b::/96",
					SourcePool: "only-v6",
				}},
			},
		},
	}
	_, allIncompatErr := LookupForward(AppliedView{Config: v6Only, Generation: 1, Available: true}, "", "100.64.0.1")
	if allIncompatErr == nil || allIncompatErr.Code != ErrCodeMalformedInput {
		t.Fatalf("all-incompatible v4 query err = %+v, want ErrCodeMalformedInput", allIncompatErr)
	}
}

// #20873: merging validated IPv4 exclusion intervals and binary-searching them
// must yield identical forward/reverse mappings for an expanded 256-host
// exclusion list versus its aligned /24 with the same merged-interval
// comparison count, while still rejecting malformed exclusion specs.
func TestDeterministicExclusionMergedBinarySearchParity_20873(t *testing.T) {
	hosts256 := make([]string, 0, 256)
	for i := 0; i < 256; i++ {
		hosts256 = append(hosts256, fmt.Sprintf("198.51.100.%d", i))
	}

	makeView := func(excludes []string) AppliedView {
		return AppliedView{
			Generation: 7,
			Available:  true,
			Config: &config.Config{
				Security: config.SecurityConfig{
					NAT: config.NATConfig{
						SourcePools: map[string]*config.NATPool{
							"cgnat": {
								Name:             "cgnat",
								Addresses:        []string{"198.51.96.0/20"},
								ExcludeAddresses: excludes,
								PortLow:          1024,
								PortHigh:         65535,
								Deterministic: &config.DeterministicNATConfig{
									BlockSize:   1024,
									HostAddress: "100.64.0.0/16",
								},
							},
						},
					},
				},
			},
		}
	}

	viewHosts := makeView(hosts256)
	viewCIDR := makeView([]string{"198.51.100.0/24"})

	var cmpHosts, cmpCIDR uint64
	t.Cleanup(func() { v4ExcludeComparisonsForTest = nil })

	v4ExcludeComparisonsForTest = &cmpHosts
	fwdHosts, errH := LookupForward(viewHosts, "cgnat", "100.64.20.5")
	if errH != nil {
		t.Fatalf("LookupForward(256 hosts): %+v", errH)
	}

	v4ExcludeComparisonsForTest = &cmpCIDR
	fwdCIDR, errC := LookupForward(viewCIDR, "cgnat", "100.64.20.5")
	v4ExcludeComparisonsForTest = nil
	if errC != nil {
		t.Fatalf("LookupForward(/24): %+v", errC)
	}

	if *fwdHosts != *fwdCIDR {
		t.Fatalf("forward mapping mismatch: 256-hosts=%+v vs /24=%+v", *fwdHosts, *fwdCIDR)
	}
	if cmpHosts != cmpCIDR {
		t.Fatalf("comparison count diverged: 256-hosts=%d vs /24=%d (want identical merged single-interval search, #20873)",
			cmpHosts, cmpCIDR)
	}
	if cmpHosts > 5000 {
		t.Fatalf("comparison count = %d, expected ~4096 (1 per host in /20), not O(A*E)", cmpHosts)
	}

	// Reverse parity check.
	revHosts, rerrH := LookupReverse(viewHosts, "cgnat", fwdHosts.ExternalIP, fwdHosts.PortLow)
	revCIDR, rerrC := LookupReverse(viewCIDR, "cgnat", fwdCIDR.ExternalIP, fwdCIDR.PortLow)
	if rerrH != nil || rerrC != nil || *revHosts != *revCIDR || revHosts.InternalHost != "100.64.20.5" {
		t.Fatalf("reverse parity failed: hosts=(%+v,%+v) cidr=(%+v,%+v)", revHosts, rerrH, revCIDR, rerrC)
	}

	// Malformed exclusion spec must still fail closed.
	badView := makeView([]string{"not-an-ip"})
	if _, berr := LookupForward(badView, "cgnat", "100.64.0.1"); berr == nil || berr.Code != ErrCodeNotDeterministic {
		t.Fatalf("malformed exclusion err = %+v, want ErrCodeNotDeterministic", berr)
	}
}
