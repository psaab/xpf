package frr

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestBareIPv6StaticSuppressesContainedRIO20230 verifies that an IPv6 static
// route stored only in the bare StaticRoutes list (global or per-VRF)
// suppresses a more-specific learned IPv6 RA-RIO / DHCPv6 classless route (and
// a bare-block ::/0 static suppresses a DHCPv6 default), while preserving
// floating-static admission, VRF isolation, and mixed bare+inet6 deduplication
// (#20230).
func TestBareIPv6StaticSuppressesContainedRIO20230(t *testing.T) {
	m := New()

	// 1. Bare-only IPv6 /32 in StaticRoutes (Inet6StaticRoutes empty) suppresses
	//    a contained RIO /48, while a floating /32 (pref 250) does not.
	fc := &FullConfig{
		StaticRoutes: []*config.StaticRoute{
			{
				Destination: "2001:db8::/32",
				Preference:  5,
				NextHops:    []config.NextHopEntry{{Address: "2001:db8:ffff::1"}},
			},
			{
				// Floating static (preference 250 > DHCP 200) must NOT suppress.
				Destination: "2001:db9::/32",
				Preference:  250,
				NextHops:    []config.NextHopEntry{{Address: "2001:db9:ffff::1"}},
			},
		},
		Instances: []InstanceConfig{
			{
				Name:    "BLUE",
				VRFName: "vrf-BLUE",
				StaticRoutes: []*config.StaticRoute{
					{
						Destination: "2001:db8:100::/40",
						Preference:  5,
						NextHops:    []config.NextHopEntry{{Address: "2001:db8:100::1"}},
					},
				},
			},
		},
		DHCPRoutes: []DHCPRoute{
			{
				Destination: "2001:db8:1::/48",
				Gateway:     "fe80::1",
				Interface:   "ge-0-0-1",
				IsIPv6:      true,
			},
			{
				Destination: "2001:db9:1::/48",
				Gateway:     "fe80::1",
				Interface:   "ge-0-0-1",
				IsIPv6:      true,
			},
			{
				Destination: "2001:db8:100:2::/64",
				Gateway:     "fe80::2",
				Interface:   "ge-0-0-2",
				VRF:         "BLUE",
				IsIPv6:      true,
			},
			{
				// Uncovered VRF prefix outside BLUE's /40 must still be admitted.
				Destination: "2001:db8:200::/48",
				Gateway:     "fe80::2",
				Interface:   "ge-0-0-2",
				VRF:         "BLUE",
				IsIPv6:      true,
			},
		},
	}

	got := m.buildManagedSection(fc)
	if strings.Contains(got, "ipv6 route 2001:db8:1::/48 fe80::1 ge-0-0-1 200") {
		t.Errorf("bare-block IPv6 /32 failed to suppress contained RIO /48:\n%s", got)
	}
	if strings.Contains(got, "ipv6 route 2001:db8:100:2::/64 fe80::2 ge-0-0-2 200") {
		t.Errorf("VRF bare-block IPv6 /40 failed to suppress contained VRF RIO /64:\n%s", got)
	}
	if !strings.Contains(got, "ipv6 route 2001:db9:1::/48 fe80::1 ge-0-0-1 200\n") {
		t.Errorf("floating static (pref 250) must not suppress RIO /48:\n%s", got)
	}
	if !strings.Contains(got, "ipv6 route 2001:db8:200::/48 fe80::2 ge-0-0-2 200 vrf vrf-BLUE\n") {
		t.Errorf("VRF RIO outside bare-block /40 must remain admitted:\n%s", got)
	}

	// 2. Bare-block ::/0 in StaticRoutes suppresses learned DHCPv6/RA default.
	fcDefault := &FullConfig{
		StaticRoutes: []*config.StaticRoute{
			{
				Destination: "::/0",
				Preference:  5,
				NextHops:    []config.NextHopEntry{{Address: "2001:db8:ffff::2"}},
			},
		},
		DHCPRoutes: []DHCPRoute{
			{
				Gateway:   "fe80::1",
				Interface: "ge-0-0-1",
				IsIPv6:    true,
			},
		},
	}
	gotDefault := m.buildManagedSection(fcDefault)
	if strings.Contains(gotDefault, "ipv6 route ::/0 fe80::1 ge-0-0-1 200") {
		t.Errorf("bare-block IPv6 ::/0 failed to suppress DHCP/RA default:\n%s", gotDefault)
	}

	// 3. Mixed bare + Inet6StaticRoutes duplicates are deduplicated cleanly.
	fcMixed := &FullConfig{
		StaticRoutes: []*config.StaticRoute{
			{Destination: "2001:db8::/32", Preference: 5, NextHops: []config.NextHopEntry{{Address: "2001:db8::1"}}},
			{Destination: "10.0.0.0/8", Preference: 5, NextHops: []config.NextHopEntry{{Address: "192.0.2.1"}}},
		},
		Inet6StaticRoutes: []*config.StaticRoute{
			{Destination: "2001:db8::/32", Preference: 5, NextHops: []config.NextHopEntry{{Address: "2001:db8::1"}}},
		},
	}
	ops := frrClasslessOperatorPrefixes(fcMixed, DHCPRoute{Destination: "2001:db8:1::/48", IsIPv6: true})
	if len(ops) != 1 || ops[0].String() != "2001:db8::/32" {
		t.Fatalf("frrClasslessOperatorPrefixes mixed IPv6 = %v, want [2001:db8::/32]", ops)
	}
}
