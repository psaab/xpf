package daemon

import (
	"testing"

	"github.com/vishvananda/netlink"
)

// Regression tests for #19729 (PR40):
// Management VRF static routes must encode configured WCMP path weights into
// netlink NexthopInfo.Hops (weight-1, with omitted/1 -> Hops 0) and include
// Hops in mgmtStaticRouteKey so weight-only reversals replace installed routes
// in both IPv4 and IPv6 while repeat applies remain idempotent.
func TestMgmtStaticRoutesWCMPWeightsCreateReverseIdempotent19729(t *testing.T) {
	cases := []struct {
		name         string
		family       int
		dst          string
		gwA          string
		gwB          string
		cfg31        []string
		cfg13        []string
		cfgOmittedW3 []string
	}{
		{
			name:   "ipv4",
			family: netlink.FAMILY_V4,
			dst:    "198.51.100.0/24",
			gwA:    "192.0.2.1",
			gwB:    "192.0.2.3",
			cfg31: []string{
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24",
				"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.1 interface fxp0 weight 3",
				"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.3 interface fxp0 weight 1",
			},
			cfg13: []string{
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24",
				"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.1 interface fxp0 weight 1",
				"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.3 interface fxp0 weight 3",
			},
			cfgOmittedW3: []string{
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24",
				"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.1 interface fxp0",
				"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.3 interface fxp0 weight 3",
			},
		},
		{
			name:   "ipv6",
			family: netlink.FAMILY_V6,
			dst:    "2001:db8:200::/48",
			gwA:    "2001:db8:1::1",
			gwB:    "2001:db8:1::3",
			cfg31: []string{
				"set interfaces fxp0 unit 0 family inet6 address 2001:db8:1::2/64",
				"set routing-options rib inet6.0 static route 2001:db8:200::/48 next-hop 2001:db8:1::1 interface fxp0 weight 3",
				"set routing-options rib inet6.0 static route 2001:db8:200::/48 next-hop 2001:db8:1::3 interface fxp0 weight 1",
			},
			cfg13: []string{
				"set interfaces fxp0 unit 0 family inet6 address 2001:db8:1::2/64",
				"set routing-options rib inet6.0 static route 2001:db8:200::/48 next-hop 2001:db8:1::1 interface fxp0 weight 1",
				"set routing-options rib inet6.0 static route 2001:db8:200::/48 next-hop 2001:db8:1::3 interface fxp0 weight 3",
			},
			cfgOmittedW3: []string{
				"set interfaces fxp0 unit 0 family inet6 address 2001:db8:1::2/64",
				"set routing-options rib inet6.0 static route 2001:db8:200::/48 next-hop 2001:db8:1::1 interface fxp0",
				"set routing-options rib inet6.0 static route 2001:db8:200::/48 next-hop 2001:db8:1::3 interface fxp0 weight 3",
			},
		},
	}

	assertLegHops := func(t *testing.T, routes []netlink.Route, dst, gwA string, wantA int, gwB string, wantB int) {
		t.Helper()
		var found *netlink.Route
		for i := range routes {
			if routes[i].Dst != nil && routes[i].Dst.String() == dst {
				found = &routes[i]
				break
			}
		}
		if found == nil {
			t.Fatalf("route %s not installed; routes=%+v", dst, routes)
		}
		if len(found.MultiPath) != 2 {
			t.Fatalf("route %s multipath legs = %d, want 2", dst, len(found.MultiPath))
		}
		hopsByGW := make(map[string]int, 2)
		for _, nh := range found.MultiPath {
			hopsByGW[nh.Gw.String()] = nh.Hops
		}
		if hopsByGW[gwA] != wantA || hopsByGW[gwB] != wantB {
			t.Fatalf("route %s leg Hops = {%s:%d, %s:%d}, want {%s:%d, %s:%d}",
				dst, gwA, hopsByGW[gwA], gwB, hopsByGW[gwB], gwA, wantA, gwB, wantB)
		}
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &Daemon{}
			fake := &mgmtStaticRouteFake11449{links: map[string]int{"fxp0": 7}}
			mgmtSet := map[string]bool{"fxp0": true}

			// 1. Initial install: 3:1 -> Hops 2 and 0.
			store31 := testStoreWithSetConfig(t, tc.cfg31)
			if err := d.applyMgmtVRFStaticRoutesTo(fake, store31.ActiveConfig(), mgmtSet); err != nil {
				t.Fatalf("initial 3:1 reconcile failed: %v", err)
			}
			if len(fake.replaced) != 1 || len(fake.deleted) != 0 {
				t.Fatalf("initial 3:1 calls: replaced=%d deleted=%d, want 1/0", len(fake.replaced), len(fake.deleted))
			}
			assertLegHops(t, fake.routes, tc.dst, tc.gwA, 2, tc.gwB, 0)

			// 2. Idempotent repeat apply: zero replaces, zero deletes.
			fake.replaced = nil
			fake.deleted = nil
			if err := d.applyMgmtVRFStaticRoutesTo(fake, store31.ActiveConfig(), mgmtSet); err != nil {
				t.Fatalf("repeat 3:1 reconcile failed: %v", err)
			}
			if len(fake.replaced) != 0 || len(fake.deleted) != 0 {
				t.Fatalf("repeat 3:1 must be idempotent: replaced=%d deleted=%d", len(fake.replaced), len(fake.deleted))
			}

			// 3. Weight-only reversal 3:1 -> 1:3 (same gateways) MUST replace in place with zero deletes.
			store13 := testStoreWithSetConfig(t, tc.cfg13)
			if err := d.applyMgmtVRFStaticRoutesTo(fake, store13.ActiveConfig(), mgmtSet); err != nil {
				t.Fatalf("weight reversal 1:3 reconcile failed: %v", err)
			}
			if len(fake.replaced) != 1 || len(fake.deleted) != 0 {
				t.Fatalf("weight reversal 1:3 calls: replaced=%d deleted=%d, want 1/0", len(fake.replaced), len(fake.deleted))
			}
			assertLegHops(t, fake.routes, tc.dst, tc.gwA, 0, tc.gwB, 2)

			// 4. Omitted weight normalizes to weight 1 (Hops 0), so omitting weight on gwA matches 1:3 idempotently.
			fake.replaced = nil
			fake.deleted = nil
			storeOmitted := testStoreWithSetConfig(t, tc.cfgOmittedW3)
			if err := d.applyMgmtVRFStaticRoutesTo(fake, storeOmitted.ActiveConfig(), mgmtSet); err != nil {
				t.Fatalf("omitted-weight reconcile failed: %v", err)
			}
			if len(fake.replaced) != 0 || len(fake.deleted) != 0 {
				t.Fatalf("omitted weight should normalize to weight 1 (idempotent vs explicit weight 1): replaced=%d deleted=%d",
					len(fake.replaced), len(fake.deleted))
			}
		})
	}
}
