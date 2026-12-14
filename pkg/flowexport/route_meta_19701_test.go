package flowexport

import (
	"net"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

// TestRouteMetaCachePopulatesNextHopAndVRF_19701 verifies #19701: the bounded
// background FIB cache populates next-hop IP and VRF table ID from the same
// RTM_GETROUTE lookup without blocking the caller on cold miss, distinguishing
// default-table (254 -> VRF 0) from non-default VRF tables.
func TestRouteMetaCachePopulatesNextHopAndVRF_19701(t *testing.T) {
	origLink := routeMasterLinkByIndex
	origRoute := routeLookupWithOptions
	t.Cleanup(func() {
		routeMasterLinkByIndex = origLink
		routeLookupWithOptions = origRoute
	})

	routeMasterLinkByIndex = func(index int) (netlink.Link, error) {
		switch index {
		case 11:
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 11, MasterIndex: 101}}, nil
		case 101:
			return &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Index: 101}, Table: 1001}, nil
		case 22:
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 22, MasterIndex: 0}}, nil
		default:
			return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: index}}, nil
		}
	}
	routeLookupWithOptions = func(dst net.IP, opts *netlink.RouteGetOptions) ([]netlink.Route, error) {
		_, pfx, _ := net.ParseCIDR("203.0.113.0/24")
		if opts != nil && opts.OifIndex == 101 {
			return []netlink.Route{{
				Dst:   pfx,
				Gw:    net.IPv4(10, 100, 1, 1),
				Table: 1001,
			}}, nil
		}
		return []netlink.Route{{
			Dst:   pfx,
			Gw:    net.IPv4(192, 0, 2, 1),
			Table: 254, // RT_TABLE_MAIN -> VRF 0
		}}, nil
	}

	done := make(chan struct{}, 4)
	c := newRouteMaskCache(time.Hour)
	c.afterPopulate = func() { done <- struct{}{} }

	dst := net.IPv4(203, 0, 113, 42)
	// Cold miss must not block and returns (nil, 0, false).
	if nh, vrf, ok := c.resolveMeta(dst, 11); ok || nh != nil || vrf != 0 {
		t.Fatalf("cold resolveMeta = (%v, %d, %v), want (nil, 0, false)", nh, vrf, ok)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("background VRF lookup timed out")
	}
	nh, vrf, ok := c.resolveMeta(dst, 11)
	if !ok || !nh.Equal(net.IPv4(10, 100, 1, 1)) || vrf != 1001 {
		t.Fatalf("warm VRF resolveMeta = (%v, %d, %v), want (10.100.1.1, 1001, true)", nh, vrf, ok)
	}

	// Default-table interface (ifindex 22 -> table 254 -> VRF 0).
	c.resolveMeta(dst, 22)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("background default lookup timed out")
	}
	nh, vrf, ok = c.resolveMeta(dst, 22)
	if !ok || !nh.Equal(net.IPv4(192, 0, 2, 1)) || vrf != 0 {
		t.Fatalf("warm main resolveMeta = (%v, %d, %v), want (192.0.2.1, 0, true)", nh, vrf, ok)
	}
}
