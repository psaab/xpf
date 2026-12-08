//go:build linux

package snmp

import (
	"errors"
	"net"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func TestBestTrapRouteCandidate(t *testing.T) {
	_, cidr24, _ := net.ParseCIDR("198.51.100.0/24")
	_, cidr0, _ := net.ParseCIDR("0.0.0.0/0")
	_, cidr64, _ := net.ParseCIDR("2001:db8:178::/64")

	t.Run("ignores non-deliverable route types", func(t *testing.T) {
		routes := []netlink.Route{
			{Type: unix.RTN_BLACKHOLE, Table: unix.RT_TABLE_MAIN, Dst: cidr24},
			{Type: unix.RTN_UNREACHABLE, Table: unix.RT_TABLE_MAIN, Dst: cidr24},
			{Type: unix.RTN_PROHIBIT, Table: unix.RT_TABLE_MAIN, Dst: cidr24},
			{Type: unix.RTN_THROW, Table: unix.RT_TABLE_MAIN, Dst: cidr24},
		}
		got := bestTrapRouteCandidate(routes, nil)
		if got.reachable {
			t.Fatalf("expected non-deliverable routes to be ignored, got %+v", got)
		}
	})

	t.Run("enforces table predicate to reject fallen-through main route for VRF", func(t *testing.T) {
		routes := []netlink.Route{
			{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Dst: cidr24},
		}
		got := bestTrapRouteCandidate(routes, func(r netlink.Route) bool {
			return r.Table == 999
		})
		if got.reachable {
			t.Fatalf("expected main-table route to be rejected for VRF table 999, got %+v", got)
		}
	})

	t.Run("handles default nil and /0 destinations and picks longest prefix", func(t *testing.T) {
		if got := bestTrapRouteCandidate([]netlink.Route{
			{Type: unix.RTN_UNICAST, Table: 999, Dst: nil},
		}, func(r netlink.Route) bool { return r.Table == 999 }); !got.reachable || got.prefixLen != 0 {
			t.Fatalf("nil Dst default route = %+v, want {reachable:true prefixLen:0}", got)
		}
		if got := bestTrapRouteCandidate([]netlink.Route{
			{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Dst: cidr0},
			{Type: unix.RTN_LOCAL, Table: unix.RT_TABLE_LOCAL, Dst: cidr64},
		}, func(r netlink.Route) bool { return r.Table != 999 }); !got.reachable || got.prefixLen != 64 {
			t.Fatalf("longest deliverable route = %+v, want {reachable:true prefixLen:64}", got)
		}
	})
}

func TestLookupTrapRoutesOSFailClosed19338(t *testing.T) {
	origLinkByName := trapLinkByNameFn
	origRouteGet := trapRouteGetFn
	t.Cleanup(func() {
		trapLinkByNameFn = origLinkByName
		trapRouteGetFn = origRouteGet
	})

	_, cidr0, _ := net.ParseCIDR("0.0.0.0/0")
	_, cidr24, _ := net.ParseCIDR("198.51.100.0/24")
	targetIP := net.ParseIP("198.51.100.2").To4()

	validVRF := &netlink.Vrf{
		LinkAttrs: netlink.LinkAttrs{Name: "vrf-mgmt", Index: 42},
		Table:     999,
	}

	t.Run("missing vrfDevice fails closed without querying main", func(t *testing.T) {
		routeCalls := 0
		trapLinkByNameFn = func(name string) (netlink.Link, error) {
			return nil, netlink.LinkNotFoundError{}
		}
		trapRouteGetFn = func(_ net.IP, _ *netlink.RouteGetOptions) ([]netlink.Route, error) {
			routeCalls++
			return []netlink.Route{{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Dst: cidr0}}, nil
		}
		mainCand, vrfCand := lookupTrapRoutesOS(targetIP, "vrf-mgmt")
		if mainCand.reachable || vrfCand.reachable {
			t.Fatalf("missing vrfDevice returned (%+v, %+v), want both unreachable (fail closed)", mainCand, vrfCand)
		}
		if routeCalls != 0 {
			t.Fatalf("expected 0 RouteGet calls when vrfDevice lookup fails, got %d", routeCalls)
		}
		if dev, reach := chooseTrapRoutingDevice("vrf-mgmt", mainCand, vrfCand); dev != "vrf-mgmt" || reach {
			t.Fatalf("chooseTrapRoutingDevice = (%q, %v), want (vrf-mgmt, false)", dev, reach)
		}
	})

	t.Run("non-VRF or zero-table link fails closed without querying main", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			link netlink.Link
		}{
			{"non-VRF link", &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "trust0", Index: 7}}},
			{"VRF with Index 0", &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-mgmt", Index: 0}, Table: 999}},
			{"VRF with Table 0", &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-mgmt", Index: 42}, Table: 0}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				routeCalls := 0
				trapLinkByNameFn = func(string) (netlink.Link, error) { return tc.link, nil }
				trapRouteGetFn = func(_ net.IP, _ *netlink.RouteGetOptions) ([]netlink.Route, error) {
					routeCalls++
					return []netlink.Route{{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Dst: cidr0}}, nil
				}
				mainCand, vrfCand := lookupTrapRoutesOS(targetIP, "vrf-mgmt")
				if mainCand.reachable || vrfCand.reachable || routeCalls != 0 {
					t.Fatalf("%s: got (%+v, %+v, routeCalls=%d), want fail-closed zeros", tc.name, mainCand, vrfCand, routeCalls)
				}
			})
		}
	})

	t.Run("non-route-miss VRF RouteGet error fails closed without querying main", func(t *testing.T) {
		for _, vrfErr := range []error{unix.EPERM, unix.ENOMEM, unix.EINVAL, errors.New("netlink timeout")} {
			mainCalls := 0
			trapLinkByNameFn = func(string) (netlink.Link, error) { return validVRF, nil }
			trapRouteGetFn = func(_ net.IP, opts *netlink.RouteGetOptions) ([]netlink.Route, error) {
				if opts != nil && opts.OifIndex == validVRF.Attrs().Index {
					return nil, vrfErr
				}
				mainCalls++
				return []netlink.Route{{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Dst: cidr0}}, nil
			}
			mainCand, vrfCand := lookupTrapRoutesOS(targetIP, "vrf-mgmt")
			if mainCand.reachable || vrfCand.reachable || mainCalls != 0 {
				t.Fatalf("vrfErr=%v: got (%+v, %+v, mainCalls=%d), want fail-closed zeros", vrfErr, mainCand, vrfCand, mainCalls)
			}
		}
	})

	t.Run("route-miss VRF errors proceed to main lookup for in-band target", func(t *testing.T) {
		for _, missErr := range []error{unix.ENETUNREACH, unix.EHOSTUNREACH, unix.ESRCH} {
			trapLinkByNameFn = func(string) (netlink.Link, error) { return validVRF, nil }
			trapRouteGetFn = func(_ net.IP, opts *netlink.RouteGetOptions) ([]netlink.Route, error) {
				if opts != nil && opts.OifIndex == validVRF.Attrs().Index {
					return nil, missErr
				}
				return []netlink.Route{{Type: unix.RTN_UNICAST, Table: unix.RT_TABLE_MAIN, Dst: cidr24}}, nil
			}
			mainCand, vrfCand := lookupTrapRoutesOS(targetIP, "vrf-mgmt")
			if !mainCand.reachable || mainCand.prefixLen != 24 || vrfCand.reachable {
				t.Fatalf("missErr=%v: got (%+v, %+v), want main /24 and unreachable VRF", missErr, mainCand, vrfCand)
			}
		}
	})
}

func TestLookupTrapZoneVRFMatchOSNumericZone19338(t *testing.T) {
	origLinkByName := trapLinkByNameFn
	origLinkByIndex := trapLinkByIndexFn
	t.Cleanup(func() {
		trapLinkByNameFn = origLinkByName
		trapLinkByIndexFn = origLinkByIndex
	})

	vrfLink := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-mgmt", Index: 10}, Table: 999}
	fxp0 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "fxp0", Index: 11, MasterIndex: 10}}
	trust0 := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "trust0", Index: 12, MasterIndex: 0}}

	byName := map[string]netlink.Link{
		"vrf-mgmt": vrfLink,
		"fxp0":     fxp0,
		"trust0":   trust0,
	}
	byIdx := map[int]netlink.Link{
		10: vrfLink,
		11: fxp0,
		12: trust0,
	}
	trapLinkByNameFn = func(name string) (netlink.Link, error) {
		if l, ok := byName[name]; ok {
			return l, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	trapLinkByIndexFn = func(idx int) (netlink.Link, error) {
		if l, ok := byIdx[idx]; ok {
			return l, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}

	for _, tc := range []struct {
		zone string
		want bool
	}{
		{"fxp0", true},
		{"11", true},
		{"vrf-mgmt", true},
		{"10", true},
		{"trust0", false},
		{"12", false},
		{"0", false},
		{"-1", false},
		{"999", false},
		{"bogus", false},
	} {
		if got := lookupTrapZoneVRFMatchOS(tc.zone, "vrf-mgmt"); got != tc.want {
			t.Fatalf("lookupTrapZoneVRFMatchOS(%q, vrf-mgmt) = %v, want %v", tc.zone, got, tc.want)
		}
	}
}
