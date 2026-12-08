//go:build linux

package snmp

import (
	"errors"
	"net"
	"strconv"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Netlink seams for deterministic Linux unit tests; production always uses
// github.com/vishvananda/netlink directly.
var (
	trapLinkByNameFn  = netlink.LinkByName
	trapLinkByIndexFn = netlink.LinkByIndex
	trapRouteGetFn    = netlink.RouteGetWithOptions
)

func isTrapRouteMissErr(err error) bool {
	return errors.Is(err, unix.ENETUNREACH) ||
		errors.Is(err, unix.EHOSTUNREACH) ||
		errors.Is(err, unix.ESRCH)
}

// lookupTrapRoutesOS queries the Linux FIB with RTM_F_FIB_MATCH for ip in both
// the default (unbound) routing context and vrfDevice's VRF routing table.
//
// Using RTM_F_FIB_MATCH runs two O(1) kernel FIB lookups (no full RTM_GETROUTE
// dump) and returns each matching FIB entry's true prefix length, owning table,
// and route type. Requiring r.Table == vrfTable on the VRF lookup ensures a
// bare VRF without an unreachable fallback rule never mistakes a fallen-through
// main-table route for a management-VRF route, while filtering to RTN_UNICAST /
// RTN_LOCAL excludes blackhole/unreachable/prohibit entries.
//
// Fail-closed invariant (#19338): when vrfDevice is configured, if vrfDevice
// cannot be resolved to a valid *netlink.Vrf with Index > 0 and Table > 0, or
// if the VRF FIB lookup returns an error other than a route miss
// (ENETUNREACH/EHOSTUNREACH/ESRCH), return two empty candidates immediately so
// chooseTrapRoutingDevice fails closed on SO_BINDTODEVICE(vrfDevice) rather
// than falling open to the main/WAN table.
func lookupTrapRoutesOS(ip net.IP, vrfDevice string) (mainCand, vrfCand trapRouteCandidate) {
	if ip == nil {
		return trapRouteCandidate{}, trapRouteCandidate{}
	}
	var vrfTable int
	if vrfDevice != "" {
		link, err := trapLinkByNameFn(vrfDevice)
		if err != nil {
			return trapRouteCandidate{}, trapRouteCandidate{}
		}
		vrf, ok := link.(*netlink.Vrf)
		if !ok || vrf == nil || vrf.Attrs() == nil || vrf.Attrs().Index <= 0 || vrf.Table == 0 {
			return trapRouteCandidate{}, trapRouteCandidate{}
		}
		vrfIfindex := vrf.Attrs().Index
		vrfTable = int(vrf.Table)

		routes, err := trapRouteGetFn(ip, &netlink.RouteGetOptions{
			OifIndex: vrfIfindex,
			FIBMatch: true,
		})
		if err != nil {
			if !isTrapRouteMissErr(err) {
				return trapRouteCandidate{}, trapRouteCandidate{}
			}
		} else {
			vrfCand = bestTrapRouteCandidate(routes, func(r netlink.Route) bool {
				return r.Table == vrfTable
			})
		}
	}

	if routes, err := trapRouteGetFn(ip, &netlink.RouteGetOptions{
		FIBMatch: true,
	}); err == nil {
		mainCand = bestTrapRouteCandidate(routes, func(r netlink.Route) bool {
			return vrfTable == 0 || r.Table != vrfTable
		})
	}
	return mainCand, vrfCand
}

func bestTrapRouteCandidate(routes []netlink.Route, acceptTable func(netlink.Route) bool) trapRouteCandidate {
	var best trapRouteCandidate
	for _, r := range routes {
		if !isDeliverableRouteType(r.Type) {
			continue
		}
		if acceptTable != nil && !acceptTable(r) {
			continue
		}
		plen := routePrefixLen(r)
		if !best.reachable || plen > best.prefixLen {
			best = trapRouteCandidate{reachable: true, prefixLen: plen}
		}
	}
	return best
}

func isDeliverableRouteType(rtType int) bool {
	return rtType == unix.RTN_UNICAST || rtType == unix.RTN_LOCAL
}

func routePrefixLen(r netlink.Route) int {
	if r.Dst == nil {
		return 0
	}
	ones, _ := r.Dst.Mask.Size()
	return ones
}

// lookupTrapZoneVRFMatchOS reports whether zone names vrfDevice itself or an
// interface (by name or RFC 4007 numeric interface index) enslaved to
// vrfDevice.
func lookupTrapZoneVRFMatchOS(zone, vrfDevice string) bool {
	if zone == "" || vrfDevice == "" {
		return false
	}
	vrfLink, err := trapLinkByNameFn(vrfDevice)
	if err != nil {
		return false
	}
	vrf, ok := vrfLink.(*netlink.Vrf)
	if !ok || vrf == nil || vrf.Attrs() == nil || vrf.Attrs().Index <= 0 {
		return false
	}
	vrfIdx := vrf.Attrs().Index
	zoneLink, err := trapLinkByNameFn(zone)
	if err != nil {
		if idx, convErr := strconv.Atoi(zone); convErr == nil && idx > 0 {
			zoneLink, err = trapLinkByIndexFn(idx)
		}
	}
	if err != nil || zoneLink == nil || zoneLink.Attrs() == nil {
		return false
	}
	return zoneLink.Attrs().Index == vrfIdx || zoneLink.Attrs().MasterIndex == vrfIdx
}
