package daemon

import (
	"fmt"
	"log/slog"
	"net/netip"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// mgmtVRFNeedsOperatorInventory reports whether active management leases need
// a same-table route inventory for static default/classless precedence and
// dynamic classless coverage.
func mgmtVRFNeedsOperatorInventory(leases []*dhcp.Lease, mgmtSet map[string]bool) bool {
	for _, lease := range leases {
		if mgmtSet[lease.Interface] &&
			(lease.Gateway.IsValid() || len(lease.ClasslessRoutes) > 0) {
			return true
		}
	}
	return false
}

func mgmtVRFNeedsControlFabricInventory(leases []*dhcp.Lease, mgmtSet map[string]bool) bool {
	for _, lease := range leases {
		if mgmtSet[lease.Interface] && len(lease.ClasslessRoutes) > 0 {
			return true
		}
	}
	return false
}

func mgmtVRFControlFabricInterfaces(cfg *config.Config, mgmtSet map[string]bool) []string {
	if cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	cluster := cfg.Chassis.Cluster
	configured := [...]string{
		cluster.ControlInterface,
		cluster.FabricInterface,
		cluster.Fabric1Interface,
	}
	seen := make(map[string]struct{}, len(configured))
	interfaces := make([]string, 0, len(configured))
	for _, name := range configured {
		if name == "" {
			continue
		}
		// #16806/#15944 H23-02 residual: resolve via cfg, not LinuxIfName —
		// LinuxIfName only converts "/", so "em0.0" never matched mgmtSet
		// {em0} and the #11362 fence had no control/fabric links.
		name = cfg.ResolveKernelIfName(name)
		if name == "" || !mgmtSet[name] {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		interfaces = append(interfaces, name)
	}
	return interfaces
}

func mgmtVRFControlFabricLinkIndexes(
	nlh mgmtRouteProgrammer,
	interfaces []string,
) (map[int]string, error) {
	if len(interfaces) == 0 {
		return nil, nil
	}
	linkNames := make(map[int]string, len(interfaces))
	for _, name := range interfaces {
		link, err := nlh.LinkByName(name)
		if err != nil {
			return nil, fmt.Errorf("lookup %s: %w", name, err)
		}
		attrs := link.Attrs()
		if attrs == nil || attrs.Index <= 0 {
			return nil, fmt.Errorf("lookup %s: invalid link index", name)
		}
		linkNames[attrs.Index] = name
	}
	return linkNames, nil
}

// mgmtVRFRouteInventory keeps operator statics as the authority for DHCP
// precedence (#9943), and returns dynamic RIB routes as classless-route
// coverage evidence (#11426). Static authority is RTPROT_STATIC plus the
// multipath management statics xpf stamps with
// config.ManagementVRFMultipathStaticProtocol, so an ECMP static carries the
// same precedence as its single-path form (#12539). Management connected
// kernel prefixes remain a separate fence, with configured cluster
// control/fabric connected routes returned separately for the
// non-overridable fence (#11362). xpf-owned RTPROT_DHCP routes are never used
// as suppression evidence.
func mgmtVRFRouteInventory(
	nlh mgmtRouteReconciler,
	family int,
	controlFabricLinks map[int]string,
) ([]netlink.Route, []netlink.Route, []netlink.Route, []netip.Prefix, error) {
	routes, err := nlh.RouteListFiltered(family, &netlink.Route{
		Table: mgmtVRFTableID,
	}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	operators := make([]netlink.Route, 0, len(routes))
	dynamic := make([]netlink.Route, 0, len(routes))
	controlFabricConnected := make([]netlink.Route, 0, len(controlFabricLinks))
	connectedPrefixes := make([]netip.Prefix, 0)
	for _, route := range routes {
		if route.Protocol == unix.RTPROT_DHCP {
			continue
		}
		if route.Protocol == unix.RTPROT_KERNEL {
			if mgmtRouteIsConnected(route, family) {
				if prefix, ok := mgmtRoutePrefix(route, family); ok {
					connectedPrefixes = append(connectedPrefixes, prefix)
				}
				if _, protected := controlFabricLinks[route.LinkIndex]; protected {
					controlFabricConnected = append(controlFabricConnected, route)
				}
			}
			continue
		}
		if route.Protocol == unix.RTPROT_STATIC ||
			route.Protocol == config.ManagementVRFMultipathStaticProtocol {
			operators = append(operators, route)
			continue
		}
		if mgmtRouteIsDynamicProtocol(route.Protocol) {
			dynamic = append(dynamic, route)
			continue
		}
		slog.Warn("SECURITY: ignoring non-static management-VRF route for "+
			"DHCP precedence (#9943)",
			"destination", mgmtRoutePrefixString(route, family),
			"protocol", route.Protocol, "table", mgmtVRFTableID)
	}
	return operators, dynamic, controlFabricConnected, connectedPrefixes, nil
}

// mgmtRouteIsConnected recognizes the kernel's directly-connected route shape.
// IPv4 connected routes use link scope; Linux lists IPv6 connected routes with
// universe scope, so accepting only SCOPE_LINK silently misses the live v6 RIB.
func mgmtRouteIsConnected(route netlink.Route, family int) bool {
	if route.Protocol != unix.RTPROT_KERNEL || route.Dst == nil || route.Gw != nil {
		return false
	}
	if route.Scope == netlink.SCOPE_LINK {
		return true
	}
	return family == netlink.FAMILY_V6 && route.Scope == netlink.SCOPE_UNIVERSE
}

func mgmtRouteIsDynamicProtocol(protocol netlink.RouteProtocol) bool {
	switch protocol {
	case unix.RTPROT_BGP, unix.RTPROT_ISIS, unix.RTPROT_OSPF, unix.RTPROT_RIP:
		return true
	default:
		return false
	}
}

func mgmtRoutePrefixString(route netlink.Route, family int) string {
	if prefix, ok := mgmtRoutePrefix(route, family); ok {
		return prefix.String()
	}
	return "<invalid>"
}

func mgmtRoutePrefix(route netlink.Route, family int) (netip.Prefix, bool) {
	if route.Dst == nil {
		if family == netlink.FAMILY_V6 {
			return netip.PrefixFrom(netip.IPv6Unspecified(), 0), true
		}
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	addr, ok := netip.AddrFromSlice(route.Dst.IP)
	if !ok || (family == netlink.FAMILY_V4 && !addr.Is4()) ||
		(family == netlink.FAMILY_V6 && addr.Is4()) {
		return netip.Prefix{}, false
	}
	ones, bits := route.Dst.Mask.Size()
	if bits != addr.BitLen() {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, ones).Masked(), true
}

const (
	unlimitedRoutePriority = -1
	dhcpRoutePriorityLimit = 200
)

// mgmtRouteCoveringPrefix returns the most-specific route that contains a
// learned prefix. Only a route at least as broad as the learned prefix can
// override it; a broader learned route does not override a more-specific route
// and remains necessary for uncovered addresses.
func mgmtRouteCoveringPrefix(
	learned netip.Prefix,
	routes []netlink.Route,
	family int,
) (netip.Prefix, netlink.Route, bool) {
	return mgmtRouteCoveringPrefixAtPriority(learned, routes, family, unlimitedRoutePriority)
}

func mgmtRouteCoveringPrefixAtPriority(
	learned netip.Prefix,
	routes []netlink.Route,
	family int,
	maxPriority int,
) (netip.Prefix, netlink.Route, bool) {
	var bestPrefix netip.Prefix
	var bestRoute netlink.Route
	found := false
	for _, route := range routes {
		if maxPriority >= 0 && route.Priority > maxPriority {
			continue
		}
		prefix, ok := mgmtRoutePrefix(route, family)
		if !ok || !dhcp.ClasslessPrefixCovers(prefix, learned, false) {
			continue
		}
		if !found || prefix.Bits() > bestPrefix.Bits() {
			bestPrefix, bestRoute, found = prefix, route, true
		}
	}
	return bestPrefix, bestRoute, found
}

// mgmtRouteCoveredByOperator only lets an operator route at Priority <= 200
// suppress a DHCP route. A higher-priority value loses to DHCP and must not
// remove that fallback from the management table.
func mgmtRouteCoveredByOperator(learned netip.Prefix, operators []netlink.Route, family int) string {
	if prefix, _, ok := mgmtRouteCoveringPrefixAtPriority(
		learned, operators, family, dhcpRoutePriorityLimit,
	); ok {
		return prefix.String()
	}
	return ""
}

type mgmtVRFClasslessMeta struct {
	fencedIfaces  map[netip.Prefix]string
	dynamicProtos map[netip.Prefix]netlink.RouteProtocol
}

func (m mgmtVRFClasslessMeta) fencedInterface(p netip.Prefix) string {
	return m.fencedIfaces[p]
}

func (m mgmtVRFClasslessMeta) dynamicProtocol(p netip.Prefix) any {
	if proto, ok := m.dynamicProtos[p]; ok {
		return proto
	}
	return nil
}

// mgmtVRFClasslessAdmitFacts projects live management-VRF netlink and address
// inventories into the backend-independent admission facts evaluated by
// pkg/dhcp.EvaluateClasslessAdmit (#17329).
func mgmtVRFClasslessAdmitFacts(
	learned netip.Prefix,
	family int,
	controlFabricInventoryErr error,
	controlConnected []netlink.Route,
	controlFabricLinks map[int]string,
	connectedPrefixes []netip.Prefix,
	operatorInventoryErr error,
	operators []netlink.Route,
	dynamicRoutes []netlink.Route,
) (dhcp.ClasslessAdmitFacts, mgmtVRFClasslessMeta) {
	facts := dhcp.ClasslessAdmitFacts{
		Learned:            learned,
		FencedInventoryErr: controlFabricInventoryErr,
		Connected:          connectedPrefixes,
		InventoryErr:       operatorInventoryErr,
	}
	meta := mgmtVRFClasslessMeta{}
	if len(controlConnected) > 0 {
		facts.Fenced = make([]netip.Prefix, 0, len(controlConnected))
		meta.fencedIfaces = make(map[netip.Prefix]string, len(controlConnected))
		for _, route := range controlConnected {
			if prefix, ok := mgmtRoutePrefix(route, family); ok {
				facts.Fenced = append(facts.Fenced, prefix)
				if _, seen := meta.fencedIfaces[prefix]; !seen {
					meta.fencedIfaces[prefix] = controlFabricLinks[route.LinkIndex]
				}
			}
		}
	}
	if operatorInventoryErr == nil && len(operators) > 0 {
		facts.Operators = make([]netip.Prefix, 0, len(operators))
		for _, route := range operators {
			if route.Priority > dhcpRoutePriorityLimit {
				continue
			}
			if prefix, ok := mgmtRoutePrefix(route, family); ok {
				facts.Operators = append(facts.Operators, prefix)
			}
		}
	}
	if len(dynamicRoutes) > 0 {
		facts.Dynamic = make([]netip.Prefix, 0, len(dynamicRoutes))
		meta.dynamicProtos = make(map[netip.Prefix]netlink.RouteProtocol, len(dynamicRoutes))
		for _, route := range dynamicRoutes {
			if prefix, ok := mgmtRoutePrefix(route, family); ok {
				facts.Dynamic = append(facts.Dynamic, prefix)
				if _, seen := meta.dynamicProtos[prefix]; !seen {
					meta.dynamicProtos[prefix] = route.Protocol
				}
			}
		}
	}
	return facts, meta
}
