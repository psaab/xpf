package daemon

import (
	"net/netip"
	"sort"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// hostInboundWireGuardZonePorts maps a listener to the owner zone of its
// configured outer source address, not the logical WireGuard tunnel zone.
func hostInboundWireGuardZonePorts(cfg *config.Config, views []dpuserspace.ZoneHostInboundView) map[string][]uint16 {
	if cfg == nil {
		return nil
	}
	owners := make(map[netip.Addr]string)
	ambiguous := make(map[netip.Addr]bool)
	addrs := func(zone string, values []string) {
		for _, value := range values {
			addr, err := netip.ParseAddr(value)
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if owner, ok := owners[addr]; ok && owner != zone {
				ambiguous[addr] = true
				continue
			}
			owners[addr] = zone
		}
	}
	for _, view := range views {
		addrs(view.Zone, view.V4Addrs)
		addrs(view.Zone, view.V6Addrs)
		addrs(view.Zone, view.IngressDenyV4)
		addrs(view.Zone, view.IngressDenyV6)
	}

	byZone := make(map[string]map[uint16]bool)
	addPort := func(zone string, port uint16) {
		if byZone[zone] == nil {
			byZone[zone] = make(map[uint16]bool)
		}
		byZone[zone][port] = true
	}
	isMappedOrCompatV6 := func(addr netip.Addr) bool {
		if !addr.Is6() || addr.IsUnspecified() || addr.IsLoopback() {
			return false
		}
		if addr.Is4In6() {
			return true
		}
		b := addr.As16()
		for i := 0; i < 12; i++ {
			if b[i] != 0 {
				return false
			}
		}
		return true
	}
	addTunnel := func(tc *config.TunnelConfig) {
		if tc == nil || tc.Mode != config.TunnelModeWireGuard || tc.WgListenPort == 0 {
			return
		}
		source, err := netip.ParseAddr(tc.Source)
		if err != nil || source.Zone() != "" || source.IsUnspecified() || isMappedOrCompatV6(source) {
			addPort("", tc.WgListenPort)
			return
		}
		zone, ok := owners[source]
		if !ok || ambiguous[source] || zone == "" {
			// Preserve the selected port in the global deny set without granting
			// an ingress-zone admit when its source owner is unknown.
			addPort("", tc.WgListenPort)
			return
		}
		addPort(zone, tc.WgListenPort)
	}
	for _, iface := range cfg.Interfaces.Interfaces {
		if iface == nil {
			continue
		}
		addTunnel(iface.Tunnel)
		for _, unit := range iface.Units {
			if unit != nil {
				addTunnel(unit.Tunnel)
			}
		}
	}
	if len(byZone) == 0 {
		return nil
	}
	out := make(map[string][]uint16, len(byZone))
	for zone, ports := range byZone {
		list := make([]uint16, 0, len(ports))
		for port := range ports {
			list = append(list, port)
		}
		sort.Slice(list, func(i, j int) bool { return list[i] < list[j] })
		out[zone] = list
	}
	return out
}

func hostInboundWireGuardZoneAddresses(views []dpuserspace.ZoneHostInboundView, family string) (zones []string, addresses map[string][]string, ambiguous []string) {
	owners := make(map[string]string)
	ambiguousSet := make(map[string]bool)
	for _, view := range views {
		for _, addrs := range hostInboundWireGuardAddressLists(view, family) {
			for _, addr := range addrs {
				if owner, ok := owners[addr]; ok && owner != view.Zone {
					ambiguousSet[addr] = true
					continue
				}
				owners[addr] = view.Zone
			}
		}
	}
	addresses = make(map[string][]string)
	seenZones := make(map[string]bool)
	seenAddrs := make(map[string]map[string]bool)
	for _, view := range views {
		for _, addrs := range hostInboundWireGuardAddressLists(view, family) {
			for _, addr := range addrs {
				if ambiguousSet[addr] {
					if !seenZones["\x00"+addr] {
						ambiguous = append(ambiguous, addr)
						seenZones["\x00"+addr] = true
					}
					continue
				}
				if owners[addr] != view.Zone {
					continue
				}
				if !seenZones[view.Zone] {
					zones = append(zones, view.Zone)
					seenZones[view.Zone] = true
				}
				if seenAddrs[view.Zone] == nil {
					seenAddrs[view.Zone] = make(map[string]bool)
				}
				if !seenAddrs[view.Zone][addr] {
					addresses[view.Zone] = append(addresses[view.Zone], addr)
					seenAddrs[view.Zone][addr] = true
				}
			}
		}
	}
	return zones, addresses, ambiguous
}
func hostInboundWireGuardAddressLists(view dpuserspace.ZoneHostInboundView, family string) [2][]string {
	if family == "ip6" {
		return [2][]string{view.V6Addrs, view.IngressDenyV6}
	}
	return [2][]string{view.V4Addrs, view.IngressDenyV4}
}

func hostInboundWireGuardZoneIngress(views []dpuserspace.ZoneHostInboundView) map[string]xnft.HostInboundWGIngress {
	return xnft.HostInboundWGIngressByZone(toNftViews(views))
}

func hostInboundWGIntersectPorts(ports, listenPorts []uint16) []uint16 {
	allowed := make(map[uint16]bool, len(ports))
	for _, port := range ports {
		allowed[port] = true
	}
	var out []uint16
	for _, port := range listenPorts {
		if allowed[port] {
			out = append(out, port)
		}
	}
	return out
}

func hostInboundWGSubtractPorts(listenPorts, allowedPorts []uint16) []uint16 {
	allowed := make(map[uint16]bool, len(allowedPorts))
	for _, port := range allowedPorts {
		allowed[port] = true
	}
	var out []uint16
	for _, port := range listenPorts {
		if !allowed[port] {
			out = append(out, port)
		}
	}
	return out
}

func hostInboundWGAmbiguousAddresses(views []dpuserspace.ZoneHostInboundView, family string) []string {
	_, _, ambiguous := hostInboundWireGuardZoneAddresses(views, family)
	return ambiguous
}

// emitHostInboundWireGuardMismatchDrops runs before broad conntrack replies and
// service accepts. Only a selected port arriving on the outer-source owner
// zone's ingress and targeting that unique same-zone address escapes these
// counted guards. Trusted reinjection does not prove listener ownership, so it
// is subject to the same mismatch drops as physical ingress.
func emitHostInboundWireGuardMismatchDrops(rules *[]string, views []dpuserspace.ZoneHostInboundView, unzoned []string, family string, listenPorts []uint16, zonePorts map[string][]uint16) {
	if len(listenPorts) == 0 {
		return
	}
	zones, addresses, ambiguous := hostInboundWireGuardZoneAddresses(views, family)
	ingress := hostInboundWireGuardZoneIngress(views)
	for _, zone := range zones {
		addrs := addresses[zone]
		if len(addrs) == 0 {
			continue
		}
		allowed := hostInboundWGIntersectPorts(zonePorts[zone], listenPorts)
		cn := xnft.HostInboundDenyCounterName(zone, family)
		zoneIngress := ingress[zone]
		devices := zoneIngress.IIFNames()
		if len(allowed) == 0 || len(devices) == 0 {
			scope := family + " daddr " + nftAddrSet(addrs) + " udp dport " + renderWireGuardPortSpec(listenPorts)
			*rules = append(*rules, "    "+scope+" counter name \""+cn+"\" drop")
			continue
		}
		if disallowed := hostInboundWGSubtractPorts(listenPorts, allowed); len(disallowed) > 0 {
			scope := family + " daddr " + nftAddrSet(addrs) + " udp dport " + renderWireGuardPortSpec(disallowed)
			*rules = append(*rules, "    "+scope+" counter name \""+cn+"\" drop")
		}
		scope := "iifname != " + nftIifnameSet(devices) + " " + family + " daddr " + nftAddrSet(addrs) +
			" udp dport " + renderWireGuardPortSpec(allowed)
		*rules = append(*rules, "    "+scope+" counter name \""+cn+"\" drop")
		for _, vrf := range zoneIngress.VRF {
			scope := "iifname " + nftIifnameSet([]string{vrf.Master}) + " meta sdifname != " +
				nftIifnameSet(vrf.Slaves) + " " + family + " daddr " + nftAddrSet(addrs) +
				" udp dport " + renderWireGuardPortSpec(allowed)
			*rules = append(*rules, "    "+scope+" counter name \""+cn+"\" drop")
		}
	}
	if len(ambiguous) > 0 {
		cn := xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, family)
		scope := family + " daddr " + nftAddrSet(ambiguous) + " udp dport " + renderWireGuardPortSpec(listenPorts)
		*rules = append(*rules, "    "+scope+" counter name \""+cn+"\" drop")
	}
	if len(unzoned) > 0 {
		cn := xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, family)
		scope := family + " daddr " + nftAddrSet(unzoned) + " udp dport " + renderWireGuardPortSpec(listenPorts)
		*rules = append(*rules, "    "+scope+" counter name \""+cn+"\" drop")
	}
}

func emitHostInboundWireGuardIngressAccepts(rules *[]string, views []dpuserspace.ZoneHostInboundView, family string, listenPorts []uint16, zonePorts map[string][]uint16) {
	if len(listenPorts) == 0 {
		return
	}
	zones, addresses, _ := hostInboundWireGuardZoneAddresses(views, family)
	ingress := hostInboundWireGuardZoneIngress(views)
	for _, zone := range zones {
		allowed := hostInboundWGIntersectPorts(zonePorts[zone], listenPorts)
		if len(allowed) == 0 || len(addresses[zone]) == 0 {
			continue
		}
		emitHostInboundWGIngressAccepts(rules, ingress[zone], family, addresses[zone], allowed)
	}
}

func emitHostInboundWGIngressAccepts(rules *[]string, ingress xnft.HostInboundWGIngress, family string, addresses []string, ports []uint16) {
	if len(addresses) == 0 || len(ports) == 0 {
		return
	}
	if len(ingress.Direct) > 0 {
		scope := "iifname " + nftIifnameSet(ingress.Direct) + " " + family + " daddr " + nftAddrSet(addresses)
		*rules = append(*rules, "    "+scope+" udp dport "+renderWireGuardPortSpec(ports)+" accept")
	}
	for _, vrf := range ingress.VRF {
		scope := "iifname " + nftIifnameSet([]string{vrf.Master}) + " meta sdifname " +
			nftIifnameSet(vrf.Slaves) + " " + family + " daddr " + nftAddrSet(addresses)
		*rules = append(*rules, "    "+scope+" udp dport "+renderWireGuardPortSpec(ports)+" accept")
	}
}

func hostInboundDirectIngressNetdevs(v dpuserspace.ZoneHostInboundView) []string {
	if len(v.IngressVRFScopes) == 0 {
		return v.IngressNetdevs
	}
	vrfMasters := make(map[string]bool, len(v.IngressVRFScopes))
	for _, scope := range v.IngressVRFScopes {
		vrfMasters[scope.Master] = true
	}
	direct := make([]string, 0, len(v.IngressNetdevs))
	for _, netdev := range v.IngressNetdevs {
		if !vrfMasters[netdev] {
			direct = append(direct, netdev)
		}
	}
	return direct
}

func hostInboundVRFIngressPrefix(master string, slaves []string) string {
	return "iifname " + nftIifnameSet([]string{master}) +
		" meta sdifname " + nftIifnameSet(slaves) + " "
}

// hostInboundIngressDestinations returns, per family, every firewall-local
// address the host-inbound chain must judge: each view's addresses — including
// withheld lifeline-shared ingress-deny values (#12229) — then the
// addressed-but-unzoned ones (#4420), first-seen order, no duplicates. It is
// used by unzoned, ambiguous, and per-zone ingress guards.
func hostInboundIngressDestinations(views []dpuserspace.ZoneHostInboundView, unzonedV4, unzonedV6 []string) (v4, v6 []string) {
	seen4, seen6 := map[string]bool{}, map[string]bool{}
	add := func(out *[]string, seen map[string]bool, addrs []string) {
		for _, a := range addrs {
			if !seen[a] {
				seen[a] = true
				*out = append(*out, a)
			}
		}
	}
	for _, v := range views {
		add(&v4, seen4, v.V4Addrs)
		add(&v6, seen6, v.V6Addrs)
		add(&v4, seen4, v.IngressDenyV4)
		add(&v6, seen6, v.IngressDenyV6)
	}
	add(&v4, seen4, unzonedV4)
	add(&v6, seen6, unzonedV6)
	return v4, v6
}

func hostInboundZoneIngressDestinations(views []dpuserspace.ZoneHostInboundView) (v4, v6 []string) {
	return hostInboundIngressDestinations(views, nil, nil)
}

// hostInboundEmitsIngressDrop reports whether emitHostInboundZoneIngress emits a
// catch-all drop for the view in a family. The counter pre-pass consults it, so
// the chain never references a counter the table did not declare.
func hostInboundEmitsIngressDrop(v dpuserspace.ZoneHostInboundView, dests []string) bool {
	return (len(hostInboundDirectIngressNetdevs(v)) > 0 || len(v.IngressVRFScopes) > 0) &&
		hostInboundEmitsDrop(v, dests)
}

// hostInboundEmitsLinkLocalIngressDrop reports whether
// emitHostInboundZoneLinkLocalIngress emits a counted catch-all drop (#19269).
func hostInboundEmitsLinkLocalIngressDrop(v dpuserspace.ZoneHostInboundView) bool {
	return (len(hostInboundDirectIngressNetdevs(v)) > 0 || len(v.IngressVRFScopes) > 0) &&
		!hostInboundAllowsAll(v)
}

// hostInboundAmbiguousIngressNetdevs returns the builder's single, sorted list
// of effective netdevs claimed by multiple zone views. The builder attaches
// this list to one view only, rather than duplicating its global guard.
func hostInboundAmbiguousIngressNetdevs(views []dpuserspace.ZoneHostInboundView) []string {
	for _, v := range views {
		if len(v.IngressDenyNetdevs) > 0 {
			return v.IngressDenyNetdevs
		}
	}
	return nil
}

func hostInboundEmitsAmbiguousIngressDrop(views []dpuserspace.ZoneHostInboundView, dests []string) bool {
	return len(hostInboundAmbiguousIngressNetdevs(views)) > 0 && len(dests) > 0
}

func hostInboundEmitsUnzonedIngressDrop(netdevs, dests []string) bool {
	return len(netdevs) > 0 && len(dests) > 0
}

// emitHostInboundZoneIngress emits the #9637 ingress-zone rules for one view
// and family. Normal rules use the view's service and protocol matches, its
// per-zone deny counter, and every judged local address (including withheld
// lifeline-shared values). Unzoned destinations are denied later by their
// catch-all rather than admitted by an unrelated ingress zone. Ambiguous
// netdevs are handled separately after their address-owner service admits.
//
// Junos admits host-inbound traffic by the zone of the interface it arrives on.
// The destination-address rules alone judged a packet by the zone that owns the
// address it names. A client on a zone that denies ssh could therefore reach ssh
// on another zone's address, and a zone that admits ssh was refused on another
// zone's address. #9637 measured the refusal on the loss cluster.
func emitHostInboundZoneIngress(rules *[]string, v dpuserspace.ZoneHostInboundView, family string, dests []string) {
	if len(dests) == 0 {
		return
	}
	direct := hostInboundDirectIngressNetdevs(v)
	if len(direct) > 0 {
		emitHostInboundZoneIngressScope(rules, v, "iifname "+nftIifnameSet(direct)+" ", family, dests)
	}
	for _, scope := range v.IngressVRFScopes {
		if scope.Master == "" || len(scope.Slaves) == 0 {
			continue
		}
		emitHostInboundZoneIngressScope(rules, v, hostInboundVRFIngressPrefix(scope.Master, scope.Slaves), family, dests)
	}
}

// emitHostInboundZoneLinkLocalIngress mirrors
// emitHostInboundZoneLinkLocalIngressNetlink (#19269): enforces the view's
// exact host-inbound policy against IPv6 link-local destinations (fe80::/10)
// on every direct and VRF ingress owned by the view (including VRF
// member-iifname twins, #16861).
func emitHostInboundZoneLinkLocalIngress(rules *[]string, v dpuserspace.ZoneHostInboundView) {
	linkLocal := []string{"fe80::/10"}
	direct := hostInboundDirectIngressNetdevs(v)
	if len(direct) > 0 {
		emitHostInboundZoneIngressScope(rules, v, "iifname "+nftIifnameSet(direct)+" ", "ip6", linkLocal)
	}
	for _, scope := range v.IngressVRFScopes {
		if scope.Master == "" || len(scope.Slaves) == 0 {
			continue
		}
		emitHostInboundZoneIngressScope(rules, v, hostInboundVRFIngressPrefix(scope.Master, scope.Slaves), "ip6", linkLocal)
		emitHostInboundZoneIngressScope(rules, v, "iifname "+nftIifnameSet(scope.Slaves)+" ", "ip6", linkLocal)
	}
}

func emitHostInboundZoneIngressScope(rules *[]string, v dpuserspace.ZoneHostInboundView, prefix, family string, dests []string) {
	scope := prefix + family + " daddr " + nftAddrSet(dests)
	if hostInboundAllowsAll(v) {
		*rules = append(*rules, "    "+scope+" accept")
		return
	}
	for _, m := range hostInboundMatchSet(v, family) {
		*rules = append(*rules, "    "+scope+" "+m.match+" "+m.action)
	}
	cn := xnft.HostInboundDenyCounterName(v.Zone, family)
	*rules = append(*rules, "    "+scope+" counter name \""+cn+"\" drop")
}

// emitHostInboundAmbiguousIngressAccepts applies each address owner's host
// services to an ambiguous effective netdev. WireGuard is deliberately absent:
// its exact ingress cannot be established on an ambiguous interface, and the
// earlier selected-port guard drops it before these broad accepts.
func emitHostInboundAmbiguousIngressAccepts(rules *[]string, views []dpuserspace.ZoneHostInboundView, family string) {
	netdevs := hostInboundAmbiguousIngressNetdevs(views)
	if len(netdevs) == 0 {
		return
	}
	for _, v := range views {
		addrs := v.V4Addrs
		if family == "ip6" {
			addrs = v.V6Addrs
		}
		if len(addrs) == 0 {
			continue
		}
		scope := "iifname " + nftIifnameSet(netdevs) + " " + family + " daddr " + nftAddrSet(addrs)
		if hostInboundAllowsAll(v) {
			*rules = append(*rules, "    "+scope+" accept")
			continue
		}
		for _, m := range hostInboundMatchSet(v, family) {
			*rules = append(*rules, "    "+scope+" "+m.match+" "+m.action)
		}
	}
}

// hostInboundAmbiguousLifelineVRFSlaves returns the sorted, deduplicated
// lifeline slave names belonging to any VRF master present in the ambiguous
// ingress list. Ambiguous drops match by iifname (which holds the VRF master
// for enslaved ingress), so excluding these slaves via `meta sdifname != ...`
// preserves lifeline co-members of an ambiguous VRF (#18767 O1).
func hostInboundAmbiguousLifelineVRFSlaves(views []dpuserspace.ZoneHostInboundView, ambiguous []string) []string {
	if len(ambiguous) == 0 {
		return nil
	}
	ambigSet := make(map[string]bool, len(ambiguous))
	for _, name := range ambiguous {
		ambigSet[name] = true
	}
	seen := map[string]bool{}
	var out []string
	for _, v := range views {
		for _, scope := range v.LifelineVRFScopes {
			if !ambigSet[scope.Master] {
				continue
			}
			for _, slave := range scope.Slaves {
				if slave == "" || seen[slave] {
					continue
				}
				seen[slave] = true
				out = append(out, slave)
			}
		}
	}
	sort.Strings(out)
	return out
}

func hostInboundAmbiguousIngressPrefix(ambiguous, lifelineSlaves []string) string {
	prefix := "iifname " + nftIifnameSet(ambiguous) + " "
	if len(lifelineSlaves) > 0 {
		prefix += "meta sdifname != " + nftIifnameSet(lifelineSlaves) + " "
	}
	return prefix
}

// emitHostInboundAmbiguousIngressDrop fails closed for unmatched traffic on an
// ambiguous effective netdev. The junos-host counter is shared with unzoned
// drops because neither case has a uniquely attributable source zone.
func emitHostInboundAmbiguousIngressDrop(rules *[]string, views []dpuserspace.ZoneHostInboundView, family string, dests []string) {
	netdevs := hostInboundAmbiguousIngressNetdevs(views)
	if len(netdevs) == 0 || len(dests) == 0 {
		return
	}
	lifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, netdevs)
	cn := xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, family)
	scope := hostInboundAmbiguousIngressPrefix(netdevs, lifelineSlaves) + family + " daddr " + nftAddrSet(dests)
	*rules = append(*rules, "    "+scope+" counter name \""+cn+"\" drop")
}

// emitHostInboundUnzonedIngressDrop denies configured unzoned physical ingress
// before the residual established accept and destination-only zone fallback.
// Non-physical reinjection devices are intentionally absent from netdevs.
func emitHostInboundUnzonedIngressDrop(rules *[]string, netdevs []string, family string, dests []string) {
	if !hostInboundEmitsUnzonedIngressDrop(netdevs, dests) {
		return
	}
	cn := xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, family)
	scope := "iifname " + nftIifnameSet(netdevs) + " " + family + " daddr " + nftAddrSet(dests)
	*rules = append(*rules, "    "+scope+" counter name \""+cn+"\" drop")
}

// emitHostInboundUnzonedVRFIngressDrop uses the slave name visible through
// meta sdifname before any zone rule scoped to the shared LOCAL_IN master,
// plus an iifname twin for NDISC (which presents member iifname, sdif unset,
// #18767 F1).
func emitHostInboundUnzonedVRFIngressDrop(rules *[]string, slaves []string, family string, dests []string) {
	if !hostInboundEmitsUnzonedIngressDrop(slaves, dests) {
		return
	}
	cn := xnft.HostInboundDenyCounterName(dpuserspace.UnzonedHostInboundZoneLabel, family)
	scope := "meta sdifname " + nftIifnameSet(slaves) + " " + family + " daddr " + nftAddrSet(dests)
	*rules = append(*rules, "    "+scope+" counter name \""+cn+"\" drop")
	iifScope := "iifname " + nftIifnameSet(slaves) + " " + family + " daddr " + nftAddrSet(dests)
	*rules = append(*rules, "    "+iifScope+" counter name \""+cn+"\" drop")
}
