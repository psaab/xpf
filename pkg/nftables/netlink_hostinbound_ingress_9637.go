package nftables

import "sort"

// hostInboundIngressDestinations mirrors the daemon oracle's helper of the same
// name: every judged firewall-local address per family (each view's, including
// withheld lifeline-shared ingress-deny values, then the unzoned ones),
// first-seen order, no duplicates (#9637, #12229). It feeds the unzoned,
// ambiguous, and per-zone ingress guards.
func hostInboundIngressDestinations(views []HostInboundZoneView, unzonedV4, unzonedV6 []string) (v4, v6 []string) {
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

func hostInboundZoneIngressDestinations(views []HostInboundZoneView) (v4, v6 []string) {
	return hostInboundIngressDestinations(views, nil, nil)
}

func hostInboundDirectIngressNetdevs(v HostInboundZoneView) []string {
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

// hostInboundEmitsIngressDrop mirrors the oracle's predicate: the ingress-zone
// rules for a family end in a catch-all drop.
func hostInboundEmitsIngressDrop(v HostInboundZoneView, dests []string) bool {
	return (len(hostInboundDirectIngressNetdevs(v)) > 0 || len(v.IngressVRFScopes) > 0) &&
		hostInboundEmitsDrop(v, dests)
}

// hostInboundEmitsLinkLocalIngressDrop reports whether the view emits a
// counted catch-all drop for IPv6 link-local destinations on its ingress scope
// (#19269).
func hostInboundEmitsLinkLocalIngressDrop(v HostInboundZoneView) bool {
	return (len(hostInboundDirectIngressNetdevs(v)) > 0 || len(v.IngressVRFScopes) > 0) &&
		!hostInboundAllowsAll(v)
}

func hostInboundWGGuardEmits(addrs []string, listenPorts []uint16) bool {
	return len(addrs) > 0 && len(listenPorts) > 0
}

func hostInboundWGAddressesForFamily(v HostInboundZoneView, f nlFamily) (addresses, ingressDeny []string) {
	if f == famV6 {
		return v.V6Addrs, v.IngressDenyV6
	}
	return v.V4Addrs, v.IngressDenyV4
}
func hostInboundWGZoneAddresses(views []HostInboundZoneView, f nlFamily) (zones []string, addresses map[string][]string, ambiguous []string) {
	owners := make(map[string]string)
	ambiguousSet := make(map[string]bool)
	for _, view := range views {
		addrs, denied := hostInboundWGAddressesForFamily(view, f)
		for _, list := range [2][]string{addrs, denied} {
			for _, addr := range list {
				if owner, ok := owners[addr]; ok && owner != view.Zone {
					ambiguousSet[addr] = true
					continue
				}
				owners[addr] = view.Zone
			}
		}
	}
	addresses = make(map[string][]string)
	seenZones, seenAmbiguous := map[string]bool{}, map[string]bool{}
	seenAddrs := make(map[string]map[string]bool)
	for _, view := range views {
		addrs, denied := hostInboundWGAddressesForFamily(view, f)
		for _, list := range [2][]string{addrs, denied} {
			for _, addr := range list {
				if ambiguousSet[addr] {
					if !seenAmbiguous[addr] {
						ambiguous = append(ambiguous, addr)
						seenAmbiguous[addr] = true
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

// HostInboundWGVRFIngressScope is one master and its admitted WG listener members.
type HostInboundWGVRFIngressScope struct {
	Master string
	Slaves []string
}

// HostInboundWGIngress carries the direct and member-scoped ingress admitted
// for a zone's owner-address WireGuard listener.
type HostInboundWGIngress struct {
	Direct []string
	VRF    []HostInboundWGVRFIngressScope
}

// HostInboundWGIngressByZone coalesces ingress scopes across a zone's views.
// LOCAL_IN's master-only name is paired with its exact member set for VRF input.
func HostInboundWGIngressByZone(views []HostInboundZoneView) map[string]HostInboundWGIngress {
	out := make(map[string]HostInboundWGIngress)
	seenDirect := make(map[string]map[string]bool)
	for _, view := range views {
		scope := out[view.Zone]
		for _, device := range hostInboundDirectIngressNetdevs(view) {
			if seenDirect[view.Zone] == nil {
				seenDirect[view.Zone] = make(map[string]bool)
			}
			if !seenDirect[view.Zone][device] {
				scope.Direct = append(scope.Direct, device)
				seenDirect[view.Zone][device] = true
			}
		}
		for _, vrf := range view.IngressVRFScopes {
			if vrf.Master == "" || len(vrf.Slaves) == 0 {
				continue
			}
			index := -1
			for i := range scope.VRF {
				if scope.VRF[i].Master == vrf.Master {
					index = i
					break
				}
			}
			if index < 0 {
				scope.VRF = append(scope.VRF, HostInboundWGVRFIngressScope{Master: vrf.Master})
				index = len(scope.VRF) - 1
			}
			for _, slave := range vrf.Slaves {
				found := false
				for _, existing := range scope.VRF[index].Slaves {
					if existing == slave {
						found = true
						break
					}
				}
				if !found {
					scope.VRF[index].Slaves = append(scope.VRF[index].Slaves, slave)
				}
			}
		}
		out[view.Zone] = scope
	}
	return out
}

// IIFNames returns every LOCAL_IN master/direct netdev in this ingress scope.
func (ingress HostInboundWGIngress) IIFNames() []string {
	names := append([]string(nil), ingress.Direct...)
	for _, scope := range ingress.VRF {
		names = append(names, scope.Master)
	}
	return names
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

func hostInboundWGAmbiguousAddresses(views []HostInboundZoneView, f nlFamily) []string {
	_, _, ambiguous := hostInboundWGZoneAddresses(views, f)
	return ambiguous
}

func emitHostInboundWireGuardMismatchDropsNetlink(p *nlPlan, views []HostInboundZoneView, unzoned []string, f nlFamily, listenPorts []uint16, zonePorts map[string][]uint16) {
	if len(listenPorts) == 0 {
		return
	}
	zones, addresses, ambiguous := hostInboundWGZoneAddresses(views, f)
	ingress := HostInboundWGIngressByZone(views)
	for _, zone := range zones {
		allowed := hostInboundWGIntersectPorts(zonePorts[zone], listenPorts)
		cn := HostInboundDenyCounterName(zone, familyToken(f))
		if len(allowed) == 0 || len(ingress[zone].IIFNames()) == 0 {
			p.rule().daddr(f, addresses[zone], false).
				l4Port(protoUDP, "dport", portsFromUint16(listenPorts), false).
				counterRef(cn).emit(verdictDrop()...)
			continue
		}
		if disallowed := hostInboundWGSubtractPorts(listenPorts, allowed); len(disallowed) > 0 {
			p.rule().daddr(f, addresses[zone], false).
				l4Port(protoUDP, "dport", portsFromUint16(disallowed), false).
				counterRef(cn).emit(verdictDrop()...)
		}
		p.rule().iifnameExcept(ingress[zone].IIFNames()).daddr(f, addresses[zone], false).
			l4Port(protoUDP, "dport", portsFromUint16(allowed), false).
			counterRef(cn).emit(verdictDrop()...)
		for _, vrf := range ingress[zone].VRF {
			p.rule().iifname([]string{vrf.Master}).sdifnameExcept(vrf.Slaves).daddr(f, addresses[zone], false).
				l4Port(protoUDP, "dport", portsFromUint16(allowed), false).
				counterRef(cn).emit(verdictDrop()...)
		}
	}
	sentinel := HostInboundDenyCounterName(unzonedHostInboundZoneLabel, familyToken(f))
	if len(ambiguous) > 0 {
		p.rule().daddr(f, ambiguous, false).
			l4Port(protoUDP, "dport", portsFromUint16(listenPorts), false).
			counterRef(sentinel).emit(verdictDrop()...)
	}
	if len(unzoned) > 0 {
		p.rule().daddr(f, unzoned, false).
			l4Port(protoUDP, "dport", portsFromUint16(listenPorts), false).
			counterRef(sentinel).emit(verdictDrop()...)
	}
}

// emitHostInboundWireGuardIngressNetlink emits only the exact selected-port
// accepts after earlier mismatch drops and broad reply admits.
func emitHostInboundWireGuardIngressNetlink(p *nlPlan, views []HostInboundZoneView, f nlFamily, listenPorts []uint16, zonePorts map[string][]uint16) {
	if len(listenPorts) == 0 {
		return
	}
	zones, addresses, _ := hostInboundWGZoneAddresses(views, f)
	ingress := HostInboundWGIngressByZone(views)
	for _, zone := range zones {
		ports := hostInboundWGIntersectPorts(zonePorts[zone], listenPorts)
		if len(ports) == 0 || len(addresses[zone]) == 0 {
			continue
		}
		emitHostInboundWGIngressAcceptNetlink(p, ingress[zone], f, addresses[zone], ports)
	}
}

func emitHostInboundWGIngressAcceptNetlink(p *nlPlan, ingress HostInboundWGIngress, f nlFamily, addresses []string, ports []uint16) {
	if len(addresses) == 0 || len(ports) == 0 {
		return
	}
	if len(ingress.Direct) > 0 {
		p.rule().iifname(ingress.Direct).daddr(f, addresses, false).
			l4Port(protoUDP, "dport", portsFromUint16(ports), false).emit(verdictAccept()...)
	}
	for _, vrf := range ingress.VRF {
		p.rule().iifname([]string{vrf.Master}).sdifname(vrf.Slaves).daddr(f, addresses, false).
			l4Port(protoUDP, "dport", portsFromUint16(ports), false).emit(verdictAccept()...)
	}
}

// hostInboundAmbiguousIngressNetdevs returns the builder's single, sorted list
// of effective netdevs claimed by multiple zone views. The builder attaches
// this list to one view only, rather than duplicating its global guard.
func hostInboundAmbiguousIngressNetdevs(views []HostInboundZoneView) []string {
	for _, v := range views {
		if len(v.IngressDenyNetdevs) > 0 {
			return v.IngressDenyNetdevs
		}
	}
	return nil
}

func hostInboundEmitsAmbiguousIngressDrop(views []HostInboundZoneView, dests []string) bool {
	return len(hostInboundAmbiguousIngressNetdevs(views)) > 0 && len(dests) > 0
}

func hostInboundEmitsUnzonedIngressDrop(netdevs, dests []string) bool {
	return len(netdevs) > 0 && len(dests) > 0
}

// emitHostInboundZoneIngressNetlink mirrors the daemon oracle: normal view
// matches are scoped to ingress netdevs and every judged local destination.
func emitHostInboundZoneIngressNetlink(p *nlPlan, v HostInboundZoneView, f nlFamily, dests []string) {
	if len(dests) == 0 {
		return
	}
	direct := hostInboundDirectIngressNetdevs(v)
	if len(direct) > 0 {
		emitHostInboundZoneIngressScopeNetlink(p, v, f, func() *ruleAsm {
			return p.rule().iifname(direct).daddr(f, dests, false)
		})
	}
	for _, scope := range v.IngressVRFScopes {
		if scope.Master == "" || len(scope.Slaves) == 0 {
			continue
		}
		emitHostInboundZoneIngressScopeNetlink(p, v, f, func() *ruleAsm {
			return p.rule().iifname([]string{scope.Master}).sdifname(scope.Slaves).daddr(f, dests, false)
		})
	}
}

// emitHostInboundZoneLinkLocalIngressNetlink enforces the view's exact
// host-inbound policy against IPv6 link-local destinations (fe80::/10) on
// every direct and VRF ingress owned by the view (#19269). Linux addrconf
// defers EUI-64 fe80:: creation on a non-RETH interface until carrier arrives,
// so snapshotted daddr sets omit late-appearing link-locals while the 1 Hz XDP
// classifier poll adds them to USERSPACE_LOCAL_V6; judging fe80::/10 by
// ingress scope closes that policy-accept bypass with zero race window. VRF
// scopes emit both master+sdifname and member-iifname twins (#16861).
func emitHostInboundZoneLinkLocalIngressNetlink(p *nlPlan, v HostInboundZoneView) {
	linkLocal := []string{"fe80::/10"}
	direct := hostInboundDirectIngressNetdevs(v)
	if len(direct) > 0 {
		emitHostInboundZoneIngressScopeNetlink(p, v, famV6, func() *ruleAsm {
			return p.rule().iifname(direct).daddr(famV6, linkLocal, false)
		})
	}
	for _, scope := range v.IngressVRFScopes {
		if scope.Master == "" || len(scope.Slaves) == 0 {
			continue
		}
		sc := scope
		emitHostInboundZoneIngressScopeNetlink(p, v, famV6, func() *ruleAsm {
			return p.rule().iifname([]string{sc.Master}).sdifname(sc.Slaves).daddr(famV6, linkLocal, false)
		})
		emitHostInboundZoneIngressScopeNetlink(p, v, famV6, func() *ruleAsm {
			return p.rule().iifname(sc.Slaves).daddr(famV6, linkLocal, false)
		})
	}
}

func emitHostInboundZoneIngressScopeNetlink(p *nlPlan, v HostInboundZoneView, f nlFamily, scoped func() *ruleAsm) {
	if hostInboundAllowsAll(v) {
		scoped().emit(verdictAccept()...)
		return
	}
	for _, frag := range hostInboundMatchFragments(v, f) {
		a := scoped()
		frag.build(a)
		if frag.reject {
			a.emit(rejectTCPReset()...)
		} else {
			a.emit(verdictAccept()...)
		}
	}
	cn := HostInboundDenyCounterName(v.Zone, familyToken(f))
	scoped().counterRef(cn).emit(verdictDrop()...)
}

// emitHostInboundAmbiguousIngressAcceptsNetlink applies each destination
// owner's host services to packets arriving on an ambiguous effective netdev.
// WireGuard is deliberately absent because its ingress cannot be established.
func emitHostInboundAmbiguousIngressAcceptsNetlink(p *nlPlan, views []HostInboundZoneView, f nlFamily) {
	netdevs := hostInboundAmbiguousIngressNetdevs(views)
	if len(netdevs) == 0 {
		return
	}
	for _, v := range views {
		addrs := v.V4Addrs
		if f == famV6 {
			addrs = v.V6Addrs
		}
		if len(addrs) == 0 {
			continue
		}
		if hostInboundAllowsAll(v) {
			p.rule().iifname(netdevs).daddr(f, addrs, false).emit(verdictAccept()...)
			continue
		}
		for _, frag := range hostInboundMatchFragments(v, f) {
			a := p.rule().iifname(netdevs).daddr(f, addrs, false)
			frag.build(a)
			if frag.reject {
				a.emit(rejectTCPReset()...)
			} else {
				a.emit(verdictAccept()...)
			}
		}
	}
}

// hostInboundAmbiguousLifelineVRFSlaves mirrors the daemon oracle helper:
// returns sorted, deduplicated lifeline slave names belonging to any VRF
// master present in the ambiguous ingress list (#18767 O1).
func hostInboundAmbiguousLifelineVRFSlaves(views []HostInboundZoneView, ambiguous []string) []string {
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

func (p *nlPlan) ambiguousIngressRule(ambiguous, lifelineSlaves []string) *ruleAsm {
	r := p.rule().iifname(ambiguous)
	if len(lifelineSlaves) > 0 {
		r.sdifnameExcept(lifelineSlaves)
	}
	return r
}

// emitHostInboundAmbiguousIngressDropNetlink fails closed for unmatched
// traffic on an ambiguous effective netdev. The junos-host counter is shared
// with unzoned drops because neither case has a uniquely attributable zone.
func emitHostInboundAmbiguousIngressDropNetlink(p *nlPlan, views []HostInboundZoneView, f nlFamily, dests []string) {
	netdevs := hostInboundAmbiguousIngressNetdevs(views)
	if len(netdevs) == 0 || len(dests) == 0 {
		return
	}
	lifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, netdevs)
	cn := HostInboundDenyCounterName(unzonedHostInboundZoneLabel, familyToken(f))
	p.ambiguousIngressRule(netdevs, lifelineSlaves).daddr(f, dests, false).counterRef(cn).emit(verdictDrop()...)
}

// emitHostInboundUnzonedIngressDropNetlink denies configured unzoned physical
// ingress before the residual established accept and destination-only fallback.
func emitHostInboundUnzonedIngressDropNetlink(p *nlPlan, netdevs []string, f nlFamily, dests []string) {
	if !hostInboundEmitsUnzonedIngressDrop(netdevs, dests) {
		return
	}
	cn := HostInboundDenyCounterName(unzonedHostInboundZoneLabel, familyToken(f))
	p.rule().iifname(netdevs).daddr(f, dests, false).counterRef(cn).emit(verdictDrop()...)
}

// emitHostInboundUnzonedVRFIngressDropNetlink matches an unzoned VRF slave
// before any zone policy scoped to the shared LOCAL_IN master, plus an iifname
// twin for NDISC (member iifname, sdif unset, #18767 F1).
func emitHostInboundUnzonedVRFIngressDropNetlink(p *nlPlan, slaves []string, f nlFamily, dests []string) {
	if !hostInboundEmitsUnzonedIngressDrop(slaves, dests) {
		return
	}
	cn := HostInboundDenyCounterName(unzonedHostInboundZoneLabel, familyToken(f))
	p.rule().sdifname(slaves).daddr(f, dests, false).counterRef(cn).emit(verdictDrop()...)
	p.rule().iifname(slaves).daddr(f, dests, false).counterRef(cn).emit(verdictDrop()...)
}
