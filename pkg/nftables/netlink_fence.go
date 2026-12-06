package nftables

// netlink_fence.go builds the #5644 cold-boot fail-closed fence and the #5789
// additive coverage-gap fence via netlink, mirroring the text oracles in
// pkg/daemon/daemon_nft.go. The cold-boot fence removes per-service ACCEPTs and
// drops catalog multicast groups on represented ingress before established
// admits. Persistent DHCP backstops classify FIB-local and anycast destinations
// plus the VRF-slave IPv6 link-local fallback; the additive gap fence applies
// the same predicates while preserving retained main-table and multicast policy.

// hostInboundFenceMandatoryAdmitsNetlinkViews mirrors the text oracle's shared
// mandatory admits: global ESP/AH, v4/v6 PMTUD/error, views-scoped IPv6 ND
// (#15931; nil views keep the mandatory unscoped ND admit), the #19494 ICMPv4
// Redirect drop, and established/related. Catalog-group drops follow ESP/AH;
// non-unicast drops follow the mandatory L3 admits and MLD fall-through, before
// established-flow acceptance. WireGuard admissions have serving-zone scope; no
// named counters are added to the transient fence.
func hostInboundFenceMandatoryAdmitsNetlinkViews(p *nlPlan, views []HostInboundZoneView) {
	p.rule().l4protoSet([]uint8{50, 51}).emit(verdictAccept()...)
	emitHostInboundFenceEstablishedAndL3AdmitsNetlink(p, views)
}

// hostInboundFenceMandatoryAdmitsWithoutRedirectDropNetlink emits the shared
// mandatory admits (ESP/AH, v6/v4 errors, unscoped ND, ct established/related)
// WITHOUT emitting `icmp type redirect drop`, for callers like
// emitEarlyInputBarrierAdmitsWithLifeline that already emitted the redirect
// drop earlier (ahead of lifeline accepts) so it is never duplicated (#19494).
func hostInboundFenceMandatoryAdmitsWithoutRedirectDropNetlink(p *nlPlan) {
	p.rule().l4protoSet([]uint8{50, 51}).emit(verdictAccept()...)
	emitHostInboundFenceL3AdmitsNetlink(p, nil)
	p.rule().ctEstablishedRelated().emit(verdictAccept()...)
}

func emitHostInboundFenceEstablishedAndL3AdmitsNetlink(p *nlPlan, views []HostInboundZoneView) {
	emitHostInboundFenceL3AdmitsNetlink(p, views)
	emitICMPv4RedirectDrop(p)
	p.rule().ctEstablishedRelated().emit(verdictAccept()...)
}

func emitHostInboundFenceL3AdmitsNetlink(p *nlPlan, views []HostInboundZoneView) {
	p.rule().icmpType(famV6, []uint8{1, 2, 3, 4}).emit(verdictAccept()...)
	// #15931: scoped ND admits, one per retaining view's ingress (the
	// fence has no per-service accepts; a default-retaining view's ND
	// must survive the fence while an excluding view's stays denied).
	emitHostInboundNDPAcceptsCountedNetlink(p, views, false, nil)
	p.rule().icmpType(famV4, []uint8{3, 11, 12}).emit(verdictAccept()...)
}

// emitHostInboundFenceWGAdmitsNetlink scopes the whole-table cold-boot/lo0
// fence's WireGuard exception exactly like the steady-state chain: it reuses
// the #12846 zone mapping, so lifeline-shared addresses withheld into
// IngressDenyV4/V6 (#12959) keep their unique-owner zone admit during a fence
// window, while ambiguous or unknown sources stay denied. Mirrors the text
// oracle's emitHostInboundFenceWGAdmits rule-for-rule.
func emitHostInboundFenceWGAdmitsNetlink(p *nlPlan, views []HostInboundZoneView, wgZonePorts map[string][]uint16) {
	ingress := HostInboundWGIngressByZone(views)
	for _, f := range [...]nlFamily{famV4, famV6} {
		zones, addresses, _ := hostInboundWGZoneAddresses(views, f)
		for _, zone := range zones {
			emitHostInboundWGIngressAcceptNetlink(p, ingress[zone], f, addresses[zone], wgZonePorts[zone])
		}
	}
}

// intersectFenceWGAddresses returns the zone addresses also covered by a gap
// fence. Gap accepts must never extend beyond its uncovered destination set.
func intersectFenceWGAddresses(zoneAddrs, uncovered []string) []string {
	if len(zoneAddrs) == 0 || len(uncovered) == 0 {
		return nil
	}
	var scoped []string
	for _, addr := range zoneAddrs {
		for _, missing := range uncovered {
			if addr == missing {
				scoped = append(scoped, addr)
				break
			}
		}
	}
	return scoped
}

// emitHostInboundGapFenceWGAdmitsNetlink scopes the additive gap fence's
// WireGuard exception with the same steady-state mapping (#12959), narrowed
// to the gap's uncovered destination set. Mirrors the text oracle's
// emitHostInboundGapFenceWGAdmits rule-for-rule.
func emitHostInboundGapFenceWGAdmitsNetlink(p *nlPlan, spec GapFenceSpec) {
	ingress := HostInboundWGIngressByZone(spec.Views)
	for _, f := range [...]nlFamily{famV4, famV6} {
		uncovered := spec.UncoveredV4
		if f == famV6 {
			uncovered = spec.UncoveredV6
		}
		zones, addresses, _ := hostInboundWGZoneAddresses(spec.Views, f)
		for _, zone := range zones {
			emitHostInboundWGIngressAcceptNetlink(p, ingress[zone], f,
				intersectFenceWGAddresses(addresses[zone], uncovered), spec.WGZonePorts[zone])
		}
	}
}

// emitDHCPBackstopAdmitsNetlink admits DHCPv6 server replies only on
// interfaces whose effective policy allows the dhcpv6 service. DHCPv4 uses
// AF_PACKET and does not traverse this input chain.
func emitDHCPBackstopAdmitsNetlink(p *nlPlan, admitV6, vrfSlavesV6 []string) {
	emitV6 := func(r *ruleAsm) {
		r.needNfproto(famV6)
		r.daddr(famV6, []string{"fe80::/10"}, false)
		r.l4Port(protoUDP, "sport", portsFromUint16([]uint16{547}), false)
		r.l4Port(protoUDP, "dport", portsFromUint16([]uint16{earlyInputBarrierDHCPv6ClientPort}), false).emit(verdictAccept()...)
	}
	if len(admitV6) > 0 {
		emitV6(p.rule().iifname(admitV6))
	}
	if len(vrfSlavesV6) > 0 {
		emitV6(p.rule().sdifname(vrfSlavesV6))
	}
}

// emitDHCPBackstopDropNetlink mirrors the final text-oracle drops. Ordinary
// devices match iifname; only the configured VRF-slave subset uses sdifname.
// FIB type guards classify local and anycast destinations independently of
// Ethernet packet type; the IPv6 VRF path also matches fe80::/10 directly
// because strict route lookup can return unreachable for link-local addresses.
func emitDHCPBackstopDropNetlink(p *nlPlan, f nlFamily, netdevs, vrfSlaves []string) {
	if len(netdevs) > 0 {
		r := p.rule().iifname(netdevs)
		r.needNfproto(f)
		r.fibLocalOrAnycast().emit(verdictDrop()...)
	}
	if len(vrfSlaves) > 0 {
		r := p.rule().sdifname(vrfSlaves)
		r.needNfproto(f)
		r.fibLocalOrAnycast().emit(verdictDrop()...)
		// #18767 F1: NDISC member-iifname twin (sdif unset).
		rIIF := p.rule().iifname(vrfSlaves)
		rIIF.needNfproto(f)
		rIIF.fibLocalOrAnycast().emit(verdictDrop()...)
		if f == famV6 {
			// VRF-strict lookup can return unreachable for link-local
			// destinations despite a local address on the slave.
			linkLocal := p.rule().sdifname(vrfSlaves)
			linkLocal.needNfproto(famV6)
			linkLocal.daddr(famV6, []string{"fe80::/10"}, false).emit(verdictDrop()...)
			linkLocalIIF := p.rule().iifname(vrfSlaves)
			linkLocalIIF.needNfproto(famV6)
			linkLocalIIF.daddr(famV6, []string{"fe80::/10"}, false).emit(verdictDrop()...)
		}
	}
}

// emitDHCPBackstopGapDropNetlink keeps the interface-wide fallback from
// overriding addresses already covered by the retained main table. FIB type
// guards drop uncovered local or anycast destinations without letting an L2
// group MAC bypass them; VRF link-local fallback preserves the same exclusion.
func emitDHCPBackstopGapDropNetlink(p *nlPlan, f nlFamily, netdevs, vrfSlaves, retained []string) {
	emit := func(r *ruleAsm) {
		r.fibLocalOrAnycast()
		if len(retained) > 0 {
			r.daddr(f, retained, true)
		}
		r.emit(verdictDrop()...)
	}
	if len(netdevs) > 0 {
		r := p.rule().iifname(netdevs)
		r.needNfproto(f)
		emit(r)
	}
	if len(vrfSlaves) > 0 {
		r := p.rule().sdifname(vrfSlaves)
		r.needNfproto(f)
		emit(r)
		// #18767 F1: NDISC member-iifname twin (sdif unset).
		rIIF := p.rule().iifname(vrfSlaves)
		rIIF.needNfproto(f)
		emit(rIIF)
		if f == famV6 {
			// The FIB lookup can be unreachable for VRF link-local
			// destinations, so retain an explicit prefix-scoped drop. Keep
			// the retained main-table coverage exclusion on this path too.
			for _, mk := range []func() *ruleAsm{
				func() *ruleAsm { return p.rule().sdifname(vrfSlaves) },
				func() *ruleAsm { return p.rule().iifname(vrfSlaves) },
			} {
				linkLocal := mk()
				linkLocal.needNfproto(famV6)
				linkLocal.daddr(famV6, []string{"fe80::/10"}, false)
				if len(retained) > 0 {
					linkLocal.daddr(famV6, retained, true)
				}
				linkLocal.emit(verdictDrop()...)
			}
		}
	}
}

// buildHostInboundFenceNetlink mirrors buildHostInboundFencePayload: the
// mandatory admits plus a catch-all DROP for every firewall-local address the
// real ruleset would scope (per host-inbound-configured zone + the unzoned set).
// The caller has created the table + `input` chain (priority
// nftHostInboundPriority, policy accept).
//
// INVARIANT (#5719): this fence declares NO named counter object, and the
// observability surface now DEPENDS on that. ReadHostInboundDenyCounters reports
// a present-but-counterless xpf_hostinbound table as HostInboundTableCounterless,
// which is how REST/Prometheus tell "enforcing, uncounted, degraded" from "no
// table, genuinely zero denies". Giving the fence a counter would silently turn
// that signal back into an authoritative zero — add a distinct fence-state
// signal instead.
func buildHostInboundFenceNetlink(p *nlPlan, spec FenceSpec) {
	EmitZeroHopLimitLocalDrop(p, spec.NoIPv6RejectZeroHopLimit)
	emitHostInboundStaleReplyGuards(p, HostInboundStaleReplyFenceRules(
		spec.Views, spec.UnzonedV4, spec.UnzonedV6, spec.WGListenPorts,
	))
	// Preserve global ESP/AH and catalog guards. Mandatory L3 admits precede
	// the non-unicast fence, which in turn must precede established flows.
	p.rule().l4protoSet([]uint8{50, 51}).emit(verdictAccept()...)
	emitHostInboundMulticastFenceDropsNetlink(p, spec.Views, spec.UnzonedIngressNetdevs, spec.UnzonedIngressVRFSlaves)
	emitHostInboundFenceL3AdmitsNetlink(p, spec.Views)
	p.rule().daddr(famV6, []string{"ff02::/16"}, false).
		icmpType(famV6, []uint8{130, 131, 132, 143}).emit(verdictReturn()...)
	emitHostInboundNonUnicastFenceDropsNetlink(p, spec.Views, spec.UnzonedIngressNetdevs, spec.UnzonedIngressVRFSlaves)
	emitICMPv4RedirectDrop(p)
	p.rule().ctEstablishedRelated().emit(verdictAccept()...)
	buildFenceDropsAfterMandatoryAdmitsNetlink(p, spec)
	emitHostInboundLinkLocalFenceDropsNetlink(p, spec.Views, spec.UnzonedIngressNetdevs, spec.UnzonedIngressVRFSlaves)
	emitHostReplyGuardChainNetlink(p)
}

// emitHostInboundLinkLocalFenceDropsNetlink denies IPv6 link-local destinations
// on every non-lifeline ingress scope during a host-inbound cold-boot fence
// (#19269), closing the late-fe80:: carrier-up window when no real table is
// loaded. Placed after mandatory ND admits, established flows, and DHCPv6
// reply admits so neighbor discovery, active sessions, and leasing survive.
func emitHostInboundLinkLocalFenceDropsNetlink(p *nlPlan, views []HostInboundZoneView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) {
	linkLocal := []string{"fe80::/10"}
	ambiguous := hostInboundAmbiguousIngressNetdevs(views)
	ambiguousLifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, ambiguous)
	if len(unzonedIngressVRFSlaves) > 0 {
		p.rule().sdifname(unzonedIngressVRFSlaves).daddr(famV6, linkLocal, false).emit(verdictDrop()...)
		p.rule().iifname(unzonedIngressVRFSlaves).daddr(famV6, linkLocal, false).emit(verdictDrop()...)
	}
	if len(unzonedIngressNetdevs) > 0 {
		p.rule().iifname(unzonedIngressNetdevs).daddr(famV6, linkLocal, false).emit(verdictDrop()...)
	}
	for _, v := range views {
		direct := hostInboundDirectIngressNetdevs(v)
		if len(direct) > 0 {
			p.rule().iifname(direct).daddr(famV6, linkLocal, false).emit(verdictDrop()...)
		}
		for _, scope := range v.IngressVRFScopes {
			if scope.Master != "" && len(scope.Slaves) > 0 {
				p.rule().iifname([]string{scope.Master}).sdifname(scope.Slaves).
					daddr(famV6, linkLocal, false).emit(verdictDrop()...)
				p.rule().iifname(scope.Slaves).
					daddr(famV6, linkLocal, false).emit(verdictDrop()...)
			}
		}
	}
	if len(ambiguous) > 0 {
		p.ambiguousIngressRule(ambiguous, ambiguousLifelineSlaves).daddr(famV6, linkLocal, false).emit(verdictDrop()...)
	}
}

// buildLo0FenceNetlink mirrors buildLo0FencePayload. The lo0 cold-boot fence
// shares mandatory admits and address drops with host-inbound, but must preserve
// its established-flow accept without the host-inbound-specific stale-reply
// guard.
func buildLo0FenceNetlink(p *nlPlan, spec FenceSpec) {
	buildFenceMandatoryDropsNetlink(p, spec)
}

func buildFenceMandatoryDropsNetlink(p *nlPlan, spec FenceSpec) {
	EmitZeroHopLimitLocalDrop(p, spec.NoIPv6RejectZeroHopLimit)
	hostInboundFenceMandatoryAdmitsNetlinkViews(p, spec.Views)
	buildFenceDropsAfterMandatoryAdmitsNetlink(p, spec)
}

func buildFenceDropsAfterMandatoryAdmitsNetlink(p *nlPlan, spec FenceSpec) {
	emitHostInboundFenceWGAdmitsNetlink(p, spec.Views, spec.WGZonePorts)
	emitDHCPBackstopAdmitsNetlink(p, spec.DHCPv6Admit, spec.DHCPv6AdmitVRFSlaves)
	for _, v := range spec.Views {
		if len(v.V4Addrs) > 0 {
			p.rule().daddr(famV4, v.V4Addrs, false).emit(verdictDrop()...)
		}
		if len(v.V6Addrs) > 0 {
			p.rule().daddr(famV6, v.V6Addrs, false).emit(verdictDrop()...)
		}
	}
	if len(spec.UnzonedV4) > 0 {
		p.rule().daddr(famV4, spec.UnzonedV4, false).emit(verdictDrop()...)
	}
	if len(spec.UnzonedV6) > 0 {
		p.rule().daddr(famV6, spec.UnzonedV6, false).emit(verdictDrop()...)
	}
	// #10751/#11577: keep backstop interfaces denied after destination rules.
	emitDHCPBackstopDropNetlink(p, famV4, spec.UnleasedV4, spec.UnleasedVRFSlavesV4)
	emitDHCPBackstopDropNetlink(p, famV6, spec.UnleasedV6, spec.UnleasedVRFSlavesV6)
}

// buildHostInboundGapFenceNetlink mirrors buildHostInboundGapFencePayload: the
// mandatory admits, the lifeline-ingress exception for shared values, explicit
// drops for supplied uncovered addresses, then family-scoped DHCP backstops
// excluding retained covered destinations. The caller has created the table +
// `input` chain (priority nftHostInboundGapPriority, policy accept).
func buildHostInboundGapFenceNetlink(p *nlPlan, spec GapFenceSpec) {
	EmitZeroHopLimitLocalDrop(p, spec.NoIPv6RejectZeroHopLimit)
	emitHostInboundStaleReplyGuards(p, HostInboundStaleReplyGuardRules(
		nil, spec.UncoveredV4, spec.UncoveredV6, spec.WGListenPorts, false,
	))
	hostInboundFenceMandatoryAdmitsNetlinkViews(p, spec.Views)
	emitHostInboundGapFenceWGAdmitsNetlink(p, spec)
	emitDHCPBackstopAdmitsNetlink(p, spec.DHCPv6Admit, spec.DHCPv6AdmitVRFSlaves)
	// #10751 M1/Opus9: lifeline-shared values stay reachable on
	// lifeline ingress (exception ACCEPTs) while denied everywhere
	// else (bare DROP below). TWO rules per family: iifname covers
	// unenslaved lifelines (name observed directly); meta sdifname
	// covers VRF-enslaved lifelines (LOCAL_IN shows the master, sdif
	// recovers the member) — WITHOUT admitting the whole VRF, so a
	// non-lifeline fxp1 member stays denied. sdifname is inert on
	// non-VRF traffic (unset, misses). Both precede the DROP; with no
	// lifeline set both are omitted and shared stays denied on all
	// ingress (fail-closed). sdifname needs 5.17+; emitted unguarded —
	// the ≥6.18 platform floor covers it (README/bake; below-floor
	// kernels unsupported, no fallback by design — a support floor,
	// not an enforced runtime gate). Expression orders match the
	// oracle text — parity-pinned.
	if len(spec.LifelineNetdevs) > 0 {
		if len(spec.SharedV4) > 0 {
			p.rule().iifname(spec.LifelineNetdevs).daddr(famV4, spec.SharedV4, false).emit(verdictAccept()...)
			p.rule().sdifname(spec.LifelineNetdevs).daddr(famV4, spec.SharedV4, false).emit(verdictAccept()...)
		}
		if len(spec.SharedV6) > 0 {
			p.rule().iifname(spec.LifelineNetdevs).daddr(famV6, spec.SharedV6, false).emit(verdictAccept()...)
			p.rule().sdifname(spec.LifelineNetdevs).daddr(famV6, spec.SharedV6, false).emit(verdictAccept()...)
		}
	}
	if len(spec.UncoveredV4) > 0 {
		p.rule().daddr(famV4, spec.UncoveredV4, false).emit(verdictDrop()...)
	}
	if len(spec.UncoveredV6) > 0 {
		p.rule().daddr(famV6, spec.UncoveredV6, false).emit(verdictDrop()...)
	}
	// #10751/#11577: keep backstop interfaces denied after destination rules.
	emitDHCPBackstopGapDropNetlink(p, famV4, spec.UnleasedV4, spec.UnleasedVRFSlavesV4, spec.RetainedV4)
	emitDHCPBackstopGapDropNetlink(p, famV6, spec.UnleasedV6, spec.UnleasedVRFSlavesV6, spec.RetainedV6)
}
