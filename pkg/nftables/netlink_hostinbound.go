package nftables

// netlink_hostinbound.go builds the `inet xpf_hostinbound` chain via netlink,
// mirroring buildHostInboundFilterPayload / emitHostInboundZone /
// emitJunosHostDenyProgram in pkg/daemon/daemon_nft.go (the parity ORACLE)
// rule-for-rule and in the SAME order. The rendering re-derives the per-token
// service/protocol matches from the SHARED SSOT (config.HostInboundServiceMatch
// / config.HostInboundProtocolMatch), so the only difference between this build
// and the oracle text is the rendering-to-kernel step — which the T1
// ruleset-parity test pins.

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/sys/unix"
)

// unzonedHostInboundZoneLabel mirrors dpuserspace.UnzonedHostInboundZoneLabel:
// the reserved zone label the #4420 addressed-but-unzoned catch-all drop counter
// is keyed under, so ReadHostInboundDenyCounters recovers zone="junos-host".
const unzonedHostInboundZoneLabel = "junos-host"

// buildHostInboundNetlink queues the full host-inbound table (counters + chain +
// rules) into the plan, mirroring buildHostInboundFilterPayload. The caller has
// already created the table + `input` chain (priority nftHostInboundPriority,
// policy accept) on the plan.
func buildHostInboundNetlink(p *nlPlan, spec HostInboundSpec) {
	declareHostInboundCounters(p, spec)
	screenFloodRules := HostInboundScreenFloodRules(spec.Views)
	declareHostInboundScreenFloodSets(p, screenFloodRules)
	EmitZeroHopLimitLocalDrop(p, spec.NoIPv6RejectZeroHopLimit)
	reinjectV4, reinjectV6 := hostInboundReinjectDestinations(spec.Views)

	// #9504: each program's first-match rules live in a regular chain the input
	// chain jumps to. The chains are declared first, so every jump names a chain
	// already in the batch; their rules follow the input chain's, as in the
	// oracle text.
	chains := make([]*nftables.Chain, len(spec.Programs))
	for i, prog := range spec.Programs {
		chains[i] = p.regularChain(HostInboundJunosHostChainName(i, prog.Zone))
	}
	if spec.Overlay != nil {
		overlay := CanonicalHostInputFenceOverlay(*spec.Overlay)
		for _, pair := range overlay.MasterSlavePairs {
			p.rule().iifname([]string{pair.Master}).sdifname([]string{pair.Slave}).
				counterRef(HostInputFenceOverlayCounterName(overlay)).
				emit(verdictDrop()...)
		}
		if len(overlay.MasterSet) > 0 {
			p.rule().iifname(overlay.MasterSet).
				counterRef(HostInputFenceOverlayCounterName(overlay)).
				emit(verdictDrop()...)
		}
	}
	if len(spec.Programs) > 0 {
		// junos-host path (#4146). #16862: mandatory L3 admits precede the
		// fine jumps so a restricted permit's terminal drop cannot break ND.
		p.rule().l4protoSet([]uint8{50, 51}).emit(verdictAccept()...)
		emitHostInboundStaleReplyGuards(p, HostInboundStaleReplyGuardRules(
			spec.Views, spec.UnzonedV4, spec.UnzonedV6, spec.WGListenPorts, hostInboundTrustedReinject(spec),
		))
		emitHostInboundWireGuardMismatchDropsNetlink(p, spec.Views, spec.UnzonedV4, famV4, spec.WGListenPorts, spec.WGZonePorts)
		emitHostInboundWireGuardMismatchDropsNetlink(p, spec.Views, spec.UnzonedV6, famV6, spec.WGListenPorts, spec.WGZonePorts)
		emitHostInboundScreenFloodNetlink(p, screenFloodRules, HostInboundScreenFloodReplyDirection)
		emitJunosHostMulticastProgramJumpsNetlink(p, spec.Programs)
		emitHostInboundMulticastGuardsNetlink(p, spec.Views, spec.UnzonedIngressNetdevs, spec.UnzonedIngressVRFSlaves)
		emitICMPv4RedirectDrop(p)
		p.rule().ctEstablishedRelated().ctDirectionReply().emit(verdictAccept()...)
		emitHostInboundScreenFloodNetlink(p, screenFloodRules, HostInboundScreenFloodOriginalICMP)
		emitHostInboundICMPAcceptsNetlink(p, spec.Views, spec.Programs)
		for i, prog := range spec.Programs {
			emitJunosHostProgramJumpNetlink(p, i, prog)
		}
		emitHostInboundScreenFloodNetlink(p, screenFloodRules, HostInboundScreenFloodOriginalNonICMP)
	} else {
		p.rule().l4protoSet([]uint8{50, 51}).emit(verdictAccept()...)
		emitHostInboundStaleReplyGuards(p, HostInboundStaleReplyGuardRules(
			spec.Views, spec.UnzonedV4, spec.UnzonedV6, spec.WGListenPorts, hostInboundTrustedReinject(spec),
		))
		emitHostInboundWireGuardMismatchDropsNetlink(p, spec.Views, spec.UnzonedV4, famV4, spec.WGListenPorts, spec.WGZonePorts)
		emitHostInboundWireGuardMismatchDropsNetlink(p, spec.Views, spec.UnzonedV6, famV6, spec.WGListenPorts, spec.WGZonePorts)
		emitHostInboundScreenFloodNetlink(p, screenFloodRules, HostInboundScreenFloodReplyDirection)
		emitJunosHostMulticastProgramJumpsNetlink(p, spec.Programs)
		emitHostInboundMulticastGuardsNetlink(p, spec.Views, spec.UnzonedIngressNetdevs, spec.UnzonedIngressVRFSlaves)
		emitICMPv4RedirectDrop(p)
		p.rule().ctEstablishedRelated().ctDirectionReply().emit(verdictAccept()...)
		emitHostInboundScreenFloodNetlink(p, screenFloodRules, HostInboundScreenFloodOriginal)
		emitHostInboundICMPAcceptsNetlink(p, spec.Views, nil)
	}

	// #10751/#11577: scoped DHCPv6 server replies pass before the backstop
	// drops only on interfaces whose effective zone policy permits dhcpv6;
	// DHCPv4 uses AF_PACKET and bypasses the input chain.
	emitDHCPBackstopAdmitsNetlink(p, spec.DHCPv6Admit, spec.DHCPv6AdmitVRFSlaves)

	// #9637 residual: the userspace-adjudicated reinject exemption, immediately
	// before the ingress-zone rules in both chain shapes. Omitted unless the
	// dataplane runs this generation's snapshot (the D1 fail-closed gate).
	if spec.DataplaneFresh {
		emitHostInboundReinjectAcceptNetlink(p, famV4, reinjectV4)
		emitHostInboundReinjectAcceptNetlink(p, famV6, reinjectV6)
	}
	emitHostInboundNonUnicastIngressGuardsNetlink(p, spec.Views, spec.UnzonedIngressNetdevs, spec.UnzonedIngressVRFSlaves)
	ingressV4, ingressV6 := hostInboundIngressDestinations(spec.Views, spec.UnzonedV4, spec.UnzonedV6)
	// #11409: VRF slave-name guards precede rules scoped to the shared
	// LOCAL_IN master, so a zoned sibling cannot admit an unzoned member.
	emitHostInboundUnzonedVRFIngressDropNetlink(p, spec.UnzonedIngressVRFSlaves, famV4, ingressV4)
	emitHostInboundUnzonedVRFIngressDropNetlink(p, spec.UnzonedIngressVRFSlaves, famV6, ingressV6)
	emitHostInboundUnzonedVRFIngressDropNetlink(p, spec.UnzonedIngressVRFSlaves, famV6, []string{"fe80::/10"})
	// #11574: selected WG ports are admitted only for the matching unique
	// destination-owner ingress zone. Their remaining tuples are denied before
	// host-service or any-service rules can reach broad accepts.
	emitHostInboundWireGuardIngressNetlink(p, spec.Views, famV4, spec.WGListenPorts, spec.WGZonePorts)
	emitHostInboundWireGuardIngressNetlink(p, spec.Views, famV6, spec.WGListenPorts, spec.WGZonePorts)
	// #9637/#12229/#19269: each unambiguous ingress scope judges every
	// zone-owned and lifeline-withheld destination plus IPv6 link-locals
	// (fe80::/10) using that view's service policy. Ambiguous scopes retain
	// destination-owner service admits and their counted catch-all.
	zoneIngressV4, zoneIngressV6 := hostInboundZoneIngressDestinations(spec.Views)
	for _, v := range spec.Views {
		emitHostInboundZoneIngressNetlink(p, v, famV4, zoneIngressV4)
		emitHostInboundZoneIngressNetlink(p, v, famV6, zoneIngressV6)
		emitHostInboundZoneLinkLocalIngressNetlink(p, v)
	}
	emitHostInboundAmbiguousIngressAcceptsNetlink(p, spec.Views, famV4)
	emitHostInboundAmbiguousIngressDropNetlink(p, spec.Views, famV4, ingressV4)
	emitHostInboundAmbiguousIngressAcceptsNetlink(p, spec.Views, famV6)
	emitHostInboundAmbiguousIngressDropNetlink(p, spec.Views, famV6, ingressV6)
	emitHostInboundAmbiguousIngressDropNetlink(p, spec.Views, famV6, []string{"fe80::/10"})
	// #11409/#19269: physical ingress with no surviving zone is denied before
	// the residual established accept and destination-only fallback.
	emitHostInboundUnzonedIngressDropNetlink(p, spec.UnzonedIngressNetdevs, famV4, ingressV4)
	emitHostInboundUnzonedIngressDropNetlink(p, spec.UnzonedIngressNetdevs, famV6, ingressV6)
	emitHostInboundUnzonedIngressDropNetlink(p, spec.UnzonedIngressNetdevs, famV6, []string{"fe80::/10"})
	p.rule().ctEstablishedRelated().emit(verdictAccept()...)
	for _, v := range spec.Views {
		emitHostInboundZoneNetlink(p, v, famV4, v.V4Addrs)
		emitHostInboundZoneNetlink(p, v, famV6, v.V6Addrs)
	}
	emitUnzonedHostInboundDenyNetlink(p, famV4, "ip", spec.UnzonedV4)
	emitUnzonedHostInboundDenyNetlink(p, famV6, "ip6", spec.UnzonedV6)
	// #10751/#11577: final family-specific DHCP backstops follow every
	// destination rule, preserving addressed-zone service accepts.
	emitDHCPBackstopDropNetlink(p, famV4, spec.UnleasedV4, spec.UnleasedVRFSlavesV4)
	emitDHCPBackstopDropNetlink(p, famV6, spec.UnleasedV6, spec.UnleasedVRFSlavesV6)
	for i, prog := range spec.Programs {
		p.inChain(chains[i], func() { emitJunosHostProgramChainNetlink(p, prog) })
	}
	emitHostReplyGuardChainNetlink(p)
}

// emitHostReplyGuardChainNetlink installs the #19214 reply-only base chain on
// `hook input priority -5` (strictly after conntrack at -200 and strictly
// before xpf_lo0 at 0 and xpf_hostinbound `chain input` at 10). Every packet
// NOT arriving on xpf-usp2 immediately accepts in one rule; every packet on
// xpf-usp2 MUST match kernel conntrack `established,related` in the `reply`
// direction or drops immediately — preventing unsolicited WAN probes from
// triggering xpf_lo0 reject/log/counter/policer side effects (#3485) or
// reaching xpf_hostinbound `chain input` (where unscoped established/fallback
// rules could bypass junos-host, cross-zone isolation, or DHCP backstops).
func emitHostReplyGuardChainNetlink(p *nlPlan) {
	guard := p.inputChain("host_reply_guard", hostReplyGuardPriority)
	if guard == nil {
		return
	}
	p.inChain(guard, func() {
		p.rule().iifnameExcept([]string{HostInboundReplyIfname}).emit(verdictAccept()...)
		emitICMPv4RedirectDrop(p)
		p.rule().ctEstablishedRelated().ctDirectionReply().emit(verdictAccept()...)
		p.rule().emit(verdictDrop()...)
	})
}

// emitHostInboundStaleReplyGuards mirrors hostInboundStaleReplyGuardText:
// catalogued box-originated replies to a currently denied local service are
// dropped before the broad reply-direction accept. Expression order matches
// the oracle (ct state, ct direction, iifname, daddr, dport) so T1 parity
// holds.
func emitHostInboundStaleReplyGuards(p *nlPlan, guards []StaleReplyGuardRule) {
	for _, guard := range guards {
		scopes := guard.IngressVRFScopes
		hasVRFScopes := len(scopes) > 0
		if !hasVRFScopes {
			scopes = []config.HostInboundVRFIngressScope{{}}
		}
		for _, scope := range scopes {
			family := famV4
			if guard.Family == "ip6" {
				family = famV6
			}
			proto := uint8(protoTCP)
			if guard.Proto == config.HostInboundProtoUDP {
				proto = protoUDP
			}
			rule := p.rule().ctEstablishedRelated().ctDirectionReply()
			if len(guard.Ingress) > 0 {
				if guard.IngressNegated {
					rule.iifnameExcept(guard.Ingress)
				} else {
					rule.iifname(guard.Ingress)
				}
			}
			if hasVRFScopes {
				rule.iifname([]string{scope.Master})
				if guard.IngressVRFNegated {
					rule.sdifnameExcept(scope.Slaves)
				} else {
					rule.sdifname(scope.Slaves)
				}
			}
			rule.daddr(family, guard.Addresses, false).
				l4Port(proto, "dport", portsFromUint16(guard.Ports), false).
				emit(verdictDrop()...)
		}
	}
}

// declareHostInboundCounters mirrors buildHostInboundFilterPayload's counter
// pre-pass: the 3 global ICMP-accept counters, per-zone/family deny counters,
// the ambiguous-ingress junos-host counters, the #9637 reinject-accept counter
// (fresh + addressed views only), the unzoned deny counters, and the junos-host
// deny counters, each declared exactly once and in the same order.
func declareHostInboundCounters(p *nlPlan, spec HostInboundSpec) {
	seen := map[string]bool{}
	decl := func(name string) {
		if seen[name] {
			return
		}
		seen[name] = true
		p.counterObj(name)
	}
	if spec.Overlay != nil {
		decl(HostInputFenceOverlayCounterName(*spec.Overlay))
	}
	for _, typ := range HostInboundAcceptCounterTypes {
		decl(HostInboundAcceptCounterName(typ))
	}
	for _, rule := range HostInboundScreenFloodRules(spec.Views) {
		if rule.AggregateThreshold > 0 {
			decl(HostInboundScreenFloodCounterName(rule, false))
		}
		if rule.SourceThreshold > 0 {
			decl(HostInboundScreenFloodCounterName(rule, true))
		}
	}
	ingressV4, _ := hostInboundIngressDestinations(spec.Views, spec.UnzonedV4, spec.UnzonedV6)
	zoneIngressV4, zoneIngressV6 := hostInboundZoneIngressDestinations(spec.Views)
	for _, v := range spec.Views {
		if hostInboundEmitsDrop(v, v.V4Addrs) || hostInboundEmitsIngressDrop(v, zoneIngressV4) ||
			hostInboundWGGuardEmits(v.V4Addrs, spec.WGListenPorts) ||
			hostInboundWGGuardEmits(v.IngressDenyV4, spec.WGListenPorts) {
			decl(HostInboundDenyCounterName(v.Zone, "ip"))
		}
		if hostInboundEmitsDrop(v, v.V6Addrs) || hostInboundEmitsIngressDrop(v, zoneIngressV6) ||
			hostInboundEmitsLinkLocalIngressDrop(v) ||
			hostInboundWGGuardEmits(v.V6Addrs, spec.WGListenPorts) ||
			hostInboundWGGuardEmits(v.IngressDenyV6, spec.WGListenPorts) {
			decl(HostInboundDenyCounterName(v.Zone, "ip6"))
		}
	}
	if hostInboundWGGuardEmits(spec.UnzonedV4, spec.WGListenPorts) ||
		hostInboundWGGuardEmits(hostInboundWGAmbiguousAddresses(spec.Views, famV4), spec.WGListenPorts) {
		decl(HostInboundDenyCounterName(unzonedHostInboundZoneLabel, "ip"))
	}
	if hostInboundWGGuardEmits(spec.UnzonedV6, spec.WGListenPorts) ||
		hostInboundWGGuardEmits(hostInboundWGAmbiguousAddresses(spec.Views, famV6), spec.WGListenPorts) {
		decl(HostInboundDenyCounterName(unzonedHostInboundZoneLabel, "ip6"))
	}
	if hostInboundEmitsAmbiguousIngressDrop(spec.Views, ingressV4) {
		decl(HostInboundDenyCounterName(unzonedHostInboundZoneLabel, "ip"))
	}
	if len(hostInboundAmbiguousIngressNetdevs(spec.Views)) > 0 {
		decl(HostInboundDenyCounterName(unzonedHostInboundZoneLabel, "ip6"))
	}
	if hostInboundEmitsUnzonedIngressDrop(spec.UnzonedIngressNetdevs, ingressV4) ||
		hostInboundEmitsUnzonedIngressDrop(spec.UnzonedIngressVRFSlaves, ingressV4) {
		decl(HostInboundDenyCounterName(unzonedHostInboundZoneLabel, "ip"))
	}
	if len(spec.UnzonedIngressNetdevs) > 0 || len(spec.UnzonedIngressVRFSlaves) > 0 {
		decl(HostInboundDenyCounterName(unzonedHostInboundZoneLabel, "ip6"))
	}
	// #9637 residual: the reinject-accept counter, declared exactly when the
	// accept rules render (fresh + addressed views), mirroring the oracle —
	// AFTER the per-zone deny counters and BEFORE the unzoned ones (T1
	// parity diffs declaration order, so the positions must agree).
	if spec.DataplaneFresh {
		if rv4, rv6 := hostInboundReinjectDestinations(spec.Views); len(rv4) > 0 || len(rv6) > 0 {
			decl(HostInboundAcceptCounterName(HostInboundAcceptReinject))
		}
	}
	if len(spec.UnzonedV4) > 0 {
		decl(HostInboundDenyCounterName(unzonedHostInboundZoneLabel, "ip"))
	}
	if len(spec.UnzonedV6) > 0 {
		decl(HostInboundDenyCounterName(unzonedHostInboundZoneLabel, "ip6"))
	}
	for _, prog := range spec.Programs {
		if len(prog.RulesV4) > 0 {
			decl(HostInboundJunosHostDenyCounterName(prog.Zone, "ip"))
		}
		if len(prog.RulesV6) > 0 {
			decl(HostInboundJunosHostDenyCounterName(prog.Zone, "ip6"))
		}
	}
}

// hostInboundViewNDPDefault reports whether this view retains the ND
// default (#15931): no `ndp except` in its effective except set.
func hostInboundViewNDPDefault(v HostInboundZoneView) bool {
	for _, tok := range v.ProtocolsExcept {
		if tok == "ndp" {
			return false
		}
	}
	return true
}

// hostInboundAnyNDPDefault reports whether any view retains the ND
// default. Since #15931 the ND accept is scoped per ingress, so this is
// only the "is scoped emission needed at all" gate: with no retaining
// view no ND accept is emitted; with no views at all (early barrier /
// no config) the mandatory admit is preserved.
func hostInboundAnyNDPDefault(views []HostInboundZoneView) bool {
	if len(views) == 0 {
		return true
	}
	for _, v := range views {
		if hostInboundViewNDPDefault(v) {
			return true
		}
	}
	return false
}

// emitHostInboundNDPAcceptsCountedNetlink emits the ND (133-136) accepts
// scoped to each retaining view's ingress (#15931), mirroring the text
// oracle rule-for-rule. Per retaining view: an ingress-scoped admit covers
// both the zone unicast destination union and link-scope multicast
// (ff02::/16); a destination fallback covers views with no ingress scope,
// even when a sibling has ingress. Any-service views normally skip counted
// steady-state admits because their later coarse full admit covers ND. When
// the view's zone has a junos-host program, emit scoped ND before that
// program's fine terminal drops. Excluding views emit nothing. The unscoped
// accept is emitted ONLY when no view carries any scope OR no view excludes
// ndp (Codex F1). Fence callers pass counted=false (no counter objects,
// #5719); fence mode also emits scoped any-service admits because it has no
// full-service rule. #16861: VRF scopes ALSO admit the member as iifname
// (NDISC presents member iifname, sdif unset).
func emitHostInboundNDPAcceptsCountedNetlink(p *nlPlan, views []HostInboundZoneView, counted bool, programs []JunosHostProgram) {
	if !hostInboundAnyNDPDefault(views) {
		return
	}
	counter := func(a *ruleAsm) {
		if counted {
			a.counterRef(HostInboundAcceptCounterName(HostInboundAcceptICMP6ND))
		}
		a.emit(verdictAccept()...)
	}
	anyExcludes := false
	for _, v := range views {
		if !hostInboundViewNDPDefault(v) {
			anyExcludes = true
			break
		}
	}
	_, zoneIngressV6 := hostInboundZoneIngressDestinations(views)
	anyScope := false
	for _, v := range views {
		if !hostInboundViewNDPDefault(v) {
			continue
		}
		if hostInboundAllowsAll(v) && counted {
			hasFineProgram := false
			for _, prog := range programs {
				if prog.Zone == v.Zone {
					hasFineProgram = true
					break
				}
			}
			if !hasFineProgram {
				continue
			}
		}
		direct := hostInboundDirectIngressNetdevs(v)
		scoped := false
		emitIngress := func(mk func() *ruleAsm) {
			scoped = true
			if len(zoneIngressV6) > 0 {
				a := mk()
				a.daddr(famV6, zoneIngressV6, false)
				a.icmpType(famV6, []uint8{133, 134, 135, 136})
				counter(a)
			}
			// #19269: admit unicast ND (NUD NS, solicited NA, RS/RA) to any
			// link-local on this retaining view's ingress, even when fe80::
			// appeared after the snapshot and is absent from zoneIngressV6.
			ll := mk()
			ll.daddr(famV6, []string{"fe80::/10"}, false)
			ll.icmpType(famV6, []uint8{133, 134, 135, 136})
			counter(ll)
			a := mk()
			a.daddr(famV6, []string{"ff02::/16"}, false)
			a.icmpType(famV6, []uint8{133, 134, 135, 136})
			counter(a)
		}
		if len(direct) > 0 {
			d := direct
			emitIngress(func() *ruleAsm { return p.rule().iifname(d) })
		}
		for _, scope := range v.IngressVRFScopes {
			if scope.Master == "" || len(scope.Slaves) == 0 {
				continue
			}
			sc := scope
			emitIngress(func() *ruleAsm {
				return p.rule().iifname([]string{sc.Master}).sdifname(sc.Slaves)
			})
			// #16861: NDISC keeps the member as iifname with sdif
			// unset (vrf_ip6_rcv), so the master+sdif pair above
			// never matches NA/NS to the firewall. Admit members by
			// their own iifname as well. NOT a master-iifname admit:
			// non-member/co-member scope is unchanged.
			emitIngress(func() *ruleAsm {
				return p.rule().iifname(sc.Slaves)
			})
		}
		if scoped {
			anyScope = true
			continue
		}
		var addrs []string
		seen := map[string]bool{}
		for _, a := range append(append([]string{}, v.V6Addrs...), v.IngressDenyV6...) {
			if !seen[a] {
				seen[a] = true
				addrs = append(addrs, a)
			}
		}
		if len(addrs) > 0 {
			anyScope = true
			a := p.rule().daddr(famV6, addrs, false)
			a.icmpType(famV6, []uint8{133, 134, 135, 136})
			counter(a)
		}
	}
	if anyScope {
		return
	}
	if anyExcludes {
		return
	}
	a := p.rule().icmpType(famV6, []uint8{133, 134, 135, 136})
	counter(a)
}

// emitHostInboundICMPAcceptsNetlink mirrors emitHostInboundICMPAccepts: the
// v4/v6 PMTUD/error accepts plus the ND default accept (#15671 —
// emitted only when no view excluded ndp), each carrying its named
// aggregate counter (#4759). programs identifies zones whose any-service
// ND must precede a fine terminal drop.
func emitHostInboundICMPAcceptsNetlink(p *nlPlan, views []HostInboundZoneView, programs []JunosHostProgram) {
	p.rule().icmpType(famV6, []uint8{1, 2, 3, 4}).
		counterRef(HostInboundAcceptCounterName(HostInboundAcceptICMP6Error)).emit(verdictAccept()...)
	emitHostInboundNDPAcceptsCountedNetlink(p, views, true, programs)
	p.rule().icmpType(famV4, []uint8{3, 11, 12}).
		counterRef(HostInboundAcceptCounterName(HostInboundAcceptICMP4Error)).emit(verdictAccept()...)
}

// emitHostInboundMulticastGuardsNetlink mirrors the text oracle's
// ingress-scoped group/protocol admits and catalog-group default drops. It is
// deliberately before both established accepts; ambiguous/unzoned ingress and
// shared VRF slaves get drops without zone accepts.
func emitHostInboundMulticastGuardsNetlink(p *nlPlan, views []HostInboundZoneView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) {
	ambiguous := hostInboundAmbiguousIngressNetdevs(views)
	ambiguousLifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, ambiguous)
	for _, f := range []nlFamily{famV4, famV6} {
		family := familyToken(f)
		groups := config.HostInboundMulticastGroupsForFamily(family)
		if len(groups) == 0 {
			continue
		}
		if len(unzonedIngressVRFSlaves) > 0 {
			p.rule().sdifname(unzonedIngressVRFSlaves).daddr(f, groups, false).emit(verdictDrop()...)
			// #18767 F1: NDISC member-iifname twin (sdif unset).
			p.rule().iifname(unzonedIngressVRFSlaves).daddr(f, groups, false).emit(verdictDrop()...)
		}
		if len(unzonedIngressNetdevs) > 0 {
			p.rule().iifname(unzonedIngressNetdevs).daddr(f, groups, false).emit(verdictDrop()...)
		}
		for _, v := range views {
			direct := hostInboundDirectIngressNetdevs(v)
			if len(direct) > 0 {
				emitHostInboundMulticastScopeNetlink(p, v, f, groups, func(addrs []string) *ruleAsm {
					return p.rule().iifname(direct).daddr(f, addrs, false)
				})
			}
			for _, scope := range v.IngressVRFScopes {
				if scope.Master == "" || len(scope.Slaves) == 0 {
					continue
				}
				sc := scope
				emitHostInboundMulticastScopeNetlink(p, v, f, groups, func(addrs []string) *ruleAsm {
					return p.rule().iifname([]string{sc.Master}).sdifname(sc.Slaves).daddr(f, addrs, false)
				})
				// #18767 F2 / #16861: NDISC presents the VRF member as iifname with sdif unset.
				emitHostInboundMulticastScopeNetlink(p, v, f, groups, func(addrs []string) *ruleAsm {
					return p.rule().iifname(sc.Slaves).daddr(f, addrs, false)
				})
			}
		}
		if len(ambiguous) > 0 {
			p.ambiguousIngressRule(ambiguous, ambiguousLifelineSlaves).daddr(f, groups, false).emit(verdictDrop()...)
		}
	}
}

func emitHostInboundMulticastScopeNetlink(p *nlPlan, v HostInboundZoneView, f nlFamily, groups []string, scoped func([]string) *ruleAsm) {
	if hostInboundAllowsAll(v) {
		scoped(groups).emit(verdictAccept()...)
	} else {
		family := familyToken(f)
		multicastRules := v.MulticastRules
		if len(multicastRules) == 0 {
			multicastRules = config.HostInboundMulticastRules(v.Protocols)
		}
		for _, multicastRule := range multicastRules {
			if multicastRule.Family != family {
				continue
			}
			for _, frag := range renderHIMatchFragments(config.HostInboundProtocolMatch(multicastRule.Protocol, family), f) {
				a := scoped([]string{multicastRule.Group})
				frag.build(a)
				a.emit(verdictAccept()...)
			}
		}
	}
	scoped(groups).emit(verdictDrop()...)
}

// emitHostInboundNonUnicastIngressGuardsNetlink mirrors the text oracle:
// limited broadcast and IPv6 link-scope multicast are judged by the ingress
// zone rather than falling through the input chain's accept policy.
func emitHostInboundNonUnicastIngressGuardsNetlink(p *nlPlan, views []HostInboundZoneView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) {
	// MLD returns to the base-chain policy as before; do not make it a global
	// ACCEPT that skips existing host-inbound policy.
	p.rule().daddr(famV6, []string{"ff02::/16"}, false).
		icmpType(famV6, []uint8{130, 131, 132, 143}).emit(verdictReturn()...)
	ambiguous := hostInboundAmbiguousIngressNetdevs(views)
	ambiguousLifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, ambiguous)
	classes := []struct {
		family nlFamily
		addrs  []string
	}{
		{family: famV4, addrs: []string{"255.255.255.255"}},
		{family: famV6, addrs: []string{"ff02::/16"}},
	}
	for _, class := range classes {
		if len(unzonedIngressVRFSlaves) > 0 {
			p.rule().sdifname(unzonedIngressVRFSlaves).daddr(class.family, class.addrs, false).emit(verdictDrop()...)
			// #18767 F1: NDISC member-iifname twin (sdif unset).
			p.rule().iifname(unzonedIngressVRFSlaves).daddr(class.family, class.addrs, false).emit(verdictDrop()...)
		}
		if len(unzonedIngressNetdevs) > 0 {
			p.rule().iifname(unzonedIngressNetdevs).daddr(class.family, class.addrs, false).emit(verdictDrop()...)
		}
		for _, v := range views {
			direct := hostInboundDirectIngressNetdevs(v)
			if len(direct) > 0 {
				emitHostInboundNonUnicastScopeNetlink(p, v, class.family, func() *ruleAsm {
					return p.rule().iifname(direct).daddr(class.family, class.addrs, false)
				})
			}
			for _, scope := range v.IngressVRFScopes {
				if scope.Master == "" || len(scope.Slaves) == 0 {
					continue
				}
				sc := scope
				emitHostInboundNonUnicastScopeNetlink(p, v, class.family, func() *ruleAsm {
					return p.rule().iifname([]string{sc.Master}).sdifname(sc.Slaves).daddr(class.family, class.addrs, false)
				})
				// #18767 F2 / #16861: NDISC presents the VRF member as iifname with sdif unset.
				emitHostInboundNonUnicastScopeNetlink(p, v, class.family, func() *ruleAsm {
					return p.rule().iifname(sc.Slaves).daddr(class.family, class.addrs, false)
				})
			}
		}
		if len(ambiguous) > 0 {
			p.ambiguousIngressRule(ambiguous, ambiguousLifelineSlaves).daddr(class.family, class.addrs, false).emit(verdictDrop()...)
		}
	}
}

func emitHostInboundNonUnicastScopeNetlink(p *nlPlan, v HostInboundZoneView, f nlFamily, scoped func() *ruleAsm) {
	// #15931: ND default judged by the scoped ND admits ahead of this
	// guard; a retaining (or explicit-ndp) view keeps its multicast ND.
	if f == famV6 && hostInboundNDPMulticastAdmitsNetlink(v) {
		a := scoped()
		a.icmpType(famV6, []uint8{133, 134, 135, 136})
		a.counterRef(HostInboundAcceptCounterName(HostInboundAcceptICMP6ND)).emit(verdictAccept()...)
	}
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
	scoped().emit(verdictDrop()...)
}

// emitHostInboundMulticastFenceDropsNetlink keeps the host-inbound cold-boot
// fence fail-closed for every catalog group, mirroring the text oracle's
// emitHostInboundMulticastFenceDrops. The additive gap fence deliberately
// does not call this: its later base chain must not override valid grants in
// the retained main table.
func emitHostInboundMulticastFenceDropsNetlink(p *nlPlan, views []HostInboundZoneView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) {
	ambiguous := hostInboundAmbiguousIngressNetdevs(views)
	ambiguousLifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, ambiguous)
	for _, f := range []nlFamily{famV4, famV6} {
		groups := config.HostInboundMulticastGroupsForFamily(familyToken(f))
		if len(groups) == 0 {
			continue
		}
		if len(unzonedIngressVRFSlaves) > 0 {
			p.rule().sdifname(unzonedIngressVRFSlaves).daddr(f, groups, false).emit(verdictDrop()...)
			p.rule().iifname(unzonedIngressVRFSlaves).daddr(f, groups, false).emit(verdictDrop()...)
		}
		if len(ambiguous) > 0 {
			p.ambiguousIngressRule(ambiguous, ambiguousLifelineSlaves).daddr(f, groups, false).emit(verdictDrop()...)
		}
		if len(unzonedIngressNetdevs) > 0 {
			p.rule().iifname(unzonedIngressNetdevs).daddr(f, groups, false).emit(verdictDrop()...)
		}
		for _, v := range views {
			direct := hostInboundDirectIngressNetdevs(v)
			if len(direct) > 0 {
				p.rule().iifname(direct).daddr(f, groups, false).emit(verdictDrop()...)
			}
			for _, scope := range v.IngressVRFScopes {
				if scope.Master != "" && len(scope.Slaves) > 0 {
					p.rule().iifname([]string{scope.Master}).sdifname(scope.Slaves).
						daddr(f, groups, false).emit(verdictDrop()...)
					p.rule().iifname(scope.Slaves).
						daddr(f, groups, false).emit(verdictDrop()...)
				}
			}
		}
	}
}

// emitHostInboundNonUnicastFenceDropsNetlink blocks limited broadcast and
// IPv6 link-scope multicast until the current host-inbound generation is live.
// The caller places mandatory ND/MLD admits before this and established flows
// after it.
func emitHostInboundNonUnicastFenceDropsNetlink(p *nlPlan, views []HostInboundZoneView, unzonedIngressNetdevs, unzonedIngressVRFSlaves []string) {
	ambiguous := hostInboundAmbiguousIngressNetdevs(views)
	ambiguousLifelineSlaves := hostInboundAmbiguousLifelineVRFSlaves(views, ambiguous)
	for _, class := range []struct {
		family nlFamily
		addrs  []string
	}{
		{family: famV4, addrs: []string{"255.255.255.255"}},
		{family: famV6, addrs: []string{"ff02::/16"}},
	} {
		if len(unzonedIngressVRFSlaves) > 0 {
			p.rule().sdifname(unzonedIngressVRFSlaves).daddr(class.family, class.addrs, false).emit(verdictDrop()...)
			p.rule().iifname(unzonedIngressVRFSlaves).daddr(class.family, class.addrs, false).emit(verdictDrop()...)
		}
		if len(unzonedIngressNetdevs) > 0 {
			p.rule().iifname(unzonedIngressNetdevs).daddr(class.family, class.addrs, false).emit(verdictDrop()...)
		}
		for _, v := range views {
			direct := hostInboundDirectIngressNetdevs(v)
			ndExempt := class.family == famV6 && hostInboundNDPMulticastAdmitsNetlink(v)
			if len(direct) > 0 {
				if ndExempt {
					a := p.rule().iifname(direct).daddr(famV6, class.addrs, false)
					a.icmpType(famV6, []uint8{133, 134, 135, 136})
					a.emit(verdictAccept()...)
				}
				p.rule().iifname(direct).daddr(class.family, class.addrs, false).emit(verdictDrop()...)
			}
			for _, scope := range v.IngressVRFScopes {
				if scope.Master != "" && len(scope.Slaves) > 0 {
					if ndExempt {
						a := p.rule().iifname([]string{scope.Master}).sdifname(scope.Slaves).daddr(famV6, class.addrs, false)
						a.icmpType(famV6, []uint8{133, 134, 135, 136})
						a.emit(verdictAccept()...)
						// #16861: NDISC member-iifname twin (sdif unset).
						b := p.rule().iifname(scope.Slaves).daddr(famV6, class.addrs, false)
						b.icmpType(famV6, []uint8{133, 134, 135, 136})
						b.emit(verdictAccept()...)
					}
					p.rule().iifname([]string{scope.Master}).sdifname(scope.Slaves).
						daddr(class.family, class.addrs, false).emit(verdictDrop()...)
					// #16861: member-iifname traffic (NDISC included)
					// reaches this drop with no sdif; judge it here.
					p.rule().iifname(scope.Slaves).
						daddr(class.family, class.addrs, false).emit(verdictDrop()...)
				}
			}
		}
		if len(ambiguous) > 0 {
			p.ambiguousIngressRule(ambiguous, ambiguousLifelineSlaves).daddr(class.family, class.addrs, false).emit(verdictDrop()...)
		}
	}
}

// emitJunosHostMulticastProgramJumpsNetlink mirrors the text oracle: explicit
// fine-program denies inspect catalog-group packets before coarse multicast
// admission, while permits return to the zone protocol gate.
func emitJunosHostMulticastProgramJumpsNetlink(p *nlPlan, programs []JunosHostProgram) {
	for i, prog := range programs {
		if len(prog.IngressIfnames) == 0 && len(prog.IngressVRFScopes) == 0 {
			continue
		}
		for _, f := range []nlFamily{famV4, famV6} {
			groups := config.HostInboundMulticastGroupsForFamily(familyToken(f))
			if len(groups) == 0 {
				continue
			}
			if len(prog.IngressIfnames) > 0 {
				p.rule().iifname(prog.IngressIfnames).daddr(f, groups, false).
					emit(verdictJump(HostInboundJunosHostChainName(i, prog.Zone))...)
			}
			for _, scope := range prog.IngressVRFScopes {
				if scope.Master != "" && len(scope.Slaves) > 0 {
					p.rule().iifname([]string{scope.Master}).sdifname(scope.Slaves).daddr(f, groups, false).
						emit(verdictJump(HostInboundJunosHostChainName(i, prog.Zone))...)
				}
			}
		}
	}
}

// emitHostInboundZoneNetlink mirrors emitHostInboundZone for one zone/family.
func emitHostInboundZoneNetlink(p *nlPlan, v HostInboundZoneView, f nlFamily, addrs []string) {
	if len(addrs) == 0 {
		return
	}
	if hostInboundAllowsAll(v) {
		p.rule().daddr(f, addrs, false).emit(verdictAccept()...)
		return
	}
	family := familyToken(f)
	for _, frag := range hostInboundMatchFragments(v, f) {
		a := p.rule().daddr(f, addrs, false)
		frag.build(a)
		if frag.reject {
			a.emit(rejectTCPReset()...)
		} else {
			a.emit(verdictAccept()...)
		}
	}
	// Catch-all default-deny with named counter (#3361).
	cn := HostInboundDenyCounterName(v.Zone, family)
	p.rule().daddr(f, addrs, false).counterRef(cn).emit(verdictDrop()...)
}

// emitUnzonedHostInboundDenyNetlink mirrors emitUnzonedHostInboundDeny (#4420).
func emitUnzonedHostInboundDenyNetlink(p *nlPlan, f nlFamily, family string, addrs []string) {
	if len(addrs) == 0 {
		return
	}
	cn := HostInboundDenyCounterName(unzonedHostInboundZoneLabel, family)
	p.rule().daddr(f, addrs, false).counterRef(cn).emit(verdictDrop()...)
}

// emitJunosHostProgramJumpNetlink mirrors emitJunosHostProgramJump (#4146,
// #9504): the ident exemption shield, then the iifname-scoped jump to the
// zone's subchain. There is deliberately NO IKE shield (#10524, mirroring the
// text-oracle deletion): the fine DENY governs denied sources' IKE.
func emitJunosHostProgramJumpNetlink(p *nlPlan, index int, prog JunosHostProgram) {
	// #10524: the pre-fix IKE accept (`iifname <IKEExemptNetdevs> udp dport
	// { 500, 4500 } accept`) is deleted here exactly as in the text oracle —
	// its terminal accept re-admitted denied IKE ahead of the fine jump.
	// Ident shield KEPT (mirroring the oracle disposition): a terminal TCP RST
	// still refuses the connection and cannot re-admit traffic.
	if prog.HasApplicationAnyDeny && prog.CoarseIdentResets {
		if len(prog.IdentResetNetdevs) > 0 {
			p.rule().iifname(prog.IdentResetNetdevs).
				l4Port(protoTCP, "dport", []nlPort{{113, 113}}, false).
				emit(rejectTCPReset()...)
		}
		for _, scope := range prog.IdentResetVRFScopes {
			if scope.Master != "" && len(scope.Slaves) > 0 {
				p.rule().iifname([]string{scope.Master}).sdifname(scope.Slaves).
					l4Port(protoTCP, "dport", []nlPort{{113, 113}}, false).
					emit(rejectTCPReset()...)
			}
		}
	}
	if len(prog.IngressIfnames) > 0 {
		p.rule().iifname(prog.IngressIfnames).emit(verdictJump(HostInboundJunosHostChainName(index, prog.Zone))...)
	}
	for _, scope := range prog.IngressVRFScopes {
		if scope.Master != "" && len(scope.Slaves) > 0 {
			p.rule().iifname([]string{scope.Master}).sdifname(scope.Slaves).
				emit(verdictJump(HostInboundJunosHostChainName(index, prog.Zone))...)
		}
	}
}

// emitJunosHostProgramChainNetlink mirrors emitJunosHostProgramChain: the zone's
// rules in first-match order, IPv4 then IPv6.
func emitJunosHostProgramChainNetlink(p *nlPlan, prog JunosHostProgram) {
	for _, r := range prog.RulesV4 {
		emitJunosHostRuleNetlink(p, prog.Zone, r)
	}
	for _, r := range prog.RulesV6 {
		emitJunosHostRuleNetlink(p, prog.Zone, r)
	}
}

// emitJunosHostRuleNetlink mirrors emitJunosHostRule: the family guard, the L4
// fragment, the address predicates, then the counter and verdict. A verdict
// that answers TCP with a RST splits an `application any` rule, TCP first.
func emitJunosHostRuleNetlink(p *nlPlan, zone string, r JunosHostDenyRule) {
	f := famFor(r.Family)
	cn := HostInboundJunosHostDenyCounterName(zone, r.Family)
	finish := func(a *ruleAsm, tcp bool) {
		applyJunosHostSrcPredicate(a, f, r)
		applyJunosHostDstPredicate(a, f, r)
		switch {
		case r.Verdict == config.JunosHostReturn:
			a.emit(verdictReturn()...)
		case r.Verdict.SplitsTCP() && tcp:
			a.counterRef(cn)
			a.emit(rejectTCPReset()...)
		case r.Verdict == config.JunosHostReject:
			a.counterRef(cn)
			a.emit(rejectICMPXAdminProhibited()...)
		default:
			a.counterRef(cn)
			a.emit(verdictDrop()...)
		}
	}
	if len(r.L4) == 0 {
		if r.Verdict.SplitsTCP() {
			a := p.rule()
			a.needNfproto(f)
			a.needL4proto(protoTCP)
			finish(a, true)
		}
		a := p.rule()
		a.needNfproto(f)
		finish(a, false)
		return
	}
	for _, l4 := range r.L4 {
		a := p.rule()
		a.needNfproto(f)
		applyJunosHostL4(a, f, l4)
		finish(a, l4.Proto == protoTCP)
	}
}

// applyJunosHostL4 mirrors renderJunosHostL4.
func applyJunosHostL4(a *ruleAsm, f nlFamily, l4 JunosHostDenyL4) {
	switch l4.Proto {
	case config.HostInboundProtoTCP, config.HostInboundProtoUDP:
		proto := l4.Proto
		matched := false
		if len(l4.Ports) > 0 {
			a.l4Port(proto, "dport", portsFromSpec(l4.Ports), false)
			matched = true
		}
		if len(l4.SourcePorts) > 0 {
			a.l4Port(proto, "sport", portsFromSpec(l4.SourcePorts), false)
			matched = true
		}
		if !matched {
			a.l4protoSet([]uint8{proto})
		}
	case config.HostInboundProtoICMP, config.HostInboundProtoICMPv6:
		if l4.ICMPType == nil {
			a.l4protoSet([]uint8{l4.Proto})
			return
		}
		a.icmpType(f, []uint8{*l4.ICMPType})
		if l4.ICMPCode != nil {
			a.icmpCode(f, []uint8{*l4.ICMPCode})
		}
	default:
		a.l4protoSet([]uint8{l4.Proto})
	}
}

// applyJunosHostSrcPredicate mirrors junosHostSrcPredicate: the positive /
// excluded / any source match.
func applyJunosHostSrcPredicate(a *ruleAsm, f nlFamily, r JunosHostDenyRule) {
	switch {
	case r.SrcExcluded && len(r.Src) > 0:
		a.saddr(f, r.Src, true)
	case r.SrcAny || (r.SrcExcluded && len(r.Src) == 0):
		// match every source (no positive saddr predicate)
	default:
		if len(r.Src) > 0 {
			a.saddr(f, r.Src, false)
		}
	}
}

// applyJunosHostDstPredicate mirrors junosHostDstPredicate: the positive /
// excluded / any destination match from an explicit `match destination-address`.
// Emitted AFTER the source predicate so the expression order matches the
// exec-nft oracle byte for byte (the T1 parity gate diffs kernel rule dumps,
// which preserve expression order).
func applyJunosHostDstPredicate(a *ruleAsm, f nlFamily, r JunosHostDenyRule) {
	switch {
	case r.DstExcluded && len(r.Dst) > 0:
		a.daddr(f, r.Dst, true)
	case r.DstAny || (r.DstExcluded && len(r.Dst) == 0):
		// match every destination (no positive daddr predicate)
	default:
		if len(r.Dst) > 0 {
			a.daddr(f, r.Dst, false)
		}
	}
}

// --- service/protocol fragment derivation -----------------------------------

// hiFragment is one deduped host-inbound service/protocol match: a canonical
// dedup key, whether it rejects (ident-reset) or accepts, and a builder that
// appends the match exprs to a rule assembler.
type hiFragment struct {
	key    string
	reject bool
	build  func(a *ruleAsm)
}

// hostInboundMatchFragments mirrors hostInboundMatchSet: the de-duplicated,
// order-preserving service+protocol match fragments for a zone/family. Dedup is
// on the canonical match key (equivalent to the oracle's nft-fragment-string
// dedup), so two tokens yielding the same match collapse to one rule.
func hostInboundMatchFragments(v HostInboundZoneView, f nlFamily) []hiFragment {
	family := familyToken(f)
	var out []hiFragment
	seen := map[string]bool{}
	add := func(frag hiFragment) {
		if frag.key == "" || seen[frag.key] {
			return
		}
		seen[frag.key] = true
		out = append(out, frag)
	}
	// #3226: mirror the oracle — expand each authored token to the concrete
	// services it stands for (`all` → the named-service union) and take the
	// reject verdict from the CONCRETE token. Keying `reject` on the AUTHORED
	// token would render `all`'s expanded tcp/113 fragment as an ACCEPT, since
	// `all` != "ident-reset", admitting ident probes the per-token form resets.
	for _, s := range v.SystemServices {
		for _, sub := range config.HostInboundServiceTokenExpansion(s) {
			reject := sub == "ident-reset"
			for _, frag := range renderHIMatchFragments(config.HostInboundServiceMatchWithPCPPort(sub, family, v.PCPListenPort), f) {
				frag.reject = reject
				add(frag)
			}
		}
	}
	for _, prot := range v.Protocols {
		for _, frag := range renderHIMatchFragments(config.HostInboundProtocolMatch(prot, family), f) {
			add(frag)
		}
	}
	return out
}

// renderHIMatchFragments mirrors renderHostInboundMatches: it lowers a token's
// []config.L4Match into ordered match fragments, coalescing consecutive
// same-proto ICMP matches into a single type set.
func renderHIMatchFragments(ms []config.L4Match, f nlFamily) []hiFragment {
	var out []hiFragment
	for i := 0; i < len(ms); {
		m := ms[i]
		switch m.Proto {
		case config.HostInboundProtoICMP, config.HostInboundProtoICMPv6:
			var types []uint8
			for i < len(ms) && ms[i].Proto == m.Proto && ms[i].ICMPType != nil {
				types = append(types, *ms[i].ICMPType)
				i++
			}
			if len(types) == 0 {
				i++
				continue
			}
			tvals := types
			out = append(out, hiFragment{
				key:   familyToken(f) + ":icmp:" + intsKey(u8ToInts(tvals)),
				build: func(a *ruleAsm) { a.icmpType(f, tvals) },
			})
		case config.HostInboundProtoTCP:
			ports := portsFromConfig(m.Ports)
			out = append(out, hiFragment{
				key:   "tcp:" + portsKey(ports),
				build: func(a *ruleAsm) { a.l4Port(protoTCP, "dport", ports, false) },
			})
			i++
		case config.HostInboundProtoUDP:
			ports := portsFromConfig(m.Ports)
			out = append(out, hiFragment{
				key:   "udp:" + portsKey(ports),
				build: func(a *ruleAsm) { a.l4Port(protoUDP, "dport", ports, false) },
			})
			i++
		default:
			proto := m.Proto
			out = append(out, hiFragment{
				key:   "l4proto:" + strconv.Itoa(int(proto)),
				build: func(a *ruleAsm) { a.l4protoSet([]uint8{proto}) },
			})
			i++
		}
	}
	return out
}

// hostInboundEmitsDrop mirrors hostInboundEmitsDrop in the oracle.
func hostInboundEmitsDrop(v HostInboundZoneView, addrs []string) bool {
	return len(addrs) > 0 && !hostInboundAllowsAll(v)
}

// hostInboundAllowsAll mirrors hostInboundAllowsAll in the oracle.
func hostInboundAllowsAll(v HostInboundZoneView) bool {
	for _, s := range v.SystemServices {
		if config.HostInboundFullAdmitService(s) {
			return true
		}
	}
	return false
}

// --- shared helpers ---------------------------------------------------------

const (
	protoTCP = 6
	protoUDP = 17
)

func familyToken(f nlFamily) string {
	if f.v6 {
		return "ip6"
	}
	return "ip"
}

func portsFromConfig(prs []config.PortRange) []nlPort {
	out := make([]nlPort, len(prs))
	for i, pr := range prs {
		out[i] = nlPort{lo: pr.Lo, hi: pr.Hi}
	}
	return out
}

func portsFromSpec(prs []PortRange) []nlPort {
	out := make([]nlPort, len(prs))
	for i, pr := range prs {
		out[i] = nlPort{lo: pr.Lo, hi: pr.Hi}
	}
	return out
}

func portsFromUint16(ports []uint16) []nlPort {
	out := make([]nlPort, len(ports))
	for i, p := range ports {
		out[i] = nlPort{lo: p, hi: p}
	}
	return out
}

func portsKey(ports []nlPort) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		if p.isRange() {
			parts[i] = strconv.Itoa(int(p.lo)) + "-" + strconv.Itoa(int(p.hi))
		} else {
			parts[i] = strconv.Itoa(int(p.lo))
		}
	}
	return strings.Join(parts, ",")
}

func intsKey(vals []int) string {
	sorted := append([]int(nil), vals...)
	sort.Ints(sorted)
	parts := make([]string, len(sorted))
	for i, v := range sorted {
		parts[i] = strconv.Itoa(v)
	}
	return strings.Join(parts, ",")
}

func u8ToInts(vals []uint8) []int {
	out := make([]int, len(vals))
	for i, v := range vals {
		out[i] = int(v)
	}
	return out
}

// emitHostInboundScreenFloodNetlink keeps the original-direction placement
// consistent with the text renderer: replies are screened before their accept,
// original ICMP before mandatory accepts, and other original traffic after
// fine junos-host policy. The phases partition each screen profile so it is
// emitted once per direction.
func emitHostInboundScreenFloodNetlink(p *nlPlan, rules []HostInboundScreenFloodRule, phase HostInboundScreenFloodPhase) {
	for _, screen := range rules {
		isICMP := screen.Protocol == "icmp" || screen.Protocol == "icmpv6"
		if phase == HostInboundScreenFloodOriginalICMP && !isICMP {
			continue
		}
		if phase == HostInboundScreenFloodOriginalNonICMP && isICMP {
			continue
		}
		reply := phase == HostInboundScreenFloodReplyDirection
		var sourceSet, aggregateSet *expr.Dynset
		if screen.SourceThreshold > 0 {
			sourceSet = addHostInboundScreenFloodSet(p, screen, true, reply)
		}
		if screen.AggregateThreshold > 0 && p.err == nil {
			aggregateSet = addHostInboundScreenFloodSet(p, screen, false, reply)
		}
		emit := func(base func() *ruleAsm) {
			if sourceSet != nil {
				perSource := base()
				if perSource != nil {
					perSource.add(hostInboundScreenSourceKey(screen)).
						add(sourceSet).
						counterRef(HostInboundScreenFloodCounterName(screen, true))
					if screen.AlarmWithoutDrop {
						perSource.add(hostInboundScreenFloodAlarm(screen, true)...)
						perSource.emit()
					} else {
						perSource.emit(verdictDrop()...)
					}
				}
			}
			if aggregateSet != nil && p.err == nil {
				aggregate := base()
				if aggregate != nil {
					aggregate.add(hostInboundScreenAggregateKey()).
						add(aggregateSet).
						counterRef(HostInboundScreenFloodCounterName(screen, false))
					if screen.AlarmWithoutDrop {
						aggregate.add(hostInboundScreenFloodAlarm(screen, false)...)
						aggregate.emit()
					} else {
						aggregate.emit(verdictDrop()...)
					}
				}
			}
		}
		makeBase := func(scope func(*ruleAsm)) func() *ruleAsm {
			return func() *ruleAsm {
				a := p.rule()
				if phase == HostInboundScreenFloodReplyDirection {
					a.ctEstablishedRelated().ctDirectionReply()
				}
				scope(a)
				switch screen.Protocol {
				case "udp":
					a.needL4proto(uint8(unix.IPPROTO_UDP))
				case "icmp":
					a.icmpTypeExcept(famV4, hostInboundScreenFloodExemptICMPv4Types)
				case "icmpv6":
					a.icmpTypeExcept(famV6, hostInboundScreenFloodExemptICMPv6Types)
				case "tcp-syn":
					a.tcpFlags(0x02, 0x10)
				default:
					return nil
				}
				return a
			}
		}
		if len(screen.IngressNetdevs) > 0 || len(screen.IngressVRFScopes) == 0 {
			emit(makeBase(func(a *ruleAsm) {
				if len(screen.IngressNetdevs) > 0 {
					a.iifname(screen.IngressNetdevs)
					a.needNfproto(screenFloodFamily(screen))
				} else {
					a.daddr(screenFloodFamily(screen), screen.Addresses, false)
				}
			}))
		}
		for _, scope := range screen.IngressVRFScopes {
			if scope.Master == "" || len(scope.Slaves) == 0 {
				continue
			}
			emit(makeBase(func(a *ruleAsm) {
				a.iifname([]string{scope.Master}).sdifname(scope.Slaves)
				a.needNfproto(screenFloodFamily(screen))
			}))
		}
		if (len(screen.IngressNetdevs) > 0 || len(screen.IngressVRFScopes) > 0) && len(screen.Addresses) > 0 {
			emit(makeBase(func(a *ruleAsm) {
				a.daddr(screenFloodFamily(screen), screen.Addresses, false)
			}))
		}
	}
}

func screenFloodLimit(rate uint32) *expr.Limit {
	return &expr.Limit{
		Type:  expr.LimitTypePkts,
		Rate:  uint64(rate),
		Over:  true,
		Unit:  expr.LimitTimeSecond,
		Burst: rate,
	}
}

func hostInboundScreenFloodAlarm(screen HostInboundScreenFloodRule, source bool) []expr.Any {
	return []expr.Any{
		&expr.Limit{
			Type:  expr.LimitTypePkts,
			Rate:  1,
			Unit:  expr.LimitTimeSecond,
			Burst: 1,
		},
		&expr.Log{
			Level: expr.LogLevelWarning,
			Key:   1<<unix.NFTA_LOG_PREFIX | 1<<unix.NFTA_LOG_LEVEL,
			Data:  []byte(HostInboundScreenFloodAlarmPrefix(screen, source)),
		},
	}
}

func screenFloodFamily(rule HostInboundScreenFloodRule) nlFamily {
	if rule.Family == "ip6" {
		return famV6
	}
	return famV4
}

func hostInboundScreenAggregateKey() *expr.Immediate {
	return &expr.Immediate{Register: 1, Data: []byte{0, 0, 0, 0}}
}

func hostInboundScreenSourceKey(rule HostInboundScreenFloodRule) *expr.Payload {
	offset, length := uint32(12), uint32(4)
	if rule.Family == "ip6" {
		offset, length = 8, 16
	}
	return &expr.Payload{
		DestRegister: 1,
		Base:         expr.PayloadBaseNetworkHeader,
		Offset:       offset,
		Len:          length,
	}
}

// declareHostInboundScreenFloodSets pre-declares all dynamic meter sets in the
// same deterministic order as the text oracle so table dumps match regardless
// of phase ordering (#19216).
func declareHostInboundScreenFloodSets(p *nlPlan, rules []HostInboundScreenFloodRule) {
	for _, rule := range rules {
		for _, reply := range []bool{true, false} {
			if rule.SourceThreshold > 0 {
				ensureHostInboundScreenFloodSet(p, rule, true, reply)
			}
			if rule.AggregateThreshold > 0 {
				ensureHostInboundScreenFloodSet(p, rule, false, reply)
			}
		}
	}
}

func ensureHostInboundScreenFloodSet(p *nlPlan, rule HostInboundScreenFloodRule, source, reply bool) *nftables.Set {
	if p.err != nil {
		return nil
	}
	setName := HostInboundScreenFloodAggregateSetName(rule, reply)
	keyType := nftables.TypeMark
	size := uint32(1)
	if source {
		setName = HostInboundScreenFloodSetName(rule, reply)
		keyType = nftables.TypeIPAddr
		if rule.Family == "ip6" {
			keyType = nftables.TypeIP6Addr
		}
		size = HostInboundScreenFloodMeterSize
	}
	set := p.screenFloodSets[setName]
	if set == nil {
		set = &nftables.Set{
			Table:      p.table,
			Name:       setName,
			Dynamic:    true,
			HasTimeout: true,
			Timeout:    HostInboundScreenFloodMeterTimeout,
			Size:       size,
			KeyType:    keyType,
		}
		if err := p.c.AddSet(set, nil); err != nil {
			p.fail(fmt.Errorf("add host-inbound screen flood meter set %q: %w", set.Name, err))
			return nil
		}
		if p.screenFloodSets == nil {
			p.screenFloodSets = make(map[string]*nftables.Set)
		}
		p.screenFloodSets[set.Name] = set
	}
	return set
}

func addHostInboundScreenFloodSet(p *nlPlan, rule HostInboundScreenFloodRule, source, reply bool) *expr.Dynset {
	set := ensureHostInboundScreenFloodSet(p, rule, source, reply)
	if set == nil {
		return nil
	}
	rate := rule.AggregateThreshold
	if source {
		rate = rule.SourceThreshold
	}
	return &expr.Dynset{
		SrcRegKey: 1,
		SetID:     set.ID,
		SetName:   set.Name,
		Operation: uint32(unix.NFT_DYNSET_OP_UPDATE),
		Exprs:     []expr.Any{screenFloodLimit(rate)},
	}
}

// hostInboundNDPMulticastAdmitsNetlink mirrors the text form: every
// default-retaining view keeps multicast ND (empty-token included);
// only an `ndp except` view loses it. The accept is counted.
func hostInboundNDPMulticastAdmitsNetlink(v HostInboundZoneView) bool {
	return hostInboundViewNDPDefault(v)
}
