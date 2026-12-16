package nftables

// stale_reply_guard.go is the shared SSOT for the #10752 (g1-input-F3, TCP)
// / #10764 (UDP twin) stale-reply guard: the set of box-side (proto, port)
// tuples a box-oriented conntrack entry may be revoked for.
//
// Background: the xpf_hostinbound chain leads with
// `ct state established,related ct direction reply accept` ahead of zone
// judgement. A conntrack entry created box-oriented (ORIG box→peer) — via
// TCP mid-stream pickup under nf_conntrack_tcp_loose=1 (#10752) or via a
// firewall-originated datagram such as IKE DPD (#10764) — has
// Forward.DstIP = the peer, so the #5566 flush predicate (which keys on the
// original-direction destination) keeps it forever, while the peer's packets
// ride the reply-direction accept. The guard closes this with a catalog drop
// ahead of the reply accept (emitted by both the daemon text oracle and this
// package's netlink renderer, parity-proven):
//
//   - `ct state established,related ct direction reply <fam> daddr
//     <covered-addrs> <proto> dport <catalog> drop`, where catalog ports
//     the current config does NOT admit are selected. Replies to still-
//     admitted services and non-catalog tuples continue to rule 2.
//
// The #5566 flush filter and the #9506 fence predicate use the same catalog
// to decide which box-oriented entries to delete: a box-oriented entry is
// flushable iff its box-side (proto, sport) is in the catalog and is not
// admitted by the current config for the box address. One catalog, three
// consumers (text guard, netlink guard, conntrack matchers) — it cannot
// drift.
//
// Catalog membership is derived from the #3627 B1a SSOT, never hand-listed:
//
//   - TCP: discrete system-service and routing-protocol ports, except
//     well-known client-role ports (BGP/LDP/MSDP and legacy rlogin/rsh/rexec).
//     The box can originate connections from those ports, so treating every
//     box-side service port as stale would break established control-plane or
//     client sessions when the interface's host-inbound set omits the service.
//   - UDP: discrete system-service ports except the client-role exemptions
//     below. UDP routing-protocol ports (RIP/RIPng/BFD/LDP) remain outside the
//     catalog because the box originates control-plane traffic from them.
//   - Excluded everywhere: port RANGES (traceroute's 33434-33523 overlaps the
//     default 32768-60999 ephemeral range), bare IP protocols, and ICMP.
//
// UDP client-role exemptions (kept out of the catalog, so the guard and
// matchers always let them ride rule 2):
//
//   - DHCPv4/6 ports: the DHCP client speaks FROM these ports. Guarding them
//     would break address acquisition on interfaces whose zone omits DHCP.
//   - NTP/123: chrony is the appliance time client; its source-port selection
//     is not pinned here, so keep it unguarded rather than risk breaking NTP.
//
// The residual hole is the exempt client-role set, services with no
// authoritative L4 tuple, and non-catalog/custom TCP sports (e.g. 2222
// admitted only packet-wide via `any-service`). The conntrack tuple alone
// cannot distinguish a service reply from an outbound client using that same
// source port; those tuples are kept rather than risking a false revocation
// of control-plane or client traffic. Bare-protocol and ranged flows are
// likewise unguarded. These limits preserve service-specific enforcement for
// the catalogued TCP/UDP tuples while keeping the normal ephemeral-source
// reply path intact. Non-catalog box-oriented entries were kept identically
// by the pre-PR DstIP-only predicate, so this is status-quo-ante bounded by
// conntrack idle-expiry — active traffic refreshes entries indefinitely, so
// the matrix procedures (delete + verify), not the timeout, are the durable
// close. Not a revocation-timeliness regression.

import (
	"net/netip"
	"sort"

	"github.com/psaab/xpf/pkg/config"
)

// staleReplyExemptUDPTokens are system-service tokens whose UDP tuples are
// client-role link-operation ports the box itself originates FROM. See the
// package comment above for why each is exempt.
var staleReplyExemptUDPTokens = map[string]bool{
	"dhcp":   true,
	"bootp":  true,
	"dhcpv6": true,
	"ntp":    true,
}

// StaleReplyGuardPorts is the per-family guardable port set: sorted-unique
// discrete ports. A box-side (proto, port) tuple is guardable iff it is in
// the corresponding set.
type StaleReplyGuardPorts struct {
	TCP []uint16
	UDP []uint16
}

// HostInboundStaleReplyCatalog returns the guardable port catalog for one
// nft family ("ip" / "ip6"). Pure function of the config SSOT — both nft
// renderers and both conntrack matchers derive from it, so they agree by
// construction. Output is sorted ascending and deduplicated (deterministic
// across map iteration orders, so parity byte-equality holds).
func HostInboundStaleReplyCatalog(family string) StaleReplyGuardPorts {
	tcpSet := map[uint16]bool{}
	udpSet := map[uint16]bool{}
	// #20011: include xpf-only "pcp" (excluded from Junos `system-services all`
	// expansion) so stale-reply guards cover UDP/5351 alongside Junos services.
	tokens := append(append([]string(nil), config.HostInboundAllExpansionServices()...), "pcp")
	for _, tok := range tokens {
		for _, m := range config.HostInboundServiceMatch(tok, family) {
			switch m.Proto {
			case config.HostInboundProtoTCP:
				addDiscretePorts(tcpSet, m.Ports, staleReplyExemptTCPPorts)
			case config.HostInboundProtoUDP:
				if staleReplyExemptUDPTokens[tok] {
					continue
				}
				addDiscretePorts(udpSet, m.Ports, staleReplyExemptUDPPorts)
			}
		}
	}
	// Routing protocols contribute only TCP listeners the box does not
	// originate from. UDP protocols and the bidirectional TCP control-plane
	// ports remain outside the catalog; see staleReplyExemptTCPPorts above.
	for _, m := range config.HostInboundProtocolMatch("all", family) {
		if m.Proto == config.HostInboundProtoTCP {
			addDiscretePorts(tcpSet, m.Ports, staleReplyExemptTCPPorts)
		}
	}
	return StaleReplyGuardPorts{TCP: sortedPortKeys(tcpSet), UDP: sortedPortKeys(udpSet)}
}

// StaleReplyGuardRule drops reply-direction traffic to a covered local address
// when the reply's destination port is a currently denied catalog tuple.
// Addresses and ports are deterministic sorted slices for both renderers.
// Ingress scopes the rule to an arrival interface set (#9637 ingress-zone
// policy): when empty the rule is destination-only (fence guards); otherwise
// it matches `iifname <set>` (IngressNegated=false) or `iifname != <set>`
// (IngressNegated=true, the uncovered-ingress fallback which also excludes
// the trusted reinject TUN so userspace-adjudicated reinjects keep their
// exemption). Ingress is sorted for deterministic rendering.
type StaleReplyGuardRule struct {
	Family            string
	Proto             uint8
	Ports             []uint16
	Addresses         []string
	Ingress           []string
	IngressNegated    bool
	IngressVRFScopes  []config.HostInboundVRFIngressScope
	IngressVRFNegated bool
}

type staleReplyAdmit struct {
	tcp []config.PortRange
	udp []config.PortRange
}

// HostInboundStaleReplyGuardRules derives the denied reply-tuple rules from
// the same desired views used to render the ordinary host-inbound chain,
// reconciled with effective ingress-zone policy (#9637) and trusted
// reinjection semantics.
//
// Junos judges host-inbound traffic by the zone of the interface it arrives
// on, whichever local address it names. A destination-owner-only guard is
// wrong in both disagreement directions: it drops replies the ingress zone
// permits (ingress-permits/owner-denies) and admits replies the ingress zone
// denies (ingress-denies/owner-permits), because the broad reply accept
// precedes ingress adjudication. The guard therefore has three layers:
//
//   - per-ingress-view rules: `iifname <view netdevs> daddr <all judged
//     dests> dport <denied by that view>` — the view's own policy judges
//     every destination, matching emitHostInboundZoneIngress;
//   - ambiguous-ingress rules: `iifname <deny netdevs> daddr <owner address>
//     dport <denied by destination-owner policy>` — the same rights used by
//     the per-address admits before the counted ambiguous catch-all;
//   - uncovered-ingress fallback: `iifname != <covered+deny[+reinject]> daddr
//     <owner address> dport <denied by owner policy>` — packets arriving where
//     no ingress view judges fall back to destination-owner policy. The trusted
//     reinject TUN (xpf-usp0) is excluded only when trustedReinject is true (the
//     chain will actually render the reinject accept: dataplane fresh AND
//     addressed views). When stale or viewless, TUN packets are guarded like any
//     other uncovered arrival since no exemption exists to preserve.
//
// An address admitted by any-service is omitted from ambiguous and uncovered
// guards, matching the chain's address-level union semantics. A view admitting
// any-service emits no per-ingress guard. Unzoned addresses have an empty owner
// admit set and are included in every per-ingress destination set. WG listen
// ports are excluded from catalog denial because a separate host-inbound
// mismatch guard evaluates their transport-zone ingress and local destination.
func HostInboundStaleReplyGuardRules(views []HostInboundZoneView, unzonedV4, unzonedV6 []string, wgListenPorts []uint16, trustedReinject bool) []StaleReplyGuardRule {
	wg := make(map[uint16]bool, len(wgListenPorts))
	for _, port := range wgListenPorts {
		wg[port] = true
	}
	judgedV4, judgedV6 := hostInboundIngressDestinations(views, unzonedV4, unzonedV6)
	sortedV4 := append([]string(nil), judgedV4...)
	sortedV6 := append([]string(nil), judgedV6...)
	sort.Strings(sortedV4)
	sort.Strings(sortedV6)

	var out []StaleReplyGuardRule
	// Per-ingress-view guards.
	for _, v := range views {
		if hostInboundAllowsAll(v) {
			continue
		}
		type ingressPath struct {
			netdevs []string
			vrf     []config.HostInboundVRFIngressScope
		}
		var paths []ingressPath
		if direct := staleReplySortedUniqueStrings(hostInboundDirectIngressNetdevs(v)); len(direct) > 0 {
			paths = append(paths, ingressPath{netdevs: direct})
		}
		for _, scope := range v.IngressVRFScopes {
			if scope.Master != "" && len(scope.Slaves) > 0 {
				slaves := staleReplySortedUniqueStrings(scope.Slaves)
				paths = append(paths, ingressPath{vrf: []config.HostInboundVRFIngressScope{{Master: scope.Master, Slaves: slaves}}})
			}
		}
		for _, path := range paths {
			for _, fam := range []struct {
				name  string
				dests []string
			}{{"ip", sortedV4}, {"ip6", sortedV6}} {
				if len(fam.dests) == 0 {
					continue
				}
				admit := staleReplyViewAdmit(v, fam.name)
				catalog := HostInboundStaleReplyCatalog(fam.name)
				for _, pair := range []struct {
					proto uint8
					ports []uint16
					allow []config.PortRange
				}{{config.HostInboundProtoTCP, catalog.TCP, admit.tcp}, {config.HostInboundProtoUDP, catalog.UDP, admit.udp}} {
					denied := staleReplyDeniedPorts(pair.ports, pair.allow, pair.proto, wg)
					if len(denied) > 0 {
						out = append(out, StaleReplyGuardRule{
							Family: fam.name, Proto: pair.proto, Ports: denied,
							Addresses:        append([]string(nil), fam.dests...),
							Ingress:          append([]string(nil), path.netdevs...),
							IngressVRFScopes: path.vrf,
						})
					}
				}
			}
		}
	}
	// Ambiguous ingress has no unique view, so stale reply guards use the same
	// destination-owner rights that the chain applies before the counted
	// ambiguous catch-all. This protects denied reply tuples without shadowing
	// services admitted for the destination address.
	admit, allowsAll := staleReplyOwnerAdmits(views, unzonedV4, unzonedV6)
	for ip := range allowsAll {
		delete(admit, ip)
	}
	addrs := make([]netip.Addr, 0, len(admit))
	for ip := range admit {
		addrs = append(addrs, ip)
	}
	sort.Slice(addrs, func(i, j int) bool { return addrs[i].Less(addrs[j]) })
	lifelineSharedAddrs := make(map[netip.Addr]bool)
	for _, v := range views {
		for _, raw := range append(append([]string(nil), v.IngressDenyV4...), v.IngressDenyV6...) {
			if ip, err := netip.ParseAddr(raw); err == nil {
				lifelineSharedAddrs[ip.Unmap()] = true
			}
		}
	}
	otherOwnerAddrs := make(map[netip.Addr]bool, len(addrs))
	for _, ip := range addrs {
		if !lifelineSharedAddrs[ip] {
			otherOwnerAddrs[ip] = true
		}
	}
	appendOwnerGuards := func(ingress []string, ingressNegated bool, vrf []config.HostInboundVRFIngressScope, vrfNegated bool, selected map[netip.Addr]bool) {
		for _, ip := range addrs {
			if selected != nil && !selected[ip] {
				continue
			}
			a := admit[ip]
			family := "ip"
			if ip.Is6() {
				family = "ip6"
			}
			catalog := HostInboundStaleReplyCatalog(family)
			for _, pair := range []struct {
				proto uint8
				ports []uint16
				allow []config.PortRange
			}{
				{config.HostInboundProtoTCP, catalog.TCP, a.tcp},
				{config.HostInboundProtoUDP, catalog.UDP, a.udp},
			} {
				denied := staleReplyDeniedPorts(pair.ports, pair.allow, pair.proto, wg)
				if len(denied) > 0 {
					out = append(out, StaleReplyGuardRule{
						Family: family, Proto: pair.proto, Ports: denied, Addresses: []string{ip.String()},
						Ingress: append([]string(nil), ingress...), IngressNegated: ingressNegated,
						IngressVRFScopes: vrf, IngressVRFNegated: vrfNegated,
					})
				}
			}
		}
	}
	lifelineVRFMembers := map[string]map[string]struct{}{}
	for _, v := range views {
		for _, scope := range v.LifelineVRFScopes {
			if scope.Master == "" || len(scope.Slaves) == 0 {
				continue
			}
			if lifelineVRFMembers[scope.Master] == nil {
				lifelineVRFMembers[scope.Master] = map[string]struct{}{}
			}
			for _, slave := range scope.Slaves {
				if slave != "" {
					lifelineVRFMembers[scope.Master][slave] = struct{}{}
				}
			}
		}
	}
	if deny := staleReplySortedUniqueStrings(collectIngressDenyNetdevs(views)); len(deny) > 0 {
		// #18767 O1: an ambiguous VRF master in IngressDenyNetdevs shares its
		// LOCAL_IN iifname with lifeline co-members. Exclude those lifeline
		// slaves via meta sdifname != ... so reply-direction catalog traffic on
		// a lifeline co-member is never shadowed and dropped.
		var plainDeny []string
		var vrfDeny []config.HostInboundVRFIngressScope
		for _, dev := range deny {
			if members := lifelineVRFMembers[dev]; len(members) > 0 {
				slaves := make([]string, 0, len(members))
				for slave := range members {
					slaves = append(slaves, slave)
				}
				sort.Strings(slaves)
				vrfDeny = append(vrfDeny, config.HostInboundVRFIngressScope{Master: dev, Slaves: slaves})
			} else {
				plainDeny = append(plainDeny, dev)
			}
		}
		if len(plainDeny) > 0 {
			appendOwnerGuards(plainDeny, false, nil, false, nil)
		}
		if len(vrfDeny) > 0 {
			appendOwnerGuards(nil, false, vrfDeny, true, nil)
		}
	}
	// Direct fallback excludes covered direct netdevs and VRF masters, while
	// lifelines are excluded only for addresses withheld as lifeline-shared.
	// VRF-scoped fallback separately guards uncovered slaves.
	var coveredDirect, lifelineNetdevs []string
	vrfMembers := map[string]map[string]struct{}{}
	hasScopedIngress := false
	for _, v := range views {
		direct := hostInboundDirectIngressNetdevs(v)
		coveredDirect = append(coveredDirect, direct...)
		coveredDirect = append(coveredDirect, v.IngressDenyNetdevs...)
		lifelineNetdevs = append(lifelineNetdevs, v.LifelineNetdevs...)
		hasScopedIngress = hasScopedIngress || len(direct) > 0 || len(v.IngressDenyNetdevs) > 0
		for _, scope := range v.IngressVRFScopes {
			if scope.Master == "" || len(scope.Slaves) == 0 {
				continue
			}
			hasScopedIngress = true
			// A VRF-covered slave is represented by its master in iifname
			// matches. Exclude that master from the owner fallback; the
			// scoped VRF fallback below separately covers unowned slaves.
			coveredDirect = append(coveredDirect, scope.Master)
			if vrfMembers[scope.Master] == nil {
				vrfMembers[scope.Master] = map[string]struct{}{}
			}
			for _, slave := range scope.Slaves {
				if slave != "" {
					vrfMembers[scope.Master][slave] = struct{}{}
				}
			}
		}
	}
	fallbackDirect := staleReplySortedUniqueStrings(coveredDirect)
	if trustedReinject {
		fallbackDirect = staleReplySortedUniqueStrings(append(fallbackDirect, HostInboundReinjectIfname))
	}
	sharedFallbackDirect := staleReplySortedUniqueStrings(append(append([]string(nil), fallbackDirect...), lifelineNetdevs...))
	for master := range lifelineVRFMembers {
		sharedFallbackDirect = append(sharedFallbackDirect, master)
	}
	sharedFallbackDirect = staleReplySortedUniqueStrings(sharedFallbackDirect)
	if len(fallbackDirect) > 0 || !hasScopedIngress {
		if len(otherOwnerAddrs) > 0 {
			appendOwnerGuards(fallbackDirect, true, nil, false, otherOwnerAddrs)
		}
		if len(lifelineSharedAddrs) > 0 {
			appendOwnerGuards(sharedFallbackDirect, true, nil, false, lifelineSharedAddrs)
		}
	}
	mastersSet := make(map[string]bool, len(vrfMembers)+len(lifelineVRFMembers))
	for master := range vrfMembers {
		mastersSet[master] = true
	}
	for master := range lifelineVRFMembers {
		mastersSet[master] = true
	}
	masters := make([]string, 0, len(mastersSet))
	for master := range mastersSet {
		masters = append(masters, master)
	}
	sort.Strings(masters)
	for _, master := range masters {
		members := vrfMembers[master]
		slaves := make([]string, 0, len(members))
		for slave := range members {
			slaves = append(slaves, slave)
		}
		sort.Strings(slaves)
		scope := []config.HostInboundVRFIngressScope{{Master: master, Slaves: slaves}}
		if len(slaves) > 0 && len(otherOwnerAddrs) > 0 {
			appendOwnerGuards(nil, false, scope, true, otherOwnerAddrs)
		}
		sharedMembers := make(map[string]bool, len(members)+len(lifelineVRFMembers[master]))
		for slave := range members {
			sharedMembers[slave] = true
		}
		for slave := range lifelineVRFMembers[master] {
			sharedMembers[slave] = true
		}
		sharedSlaves := make([]string, 0, len(sharedMembers))
		for slave := range sharedMembers {
			sharedSlaves = append(sharedSlaves, slave)
		}
		sort.Strings(sharedSlaves)
		if len(sharedSlaves) > 0 && len(lifelineSharedAddrs) > 0 {
			appendOwnerGuards(nil, false, []config.HostInboundVRFIngressScope{{Master: master, Slaves: sharedSlaves}}, true, lifelineSharedAddrs)
		}
	}
	return out
}

func staleReplyViewAdmit(v HostInboundZoneView, family string) staleReplyAdmit {
	var a staleReplyAdmit
	for _, token := range v.SystemServices {
		for _, expanded := range config.HostInboundServiceTokenExpansion(token) {
			for _, m := range config.HostInboundServiceMatchWithPCPPort(expanded, family, v.PCPListenPort) {
				if m.Reject {
					continue
				}
				switch m.Proto {
				case config.HostInboundProtoTCP:
					a.tcp = append(a.tcp, m.Ports...)
				case config.HostInboundProtoUDP:
					a.udp = append(a.udp, m.Ports...)
				}
			}
		}
	}
	for _, token := range v.Protocols {
		for _, m := range config.HostInboundProtocolMatch(token, family) {
			switch m.Proto {
			case config.HostInboundProtoTCP:
				a.tcp = append(a.tcp, m.Ports...)
			case config.HostInboundProtoUDP:
				a.udp = append(a.udp, m.Ports...)
			}
		}
	}
	return a
}

func staleReplyOwnerAdmits(views []HostInboundZoneView, unzonedV4, unzonedV6 []string) (map[netip.Addr]*staleReplyAdmit, map[netip.Addr]bool) {
	admit := map[netip.Addr]*staleReplyAdmit{}
	allowsAll := map[netip.Addr]bool{}
	ensure := func(raw string) (netip.Addr, *staleReplyAdmit) {
		ip, err := netip.ParseAddr(raw)
		if err != nil {
			return netip.Addr{}, nil
		}
		ip = ip.Unmap()
		a := admit[ip]
		if a == nil {
			a = &staleReplyAdmit{}
			admit[ip] = a
		}
		return ip, a
	}
	addView := func(v HostInboundZoneView, family string, addrs []string) {
		full := hostInboundAllowsAll(v)
		for _, raw := range addrs {
			ip, a := ensure(raw)
			if !ip.IsValid() {
				continue
			}
			if full {
				allowsAll[ip] = true
				continue
			}
			got := staleReplyViewAdmit(v, family)
			a.tcp = append(a.tcp, got.tcp...)
			a.udp = append(a.udp, got.udp...)
		}
	}
	for _, v := range views {
		addView(v, "ip", v.V4Addrs)
		addView(v, "ip6", v.V6Addrs)
		// Lifeline-shared addresses are outside the destination-only sets but
		// remain owner-denied for stale-reply protection (#12229, #13171).
		for _, raw := range v.IngressDenyV4 {
			ensure(raw)
		}
		for _, raw := range v.IngressDenyV6 {
			ensure(raw)
		}
	}
	for _, raw := range unzonedV4 {
		ensure(raw)
	}
	for _, raw := range unzonedV6 {
		ensure(raw)
	}
	return admit, allowsAll
}

func staleReplyDeniedPorts(catalog []uint16, allow []config.PortRange, proto uint8, wg map[uint16]bool) []uint16 {
	var denied []uint16
	for _, port := range catalog {
		if proto == config.HostInboundProtoUDP && wg[port] {
			continue
		}
		if !portInRanges(port, allow) {
			denied = append(denied, port)
		}
	}
	return denied
}

func collectIngressDenyNetdevs(views []HostInboundZoneView) []string {
	var out []string
	for _, v := range views {
		out = append(out, v.IngressDenyNetdevs...)
	}
	return out
}

func staleReplySortedUniqueStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

var (
	staleReplyExemptTCPPorts = map[uint16]bool{
		20: true, 179: true, 512: true, 513: true, 514: true, 639: true, 646: true,
	}
	staleReplyExemptUDPPorts = map[uint16]bool{646: true}
	// staleReplyExemptUDPClientPorts are the UDP client-role ports excluded
	// by token (staleReplyExemptUDPTokens: dhcp/bootp/dhcpv6/ntp), spelled
	// as ports so consumers without token context can test membership.
	staleReplyExemptUDPClientPorts = map[uint16]bool{
		67: true, 68: true, 123: true, 546: true, 547: true,
	}
)

// HostInboundStaleReplyIsExempt reports whether a box-side (proto, port)
// tuple is deliberately outside the stale-reply catalog by client-role
// exemption (both families unioned: the daemon flush WARN heuristic has no
// family context beyond the flow addresses, and these ports are exempt
// wherever they appear). Catalogued ports return false — even if currently
// admitted — since exemption is about catalog membership, not admission.
func HostInboundStaleReplyIsExempt(proto uint8, port uint16) bool {
	switch proto {
	case config.HostInboundProtoTCP:
		return staleReplyExemptTCPPorts[port]
	case config.HostInboundProtoUDP:
		return staleReplyExemptUDPPorts[port] || staleReplyExemptUDPClientPorts[port]
	default:
		return false
	}
}

// addDiscretePorts folds singleton ranges into the set, excluding known
// client-role ports whose box-originated replies must remain permitted.
func addDiscretePorts(set map[uint16]bool, prs []config.PortRange, exempt map[uint16]bool) {
	for _, p := range prs {
		if p.Lo != p.Hi || exempt[p.Lo] {
			continue
		}
		set[p.Lo] = true
	}
}

func portInRanges(port uint16, ranges []config.PortRange) bool {
	for _, r := range ranges {
		if port >= r.Lo && port <= r.Hi {
			return true
		}
	}
	return false
}

func sortedPortKeys(set map[uint16]bool) []uint16 {
	out := make([]uint16, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// HostInboundStaleReplyFenceRules builds an all-services-denied guard catalog
// for the addresses carried by a cold-boot fence. Fences keep the global
// established-reply accept for ordinary client traffic, but must not let a
// box-originated service-port flow recreate the exact stale authorization the
// fence flushed. Fence guards are destination-only (no ingress scope): the
// fence denies every service on every interface, including the reinject TUN,
// since it carries no reinject exemption.
func HostInboundStaleReplyFenceRules(views []HostInboundZoneView, unzonedV4, unzonedV6 []string, wgListenPorts []uint16) []StaleReplyGuardRule {
	v4 := append([]string(nil), unzonedV4...)
	v6 := append([]string(nil), unzonedV6...)
	for _, view := range views {
		v4 = append(v4, view.V4Addrs...)
		v6 = append(v6, view.V6Addrs...)
	}
	rules := HostInboundStaleReplyGuardRules(nil, v4, v6, wgListenPorts, false)
	for i := range rules {
		rules[i].Ingress = nil
		rules[i].IngressNegated = false
	}
	return rules
}
