package nftables

import (
	"bytes"
	"sort"
	"testing"

	"github.com/google/nftables/expr"

	"github.com/psaab/xpf/pkg/config"
)

func TestHostInboundStaleReplyIsExemptMatchesTokens10752(t *testing.T) {
	for _, tok := range []string{"dhcp", "bootp", "dhcpv6", "ntp"} {
		for _, family := range []string{"ip", "ip6"} {
			for _, m := range config.HostInboundServiceMatch(tok, family) {
				for _, p := range m.Ports {
					if p.Lo != p.Hi {
						continue
					}
					if !HostInboundStaleReplyIsExempt(m.Proto, p.Lo) {
						t.Errorf("exempt token %s port %d must be IsExempt", tok, p.Lo)
					}
				}
			}
		}
	}
	for _, tcp := range []uint16{20, 179, 512, 513, 514, 639, 646} {
		if !HostInboundStaleReplyIsExempt(config.HostInboundProtoTCP, tcp) {
			t.Errorf("TCP exempt port %d must be IsExempt", tcp)
		}
	}
	if !HostInboundStaleReplyIsExempt(config.HostInboundProtoUDP, 646) {
		t.Error("UDP 646 must be IsExempt")
	}
	for _, tc := range []struct {
		proto uint8
		port  uint16
	}{
		{config.HostInboundProtoTCP, 22},
		{config.HostInboundProtoTCP, 2222},
		{config.HostInboundProtoUDP, 161},
		{config.HostInboundProtoUDP, 500},
	} {
		if HostInboundStaleReplyIsExempt(tc.proto, tc.port) {
			t.Errorf("non-exempt %d/%d must not be IsExempt", tc.proto, tc.port)
		}
	}
}

func TestHostInboundStaleReplyCatalogCoversAuthoritativeDiscreteTuples10752(t *testing.T) {
	exemptTCP := map[uint16]bool{20: true, 179: true, 512: true, 513: true, 514: true, 639: true, 646: true}
	exemptUDP := map[uint16]bool{67: true, 68: true, 123: true, 546: true, 547: true, 646: true}
	for _, family := range []string{"ip", "ip6"} {
		catalog := HostInboundStaleReplyCatalog(family)
		tcp, udp := portSet(catalog.TCP), portSet(catalog.UDP)
		if !sort.SliceIsSorted(catalog.TCP, func(i, j int) bool { return catalog.TCP[i] < catalog.TCP[j] }) ||
			!sort.SliceIsSorted(catalog.UDP, func(i, j int) bool { return catalog.UDP[i] < catalog.UDP[j] }) {
			t.Fatalf("%s catalog is not sorted: TCP=%v UDP=%v", family, catalog.TCP, catalog.UDP)
		}
		if len(tcp) != len(catalog.TCP) || len(udp) != len(catalog.UDP) {
			t.Fatalf("%s catalog contains duplicate ports: TCP=%v UDP=%v", family, catalog.TCP, catalog.UDP)
		}

		check := func(source string, matches []config.L4Match, tcpOnly bool) {
			t.Helper()
			for _, match := range matches {
				var got map[uint16]struct{}
				var exempt map[uint16]bool
				switch match.Proto {
				case config.HostInboundProtoTCP:
					got, exempt = tcp, exemptTCP
				case config.HostInboundProtoUDP:
					if tcpOnly {
						continue
					}
					got, exempt = udp, exemptUDP
				default:
					continue
				}
				for _, port := range match.Ports {
					if port.Lo != port.Hi || exempt[port.Lo] {
						continue
					}
					if _, ok := got[port.Lo]; !ok {
						t.Errorf("%s %s proto %d port %d missing from %s catalog", family, source, match.Proto, port.Lo, map[bool]string{true: "TCP", false: "UDP"}[match.Proto == config.HostInboundProtoTCP])
					}
				}
			}
		}
		for _, token := range config.HostInboundAllExpansionServices() {
			check("service "+token, config.HostInboundServiceMatch(token, family), false)
		}
		check("protocols all", config.HostInboundProtocolMatch("all", family), true)
		for _, match := range config.HostInboundProtocolMatch("all", family) {
			if match.Proto != config.HostInboundProtoUDP {
				continue
			}
			for _, port := range match.Ports {
				if port.Lo != port.Hi {
					continue
				}
				if _, ok := udp[port.Lo]; ok {
					t.Errorf("%s routing-protocol UDP port %d must remain outside the service stale-reply catalog", family, port.Lo)
				}
			}
		}

		for _, p := range []uint16{33434, 33523} {
			if _, ok := udp[p]; ok {
				t.Errorf("%s traceroute range endpoint %d must not be treated as a service source port", family, p)
			}
		}
		for _, p := range []uint16{67, 68, 123, 546, 547, 646} {
			if _, ok := udp[p]; ok {
				t.Errorf("%s client-role UDP port %d must remain outside the stale-reply catalog", family, p)
			}
		}
		for _, p := range []uint16{20, 179, 512, 513, 514, 639, 646} {
			if _, ok := tcp[p]; ok {
				t.Errorf("%s client-role TCP port %d must remain outside the stale-reply catalog", family, p)
			}
		}
	}
}

func TestHostInboundStaleReplyGuardRulesRespectAddressUnion10752(t *testing.T) {
	views := []HostInboundZoneView{
		{Zone: "deny", SystemServices: []string{"snmp"}, V4Addrs: []string{"192.0.2.10"}},
		{Zone: "ike", SystemServices: []string{"ike"}, V4Addrs: []string{"192.0.2.11"}},
		{Zone: "open", SystemServices: []string{"any-service"}, V4Addrs: []string{"192.0.2.12"}},
	}
	rules := HostInboundStaleReplyGuardRules(views, []string{"192.0.2.13"}, nil, []uint16{51820}, false)
	if !guardRuleHasTuple(rules, "192.0.2.10", "ip", config.HostInboundProtoUDP, 500) {
		t.Fatal("IKE/UDP 500 reply to a denied covered address lacks a guard DROP")
	}
	if guardRuleHasTuple(rules, "192.0.2.11", "ip", config.HostInboundProtoUDP, 500) {
		t.Fatal("still-admitted IKE/UDP 500 reply was guarded")
	}
	if guardRuleHasTuple(rules, "192.0.2.12", "ip", config.HostInboundProtoUDP, 500) {
		t.Fatal("any-service address must not be covered by the stale-reply guard")
	}
	if !guardRuleHasTuple(rules, "192.0.2.13", "ip", config.HostInboundProtoUDP, 500) {
		t.Fatal("addressed-but-unzoned address lacks the default-deny guard")
	}

	wgRules := HostInboundStaleReplyGuardRules(views[:1], nil, nil, []uint16{500}, false)
	if guardRuleHasTuple(wgRules, "192.0.2.10", "ip", config.HostInboundProtoUDP, 500) {
		t.Fatal("globally admitted WireGuard listen port was guarded")
	}
	sharedAddressRules := HostInboundStaleReplyGuardRules([]HostInboundZoneView{
		{Zone: "ssh", SystemServices: []string{"ssh"}, V4Addrs: []string{"192.0.2.20"}},
		{Zone: "ike", SystemServices: []string{"ike"}, V4Addrs: []string{"192.0.2.20"}},
	}, nil, nil, nil, false)
	if guardRuleHasTuple(sharedAddressRules, "192.0.2.20", "ip", config.HostInboundProtoTCP, 22) ||
		guardRuleHasTuple(sharedAddressRules, "192.0.2.20", "ip", config.HostInboundProtoUDP, 500) {
		t.Fatal("a service admitted by another view of the same address must not be guarded")
	}

	fenceRules := HostInboundStaleReplyFenceRules(views, []string{"192.0.2.13"}, nil, nil)
	if !guardRuleHasTuple(fenceRules, "192.0.2.11", "ip", config.HostInboundProtoUDP, 500) ||
		!guardRuleHasTuple(fenceRules, "192.0.2.12", "ip", config.HostInboundProtoUDP, 500) {
		t.Fatal("cold-boot fence must guard service-port replies to every fenced address")
	}
}

func TestHostInboundStaleReplyGuardsFollowIngressPolicy10752(t *testing.T) {
	views := []HostInboundZoneView{
		{Zone: "deny", SystemServices: []string{"snmp"}, V4Addrs: []string{"192.0.2.10"}, IngressNetdevs: []string{"eth-deny"}},
		{Zone: "open", SystemServices: []string{"any-service"}, V4Addrs: []string{"192.0.2.12"}, IngressNetdevs: []string{"eth-open"}},
	}
	rules := HostInboundStaleReplyGuardRules(views, nil, nil, nil, true)
	// Denying ingress emits a positive iifname guard covering every judged
	// destination, including the open zone's address.
	if !guardRuleHasIngressTuple(rules, []string{"eth-deny"}, false, "192.0.2.12", "ip", config.HostInboundProtoTCP, 22) {
		t.Fatal("denying ingress must guard TCP/22 to every judged destination including 192.0.2.12")
	}
	if !guardRuleHasIngressTuple(rules, []string{"eth-deny"}, false, "192.0.2.10", "ip", config.HostInboundProtoUDP, 500) {
		t.Fatal("denying ingress must guard UDP/500")
	}
	// Open ingress emits no per-ingress guard.
	for _, r := range rules {
		if !r.IngressNegated && len(r.Ingress) == 1 && r.Ingress[0] == "eth-open" {
			t.Fatalf("open ingress must emit no per-ingress guard, got %+v", r)
		}
	}
	// Fallback is negated, covers the owner-denied address, omits the open
	// address, and excludes the trusted reinject TUN.
	foundFallback := false
	for _, r := range rules {
		if !r.IngressNegated {
			continue
		}
		hasReinject := false
		for _, n := range r.Ingress {
			if n == HostInboundReinjectIfname {
				hasReinject = true
			}
		}
		if !hasReinject {
			t.Fatalf("fallback must exclude trusted reinject TUN, got %+v", r)
		}
		for _, a := range r.Addresses {
			if a == "192.0.2.12" {
				t.Fatalf("open address must not appear in fallback: %+v", r)
			}
			if a == "192.0.2.10" && r.Proto == config.HostInboundProtoTCP {
				for _, p := range r.Ports {
					if p == 22 {
						foundFallback = true
					}
				}
			}
		}
	}
	if !foundFallback {
		t.Fatal("owner-denied address must retain negated fallback for TCP/22")
	}
	// Fence guards stay destination-only.
	for _, r := range HostInboundStaleReplyFenceRules(views, nil, nil, nil) {
		if len(r.Ingress) != 0 || r.IngressNegated {
			t.Fatalf("fence guard must be destination-only, got %+v", r)
		}
	}
	// Stale (no trusted reinject): fallback must guard TUN arrivals since no
	// exemption exists to preserve.
	for _, r := range HostInboundStaleReplyGuardRules(views, nil, nil, nil, false) {
		if !r.IngressNegated {
			continue
		}
		for _, n := range r.Ingress {
			if n == HostInboundReinjectIfname {
				t.Fatalf("stale fallback must not exclude TUN, got %+v", r)
			}
		}
	}
}

func TestHostInboundStaleReplyGuardsCoverLifelineWithheldAddresses12229(t *testing.T) {
	views := []HostInboundZoneView{{
		Zone: "deny", SystemServices: []string{"snmp"}, V4Addrs: []string{"198.51.100.2"},
		IngressDenyV4: []string{"192.0.2.1"}, IngressDenyV6: []string{"2001:db8::1"},
		IngressNetdevs: []string{"ge-untrust"},
	}}
	rules := HostInboundStaleReplyGuardRules(views, nil, nil, nil, false)
	for _, tc := range []struct {
		family  string
		address string
	}{
		{"ip", "192.0.2.1"},
		{"ip6", "2001:db8::1"},
	} {
		if !guardRuleHasIngressTuple(rules, []string{"ge-untrust"}, false, tc.address, tc.family, config.HostInboundProtoTCP, 22) {
			t.Errorf("shared %s destination %s lacks the denying ingress stale-reply guard", tc.family, tc.address)
		}
	}
}

// TestHostInboundStaleReplyGuardsCoverIngressDenyOwnerAdmits13171 (#13171,
// D5-02): staleReplyOwnerAdmits must register IngressDenyV4/V6 destinations
// as owner-denied (empty admit) so the ambiguous-ingress (IngressDenyNetdevs)
// and uncovered-ingress negated fallback guards cover lifeline-shared
// addresses on default-deny zones. Pre-fix both guards omit them.
func TestHostInboundStaleReplyGuardsCoverIngressDenyOwnerAdmits13171(t *testing.T) {
	views := []HostInboundZoneView{{
		Zone:          "dmz",
		IngressDenyV4: []string{"192.0.2.50"}, IngressDenyV6: []string{"2001:db8::50"},
		IngressDenyNetdevs: []string{"ge-0-0-3"},
		IngressNetdevs:     []string{"ge-0-0-3"},
	}}
	rules := HostInboundStaleReplyGuardRules(views, nil, nil, nil, false)
	for _, tc := range []struct{ family, address string }{
		{"ip", "192.0.2.50"}, {"ip6", "2001:db8::50"},
	} {
		if !guardRuleHasIngressTuple(rules, []string{"ge-0-0-3"}, false, tc.address, tc.family, config.HostInboundProtoTCP, 22) {
			t.Errorf("ambiguous-ingress stale-reply guard missing for IngressDeny %s %s", tc.family, tc.address)
		}
		if !guardRuleHasIngressTuple(rules, []string{"ge-0-0-3"}, true, tc.address, tc.family, config.HostInboundProtoTCP, 22) {
			t.Errorf("uncovered-ingress fallback stale-reply guard missing for IngressDeny %s %s", tc.family, tc.address)
		}
	}
}

func TestHostInboundStaleReplyLifelineSharedFallbackPreservesManagement13413(t *testing.T) {
	const address = "192.0.2.50"
	rules := HostInboundStaleReplyGuardRules([]HostInboundZoneView{{
		Zone: "deny", IngressDenyV4: []string{address},
		IngressNetdevs:  []string{"ge-data"},
		LifelineNetdevs: []string{"fxp0"},
	}}, nil, nil, nil, false)

	if !guardRuleHasIngressTuple(rules, []string{"ge-data"}, false, address, "ip", config.HostInboundProtoTCP, 22) {
		t.Fatal("data ingress must retain the TCP/22 stale-reply guard for the lifeline-shared address")
	}
	if !guardRuleHasIngressTuple(rules, []string{"fxp0", "ge-data"}, true, address, "ip", config.HostInboundProtoTCP, 22) {
		t.Fatal("uncovered-ingress fallback must exclude both covered data ingress and the management lifeline")
	}
	vrfRules := HostInboundStaleReplyGuardRules([]HostInboundZoneView{{
		Zone: "deny", IngressDenyV4: []string{address},
		IngressVRFScopes: []config.HostInboundVRFIngressScope{{
			Master: "vrf-blue", Slaves: []string{"ge-data"},
		}},
		LifelineVRFScopes: []config.HostInboundVRFIngressScope{{
			Master: "vrf-blue", Slaves: []string{"fxp0"},
		}},
	}}, nil, nil, nil, false)
	foundVRFFallback := false
	for _, rule := range vrfRules {
		if rule.IngressVRFNegated && len(rule.IngressVRFScopes) == 1 &&
			rule.IngressVRFScopes[0].Master == "vrf-blue" {
			slaves := rule.IngressVRFScopes[0].Slaves
			foundVRFFallback = len(slaves) == 2 && slaves[0] == "fxp0" && slaves[1] == "ge-data"
		}
	}
	if !foundVRFFallback {
		t.Fatal("VRF fallback must exclude both covered data and lifeline members")
	}
	ordinaryRules := HostInboundStaleReplyGuardRules([]HostInboundZoneView{{
		Zone: "deny", V4Addrs: []string{address},
		IngressNetdevs: []string{"ge-data"},
	}}, nil, nil, nil, false)
	if !guardRuleHasIngressTuple(ordinaryRules, []string{"ge-data"}, true, address, "ip", config.HostInboundProtoTCP, 22) {
		t.Fatal("ordinary owner-denied addresses must retain their original fallback scope")
	}
}

func TestHostInboundStaleReplyLifelineOnlyVRFSharedFallback13442(t *testing.T) {
	const address = "192.0.2.51"
	lifelineScope := []config.HostInboundVRFIngressScope{{
		Master: "vrf-blue", Slaves: []string{"fxp0"},
	}}
	sharedRules := HostInboundStaleReplyGuardRules([]HostInboundZoneView{{
		Zone: "deny", IngressDenyV4: []string{address},
		IngressNetdevs: []string{"ge-data"}, LifelineNetdevs: []string{"fxp0"},
		LifelineVRFScopes: lifelineScope,
	}}, nil, nil, nil, false)
	foundDirectFallback, foundVRFFallback := false, false
	hasTCP22 := func(ports []uint16) bool {
		for _, port := range ports {
			if port == 22 {
				return true
			}
		}
		return false
	}
	for _, rule := range sharedRules {
		if rule.Family != "ip" || rule.Proto != config.HostInboundProtoTCP || !hasTCP22(rule.Ports) {
			continue
		}
		if rule.IngressNegated && len(rule.Ingress) == 3 &&
			rule.Ingress[0] == "fxp0" && rule.Ingress[1] == "ge-data" &&
			rule.Ingress[2] == "vrf-blue" {
			foundDirectFallback = true
		}
		if rule.IngressVRFNegated && len(rule.IngressVRFScopes) == 1 &&
			rule.IngressVRFScopes[0].Master == "vrf-blue" &&
			len(rule.IngressVRFScopes[0].Slaves) == 1 &&
			rule.IngressVRFScopes[0].Slaves[0] == "fxp0" {
			foundVRFFallback = true
		}
	}
	if !foundDirectFallback || !foundVRFFallback {
		t.Fatalf("lifeline-only VRF fallback did not spare fxp0 before the direct master match: %+v", sharedRules)
	}

	ordinaryRules := HostInboundStaleReplyGuardRules([]HostInboundZoneView{{
		Zone: "deny", V4Addrs: []string{address},
		IngressNetdevs: []string{"ge-data"}, LifelineNetdevs: []string{"fxp0"},
		LifelineVRFScopes: lifelineScope,
	}}, nil, nil, nil, false)
	if !guardRuleHasIngressTuple(ordinaryRules, []string{"ge-data"}, true, address, "ip", config.HostInboundProtoTCP, 22) {
		t.Fatalf("ordinary address lost its direct fallback: %+v", ordinaryRules)
	}
	for _, rule := range ordinaryRules {
		if len(rule.IngressVRFScopes) > 0 {
			t.Fatalf("lifeline-only VRF must not emit an empty-slave ordinary fallback: %+v", rule)
		}
	}
}

// TestHostInboundReinjectDestinationsIncludeIngressDeny13171 (#13171, D5-02).
func TestHostInboundReinjectDestinationsIncludeIngressDeny13171(t *testing.T) {
	views := []HostInboundZoneView{{
		Zone: "dmz", V4Addrs: []string{"192.0.2.1"},
		IngressDenyV4: []string{"192.0.2.50"}, IngressDenyV6: []string{"2001:db8::50"},
	}}
	v4, v6 := hostInboundReinjectDestinations(views)
	if len(v4) != 2 || v4[1] != "192.0.2.50" {
		t.Errorf("reinject v4 = %v, want [192.0.2.1 192.0.2.50]", v4)
	}
	if len(v6) != 1 || v6[0] != "2001:db8::50" {
		t.Errorf("reinject v6 = %v, want [2001:db8::50]", v6)
	}
}

func TestHostInboundStaleReplyNetlinkEmitsIngressScope10752(t *testing.T) {
	views := []HostInboundZoneView{
		{Zone: "deny", SystemServices: []string{"snmp"}, V4Addrs: []string{"192.0.2.10"}, IngressNetdevs: []string{"eth-deny"}},
		{Zone: "open", SystemServices: []string{"any-service"}, V4Addrs: []string{"192.0.2.12"}, IngressNetdevs: []string{"eth-open"}},
	}
	guards := HostInboundStaleReplyGuardRules(views, nil, nil, nil, true)
	p := newBuildPlan(t, "xpf_test_stale_10752", 10)
	emitHostInboundStaleReplyGuards(p, guards)
	if p.err != nil {
		t.Fatalf("netlink guard build failed: %v", p.err)
	}
	if len(p.rules) != len(guards) {
		t.Fatalf("netlink emitted %d rules for %d guards", len(p.rules), len(guards))
	}
	foundPositive, foundNegated := false, false
	for i, exprs := range p.rules {
		got, negated := netlinkGuardIifname(t, p, exprs)
		want := guards[i].Ingress
		if len(want) == 0 {
			if len(got) != 0 {
				t.Fatalf("rule %d: want no iifname, got %v", i, got)
			}
			continue
		}
		if negated != guards[i].IngressNegated {
			t.Fatalf("rule %d: negated=%v, want %v", i, negated, guards[i].IngressNegated)
		}
		if len(got) != len(want) {
			t.Fatalf("rule %d: iifname %v, want %v", i, got, want)
		}
		for j := range got {
			if got[j] != want[j] {
				t.Fatalf("rule %d: iifname %v, want %v", i, got, want)
			}
		}
		if negated {
			foundNegated = true
		} else {
			foundPositive = true
		}
		// Every guard must be a terminal DROP.
		last := exprs[len(exprs)-1]
		vd, ok := last.(*expr.Verdict)
		if !ok || vd.Kind != expr.VerdictDrop {
			t.Fatalf("rule %d: last expr = %#v, want DROP verdict", i, last)
		}
	}
	if !foundPositive || !foundNegated {
		t.Fatalf("want both positive and negated iifname guards, got positive=%v negated=%v", foundPositive, foundNegated)
	}
}

func guardRuleHasIngressTuple(rules []StaleReplyGuardRule, ingress []string, negated bool, address, family string, proto uint8, port uint16) bool {
	for _, r := range rules {
		if r.Family != family || r.Proto != proto || r.IngressNegated != negated || len(r.Ingress) != len(ingress) {
			continue
		}
		match := true
		for i := range ingress {
			if r.Ingress[i] != ingress[i] {
				match = false
			}
		}
		if !match {
			continue
		}
		foundAddr := false
		for _, a := range r.Addresses {
			if a == address {
				foundAddr = true
			}
		}
		if !foundAddr {
			continue
		}
		for _, p := range r.Ports {
			if p == port {
				return true
			}
		}
	}
	return false
}

func netlinkGuardIifname(t *testing.T, p *nlPlan, exprs []expr.Any) ([]string, bool) {
	t.Helper()
	for i, e := range exprs {
		meta, ok := e.(*expr.Meta)
		if !ok || meta.Key != expr.MetaKeyIIFNAME {
			continue
		}
		if i+1 >= len(exprs) {
			t.Fatalf("iifname meta at end of rule without comparator")
		}
		switch cmp := exprs[i+1].(type) {
		case *expr.Cmp:
			name := string(bytes.TrimRight(cmp.Data, "\x00"))
			if cmp.Op == expr.CmpOpEq {
				return []string{name}, false
			}
			if cmp.Op == expr.CmpOpNeq {
				return []string{name}, true
			}
			t.Fatalf("unexpected iifname cmp op %v", cmp.Op)
		case *expr.Lookup:
			var out []string
			for _, el := range p.setElementsForID(cmp.SetID) {
				out = append(out, string(bytes.TrimRight(el.Key, "\x00")))
			}
			sort.Strings(out)
			return out, cmp.Invert
		default:
			t.Fatalf("unexpected iifname comparator %T", exprs[i+1])
		}
	}
	return nil, false
}

func portSet(ports []uint16) map[uint16]struct{} {
	out := make(map[uint16]struct{}, len(ports))
	for _, port := range ports {
		out[port] = struct{}{}
	}
	return out
}

func guardRuleHasTuple(rules []StaleReplyGuardRule, address, family string, proto uint8, port uint16) bool {
	for _, rule := range rules {
		if rule.Family != family || rule.Proto != proto {
			continue
		}
		foundAddr := false
		for _, addr := range rule.Addresses {
			if addr == address {
				foundAddr = true
				break
			}
		}
		if !foundAddr {
			continue
		}
		for _, got := range rule.Ports {
			if got == port {
				return true
			}
		}
	}
	return false
}
func TestHostInboundStaleReplyAmbiguousIngressUsesOwnerRights11331(t *testing.T) {
	views := []HostInboundZoneView{
		{
			Zone:               "ssh",
			SystemServices:     []string{"ssh"},
			V4Addrs:            []string{"192.0.2.30"},
			V6Addrs:            []string{"fe80::30"},
			IngressDenyNetdevs: []string{"vrf-sfmix"},
		},
		{
			Zone:           "ping",
			SystemServices: []string{"ping"},
			V4Addrs:        []string{"192.0.2.31"},
			V6Addrs:        []string{"2001:db8::31"},
		},
	}
	rules := HostInboundStaleReplyGuardRules(views, nil, nil, nil, false)
	for _, tc := range []struct {
		address string
		family  string
		proto   uint8
		port    uint16
		guarded bool
	}{
		{"192.0.2.30", "ip", config.HostInboundProtoTCP, 22, false},
		{"192.0.2.30", "ip", config.HostInboundProtoUDP, 500, true},
		{"192.0.2.31", "ip", config.HostInboundProtoTCP, 22, true},
		{"fe80::30", "ip6", config.HostInboundProtoTCP, 22, false},
		{"fe80::30", "ip6", config.HostInboundProtoUDP, 500, true},
		{"2001:db8::31", "ip6", config.HostInboundProtoTCP, 22, true},
	} {
		got := guardRuleHasIngressTuple(rules, []string{"vrf-sfmix"}, false, tc.address, tc.family, tc.proto, tc.port)
		if got != tc.guarded {
			t.Errorf("ambiguous ingress guard for %s %s/%d = %v, want %v", tc.address, tc.family, tc.port, got, tc.guarded)
		}
	}
}

// #18767 O1: an ambiguous VRF master in IngressDenyNetdevs must exclude its
// LifelineVRFScopes co-members via IngressVRFNegated so reply-direction catalog
// traffic (SSH/22, DNS/53, SNMP/161, IKE/500/4500) on lifeline co-members is
// not shadowed and dropped, while non-VRF ambiguous entries keep plain Ingress.
func TestHostInboundStaleReplyAmbiguousVRFExcludesLifelineCoMembers18767(t *testing.T) {
	for _, tc := range []struct {
		name   string
		slaves []string
	}{
		{"single_lifeline", []string{"fxp0"}},
		{"multi_lifeline", []string{"em0", "fxp0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			views := []HostInboundZoneView{
				{
					Zone:               "z1",
					SystemServices:     []string{"ssh"},
					V4Addrs:            []string{"10.187.41.1"},
					IngressDenyV4:      []string{"10.187.4.99"},
					IngressDenyNetdevs: []string{"ge-amb-plain", "vrf-o1"},
					LifelineVRFScopes:  []config.HostInboundVRFIngressScope{{Master: "vrf-o1", Slaves: tc.slaves}},
				},
				{
					Zone:           "z2",
					SystemServices: []string{"https"},
					V4Addrs:        []string{"10.187.42.1"},
				},
			}
			rules := HostInboundStaleReplyGuardRules(views, nil, nil, nil, false)
			// Non-VRF ambiguous device keeps its plain positive Ingress guard.
			if !guardRuleHasIngressTuple(rules, []string{"ge-amb-plain"}, false, "10.187.4.99", "ip", config.HostInboundProtoUDP, 53) {
				t.Fatalf("plain ambiguous device ge-amb-plain lost UDP/53 stale-reply guard: %+v", rules)
			}
			// Bare master must NOT appear in any positive Ingress slice.
			for _, r := range rules {
				if !r.IngressNegated {
					for _, dev := range r.Ingress {
						if dev == "vrf-o1" {
							t.Fatalf("ambiguous VRF master vrf-o1 appeared in bare Ingress without lifeline exclusion: %+v", r)
						}
					}
				}
			}
			// Master must appear in IngressVRFScopes with IngressVRFNegated=true excluding tc.slaves.
			foundVRFNegated := false
			for _, r := range rules {
				if !r.IngressVRFNegated || r.Family != "ip" || r.Proto != config.HostInboundProtoUDP ||
					len(r.Addresses) != 1 || r.Addresses[0] != "10.187.4.99" || len(r.IngressVRFScopes) != 1 {
					continue
				}
				sc := r.IngressVRFScopes[0]
				if sc.Master != "vrf-o1" || len(sc.Slaves) != len(tc.slaves) {
					continue
				}
				match := true
				for i := range tc.slaves {
					if sc.Slaves[i] != tc.slaves[i] {
						match = false
						break
					}
				}
				if match {
					foundVRFNegated = true
					break
				}
			}
			if !foundVRFNegated {
				t.Fatalf("missing negated VRF stale-reply guard excluding %v on vrf-o1: %+v", tc.slaves, rules)
			}
		})
	}
}
