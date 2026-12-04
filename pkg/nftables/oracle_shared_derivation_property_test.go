package nftables

// oracle_shared_derivation_property_test.go (#17324 / R4-Q30-03):
//
// Independent netlink-builder PROPERTY cells for the derivations shared with
// the pkg/daemon text oracle (HostInboundScreenFloodRules,
// HostInboundStaleReplyGuardRules, HostInboundStaleReplyFenceRules, and
// CanonicalHostInputFenceOverlay). The lo0 port-fallback side is already pinned
// independently in lo0_th_port_l4proto_guard_9953_test.go.
//
// None of these tests call the shared derivation helpers to compute expected
// results — they inspect the emitted nlPlan rules/sets directly against
// properties derived from the input views/specs so mutating any shared helper
// to return nil/empty turns these cells RED even without running T1/unshare.

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

func ruleHasCtStateAndReply(rule []expr.Any) bool {
	hasState := false
	hasDir := false
	for _, e := range rule {
		ct, ok := e.(*expr.Ct)
		if !ok {
			continue
		}
		if ct.Key == expr.CtKeySTATE {
			hasState = true
		}
		if ct.Key == expr.CtKeyDIRECTION {
			hasDir = true
		}
	}
	return hasState && hasDir
}

func ruleVerdictKind(rule []expr.Any) (expr.VerdictKind, bool) {
	for i := len(rule) - 1; i >= 0; i-- {
		if v, ok := rule[i].(*expr.Verdict); ok {
			return v.Kind, true
		}
	}
	return 0, false
}

func ruleHasLogWarn(rule []expr.Any) bool {
	for _, e := range rule {
		if l, ok := e.(*expr.Log); ok && l.Level == expr.LogLevelWarning {
			return true
		}
	}
	return false
}

func ruleMatchesIfname(p *nlPlan, rule []expr.Any, key expr.MetaKey, want string) (matched, negated bool) {
	wantBytes := append([]byte(want), 0)
	for i := 0; i+1 < len(rule); i++ {
		m, ok := rule[i].(*expr.Meta)
		if !ok || m.Key != key {
			continue
		}
		switch next := rule[i+1].(type) {
		case *expr.Cmp:
			if bytes.Equal(bytes.TrimRight(next.Data, "\x00"), bytes.TrimRight(wantBytes, "\x00")) {
				return true, next.Op == expr.CmpOpNeq
			}
		case *expr.Lookup:
			for _, elem := range p.sets[next.SetID] {
				if bytes.Equal(bytes.TrimRight(elem.Key, "\x00"), bytes.TrimRight(wantBytes, "\x00")) {
					return true, next.Invert
				}
			}
		}
	}
	return false, false
}

func ruleMatchesNfproto(rule []expr.Any, proto byte) bool {
	for i := 0; i+1 < len(rule); i++ {
		m, ok := rule[i].(*expr.Meta)
		if !ok || m.Key != expr.MetaKeyNFPROTO {
			continue
		}
		if cmp, ok := rule[i+1].(*expr.Cmp); ok && cmp.Op == expr.CmpOpEq && len(cmp.Data) == 1 && cmp.Data[0] == proto {
			return true
		}
	}
	return false
}

func ruleMatchesL4Proto(rule []expr.Any, proto byte) bool {
	for i := 0; i+1 < len(rule); i++ {
		m, ok := rule[i].(*expr.Meta)
		if !ok || m.Key != expr.MetaKeyL4PROTO {
			continue
		}
		if cmp, ok := rule[i+1].(*expr.Cmp); ok && cmp.Op == expr.CmpOpEq && len(cmp.Data) == 1 && cmp.Data[0] == proto {
			return true
		}
	}
	return false
}

func ruleMatchesDaddr(p *nlPlan, rule []expr.Any, addrStr string) bool {
	addr := netip.MustParseAddr(addrStr)
	wantBytes := addr.AsSlice()
	wantOffset := uint32(16) // IPv4 dst offset
	wantLen := uint32(4)
	if addr.Is6() {
		wantOffset = 24 // IPv6 dst offset
		wantLen = 16
	}
	for i := 0; i+1 < len(rule); i++ {
		pl, ok := rule[i].(*expr.Payload)
		if !ok || pl.Base != expr.PayloadBaseNetworkHeader || pl.Offset != wantOffset || pl.Len != wantLen {
			continue
		}
		switch next := rule[i+1].(type) {
		case *expr.Cmp:
			if next.Op == expr.CmpOpEq && bytes.Equal(next.Data, wantBytes) {
				return true
			}
		case *expr.Lookup:
			if next.Invert {
				continue
			}
			for _, elem := range p.sets[next.SetID] {
				if bytes.Equal(elem.Key, wantBytes) {
					return true
				}
			}
		}
	}
	return false
}

func ruleMatchesDport(p *nlPlan, rule []expr.Any, port uint16) bool {
	var wantBytes [2]byte
	binary.BigEndian.PutUint16(wantBytes[:], port)
	for i := 0; i+1 < len(rule); i++ {
		pl, ok := rule[i].(*expr.Payload)
		if !ok || pl.Base != expr.PayloadBaseTransportHeader || pl.Offset != 2 || pl.Len != 2 {
			continue
		}
		switch next := rule[i+1].(type) {
		case *expr.Cmp:
			if next.Op == expr.CmpOpEq && bytes.Equal(next.Data, wantBytes[:]) {
				return true
			}
		case *expr.Lookup:
			if next.Invert {
				continue
			}
			for _, elem := range p.sets[next.SetID] {
				if bytes.Equal(elem.Key, wantBytes[:]) {
					return true
				}
			}
		}
	}
	return false
}

func ruleDynsetRate(rule []expr.Any) (rate uint64, ok bool) {
	for _, e := range rule {
		ds, isDS := e.(*expr.Dynset)
		if !isDS {
			continue
		}
		for _, sub := range ds.Exprs {
			if lim, isLim := sub.(*expr.Limit); isLim && lim.Over && lim.Unit == expr.LimitTimeSecond {
				return lim.Rate, true
			}
		}
	}
	return 0, false
}

func TestNetlinkHostInboundFloodScreenProperty(t *testing.T) {
	spec := HostInboundSpec{
		Views: []HostInboundZoneView{
			{
				Zone:                 "wan",
				SystemServices:       []string{"https"},
				V4Addrs:              []string{"198.51.100.1"},
				V6Addrs:              []string{"2001:db8:100::1"},
				IngressNetdevs:       []string{"ge-0-0-0"},
				ICMPFloodThreshold:   30,
				UDPFloodThreshold:    20,
				SYNFloodThreshold:    100,
				SYNFloodSrcThreshold: 5,
			},
			{
				Zone:               "dmz",
				SystemServices:     []string{"ssh"},
				V4Addrs:            []string{"198.51.101.1"},
				V6Addrs:            []string{"2001:db8:101::1"},
				IngressNetdevs:     []string{"ge-0-0-1"},
				ICMPFloodThreshold: 10,
				UDPFloodThreshold:  15,
				AlarmWithoutDrop:   true,
			},
		},
	}

	p := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundNetlink(p, spec)
	if p.err != nil {
		t.Fatalf("buildHostInboundNetlink failed: %v", p.err)
	}

	type wantFlood struct {
		zone        string
		iif         string
		nfproto     byte
		l4proto     byte
		rate        uint64
		wantDrop    bool
		wantLogWarn bool
	}
	wants := []wantFlood{
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV4, unix.IPPROTO_ICMP, 30, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV6, unix.IPPROTO_ICMPV6, 30, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV4, unix.IPPROTO_UDP, 20, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV6, unix.IPPROTO_UDP, 20, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV4, unix.IPPROTO_TCP, 100, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV6, unix.IPPROTO_TCP, 100, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV4, unix.IPPROTO_TCP, 5, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV6, unix.IPPROTO_TCP, 5, true, false},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV4, unix.IPPROTO_ICMP, 10, false, true},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV6, unix.IPPROTO_ICMPV6, 10, false, true},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV4, unix.IPPROTO_UDP, 15, false, true},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV6, unix.IPPROTO_UDP, 15, false, true},
	}

	for _, w := range wants {
		found := false
		for _, rule := range p.rules {
			rate, ok := ruleDynsetRate(rule)
			if !ok || rate != w.rate {
				continue
			}
			if !ruleMatchesNfproto(rule, w.nfproto) || !ruleMatchesL4Proto(rule, w.l4proto) {
				continue
			}
			matched, neg := ruleMatchesIfname(p, rule, expr.MetaKeyIIFNAME, w.iif)
			if !matched || neg {
				continue
			}
			vk, hasVerdict := ruleVerdictKind(rule)
			if w.wantDrop && (!hasVerdict || vk != expr.VerdictDrop) {
				continue
			}
			if w.wantLogWarn && (!ruleHasLogWarn(rule) || (hasVerdict && vk == expr.VerdictDrop)) {
				continue
			}
			found = true
			break
		}
		if !found {
			t.Errorf("netlink plan missing flood-screen rule for zone %q iif=%q nfproto=%d l4proto=%d rate=%d/s drop=%v logWarn=%v",
				w.zone, w.iif, w.nfproto, w.l4proto, w.rate, w.wantDrop, w.wantLogWarn)
		}
	}
}

func TestNetlinkHostInboundStaleReplyGuardProperty(t *testing.T) {
	views := []HostInboundZoneView{
		{
			Zone:           "wan",
			SystemServices: []string{"https"},
			V4Addrs:        []string{"198.51.100.1"},
			V6Addrs:        []string{"2001:db8:100::1"},
			IngressNetdevs: []string{"ge-0-0-0"},
		},
		{
			Zone:           "dmz",
			SystemServices: []string{"ssh"},
			V4Addrs:        []string{"198.51.101.1"},
			V6Addrs:        []string{"2001:db8:101::1"},
			IngressNetdevs: []string{"ge-0-0-1"},
		},
	}
	unzonedV4 := []string{"198.51.102.1"}
	unzonedV6 := []string{"2001:db8:102::1"}

	// 1. Steady-state host-inbound table.
	pSteady := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundNetlink(pSteady, HostInboundSpec{
		Views:          views,
		UnzonedV4:      unzonedV4,
		UnzonedV6:      unzonedV6,
		DataplaneFresh: true,
	})
	if pSteady.err != nil {
		t.Fatalf("buildHostInboundNetlink failed: %v", pSteady.err)
	}
	replyAcceptIdx := -1
	for i, rule := range pSteady.rules {
		if vk, ok := ruleVerdictKind(rule); ok && vk == expr.VerdictAccept && ruleHasCtStateAndReply(rule) {
			replyAcceptIdx = i
			break
		}
	}
	if replyAcceptIdx < 0 {
		t.Fatal("steady-state netlink plan missing reply-direction established accept anchor")
	}
	preReply := pSteady.rules[:replyAcceptIdx]

	for _, tc := range []struct {
		zone     string
		iif      string
		addr     string
		l4proto  byte
		wantDrop uint16
		notDrop  uint16
	}{
		{"wan-v4-tcp", "ge-0-0-0", "198.51.100.1", unix.IPPROTO_TCP, 22, 443},
		{"wan-v6-tcp", "ge-0-0-0", "2001:db8:100::1", unix.IPPROTO_TCP, 22, 443},
		{"wan-v4-udp", "ge-0-0-0", "198.51.100.1", unix.IPPROTO_UDP, 161, 123},
		{"wan-v6-udp", "ge-0-0-0", "2001:db8:100::1", unix.IPPROTO_UDP, 161, 123},
		{"dmz-v4-tcp", "ge-0-0-1", "198.51.101.1", unix.IPPROTO_TCP, 443, 22},
		{"dmz-v6-tcp", "ge-0-0-1", "2001:db8:101::1", unix.IPPROTO_TCP, 443, 22},
	} {
		foundDenied := false
		for _, rule := range preReply {
			vk, ok := ruleVerdictKind(rule)
			if !ok || vk != expr.VerdictDrop || !ruleHasCtStateAndReply(rule) {
				continue
			}
			matched, neg := ruleMatchesIfname(pSteady, rule, expr.MetaKeyIIFNAME, tc.iif)
			if !matched || neg {
				continue
			}
			if !ruleMatchesL4Proto(rule, tc.l4proto) || !ruleMatchesDaddr(pSteady, rule, tc.addr) {
				continue
			}
			if ruleMatchesDport(pSteady, rule, tc.wantDrop) {
				foundDenied = true
			}
			if ruleMatchesDport(pSteady, rule, tc.notDrop) {
				t.Errorf("steady-state %s unexpectedly guarded admitted/exempt port %d", tc.zone, tc.notDrop)
			}
		}
		if !foundDenied {
			t.Errorf("steady-state %s missing pre-reply stale-reply DROP guard for denied port %d", tc.zone, tc.wantDrop)
		}
	}

	// 2. Cold-boot fence (must guard ALL catalog ports including zone-admitted 22 and 443).
	pFence := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundFenceNetlink(pFence, FenceSpec{
		Views:     views,
		UnzonedV4: unzonedV4,
		UnzonedV6: unzonedV6,
	})
	if pFence.err != nil {
		t.Fatalf("buildHostInboundFenceNetlink failed: %v", pFence.err)
	}
	assertFencePlanHasStaleReplyGuards(t, "cold-boot-fence", pFence,
		[]string{"198.51.100.1", "198.51.101.1", "198.51.102.1", "2001:db8:100::1", "2001:db8:101::1", "2001:db8:102::1"},
	)

	// 3. Gap fence (must guard uncovered v4/v6 addresses).
	pGap := newBuildPlan(t, HostInboundGapTableName, hostInboundGapPriority)
	buildHostInboundGapFenceNetlink(pGap, GapFenceSpec{
		Views:       views,
		UncoveredV4: unzonedV4,
		UncoveredV6: unzonedV6,
	})
	if pGap.err != nil {
		t.Fatalf("buildHostInboundGapFenceNetlink failed: %v", pGap.err)
	}
	assertFencePlanHasStaleReplyGuards(t, "gap-fence", pGap,
		[]string{"198.51.102.1", "2001:db8:102::1"},
	)
}

func assertFencePlanHasStaleReplyGuards(t *testing.T, label string, p *nlPlan, addrs []string) {
	t.Helper()
	estAcceptIdx := -1
	for i, rule := range p.rules {
		if vk, ok := ruleVerdictKind(rule); ok && vk == expr.VerdictAccept {
			for _, e := range rule {
				if ct, isCt := e.(*expr.Ct); isCt && ct.Key == expr.CtKeySTATE {
					estAcceptIdx = i
					break
				}
			}
			if estAcceptIdx >= 0 {
				break
			}
		}
	}
	if estAcceptIdx < 0 {
		t.Fatalf("%s: missing established accept anchor in netlink plan", label)
	}
	preEst := p.rules[:estAcceptIdx]
	for _, addr := range addrs {
		for _, want := range []struct {
			proto byte
			port  uint16
		}{
			{unix.IPPROTO_TCP, 22},
			{unix.IPPROTO_TCP, 443},
			{unix.IPPROTO_UDP, 161},
		} {
			found := false
			for _, rule := range preEst {
				vk, ok := ruleVerdictKind(rule)
				if !ok || vk != expr.VerdictDrop || !ruleHasCtStateAndReply(rule) {
					continue
				}
				if ruleMatchesL4Proto(rule, want.proto) && ruleMatchesDaddr(p, rule, addr) && ruleMatchesDport(p, rule, want.port) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("%s: netlink plan missing pre-established stale-reply DROP for %s proto=%d port=%d",
					label, addr, want.proto, want.port)
			}
		}
	}
}

func TestNetlinkHostInputFenceOverlayCanonicalProperty(t *testing.T) {
	views := []HostInboundZoneView{{
		Zone:           "wan",
		SystemServices: []string{"https"},
		V4Addrs:        []string{"198.51.100.1"},
		IngressNetdevs: []string{"ge-0-0-0"},
	}}
	unsorted := &HostInputFenceOverlay{
		MasterSet: []string{"vrf-b", "vrf-a", "vrf-b"},
		MasterSlavePairs: []HostInputFencePair{
			{Master: "vrf-c", Slave: "ge-2"},
			{Master: "vrf-c", Slave: "ge-1"},
			{Master: "vrf-c", Slave: "ge-2"},
		},
		Generation: 7,
		State:      "closed",
	}
	sorted := &HostInputFenceOverlay{
		MasterSet: []string{"vrf-a", "vrf-b"},
		MasterSlavePairs: []HostInputFencePair{
			{Master: "vrf-c", Slave: "ge-1"},
			{Master: "vrf-c", Slave: "ge-2"},
		},
		Generation: 7,
		State:      "closed",
	}

	pUnsorted := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundNetlink(pUnsorted, HostInboundSpec{Views: views, Overlay: unsorted})
	if pUnsorted.err != nil {
		t.Fatalf("buildHostInboundNetlink (unsorted overlay): %v", pUnsorted.err)
	}
	pSorted := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundNetlink(pSorted, HostInboundSpec{Views: views, Overlay: sorted})
	if pSorted.err != nil {
		t.Fatalf("buildHostInboundNetlink (sorted overlay): %v", pSorted.err)
	}
	if canonRules(pUnsorted) != canonRules(pSorted) {
		t.Errorf("netlink overlay rules depend on input order or duplicates:\n--- unsorted ---\n%s\n--- sorted ---\n%s",
			canonRules(pUnsorted), canonRules(pSorted))
	}

	// Head DROP rules before first ACCEPT must cover (vrf-c,ge-1), (vrf-c,ge-2),
	// and {vrf-a,vrf-b} exactly once each.
	firstAccept := len(pUnsorted.rules)
	for i, rule := range pUnsorted.rules {
		if vk, ok := ruleVerdictKind(rule); ok && vk == expr.VerdictAccept {
			firstAccept = i
			break
		}
	}
	head := pUnsorted.rules[:firstAccept]
	pair1, pair2, masters := 0, 0, 0
	for _, rule := range head {
		vk, ok := ruleVerdictKind(rule)
		if !ok || vk != expr.VerdictDrop {
			continue
		}
		mC, nC := ruleMatchesIfname(pUnsorted, rule, expr.MetaKeyIIFNAME, "vrf-c")
		s1, ns1 := ruleMatchesIfname(pUnsorted, rule, expr.MetaKey(metaKeySDIFNAME), "ge-1")
		s2, ns2 := ruleMatchesIfname(pUnsorted, rule, expr.MetaKey(metaKeySDIFNAME), "ge-2")
		if mC && !nC && s1 && !ns1 {
			pair1++
		}
		if mC && !nC && s2 && !ns2 {
			pair2++
		}
		mA, nA := ruleMatchesIfname(pUnsorted, rule, expr.MetaKeyIIFNAME, "vrf-a")
		mB, nB := ruleMatchesIfname(pUnsorted, rule, expr.MetaKeyIIFNAME, "vrf-b")
		if mA && !nA && mB && !nB && !s1 && !s2 {
			masters++
		}
	}
	if pair1 != 1 || pair2 != 1 || masters != 1 {
		t.Errorf("expected exactly 1 head DROP each for (vrf-c,ge-1), (vrf-c,ge-2), and {vrf-a,vrf-b}; got (%d, %d, %d)",
			pair1, pair2, masters)
	}
}
