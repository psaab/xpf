package nftables

// oracle_shared_derivation_property_test.go (#17324 / R4-Q30-03):
//
// Independent netlink-builder PROPERTY cells for the derivations shared with
// the pkg/daemon text oracle (HostInboundScreenFloodRules,
// HostInboundStaleReplyGuardRules, HostInboundStaleReplyFenceRules,
// HostInboundWGIngressByZone, and CanonicalHostInputFenceOverlay). The lo0
// port-fallback side is pinned independently in
// lo0_th_port_l4proto_guard_9953_test.go.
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

	gnft "github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/psaab/xpf/pkg/config"
	"golang.org/x/sys/unix"
)

// ruleHasCtEstablishedRelated verifies the exact expression sequence:
//
//	Ct(STATE) -> Bitwise(Len=4, Mask=ESTABLISHED|RELATED, Xor=0) -> Cmp(Neq, 0)
func ruleHasCtEstablishedRelated(rule []expr.Any) bool {
	wantMask := binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED)
	wantXor := binaryutil.NativeEndian.PutUint32(0)
	wantZero := []byte{0, 0, 0, 0}
	for i := 0; i+2 < len(rule); i++ {
		ct, ok := rule[i].(*expr.Ct)
		if !ok || ct.Key != expr.CtKeySTATE || ct.SourceRegister {
			continue
		}
		bw, ok := rule[i+1].(*expr.Bitwise)
		if !ok || bw.SourceRegister != ct.Register || bw.DestRegister != ct.Register ||
			bw.Len != 4 || !bytes.Equal(bw.Mask, wantMask) || !bytes.Equal(bw.Xor, wantXor) {
			continue
		}
		cmp, ok := rule[i+2].(*expr.Cmp)
		if !ok || cmp.Register != bw.DestRegister || cmp.Op != expr.CmpOpNeq || !bytes.Equal(cmp.Data, wantZero) {
			continue
		}
		return true
	}
	return false
}

// ruleHasCtDirectionReply verifies the exact expression sequence:
//
//	Ct(DIRECTION) -> Cmp(Eq, {0x01})
func ruleHasCtDirectionReply(rule []expr.Any) bool {
	for i := 0; i+1 < len(rule); i++ {
		ct, ok := rule[i].(*expr.Ct)
		if !ok || ct.Key != expr.CtKeyDIRECTION || ct.SourceRegister {
			continue
		}
		cmp, ok := rule[i+1].(*expr.Cmp)
		if !ok || cmp.Register != ct.Register || cmp.Op != expr.CmpOpEq || !bytes.Equal(cmp.Data, []byte{0x01}) {
			continue
		}
		return true
	}
	return false
}

func ruleHasAnyCtDirection(rule []expr.Any) bool {
	for _, e := range rule {
		if ct, ok := e.(*expr.Ct); ok && ct.Key == expr.CtKeyDIRECTION {
			return true
		}
	}
	return false
}

func ruleHasCtStateAndReply(rule []expr.Any) bool {
	return ruleHasCtEstablishedRelated(rule) && ruleHasCtDirectionReply(rule)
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

func ruleHasAnyIfnameMatch(rule []expr.Any) bool {
	for _, e := range rule {
		if m, ok := e.(*expr.Meta); ok && (m.Key == expr.MetaKeyIIFNAME || m.Key == expr.MetaKey(metaKeySDIFNAME)) {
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

// ruleMatchesTcpSynNotAck verifies `tcp flags & (syn | ack) == syn`:
// Payload(TransportHeader, Offset=13, Len=1) -> Bitwise(Mask=0x12, Xor=0x00) -> Cmp(Eq, 0x02).
func ruleMatchesTcpSynNotAck(rule []expr.Any) bool {
	for i := 0; i+2 < len(rule); i++ {
		pl, ok := rule[i].(*expr.Payload)
		if !ok || pl.Base != expr.PayloadBaseTransportHeader || pl.Offset != 13 || pl.Len != 1 {
			continue
		}
		bw, ok := rule[i+1].(*expr.Bitwise)
		if !ok || bw.SourceRegister != pl.DestRegister || bw.DestRegister != pl.DestRegister ||
			bw.Len != 1 || !bytes.Equal(bw.Mask, []byte{0x12}) || !bytes.Equal(bw.Xor, []byte{0x00}) {
			continue
		}
		cmp, ok := rule[i+2].(*expr.Cmp)
		if !ok || cmp.Register != bw.DestRegister || cmp.Op != expr.CmpOpEq || !bytes.Equal(cmp.Data, []byte{0x02}) {
			continue
		}
		return true
	}
	return false
}

// ruleMatchesDaddr verifies BOTH the nfproto guard (ipv4/ipv6) AND the
// positive network-header destination-address payload comparison/lookup.
func ruleMatchesDaddr(p *nlPlan, rule []expr.Any, addrStr string) bool {
	addr := netip.MustParseAddr(addrStr)
	wantBytes := addr.AsSlice()
	wantNfproto := byte(unix.NFPROTO_IPV4)
	wantOffset := uint32(16) // IPv4 dst offset
	wantLen := uint32(4)
	if addr.Is6() {
		wantNfproto = unix.NFPROTO_IPV6
		wantOffset = 24 // IPv6 dst offset
		wantLen = 16
	}
	if !ruleMatchesNfproto(rule, wantNfproto) {
		return false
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

// ruleFloodMeter verifies the Dynset rate AND checks whether its preceding key
// expression + target dynamic set match a per-source meter (saddr payload key +
// IPAddr/IP6Addr set) or an aggregate meter (Immediate(0) key + TypeMark size=1).
func ruleFloodMeter(p *nlPlan, rule []expr.Any, nfproto byte) (rate uint64, isSource bool, ok bool) {
	for i, e := range rule {
		ds, isDS := e.(*expr.Dynset)
		if !isDS || i == 0 {
			continue
		}
		var foundRate uint64
		hasRate := false
		for _, sub := range ds.Exprs {
			if lim, isLim := sub.(*expr.Limit); isLim && lim.Over && lim.Unit == expr.LimitTimeSecond {
				foundRate = lim.Rate
				hasRate = true
				break
			}
		}
		if !hasRate {
			continue
		}
		set := p.screenFloodSets[ds.SetName]
		if set == nil || !set.Dynamic || !set.HasTimeout {
			continue
		}
		prev := rule[i-1]
		switch k := prev.(type) {
		case *expr.Payload:
			wantOff, wantLen, wantType := uint32(12), uint32(4), gnft.TypeIPAddr
			if nfproto == unix.NFPROTO_IPV6 {
				wantOff, wantLen, wantType = 8, 16, gnft.TypeIP6Addr
			}
			if k.Base == expr.PayloadBaseNetworkHeader && k.Offset == wantOff && k.Len == wantLen &&
				set.KeyType == wantType && set.Size == HostInboundScreenFloodMeterSize {
				return foundRate, true, true
			}
		case *expr.Immediate:
			if bytes.Equal(k.Data, []byte{0, 0, 0, 0}) && set.KeyType == gnft.TypeMark && set.Size == 1 {
				return foundRate, false, true
			}
		}
	}
	return 0, false, false
}

func findReplyAcceptRuleIndex(rules [][]expr.Any) int {
	for i, rule := range rules {
		if vk, ok := ruleVerdictKind(rule); ok && vk == expr.VerdictAccept && ruleHasCtStateAndReply(rule) {
			return i
		}
	}
	return -1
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
	replyIdx := findReplyAcceptRuleIndex(p.rules)
	if replyIdx < 0 {
		t.Fatal("netlink plan missing reply-direction established accept anchor")
	}

	type wantFlood struct {
		zone        string
		iif         string
		nfproto     byte
		l4proto     byte
		wantSyn     bool
		wantSource  bool
		rate        uint64
		wantDrop    bool
		wantLogWarn bool
	}
	wants := []wantFlood{
		// wan: per-source + 8x aggregate for ICMP (30/240) and UDP (20/160), plus SYN source (5) & aggregate (100).
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV4, unix.IPPROTO_ICMP, false, true, 30, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV4, unix.IPPROTO_ICMP, false, false, 240, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV6, unix.IPPROTO_ICMPV6, false, true, 30, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV6, unix.IPPROTO_ICMPV6, false, false, 240, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV4, unix.IPPROTO_UDP, false, true, 20, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV4, unix.IPPROTO_UDP, false, false, 160, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV6, unix.IPPROTO_UDP, false, true, 20, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV6, unix.IPPROTO_UDP, false, false, 160, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV4, unix.IPPROTO_TCP, true, false, 100, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV6, unix.IPPROTO_TCP, true, false, 100, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV4, unix.IPPROTO_TCP, true, true, 5, true, false},
		{"wan", "ge-0-0-0", unix.NFPROTO_IPV6, unix.IPPROTO_TCP, true, true, 5, true, false},
		// dmz (alarm-without-drop): per-source + 8x aggregate for ICMP (10/80) and UDP (15/120), NO terminating verdict.
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV4, unix.IPPROTO_ICMP, false, true, 10, false, true},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV4, unix.IPPROTO_ICMP, false, false, 80, false, true},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV6, unix.IPPROTO_ICMPV6, false, true, 10, false, true},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV6, unix.IPPROTO_ICMPV6, false, false, 80, false, true},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV4, unix.IPPROTO_UDP, false, true, 15, false, true},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV4, unix.IPPROTO_UDP, false, false, 120, false, true},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV6, unix.IPPROTO_UDP, false, true, 15, false, true},
		{"dmz", "ge-0-0-1", unix.NFPROTO_IPV6, unix.IPPROTO_UDP, false, false, 120, false, true},
	}

	for _, phase := range []struct {
		name      string
		rules     [][]expr.Any
		wantReply bool
	}{
		{"reply-phase", p.rules[:replyIdx], true},
		{"original-phase", p.rules[replyIdx+1:], false},
	} {
		for _, w := range wants {
			found := false
			for _, rule := range phase.rules {
				if phase.wantReply {
					if !ruleHasCtStateAndReply(rule) {
						continue
					}
				} else if ruleHasAnyCtDirection(rule) {
					continue
				}
				rate, isSource, ok := ruleFloodMeter(p, rule, w.nfproto)
				if !ok || rate != w.rate || isSource != w.wantSource {
					continue
				}
				if !ruleMatchesNfproto(rule, w.nfproto) || !ruleMatchesL4Proto(rule, w.l4proto) {
					continue
				}
				if w.wantSyn && !ruleMatchesTcpSynNotAck(rule) {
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
				if w.wantLogWarn && (hasVerdict || !ruleHasLogWarn(rule)) {
					continue
				}
				found = true
				break
			}
			if !found {
				t.Errorf("netlink plan [%s] missing flood-screen rule for zone %q iif=%q nfproto=%d l4proto=%d syn=%v source=%v rate=%d/s drop=%v logWarn=%v",
					phase.name, w.zone, w.iif, w.nfproto, w.l4proto, w.wantSyn, w.wantSource, w.rate, w.wantDrop, w.wantLogWarn)
			}
		}
	}

	// Destination-address fallback property (mirrors daemon side): a view with
	// flood thresholds and local addresses but no ingress netdevs must still
	// emit daddr-scoped per-source + 8x aggregate DROP rules in BOTH phases.
	fbSpec := HostInboundSpec{
		Views: []HostInboundZoneView{{
			Zone:               "addr-only",
			V4Addrs:            []string{"198.51.100.99"},
			V6Addrs:            []string{"2001:db8:100::99"},
			UDPFloodThreshold:  25,
			ICMPFloodThreshold: 12,
		}},
	}
	pFB := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundNetlink(pFB, fbSpec)
	if pFB.err != nil {
		t.Fatalf("buildHostInboundNetlink (addr-only fallback) failed: %v", pFB.err)
	}
	fbReplyIdx := findReplyAcceptRuleIndex(pFB.rules)
	if fbReplyIdx < 0 {
		t.Fatal("addr-only fallback netlink plan missing reply accept anchor")
	}
	for _, phase := range []struct {
		name      string
		rules     [][]expr.Any
		wantReply bool
	}{
		{"reply-phase", pFB.rules[:fbReplyIdx], true},
		{"original-phase", pFB.rules[fbReplyIdx+1:], false},
	} {
		for _, w := range []struct {
			addr       string
			nfproto    byte
			l4proto    byte
			wantSource bool
			rate       uint64
		}{
			{"198.51.100.99", unix.NFPROTO_IPV4, unix.IPPROTO_UDP, true, 25},
			{"198.51.100.99", unix.NFPROTO_IPV4, unix.IPPROTO_UDP, false, 200},
			{"2001:db8:100::99", unix.NFPROTO_IPV6, unix.IPPROTO_UDP, true, 25},
			{"2001:db8:100::99", unix.NFPROTO_IPV6, unix.IPPROTO_UDP, false, 200},
			{"198.51.100.99", unix.NFPROTO_IPV4, unix.IPPROTO_ICMP, true, 12},
			{"198.51.100.99", unix.NFPROTO_IPV4, unix.IPPROTO_ICMP, false, 96},
			{"2001:db8:100::99", unix.NFPROTO_IPV6, unix.IPPROTO_ICMPV6, true, 12},
			{"2001:db8:100::99", unix.NFPROTO_IPV6, unix.IPPROTO_ICMPV6, false, 96},
		} {
			found := false
			for _, rule := range phase.rules {
				if phase.wantReply {
					if !ruleHasCtStateAndReply(rule) {
						continue
					}
				} else if ruleHasAnyCtDirection(rule) {
					continue
				}
				rate, isSource, ok := ruleFloodMeter(pFB, rule, w.nfproto)
				if !ok || rate != w.rate || isSource != w.wantSource {
					continue
				}
				vk, hasVerdict := ruleVerdictKind(rule)
				if !hasVerdict || vk != expr.VerdictDrop {
					continue
				}
				if ruleMatchesL4Proto(rule, w.l4proto) && ruleMatchesDaddr(pFB, rule, w.addr) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("netlink destination-fallback [%s] missing flood DROP for addr=%s l4=%d source=%v rate=%d/s",
					phase.name, w.addr, w.l4proto, w.wantSource, w.rate)
			}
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

	// 1. Steady-state host-inbound table (zoned + unzoned).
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
	replyAcceptIdx := findReplyAcceptRuleIndex(pSteady.rules)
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

	// Steady-state unzoned addresses (198.51.102.1 / 2001:db8:102::1) must also
	// carry pre-reply stale-reply DROP guards for all catalog services (22, 443, 161).
	for _, addr := range []string{"198.51.102.1", "2001:db8:102::1"} {
		for _, want := range []struct {
			proto byte
			port  uint16
		}{
			{unix.IPPROTO_TCP, 22},
			{unix.IPPROTO_TCP, 443},
			{unix.IPPROTO_UDP, 161},
		} {
			found := false
			for _, rule := range preReply {
				vk, ok := ruleVerdictKind(rule)
				if !ok || vk != expr.VerdictDrop || !ruleHasCtStateAndReply(rule) {
					continue
				}
				m0, n0 := ruleMatchesIfname(pSteady, rule, expr.MetaKeyIIFNAME, "ge-0-0-0")
				m1, n1 := ruleMatchesIfname(pSteady, rule, expr.MetaKeyIIFNAME, "ge-0-0-1")
				if (m0 && !n0) || (m1 && !n1) {
					continue
				}
				if ruleMatchesL4Proto(rule, want.proto) && ruleMatchesDaddr(pSteady, rule, addr) && ruleMatchesDport(pSteady, rule, want.port) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("steady-state unzoned %s missing pre-reply stale-reply DROP for proto=%d port=%d", addr, want.proto, want.port)
			}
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
		if vk, ok := ruleVerdictKind(rule); ok && vk == expr.VerdictAccept && ruleHasCtEstablishedRelated(rule) {
			estAcceptIdx = i
			break
		}
	}
	if estAcceptIdx < 0 {
		t.Fatalf("%s: missing established,related accept anchor in netlink plan", label)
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
	// and {vrf-a,vrf-b} exactly once each, in canonical order.
	firstAccept := len(pUnsorted.rules)
	for i, rule := range pUnsorted.rules {
		if vk, ok := ruleVerdictKind(rule); ok && vk == expr.VerdictAccept {
			firstAccept = i
			break
		}
	}
	head := pUnsorted.rules[:firstAccept]
	pair1, pair2, masters := 0, 0, 0
	pair1Idx, pair2Idx, mastersIdx := -1, -1, -1
	for i, rule := range head {
		vk, ok := ruleVerdictKind(rule)
		if !ok || vk != expr.VerdictDrop {
			continue
		}
		mC, nC := ruleMatchesIfname(pUnsorted, rule, expr.MetaKeyIIFNAME, "vrf-c")
		s1, ns1 := ruleMatchesIfname(pUnsorted, rule, expr.MetaKey(metaKeySDIFNAME), "ge-1")
		s2, ns2 := ruleMatchesIfname(pUnsorted, rule, expr.MetaKey(metaKeySDIFNAME), "ge-2")
		if mC && !nC && s1 && !ns1 {
			pair1++
			pair1Idx = i
		}
		if mC && !nC && s2 && !ns2 {
			pair2++
			pair2Idx = i
		}
		mA, nA := ruleMatchesIfname(pUnsorted, rule, expr.MetaKeyIIFNAME, "vrf-a")
		mB, nB := ruleMatchesIfname(pUnsorted, rule, expr.MetaKeyIIFNAME, "vrf-b")
		if mA && !nA && mB && !nB && !s1 && !s2 {
			masters++
			mastersIdx = i
		}
	}
	if pair1 != 1 || pair2 != 1 || masters != 1 {
		t.Errorf("expected exactly 1 head DROP each for (vrf-c,ge-1), (vrf-c,ge-2), and {vrf-a,vrf-b}; got (%d, %d, %d)",
			pair1, pair2, masters)
		return
	}
	if !(pair1Idx < pair2Idx && pair2Idx < mastersIdx) {
		t.Errorf("expected canonical overlay DROP order (vrf-c,ge-1) < (vrf-c,ge-2) < {vrf-a,vrf-b}, got (%d, %d, %d)",
			pair1Idx, pair2Idx, mastersIdx)
	}
}

func TestNetlinkHostInboundWGIngressProperty(t *testing.T) {
	views := []HostInboundZoneView{
		{
			Zone:           "wan",
			SystemServices: []string{"https"},
			V4Addrs:        []string{"198.51.100.1"},
			V6Addrs:        []string{"2001:db8:100::1"},
			IngressNetdevs: []string{"ge-0-0-0"},
		},
		{
			Zone:           "wg-vrf",
			SystemServices: []string{"ssh"},
			V4Addrs:        []string{"198.51.105.1"},
			V6Addrs:        []string{"2001:db8:105::1"},
			IngressNetdevs: []string{"vrf-wg"},
			IngressVRFScopes: []config.HostInboundVRFIngressScope{{
				Master: "vrf-wg",
				Slaves: []string{"ge-wg-1"},
			}},
		},
		{
			Zone:           "dmz",
			SystemServices: []string{"ssh"},
			V4Addrs:        []string{"198.51.101.1"},
			V6Addrs:        []string{"2001:db8:101::1"},
			IngressNetdevs: []string{"ge-0-0-1"},
		},
	}
	listenPorts := []uint16{51820, 51821}
	zonePorts := map[string][]uint16{
		"wan":    {51820},
		"wg-vrf": {51821},
	}

	// 1. Steady-state host-inbound table.
	pSteady := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundNetlink(pSteady, HostInboundSpec{
		Views:          views,
		WGListenPorts:  listenPorts,
		WGZonePorts:    zonePorts,
		DataplaneFresh: true,
	})
	if pSteady.err != nil {
		t.Fatalf("buildHostInboundNetlink (WG) failed: %v", pSteady.err)
	}
	replyIdx := findReplyAcceptRuleIndex(pSteady.rules)
	if replyIdx < 0 {
		t.Fatal("steady-state WG netlink plan missing reply accept anchor")
	}
	preReply := pSteady.rules[:replyIdx]
	postReply := pSteady.rules[replyIdx+1:]

	for _, fam := range []struct {
		wanAddr string
		vrfAddr string
		dmzAddr string
	}{
		{"198.51.100.1", "198.51.105.1", "198.51.101.1"},
		{"2001:db8:100::1", "2001:db8:105::1", "2001:db8:101::1"},
	} {
		// Direct WG owner "wan": pre-reply iifname!=ge-0-0-0 drop + post-reply iifname=ge-0-0-0 accept.
		foundWanMismatch := false
		for _, rule := range preReply {
			vk, ok := ruleVerdictKind(rule)
			if !ok || vk != expr.VerdictDrop {
				continue
			}
			m, neg := ruleMatchesIfname(pSteady, rule, expr.MetaKeyIIFNAME, "ge-0-0-0")
			if m && neg && ruleMatchesL4Proto(rule, unix.IPPROTO_UDP) &&
				ruleMatchesDaddr(pSteady, rule, fam.wanAddr) && ruleMatchesDport(pSteady, rule, 51820) {
				foundWanMismatch = true
				break
			}
		}
		if !foundWanMismatch {
			t.Errorf("steady-state WG netlink missing pre-reply mismatch DROP for direct wan %s udp/51820", fam.wanAddr)
		}
		foundWanAccept := false
		for _, rule := range postReply {
			vk, ok := ruleVerdictKind(rule)
			if !ok || vk != expr.VerdictAccept {
				continue
			}
			m, neg := ruleMatchesIfname(pSteady, rule, expr.MetaKeyIIFNAME, "ge-0-0-0")
			if m && !neg && ruleMatchesL4Proto(rule, unix.IPPROTO_UDP) &&
				ruleMatchesDaddr(pSteady, rule, fam.wanAddr) && ruleMatchesDport(pSteady, rule, 51820) {
				foundWanAccept = true
				break
			}
		}
		if !foundWanAccept {
			t.Errorf("steady-state WG netlink missing post-reply ACCEPT for direct wan %s udp/51820", fam.wanAddr)
		}

		// VRF WG owner "wg-vrf": pre-reply iifname!=vrf-wg + iifname=vrf-wg sdifname!=ge-wg-1 drops,
		// plus post-reply iifname=vrf-wg sdifname=ge-wg-1 accept.
		foundMasterMismatch, foundSlaveMismatch := false, false
		for _, rule := range preReply {
			vk, ok := ruleVerdictKind(rule)
			if !ok || vk != expr.VerdictDrop {
				continue
			}
			if !ruleMatchesL4Proto(rule, unix.IPPROTO_UDP) || !ruleMatchesDaddr(pSteady, rule, fam.vrfAddr) || !ruleMatchesDport(pSteady, rule, 51821) {
				continue
			}
			mM, nM := ruleMatchesIfname(pSteady, rule, expr.MetaKeyIIFNAME, "vrf-wg")
			mS, nS := ruleMatchesIfname(pSteady, rule, expr.MetaKey(metaKeySDIFNAME), "ge-wg-1")
			if mM && nM && !mS {
				foundMasterMismatch = true
			}
			if mM && !nM && mS && nS {
				foundSlaveMismatch = true
			}
		}
		if !foundMasterMismatch || !foundSlaveMismatch {
			t.Errorf("steady-state WG netlink missing VRF mismatch DROPs for %s udp/51821 (master=%v slave=%v)",
				fam.vrfAddr, foundMasterMismatch, foundSlaveMismatch)
		}
		foundVRFAccept := false
		for _, rule := range postReply {
			vk, ok := ruleVerdictKind(rule)
			if !ok || vk != expr.VerdictAccept {
				continue
			}
			mM, nM := ruleMatchesIfname(pSteady, rule, expr.MetaKeyIIFNAME, "vrf-wg")
			mS, nS := ruleMatchesIfname(pSteady, rule, expr.MetaKey(metaKeySDIFNAME), "ge-wg-1")
			if mM && !nM && mS && !nS && ruleMatchesL4Proto(rule, unix.IPPROTO_UDP) &&
				ruleMatchesDaddr(pSteady, rule, fam.vrfAddr) && ruleMatchesDport(pSteady, rule, 51821) {
				foundVRFAccept = true
				break
			}
		}
		if !foundVRFAccept {
			t.Errorf("steady-state WG netlink missing VRF ACCEPT for %s on (vrf-wg, ge-wg-1) udp/51821", fam.vrfAddr)
		}

		// Non-owner "dmz": unconditional pre-reply drop for both WG ports, no WG accept.
		foundDMZDrop := false
		for _, rule := range preReply {
			vk, ok := ruleVerdictKind(rule)
			if !ok || vk != expr.VerdictDrop || ruleHasAnyIfnameMatch(rule) {
				continue
			}
			if ruleMatchesL4Proto(rule, unix.IPPROTO_UDP) && ruleMatchesDaddr(pSteady, rule, fam.dmzAddr) &&
				ruleMatchesDport(pSteady, rule, 51820) && ruleMatchesDport(pSteady, rule, 51821) {
				foundDMZDrop = true
				break
			}
		}
		if !foundDMZDrop {
			t.Errorf("steady-state WG netlink missing unconditional pre-reply DROP for non-owner dmz %s", fam.dmzAddr)
		}
		for _, rule := range postReply {
			vk, ok := ruleVerdictKind(rule)
			if !ok || vk != expr.VerdictAccept {
				continue
			}
			if ruleMatchesL4Proto(rule, unix.IPPROTO_UDP) && ruleMatchesDaddr(pSteady, rule, fam.dmzAddr) &&
				(ruleMatchesDport(pSteady, rule, 51820) || ruleMatchesDport(pSteady, rule, 51821)) {
				t.Errorf("steady-state WG netlink unexpectedly accepted WG port on non-owner dmz %s", fam.dmzAddr)
			}
		}
	}

	// 2. Cold-boot fence: admits direct wan (ge-0-0-0, 51820) and VRF wg-vrf (vrf-wg/ge-wg-1, 51821).
	pFence := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	buildHostInboundFenceNetlink(pFence, FenceSpec{
		Views:         views,
		WGListenPorts: listenPorts,
		WGZonePorts:   zonePorts,
	})
	if pFence.err != nil {
		t.Fatalf("buildHostInboundFenceNetlink (WG) failed: %v", pFence.err)
	}
	for _, fam := range []struct {
		wanAddr string
		vrfAddr string
	}{
		{"198.51.100.1", "198.51.105.1"},
		{"2001:db8:100::1", "2001:db8:105::1"},
	} {
		foundWan, foundVRF := false, false
		for _, rule := range pFence.rules {
			vk, ok := ruleVerdictKind(rule)
			if !ok || vk != expr.VerdictAccept || !ruleMatchesL4Proto(rule, unix.IPPROTO_UDP) {
				continue
			}
			mW, nW := ruleMatchesIfname(pFence, rule, expr.MetaKeyIIFNAME, "ge-0-0-0")
			if mW && !nW && ruleMatchesDaddr(pFence, rule, fam.wanAddr) && ruleMatchesDport(pFence, rule, 51820) {
				foundWan = true
			}
			mM, nM := ruleMatchesIfname(pFence, rule, expr.MetaKeyIIFNAME, "vrf-wg")
			mS, nS := ruleMatchesIfname(pFence, rule, expr.MetaKey(metaKeySDIFNAME), "ge-wg-1")
			if mM && !nM && mS && !nS && ruleMatchesDaddr(pFence, rule, fam.vrfAddr) && ruleMatchesDport(pFence, rule, 51821) {
				foundVRF = true
			}
		}
		if !foundWan || !foundVRF {
			t.Errorf("cold-boot fence WG netlink missing scoped accepts for %s/%s (wan=%v vrf=%v)",
				fam.wanAddr, fam.vrfAddr, foundWan, foundVRF)
		}
	}
}
