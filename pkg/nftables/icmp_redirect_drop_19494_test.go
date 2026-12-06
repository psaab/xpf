package nftables

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	gnft "github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// canonICMPv4RedirectDrop19494 is the canonical netlink expression stream for
// `icmp type redirect drop` in an inet table (#19494):
//
//	meta nfproto ipv4 (key=15, 0x02)
//	meta l4proto icmp (key=16, 0x01)
//	payload transport offset 0 len 1 == 5 (ICMP_REDIRECT)
//	verdict drop (0)
const canonICMPv4RedirectDrop19494 = "meta(key=15,reg=1) cmp(op=0,reg=1,02) meta(key=16,reg=1) cmp(op=0,reg=1,01) payload(base=2,off=0,len=1,reg=1) cmp(op=0,reg=1,05) verdict(0)"

func ruleHasCtEstablishedRelated19494(rule []expr.Any) bool {
	wantMask := binaryutil.NativeEndian.PutUint32(expr.CtStateBitESTABLISHED | expr.CtStateBitRELATED)
	for i := 0; i+2 < len(rule); i++ {
		ct, ok := rule[i].(*expr.Ct)
		if !ok || ct.Key != expr.CtKeySTATE || ct.SourceRegister {
			continue
		}
		bw, ok := rule[i+1].(*expr.Bitwise)
		if !ok || bw.Len != 4 || !bytes.Equal(bw.Mask, wantMask) {
			continue
		}
		cmp, ok := rule[i+2].(*expr.Cmp)
		if ok && cmp.Op == expr.CmpOpNeq && bytes.Equal(cmp.Data, []byte{0, 0, 0, 0}) {
			return true
		}
	}
	return false
}

func ruleHasAcceptVerdict19494(rule []expr.Any) bool {
	for _, e := range rule {
		if v, ok := e.(*expr.Verdict); ok && v.Kind == expr.VerdictAccept {
			return true
		}
	}
	return false
}

func ruleIsLoopbackAccept19494(rule []expr.Any) bool {
	if len(rule) != 3 {
		return false
	}
	m, ok := rule[0].(*expr.Meta)
	if !ok || m.Key != expr.MetaKeyIIFNAME {
		return false
	}
	c, ok := rule[1].(*expr.Cmp)
	if !ok || c.Op != expr.CmpOpEq || !bytes.Equal(c.Data, ifname16(earlyInputBarrierLoopback)) {
		return false
	}
	v, ok := rule[2].(*expr.Verdict)
	return ok && v.Kind == expr.VerdictAccept
}

func ruleMatchesIfnameOrSdifname19494(rule []expr.Any) bool {
	for _, e := range rule {
		m, ok := e.(*expr.Meta)
		if ok && (m.Key == expr.MetaKeyIIFNAME || m.Key == expr.MetaKey(metaKeySDIFNAME)) {
			return true
		}
	}
	return false
}

func assertRedirectDropPrecedesAllCTAccepts19494(t *testing.T, label string, p *nlPlan, wantChains []string) {
	t.Helper()
	if p.err != nil {
		t.Fatalf("%s: plan build error: %v", label, p.err)
	}
	byChain := map[string][][]expr.Any{}
	for i, rule := range p.rules {
		chain := "input"
		if i < len(p.ruleChains) && p.ruleChains[i] != "" {
			chain = p.ruleChains[i]
		}
		byChain[chain] = append(byChain[chain], rule)
	}
	for _, chain := range wantChains {
		rules := byChain[chain]
		if len(rules) == 0 {
			t.Fatalf("%s chain %q: missing or empty", label, chain)
		}
		redirectIndices := []int{}
		ctAcceptIndices := []int{}
		for i, rule := range rules {
			if canonRule(p, rule) == canonICMPv4RedirectDrop19494 {
				redirectIndices = append(redirectIndices, i)
			}
			if ruleHasCtEstablishedRelated19494(rule) && ruleHasAcceptVerdict19494(rule) {
				ctAcceptIndices = append(ctAcceptIndices, i)
			}
		}
		if len(ctAcceptIndices) == 0 {
			t.Fatalf("%s chain %q: found no ct state established,related accept rule (liveness check)", label, chain)
		}
		if len(redirectIndices) != 1 {
			t.Fatalf("%s chain %q: expected exactly 1 `icmp type redirect drop` rule ahead of ct accepts %v, found %v",
				label, chain, ctAcceptIndices, redirectIndices)
		}
		redirectIdx := redirectIndices[0]
		for _, ctIdx := range ctAcceptIndices {
			if redirectIdx >= ctIdx {
				t.Errorf("%s chain %q: `icmp type redirect drop` at rule %d must strictly precede ct established,related accept at rule %d",
					label, chain, redirectIdx, ctIdx)
			}
		}
	}
}

// TestICMPv4RedirectDropPrecedesEveryCTAccept19494 pins the #19494 netlink
// invariant across every input chain that admits `ct state established,related`:
// xpf_hostinbound (both program and non-program shapes, fresh and stale, plus
// host_reply_guard), cold-boot host-inbound fence, cold-boot lo0 fence,
// additive gap fence, and early input barrier (base and lifeline variants).
// For the bootstrap lifeline barrier, it also verifies that no non-loopback
// blanket iifname/sdifname accept precedes `icmp type redirect drop`.
func TestICMPv4RedirectDropPrecedesEveryCTAccept19494(t *testing.T) {
	baseSpec := hostInboundScenario()

	t.Run("host_inbound_with_programs_fresh", func(t *testing.T) {
		p := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
		spec := baseSpec
		spec.DataplaneFresh = true
		buildHostInboundNetlink(p, spec)
		assertRedirectDropPrecedesAllCTAccepts19494(t, "host_inbound(programs,fresh)", p, []string{"input", "host_reply_guard"})
	})

	t.Run("host_inbound_with_programs_stale", func(t *testing.T) {
		p := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
		spec := baseSpec
		spec.DataplaneFresh = false
		buildHostInboundNetlink(p, spec)
		assertRedirectDropPrecedesAllCTAccepts19494(t, "host_inbound(programs,stale)", p, []string{"input", "host_reply_guard"})
	})

	t.Run("host_inbound_no_programs_fresh", func(t *testing.T) {
		p := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
		spec := baseSpec
		spec.Programs = nil
		spec.DataplaneFresh = true
		buildHostInboundNetlink(p, spec)
		assertRedirectDropPrecedesAllCTAccepts19494(t, "host_inbound(no-programs,fresh)", p, []string{"input", "host_reply_guard"})
	})

	t.Run("host_inbound_no_programs_stale", func(t *testing.T) {
		p := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
		spec := baseSpec
		spec.Programs = nil
		spec.DataplaneFresh = false
		buildHostInboundNetlink(p, spec)
		assertRedirectDropPrecedesAllCTAccepts19494(t, "host_inbound(no-programs,stale)", p, []string{"input", "host_reply_guard"})
	})

	t.Run("cold_boot_hostinbound_fence", func(t *testing.T) {
		p := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
		buildHostInboundFenceNetlink(p, fenceScenario())
		assertRedirectDropPrecedesAllCTAccepts19494(t, "cold_boot_hostinbound_fence", p, []string{"input", "host_reply_guard"})
	})

	t.Run("cold_boot_lo0_fence", func(t *testing.T) {
		p := newBuildPlan(t, Lo0TableName, lo0FilterPriority)
		buildLo0FenceNetlink(p, fenceScenario())
		assertRedirectDropPrecedesAllCTAccepts19494(t, "cold_boot_lo0_fence", p, []string{"input"})
	})

	t.Run("gap_fence", func(t *testing.T) {
		p := newBuildPlan(t, HostInboundGapTableName, hostInboundGapPriority)
		buildHostInboundGapFenceNetlink(p, gapFenceScenario())
		assertRedirectDropPrecedesAllCTAccepts19494(t, "gap_fence", p, []string{"input"})
	})

	t.Run("early_input_barrier_base", func(t *testing.T) {
		p := newBuildPlan(t, EarlyInputBarrierTableName, gnft.ChainPriority(earlyInputBarrierPriority))
		p.chain = earlyInputBarrierChain(p.table)
		emitEarlyInputBarrierAdmits(p)
		assertRedirectDropPrecedesAllCTAccepts19494(t, "early_input_barrier_base", p, []string{"input"})
	})

	t.Run("early_input_barrier_lifeline", func(t *testing.T) {
		p := newBuildPlan(t, EarlyInputBarrierTableName, gnft.ChainPriority(earlyInputBarrierPriority))
		p.chain = earlyInputBarrierChain(p.table)
		emitEarlyInputBarrierAdmitsWithLifeline(p, []string{"fxp0", "hb0"})
		assertRedirectDropPrecedesAllCTAccepts19494(t, "early_input_barrier_lifeline", p, []string{"input"})

		// Verify no non-loopback blanket iifname/sdifname accept precedes
		// `icmp type redirect drop`, and at least one lifeline accept follows it.
		redirectIdx := -1
		lifelineAcceptAfter := 0
		for i, rule := range p.rules {
			if canonRule(p, rule) == canonICMPv4RedirectDrop19494 {
				redirectIdx = i
				continue
			}
			if ruleHasAcceptVerdict19494(rule) && ruleMatchesIfnameOrSdifname19494(rule) && !ruleIsLoopbackAccept19494(rule) {
				if redirectIdx < 0 {
					t.Errorf("early_input_barrier_lifeline: non-loopback interface accept at rule %d precedes `icmp type redirect drop`: %s",
						i, canonRule(p, rule))
				} else {
					lifelineAcceptAfter++
				}
			}
		}
		if lifelineAcceptAfter < 2 {
			t.Fatalf("early_input_barrier_lifeline: expected >=2 lifeline interface accepts after redirect drop, got %d", lifelineAcceptAfter)
		}
	})
}

// TestICMPv4RedirectDropPredicateMatcher19494 verifies that the exact built-in
// rule matcher used by TableDropsInput / TableEnforcing matches ONLY the exact
// `icmp type redirect drop` rule emitted by emitICMPv4RedirectDrop (with empty
// UserData) and rejects every near-miss.
func TestICMPv4RedirectDropPredicateMatcher19494(t *testing.T) {
	p := newBuildPlan(t, HostInboundTableName, hostInboundPriority)
	emitICMPv4RedirectDrop(p)
	if p.err != nil || len(p.rules) != 1 {
		t.Fatalf("build redirect drop rule: len=%d err=%v", len(p.rules), p.err)
	}
	built := p.rules[0]
	if !isICMPv4RedirectDropRule(&gnft.Rule{Exprs: built}, icmpv4RedirectDropKernelNames) {
		t.Fatal("isICMPv4RedirectDropRule did not match the rule emitICMPv4RedirectDrop builds")
	}

	clone := func() []expr.Any { return append([]expr.Any(nil), built...) }
	replace := func(i int, e expr.Any) []expr.Any { c := clone(); c[i] = e; return c }
	nearMisses := []struct {
		name     string
		exprs    []expr.Any
		names    []string
		userData []byte
	}{
		{name: "icmp type 3", exprs: replace(5, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{3}})},
		{name: "nfproto ipv6", exprs: replace(1, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV6}})},
		{name: "l4proto icmpv6", exprs: replace(3, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_ICMPV6}})},
		{name: "payload code", exprs: replace(4, &expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 1, Len: 1})},
		{name: "accept verdict", exprs: replace(6, &expr.Verdict{Kind: expr.VerdictAccept})},
		{name: "extra counter", exprs: append(clone()[:6:6], &expr.Counter{}, built[6]), names: []string{"meta", "cmp", "meta", "cmp", "payload", "cmp", "counter", "immediate"}},
		{name: "mismatched name", names: []string{"meta", "cmp", "meta", "cmp", "payload", "cmp", "reject"}},
		{name: "non-empty userdata", userData: []byte("operator-tag")},
	}
	for _, tc := range nearMisses {
		exprs := tc.exprs
		if exprs == nil {
			exprs = built
		}
		names := tc.names
		if names == nil {
			names = icmpv4RedirectDropKernelNames
		}
		if isICMPv4RedirectDropRule(&gnft.Rule{Exprs: exprs, UserData: tc.userData}, names) {
			t.Errorf("near-miss %q matched isICMPv4RedirectDropRule; a real DROP rule would go uncounted", tc.name)
		}
	}
}

// TestTablePredicatesIgnoreICMPv4RedirectDropOnlyOutsideLo019494 exercises
// TableEnforcing and TableDropsInput against real kernel-flushed tables in a
// private netns (real GetRules + readRuleExprNames):
//   - non-lo0 tables holding only the built-in ICMPv4 redirect drop (alone or
//     paired with zero-hop) read non-enforcing and non-dropping;
//   - non-lo0 tables holding redirect drop + an accept read enforcing=true,
//     dropsIn=false;
//   - near-misses (`icmp type 3 drop`, `icmp type redirect counter drop`) read
//     enforcing=true, dropsIn=true;
//   - Lo0TableName holding `icmp type redirect drop` (including an operator
//     `InstallLo0` term `{ protocol icmp; icmp-type redirect; } then discard;`)
//     reads enforcing=true, dropsIn=true so InstallLo0/TableEnforcing symmetry
//     holds.
func TestTablePredicatesIgnoreICMPv4RedirectDropOnlyOutsideLo019494(t *testing.T) {
	enterPrivateNetns(t)
	in := NewNetlinkInstaller().(*netlinkInstaller)
	t.Cleanup(func() {
		_ = in.DeleteTable(HostInboundTableName)
		_ = in.DeleteTable(Lo0TableName)
	})

	cases := []struct {
		name               string
		table              string
		prio               gnft.ChainPriority
		build              func(p *nlPlan)
		enforcing, dropsIn bool
	}{
		{
			name:      "non-lo0 redirect drop alone",
			table:     HostInboundTableName,
			prio:      hostInboundPriority,
			build:     func(p *nlPlan) { emitICMPv4RedirectDrop(p) },
			enforcing: false,
			dropsIn:   false,
		},
		{
			name:  "non-lo0 zero-hop plus redirect drop",
			table: HostInboundTableName,
			prio:  hostInboundPriority,
			build: func(p *nlPlan) {
				EmitZeroHopLimitLocalDrop(p, false)
				emitICMPv4RedirectDrop(p)
			},
			enforcing: false,
			dropsIn:   false,
		},
		{
			name:  "non-lo0 redirect drop plus accept",
			table: HostInboundTableName,
			prio:  hostInboundPriority,
			build: func(p *nlPlan) {
				emitICMPv4RedirectDrop(p)
				p.rule().daddr(famV4, []string{"192.0.2.1"}, false).emit(verdictAccept()...)
			},
			enforcing: true,
			dropsIn:   false,
		},
		{
			name:  "non-lo0 near-miss icmp type 3 drop",
			table: HostInboundTableName,
			prio:  hostInboundPriority,
			build: func(p *nlPlan) {
				p.rule().icmpType(famV4, []uint8{3}).emit(verdictDrop()...)
			},
			enforcing: true,
			dropsIn:   true,
		},
		{
			name:  "non-lo0 near-miss icmp redirect with inline counter drop",
			table: HostInboundTableName,
			prio:  hostInboundPriority,
			build: func(p *nlPlan) {
				p.rule().icmpType(famV4, []uint8{icmpv4TypeRedirect}).add(&expr.Counter{}).emit(verdictDrop()...)
			},
			enforcing: true,
			dropsIn:   true,
		},
		{
			name:      "lo0 redirect drop counts as operator rule",
			table:     Lo0TableName,
			prio:      lo0FilterPriority,
			build:     func(p *nlPlan) { emitICMPv4RedirectDrop(p) },
			enforcing: true,
			dropsIn:   true,
		},
	}

	for _, tc := range cases {
		if _, err := in.replaceTable(tc.table, tc.prio, tc.build); err != nil {
			t.Fatalf("%s: install: %v", tc.name, err)
		}
		if got, err := in.TableEnforcing(tc.table); err != nil || got != tc.enforcing {
			t.Errorf("%s: TableEnforcing(%s) = %v, %v; want %v", tc.name, tc.table, got, err, tc.enforcing)
		}
		if got, err := in.TableDropsInput(tc.table); err != nil || got != tc.dropsIn {
			t.Errorf("%s: TableDropsInput(%s) = %v, %v; want %v", tc.name, tc.table, got, err, tc.dropsIn)
		}
	}

	// End-to-end InstallLo0 symmetry for an operator-authored filter dropping
	// ICMPv4 Redirects.
	rules, err := in.InstallLo0(Lo0FilterSpec{
		V4Terms: []Lo0FilterTerm{{
			Name:      "deny-icmp-redirect",
			Protocols: []string{"icmp"},
			ICMPTypes: []int{int(icmpv4TypeRedirect)},
			Action:    "discard",
		}},
	})
	if err != nil || rules != 1 {
		t.Fatalf("InstallLo0(deny-icmp-redirect) = %d, %v; want 1, nil", rules, err)
	}
	if got, err := in.TableEnforcing(Lo0TableName); err != nil || !got {
		t.Errorf("TableEnforcing(lo0 deny-icmp-redirect) = %v, %v; want true", got, err)
	}
	if got, err := in.TableDropsInput(Lo0TableName); err != nil || !got {
		t.Errorf("TableDropsInput(lo0 deny-icmp-redirect) = %v, %v; want true", got, err)
	}
}

// setupRedirectNetnsPair19494 builds a two-netns veth harness on the caller's
// enterPrivateNetns-locked OS thread: fwDev (192.0.2.2/24, default route via
// 192.0.2.1, ip_forward=0, accept_redirects=1, secure_redirects=0) in testNS
// paired with peerDev (192.0.2.1/24) in peerNS, with static neighbors on both
// sides so ARP never delays packet delivery.
func setupRedirectNetnsPair19494(t *testing.T, fwDev, peerDev, fwIP, gwIP string) (testNS, peerNS netns.NsHandle, fwLink netlink.Link) {
	t.Helper()
	var err error
	testNS, err = netns.Get()
	if err != nil {
		t.Fatalf("get test netns: %v", err)
	}
	peerNS, err = netns.New()
	if err != nil {
		testNS.Close()
		t.Fatalf("create peer netns: %v", err)
	}
	t.Cleanup(func() {
		_ = netns.Set(testNS)
		_ = peerNS.Close()
		_ = testNS.Close()
	})
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("restore test netns: %v", err)
	}
	if lo, err := netlink.LinkByName("lo"); err == nil {
		_ = netlink.LinkSetUp(lo)
	}

	veth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: fwDev},
		PeerName:  peerDev,
	}
	if err := netlink.LinkAdd(veth); err != nil {
		t.Fatalf("add veth %s/%s: %v", fwDev, peerDev, err)
	}
	fwLink, err = netlink.LinkByName(fwDev)
	if err != nil {
		t.Fatalf("lookup %s: %v", fwDev, err)
	}
	peerLink, err := netlink.LinkByName(peerDev)
	if err != nil {
		t.Fatalf("lookup %s: %v", peerDev, err)
	}
	if err := netlink.LinkSetNsFd(peerLink, int(peerNS)); err != nil {
		t.Fatalf("move %s to peer netns: %v", peerDev, err)
	}
	if err := netlink.LinkSetUp(fwLink); err != nil {
		t.Fatalf("up %s: %v", fwDev, err)
	}
	mustAddrAdd10751(t, fwLink, fwIP+"/24")

	// Transit gate closed (ip_forward=0 first so inet_forward_change cannot
	// overwrite later writes), default redirect-accepting host posture
	// (accept_redirects=1, secure_redirects=0) with no `system no-redirects`.
	sysctls := []struct {
		path string
		val  string
	}{
		{"/proc/sys/net/ipv4/ip_forward", "0"},
		{"/proc/sys/net/ipv4/conf/all/accept_redirects", "1"},
		{"/proc/sys/net/ipv4/conf/default/accept_redirects", "1"},
		{"/proc/sys/net/ipv4/conf/" + fwDev + "/accept_redirects", "1"},
		{"/proc/sys/net/ipv4/conf/all/secure_redirects", "0"},
		{"/proc/sys/net/ipv4/conf/" + fwDev + "/secure_redirects", "0"},
	}
	for _, sc := range sysctls {
		if err := os.WriteFile(sc.path, []byte(sc.val+"\n"), 0o644); err != nil {
			t.Fatalf("write sysctl %s=%s: %v", sc.path, sc.val, err)
		}
	}

	if err := netlink.RouteAdd(&netlink.Route{
		LinkIndex: fwLink.Attrs().Index,
		Gw:        net.ParseIP(gwIP),
	}); err != nil {
		t.Fatalf("add default route via %s: %v", gwIP, err)
	}

	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("enter peer netns: %v", err)
	}
	peerLink, err = netlink.LinkByName(peerDev)
	if err != nil {
		t.Fatalf("lookup %s in peer netns: %v", peerDev, err)
	}
	if err := netlink.LinkSetUp(peerLink); err != nil {
		t.Fatalf("up %s in peer netns: %v", peerDev, err)
	}
	mustAddrAdd10751(t, peerLink, gwIP+"/24")
	peerMAC := peerLink.Attrs().HardwareAddr
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("return to test netns: %v", err)
	}
	fwMAC := fwLink.Attrs().HardwareAddr

	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex:    fwLink.Attrs().Index,
		State:        netlink.NUD_PERMANENT,
		IP:           net.ParseIP(gwIP),
		HardwareAddr: peerMAC,
	}); err != nil {
		t.Fatalf("add neigh %s in testNS: %v", gwIP, err)
	}
	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("enter peer netns for neigh: %v", err)
	}
	if err := netlink.NeighAdd(&netlink.Neigh{
		LinkIndex:    peerLink.Attrs().Index,
		State:        netlink.NUD_PERMANENT,
		IP:           net.ParseIP(fwIP),
		HardwareAddr: fwMAC,
	}); err != nil {
		t.Fatalf("add neigh %s in peerNS: %v", fwIP, err)
	}
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("return to test netns after neigh: %v", err)
	}
	return testNS, peerNS, fwLink
}

func sendRawICMPFromPeer19494(t *testing.T, testNS, peerNS netns.NsHandle, dstIP string, icmpPkt []byte) {
	t.Helper()
	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("enter peerNS to send icmp: %v", err)
	}
	rawFD, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err != nil {
		_ = netns.Set(testNS)
		t.Fatalf("open raw icmp socket in peerNS: %v", err)
	}
	var dstAddr [4]byte
	copy(dstAddr[:], net.ParseIP(dstIP).To4())
	sendErr := unix.Sendto(rawFD, icmpPkt, 0, &unix.SockaddrInet4{Addr: dstAddr})
	_ = unix.Close(rawFD)
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("return to testNS after icmp send: %v", err)
	}
	if sendErr != nil {
		t.Fatalf("sendto icmp: %v", sendErr)
	}
}

func sendRawUDPReplyFromPeer19494(t *testing.T, testNS, peerNS netns.NsHandle, srcIP, dstIP string, srcPort, dstPort uint16, payload []byte) {
	t.Helper()
	pkt := buildRawIPv4UDPPacket19494(net.ParseIP(srcIP).To4(), net.ParseIP(dstIP).To4(), srcPort, dstPort, payload)
	if err := netns.Set(peerNS); err != nil {
		t.Fatalf("enter peerNS to send udp reply: %v", err)
	}
	rawFD, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		_ = netns.Set(testNS)
		t.Fatalf("open raw ip socket in peerNS: %v", err)
	}
	var dstAddr [4]byte
	copy(dstAddr[:], net.ParseIP(dstIP).To4())
	sendErr := unix.Sendto(rawFD, pkt, 0, &unix.SockaddrInet4{Addr: dstAddr})
	_ = unix.Close(rawFD)
	if err := netns.Set(testNS); err != nil {
		t.Fatalf("return to testNS after udp reply send: %v", err)
	}
	if sendErr != nil {
		t.Fatalf("sendto raw udp reply: %v", sendErr)
	}
}

// TestHostInboundDropsICMPv4RedirectBeforeCT19494 proves #19494 against a REAL
// Linux kernel nf_conntrack + nf_tables stack in a private netns with
// ip_forward=0 and accept_redirects=1 (no `system no-redirects` posture):
//
//  1. Control (naive table with `ct state established,related ct direction
//     reply accept` and policy DROP, WITHOUT `icmp type redirect drop`):
//     a spoofed on-link ICMPv4 type-5 Redirect quoting a live firewall-
//     originated UDP 5-tuple is classified IP_CT_RELATED_REPLY, passes the CT
//     rule into icmp_rcv (InRedirects increments), and installs a kernel route
//     exception that steers a fresh unrelated UDP socket to the rogue gateway
//     (observed via neighbor resolution for rogueGW on fwDev).
//  2. Production tables (`InstallHostInbound` with and without junos-host
//     programs, `InstallColdBootFence`, `InstallLo0ColdBootFence`,
//     `InstallGapFence`, `InstallEarlyInputBarrier`, and
//     `InstallEarlyInputBarrierWithLifelineAdmit`):
//     - Negative: the exact same spoofed ICMPv4 type-5 Redirect is dropped
//     before CT / lifeline admission (InRedirects delta == 0,
//     redirectedToRogueGW == false).
//     - Positive controls: a legitimate non-redirect ICMPv4 error (type 11
//     Time Exceeded quoting the live flow) STILL reaches icmp_rcv
//     (InTimeExcds delta >= 1), and a legitimate established UDP reply STILL
//     arrives on udpConn.
func TestHostInboundDropsICMPv4RedirectBeforeCT19494(t *testing.T) {
	enterPrivateNetns(t)

	const (
		fwIP    = "192.0.2.2"
		gwIP    = "192.0.2.1"
		fwDev   = "fw19494"
		peerDev = "peer19494"
	)

	testNS, peerNS, fwLink := setupRedirectNetnsPair19494(t, fwDev, peerDev, fwIP, gwIP)

	// probeFlow creates a live firewall-originated connected UDP flow to
	// dstIP:5353, injects a spoofed ICMPv4 type-5 Redirect from gwIP pointing
	// dstIP at rogueGW, probes steering with a fresh unrelated UDP socket inside
	// the polling loop, and optionally verifies positive pass-through controls
	// (legitimate ICMPv4 Time Exceeded error + established UDP reply).
	probeFlow := func(t *testing.T, dstIP, rogueGW string, checkPositives bool) (int64, bool) {
		t.Helper()
		beforeRedir := readICMPCounter19494(t, "InRedirects")

		const dstPort uint16 = 5353
		udpConn, err := net.DialUDP("udp4",
			&net.UDPAddr{IP: net.ParseIP(fwIP), Port: 0},
			&net.UDPAddr{IP: net.ParseIP(dstIP), Port: int(dstPort)},
		)
		if err != nil {
			t.Fatalf("dial udp4: %v", err)
		}
		defer udpConn.Close()
		srcPort := uint16(udpConn.LocalAddr().(*net.UDPAddr).Port)

		if _, err := udpConn.Write([]byte("xpf-19494-probe")); err != nil {
			t.Fatalf("send firewall-originated UDP to %s: %v", dstIP, err)
		}

		// Craft ICMPv4 Redirect (type 5, code 1 = host redirect, gw = rogueGW)
		// quoting the exact firewall-originated IPv4+UDP 5-tuple.
		icmpPkt := buildICMPv4ErrorOrRedirectPacket19494(
			icmpv4TypeRedirect, 1, net.ParseIP(rogueGW).To4(),
			net.ParseIP(fwIP).To4(), net.ParseIP(dstIP).To4(),
			srcPort, dstPort,
		)
		sendRawICMPFromPeer19494(t, testNS, peerNS, fwIP, icmpPkt)

		freshSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(fwIP), Port: 0})
		if err != nil {
			t.Fatalf("listen fresh udp4: %v", err)
		}
		defer freshSock.Close()
		freshDst := &net.UDPAddr{IP: net.ParseIP(dstIP), Port: 9999}

		// Poll and re-send the fresh UDP probe inside the loop so the control
		// phase cannot miss redirect delivery under scheduler delay or -race.
		deadline := time.Now().Add(300 * time.Millisecond)
		var delta int64
		var redirected bool
		for {
			if _, err := freshSock.WriteToUDP([]byte("after-redirect"), freshDst); err != nil {
				t.Fatalf("send fresh UDP to %s: %v", dstIP, err)
			}
			delta = readICMPCounter19494(t, "InRedirects") - beforeRedir
			redirected = hasNeighIP19494(t, fwLink.Attrs().Index, rogueGW)
			if delta > 0 && redirected {
				break
			}
			if time.Now().After(deadline) {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}

		if checkPositives {
			// Positive control (a): legitimate non-redirect ICMPv4 error
			// (type 11 Time Exceeded quoting the live flow) must pass.
			beforeTE := readICMPCounter19494(t, "InTimeExcds")
			tePkt := buildICMPv4ErrorOrRedirectPacket19494(
				11, 0, []byte{0, 0, 0, 0},
				net.ParseIP(fwIP).To4(), net.ParseIP(dstIP).To4(),
				srcPort, dstPort,
			)
			sendRawICMPFromPeer19494(t, testNS, peerNS, fwIP, tePkt)
			teDeadline := time.Now().Add(300 * time.Millisecond)
			var teDelta int64
			for {
				teDelta = readICMPCounter19494(t, "InTimeExcds") - beforeTE
				if teDelta >= 1 || time.Now().After(teDeadline) {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if teDelta < 1 {
				t.Errorf("positive control failed for %s: legitimate ICMPv4 Time Exceeded (type 11) did not reach icmp_rcv (InTimeExcds delta=%d, want >=1)",
					dstIP, teDelta)
			}

			// Positive control (b): legitimate established UDP reply must arrive
			// on udpConn through `ct state established,related`.
			wantReply := []byte("xpf-19494-reply")
			sendRawUDPReplyFromPeer19494(t, testNS, peerNS, dstIP, fwIP, dstPort, srcPort, wantReply)
			if err := udpConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
				t.Fatalf("set udp read deadline: %v", err)
			}
			buf := make([]byte, 64)
			n, err := udpConn.Read(buf)
			if err != nil || !bytes.Equal(buf[:n], wantReply) {
				t.Errorf("positive control failed for %s: established UDP reply read = %q, err=%v; want %q",
					dstIP, string(buf[:n]), err, string(wantReply))
			}
		}

		return delta, redirected
	}

	// Phase 1 (Control): naive table with ONLY `ct state established,related ct
	// direction reply accept` and policy DROP (no `icmp type redirect drop`).
	// Proves that Linux nf_conntrack_icmpv4_error classifies type 5 as
	// IP_CT_RELATED_REPLY and installs a route exception when unguarded.
	// Note: stay on the enterPrivateNetns locked OS thread (no t.Run) so every
	// netlink, socket, and procfs operation runs inside testNS.
	{
		c, err := gnft.New()
		if err != nil {
			t.Fatalf("nft conn: %v", err)
		}
		tbl := c.AddTable(&gnft.Table{Family: gnft.TableFamilyINet, Name: "xpf_19494_ctrl"})
		prio := gnft.ChainPriority(hostInboundPriority)
		pol := gnft.ChainPolicyDrop
		chain := c.AddChain(&gnft.Chain{
			Name:     "input",
			Table:    tbl,
			Type:     gnft.ChainTypeFilter,
			Hooknum:  gnft.ChainHookInput,
			Priority: &prio,
			Policy:   &pol,
		})
		p := &nlPlan{c: c, table: tbl, chain: chain}
		p.rule().ctEstablishedRelated().ctDirectionReply().emit(verdictAccept()...)
		if err := c.Flush(); err != nil {
			t.Fatalf("flush control table: %v", err)
		}

		delta, redirected := probeFlow(t, "198.51.100.10", "192.0.2.90", false)
		c2, err := gnft.New()
		if err == nil {
			c2.DelTable(&gnft.Table{Family: gnft.TableFamilyINet, Name: "xpf_19494_ctrl"})
			_ = c2.Flush()
		}
		if delta < 1 || !redirected {
			t.Fatalf("control failed to reproduce #19494: InRedirects delta=%d (want >=1), redirectedToRogueGW=%v (want true)",
				delta, redirected)
		}
		t.Logf("control (no icmp type redirect drop): InRedirects delta=%d, redirectedToRogueGW=%v (reproduced)", delta, redirected)
	}

	// Phase 2 (Production fix): every production table must drop the spoofed
	// ICMPv4 type-5 Redirect ahead of `ct state established,related` (and ahead
	// of bootstrap lifeline accepts), keeping InRedirects delta == 0 and
	// installing zero route exception while preserving legitimate ICMPv4 errors
	// and established UDP replies.
	in := NewNetlinkInstaller()
	view := HostInboundZoneView{
		Zone:           "untrust",
		SystemServices: []string{"ssh"},
		V4Addrs:        []string{fwIP},
		IngressNetdevs: []string{fwDev},
	}

	cases := []struct {
		name    string
		dstIP   string
		rogueGW string
		install func() error
		cleanup func()
	}{
		{
			name:    "host_inbound_no_programs",
			dstIP:   "198.51.100.11",
			rogueGW: "192.0.2.91",
			install: func() error {
				return in.InstallHostInbound(HostInboundSpec{Views: []HostInboundZoneView{view}})
			},
			cleanup: func() { _ = in.DeleteTable(HostInboundTableName) },
		},
		{
			name:    "host_inbound_with_junos_host_program",
			dstIP:   "198.51.100.12",
			rogueGW: "192.0.2.92",
			install: func() error {
				return in.InstallHostInbound(HostInboundSpec{
					Views: []HostInboundZoneView{view},
					Programs: []JunosHostProgram{{
						Zone:           "untrust",
						IngressIfnames: []string{fwDev},
						RulesV4: []JunosHostDenyRule{{
							Family:  "ip",
							SrcAny:  true,
							DstAny:  true,
							Verdict: config.JunosHostDrop,
						}},
					}},
				})
			},
			cleanup: func() { _ = in.DeleteTable(HostInboundTableName) },
		},
		{
			name:    "cold_boot_hostinbound_fence",
			dstIP:   "198.51.100.13",
			rogueGW: "192.0.2.93",
			install: func() error {
				return in.InstallColdBootFence(FenceSpec{Views: []HostInboundZoneView{view}})
			},
			cleanup: func() { _ = in.DeleteTable(HostInboundTableName) },
		},
		{
			name:    "cold_boot_lo0_fence",
			dstIP:   "198.51.100.14",
			rogueGW: "192.0.2.94",
			install: func() error {
				return in.InstallLo0ColdBootFence(FenceSpec{Views: []HostInboundZoneView{view}})
			},
			cleanup: func() { _ = in.DeleteTable(Lo0TableName) },
		},
		{
			name:    "gap_fence",
			dstIP:   "198.51.100.15",
			rogueGW: "192.0.2.95",
			install: func() error {
				return in.InstallGapFence(GapFenceSpec{
					Views:       []HostInboundZoneView{view},
					UncoveredV4: []string{fwIP},
				})
			},
			cleanup: func() { _ = in.DeleteTable(HostInboundGapTableName) },
		},
		{
			name:    "early_input_barrier",
			dstIP:   "198.51.100.16",
			rogueGW: "192.0.2.96",
			install: func() error {
				return in.InstallEarlyInputBarrier()
			},
			cleanup: func() { _ = in.RemoveEarlyInputBarrier() },
		},
		{
			name:    "early_input_barrier_lifeline",
			dstIP:   "198.51.100.17",
			rogueGW: "192.0.2.97",
			install: func() error {
				return in.InstallEarlyInputBarrierWithLifelineAdmit([]string{fwDev})
			},
			cleanup: func() { _ = in.RemoveEarlyInputBarrier() },
		},
	}

	for _, tc := range cases {
		if err := tc.install(); err != nil {
			t.Fatalf("install %s: %v", tc.name, err)
		}
		delta, redirected := probeFlow(t, tc.dstIP, tc.rogueGW, true)
		tc.cleanup()
		if delta != 0 || redirected {
			t.Fatalf("%s admitted spoofed ICMPv4 Redirect: InRedirects delta=%d (want 0), redirectedToRogueGW=%v (want false)",
				tc.name, delta, redirected)
		}
		t.Logf("%s: InRedirects delta=%d, redirectedToRogueGW=%v (blocked; ICMPv4 Time Exceeded + UDP reply passed)", tc.name, delta, redirected)
	}
}

// TestHostReplyGuardDropsICMPv4RedirectBeforeLo019494 proves live in a private
// kernel netns that `chain host_reply_guard` (priority -5, strictly before
// `xpf_lo0` at priority 0 and `xpf_hostinbound` `chain input` at priority 10)
// drops spoofed ICMPv4 type-5 Redirects arriving on `HostInboundReplyIfname`
// (`xpf-usp2`) BEFORE `xpf_lo0` sees them, while still passing genuine
// established UDP replies arriving on `xpf-usp2` into `xpf_lo0` and the host
// socket.
func TestHostReplyGuardDropsICMPv4RedirectBeforeLo019494(t *testing.T) {
	enterPrivateNetns(t)

	const (
		fwIP    = "192.0.2.2"
		gwIP    = "192.0.2.1"
		dstIP   = "198.51.100.20"
		rogueGW = "192.0.2.98"
		peerDev = "peer19494r"
	)

	testNS, peerNS, fwLink := setupRedirectNetnsPair19494(t, HostInboundReplyIfname, peerDev, fwIP, gwIP)

	in := NewNetlinkInstaller()
	if err := in.InstallHostInbound(HostInboundSpec{
		Views: []HostInboundZoneView{{
			Zone:           "untrust",
			SystemServices: []string{"ssh"},
			V4Addrs:        []string{fwIP},
			IngressNetdevs: []string{"ge-0-0-0"},
		}},
	}); err != nil {
		t.Fatalf("install host-inbound: %v", err)
	}
	defer func() { _ = in.DeleteTable(HostInboundTableName) }()

	// Install a probe `inet xpf_lo0` table at priority 0 (strictly after
	// host_reply_guard at priority -5 and strictly before chain input at 10)
	// with named counters recording whether ICMPv4 Redirect or UDP reply
	// packets ever reach xpf_lo0.
	c, err := gnft.New()
	if err != nil {
		t.Fatalf("nft conn: %v", err)
	}
	lo0Tbl := c.AddTable(&gnft.Table{Family: gnft.TableFamilyINet, Name: Lo0TableName})
	lo0Prio := gnft.ChainPriority(lo0FilterPriority)
	lo0Pol := gnft.ChainPolicyAccept
	lo0Chain := c.AddChain(&gnft.Chain{
		Name:     "input",
		Table:    lo0Tbl,
		Type:     gnft.ChainTypeFilter,
		Hooknum:  gnft.ChainHookInput,
		Priority: &lo0Prio,
		Policy:   &lo0Pol,
	})
	p := &nlPlan{c: c, table: lo0Tbl, chain: lo0Chain}
	p.counterObj("lo0_seen_redirect")
	p.counterObj("lo0_seen_udp_reply")
	p.rule().icmpType(famV4, []uint8{icmpv4TypeRedirect}).counterRef("lo0_seen_redirect").emit(verdictAccept()...)
	udpRule := p.rule().daddr(famV4, []string{fwIP}, false)
	udpRule.needL4proto(protoUDP)
	udpRule.counterRef("lo0_seen_udp_reply").emit(verdictAccept()...)
	if err := c.Flush(); err != nil {
		t.Fatalf("install lo0 probe table: %v", err)
	}
	defer func() { _ = in.DeleteTable(Lo0TableName) }()

	const dstPort uint16 = 5353
	udpConn, err := net.DialUDP("udp4",
		&net.UDPAddr{IP: net.ParseIP(fwIP), Port: 0},
		&net.UDPAddr{IP: net.ParseIP(dstIP), Port: int(dstPort)},
	)
	if err != nil {
		t.Fatalf("dial udp4: %v", err)
	}
	defer udpConn.Close()
	srcPort := uint16(udpConn.LocalAddr().(*net.UDPAddr).Port)
	if _, err := udpConn.Write([]byte("xpf-19494-usp2")); err != nil {
		t.Fatalf("send firewall-originated UDP: %v", err)
	}

	// Negative: spoofed ICMPv4 Redirect arriving on xpf-usp2 must be dropped by
	// host_reply_guard at priority -5 before reaching xpf_lo0 (priority 0) or
	// icmp_rcv.
	beforeRedir := readICMPCounter19494(t, "InRedirects")
	icmpPkt := buildICMPv4ErrorOrRedirectPacket19494(
		icmpv4TypeRedirect, 1, net.ParseIP(rogueGW).To4(),
		net.ParseIP(fwIP).To4(), net.ParseIP(dstIP).To4(),
		srcPort, dstPort,
	)
	sendRawICMPFromPeer19494(t, testNS, peerNS, fwIP, icmpPkt)

	freshSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(fwIP), Port: 0})
	if err != nil {
		t.Fatalf("listen fresh udp4: %v", err)
	}
	defer freshSock.Close()
	freshDst := &net.UDPAddr{IP: net.ParseIP(dstIP), Port: 9999}
	deadline := time.Now().Add(250 * time.Millisecond)
	for {
		if _, err := freshSock.WriteToUDP([]byte("after-usp2-redirect"), freshDst); err != nil {
			t.Fatalf("send fresh UDP: %v", err)
		}
		if readICMPCounter19494(t, "InRedirects") > beforeRedir || hasNeighIP19494(t, fwLink.Attrs().Index, rogueGW) {
			break
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if delta := readICMPCounter19494(t, "InRedirects") - beforeRedir; delta != 0 {
		t.Fatalf("host_reply_guard admitted ICMPv4 Redirect on %s: InRedirects delta=%d (want 0)", HostInboundReplyIfname, delta)
	}
	if hasNeighIP19494(t, fwLink.Attrs().Index, rogueGW) {
		t.Fatalf("host_reply_guard allowed route-exception install for %s on %s", rogueGW, HostInboundReplyIfname)
	}
	if got := readNamedCounterPackets19494(t, Lo0TableName, "lo0_seen_redirect"); got != 0 {
		t.Fatalf("ICMPv4 Redirect on %s reached xpf_lo0 (priority 0) instead of dropping in host_reply_guard (priority -5): lo0_seen_redirect=%d",
			HostInboundReplyIfname, got)
	}

	// Positive: genuine established UDP reply arriving on xpf-usp2 must pass
	// host_reply_guard, increment lo0_seen_udp_reply, and reach udpConn.
	wantReply := []byte("usp2-reply-ok")
	sendRawUDPReplyFromPeer19494(t, testNS, peerNS, dstIP, fwIP, dstPort, srcPort, wantReply)
	if err := udpConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond)); err != nil {
		t.Fatalf("set udp read deadline: %v", err)
	}
	buf := make([]byte, 64)
	n, err := udpConn.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], wantReply) {
		t.Fatalf("genuine UDP reply on %s did not arrive: got %q, err=%v; want %q",
			HostInboundReplyIfname, string(buf[:n]), err, string(wantReply))
	}
	if got := readNamedCounterPackets19494(t, Lo0TableName, "lo0_seen_udp_reply"); got < 1 {
		t.Fatalf("genuine UDP reply on %s was not observed in xpf_lo0: lo0_seen_udp_reply=%d, want >=1",
			HostInboundReplyIfname, got)
	}
	t.Logf("host_reply_guard(%s): Redirect dropped pre-lo0 (lo0_seen_redirect=0, InRedirects delta=0); genuine UDP reply passed (lo0_seen_udp_reply=%d)",
		HostInboundReplyIfname, readNamedCounterPackets19494(t, Lo0TableName, "lo0_seen_udp_reply"))
}

func readNamedCounterPackets19494(t *testing.T, tableName, counterName string) uint64 {
	t.Helper()
	c, err := gnft.New()
	if err != nil {
		t.Fatalf("nft conn: %v", err)
	}
	objs, err := c.GetObjects(&gnft.Table{Family: gnft.TableFamilyINet, Name: tableName})
	if err != nil {
		t.Fatalf("GetObjects(%s): %v", tableName, err)
	}
	for _, obj := range objs {
		if co, ok := obj.(*gnft.CounterObj); ok && co.Name == counterName {
			return co.Packets
		}
	}
	t.Fatalf("counter %q not found in table %s", counterName, tableName)
	return 0
}

func buildICMPv4ErrorOrRedirectPacket19494(icmpType, icmpCode uint8, rest4, origSrc, origDst []byte, origSport, origDport uint16) []byte {
	// 8-byte ICMP header + 20-byte quoted IPv4 header + 8-byte quoted UDP header.
	pkt := make([]byte, 8+20+8)
	pkt[0] = icmpType
	pkt[1] = icmpCode
	copy(pkt[4:8], rest4)

	// Quoted original IPv4 header (firewall-originated UDP packet).
	ip := pkt[8:28]
	ip[0] = 0x45 // version=4, ihl=5
	binary.BigEndian.PutUint16(ip[2:4], 28+15)
	binary.BigEndian.PutUint16(ip[4:6], 0x1234)
	ip[8] = 64 // TTL
	ip[9] = unix.IPPROTO_UDP
	copy(ip[12:16], origSrc)
	copy(ip[16:20], origDst)
	binary.BigEndian.PutUint16(ip[10:12], inetChecksum19494(ip))

	// Quoted original UDP header (first 8 bytes of transport payload).
	udp := pkt[28:36]
	binary.BigEndian.PutUint16(udp[0:2], origSport)
	binary.BigEndian.PutUint16(udp[2:4], origDport)
	binary.BigEndian.PutUint16(udp[4:6], 8+15)

	// ICMP checksum over the entire ICMP message.
	binary.BigEndian.PutUint16(pkt[2:4], inetChecksum19494(pkt))
	return pkt
}

func buildRawIPv4UDPPacket19494(srcIP, dstIP []byte, srcPort, dstPort uint16, payload []byte) []byte {
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45 // version=4, ihl=5
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0x4321)
	pkt[8] = 64
	pkt[9] = unix.IPPROTO_UDP
	copy(pkt[12:16], srcIP)
	copy(pkt[16:20], dstIP)
	binary.BigEndian.PutUint16(pkt[10:12], inetChecksum19494(pkt[:20]))

	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[8:], payload)
	// UDP checksum 0 is valid for IPv4 (RFC 768).
	return pkt
}

func inetChecksum19494(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func hasNeighIP19494(t *testing.T, linkIndex int, wantIP string) bool {
	t.Helper()
	neighs, err := netlink.NeighList(linkIndex, unix.AF_INET)
	if err != nil {
		t.Fatalf("NeighList(%d): %v", linkIndex, err)
	}
	for _, n := range neighs {
		if n.IP != nil && n.IP.String() == wantIP {
			return true
		}
	}
	return false
}

func readICMPCounter19494(t *testing.T, colName string) int64 {
	t.Helper()
	// /proc/net/snmp resolves through /proc/self (TGID), which reads the main
	// thread's netns rather than the enterPrivateNetns-locked OS thread's netns.
	raw, err := os.ReadFile("/proc/thread-self/net/snmp")
	if err != nil {
		t.Fatalf("read /proc/thread-self/net/snmp: %v", err)
	}
	lines := strings.Split(string(raw), "\n")
	for i := 0; i+1 < len(lines); i++ {
		if !strings.HasPrefix(lines[i], "Icmp:") || !strings.HasPrefix(lines[i+1], "Icmp:") {
			continue
		}
		hdr := strings.Fields(lines[i])
		vals := strings.Fields(lines[i+1])
		for j, col := range hdr {
			if col == colName && j < len(vals) {
				n, err := strconv.ParseInt(vals[j], 10, 64)
				if err != nil {
					t.Fatalf("parse Icmp %s %q: %v", colName, vals[j], err)
				}
				return n
			}
		}
	}
	t.Fatalf("%s column not found in /proc/thread-self/net/snmp:\n%s", colName, string(raw))
	return 0
}
