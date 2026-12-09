package nftables

import (
	"testing"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

// #18747: family inet and family inet6 lo0 filters share one `inet xpf_lo0`
// input chain. Every authored rule built by buildLo0FilterNetlink must carry
// exactly one `meta nfproto` guard matching its family (NFPROTO_IPV4 for
// V4Terms, NFPROTO_IPV6 for V6Terms) — including terms with no L3 predicate
// such as bare discard, protocol+port accept, reject, fail-closed tcp-flags,
// and raw flex-match — and must never emit duplicate nfproto guards when an
// L3/ICMP/DSCP/frag predicate is also present.

func nfprotoCompares18747(rule []expr.Any) []byte {
	var out []byte
	for i, e := range rule {
		m, ok := e.(*expr.Meta)
		if !ok || m.Key != expr.MetaKeyNFPROTO || i+1 >= len(rule) {
			continue
		}
		if c, ok := rule[i+1].(*expr.Cmp); ok && c.Op == expr.CmpOpEq && len(c.Data) == 1 {
			out = append(out, c.Data[0])
		}
	}
	return out
}

func TestLo0NetlinkAuthoredRulesCarryExactFamilyNfproto18747(t *testing.T) {
	v4Terms := []Lo0FilterTerm{
		{Name: "bare-discard", Action: "discard"},
		{Name: "tcp-ssh-accept", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: "accept"},
		{Name: "saddr-daddr", SrcAddrs: []string{"10.0.0.0/8"}, SrcConstrained: true, DstAddrs: []string{"192.0.2.1/32"}, DstConstrained: true, Action: "accept"},
		{Name: "dscp", Protocols: []string{"tcp"}, DSCPs: []string{"ef"}, Action: "accept"},
		{Name: "icmp", ICMPTypes: []int{8}, ICMPCodes: []int{0}, Action: "accept"},
		{Name: "reject-all", Action: "reject"},
		{Name: "bad-tcp-flags", Protocols: []string{"tcp"}, TCPFlags: []string{"syn", "|", "ack"}, Action: "accept"},
		{Name: "next-term-count", Protocols: []string{"tcp"}, Count: "c4", NextTerm: true},
		{Name: "flex", Protocols: []string{"tcp"}, FlexMatch: &Lo0FlexMatch{MatchStart: "layer-3", ByteOffset: 9, BitLength: 8, Value: 6, Mask: 0xff}, Action: "accept"},
	}
	v6Terms := []Lo0FilterTerm{
		{Name: "bare-discard6", Action: "discard"},
		{Name: "tcp-ssh-accept6", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: "accept"},
		{Name: "saddr-daddr6", SrcAddrs: []string{"2001:db8::/32"}, SrcConstrained: true, DstAddrs: []string{"2001:db8::1/128"}, DstConstrained: true, Action: "accept"},
		{Name: "dscp6", Protocols: []string{"tcp"}, DSCPs: []string{"ef"}, Action: "accept"},
		{Name: "icmp6", ICMPTypes: []int{135}, ICMPCodes: []int{0}, Action: "accept"},
		// IPv6 lo0 is-fragment is refused atomically like IPv4 (#13955/#19334).
		{Name: "reject-all6", Action: "reject"},
		{Name: "next-term-count6", Protocols: []string{"tcp"}, Count: "c6", NextTerm: true},
		{Name: "flex6", Protocols: []string{"tcp"}, FlexMatch: &Lo0FlexMatch{MatchStart: "layer-3", ByteOffset: 6, BitLength: 8, Value: 6, Mask: 0xff}, Action: "accept"},
	}

	checkFamily := func(name string, spec Lo0FilterSpec, wantProto byte, wantMinRules int) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
			buildLo0FilterNetlink(p, spec)
			if p.err != nil {
				t.Fatalf("buildLo0FilterNetlink: %v", p.err)
			}
			if len(p.rules) < wantMinRules {
				t.Fatalf("got %d rules, want >= %d", len(p.rules), wantMinRules)
			}
			for i, r := range p.rules {
				protos := nfprotoCompares18747(r)
				if len(protos) != 1 || protos[0] != wantProto {
					t.Errorf("rule[%d] nfproto guards = %v, want exactly [%d] (no missing or duplicate nfproto):\n  %s",
						i, protos, wantProto, canonRule(p, r))
				}
			}
		})
	}

	checkFamily("inet-only", Lo0FilterSpec{NoIPv6RejectZeroHopLimit: true, V4Terms: v4Terms}, unix.NFPROTO_IPV4, len(v4Terms)+1)
	checkFamily("inet6-only", Lo0FilterSpec{NoIPv6RejectZeroHopLimit: true, V6Terms: v6Terms}, unix.NFPROTO_IPV6, len(v6Terms)+1)
}
