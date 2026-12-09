package nftables

import (
	"strings"
	"testing"
)

// TestLo0V6FragmentFailsClosedBeforeDefrag19334 proves #19334: IPv6 lo0
// `from is-fragment` cannot be enforced on `inet xpf_lo0` hook input priority 0
// because xpf's inet-table `ct state` rules unconditionally enable
// nf_defrag_ipv6 at NF_INET_PRE_ROUTING priority -400 (stripping extension
// header 44 from multi-fragment datagrams before LOCAL_IN), and presence-only
// `exthdr frag exists` would spuriously match offset-0 first/atomic fragments
// in violation of the #14631 trailing-only contract.
//
// FAIL-ON-REVERT: remove the spec.V6Terms IsFragment refusal in
// buildLo0FilterNetlink and both subtests emit `exthdr(type=44)` with p.err == nil.
func TestLo0V6FragmentFailsClosedBeforeDefrag19334(t *testing.T) {
	t.Run("v6-only-is-fragment-refused-atomically", func(t *testing.T) {
		p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
		buildLo0FilterNetlink(p, Lo0FilterSpec{
			NoIPv6RejectZeroHopLimit: true,
			V6Terms: []Lo0FilterTerm{
				{Name: "drop-frags6", IsFragment: true, Count: "v6_frags", Action: "discard"},
			},
		})
		if p.err == nil || !strings.Contains(p.err.Error(), "IPv6 is-fragment") || !strings.Contains(p.err.Error(), "#19334") {
			t.Fatalf("IPv6 lo0 fragment filter must fail closed with #19334 before installation, got err=%v rules:\n%s",
				p.err, canonRules(p))
		}
		if len(p.rules) != 0 {
			t.Fatalf("refused IPv6 fragment filter emitted %d partial rules:\n%s", len(p.rules), canonRules(p))
		}
	})

	t.Run("mixed-valid-v4-and-v6-is-fragment-refused-atomically", func(t *testing.T) {
		p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
		buildLo0FilterNetlink(p, Lo0FilterSpec{
			NoIPv6RejectZeroHopLimit: true,
			V4Terms: []Lo0FilterTerm{
				{Name: "allow-ssh", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: "accept"},
			},
			V6Terms: []Lo0FilterTerm{
				{Name: "allow-ssh6", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: "accept"},
				{Name: "drop-frags6", IsFragment: true, Action: "discard"},
			},
		})
		if p.err == nil || !strings.Contains(p.err.Error(), "IPv6 is-fragment") || !strings.Contains(p.err.Error(), "#19334") {
			t.Fatalf("mixed v4+v6 lo0 filter with IPv6 is-fragment must fail closed with #19334, got err=%v rules:\n%s",
				p.err, canonRules(p))
		}
		if len(p.rules) != 0 {
			t.Fatalf("refused mixed lo0 filter emitted %d partial rules:\n%s", len(p.rules), canonRules(p))
		}
	})

	t.Run("ordinary-v6-lo0-without-is-fragment-unchanged", func(t *testing.T) {
		p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
		buildLo0FilterNetlink(p, Lo0FilterSpec{
			NoIPv6RejectZeroHopLimit: true,
			V6Terms: []Lo0FilterTerm{
				{Name: "ssh6", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: "accept"},
			},
		})
		if p.err != nil {
			t.Fatalf("ordinary IPv6 lo0 filter unexpectedly failed: %v", p.err)
		}
		if len(p.rules) != 1 {
			t.Fatalf("ordinary IPv6 term emitted %d rules, want 1:\n%s", len(p.rules), canonRules(p))
		}
	})
}
