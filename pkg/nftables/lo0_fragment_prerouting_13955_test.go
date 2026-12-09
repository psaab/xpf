package nftables

import (
	"strings"
	"testing"
)

// #13955 / #19334: neither IPv4 nor IPv6 lo0 `is-fragment` can be enforced at
// input: kernel IPv4 defragmentation and nf_defrag_ipv6 (enabled by xpf's
// inet-table `ct state` rules) both run at NF_INET_PRE_ROUTING priority -400,
// before any input-hook chain, and IPv6 presence-only `exthdr frag exists`
// would also violate #14631 trailing-only semantics on atomic/first fragments.
// Until a semantics-preserving pre-defrag renderer exists, the kernel mirror
// must refuse both families rather than install an ineffective or broken rule.
func TestLo0V4FragmentFailsClosedBeforeDefrag13955(t *testing.T) {
	p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{NoIPv6RejectZeroHopLimit: true, V4Terms: []Lo0FilterTerm{
		{Name: "drop-frags", IsFragment: true, Action: "discard"},
	}})
	if p.err == nil || !strings.Contains(p.err.Error(), "IPv4 is-fragment") {
		t.Fatalf("IPv4 lo0 fragment filter must fail closed before installation, got err=%v rules:\n%s", p.err, canonRules(p))
	}
	if len(p.rules) != 0 {
		t.Fatalf("refused fragment filter emitted partial rules:\n%s", canonRules(p))
	}
}

// #19334 (IPv6 twin of #13955): xpf's inet-table conntrack rules enable
// nf_defrag_ipv6 at PREROUTING -400 before xpf_lo0 input priority 0, and
// presence-only `exthdr frag exists` violates #14631 trailing-only semantics,
// so IPv6 lo0 `is-fragment` must also fail closed before installation.
func TestLo0V6FragmentStaysOnInput13955(t *testing.T) {
	p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{NoIPv6RejectZeroHopLimit: true, V6Terms: []Lo0FilterTerm{
		{Name: "drop-frags6", IsFragment: true, Action: "discard"},
	}})
	if p.err == nil || !strings.Contains(p.err.Error(), "IPv6 is-fragment") || !strings.Contains(p.err.Error(), "#19334") {
		t.Fatalf("IPv6 lo0 fragment filter must fail closed before installation (#19334), got err=%v rules:\n%s", p.err, canonRules(p))
	}
	if len(p.rules) != 0 {
		t.Fatalf("refused IPv6 fragment filter emitted partial rules:\n%s", canonRules(p))
	}
}

func TestLo0NoFragmentRemainsUnchanged13955(t *testing.T) {
	p := newBuildPlan(t, "xpf_lo0", lo0FilterPriority)
	buildLo0FilterNetlink(p, Lo0FilterSpec{NoIPv6RejectZeroHopLimit: true, V4Terms: []Lo0FilterTerm{
		{Name: "ssh", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: "accept"},
	}})
	if p.err != nil {
		t.Fatalf("ordinary lo0 filter: %v", p.err)
	}
	if len(p.rules) != 1 {
		t.Fatalf("ordinary term emitted %d rules, want the existing single rule: %s", len(p.rules), canonRules(p))
	}
	if len(p.ruleChains) != len(p.rules) {
		t.Fatalf("rule-chain mapping mismatch: rules=%d chains=%d", len(p.rules), len(p.ruleChains))
	}
	for i, chain := range p.ruleChains {
		if chain != "input" {
			t.Errorf("ordinary rule %d on %q, want input", i, chain)
		}
	}
}
