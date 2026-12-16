package daemon

import (
	"testing"

	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// TestHostInboundPCPCustomListenPortNft_20011 asserts that the nftables rule
// renderer honors ZoneHostInboundView.PCPListenPort when `system-services pcp`
// is configured, while `system-services all` does not open UDP/5351 or the
// custom port (#20011).
func TestHostInboundPCPCustomListenPortNft_20011(t *testing.T) {
	hasMatch := func(rules []hostInboundRule, want string) bool {
		for _, r := range rules {
			if r.match == want && r.action == hostInboundAccept {
				return true
			}
		}
		return false
	}

	// Default port (PCPListenPort == 0 -> UDP/5351).
	vDefault := dpuserspace.ZoneHostInboundView{
		Zone:           "trust",
		SystemServices: []string{"pcp"},
	}
	for _, fam := range []string{"ip", "ip6"} {
		rules := hostInboundMatchSet(vDefault, fam)
		if !hasMatch(rules, "udp dport 5351") {
			t.Fatalf("(%s) default pcp missing `udp dport 5351`: %+v", fam, rules)
		}
		if hasMatch(rules, "udp dport 5352") {
			t.Fatalf("(%s) default pcp unexpectedly opened adjacent port 5352: %+v", fam, rules)
		}
	}

	// Custom configured listen-port (UDP/5555).
	vCustom := dpuserspace.ZoneHostInboundView{
		Zone:           "trust",
		SystemServices: []string{"pcp"},
		PCPListenPort:  5555,
	}
	for _, fam := range []string{"ip", "ip6"} {
		rules := hostInboundMatchSet(vCustom, fam)
		if !hasMatch(rules, "udp dport 5555") {
			t.Fatalf("(%s) custom pcp missing `udp dport 5555`: %+v", fam, rules)
		}
		if hasMatch(rules, "udp dport 5351") {
			t.Fatalf("(%s) custom pcp must not open default 5351 when listen-port=5555: %+v", fam, rules)
		}
	}

	// `system-services all` must open neither 5351 nor 5555.
	vAll := dpuserspace.ZoneHostInboundView{
		Zone:           "trust",
		SystemServices: []string{"all"},
		PCPListenPort:  5555,
	}
	for _, fam := range []string{"ip", "ip6"} {
		rules := hostInboundMatchSet(vAll, fam)
		if hasMatch(rules, "udp dport 5351") || hasMatch(rules, "udp dport 5555") {
			t.Fatalf("(%s) system-services all must not admit PCP ports: %+v", fam, rules)
		}
	}
}
