package daemon

import (
	"fmt"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// #19214: pin the dedicated reply-only TUN (`xpf-usp2`) guard chain inside
// `inet xpf_hostinbound` (`chain host_reply_guard` at `hook input priority -5`).
// Priority -5 runs strictly after Linux conntrack (-200) and strictly before
// BOTH `xpf_lo0` (priority 0) and `xpf_hostinbound` `chain input` (priority 10):
//   - non-`xpf-usp2` frames exit on rule 0 (`iifname != "xpf-usp2" accept`);
//   - genuine replies on `xpf-usp2` (`ct state established,related ct direction
//     reply accept`) continue into `xpf_lo0` (evaluated once) and `chain input`;
//   - every other `xpf-usp2` packet drops unconditionally before `xpf_lo0`
//     (preventing #3485 reject/log/counter/policer reflection) and before
//     `chain input` (preventing bypass of `junos-host`, cross-zone isolation,
//     lifeline-shared IPs, duplicate IPs, or DHCP backstops).
func TestHostInboundReplyTunGuardChain19214(t *testing.T) {
	cfg := hostInboundTestConfig()
	views := buildAndCheckViews(t, cfg)
	programs := []dpuserspace.JunosHostProgram{
		{
			Zone:           "untrust",
			IngressIfnames: []string{"ge-0-0-0"},
			RulesV4: []config.JunosHostDenyRule{
				{
					Family:  "ip",
					SrcAny:  true,
					DstAny:  true,
					Verdict: config.JunosHostDrop,
				},
			},
		},
	}

	wantGuard := strings.Join([]string{
		"  chain host_reply_guard {",
		fmt.Sprintf("    type filter hook input priority %d; policy accept;", nftHostReplyGuardPriority),
		"    iifname != \"" + xnft.HostInboundReplyIfname + "\" accept",
		"    icmp type redirect drop",
		"    ct state established,related ct direction reply accept",
		"    drop",
		"  }",
	}, "\n")

	for _, tc := range []struct {
		name     string
		programs []dpuserspace.JunosHostProgram
		fresh    bool
	}{
		{name: "no-programs-fresh", programs: nil, fresh: true},
		{name: "no-programs-stale", programs: nil, fresh: false},
		{name: "with-programs-fresh", programs: programs, fresh: true},
		{name: "with-programs-stale", programs: programs, fresh: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload := buildHostInboundFilterPayload(views, nil, nil, tc.programs, nil, tc.fresh)
			if !strings.Contains(payload, wantGuard) {
				t.Fatalf("%s: missing exact host_reply_guard chain:\nwant:\n%s\ngot:\n%s", tc.name, wantGuard, payload)
			}
			// chain input must stay clean of xpf-usp2 (no iifname rule leaked into chain input).
			inputStart := strings.Index(payload, "  chain input {")
			inputEnd := strings.Index(payload[inputStart:], "\n  }\n")
			if inputStart < 0 || inputEnd < 0 {
				t.Fatalf("%s: could not locate chain input block:\n%s", tc.name, payload)
			}
			inputBody := payload[inputStart : inputStart+inputEnd]
			if strings.Contains(inputBody, `"`+xnft.HostInboundReplyIfname+`"`) {
				t.Fatalf("%s: xpf-usp2 must be gated by host_reply_guard (priority %d), not chain input:\n%s",
					tc.name, nftHostReplyGuardPriority, inputBody)
			}
		})
	}

	t.Run("cold-boot-fence", func(t *testing.T) {
		fence := buildHostInboundFencePayload(views, nil, nil, nil, nil, nil, nil, dhcpBackstopLists{})
		if !strings.Contains(fence, wantGuard) {
			t.Fatalf("cold-boot fence missing exact host_reply_guard chain:\nwant:\n%s\ngot:\n%s", wantGuard, fence)
		}
	})

	t.Run("lo0-untouched", func(t *testing.T) {
		lo0Cfg := &config.Config{
			Firewall: config.FirewallConfig{
				FiltersInet: map[string]*config.FirewallFilter{
					"re-protect": {
						Name: "re-protect",
						Terms: []*config.FirewallFilterTerm{
							{Name: "reject-all", Action: "reject"},
						},
					},
				},
			},
		}
		lo0Payload := buildLo0FilterPayload(lo0Cfg, "re-protect", "")
		if strings.Contains(lo0Payload, `"`+xnft.HostInboundReplyIfname+`"`) {
			t.Fatalf("xpf_lo0 should stay untouched (priority %d runs after host_reply_guard priority %d):\n%s",
				nftLo0FilterPriority, nftHostReplyGuardPriority, lo0Payload)
		}
	})
}
