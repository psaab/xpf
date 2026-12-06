package daemon

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// extractChains19494 splits a rendered nftables table payload into per-chain
// rule slices (excluding headers and closing braces) so every chain containing
// a `ct state established,related ... accept` rule can be verified independently.
func extractChains19494(payload string) map[string][]string {
	chains := map[string][]string{}
	cur := ""
	for _, raw := range strings.Split(payload, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "chain ") && strings.HasSuffix(line, "{") {
			cur = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "chain "), "{"))
			continue
		}
		if cur == "" {
			continue
		}
		if line == "}" {
			cur = ""
			continue
		}
		if line == "" || strings.HasPrefix(line, "type ") {
			continue
		}
		chains[cur] = append(chains[cur], line)
	}
	return chains
}

func assertOracleRedirectDropBeforeCT19494(t *testing.T, label, payload string, wantChains []string) {
	t.Helper()
	chains := extractChains19494(payload)
	for _, chain := range wantChains {
		rules := chains[chain]
		if len(rules) == 0 {
			t.Fatalf("%s chain %q missing or empty:\n%s", label, chain, payload)
		}
		redirectIdx := -1
		var ctAccepts []int
		for i, line := range rules {
			if line == "icmp type redirect drop" && redirectIdx < 0 {
				redirectIdx = i
			}
			if strings.Contains(line, "ct state established,related") && strings.HasSuffix(line, " accept") {
				ctAccepts = append(ctAccepts, i)
			}
		}
		if len(ctAccepts) == 0 {
			t.Fatalf("%s chain %q has no ct established,related accept rule (liveness check):\n%s",
				label, chain, strings.Join(rules, "\n"))
		}
		if redirectIdx < 0 {
			t.Fatalf("%s chain %q missing `icmp type redirect drop` ahead of ct accepts %v:\n%s",
				label, chain, ctAccepts, strings.Join(rules, "\n"))
		}
		for _, ctIdx := range ctAccepts {
			if redirectIdx >= ctIdx {
				t.Errorf("%s chain %q: `icmp type redirect drop` at %d must strictly precede ct accept at %d:\n%s",
					label, chain, redirectIdx, ctIdx, strings.Join(rules, "\n"))
			}
		}
	}
}

// TestHostInboundOracleDropsICMPv4RedirectBeforeCT19494 pins the #19494 text
// oracle invariant across every host-inbound, cold-boot fence, lo0 fence, gap
// fence, and pre-activation fence payload.
func TestHostInboundOracleDropsICMPv4RedirectBeforeCT19494(t *testing.T) {
	cfg := hostInboundTestConfig()
	views := buildAndCheckViews(t, cfg)
	programs := []dpuserspace.JunosHostProgram{{
		Zone:           "untrust",
		IngressIfnames: []string{"ge-0-0-0"},
		RulesV4: []config.JunosHostDenyRule{{
			Family:  "ip",
			SrcAny:  true,
			DstAny:  true,
			Verdict: config.JunosHostDrop,
		}},
	}}

	assertOracleRedirectDropBeforeCT19494(t, "host_inbound(no-programs)",
		buildHostInboundFilterPayload(views, nil, nil, nil, nil, true),
		[]string{"input", "host_reply_guard"},
	)
	assertOracleRedirectDropBeforeCT19494(t, "host_inbound(with-programs)",
		buildHostInboundFilterPayload(views, nil, nil, programs, nil, true),
		[]string{"input", "host_reply_guard"},
	)
	assertOracleRedirectDropBeforeCT19494(t, "cold_boot_hostinbound_fence",
		buildHostInboundFencePayload(views, nil, nil, nil, nil, nil, nil, dhcpBackstopLists{}),
		[]string{"input", "host_reply_guard"},
	)
	assertOracleRedirectDropBeforeCT19494(t, "cold_boot_lo0_fence",
		buildLo0FencePayload(views, nil, nil, nil, nil, nil, dhcpBackstopLists{}),
		[]string{"input"},
	)
	assertOracleRedirectDropBeforeCT19494(t, "gap_fence",
		buildHostInboundGapFencePayload(views, []string{"192.0.2.50"}, nil, nil, nil, nil, nil, nil, nil, nil, dhcpBackstopLists{}, nil, nil),
		[]string{"input"},
	)
	assertOracleRedirectDropBeforeCT19494(t, "pre_activation_fence",
		buildHostInboundPreActivationFencePayload(xnft.GapFenceSpec{UncoveredV4: []string{"192.0.2.51"}}),
		[]string{"input"},
	)
}
