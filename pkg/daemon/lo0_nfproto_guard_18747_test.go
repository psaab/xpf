package daemon

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #18747: family inet and family inet6 lo0 filters share one `inet xpf_lo0`
// chain. Every authored rule rendered by buildLo0FilterPayload must carry its
// own family's `meta nfproto` guard so inet terms never match IPv6 (including
// ND and SSH) and inet6 terms never match IPv4.

func TestLo0OracleInetDiscardGuardsIPv4AndPreservesIPv618747(t *testing.T) {
	cfg := &config.Config{}
	cfg.System.Lo0FilterInputV4 = "protect-re"
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"protect-re": {
			Name: "protect-re",
			Terms: []*config.FirewallFilterTerm{
				{Name: "ssh", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: config.FilterActionAccept},
				{Name: "deny-all", Action: config.FilterActionDiscard},
			},
		},
	}
	payload := buildLo0FilterPayload(cfg, "protect-re", "")

	wantAccept := "    meta nfproto ipv4 meta l4proto 6 th dport 22 accept"
	wantDrop := "    meta nfproto ipv4 drop"
	if !strings.Contains(payload, wantAccept+"\n") {
		t.Fatalf("inet accept term missing IPv4 nfproto guard:\n%s", payload)
	}
	if !strings.Contains(payload, wantDrop+"\n") {
		t.Fatalf("inet explicit discard term missing IPv4 nfproto guard:\n%s", payload)
	}
	for _, line := range strings.Split(payload, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "drop" {
			t.Fatalf("bare unguarded `drop` in inet xpf_lo0 would drop all IPv6 traffic including ND:\n%s", payload)
		}
		if strings.HasPrefix(trimmed, "meta l4proto ") {
			t.Fatalf("unguarded l4proto rule would match both families:\n%s", payload)
		}
	}
}

func TestLo0OracleDualFamilyAcceptDoesNotCrossFamily18747(t *testing.T) {
	cfg := &config.Config{}
	cfg.System.Lo0FilterInputV4 = "protect-re"
	cfg.System.Lo0FilterInputV6 = "protect-re6"
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"protect-re": {
			Name: "protect-re",
			Terms: []*config.FirewallFilterTerm{
				{Name: "ssh4", Protocols: []string{"tcp"}, DestinationPorts: []string{"22"}, Action: config.FilterActionAccept},
				{Name: "deny4", Action: config.FilterActionDiscard},
			},
		},
	}
	cfg.Firewall.FiltersInet6 = map[string]*config.FirewallFilter{
		"protect-re6": {
			Name: "protect-re6",
			Terms: []*config.FirewallFilterTerm{
				{Name: "https6", Protocols: []string{"tcp"}, DestinationPorts: []string{"443"}, Action: config.FilterActionAccept},
				{Name: "deny6", Action: config.FilterActionDiscard},
			},
		},
	}
	payload := buildLo0FilterPayload(cfg, "protect-re", "protect-re6")

	wantLines := []string{
		"    meta nfproto ipv4 meta l4proto 6 th dport 22 accept",
		"    meta nfproto ipv4 drop",
		"    meta nfproto ipv6 meta l4proto 6 th dport 443 accept",
		"    meta nfproto ipv6 drop",
	}
	for _, want := range wantLines {
		if !strings.Contains(payload, want+"\n") {
			t.Errorf("payload missing expected family-guarded rule %q:\n%s", want, payload)
		}
	}
	// Each authored rule has exactly one `meta nfproto`.
	for _, line := range strings.Split(payload, "\n") {
		if strings.Count(line, "meta nfproto") > 1 {
			t.Errorf("duplicate meta nfproto in rule %q", line)
		}
	}
}
