package cli

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

func TestFormatMPLSLabelTableAndSanitization19577(t *testing.T) {
	cfg := &config.Config{
		Protocols: config.ProtocolsConfig{
			MPLS: &config.MPLSConfig{
				Interfaces: []string{"ge-0/0/0.0", "ge-0/0/1.0\x1b[31m"},
				LabelRoutes: []*config.MPLSLabelRoute{
					{InLabel: 100, Action: "swap", OutLabels: []uint32{200}, NextHops: []string{"10.0.0.2"}, Source: "static"},
					{InLabel: 500, Action: "vrf-pop", Table: "cust-a\x1b[2J", Source: "static"},
				},
				LSPs: []*config.MPLSLSPConfig{
					{Name: "lsp-core\x1b[1m", To: "10.255.0.2", NextHop: "10.0.0.2", OutLabels: []uint32{1000, 2000}, TTLMode: "uniform"},
				},
			},
		},
	}

	rows := routing.CollectMPLSLabelRows(cfg, nil)
	out := routing.FormatMPLSLabelTable(rows, &routing.MPLSCountersSummary{SwitchedPackets: 5, SwitchedBytes: 640})
	if strings.Contains(out, "\x1b") {
		t.Fatalf("FormatMPLSLabelTable leaked ANSI escape sequence: %q", out)
	}
	if !strings.Contains(out, "mpls.0: 2 label routes") || !strings.Contains(out, "Switched:  5 packets (640 bytes)") {
		t.Fatalf("unexpected FormatMPLSLabelTable output:\n%s", out)
	}

	lspOut := routing.FormatMPLSLSPs(cfg)
	if strings.Contains(lspOut, "\x1b") || !strings.Contains(lspOut, "lsp-core") || !strings.Contains(lspOut, "1000/2000") {
		t.Fatalf("unexpected FormatMPLSLSPs output:\n%s", lspOut)
	}

	ifOut := routing.FormatMPLSInterfaces(cfg, nil)
	if strings.Contains(ifOut, "\x1b") || !strings.Contains(ifOut, "ge-0/0/0.0") {
		t.Fatalf("unexpected FormatMPLSInterfaces output:\n%s", ifOut)
	}
}

func TestShowMPLSCommandPrefixAbbreviations19577(t *testing.T) {
	c := &CLI{}
	for _, abbrev := range []string{"lab", "ls", "int"} {
		if err := c.handleShowMPLS([]string{abbrev}); err != nil {
			t.Fatalf("handleShowMPLS(%q) failed: %v", abbrev, err)
		}
	}
	if err := c.handleShowMPLS([]string{"l"}); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous error for 'l', got: %v", err)
	}
	if err := c.handleShowMPLS([]string{"lab", "extra"}); err == nil || !strings.Contains(err.Error(), "usage:") {
		t.Fatalf("expected usage error for extra arg, got: %v", err)
	}
}
