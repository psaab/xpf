package userspace

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

// TestIncompleteMPLSLSPWarnsAndRendersInactive20415 pins the dataplane and
// `show mpls lsp` halves of #20415: leniently-loaded incomplete LSPs (missing
// destination, labels, or both next-hop and interface) emit a warning instead
// of silently disappearing in collectConfiguredMPLSLSPs, install no bogus
// imposition route, and render truthfully as inactive in FormatMPLSLSPs.
func TestIncompleteMPLSLSPWarnsAndRendersInactive20415(t *testing.T) {
	cfg := &config.Config{
		Protocols: config.ProtocolsConfig{
			MPLS: &config.MPLSConfig{
				LSPs: []*config.MPLSLSPConfig{
					{Name: "lsp-sig-only", To: "10.0.0.9"},
					{Name: "lsp-missing-to", NextHop: "10.0.0.2", OutLabels: []uint32{100}},
					{Name: "lsp-valid", To: "10.0.0.10", NextHop: "10.0.0.2", OutLabels: []uint32{200}},
				},
			},
		},
	}

	var logBuf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	var out []MplsImpositionRouteSnapshot
	collectConfiguredMPLSLSPs(cfg, &out)
	if len(out) != 1 || out[0].Destination != "10.0.0.10" {
		t.Fatalf("impositions = %+v, want only lsp-valid (10.0.0.10)", out)
	}
	logs := logBuf.String()
	for _, name := range []string{"lsp-sig-only", "lsp-missing-to"} {
		if !strings.Contains(logs, name) {
			t.Errorf("expected warning log for skipped incomplete LSP %q; logs:\n%s", name, logs)
		}
	}

	shown := routing.FormatMPLSLSPs(cfg)
	if !strings.Contains(shown, "MPLS LSPs: 3 configured (2 inactive)") {
		t.Fatalf("FormatMPLSLSPs header did not report inactive count:\n%s", shown)
	}
	if !strings.Contains(shown, "inactive (incomplete)") {
		t.Fatalf("FormatMPLSLSPs did not mark incomplete LSPs inactive:\n%s", shown)
	}
	if !strings.Contains(shown, "configured") {
		t.Fatalf("FormatMPLSLSPs missing valid LSP state:\n%s", shown)
	}
}
