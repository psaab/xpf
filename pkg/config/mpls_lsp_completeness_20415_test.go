package config

import (
	"strings"
	"testing"
)

// TestStaticMPLSLSPCompletenessStrictAndTolerant20415 pins #20415:
// an MPLS label-switched-path missing destination, outgoing label, or both
// next-hop and interface (including the ordinary Junos signalled-LSP form
// `set protocols mpls label-switched-path X to 10.0.0.9`) must be rejected on
// strict commit with an explicit signalling-unsupported diagnostic and warned
// on tolerant load.
func TestStaticMPLSLSPCompletenessStrictAndTolerant20415(t *testing.T) {
	t.Parallel()

	invalidCases := []struct {
		name        string
		lines       []string
		wantMissing string
	}{
		{
			name:        "signalled-only Junos form (to only)",
			lines:       []string{"set protocols mpls label-switched-path lsp-sig to 10.0.0.9"},
			wantMissing: "label/out-labels, next-hop or interface",
		},
		{
			name: "missing label",
			lines: []string{
				"set protocols mpls label-switched-path lsp-nolbl to 10.0.0.9",
				"set protocols mpls label-switched-path lsp-nolbl next-hop 10.0.0.2",
			},
			wantMissing: "label/out-labels",
		},
		{
			name: "missing next-hop and interface",
			lines: []string{
				"set protocols mpls label-switched-path lsp-nonh to 10.0.0.9",
				"set protocols mpls label-switched-path lsp-nonh label 1000",
			},
			wantMissing: "next-hop or interface",
		},
		{
			name: "missing destination (to)",
			lines: []string{
				"set protocols mpls label-switched-path lsp-noto next-hop 10.0.0.2",
				"set protocols mpls label-switched-path lsp-noto label 1000",
			},
			wantMissing: "to",
		},
	}

	for _, tc := range invalidCases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tree := buildTreeFromSetLines(t, tc.lines)

			// Strict commit must reject with signalling-not-supported guidance.
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("strict compile unexpectedly accepted incomplete LSP (%s)", tc.name)
			} else if !strings.Contains(err.Error(), "signalled LSPs are not supported") ||
				!strings.Contains(err.Error(), tc.wantMissing) {
				t.Fatalf("strict compile error = %q, want signalling message mentioning %q", err.Error(), tc.wantMissing)
			}

			// Tolerant load must succeed with a warning.
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("tolerant compile failed: %v", err)
			}
			foundWarn := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "signalled LSPs are not supported") && strings.Contains(w, tc.wantMissing) {
					foundWarn = true
					break
				}
			}
			if !foundWarn {
				t.Fatalf("tolerant compile missing warning mentioning %q; warnings=%v", tc.wantMissing, cfg.Warnings)
			}
		})
	}

	t.Run("complete static LSP with next-hop or interface commits cleanly", func(t *testing.T) {
		t.Parallel()
		tree := buildTreeFromSetLines(t, []string{
			"set protocols mpls label-switched-path lsp-nh to 10.0.0.9",
			"set protocols mpls label-switched-path lsp-nh next-hop 10.0.0.2",
			"set protocols mpls label-switched-path lsp-nh label 1000",
			"set protocols mpls label-switched-path lsp-if to 10.0.0.10",
			"set protocols mpls label-switched-path lsp-if interface ge-0/0/1.0",
			"set protocols mpls label-switched-path lsp-if label 1001",
		})
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("strict compile rejected valid static LSPs: %v", err)
		}
		if cfg.Protocols.MPLS == nil || len(cfg.Protocols.MPLS.LSPs) != 2 {
			t.Fatalf("expected 2 compiled LSPs, got %+v", cfg.Protocols.MPLS)
		}
	})
}

func buildTreeFromSetLines(t *testing.T, lines []string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	for _, line := range lines {
		if err := tree.SetPath(strings.Fields(strings.TrimPrefix(line, "set "))); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	return tree
}
