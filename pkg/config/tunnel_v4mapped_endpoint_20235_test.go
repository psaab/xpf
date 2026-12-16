package config

import (
	"strings"
	"testing"
)

// TestTunnelIPv4MappedEndpointsRejectedStrict20235 verifies that IPv4-mapped
// IPv6 literals (`::ffff:a.b.c.d` and hex `::ffff:xxxx:yyyy`) on GRE/IPIP
// tunnel source/destination endpoints are rejected by ValidateTunnelEndpoint,
// SchemaValidate, and strict CompileConfig, downgraded to a warning on lenient
// CompileConfigLenient, while ordinary IPv4 and pure IPv6 endpoints remain
// accepted (#20235).
func TestTunnelIPv4MappedEndpointsRejectedStrict20235(t *testing.T) {
	mappedCases := []struct {
		name string
		src  string
		dst  string
	}{
		{"both_dotted_mapped", "::ffff:10.0.0.1", "::ffff:10.0.0.2"},
		{"both_hex_mapped", "::ffff:0a00:0001", "::ffff:0a00:0002"},
		{"source_mapped_dest_v4", "::ffff:10.0.0.1", "10.0.0.2"},
		{"source_v4_dest_mapped", "10.0.0.1", "::ffff:10.0.0.2"},
	}

	for _, tc := range mappedCases {
		t.Run(tc.name, func(t *testing.T) {
			cfgText := `interfaces {
    gr-0/0/0 {
        unit 0 {
            tunnel {
                source ` + tc.src + `;
                destination ` + tc.dst + `;
            }
            family inet {
                address 172.16.0.1/30;
            }
        }
    }
}
`
			tree := mustParseTree(t, cfgText)
			if err := SchemaValidate(tree); err == nil {
				t.Fatalf("SchemaValidate accepted mapped GRE endpoints (%s -> %s)", tc.src, tc.dst)
			}
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("CompileConfig accepted mapped GRE endpoints (%s -> %s)", tc.src, tc.dst)
			} else if !strings.Contains(err.Error(), "IPv4-mapped") {
				t.Fatalf("CompileConfig error = %v, want IPv4-mapped diagnostic", err)
			}

			lenientCfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient failed on mapped GRE endpoints: %v", err)
			}
			found := false
			for _, w := range lenientCfg.Warnings {
				if strings.Contains(w, "IPv4-mapped") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("CompileConfigLenient warnings = %v, want IPv4-mapped warning", lenientCfg.Warnings)
			}
		})
	}

	// Controls: canonical IPv4 and pure IPv6 GRE pairs still commit cleanly.
	for _, tc := range []struct {
		name, src, dst string
	}{
		{"canonical_v4", "10.0.0.1", "10.0.0.2"},
		{"canonical_v6", "2001:db8::1", "2001:db8::2"},
	} {
		t.Run("control_"+tc.name, func(t *testing.T) {
			cfgText := `interfaces {
    gr-0/0/0 {
        unit 0 {
            tunnel {
                source ` + tc.src + `;
                destination ` + tc.dst + `;
            }
            family inet {
                address 172.16.0.1/30;
            }
        }
    }
}
`
			tree := mustParseTree(t, cfgText)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate rejected valid %s: %v", tc.name, err)
			}
			if _, err := CompileConfig(tree); err != nil {
				t.Fatalf("CompileConfig rejected valid %s: %v", tc.name, err)
			}
		})
	}
}
