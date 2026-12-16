package config

import (
	"strings"
	"testing"
)

// #9407 advisory, corrected by #15206. The kernel-name resolver cannot
// resolve a unit the config never declares — it returns the reference
// verbatim, and `reth1.7` is not a device. #15206 hard-rejects the ref
// at strict commit; this ValidateConfig twin keeps the alarm surfaces
// honest for a config already carrying it, with the whole-family
// consequence (Kea refuses the rendered file).

const keaIfaces9407 = `
interfaces {
    ge-0/0/1 {
        gigether-options { redundant-parent reth1; }
    }
    reth1 {
        redundant-ether-options { redundancy-group 1; }
        unit 0 { family inet { address 10.0.61.1/24; } }
        unit 80 { vlan-id 180; family inet { address 10.0.80.1/24; } }
    }
}
`

func keaWarn9407(t *testing.T, body string) []string {
	t.Helper()
	text := keaIfaces9407 + `
system {
    services {
        dhcp-local-server {
            group g1 { ` + body + ` }
        }
    }
}
`
	tree, perrs := NewParser(text).Parse()
	if len(perrs) > 0 {
		t.Fatalf("fixture must parse: %v", perrs)
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("fixture must compile: %v", err)
	}
	var out []string
	for _, w := range ValidateConfig(cfg) {
		if strings.Contains(w, "#15206") {
			out = append(out, w)
		}
	}
	return out
}

func TestDHCPServerInterfaceRefWarnings9407(t *testing.T) {
	cases := []struct {
		name, body, want string
	}{
		{
			name: "declared untagged unit is silent",
			body: "interface reth1.0;",
		},
		{
			name: "declared tagged unit is silent",
			body: "interface reth1.80;",
		},
		{
			name: "undeclared unit is the case the resolver cannot resolve",
			body: "interface reth1.7;",
			want: "interface reth1.7 names no configured unit on reth1",
		},
		{
			name: "undeclared interface",
			body: "interface reth9.0;",
			want: "interface reth9.0 names no configured interface",
		},
		{
			name: "all-phantom family reports render-belt drop and no valid interfaces remaining (#20561)",
			body: "interface reth9.0;",
			want: "the render belt drops this unresolved interface from the rendered Kea config with a warning log; no valid interfaces remain in dhcp-local-server, so this segment and the family receive no leases",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := keaWarn9407(t, tc.body)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("expected silence, got %v", got)
				}
				return
			}
			if len(got) == 0 {
				t.Fatalf("no #15206 advisory; want one carrying %q", tc.want)
			}
			joined := strings.Join(got, "\n")
			if !strings.Contains(joined, tc.want) {
				t.Fatalf("advisory %q does not carry %q", joined, tc.want)
			}
			if strings.Contains(joined, "Kea refuses to load the rendered file") {
				t.Fatalf("advisory %q falsely claims whole-family Kea load failure despite render belt", joined)
			}
		})
	}
}

// TestDHCPServerInterfaceRefWarningsMixedHealthyGroup_20561 verifies that
// when a healthy group survives alongside a phantom interface in the same
// family, the advisory reports that only the phantom segment gets no leases
// while surviving groups keep serving, and never claims a whole-family outage.
func TestDHCPServerInterfaceRefWarningsMixedHealthyGroup_20561(t *testing.T) {
	text := keaIfaces9407 + `
system {
    services {
        dhcp-local-server {
            group healthy { interface reth1.0; }
            group phantom { interface reth9.0; }
        }
    }
}
`
	tree, perrs := NewParser(text).Parse()
	if len(perrs) > 0 {
		t.Fatalf("fixture must parse: %v", perrs)
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("fixture must lenient-compile: %v", err)
	}
	var got []string
	for _, w := range ValidateConfig(cfg) {
		if strings.Contains(w, "#15206") {
			got = append(got, w)
		}
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 #15206 advisory, got %d: %v", len(got), got)
	}
	want := "the render belt drops this unresolved interface from the rendered Kea config with a warning log, so this segment gets no leases while surviving dhcp-local-server groups keep serving"
	if !strings.Contains(got[0], want) {
		t.Fatalf("advisory %q does not contain %q", got[0], want)
	}
	for _, forbidden := range []string{
		"Kea will be given a device name",
		"Kea refuses to load the rendered file",
		"every pool of the dhcp-local-server family stops serving",
	} {
		if strings.Contains(got[0], forbidden) {
			t.Fatalf("mixed-group advisory %q must not contain %q", got[0], forbidden)
		}
	}
}

// The DHCPv6 family shares the derivation, so it must share the advisory.
func TestDHCPServerInterfaceRefWarningsCoversV6_9407(t *testing.T) {
	text := keaIfaces9407 + `
system {
    services {
        dhcpv6-local-server {
            group g6 { interface reth9.0; }
        }
    }
}
`
	tree, perrs := NewParser(text).Parse()
	if len(perrs) > 0 {
		t.Fatalf("fixture must parse: %v", perrs)
	}
	cfg, err := CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("fixture must compile: %v", err)
	}
	var got []string
	for _, w := range ValidateConfig(cfg) {
		if strings.Contains(w, "#15206") {
			got = append(got, w)
		}
	}
	if len(got) == 0 {
		t.Fatal("no #15206 advisory for a DHCPv6 group; the v6 family shares the " +
			"derivation, so a v4-only advisory covers half the surface")
	}
	if !strings.Contains(strings.Join(got, "\n"), "dhcpv6-local-server group g6") {
		t.Fatalf("advisory %v does not name the v6 family and group", got)
	}
}
