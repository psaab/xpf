package config

import (
	"strings"
	"testing"
)

// #9495: an IPsec VPN name outside letters, digits, '-' and '_' is refused at commit, naming the
// VPN; the tolerant load / peer-sync path warns and keeps it. (A name containing '"' cannot be
// spelled as a set command; ipsecname's predicate cell and the render cell cover it.)
func TestIPsecVPNNameMustBeSectionSafe9495(t *testing.T) {
	for _, tc := range []struct {
		name   string
		vpn    string
		reject bool
	}{
		{"structure characters", "evil } # {", true},
		{"hash", "x # y", true},
		{"equals", "a=b", true},
		{"comma", "a,b", true},
		{"space", "a b", true},
		{"dot", "a.b", true},
		{"percent", "a%b", true},
		{"colon renames", "a:b", true},
		{"non-ASCII", "vpné", true},
		{"injected child", "x { children { p { mode = transport } } } y", true},
		{"slash (loads today, outside the allowlist)", "a/b", true},
		{"reserved include keyword (#19435)", "include", true},
		{"uppercase INCLUDE allowed (lexer is case-sensitive)", "INCLUDE", false},
		{"prefixed include-vpn allowed", "include-vpn", false},
		{"plain", "vpnplain", false},
		{"dash and underscore", "vpn-1_a", false},
	} {
		cfg, err := CompileConfig(setTree9623(t, tc.vpn))
		if tc.reject {
			if err == nil || !strings.Contains(err.Error(), "security ipsec vpn") {
				t.Errorf("%s: commit must refuse VPN name %q with a message naming it, got %v", tc.name, tc.vpn, err)
			}
			if tc.vpn == "include" && err != nil && !strings.Contains(err.Error(), "reserved strongSwan settings lexer keyword") {
				t.Errorf("%s: error for 'include' must explain the reserved lexer keyword, got %v", tc.name, err)
			}
		} else if err != nil {
			t.Errorf("%s: commit must accept VPN name %q, got %v", tc.name, tc.vpn, err)
		} else if cfg.Security.IPsec.VPNs[tc.vpn] == nil {
			t.Errorf("%s: FIXTURE: VPN %q must compile under its exact name", tc.name, tc.vpn)
		}

		lenient, lerr := CompileConfigLenient(setTree9623(t, tc.vpn))
		if lerr != nil {
			t.Errorf("%s: the tolerant path must not refuse %q: %v", tc.name, tc.vpn, lerr)
			continue
		}
		warned := false
		for _, w := range lenient.Warnings {
			if strings.Contains(w, "ipsec VPN section name") {
				warned = true
			}
		}
		if warned != tc.reject {
			t.Errorf("%s: tolerant-path section-name warning = %v, want %v (warnings %v)", tc.name, warned, tc.reject, lenient.Warnings)
		}
		if tc.reject && lenient.Security.IPsec.VPNs[tc.vpn] == nil {
			t.Errorf("%s: the tolerant path must keep VPN %q (the render belt decides whether it renders)", tc.name, tc.vpn)
		}
	}
}

func setGatewayTree19435(t *testing.T, stanza, gwName string) *ConfigTree {
	t.Helper()
	return parseSetCommands(t,
		`set security `+stanza+` gateway "`+gwName+`" address 198.51.100.1`,
		`set security ipsec vpn vpnplain ike gateway "`+gwName+`"`,
		`set security ipsec vpn vpnplain bind-interface st0`,
		`set security ipsec vpn vpnplain pre-shared-key fixture-secret`,
	)
}

// TestIPsecGatewayNameMustBeSectionSafe19435 verifies that validateIPsecSectionNamesStrict gates
// IKE gateway names (authored under either `security ike gateway` or `security ipsec gateway`),
// rejecting exact lowercase "include" and non-SectionSafe names at strict commit while warning
// and retaining the gateway on the tolerant load / peer-sync path.
func TestIPsecGatewayNameMustBeSectionSafe19435(t *testing.T) {
	for _, stanza := range []string{"ike", "ipsec"} {
		for _, tc := range []struct {
			name   string
			gw     string
			reject bool
		}{
			{"reserved include keyword", "include", true},
			{"dot", "gw.dot", true},
			{"structure characters", "evil } # {", true},
			{"colon", "gw:inherit", true},
			{"space", "gw space", true},
			{"slash outside allowlist", "gw/slash", true},
			{"uppercase INCLUDE allowed", "INCLUDE", false},
			{"prefixed include-gw allowed", "include-gw", false},
			{"plain", "gw1", false},
			{"dash and underscore", "gw-1_a", false},
		} {
			t.Run(stanza+"/"+tc.name, func(t *testing.T) {
				cfg, err := CompileConfig(setGatewayTree19435(t, stanza, tc.gw))
				if tc.reject {
					if err == nil || !strings.Contains(err.Error(), "security ike gateway") {
						t.Errorf("commit must refuse gateway name %q with a message naming it, got %v", tc.gw, err)
					}
					if tc.gw == "include" && err != nil && !strings.Contains(err.Error(), "reserved strongSwan settings lexer keyword") {
						t.Errorf("error for gateway 'include' must explain the reserved lexer keyword, got %v", err)
					}
				} else if err != nil {
					t.Errorf("commit must accept gateway name %q, got %v", tc.gw, err)
				} else if cfg.Security.IPsec.Gateways[tc.gw] == nil {
					t.Errorf("FIXTURE: gateway %q must compile under its exact name", tc.gw)
				}

				lenient, lerr := CompileConfigLenient(setGatewayTree19435(t, stanza, tc.gw))
				if lerr != nil {
					t.Fatalf("the tolerant path must not refuse gateway %q: %v", tc.gw, lerr)
				}
				warned := false
				for _, w := range lenient.Warnings {
					if strings.Contains(w, "ipsec VPN section name") {
						warned = true
					}
				}
				if warned != tc.reject {
					t.Errorf("tolerant-path section-name warning = %v, want %v (warnings %v)", warned, tc.reject, lenient.Warnings)
				}
				if tc.reject && lenient.Security.IPsec.Gateways[tc.gw] == nil {
					t.Errorf("the tolerant path must keep gateway %q (the render belt decides whether it renders)", tc.gw)
				}
			})
		}

		for _, tc := range []struct {
			name   string
			gw     string
			reject bool
		}{
			{"unreferenced reserved include", "include", true},
			{"unreferenced dotted gateway", "gw.dot", true},
			{"unreferenced safe gateway", "gw1", false},
		} {
			t.Run(stanza+"/"+tc.name, func(t *testing.T) {
				tree := parseSetCommands(t,
					`set security `+stanza+` gateway "`+tc.gw+`" address 198.51.100.1`,
				)
				cfg, err := CompileConfig(tree)
				if tc.reject {
					if err == nil || !strings.Contains(err.Error(), "security ike gateway") {
						t.Errorf("commit must refuse unreferenced gateway %q with zero VPNs, got %v", tc.gw, err)
					}
					if tc.gw == "include" && err != nil && !strings.Contains(err.Error(), "reserved strongSwan settings lexer keyword") {
						t.Errorf("error for unreferenced gateway 'include' must explain the reserved lexer keyword, got %v", err)
					}
				} else if err != nil {
					t.Errorf("commit must accept unreferenced safe gateway %q, got %v", tc.gw, err)
				} else if cfg.Security.IPsec.Gateways[tc.gw] == nil {
					t.Errorf("FIXTURE: unreferenced gateway %q must compile", tc.gw)
				}

				lenient, lerr := CompileConfigLenient(tree)
				if lerr != nil {
					t.Fatalf("the tolerant path must not refuse unreferenced gateway %q: %v", tc.gw, lerr)
				}
				warned := false
				for _, w := range lenient.Warnings {
					if strings.Contains(w, "ipsec VPN section name") {
						warned = true
					}
				}
				if warned != tc.reject {
					t.Errorf("tolerant-path section-name warning = %v, want %v (warnings %v)", warned, tc.reject, lenient.Warnings)
				}
				if tc.reject && lenient.Security.IPsec.Gateways[tc.gw] == nil {
					t.Errorf("the tolerant path must keep unreferenced gateway %q", tc.gw)
				}
			})
		}
	}
}

// TestIPsecGatewaySectionName19416 pins #19416: FQDN-style dotted, colon, percent, slash,
// whitespace, and braced IKE gateway names (referenced or unreferenced) are rejected at strict
// commit while valid gateway names commit cleanly, and tolerant load emits a warning for EVERY
// offending VPN and gateway so an earlier VPN violation never masks a broken gateway like
// hub.example.net.
func TestIPsecGatewaySectionName19416(t *testing.T) {
	for _, tc := range []struct {
		name   string
		gw     string
		reject bool
	}{
		{"fqdn dotted", "hub.example.net", true},
		{"colon", "hub:site", true},
		{"percent", "hub%site", true},
		{"slash", "hub/site", true},
		{"whitespace", "hub site", true},
		{"braces", "hub{1}", true},
		{"valid dash", "gw-1", false},
		{"valid underscore and dash", "hub_site-2", false},
	} {
		t.Run("referenced/"+tc.name, func(t *testing.T) {
			tree := parseSetCommands(t,
				`set security ike gateway "`+tc.gw+`" address 198.51.100.1`,
				`set security ipsec vpn v1 ike gateway "`+tc.gw+`"`,
				`set security ipsec vpn v1 bind-interface st0.0`,
				`set security ipsec vpn v1 pre-shared-key ascii-text fixture-secret`,
			)
			cfg, err := CompileConfig(tree)
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), "security ike gateway") || !strings.Contains(err.Error(), tc.gw) {
					t.Fatalf("strict CompileConfig must reject gateway %q naming it, got %v", tc.gw, err)
				}
			} else {
				if err != nil {
					t.Fatalf("strict CompileConfig must accept valid gateway %q, got %v", tc.gw, err)
				}
				if cfg.Security.IPsec.Gateways[tc.gw] == nil {
					t.Fatalf("FIXTURE: gateway %q missing from compiled config", tc.gw)
				}
			}

			lenient, lerr := CompileConfigLenient(tree)
			if lerr != nil {
				t.Fatalf("CompileConfigLenient(%q) failed: %v", tc.gw, lerr)
			}
			warnedGW := false
			for _, w := range lenient.Warnings {
				if strings.Contains(w, "ipsec VPN section name") && strings.Contains(w, tc.gw) {
					warnedGW = true
				}
			}
			if warnedGW != tc.reject {
				t.Errorf("lenient warning naming %q = %v, want %v (warnings=%v)", tc.gw, warnedGW, tc.reject, lenient.Warnings)
			}
		})

		t.Run("unreferenced/"+tc.name, func(t *testing.T) {
			tree := parseSetCommands(t,
				`set security ike gateway "`+tc.gw+`" address 198.51.100.1`,
			)
			_, err := CompileConfig(tree)
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), "security ike gateway") || !strings.Contains(err.Error(), tc.gw) {
					t.Fatalf("strict CompileConfig must reject unreferenced gateway %q, got %v", tc.gw, err)
				}
			} else if err != nil {
				t.Fatalf("strict CompileConfig must accept unreferenced valid gateway %q, got %v", tc.gw, err)
			}
		})
	}

	t.Run("lenient reports both offending VPN and offending gateway", func(t *testing.T) {
		tree := parseSetCommands(t,
			`set security ike gateway "hub.example.net" address 198.51.100.1`,
			`set security ike gateway "site:two" address 198.51.100.2`,
			`set security ipsec vpn "bad.vpn" ike gateway "hub.example.net"`,
			`set security ipsec vpn "bad.vpn" bind-interface st0.0`,
			`set security ipsec vpn "bad.vpn" pre-shared-key ascii-text fixture-secret`,
		)
		lenient, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient failed: %v", err)
		}
		for _, want := range []string{`security ipsec vpn "bad.vpn"`, `security ike gateway "hub.example.net"`, `security ike gateway "site:two"`} {
			found := false
			for _, w := range lenient.Warnings {
				if strings.Contains(w, "ipsec VPN section name") && strings.Contains(w, want) {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("CompileConfigLenient warnings missing %q; got %v", want, lenient.Warnings)
			}
		}
	})
}
