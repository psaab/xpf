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
