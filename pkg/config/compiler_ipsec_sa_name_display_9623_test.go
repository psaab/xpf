package config

import (
	"strings"
	"testing"
)

// #9623: an IPsec VPN name that is not display-safe renders raw into swanctl but is published
// over HA IPsec SA sync display-escaped, so failover never re-initiates that tunnel. Commit
// rejects it; the tolerant load / peer-sync path warns and keeps the VPN. The rune rows are the
// issue's measured probe (a C1 control and U+2028 diverge; U+202E and a plain name do not).

func setTree9623(t *testing.T, vpnName string) *ConfigTree {
	t.Helper()
	tree := &ConfigTree{}
	for _, cmd := range []string{
		"set security ike gateway gw1 address 198.51.100.1",
		`set security ipsec vpn "` + vpnName + `" ike gateway gw1`,
		`set security ipsec vpn "` + vpnName + `" bind-interface st0`,
		// A key so the #14139 missing-PSK gate stays silent and these
		// cells measure only the name gates they are named for.
		`set security ipsec vpn "` + vpnName + `" pre-shared-key fixture-secret`,
	} {
		path, err := ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("FIXTURE: ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("FIXTURE: SetPath(%q): %v", cmd, err)
		}
	}
	return tree
}

func TestIPsecVPNNameMustBeDisplaySafe9623(t *testing.T) {
	// reject is whether COMMIT refuses the name; displayUnsafe is whether the #9623 gate
	// itself fires. They agreed for every row until #9495. U+202E is display-safe, so the #9623
	// property holds and #9623 stays silent. But the #9495 measurement (docs/log/9495.md) found
	// strongSwan refuses a non-ASCII VPN name (exit 22), and the #9495 section-name allowlist now
	// refuses it at commit.
	for _, tc := range []struct {
		name          string
		vpn           string
		reject        bool
		displayUnsafe bool
	}{
		{"C1 control (CSI)", "vpn\u009bx", true, true},
		{"line separator", "vpn\u2028x", true, true},
		{"paragraph separator", "vpn\u2029x", true, true},
		{"invalid UTF-8", "vpn\xffx", true, true},
		{"bidi override (display-safe; refused at commit by #9495, not #9623)", "vpn\u202ex", true, false},
		{"plain", "vpnplain", false, false},
	} {
		cfg, err := CompileConfig(setTree9623(t, tc.vpn))
		if tc.reject {
			if err == nil || !strings.Contains(err.Error(), "security ipsec vpn") {
				t.Errorf("%s: commit must reject the VPN name with a message naming it, got err %v", tc.name, err)
			}
		} else {
			if err != nil {
				t.Errorf("%s: commit must accept the VPN name, got %v", tc.name, err)
				continue
			}
			if cfg.Security.IPsec.VPNs[tc.vpn] == nil {
				t.Errorf("%s: FIXTURE: the VPN must compile under its exact name", tc.name)
			}
		}

		lenient, lerr := CompileConfigLenient(setTree9623(t, tc.vpn))
		if lerr != nil {
			t.Errorf("%s: the tolerant path must not fail: %v", tc.name, lerr)
			continue
		}
		warned := false
		for _, w := range lenient.Warnings {
			if strings.Contains(w, "ipsec SA name display safety") {
				warned = true
			}
		}
		if warned != tc.displayUnsafe {
			t.Errorf("%s: tolerant-path display-safety warning = %v, want %v (warnings %q)", tc.name, warned, tc.displayUnsafe, lenient.Warnings)
		}
		if lenient.Security.IPsec.VPNs[tc.vpn] == nil {
			t.Errorf("%s: FIXTURE: the tolerant path must keep the VPN under its exact name, or the "+
				"rows below it test a different name", tc.name)
		}
	}
}

// TestIPsecGatewayNameMustBeDisplaySafe19416 pins #9623 symmetry for IKE gateway names (#19416):
// since #15024 gateway names are IKE SA names in swanctl, display-unsafe gateway names must be
// rejected at strict commit and warned on tolerant load (even alongside a display-unsafe VPN).
func TestIPsecGatewayNameMustBeDisplaySafe19416(t *testing.T) {
	makeTree := func(t *testing.T, gwName string) *ConfigTree {
		t.Helper()
		return parseSetCommands(t,
			`set security ike gateway "`+gwName+`" address 198.51.100.1`,
			`set security ipsec vpn v1 ike gateway "`+gwName+`"`,
			`set security ipsec vpn v1 bind-interface st0`,
			`set security ipsec vpn v1 pre-shared-key fixture-secret`,
		)
	}
	for _, tc := range []struct {
		name          string
		gw            string
		reject        bool
		displayUnsafe bool
	}{
		{"C1 control (CSI)", "gw\u009bx", true, true},
		{"line separator", "gw\u2028x", true, true},
		{"paragraph separator", "gw\u2029x", true, true},
		{"invalid UTF-8", "gw\xffx", true, true},
		{"bidi override (display-safe; refused by #9495 not #9623)", "gw\u202ex", true, false},
		{"plain", "gw-1", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileConfig(makeTree(t, tc.gw))
			if tc.reject {
				if err == nil || !strings.Contains(err.Error(), "security ike gateway") {
					t.Errorf("strict commit must reject gateway %q, got %v", tc.gw, err)
				} else if tc.displayUnsafe {
					if !strings.Contains(err.Error(), "HA IPsec SA sync") {
						t.Errorf("strict commit for display-unsafe gateway %q must fire #9623 ('HA IPsec SA sync'), got %v", tc.gw, err)
					}
				} else {
					if strings.Contains(err.Error(), "HA IPsec SA sync") {
						t.Errorf("strict commit for display-safe gateway %q must not fire #9623, got %v", tc.gw, err)
					}
					if !strings.Contains(err.Error(), "swanctl section") {
						t.Errorf("strict commit for display-safe non-ASCII gateway %q must fire #9495 ('swanctl section'), got %v", tc.gw, err)
					}
				}
			} else if err != nil {
				t.Errorf("strict commit must accept gateway %q, got %v", tc.gw, err)
			}

			lenient, lerr := CompileConfigLenient(makeTree(t, tc.gw))
			if lerr != nil {
				t.Fatalf("CompileConfigLenient(%q): %v", tc.gw, lerr)
			}
			warned := false
			for _, w := range lenient.Warnings {
				if strings.Contains(w, "ipsec SA name display safety") && strings.Contains(w, "security ike gateway") {
					warned = true
				}
			}
			if warned != tc.displayUnsafe {
				t.Errorf("display-safety gateway warning = %v, want %v (warnings=%q)", warned, tc.displayUnsafe, lenient.Warnings)
			}
		})
	}

	t.Run("lenient warns on display-unsafe VPN and every display-unsafe gateway", func(t *testing.T) {
		tree := parseSetCommands(t,
			`set security ike gateway "gw1`+"\u2028"+`x" address 198.51.100.1`,
			`set security ike gateway "gw2`+"\u2029"+`x" address 198.51.100.2`,
			`set security ipsec vpn "vpn`+"\u009b"+`x" ike gateway "gw1`+"\u2028"+`x"`,
			`set security ipsec vpn "vpn`+"\u009b"+`x" bind-interface st0`,
			`set security ipsec vpn "vpn`+"\u009b"+`x" pre-shared-key fixture-secret`,
		)
		lenient, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		var sawVPN, sawGW1, sawGW2 bool
		for _, w := range lenient.Warnings {
			if !strings.Contains(w, "ipsec SA name display safety") {
				continue
			}
			if strings.Contains(w, "security ipsec vpn") && strings.Contains(w, "vpn\\u009bx") {
				sawVPN = true
			}
			if strings.Contains(w, "security ike gateway") && strings.Contains(w, "gw1\\u2028x") {
				sawGW1 = true
			}
			if strings.Contains(w, "security ike gateway") && strings.Contains(w, "gw2\\u2029x") {
				sawGW2 = true
			}
		}
		if !sawVPN || !sawGW1 || !sawGW2 {
			t.Fatalf("expected display-safety warnings for VPN and both gateways; sawVPN=%v sawGW1=%v sawGW2=%v warnings=%q",
				sawVPN, sawGW1, sawGW2, lenient.Warnings)
		}
	})
}
