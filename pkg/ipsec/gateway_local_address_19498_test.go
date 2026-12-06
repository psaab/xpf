package ipsec

import (
	"bytes"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func compileSetLines19498(t *testing.T, strict bool, lines ...string) (*config.Config, error) {
	t.Helper()
	tree := &config.ConfigTree{}
	for _, line := range lines {
		path, err := config.ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	if strict {
		return config.CompileConfig(tree)
	}
	return config.CompileConfigLenient(tree)
}

func captureWarnLogs19498(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return &buf
}

// #19498: End-to-end strict compile + tolerant render-belt verification for
// VPNs sharing one named IKE gateway with differing vs matching effective
// local-address values, plus regression check preserving #16676's real
// connection-name collision warning.
func TestSharedGatewayLocalAddress19498(t *testing.T) {
	base := func(extra ...string) []string {
		cmds := []string{
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike policy ike-pol pre-shared-key ascii-text shared-secret",
			"set security ike gateway gw-shared ike-policy ike-pol",
			"set security ike gateway gw-shared address 203.0.113.1",
			"set security ipsec proposal esp-p1 protocol esp",
			"set security ipsec proposal esp-p1 encryption-algorithm aes-256-cbc",
			"set security ipsec proposal esp-p1 authentication-algorithm hmac-sha-256-128",
			"set security ipsec policy ipsec-pol proposals esp-p1",
			"set security ipsec vpn vpn-a ike gateway gw-shared",
			"set security ipsec vpn vpn-a ike ipsec-policy ipsec-pol",
			"set security ipsec vpn vpn-a bind-interface st0.0",
			"set security ipsec vpn vpn-b ike gateway gw-shared",
			"set security ipsec vpn vpn-b ike ipsec-policy ipsec-pol",
			"set security ipsec vpn vpn-b bind-interface st0.1",
		}
		return append(cmds, extra...)
	}

	t.Run("conflicting effective local-address is rejected at strict commit and emits accurate local-address warning on tolerant render", func(t *testing.T) {
		cases := []struct {
			name  string
			extra []string
		}{
			{
				name: "two distinct per-VPN explicit overrides",
				extra: []string{
					"set security ipsec vpn vpn-a local-address 198.51.100.1",
					"set security ipsec vpn vpn-b local-address 198.51.100.2",
				},
			},
			{
				name: "gateway local-address vs per-VPN override",
				extra: []string{
					"set security ike gateway gw-shared local-address 198.51.100.1",
					"set security ipsec vpn vpn-b local-address 198.51.100.2",
				},
			},
			{
				name: "external-interface static IP vs per-VPN override",
				extra: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24",
					"set security ike gateway gw-shared external-interface ge-0/0/0.0",
					"set security ipsec vpn vpn-b local-address 198.51.100.2",
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cmds := base(tc.extra...)
				if _, err := compileSetLines19498(t, true, cmds...); err == nil ||
					!strings.Contains(err.Error(), "#19498") ||
					!strings.Contains(err.Error(), "local-address") {
					t.Fatalf("strict compile must reject with #19498 local-address diagnostic, got %v", err)
				}

				cfg, err := compileSetLines19498(t, false, cmds...)
				if err != nil {
					t.Fatalf("lenient compile failed: %v", err)
				}
				logs := captureWarnLogs19498(t)
				prepared := PrepareConfig(cfg)
				text, rendered, members, err := (&Manager{}).renderConfigMembers(prepared)
				if err != nil {
					t.Fatalf("renderConfigMembers: %v", err)
				}
				if !rendered["gw-shared"] || !members["vpn-a"] || members["vpn-b"] {
					t.Fatalf("expected vpn-a rendered and vpn-b skipped; rendered=%v members=%v\n%s", rendered, members, text)
				}
				doc := parseSwanctlDoc(t, text)
				children := doc.at(t, "connections", "gw-shared", "children").childNames()
				if !reflect.DeepEqual(children, []string{"vpn-a"}) {
					t.Fatalf("children = %v, want [vpn-a]\n%s", children, text)
				}
				warnText := logs.String()
				if !strings.Contains(warnText, "local-address") || !strings.Contains(warnText, "#19498") {
					t.Fatalf("render-belt warning must name local-address and #19498, got:\n%s", warnText)
				}
				if strings.Contains(warnText, "rename the VPN or the gateway") || strings.Contains(warnText, "#16676") {
					t.Fatalf("render-belt warning must NOT emit misleading #16676 rename advice for same-gateway local-address mismatch, got:\n%s", warnText)
				}
			})
		}
	})

	t.Run("matching canonical effective local-address commits and renders both children cleanly", func(t *testing.T) {
		cases := []struct {
			name  string
			extra []string
		}{
			{
				name: "canonical IPv6 equivalence across explicit overrides",
				extra: []string{
					"set security ipsec vpn vpn-a local-address 2001:db8:0::1",
					"set security ipsec vpn vpn-b local-address 2001:DB8::1",
				},
			},
			{
				name: "explicit override matching gateway local-address canonical IPv6",
				extra: []string{
					"set security ike gateway gw-shared local-address 2001:db8::1",
					"set security ipsec vpn vpn-b local-address 2001:db8:0::1",
				},
			},
			{
				name: "explicit override matching external-interface primary IP",
				extra: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 198.51.100.1/24",
					"set security ike gateway gw-shared external-interface ge-0/0/0.0",
					"set security ipsec vpn vpn-b local-address 198.51.100.1",
				},
			},
			{
				name: "both inherit gateway local-address",
				extra: []string{
					"set security ike gateway gw-shared local-address 198.51.100.1",
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg, err := compileSetLines19498(t, true, base(tc.extra...)...)
				if err != nil {
					t.Fatalf("strict compile failed: %v", err)
				}
				logs := captureWarnLogs19498(t)
				prepared := PrepareConfig(cfg)
				text, rendered, members, err := (&Manager{}).renderConfigMembers(prepared)
				if err != nil {
					t.Fatalf("renderConfigMembers: %v", err)
				}
				if !rendered["gw-shared"] || !members["vpn-a"] || !members["vpn-b"] {
					t.Fatalf("expected both VPNs rendered; rendered=%v members=%v\n%s", rendered, members, text)
				}
				doc := parseSwanctlDoc(t, text)
				children := doc.at(t, "connections", "gw-shared", "children").childNames()
				if !reflect.DeepEqual(children, []string{"vpn-a", "vpn-b"}) {
					t.Fatalf("children = %v, want [vpn-a vpn-b]\n%s", children, text)
				}
				if logs.Len() != 0 {
					t.Fatalf("expected no warnings for matching effective local-address, got:\n%s", logs.String())
				}
				loaded, err := ExpectedLoadedConns(cfg)
				if err != nil {
					t.Fatalf("ExpectedLoadedConns: %v", err)
				}
				if lc := loaded["gw-shared"]; lc == nil || !reflect.DeepEqual(lc.Children, []string{"vpn-a", "vpn-b"}) {
					t.Fatalf("ExpectedLoadedConns[gw-shared] = %+v, want children [vpn-a vpn-b]", lc)
				}
			})
		}
	})

	t.Run("render belt preserves #16676 rename warning for distinct gateways colliding on one connection key", func(t *testing.T) {
		cfg := gatewayGroupCfg15024()
		cfg.Gateways = map[string]*config.IPsecGateway{
			"gw-one": {Name: "gw-one", Address: "203.0.113.1", LocalAddress: "198.51.100.1", IKEPolicy: "ike-pol"},
			"gw-two": {Name: "gw-two", Address: "203.0.113.2", LocalAddress: "198.51.100.1", IKEPolicy: "ike-pol"},
		}
		cfg.VPNs = map[string]*config.IPsecVPN{
			"vpn-a": {Name: "vpn-a", Gateway: "gw-one", IPsecPolicy: "ipsec-pol", BindInterface: "st0.0", PSK: config.NewSecret("secret-a")},
			"vpn-b": {Name: "vpn-b", Gateway: "gw-two", IPsecPolicy: "ipsec-pol", BindInterface: "st0.1", PSK: config.NewSecret("secret-b")},
		}
		logs := captureWarnLogs19498(t)
		// Force two distinct gateways onto the same connection key (simulating
		// a residual key collision reaching the #16676 belt).
		forcedKeys := map[string]string{
			"vpn-a": "shared-key",
			"vpn-b": "shared-key",
		}
		_, rendered, members, _, err := (&Manager{}).renderConfigMembersWithConnectionKeys(cfg, true, forcedKeys, nil)
		if err != nil {
			t.Fatalf("renderConfigMembersWithConnectionKeys: %v", err)
		}
		if !rendered["shared-key"] || !members["vpn-a"] || members["vpn-b"] {
			t.Fatalf("expected vpn-a rendered and vpn-b skipped; rendered=%v members=%v", rendered, members)
		}
		warnText := logs.String()
		if !strings.Contains(warnText, "rename the VPN or the gateway") || !strings.Contains(warnText, "#16676") {
			t.Fatalf("distinct-gateway key collision must preserve #16676 rename warning, got:\n%s", warnText)
		}
		if strings.Contains(warnText, "#19498") {
			t.Fatalf("distinct-gateway key collision must NOT emit #19498 warning, got:\n%s", warnText)
		}
	})
}
