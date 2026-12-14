package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCompileServicesTailscale(t *testing.T) {
	tree := parseSetCommands(t,
		"set services tailscale interface ts0",
		"set services tailscale hostname edge-gw",
		"set services tailscale auth-key-file /etc/xpf/ts-auth.key",
		"set services tailscale auth-key tskey-auth-super-secret-value",
		"set services tailscale state-dir /var/lib/xpf/tailscale",
		"set services tailscale login-server https://headscale.example.com",
		"set services tailscale control-protocol ts2021",
		"set services tailscale ephemeral",
		"set services tailscale advertise-routes 10.77.0.0/24",
		"set services tailscale advertise-routes fd00:77::/48",
		"set services tailscale advertise-exit-node",
		"set services tailscale accept-routes",
		"set services tailscale listen-port 41642",
		"set services tailscale transport-address 203.0.113.10",
		"set services tailscale transport-address6 2001:db8::10",
		"set services tailscale routing-instance vr-edge",
		"set services tailscale zone tailscale",
		"set services tailscale no-transport-checksum",
		"set services tailscale redundancy-group 1",
	)
	if err := SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate error = %v", err)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig error = %v", err)
	}
	tc := cfg.EffectiveTailscaleConfig()
	if tc == nil {
		t.Fatal("EffectiveTailscaleConfig() = nil")
	}
	if tc.Interface != "ts0" || tc.Hostname != "edge-gw" {
		t.Fatalf("interface/hostname = %q/%q, want ts0/edge-gw", tc.Interface, tc.Hostname)
	}
	if tc.AuthKeyFile != "/etc/xpf/ts-auth.key" {
		t.Fatalf("AuthKeyFile = %q", tc.AuthKeyFile)
	}
	if tc.AuthKey.Reveal() != "tskey-auth-super-secret-value" {
		t.Fatalf("AuthKey plaintext mismatch")
	}
	rawJSON, err := json.Marshal(tc)
	if err != nil {
		t.Fatalf("json.Marshal error = %v", err)
	}
	if strings.Contains(string(rawJSON), "tskey-auth-super-secret-value") {
		t.Fatalf("AuthKey leaked into JSON: %s", string(rawJSON))
	}
	if !tc.Ephemeral || !tc.AdvertiseExitNode || !tc.AcceptRoutes || !tc.NoTransportChecksum {
		t.Fatalf("boolean flags not preserved: %+v", tc)
	}
	if tc.ListenPort != 41642 || tc.RedundancyGroup != 1 {
		t.Fatalf("ListenPort=%d RG=%d", tc.ListenPort, tc.RedundancyGroup)
	}
	if tc.TransportAddress != "203.0.113.10" || tc.TransportAddress6 != "2001:db8::10" {
		t.Fatalf("transport addrs = %q / %q", tc.TransportAddress, tc.TransportAddress6)
	}
	if tc.RoutingInstance != "vr-edge" || tc.Zone != "tailscale" {
		t.Fatalf("ri=%q zone=%q", tc.RoutingInstance, tc.Zone)
	}
	if tc.ControlProtocol != "ts2021" {
		t.Fatalf("ControlProtocol = %q, want ts2021", tc.ControlProtocol)
	}
	pfxs := tc.EffectiveAdvertisePrefixes()
	if len(pfxs) != 4 {
		t.Fatalf("EffectiveAdvertisePrefixes() len = %d (%v), want 4 (2 routes + v4/v6 exit)", len(pfxs), pfxs)
	}
}

func TestCompileInterfaceTailscale(t *testing.T) {
	tree := parseSetCommands(t,
		"set interfaces ts0 tailscale login-server http://127.0.0.1:9911",
		"set interfaces ts0 tailscale ephemeral",
		"set interfaces ts0 tailscale advertise-routes 10.88.0.0/24",
		"set interfaces ts0 tailscale accept-routes",
		"set interfaces ts0 tailscale zone ts-zone",
	)
	if err := SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate error = %v", err)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig error = %v", err)
	}
	tc := cfg.EffectiveTailscaleConfig()
	if tc == nil {
		t.Fatal("EffectiveTailscaleConfig() = nil")
	}
	if tc.Interface != "ts0" || tc.Hostname != "ts0" {
		t.Fatalf("interface/hostname = %q/%q, want ts0/ts0", tc.Interface, tc.Hostname)
	}
	if tc.ListenPort != DefaultTailscaleListenPort {
		t.Fatalf("ListenPort = %d, want default %d", tc.ListenPort, DefaultTailscaleListenPort)
	}
}

func TestTailscaleSchemaValidationRejectsInvalid(t *testing.T) {
	cases := []string{
		"set services tailscale listen-port 0",
		"set services tailscale listen-port 70000",
		"set services tailscale advertise-routes not-a-cidr",
		"set services tailscale login-server ftp://bad.example.com",
		`set services tailscale login-server "https://user:secretpass@headscale.example.com"`,
		`set services tailscale login-server "https://headscale.example.com?token=secretquery"`,
		"set services tailscale transport-address 2001:db8::1",
		"set services tailscale transport-address6 192.0.2.1",
		"set services tailscale control-protocol bogus",
	}
	for _, line := range cases {
		tree := parseSetCommands(t, line)
		schemaErr := SchemaValidate(tree)
		_, compileErr := CompileConfig(tree)
		if schemaErr == nil && compileErr == nil {
			t.Errorf("expected schema or compile error for %q, got none", line)
		}
		for _, err := range []error{schemaErr, compileErr} {
			if err == nil {
				continue
			}
			if strings.Contains(err.Error(), "secretpass") || strings.Contains(err.Error(), "secretquery") {
				t.Errorf("error for %q leaked URL credential: %v", line, err)
			}
		}
	}
}

func TestTailscaleConfigMarshalJSONRedactsLoginServer(t *testing.T) {
	tc := TailscaleConfig{
		Interface:   "ts0",
		LoginServer: "https://admin:supersecret@headscale.example.com/path?token=leaked",
		AuthKey:     NewSecret("tskey-auth-secret"),
	}
	raw, err := json.Marshal(tc)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	s := string(raw)
	for _, forbidden := range []string{"supersecret", "leaked", "tskey-auth-secret"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("TailscaleConfig MarshalJSON leaked %q: %s", forbidden, s)
		}
	}
}
