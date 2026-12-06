package ipsec

import (
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19271: strongSwan's load_secret parses secrets.<id>.secret as ONE single
// value (never comma-split). VPNs sharing one named IKE gateway must agree on
// one effective PSK: differing effective PSKs are rejected at strict commit
// and skipped as a group by the tolerant render belt (never comma-joined),
// while unrelated gateways keep rendering and matching PSKs collapse to one
// valid secret.
func TestGatewayGroupPSKRender19271(t *testing.T) {
	m := &Manager{configDir: "/tmp", configPath: "/tmp/xpf.conf"}

	mkBase := func(polPSK string, polHex bool, vpns map[string]*config.IPsecVPN, extraGWs map[string]*config.IPsecGateway) *config.IPsecConfig {
		gws := map[string]*config.IPsecGateway{
			"gw": {Name: "gw", Address: "198.51.100.1", IKEPolicy: "ike-pol"},
		}
		for k, v := range extraGWs {
			gws[k] = v
		}
		return &config.IPsecConfig{
			Gateways: gws,
			IKEPolicies: map[string]*config.IKEPolicy{
				"ike-pol": {Name: "ike-pol", Proposals: []string{"ike-p1"}, PSK: config.NewSecret(polPSK), PSKHex: polHex},
			},
			IKEProposals: map[string]*config.IKEProposal{
				"ike-p1": {Name: "ike-p1", EncryptionAlg: "aes-256-cbc", AuthAlg: "hmac-sha-256-128", DHGroup: 14, AuthMethod: "pre-shared-keys"},
			},
			Policies: map[string]*config.IPsecPolicyDef{
				"ipsec-pol": {Name: "ipsec-pol", Proposals: []string{"prop1"}},
			},
			Proposals: map[string]*config.IPsecProposal{
				"prop1": {Name: "prop1", EncryptionAlg: "aes-256-cbc", AuthAlg: "hmac-sha-256-128"},
			},
			VPNs: vpns,
		}
	}

	t.Run("differing per-VPN PSKs skip conflicting gateway group and preserve unrelated gateway", func(t *testing.T) {
		cfg := mkBase("", false, map[string]*config.IPsecVPN{
			"vpn1": {Name: "vpn1", Gateway: "gw", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret("secret-one"),
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{"ts1": {Name: "ts1", LocalIP: "10.1.0.0/24", RemoteIP: "10.9.1.0/24"}}},
			"vpn2": {Name: "vpn2", Gateway: "gw", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret("secret-two"),
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{"ts2": {Name: "ts2", LocalIP: "10.2.0.0/24", RemoteIP: "10.9.2.0/24"}}},
			"vpn-ok": {Name: "vpn-ok", Gateway: "gw-ok", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret("healthy-secret"),
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{"ts3": {Name: "ts3", LocalIP: "10.3.0.0/24", RemoteIP: "10.9.3.0/24"}}},
		}, map[string]*config.IPsecGateway{
			"gw-ok": {Name: "gw-ok", Address: "198.51.100.2", IKEPolicy: "ike-pol"},
		})

		text, rendered, members, err := m.renderConfigMembers(cfg)
		if err != nil {
			t.Fatalf("renderConfigMembers: %v", err)
		}
		if rendered["gw"] || !rendered["gw-ok"] {
			t.Fatalf("rendered = %v, want only {gw-ok}\n%s", rendered, text)
		}
		if members["vpn1"] || members["vpn2"] || !members["vpn-ok"] {
			t.Fatalf("renderedMembers = %v, want only {vpn-ok}", members)
		}
		if strings.Contains(text, "secret-one,secret-two") || strings.Contains(text, "secret-two,secret-one") {
			t.Fatalf("must never render a comma-joined PSK:\n%s", text)
		}
		doc := parseSwanctlDoc(t, text)
		if got := doc.at(t, "connections").childNames(); !reflect.DeepEqual(got, []string{"gw-ok"}) {
			t.Fatalf("connections = %v, want [gw-ok]\n%s", got, text)
		}
		if got := doc.at(t, "secrets").childNames(); !reflect.DeepEqual(got, []string{"ike-gw-ok"}) {
			t.Fatalf("secrets = %v, want [ike-gw-ok]\n%s", got, text)
		}
		doc.at(t, "secrets", "ike-gw-ok").requireSetting(t, "secret", `"healthy-secret"`)

		// Projections must agree with the render belt.
		fullCfg := &config.Config{Security: config.SecurityConfig{IPsec: *cfg}}
		if got := ConnectionNamesForVPN(fullCfg); !reflect.DeepEqual(got, map[string]string{"vpn-ok": "gw-ok"}) {
			t.Errorf("ConnectionNamesForVPN = %v, want {vpn-ok: gw-ok}", got)
		}
		if got := RenderedVPNSet(fullCfg); !reflect.DeepEqual(got, map[string]bool{"vpn-ok": true}) {
			t.Errorf("RenderedVPNSet = %v, want {vpn-ok: true}", got)
		}
		if idx := BuildSANameIndex(cfg); len(idx.VPNs("gw")) != 0 || !reflect.DeepEqual(idx.VPNs("gw-ok"), []string{"vpn-ok"}) {
			t.Errorf("BuildSANameIndex gw=%v gw-ok=%v", idx.VPNs("gw"), idx.VPNs("gw-ok"))
		}
		loaded, err := ExpectedLoadedConns(fullCfg)
		if err != nil {
			t.Fatalf("ExpectedLoadedConns: %v", err)
		}
		if loaded["gw"] != nil || loaded["gw-ok"] == nil {
			t.Errorf("ExpectedLoadedConns = %+v, want only gw-ok", loaded)
		}
	})

	t.Run("per-VPN PSK override differing from ike-policy fallback skips gateway group", func(t *testing.T) {
		cfg := mkBase("policy-secret", false, map[string]*config.IPsecVPN{
			"vpn1": {Name: "vpn1", Gateway: "gw", IPsecPolicy: "ipsec-pol"},
			"vpn2": {Name: "vpn2", Gateway: "gw", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret("override-secret")},
		}, nil)
		text, rendered, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		if len(rendered) != 0 {
			t.Fatalf("rendered = %v, want empty\n%s", rendered, text)
		}
		if got := parseSwanctlDoc(t, text).at(t, "secrets").childNames(); len(got) != 0 {
			t.Fatalf("secrets = %v, want empty\n%s", got, text)
		}
	})

	t.Run("matching effective PSKs collapse to one valid secret", func(t *testing.T) {
		const junos9Blob = "$9$SpRrMLYgaZDirexdwgUDzFn9uO1RhlKW"
		const junos9Plain = "QZ1agnL21L"
		cases := []struct {
			name       string
			polPSK     string
			polHex     bool
			vpn1PSK    string
			vpn1Hex    bool
			vpn2PSK    string
			vpn2Hex    bool
			wantSecret string
		}{
			{
				name: "both inherit ike-policy ASCII", polPSK: "policy-ascii",
				wantSecret: `"policy-ascii"`,
			},
			{
				name: "both inherit ike-policy hex", polPSK: "61626364", polHex: true,
				wantSecret: "0x61626364",
			},
			{
				name: "per-VPN override matching ike-policy fallback", polPSK: "policy-ascii",
				vpn2PSK: "policy-ascii", wantSecret: `"policy-ascii"`,
			},
			{
				name:    "identical per-VPN hex differing only in hex case",
				vpn1PSK: "deadbeef", vpn1Hex: true, vpn2PSK: "DEADBEEF", vpn2Hex: true,
				wantSecret: "0xdeadbeef",
			},
			{
				name:    "junos $9$ matching sibling plaintext",
				vpn1PSK: junos9Blob, vpn2PSK: junos9Plain,
				wantSecret: `"` + junos9Plain + `"`,
			},
			{
				name:    "hexadecimal 61626364 and ascii abcd share raw bytes",
				vpn1PSK: "61626364", vpn1Hex: true, vpn2PSK: "abcd",
				wantSecret: "0x61626364",
			},
			{
				name:    "ascii abcd before hexadecimal 61626364 still prefers hex rendering",
				vpn1PSK: "abcd", vpn2PSK: "61626364", vpn2Hex: true,
				wantSecret: "0x61626364",
			},
			{
				name:    "identical ascii 0x stays base64-armored (#15991)",
				vpn1PSK: "0x61626364", vpn2PSK: "0x61626364",
				wantSecret: `"0sMHg2MTYyNjM2NA=="`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := mkBase(tc.polPSK, tc.polHex, map[string]*config.IPsecVPN{
					"vpn1": {Name: "vpn1", Gateway: "gw", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret(tc.vpn1PSK), PSKHex: tc.vpn1Hex},
					"vpn2": {Name: "vpn2", Gateway: "gw", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret(tc.vpn2PSK), PSKHex: tc.vpn2Hex},
				}, nil)
				text, rendered, err := m.renderConfig(cfg)
				if err != nil {
					t.Fatalf("renderConfig: %v", err)
				}
				if !rendered["gw"] {
					t.Fatalf("matching gateway group must render:\n%s", text)
				}
				doc := parseSwanctlDoc(t, text)
				if kids := doc.at(t, "connections", "gw", "children").childNames(); !reflect.DeepEqual(kids, []string{"vpn1", "vpn2"}) {
					t.Fatalf("children = %v, want [vpn1 vpn2]\n%s", kids, text)
				}
				doc.at(t, "secrets", "ike-gw").requireSetting(t, "secret", tc.wantSecret)
			})
		}
	})

	t.Run("healthy sibling survives when peer member is skipped for missing or malformed PSK (#14139/#15027/#15990)", func(t *testing.T) {
		cases := []struct {
			name   string
			badPSK string
			badHex bool
		}{
			{name: "missing PSK (#14139)", badPSK: ""},
			{name: "malformed hex (#15027)", badPSK: "zzz", badHex: true},
			{name: "malformed $9$ (#15990)", badPSK: "$9$garbage"},
			{name: "decode-to-empty $9$ (#15990)", badPSK: "$9$i"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := mkBase("", false, map[string]*config.IPsecVPN{
					"vpn-good": {Name: "vpn-good", Gateway: "gw", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret("good-secret")},
					"vpn-bad":  {Name: "vpn-bad", Gateway: "gw", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret(tc.badPSK), PSKHex: tc.badHex},
				}, nil)
				text, rendered, members, err := m.renderConfigMembers(cfg)
				if err != nil {
					t.Fatalf("renderConfigMembers: %v", err)
				}
				if !rendered["gw"] || !members["vpn-good"] || members["vpn-bad"] {
					t.Fatalf("rendered=%v members=%v, want only gw/vpn-good\n%s", rendered, members, text)
				}
				parseSwanctlDoc(t, text).at(t, "secrets", "ike-gw").requireSetting(t, "secret", `"good-secret"`)
			})
		}
	})

	t.Run("mismatched gateway group does not cause collateral skip of healthy overlapping gateway", func(t *testing.T) {
		cfg := mkBase("", false, map[string]*config.IPsecVPN{
			"vpn-a1": {Name: "vpn-a1", Gateway: "gw-a", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret("k1"),
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{"ts1": {Name: "ts1", LocalIP: "10.1.0.0/24", RemoteIP: "10.9.1.0/24"}}},
			"vpn-a2": {Name: "vpn-a2", Gateway: "gw-a", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret("k2"),
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{"ts2": {Name: "ts2", LocalIP: "10.2.0.0/24", RemoteIP: "10.9.2.0/24"}}},
			"vpn-b": {Name: "vpn-b", Gateway: "gw-b", IPsecPolicy: "ipsec-pol", PSK: config.NewSecret("k1"),
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{"ts3": {Name: "ts3", LocalIP: "10.3.0.0/24", RemoteIP: "10.9.3.0/24"}}},
		}, map[string]*config.IPsecGateway{
			"gw-a": {Name: "gw-a", Address: "198.51.100.1", IKEPolicy: "ike-pol"},
			"gw-b": {Name: "gw-b", Address: "198.51.100.1", IKEPolicy: "ike-pol"},
		})

		conflicts := config.IPsecPSKIdentityConflicts(cfg)
		if len(conflicts) != 1 || conflicts[0].Kind != "gateway-group-psk-mismatch" ||
			conflicts[0].Gateway != "gw-a" || !reflect.DeepEqual(conflicts[0].AffectedVPNs, []string{"vpn-a1", "vpn-a2"}) {
			t.Fatalf("conflicts = %+v, want sole gateway-group-psk-mismatch for gw-a [vpn-a1 vpn-a2]", conflicts)
		}

		text, rendered, members, err := m.renderConfigMembers(cfg)
		if err != nil {
			t.Fatalf("renderConfigMembers: %v", err)
		}
		if rendered["gw-a"] || !rendered["gw-b"] {
			t.Fatalf("rendered = %v, want only {gw-b}\n%s", rendered, text)
		}
		if members["vpn-a1"] || members["vpn-a2"] || !members["vpn-b"] {
			t.Fatalf("renderedMembers = %v, want only {vpn-b}", members)
		}
		doc := parseSwanctlDoc(t, text)
		if got := doc.at(t, "connections").childNames(); !reflect.DeepEqual(got, []string{"gw-b"}) {
			t.Fatalf("connections = %v, want [gw-b]\n%s", got, text)
		}
		if got := doc.at(t, "secrets").childNames(); !reflect.DeepEqual(got, []string{"ike-gw-b"}) {
			t.Fatalf("secrets = %v, want [ike-gw-b]\n%s", got, text)
		}
		doc.at(t, "secrets", "ike-gw-b").requireSetting(t, "secret", `"k1"`)

		fullCfg := &config.Config{Security: config.SecurityConfig{IPsec: *cfg}}
		if got := ConnectionNamesForVPN(fullCfg); !reflect.DeepEqual(got, map[string]string{"vpn-b": "gw-b"}) {
			t.Errorf("ConnectionNamesForVPN = %v, want {vpn-b: gw-b}", got)
		}
		if got := RenderedVPNSet(fullCfg); !reflect.DeepEqual(got, map[string]bool{"vpn-b": true}) {
			t.Errorf("RenderedVPNSet = %v, want {vpn-b: true}", got)
		}
		if idx := BuildSANameIndex(cfg); len(idx.VPNs("gw-a")) != 0 || !reflect.DeepEqual(idx.VPNs("gw-b"), []string{"vpn-b"}) {
			t.Errorf("BuildSANameIndex gw-a=%v gw-b=%v", idx.VPNs("gw-a"), idx.VPNs("gw-b"))
		}
		loaded, err := ExpectedLoadedConns(fullCfg)
		if err != nil {
			t.Fatalf("ExpectedLoadedConns: %v", err)
		}
		if loaded["gw-a"] != nil || loaded["gw-b"] == nil {
			t.Errorf("ExpectedLoadedConns = %+v, want only gw-b", loaded)
		}
	})

	t.Run("pubkey gateway with multiple VPNs emits no PSK secret even with leftover vpn.PSK fields", func(t *testing.T) {
		cfg := &config.IPsecConfig{
			Gateways: map[string]*config.IPsecGateway{
				"gw-cert": {Name: "gw-cert", Address: "198.51.100.1", IKEPolicy: "ike-cert", LocalCertificate: "GwCert"},
			},
			IKEPolicies: map[string]*config.IKEPolicy{
				"ike-cert": {Name: "ike-cert", Proposals: []string{"p1"}},
			},
			IKEProposals: map[string]*config.IKEProposal{
				"p1": {Name: "p1", EncryptionAlg: "aes-256-cbc", AuthAlg: "sha-256", DHGroup: 14, AuthMethod: "rsa-signatures"},
			},
			VPNs: map[string]*config.IPsecVPN{
				"vpn1": {Name: "vpn1", Gateway: "gw-cert", PSK: config.NewSecret("stale-one")},
				"vpn2": {Name: "vpn2", Gateway: "gw-cert", PSK: config.NewSecret("stale-two")},
			},
		}
		text, rendered, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		if !rendered["gw-cert"] {
			t.Fatalf("pubkey gateway must render:\n%s", text)
		}
		doc := parseSwanctlDoc(t, text)
		doc.hasNoSettingAnywhere(t, "secret")
	})
}
