package ipsec

import (
	"bytes"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func vpnCfg9495(names ...string) *config.IPsecConfig {
	cfg := &config.IPsecConfig{
		IKEPolicies: map[string]*config.IKEPolicy{
			"pol": {Name: "pol", Proposals: []string{"prop"}, PSK: config.NewSecret("secret-9495")},
		},
		IKEProposals: map[string]*config.IKEProposal{
			"prop": {Name: "prop", AuthMethod: "pre-shared-keys", EncryptionAlg: "aes-256-cbc", AuthAlg: "sha-256", DHGroup: 14},
		},
		Gateways: map[string]*config.IPsecGateway{
			"gw": {Name: "gw", Address: "192.0.2.1", IKEPolicy: "pol"},
		},
		VPNs: map[string]*config.IPsecVPN{},
	}
	for _, n := range names {
		cfg.VPNs[n] = &config.IPsecVPN{PSK: config.NewSecret("fixture-secret"), Name: n, Gateway: "gw"}
	}
	return cfg
}

// TestSectionBreakingNameIsSkippedAndTheFileStillLoads9495 is the render belt. A persisted or
// peer-synced VPN whose name breaks its section is skipped along with its secret, and the healthy
// tunnel beside it renders into a document that parses, with exactly that connection and that
// secret. Without the belt strongSwan discards EVERY tunnel in the file. Assertions go through
// the parsed document, not substrings of the render (#6824).
func TestSectionBreakingNameIsSkippedAndTheFileStillLoads9495(t *testing.T) {
	// #15024: both VPNs share gateway gw, so the surviving plain VPN renders
	// as child plain under the single gateway connection gw / ike-gw secret;
	// the hostile member is skipped, so gw carries exactly that one child.
	for _, hostile := range []string{"evil } # {", "a.b", `a"b`, "a:b", "x { children { p { mode = transport } } } y", "include"} {
		doc := parseSwanctlDoc(t, New().generateConfig(vpnCfg9495("plain", hostile)))
		if got := doc.at(t, "connections").childNames(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Errorf("hostile name %q: connections = %v, want only [gw]", hostile, got)
		}
		if got := doc.at(t, "connections", "gw", "children").childNames(); !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("hostile name %q: gw children = %v, want only [plain]", hostile, got)
		}
		if got := doc.at(t, "secrets").childNames(); !reflect.DeepEqual(got, []string{"ike-gw"}) {
			t.Errorf("hostile name %q: secrets = %v, want only [ike-gw]", hostile, got)
		}
		doc.hasNoValueSubstringAnywhere(t, "transport")
	}
}

// TestReservedIncludeKeywordSkippedAndSiblingsSurvive19435 pins the #19435 render belt for all
// shapes involving exact lowercase "include": a defined IKE gateway named "include", an inline
// VPN named "include", a selector-less VPN named "include" on a healthy gateway, and a
// multi-selector VPN named "include" (skipped fail-closed by the belt). In each case the
// offending tunnel is skipped (excluded from rendered connection/member sets and
// BuildSANameIndex) while sibling tunnels render cleanly, appear in BuildSANameIndex, and parse
// through parseSwanctlDoc.
func TestReservedIncludeKeywordSkippedAndSiblingsSurvive19435(t *testing.T) {
	t.Run("gateway named include skipped beside healthy gateway", func(t *testing.T) {
		cfg := vpnCfg9495("plain")
		cfg.Gateways["include"] = &config.IPsecGateway{Name: "include", Address: "192.0.2.2", IKEPolicy: "pol"}
		cfg.VPNs["bad-vpn"] = &config.IPsecVPN{Name: "bad-vpn", Gateway: "include", PSK: config.NewSecret("secret-9495")}

		raw, rendered, members, err := New().renderConfigMembers(cfg)
		if err != nil {
			t.Fatalf("renderConfigMembers: %v", err)
		}
		doc := parseSwanctlDoc(t, raw)
		if got := doc.at(t, "connections").childNames(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Errorf("connections = %v, want only [gw]", got)
		}
		if got := doc.at(t, "connections", "gw", "children").childNames(); !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("gw children = %v, want only [plain]", got)
		}
		if got := doc.at(t, "secrets").childNames(); !reflect.DeepEqual(got, []string{"ike-gw"}) {
			t.Errorf("secrets = %v, want only [ike-gw]", got)
		}
		if rendered["include"] || !rendered["gw"] {
			t.Errorf("rendered = %v, want gw=true and include=false", rendered)
		}
		if members["bad-vpn"] || !members["plain"] {
			t.Errorf("renderedMembers = %v, want plain=true and bad-vpn=false", members)
		}
		idx := BuildSANameIndex(cfg)
		if _, leaked := idx["include"]; leaked {
			t.Errorf("BuildSANameIndex leaked skipped gateway 'include': %v", idx)
		}
		if _, leaked := idx["bad-vpn"]; leaked {
			t.Errorf("BuildSANameIndex leaked skipped VPN 'bad-vpn': %v", idx)
		}
		if got := idx["gw"]; !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("BuildSANameIndex[gw] = %v, want [plain]", got)
		}
		if got := idx["plain"]; !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("BuildSANameIndex[plain] = %v, want [plain]", got)
		}
	})

	t.Run("inline VPN named include skipped beside healthy inline VPN", func(t *testing.T) {
		cfg := &config.IPsecConfig{
			VPNs: map[string]*config.IPsecVPN{
				"plain":   {Name: "plain", Gateway: "192.0.2.1", PSK: config.NewSecret("secret-plain")},
				"include": {Name: "include", Gateway: "192.0.2.2", PSK: config.NewSecret("secret-include")},
			},
		}
		raw, rendered, members, err := New().renderConfigMembers(cfg)
		if err != nil {
			t.Fatalf("renderConfigMembers: %v", err)
		}
		doc := parseSwanctlDoc(t, raw)
		if got := doc.at(t, "connections").childNames(); !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("connections = %v, want only [plain]", got)
		}
		if got := doc.at(t, "connections", "plain", "children").childNames(); !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("plain children = %v, want only [plain]", got)
		}
		if got := doc.at(t, "secrets").childNames(); !reflect.DeepEqual(got, []string{"ike-plain"}) {
			t.Errorf("secrets = %v, want only [ike-plain]", got)
		}
		if rendered["include"] || !rendered["plain"] {
			t.Errorf("rendered = %v, want plain=true and include=false", rendered)
		}
		if members["include"] || !members["plain"] {
			t.Errorf("renderedMembers = %v, want plain=true and include=false", members)
		}
		idx := BuildSANameIndex(cfg)
		if _, leaked := idx["include"]; leaked {
			t.Errorf("BuildSANameIndex leaked skipped inline VPN 'include': %v", idx)
		}
		if got := idx["plain"]; !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("BuildSANameIndex[plain] = %v, want [plain]", got)
		}
	})

	t.Run("selector-less VPN named include on healthy gateway skipped beside plain", func(t *testing.T) {
		cfg := vpnCfg9495("plain", "include")

		raw, rendered, members, err := New().renderConfigMembers(cfg)
		if err != nil {
			t.Fatalf("renderConfigMembers: %v", err)
		}
		doc := parseSwanctlDoc(t, raw)
		if got := doc.at(t, "connections").childNames(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Errorf("connections = %v, want only [gw]", got)
		}
		if got := doc.at(t, "connections", "gw", "children").childNames(); !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("gw children = %v, want only [plain]", got)
		}
		if got := doc.at(t, "secrets").childNames(); !reflect.DeepEqual(got, []string{"ike-gw"}) {
			t.Errorf("secrets = %v, want only [ike-gw]", got)
		}
		if !rendered["gw"] || rendered["include"] {
			t.Errorf("rendered = %v, want gw=true and include=false", rendered)
		}
		if members["include"] || !members["plain"] {
			t.Errorf("renderedMembers = %v, want plain=true and include=false", members)
		}
		idx := BuildSANameIndex(cfg)
		if _, leaked := idx["include"]; leaked {
			t.Errorf("BuildSANameIndex leaked skipped VPN 'include': %v", idx)
		}
		if got := idx["gw"]; !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("BuildSANameIndex[gw] = %v, want [plain]", got)
		}
		if got := idx["plain"]; !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("BuildSANameIndex[plain] = %v, want [plain]", got)
		}
	})

	t.Run("multi-selector VPN named include on healthy gateway skipped fail-closed beside plain", func(t *testing.T) {
		cfg := vpnCfg9495("plain", "include")
		cfg.VPNs["include"].TrafficSelectors = map[string]*config.IPsecTrafficSelector{
			"ts1": {Name: "ts1", LocalIP: "10.0.1.0/24", RemoteIP: "10.0.2.0/24"},
			"ts2": {Name: "ts2", LocalIP: "10.0.3.0/24", RemoteIP: "10.0.4.0/24"},
		}

		raw, rendered, members, err := New().renderConfigMembers(cfg)
		if err != nil {
			t.Fatalf("renderConfigMembers: %v", err)
		}
		doc := parseSwanctlDoc(t, raw)
		if got := doc.at(t, "connections").childNames(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Errorf("connections = %v, want only [gw]", got)
		}
		if got := doc.at(t, "connections", "gw", "children").childNames(); !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("gw children = %v, want only [plain]", got)
		}
		if got := doc.at(t, "secrets").childNames(); !reflect.DeepEqual(got, []string{"ike-gw"}) {
			t.Errorf("secrets = %v, want only [ike-gw]", got)
		}
		if !rendered["gw"] || rendered["include"] {
			t.Errorf("rendered = %v, want gw=true and include=false", rendered)
		}
		if members["include"] || !members["plain"] {
			t.Errorf("renderedMembers = %v, want plain=true and include=false", members)
		}
		idx := BuildSANameIndex(cfg)
		for _, leakedKey := range []string{"include", "include-ts1", "include-ts2"} {
			if _, leaked := idx[leakedKey]; leaked {
				t.Errorf("BuildSANameIndex leaked skipped multi-selector VPN child %q: %v", leakedKey, idx)
			}
		}
		if got := idx["gw"]; !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("BuildSANameIndex[gw] = %v, want [plain]", got)
		}
		if got := idx["plain"]; !reflect.DeepEqual(got, []string{"plain"}) {
			t.Errorf("BuildSANameIndex[plain] = %v, want [plain]", got)
		}
	})

	t.Run("case variant INCLUDE and prefixed include-vpn still render", func(t *testing.T) {
		cfg := vpnCfg9495("include-vpn")
		cfg.Gateways["INCLUDE"] = &config.IPsecGateway{Name: "INCLUDE", Address: "192.0.2.3", IKEPolicy: "pol"}
		cfg.VPNs["ok-vpn"] = &config.IPsecVPN{Name: "ok-vpn", Gateway: "INCLUDE", PSK: config.NewSecret("secret-9495")}

		doc := parseSwanctlDoc(t, New().generateConfig(cfg))
		if got := doc.at(t, "connections").childNames(); !reflect.DeepEqual(got, []string{"INCLUDE", "gw"}) {
			t.Errorf("connections = %v, want [INCLUDE gw]", got)
		}
		doc.at(t, "connections", "gw", "children", "include-vpn")
		doc.at(t, "connections", "INCLUDE", "children", "ok-vpn")
	})
}

// TestReservedIncludeSkipEmitsTargetedWarning19435 verifies that the render belt in
// renderConfigMembersWithConnectionKeys emits the dedicated #19435 reserved-keyword warning
// (identifying both vpn and connection) when either the VPN name or gateway connection key is
// exact lowercase "include", and emits the #9495 character-breaking warning (naming VPN or
// gateway) for non-reserved section-breaking names.
func TestReservedIncludeSkipEmitsTargetedWarning19435(t *testing.T) {
	runWithLog := func(t *testing.T, cfg *config.IPsecConfig) string {
		t.Helper()
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		t.Cleanup(func() { slog.SetDefault(prev) })
		_ = New().generateConfig(cfg)
		return buf.String()
	}

	t.Run("reserved gateway connKey emits #19435 warning", func(t *testing.T) {
		cfg := vpnCfg9495("plain")
		cfg.Gateways["include"] = &config.IPsecGateway{Name: "include", Address: "192.0.2.2", IKEPolicy: "pol"}
		cfg.VPNs["bad-vpn"] = &config.IPsecVPN{Name: "bad-vpn", Gateway: "include", PSK: config.NewSecret("secret-9495")}

		logs := runWithLog(t, cfg)
		for _, want := range []string{"reserved strongSwan settings lexer keyword", "(#19435)", "vpn=bad-vpn", "connection=include"} {
			if !strings.Contains(logs, want) {
				t.Errorf("expected log containing %q, got:\n%s", want, logs)
			}
		}
		if strings.Contains(logs, "(#9495)") {
			t.Errorf("reserved gateway skip should emit #19435 warning, not #9495 punctuation warning:\n%s", logs)
		}
	})

	t.Run("reserved VPN name on healthy gateway emits #19435 warning", func(t *testing.T) {
		cfg := vpnCfg9495("plain", "include")

		logs := runWithLog(t, cfg)
		for _, want := range []string{"reserved strongSwan settings lexer keyword", "(#19435)", "vpn=include", "connection=gw"} {
			if !strings.Contains(logs, want) {
				t.Errorf("expected log containing %q, got:\n%s", want, logs)
			}
		}
		if strings.Contains(logs, "(#9495)") {
			t.Errorf("reserved VPN skip should emit #19435 warning, not #9495 punctuation warning:\n%s", logs)
		}
	})

	t.Run("non-reserved breaking gateway name emits #9495 VPN-or-gateway warning", func(t *testing.T) {
		cfg := vpnCfg9495("plain")
		cfg.Gateways["gw.dot"] = &config.IPsecGateway{Name: "gw.dot", Address: "192.0.2.2", IKEPolicy: "pol"}
		cfg.VPNs["bad-vpn"] = &config.IPsecVPN{Name: "bad-vpn", Gateway: "gw.dot", PSK: config.NewSecret("secret-9495")}

		logs := runWithLog(t, cfg)
		for _, want := range []string{"VPN or gateway name would break", "(#9495)", "vpn=bad-vpn", "connection=gw.dot"} {
			if !strings.Contains(logs, want) {
				t.Errorf("expected log containing %q, got:\n%s", want, logs)
			}
		}
		if strings.Contains(logs, "(#19435)") {
			t.Errorf("non-reserved breaking gateway should emit #9495 warning, not #19435:\n%s", logs)
		}
	})
}

// TestLoadsTodayNameStillRenders9495: the belt is narrower than the commit allowlist. A name that
// loaded verbatim in the measurement ('/' here) is refused at commit, but still renders when
// persisted, so an upgrade does not take down a working tunnel.
func TestLoadsTodayNameStillRenders9495(t *testing.T) {
	// #15024: a/b is a child of the gateway connection gw, not a connection.
	doc := parseSwanctlDoc(t, New().generateConfig(vpnCfg9495("a/b")))
	doc.at(t, "connections", "gw", "children", "a/b")
	doc.at(t, "secrets", "ike-gw")
}
