package policymatch

import (
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
)

// TestDynamicAppUsesSharedAppIDCatalogAndCustomProtoFallback_20111 pins #20111:
//  1. Every built-in L7 protocol in appid.BuiltinL7Protocols (including all 10
//     #19812 additions: mqtt, kafka, smb/smb2/cifs, ldap, sip, rtmp, stun,
//     snmp, grpc, doh) and every alias canonicalizes and resolves its category
//     through the single pkg/appid catalog SSOT.
//  2. Policy simulation matches alias pairs such as junos:SIP vs sip and
//     junos:SMB vs smb2/cifs identically to userspace-dp/src/policy_dpi.rs.
//  3. Custom apps default to "custom" when Category is omitted, honor explicit
//     Category when set, AND retain base-protocol matching for both
//     dynamic-application and application-category rules.
func TestDynamicAppUsesSharedAppIDCatalogAndCustomProtoFallback_20111(t *testing.T) {
	// 1. Drift guard: every BuiltinL7Protocols entry and alias resolves cleanly.
	if len(appid.BuiltinL7Protocols) < 23 {
		t.Fatalf("expected >= 23 builtin L7 protocols, got %d", len(appid.BuiltinL7Protocols))
	}
	for _, p := range appid.BuiltinL7Protocols {
		forms := []string{p.Key, p.Name, "junos-" + p.Key, strings.ToUpper(p.Key)}
		for _, alias := range p.Aliases {
			forms = append(forms, alias, "junos:"+alias, "junos-"+alias)
		}
		for _, form := range forms {
			if got := canonicalL7Proto(form); got != p.Key {
				t.Errorf("canonicalL7Proto(%q) = %q, want %q", form, got, p.Key)
			}
			cats := resolveDynamicAppCategories(nil, form)
			if len(cats) != 1 || cats[0] != p.Category {
				t.Errorf("resolveDynamicAppCategories(nil, %q) = %v, want [%q]", form, cats, p.Category)
			}
		}
	}

	// 2. Policy simulation across newly added protocols, aliases, and custom apps.
	cfg := &config.Config{}
	cfg.Services.ApplicationIdentification = true
	cfg.Services.AppID = &config.AppIDConfig{
		CustomApps: map[string]*config.AppIDCustomApp{
			"corp-pbx": {
				Name:     "corp-pbx",
				Protocol: "sip", // omitted Category -> defaults to "custom", base proto -> "sip" / "voip"
			},
			"corp-drive": {
				Name:     "corp-drive",
				Protocol: "smb",
				Category: "internal-storage",
			},
			"corp-misc": {
				Name:     "corp-misc",
				Protocol: "tcp", // L4-only hint -> default category "custom", no L7 base proto
			},
		},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust"},
	}
	cfg.Security.DefaultPolicy = config.PolicyDeny

	makeCfg := func(pol *config.Policy) *config.Config {
		c := *cfg
		c.Security.Policies = []*config.ZonePairPolicies{{
			FromZone: "trust",
			ToZone:   "untrust",
			Policies: []*config.Policy{pol},
		}}
		return &c
	}
	baseQ := Query{
		FromZone: "trust",
		ToZone:   "untrust",
		SrcIP:    net.ParseIP("10.1.0.1"),
		DstIP:    net.ParseIP("198.51.100.10"),
		Protocol: "tcp",
		DstPort:  PortPtr(5060),
	}

	cases := []struct {
		name      string
		dynApps   []string
		appCats   []string
		qApp      string
		wantMatch bool
	}{
		{name: "junos_sip_vs_sip", dynApps: []string{"junos:SIP"}, qApp: "sip", wantMatch: true},
		{name: "junos_smb_vs_smb2", dynApps: []string{"junos:SMB"}, qApp: "smb2", wantMatch: true},
		{name: "junos_smb_vs_cifs", dynApps: []string{"junos:SMB"}, qApp: "cifs", wantMatch: true},
		{name: "grpc_category_web", appCats: []string{"web"}, qApp: "junos:GRPC", wantMatch: true},
		{name: "doh_category_infra", appCats: []string{"infrastructure"}, qApp: "doh", wantMatch: true},
		{name: "mqtt_category_iot", appCats: []string{"iot"}, qApp: "mqtt", wantMatch: true},
		{name: "kafka_category_messaging", appCats: []string{"messaging"}, qApp: "kafka", wantMatch: true},
		{name: "ldap_category_directory", appCats: []string{"directory"}, qApp: "ldap", wantMatch: true},
		{name: "rtmp_category_media", appCats: []string{"media"}, qApp: "rtmp", wantMatch: true},
		{name: "stun_category_voip", appCats: []string{"voip"}, qApp: "stun", wantMatch: true},
		{name: "snmp_category_infra", appCats: []string{"infrastructure"}, qApp: "snmp", wantMatch: true},
		// Custom app without explicit category -> matches "custom", its base proto "junos:SIP", and base category "voip".
		{name: "custom_default_category", appCats: []string{"custom"}, qApp: "corp-pbx", wantMatch: true},
		{name: "custom_base_proto_category", appCats: []string{"voip"}, qApp: "corp-pbx", wantMatch: true},
		{name: "custom_base_proto_dynapp", dynApps: []string{"junos:SIP"}, qApp: "corp-pbx", wantMatch: true},
		{name: "custom_wrong_category", appCats: []string{"mail"}, qApp: "corp-pbx", wantMatch: false},
		// Custom app with explicit category + base proto -> matches explicit category AND base category, NOT "custom".
		{name: "custom_explicit_category", appCats: []string{"internal-storage"}, qApp: "corp-drive", wantMatch: true},
		{name: "custom_explicit_base_category", appCats: []string{"file-sharing"}, qApp: "corp-drive", wantMatch: true},
		{name: "custom_explicit_not_default_custom", appCats: []string{"custom"}, qApp: "corp-drive", wantMatch: false},
		{name: "custom_explicit_base_dynapp", dynApps: []string{"cifs"}, qApp: "corp-drive", wantMatch: true},
		// Custom app with L4-only protocol hint -> matches "custom", not "voip".
		{name: "custom_l4_default_category", appCats: []string{"custom"}, qApp: "corp-misc", wantMatch: true},
		{name: "custom_l4_wrong_category", appCats: []string{"voip"}, qApp: "corp-misc", wantMatch: false},
	}

	for _, tc := range cases {
		pol := &config.Policy{
			Name:   tc.name,
			Action: config.PolicyPermit,
			Match: config.PolicyMatch{
				SourceAddresses:       []string{"any"},
				DestinationAddresses:  []string{"any"},
				Applications:          []string{"any"},
				DynamicApplications:   tc.dynApps,
				ApplicationCategories: tc.appCats,
			},
		}
		q := baseQ
		q.DynamicApplication = tc.qApp
		res := Match(makeCfg(pol), q)
		if res.Matched != tc.wantMatch || res.DynamicAppIndeterminate {
			t.Errorf("%s: matched=%v indeterminate=%v, want matched=%v indeterminate=false",
				tc.name, res.Matched, res.DynamicAppIndeterminate, tc.wantMatch)
		}
	}
}
