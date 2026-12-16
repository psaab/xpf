package policymatch

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestMatchHostPatternParityWithRustCatalog_20110 pins #20110:
// Go policymatch's sni:/host: matcher must agree with userspace-dp/src/dpi/catalog.rs
// HostPattern::parse/matches on exact names, *.example.com (including apex),
// .example.com dotted suffix (including apex), *cdn* substrings, trailing dots,
// case folding, dot-boundary rejection, and invalid wildcard rejection.
func TestMatchHostPatternParityWithRustCatalog_20110(t *testing.T) {
	vectors := []struct {
		pattern string
		host    string
		want    bool
	}{
		// Exact match
		{"example.com", "example.com", true},
		{"EXAMPLE.COM.", "example.com", true},
		{"example.com", "sub.example.com", false},
		// *.suffix includes apex and subdomains at dot boundary only
		{"*.example.com", "example.com", true},
		{"*.example.com", "api.example.com", true},
		{"*.example.com", "a.b.example.com.", true},
		{"*.example.com", "API.EXAMPLE.COM", true},
		{"*.example.com", "badexample.com", false},
		// Leading dot suffix matches identically to *.suffix (including apex)
		{".example.com", "example.com", true},
		{".example.com", "www.example.com", true},
		{".example.com", "notexample.com", false},
		// *substring* matches anywhere case-insensitively
		{"*cdn*", "cdn.example.com", true},
		{"*cdn*", "edge-CDN-01.net", true},
		{"*cdn*", "static.example.org", false},
		// Edge cases and invalid patterns rejected just like HostPattern::parse
		{"*", "example.com", false},
		{"**", "example.com", false},
		{"foo*bar", "foobar", false},
		{"*a*b*", "axb", false},
		{"", "example.com", false},
		{"*.example.com", "", false},
	}

	for _, tc := range vectors {
		if got := matchHostPattern(tc.pattern, tc.host); got != tc.want {
			t.Errorf("matchHostPattern(%q, %q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
		}
	}

	// End-to-end policy simulation for apex (*.example.com), dotted suffix (.corp.net),
	// and substring (*cdn*) rules.
	cfg := &config.Config{}
	cfg.Services.ApplicationIdentification = true
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust"},
	}
	cfg.Security.DefaultPolicy = config.PolicyDeny
	cfg.Security.Policies = []*config.ZonePairPolicies{{
		FromZone: "trust",
		ToZone:   "untrust",
		Policies: []*config.Policy{
			{
				Name:   "allow-star-dot",
				Action: config.PolicyPermit,
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
					DynamicApplications:  []string{"sni:*.example.com"},
				},
			},
			{
				Name:   "allow-leading-dot",
				Action: config.PolicyPermit,
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
					DynamicApplications:  []string{"host:.corp.net"},
				},
			},
			{
				Name:   "deny-cdn-substr",
				Action: config.PolicyDeny,
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
					DynamicApplications:  []string{"sni:*cdn*"},
				},
			},
		},
	}}

	baseQ := Query{
		FromZone: "trust",
		ToZone:   "untrust",
		SrcIP:    net.ParseIP("10.0.0.1"),
		DstIP:    net.ParseIP("198.51.100.1"),
		Protocol: "tcp",
		DstPort:  PortPtr(443),
	}

	policyCases := []struct {
		dynApp     string
		wantPolicy string
		wantAction config.PolicyAction
		wantMatch  bool
	}{
		{"sni:example.com", "allow-star-dot", config.PolicyPermit, true},
		{"sni:sub.example.com", "allow-star-dot", config.PolicyPermit, true},
		{"host:corp.net", "allow-leading-dot", config.PolicyPermit, true},
		{"host:mail.corp.net", "allow-leading-dot", config.PolicyPermit, true},
		{"sni:edge-cdn-02.example.org", "deny-cdn-substr", config.PolicyDeny, true},
		{"sni:badexample.com", "", config.PolicyDeny, false},
	}

	for _, tc := range policyCases {
		q := baseQ
		q.DynamicApplication = tc.dynApp
		res := Match(cfg, q)
		if res.Matched != tc.wantMatch || res.PolicyName != tc.wantPolicy || res.Action != tc.wantAction {
			t.Errorf("Match(%q) = matched=%v policy=%q action=%v, want matched=%v policy=%q action=%v",
				tc.dynApp, res.Matched, res.PolicyName, res.Action, tc.wantMatch, tc.wantPolicy, tc.wantAction)
		}
	}

	// #20110 review fold: substring sni:/host: patterns MUST NOT falsely match
	// protocol-only tokens (junos:HTTP vs sni:*http* -> indeterminate),
	// unknown/none sentinels (unknown vs sni:*unk* -> no match), or configured
	// custom app names (corp-cdn vs sni:*cdn* -> not matched / indeterminate).
	cfgSub := &config.Config{}
	cfgSub.Services.ApplicationIdentification = true
	cfgSub.Services.AppID = &config.AppIDConfig{
		CustomApps: map[string]*config.AppIDCustomApp{
			"corp-cdn": {Name: "corp-cdn", Protocol: "tls", Category: "streaming"},
		},
	}
	cfgSub.Security.Zones = cfg.Security.Zones
	cfgSub.Security.DefaultPolicy = config.PolicyDeny

	makeSubCfg := func(dynPat string) *config.Config {
		c := *cfgSub
		c.Security.Policies = []*config.ZonePairPolicies{{
			FromZone: "trust",
			ToZone:   "untrust",
			Policies: []*config.Policy{{
				Name:   "sub-host-rule",
				Action: config.PolicyPermit,
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
					DynamicApplications:  []string{dynPat},
				},
			}},
		}}
		return &c
	}

	// 1. sni:*http* vs junos:HTTP -> DynamicAppIndeterminate (never definite match).
	qHTTP := baseQ
	qHTTP.DynamicApplication = "junos:HTTP"
	resHTTP := Match(makeSubCfg("sni:*http*"), qHTTP)
	if resHTTP.Matched || !resHTTP.DynamicAppIndeterminate {
		t.Fatalf("sni:*http* vs junos:HTTP = matched=%v indeterminate=%v, want matched=false indeterminate=true",
			resHTTP.Matched, resHTTP.DynamicAppIndeterminate)
	}

	// 2. sni:*unk* vs unknown -> definite no match (never matches sentinel).
	qUnk := baseQ
	qUnk.DynamicApplication = "unknown"
	resUnk := Match(makeSubCfg("sni:*unk*"), qUnk)
	if resUnk.Matched || resUnk.DynamicAppIndeterminate {
		t.Fatalf("sni:*unk* vs unknown = matched=%v indeterminate=%v, want matched=false indeterminate=false",
			resUnk.Matched, resUnk.DynamicAppIndeterminate)
	}

	// 3. sni:*cdn* vs custom app corp-cdn -> must NOT match as hostname (indeterminate).
	qCustomCDN := baseQ
	qCustomCDN.DynamicApplication = "corp-cdn"
	resCustomCDN := Match(makeSubCfg("sni:*cdn*"), qCustomCDN)
	if resCustomCDN.Matched || !resCustomCDN.DynamicAppIndeterminate {
		t.Fatalf("sni:*cdn* vs custom app corp-cdn = matched=%v indeterminate=%v, want matched=false indeterminate=true",
			resCustomCDN.Matched, resCustomCDN.DynamicAppIndeterminate)
	}
}
