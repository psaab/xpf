package policymatch

import (
	"fmt"
	"iter"
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
)

func TestCrossTierShadowingSingleInventoryBuild20788(t *testing.T) {
	zpol := func(name string, action config.PolicyAction) *config.Policy {
		return &config.Policy{
			Name:   name,
			Action: action,
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"any"},
				DestinationAddresses: []string{"any"},
				Applications:         []string{"any"},
			},
		}
	}
	cfg := &config.Config{}
	cfg.Security.Zones = make(map[string]*config.ZoneConfig, 65)
	fromZones := make([]string, 0, 32)
	toZones := make([]string, 0, 32)
	for i := 0; i < 32; i++ {
		fz := fmt.Sprintf("src-%02d", i)
		tz := fmt.Sprintf("dst-%02d", i)
		cfg.Security.Zones[fz] = &config.ZoneConfig{Name: fz}
		cfg.Security.Zones[tz] = &config.ZoneConfig{Name: tz}
		fromZones = append(fromZones, fz)
		toZones = append(toZones, tz)
	}
	// Functional (host-only) zone should be excluded from transit pairs.
	cfg.Security.Zones["mgmt-host"] = &config.ZoneConfig{Name: "mgmt-host", Functional: true}

	cfg.Security.Policies = []*config.ZonePairPolicies{
		{FromZone: "any", ToZone: "any", Policies: []*config.Policy{zpol("catch-all-permit", config.PolicyPermit)}},
		{FromZone: "src-00", ToZone: "dst-00", Policies: []*config.Policy{zpol("exact-deny", config.PolicyDeny)}},
	}
	cfg.Security.GlobalPolicies = []*config.Policy{
		{
			Name:   "scoped-32x32",
			Action: config.PolicyPermit,
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"any"},
				DestinationAddresses: []string{"any"},
				Applications:         []string{"any"},
				FromZones:            fromZones,
				ToZones:              toZones,
			},
		},
		{
			Name:   "unscoped-global",
			Action: config.PolicyPermit,
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"any"},
				DestinationAddresses: []string{"any"},
				Applications:         []string{"any"},
				FromZones:            []string{"any"},
				ToZones:              []string{"any"},
			},
		},
		{
			Name:   "host-inbound-global",
			Action: config.PolicyPermit,
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"any"},
				DestinationAddresses: []string{"any"},
				Applications:         []string{"any"},
				FromZones:            []string{"src-00"},
				ToZones:              []string{JunosHostZone},
			},
		},
	}

	builds := 0
	baseSrc := ConfigZonePairStanzas(cfg)
	countingSrc := iter.Seq[ZonePairStanza](func(yield func(ZonePairStanza) bool) {
		builds++
		for st := range baseSrc {
			if !yield(st) {
				return
			}
		}
	})

	findings := analyzeCrossTierGlobalShadowingWithSource(cfg, countingSrc, nil)
	if builds != 1 {
		t.Fatalf("expected exactly 1 inventory build across 32x32 pairs, got %d", builds)
	}
	joined := strings.Join(findings, "\n")
	if !strings.Contains(joined, `policy "scoped-32x32" is SHADOWED`) {
		t.Fatalf("expected scoped-32x32 SHADOWED finding, got:\n%s", joined)
	}
	if !strings.Contains(joined, `"exact-deny"`) {
		t.Fatalf("expected exact-deny witness for scoped-32x32, got:\n%s", joined)
	}
	if strings.Contains(joined, "unscoped-global") || strings.Contains(joined, "host-inbound-global") {
		t.Fatalf("unscoped and host-inbound globals must not be flagged:\n%s", joined)
	}

	// Compare parity against public AnalyzePolicyShadowing.
	pubJoined := strings.Join(AnalyzePolicyShadowing(cfg), "\n")
	if pubJoined != joined {
		t.Fatalf("public findings diverged from instrumented source:\nwant:\n%s\ngot:\n%s", joined, pubJoined)
	}
}

func TestCrossTierShadowingMixedActionWitnessDeterministic20850(t *testing.T) {
	zpol := func(name string, action config.PolicyAction) *config.Policy {
		return &config.Policy{
			Name:   name,
			Action: action,
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"any"},
				DestinationAddresses: []string{"any"},
				Applications:         []string{"any"},
			},
		}
	}

	buildCfg := func(reverse bool) *config.Config {
		cfg := &config.Config{}
		cfg.Security.Zones = map[string]*config.ZoneConfig{
			"alpha": {Name: "alpha"},
			"beta":  {Name: "beta"},
			"dst":   {Name: "dst"},
		}
		pAlpha := &config.ZonePairPolicies{
			FromZone: "alpha", ToZone: "dst",
			Policies: []*config.Policy{zpol("same-permit-alpha", config.PolicyPermit)},
		}
		pBeta := &config.ZonePairPolicies{
			FromZone: "beta", ToZone: "dst",
			Policies: []*config.Policy{zpol("diff-deny-beta", config.PolicyDeny)},
		}
		if reverse {
			cfg.Security.Policies = []*config.ZonePairPolicies{pBeta, pAlpha}
		} else {
			cfg.Security.Policies = []*config.ZonePairPolicies{pAlpha, pBeta}
		}
		fromOrder := []string{"alpha", "beta"}
		if reverse {
			fromOrder = []string{"beta", "alpha"}
		}
		cfg.Security.GlobalPolicies = []*config.Policy{
			{
				Name:   "mixed-global",
				Action: config.PolicyPermit,
				Match: config.PolicyMatch{
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
					FromZones:            fromOrder,
					ToZones:              []string{"dst"},
				},
			},
		}
		return cfg
	}

	for _, reverse := range []bool{false, true} {
		cfg := buildCfg(reverse)
		for iter := 0; iter < 32; iter++ {
			joined := strings.Join(AnalyzePolicyShadowing(cfg), "\n")
			if !strings.Contains(joined, `policy "mixed-global" is SHADOWED`) {
				t.Fatalf("reverse=%v: expected SHADOWED, got:\n%s", reverse, joined)
			}
			if !strings.Contains(joined, `"diff-deny-beta"`) {
				t.Fatalf("reverse=%v: SHADOWED must cite differing-action witness diff-deny-beta, got:\n%s", reverse, joined)
			}
			if strings.Contains(joined, `"same-permit-alpha"`) {
				t.Fatalf("reverse=%v: SHADOWED must not cite same-action rule same-permit-alpha, got:\n%s", reverse, joined)
			}
			if !strings.Contains(joined, "beta->dst") {
				t.Fatalf("reverse=%v: mixed SHADOWED must name differing-action pair beta->dst, got:\n%s", reverse, joined)
			}
		}
	}

	// All-same REDUNDANT control.
	sameCfg := &config.Config{}
	sameCfg.Security.Zones = map[string]*config.ZoneConfig{
		"alpha": {Name: "alpha"}, "beta": {Name: "beta"}, "dst": {Name: "dst"},
	}
	sameCfg.Security.Policies = []*config.ZonePairPolicies{
		{FromZone: "alpha", ToZone: "dst", Policies: []*config.Policy{zpol("permit-alpha", config.PolicyPermit)}},
		{FromZone: "beta", ToZone: "dst", Policies: []*config.Policy{zpol("permit-beta", config.PolicyPermit)}},
	}
	sameCfg.Security.GlobalPolicies = []*config.Policy{
		{
			Name:   "all-same-global",
			Action: config.PolicyPermit,
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"any"},
				DestinationAddresses: []string{"any"},
				Applications:         []string{"any"},
				FromZones:            []string{"alpha", "beta"},
				ToZones:              []string{"dst"},
			},
		},
	}
	sameJoined := strings.Join(AnalyzePolicyShadowing(sameCfg), "\n")
	if !strings.Contains(sameJoined, `policy "all-same-global" is REDUNDANT`) {
		t.Fatalf("expected REDUNDANT for all-same coverage, got:\n%s", sameJoined)
	}
}

func TestDynamicAppMatchMemoizesCustomCatalog20916(t *testing.T) {
	orig := customL7AssignmentsFn
	builds := 0
	customL7AssignmentsFn = func(cfg *config.Config) []appid.CustomAppAssignment {
		builds++
		return orig(cfg)
	}
	t.Cleanup(func() { customL7AssignmentsFn = orig })

	cfg := &config.Config{}
	cfg.Services.ApplicationIdentification = true
	cfg.Services.AppID = &config.AppIDConfig{
		CustomApps: make(map[string]*config.AppIDCustomApp, 40),
	}
	for i := 0; i < 39; i++ {
		name := fmt.Sprintf("custom-app-%02d", i)
		cfg.Services.AppID.CustomApps[name] = &config.AppIDCustomApp{
			Name:     name,
			Protocol: "tls",
			Category: "enterprise",
		}
	}
	cfg.Services.AppID.CustomApps["corp-custom"] = &config.AppIDCustomApp{
		Name:     "corp-custom",
		Protocol: "tls",
		Category: "corp-cat",
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust"},
	}

	missTokens := []string{"junos:HTTP", "junos:DNS", "junos:SSH", "junos:BGP", "junos:SMTP", "junos:REDIS", "junos:MYSQL", "junos:MQTT"}
	rules := make([]*config.Policy, 0, 22)
	for i := 0; i < 20; i++ {
		rules = append(rules, &config.Policy{
			Name:   fmt.Sprintf("miss-rule-%02d", i),
			Action: config.PolicyDeny,
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"any"},
				DestinationAddresses: []string{"any"},
				Applications:         []string{"any"},
				DynamicApplications:  missTokens,
			},
		})
	}
	rules = append(rules, &config.Policy{
		Name:   "hit-base-tls",
		Action: config.PolicyPermit,
		Match: config.PolicyMatch{
			SourceAddresses:      []string{"any"},
			DestinationAddresses: []string{"any"},
			Applications:         []string{"any"},
			DynamicApplications:  []string{"https"},
		},
	})
	cfg.Security.Policies = []*config.ZonePairPolicies{
		{FromZone: "trust", ToZone: "untrust", Policies: rules},
	}

	res := Match(cfg, Query{
		FromZone:           "trust",
		ToZone:             "untrust",
		SrcIP:              net.ParseIP("10.0.0.1"),
		DstIP:              net.ParseIP("10.0.0.2"),
		Protocol:           "tcp",
		SrcPort:            PortPtr(50000),
		DstPort:            PortPtr(443),
		DynamicApplication: "corp-custom",
	})
	if !res.Matched || res.PolicyName != "hit-base-tls" {
		t.Fatalf("expected hit-base-tls match via alias https->tls, got %+v", res)
	}
	if builds != 1 {
		t.Fatalf("expected O(1) CustomL7Assignments build per Match across 20x8 misses, got %d", builds)
	}

	// Category-only selector control.
	builds = 0
	catCfg := &config.Config{}
	catCfg.Services = cfg.Services
	catCfg.Security.Zones = cfg.Security.Zones
	catCfg.Security.Policies = []*config.ZonePairPolicies{
		{
			FromZone: "trust",
			ToZone:   "untrust",
			Policies: []*config.Policy{
				{
					Name:   "miss-cat",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:       []string{"any"},
						DestinationAddresses:  []string{"any"},
						Applications:          []string{"any"},
						ApplicationCategories: []string{"voip", "mail"},
					},
				},
				{
					Name:   "hit-cat",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:       []string{"any"},
						DestinationAddresses:  []string{"any"},
						Applications:          []string{"any"},
						ApplicationCategories: []string{"corp-cat"},
					},
				},
			},
		},
	}
	catRes := Match(catCfg, Query{
		FromZone:           "trust",
		ToZone:             "untrust",
		SrcIP:              net.ParseIP("10.0.0.1"),
		DstIP:              net.ParseIP("10.0.0.2"),
		Protocol:           "tcp",
		SrcPort:            PortPtr(50000),
		DstPort:            PortPtr(443),
		DynamicApplication: "corp-custom",
	})
	if !catRes.Matched || catRes.PolicyName != "hit-cat" {
		t.Fatalf("expected hit-cat match, got %+v", catRes)
	}
	if builds != 1 {
		t.Fatalf("expected 1 CustomL7Assignments build for category-only query, got %d", builds)
	}
}
