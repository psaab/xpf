package policymatch

import (
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19638 (PM01): The policy simulator must never emit a definite terminal
// rule/verdict when an L7 dynamic-application or application-category rule can
// alter runtime selection and L7 classification evidence was not supplied.
// Supplying classification evidence must distinguish two L7 outcomes for the
// exact same 5-tuple.
func TestMatchDynamicAppAndCategory19638(t *testing.T) {
	cfg := &config.Config{}
	cfg.Services.ApplicationIdentification = true
	cfg.Services.AppID = &config.AppIDConfig{
		CustomApps: map[string]*config.AppIDCustomApp{
			"corp-video": {Name: "corp-video", Category: "streaming"},
		},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust"},
	}
	cfg.Security.DefaultPolicy = config.PolicyDeny
	cfg.Security.Policies = []*config.ZonePairPolicies{
		{
			FromZone: "trust",
			ToZone:   "untrust",
			Policies: []*config.Policy{
				{
					Name:   "allow-web-cat",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:       []string{"any"},
						DestinationAddresses:  []string{"any"},
						Applications:          []string{"any"},
						ApplicationCategories: []string{"web"},
					},
				},
				{
					Name:   "deny-streaming-cat",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:       []string{"any"},
						DestinationAddresses:  []string{"any"},
						Applications:          []string{"any"},
						ApplicationCategories: []string{"streaming"},
					},
				},
				{
					Name:   "deny-tls-app",
					Action: config.PolicyReject,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
						DynamicApplications:  []string{"junos:TLS"},
					},
				},
				{
					Name:   "fallback-permit",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
					},
				},
			},
		},
	}

	baseQ := Query{
		FromZone: "trust",
		ToZone:   "untrust",
		SrcIP:    net.ParseIP("10.0.1.10"),
		DstIP:    net.ParseIP("198.51.100.20"),
		Protocol: "tcp",
		DstPort:  PortPtr(443),
	}

	// 1. Unclassified query MUST be indeterminate (never a definite rule or fallback).
	unclassified := Match(cfg, baseQ)
	if unclassified.Matched || unclassified.DefaultUsed {
		t.Fatalf("unclassified query must not emit definite match/default: %+v", unclassified)
	}
	if !unclassified.DynamicAppIndeterminate {
		t.Fatalf("expected DynamicAppIndeterminate=true, got %+v", unclassified)
	}
	wantCands := []string{"allow-web-cat", "deny-streaming-cat", "deny-tls-app"}
	if !reflect.DeepEqual(unclassified.DynamicAppCandidatePolicies, wantCands) {
		t.Fatalf("candidates = %v, want %v", unclassified.DynamicAppCandidatePolicies, wantCands)
	}
	if !strings.HasPrefix(unclassified.DisplayAction(), DynamicAppNotePrefix) {
		t.Fatalf("DisplayAction = %q, want prefix %q", unclassified.DisplayAction(), DynamicAppNotePrefix)
	}

	// 2. Category = web -> definite permit via allow-web-cat.
	qWeb := baseQ
	qWeb.ApplicationCategory = "web"
	resWeb := Match(cfg, qWeb)
	if !resWeb.Matched || resWeb.DynamicAppIndeterminate || resWeb.PolicyName != "allow-web-cat" || resWeb.Action != config.PolicyPermit {
		t.Fatalf("web category verdict = %+v, want permit allow-web-cat", resWeb)
	}

	// 3. Category = streaming -> definite deny via deny-streaming-cat.
	qStream := baseQ
	qStream.ApplicationCategory = "streaming"
	resStream := Match(cfg, qStream)
	if !resStream.Matched || resStream.DynamicAppIndeterminate || resStream.PolicyName != "deny-streaming-cat" || resStream.Action != config.PolicyDeny {
		t.Fatalf("streaming category verdict = %+v, want deny deny-streaming-cat", resStream)
	}

	// 4. DynamicApplication = junos:QUIC resolves built-in category "web" -> permit allow-web-cat.
	qQuic := baseQ
	qQuic.DynamicApplication = "junos:QUIC"
	resQuic := Match(cfg, qQuic)
	if !resQuic.Matched || resQuic.PolicyName != "allow-web-cat" {
		t.Fatalf("junos:QUIC verdict = %+v, want allow-web-cat", resQuic)
	}

	// 5. Custom app corp-video resolves category "streaming" -> deny deny-streaming-cat.
	qCustom := baseQ
	qCustom.DynamicApplication = "corp-video"
	resCustom := Match(cfg, qCustom)
	if !resCustom.Matched || resCustom.PolicyName != "deny-streaming-cat" {
		t.Fatalf("corp-video verdict = %+v, want deny-streaming-cat", resCustom)
	}

	// 6. DynamicApplication = junos:TLS (category "encrypted") skips web & streaming, matches deny-tls-app.
	qTLS := baseQ
	qTLS.DynamicApplication = "junos:TLS"
	resTLS := Match(cfg, qTLS)
	if !resTLS.Matched || resTLS.PolicyName != "deny-tls-app" || resTLS.Action != config.PolicyReject {
		t.Fatalf("junos:TLS verdict = %+v, want reject deny-tls-app", resTLS)
	}

	// 7. DynamicApplication = junos:SSH (category "remote-access") misses all 3 L7 rules -> fallback-permit.
	qSSH := baseQ
	qSSH.DynamicApplication = "junos:SSH"
	resSSH := Match(cfg, qSSH)
	if !resSSH.Matched || resSSH.PolicyName != "fallback-permit" || resSSH.Action != config.PolicyPermit {
		t.Fatalf("junos:SSH verdict = %+v, want fallback-permit", resSSH)
	}

	// 8. Only category="mail" without DynamicApplication: skips web & streaming,
	//    then hits deny-tls-app which needs DynamicApplication -> indeterminate!
	qMailCatOnly := baseQ
	qMailCatOnly.ApplicationCategory = "mail"
	resMail := Match(cfg, qMailCatOnly)
	if resMail.Matched || !resMail.DynamicAppIndeterminate {
		t.Fatalf("category-only hitting dynamic-application rule must be indeterminate: %+v", resMail)
	}
	if !reflect.DeepEqual(resMail.DynamicAppCandidatePolicies, []string{"deny-tls-app"}) {
		t.Fatalf("candidates = %v, want [deny-tls-app]", resMail.DynamicAppCandidatePolicies)
	}

	// 9. Preceding non-L7 rule that definitely matches is NOT tainted by later L7 rules.
	cfg2 := &config.Config{
		Security: config.SecurityConfig{
			Zones:         cfg.Security.Zones,
			DefaultPolicy: config.PolicyDeny,
			Policies: []*config.ZonePairPolicies{{
				FromZone: "trust", ToZone: "untrust",
				Policies: []*config.Policy{
					{
						Name:   "static-first",
						Action: config.PolicyPermit,
						Match: config.PolicyMatch{
							SourceAddresses:      []string{"any"},
							DestinationAddresses: []string{"any"},
							Applications:         []string{"any"},
						},
					},
					cfg.Security.Policies[0].Policies[2],
				},
			}},
		},
	}
	resStatic := Match(cfg2, baseQ)
	if !resStatic.Matched || resStatic.DynamicAppIndeterminate || resStatic.PolicyName != "static-first" {
		t.Fatalf("preceding static match must remain definite: %+v", resStatic)
	}

	// 10. Selector parser accepts dynamic-application and application-category.
	sel, err := ParseSelectorArgs([]string{
		"from-zone", "trust", "to-zone", "untrust",
		"protocol", "tcp", "destination-port", "443",
		"dynamic-application", "junos:TLS",
		"application-category", "encrypted",
	})
	if err != nil {
		t.Fatalf("ParseSelectorArgs: %v", err)
	}
	if sel.DynamicApplication != "junos:TLS" || sel.ApplicationCategory != "encrypted" {
		t.Fatalf("parsed L7 selectors = %+v", sel)
	}

	// 11. Multi-dimension same-rule short-circuiting, sni:/host: wildcards vs
	// protocol-only token, any/none/unknown, and to-zone junos-host L7 rules.
	t.Run("multi-dim-and-sni-host-and-any-none-and-junos-host", func(t *testing.T) {
		cfgExtra := &config.Config{}
		cfgExtra.Services.ApplicationIdentification = true
		cfgExtra.Security.Zones = cfg.Security.Zones
		cfgExtra.Security.DefaultPolicy = config.PolicyDeny
		cfgExtra.Security.Policies = []*config.ZonePairPolicies{
			{
				FromZone: "trust", ToZone: "untrust",
				Policies: []*config.Policy{
					{
						Name:   "sni-rule",
						Action: config.PolicyPermit,
						Match: config.PolicyMatch{
							SourceAddresses:       []string{"any"},
							DestinationAddresses:  []string{"any"},
							Applications:          []string{"any"},
							DynamicApplications:   []string{"sni:*.example.com"},
							ApplicationCategories: []string{"web"},
						},
					},
					{
						Name:   "unknown-app-rule",
						Action: config.PolicyReject,
						Match: config.PolicyMatch{
							SourceAddresses:      []string{"any"},
							DestinationAddresses: []string{"any"},
							Applications:         []string{"any"},
							DynamicApplications:  []string{"none"},
						},
					},
					{
						Name:   "any-dyn-rule",
						Action: config.PolicyPermit,
						Match: config.PolicyMatch{
							SourceAddresses:      []string{"any"},
							DestinationAddresses: []string{"any"},
							Applications:         []string{"any"},
							DynamicApplications:  []string{"any"},
						},
					},
				},
			},
			{
				FromZone: "trust", ToZone: JunosHostZone,
				Policies: []*config.Policy{
					{
						Name:   "host-deny-ssh",
						Action: config.PolicyDeny,
						Match: config.PolicyMatch{
							SourceAddresses:      []string{"any"},
							DestinationAddresses: []string{"any"},
							Applications:         []string{"any"},
							DynamicApplications:  []string{"junos:SSH"},
						},
					},
				},
			},
		}

		// Category "mail" definitely fails sni-rule's category=["web"] even though
		// DynamicApplication is empty -> skips sni-rule, then unknown-app-rule is
		// indeterminate on DynamicApplication (NOT sni-rule!).
		qCatFail := baseQ
		qCatFail.ApplicationCategory = "mail"
		rCatFail := Match(cfgExtra, qCatFail)
		if !rCatFail.DynamicAppIndeterminate || !reflect.DeepEqual(rCatFail.DynamicAppCandidatePolicies, []string{"unknown-app-rule"}) {
			t.Fatalf("same-rule category mismatch should eliminate sni-rule, got %+v", rCatFail)
		}

		// Explicit SNI match + category web -> matches sni-rule.
		qSNIOk := baseQ
		qSNIOk.DynamicApplication = "sni:api.example.com"
		qSNIOk.ApplicationCategory = "web"
		if r := Match(cfgExtra, qSNIOk); !r.Matched || r.PolicyName != "sni-rule" {
			t.Fatalf("sni match verdict = %+v, want sni-rule", r)
		}

		// Protocol-only junos:HTTP (category web) against sni:*.example.com -> indeterminate (no SNI evidence).
		qProtoOnly := baseQ
		qProtoOnly.DynamicApplication = "junos:HTTP"
		if r := Match(cfgExtra, qProtoOnly); r.Matched || !r.DynamicAppIndeterminate || !reflect.DeepEqual(r.DynamicAppCandidatePolicies, []string{"sni-rule"}) {
			t.Fatalf("protocol-only vs sni pattern must be indeterminate on sni-rule, got %+v", r)
		}

		// Explicit mismatching SNI + none/unknown token -> matches unknown-app-rule.
		qUnknown := baseQ
		qUnknown.DynamicApplication = "unknown"
		qUnknown.ApplicationCategory = "mail"
		if r := Match(cfgExtra, qUnknown); !r.Matched || r.PolicyName != "unknown-app-rule" {
			t.Fatalf("unknown token verdict = %+v, want unknown-app-rule", r)
		}

		// Mismatching explicit SNI -> skips sni-rule and unknown-app-rule, hits dynamic-application any!
		qSNIMiss := baseQ
		qSNIMiss.DynamicApplication = "sni:other.org"
		qSNIMiss.ApplicationCategory = "web"
		if r := Match(cfgExtra, qSNIMiss); !r.Matched || r.PolicyName != "any-dyn-rule" {
			t.Fatalf("sni miss + any fallback = %+v, want any-dyn-rule", r)
		}

		// to-zone junos-host L7 rule: unclassified -> indeterminate, SSH -> deny host-deny-ssh.
		qHost := Query{FromZone: "trust", ToZone: JunosHostZone, SrcIP: net.ParseIP("10.0.1.1"), DstIP: net.ParseIP("10.0.1.254"), Protocol: "tcp", DstPort: PortPtr(22)}
		if r := Match(cfgExtra, qHost); r.Matched || r.HostInboundUnmatched || !r.DynamicAppIndeterminate {
			t.Fatalf("junos-host unclassified L7 = %+v, want DynamicAppIndeterminate", r)
		}
		qHost.DynamicApplication = "junos:SSH"
		if r := Match(cfgExtra, qHost); !r.Matched || r.PolicyName != "host-deny-ssh" || r.Action != config.PolicyDeny {
			t.Fatalf("junos-host SSH = %+v, want host-deny-ssh", r)
		}
	})
}
