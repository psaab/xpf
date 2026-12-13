package config

import (
	"strings"
	"testing"
)

func TestCompileServicesAppIDAndCustomSignatures19583(t *testing.T) {
	tree := buildTree(t, []string{
		"set services application-identification max-packets 16",
		"set services application-identification max-bytes 32768",
		"set services application-identification pending-action deny",
		"set services application-identification application corp-api category internal",
		"set services application-identification application corp-api protocol tls",
		"set services application-identification application corp-api destination-port 8443",
		"set services application-identification application corp-api sni *.corp.example.com",
		"set services application-identification application corp-api hostname api.corp.internal",
		"set services application-identification application corp-api payload-prefix 160301",
	})
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	if !cfg.Services.ApplicationIdentification {
		t.Fatal("expected Services.ApplicationIdentification=true")
	}
	if cfg.Services.AppID == nil {
		t.Fatal("expected Services.AppID to be populated")
	}
	if cfg.Services.AppID.MaxPackets != 16 {
		t.Fatalf("MaxPackets=%d want 16", cfg.Services.AppID.MaxPackets)
	}
	if cfg.Services.AppID.MaxBytes != 32768 {
		t.Fatalf("MaxBytes=%d want 32768", cfg.Services.AppID.MaxBytes)
	}
	if cfg.Services.AppID.PendingAction != "deny" {
		t.Fatalf("PendingAction=%q want deny", cfg.Services.AppID.PendingAction)
	}
	app := cfg.Services.AppID.CustomApps["corp-api"]
	if app == nil {
		t.Fatalf("missing custom app corp-api: %+v", cfg.Services.AppID.CustomApps)
	}
	if app.Category != "internal" || app.Protocol != "tls" || app.DestinationPort != 8443 {
		t.Fatalf("unexpected custom app fields: %+v", app)
	}
	if len(app.SNIs) != 1 || app.SNIs[0] != "*.corp.example.com" {
		t.Fatalf("unexpected SNIs: %v", app.SNIs)
	}
	if len(app.Hostnames) != 1 || app.Hostnames[0] != "api.corp.internal" {
		t.Fatalf("unexpected Hostnames: %v", app.Hostnames)
	}
	if app.PayloadPrefix != "160301" {
		t.Fatalf("unexpected PayloadPrefix: %q", app.PayloadPrefix)
	}
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "accepted-only") {
			t.Fatalf("implemented DPI child must not emit accepted-only warning: %q", w)
		}
	}
}

func TestCompileDynamicAppPolicyAndFilter19583(t *testing.T) {
	tree := buildTree(t, []string{
		"set security zones security-zone trust",
		"set security zones security-zone untrust",
		"set routing-instances wan-alt instance-type virtual-router",
		"set services application-identification",
		"set services application-identification application media-stream category streaming",
		"set services application-identification application media-stream sni *.media.example.com",
		"set security policies from-zone trust to-zone untrust policy allow-web match source-address any",
		"set security policies from-zone trust to-zone untrust policy allow-web match destination-address any",
		"set security policies from-zone trust to-zone untrust policy allow-web match application any",
		"set security policies from-zone trust to-zone untrust policy allow-web match dynamic-application junos:QUIC",
		"set security policies from-zone trust to-zone untrust policy allow-web match application-category web",
		"set security policies from-zone trust to-zone untrust policy allow-web then permit",
		"set security policies from-zone trust to-zone untrust policy allow-web then forwarding-class expedited-forwarding",
		"set security policies from-zone trust to-zone untrust policy allow-web then routing-instance wan-alt",
		"set firewall family inet filter l7-steer term t1 from dynamic-application junos:TLS",
		"set firewall family inet filter l7-steer term t1 from application-category streaming",
		"set firewall family inet filter l7-steer term t1 then accept",
	})
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	if len(cfg.Security.Policies) != 1 || len(cfg.Security.Policies[0].Policies) != 1 {
		t.Fatalf("expected 1 zone-pair policy, got %+v", cfg.Security.Policies)
	}
	pol := cfg.Security.Policies[0].Policies[0]
	if len(pol.Match.DynamicApplications) != 1 || pol.Match.DynamicApplications[0] != "junos:QUIC" {
		t.Fatalf("DynamicApplications=%v want [junos:QUIC]", pol.Match.DynamicApplications)
	}
	if len(pol.Match.ApplicationCategories) != 1 || pol.Match.ApplicationCategories[0] != "web" {
		t.Fatalf("ApplicationCategories=%v want [web]", pol.Match.ApplicationCategories)
	}
	if pol.CoSForwardingClass != "expedited-forwarding" {
		t.Fatalf("CoSForwardingClass=%q want expedited-forwarding", pol.CoSForwardingClass)
	}
	if pol.PBRRoutingInstance != "wan-alt" {
		t.Fatalf("PBRRoutingInstance=%q want wan-alt", pol.PBRRoutingInstance)
	}

	flt := cfg.Firewall.FiltersInet["l7-steer"]
	if flt == nil || len(flt.Terms) != 1 {
		t.Fatalf("expected firewall filter l7-steer with 1 term, got %+v", flt)
	}
	term := flt.Terms[0]
	if firewallTermFromUnconstrained(term) {
		t.Fatal("filter term with dynamic-application/application-category must not be unconstrained")
	}
	cloned := cloneFirewallFilter16001(flt)
	cloned.Terms[0].DynamicApplications[0] = "mutated"
	if term.DynamicApplications[0] != "junos:TLS" {
		t.Fatal("cloneFirewallFilter16001 aliased DynamicApplications slice")
	}
}

func TestCompileServicesAppIDValidation19583(t *testing.T) {
	cases := []struct {
		name    string
		lines   []string
		wantSub string
	}{
		{
			name:    "max-packets too high",
			lines:   []string{"set services application-identification max-packets 65"},
			wantSub: "max-packets",
		},
		{
			name:    "max-bytes too low",
			lines:   []string{"set services application-identification max-bytes 128"},
			wantSub: "max-bytes",
		},
		{
			name:    "invalid pending-action",
			lines:   []string{"set services application-identification pending-action drop"},
			wantSub: "pending-action",
		},
		{
			name: "invalid destination-port",
			lines: []string{
				"set services application-identification application bad-port destination-port 70000",
				"set services application-identification application bad-port sni *.example.com",
			},
			wantSub: "destination-port",
		},
		{
			name: "invalid hex payload-prefix",
			lines: []string{
				"set services application-identification application bad-hex payload-prefix zzz",
			},
			wantSub: "payload-prefix",
		},
		{
			name: "empty custom signature",
			lines: []string{
				"set services application-identification application empty-app category internal",
			},
			wantSub: "must specify at least one signature criterion",
		},
		{
			name: "builtin name collision",
			lines: []string{
				"set services application-identification application tls sni *.example.com",
			},
			wantSub: "collides with built-in",
		},
		{
			name: "policy dynamic-app without DPI enabled",
			lines: []string{
				"set security zones security-zone trust",
				"set security zones security-zone untrust",
				"set security policies from-zone trust to-zone untrust policy p1 match source-address any",
				"set security policies from-zone trust to-zone untrust policy p1 match destination-address any",
				"set security policies from-zone trust to-zone untrust policy p1 match application any",
				"set security policies from-zone trust to-zone untrust policy p1 match dynamic-application junos:TLS",
				"set security policies from-zone trust to-zone untrust policy p1 then permit",
			},
			wantSub: "services application-identification",
		},
		{
			name: "filter dynamic-app without DPI enabled",
			lines: []string{
				"set firewall family inet filter f1 term t1 from dynamic-application junos:TLS",
				"set firewall family inet filter f1 term t1 then accept",
			},
			wantSub: "services application-identification",
		},
		{
			name: "unknown dynamic-application",
			lines: []string{
				"set security zones security-zone trust",
				"set security zones security-zone untrust",
				"set services application-identification",
				"set security policies from-zone trust to-zone untrust policy p1 match source-address any",
				"set security policies from-zone trust to-zone untrust policy p1 match destination-address any",
				"set security policies from-zone trust to-zone untrust policy p1 match application any",
				"set security policies from-zone trust to-zone untrust policy p1 match dynamic-application no-such-app",
				"set security policies from-zone trust to-zone untrust policy p1 then permit",
			},
			wantSub: "unknown dynamic-application",
		},
		{
			name: "undefined routing-instance in policy steer",
			lines: []string{
				"set security zones security-zone trust",
				"set security zones security-zone untrust",
				"set services application-identification",
				"set security policies from-zone trust to-zone untrust policy p1 match source-address any",
				"set security policies from-zone trust to-zone untrust policy p1 match destination-address any",
				"set security policies from-zone trust to-zone untrust policy p1 match application any",
				"set security policies from-zone trust to-zone untrust policy p1 match dynamic-application junos:TLS",
				"set security policies from-zone trust to-zone untrust policy p1 then permit",
				"set security policies from-zone trust to-zone untrust policy p1 then routing-instance nonexistent-vrf",
			},
			wantSub: "undefined routing-instance",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree := buildTree(t, tc.lines)
			_, err := CompileConfig(tree)
			if err == nil {
				t.Fatalf("expected CompileConfig error containing %q, got nil", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("CompileConfig error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}
