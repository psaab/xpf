package policymatch

import (
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func functionalZoneTestCfg19294(functional bool, defaultAction config.PolicyAction, lenientExplicit bool) *config.Config {
	anyMatch := config.PolicyMatch{
		SourceAddresses:      []string{"any"},
		DestinationAddresses: []string{"any"},
		Applications:         []string{"any"},
	}
	cfg := &config.Config{
		Security: config.SecurityConfig{
			DefaultPolicy: defaultAction,
			Zones: map[string]*config.ZoneConfig{
				"trust":   {Name: "trust"},
				"untrust": {Name: "untrust"},
				"management": {
					Name:       "management",
					Functional: functional,
					HostInboundTraffic: &config.HostInboundTraffic{
						SystemServices: []string{"ssh"},
					},
				},
			},
			Policies: []*config.ZonePairPolicies{
				{
					FromZone: "any", ToZone: "untrust",
					Policies: []*config.Policy{{Name: "wild-from-any", Action: config.PolicyPermit, Match: anyMatch}},
				},
				{
					FromZone: "trust", ToZone: "any",
					Policies: []*config.Policy{{Name: "wild-to-any", Action: config.PolicyPermit, Match: anyMatch}},
				},
				{
					FromZone: "any", ToZone: "any",
					Policies: []*config.Policy{{Name: "wild-both-any", Action: config.PolicyPermit, Match: anyMatch}},
				},
				{
					FromZone: "any", ToZone: JunosHostZone,
					Policies: []*config.Policy{{
						Name:   "host-any-deny",
						Action: config.PolicyDeny,
						Match: config.PolicyMatch{
							SourceAddresses:      []string{"any"},
							DestinationAddresses: []string{"any"},
							Applications:         []string{"junos-ssh"},
						},
					}},
				},
			},
			GlobalPolicies: []*config.Policy{
				{Name: "g-permit-all", Action: config.PolicyPermit, Match: anyMatch},
				{
					Name:   "g-host-deny",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						ToZones:              []string{JunosHostZone},
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
					},
				},
			},
		},
	}
	if lenientExplicit {
		cfg.Security.Policies = append([]*config.ZonePairPolicies{
			{
				FromZone: "management", ToZone: "trust",
				Policies: []*config.Policy{{Name: "mgmt-to-trust-permit", Action: config.PolicyPermit, Match: anyMatch}},
			},
			{
				FromZone: "trust", ToZone: "management",
				Policies: []*config.Policy{{Name: "trust-to-mgmt-permit", Action: config.PolicyPermit, Match: anyMatch}},
			},
			{
				FromZone: "management", ToZone: JunosHostZone,
				Policies: []*config.Policy{{Name: "mgmt-host-deny", Action: config.PolicyDeny, Match: anyMatch}},
			},
		}, cfg.Security.Policies...)
		cfg.Security.GlobalPolicies = append([]*config.Policy{
			{
				Name:   "g-mgmt-permit",
				Action: config.PolicyPermit,
				Match: config.PolicyMatch{
					FromZones:            []string{"management"},
					SourceAddresses:      []string{"any"},
					DestinationAddresses: []string{"any"},
					Applications:         []string{"any"},
				},
			},
		}, cfg.Security.GlobalPolicies...)
	}
	return cfg
}

// TestFunctionalZoneTransitGate19294 pins #19294: a transit query naming a
// functional zone (`ZoneConfig.Functional == true`) on either side must be
// denied BEFORE exact zone-pair, wildcard, global, default-policy, and unzoned
// gates, matching userspace-dp/src/policy.rs evaluate_policy_result_counted.
func TestFunctionalZoneTransitGate19294(t *testing.T) {
	src := net.ParseIP("192.168.100.10")
	dst := net.ParseIP("10.0.2.5")

	for _, tc := range []struct {
		name string
		cfg  *config.Config
		q    Query
	}{
		{
			name: "from-functional denied under wildcard+global (default deny)",
			cfg:  functionalZoneTestCfg19294(true, config.PolicyDeny, false),
			q:    Query{FromZone: "management", ToZone: "untrust", SrcIP: src, DstIP: dst, Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(80)},
		},
		{
			name: "to-functional denied under wildcard+global (default deny)",
			cfg:  functionalZoneTestCfg19294(true, config.PolicyDeny, false),
			q:    Query{FromZone: "trust", ToZone: "management", SrcIP: dst, DstIP: src, Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(80)},
		},
		{
			name: "intra-functional transit denied",
			cfg:  functionalZoneTestCfg19294(true, config.PolicyPermit, false),
			q:    Query{FromZone: "management", ToZone: "management", SrcIP: src, DstIP: net.ParseIP("192.168.100.20"), Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(80)},
		},
		{
			name: "from-functional denied under default-policy permit-all (no rules)",
			cfg: &config.Config{Security: config.SecurityConfig{
				DefaultPolicy: config.PolicyPermit,
				Zones: map[string]*config.ZoneConfig{
					"trust":      {Name: "trust"},
					"management": {Name: "management", Functional: true},
				},
			}},
			q: Query{FromZone: "management", ToZone: "trust", SrcIP: src, DstIP: dst, Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(443)},
		},
		{
			name: "to-functional denied under default-policy permit-all (no rules)",
			cfg: &config.Config{Security: config.SecurityConfig{
				DefaultPolicy: config.PolicyPermit,
				Zones: map[string]*config.ZoneConfig{
					"trust":      {Name: "trust"},
					"management": {Name: "management", Functional: true},
				},
			}},
			q: Query{FromZone: "trust", ToZone: "management", SrcIP: dst, DstIP: src, Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(443)},
		},
		{
			name: "lenient explicit management->trust permit bypassed",
			cfg:  functionalZoneTestCfg19294(true, config.PolicyPermit, true),
			q:    Query{FromZone: "management", ToZone: "trust", SrcIP: src, DstIP: dst, Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(80)},
		},
		{
			name: "lenient explicit trust->management permit bypassed",
			cfg:  functionalZoneTestCfg19294(true, config.PolicyPermit, true),
			q:    Query{FromZone: "trust", ToZone: "management", SrcIP: dst, DstIP: src, Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(80)},
		},
		{
			name: "functional from-zone with unknown egress denies as functional (before unzoned)",
			cfg:  functionalZoneTestCfg19294(true, config.PolicyPermit, false),
			q:    Query{FromZone: "management", ToZone: "nosuch", SrcIP: src, DstIP: dst, Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(80)},
		},
		{
			name: "unknown ingress with functional egress denies as functional (before unzoned)",
			cfg:  functionalZoneTestCfg19294(true, config.PolicyPermit, false),
			q:    Query{FromZone: "nosuch", ToZone: "management", SrcIP: dst, DstIP: src, Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(80)},
		},
		{
			name: "non-first fragment naming functional zone denies via functional gate",
			cfg:  functionalZoneTestCfg19294(true, config.PolicyPermit, true),
			q:    Query{FromZone: "management", ToZone: "trust", SrcIP: src, DstIP: dst, Protocol: "tcp", NonFirstFragment: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Match(tc.cfg, tc.q)
			if !res.FunctionalZoneTransit {
				t.Fatalf("FunctionalZoneTransit = false, want true; res = %+v", res)
			}
			if res.Action != config.PolicyDeny {
				t.Fatalf("Action = %v, want deny; res = %+v", ActionString(res.Action), res)
			}
			if res.Matched || res.DefaultUsed || res.UnzonedIngress || res.UnzonedEgress || res.HostOriginated || res.HostInboundUnmatched || res.FragmentAssociatedDeny {
				t.Fatalf("functional-zone transit must set ONLY FunctionalZoneTransit + PolicyDeny, got %+v", res)
			}
			if got := res.DisplayAction(); got != FunctionalZoneTransitActionString {
				t.Fatalf("DisplayAction() = %q, want %q", got, FunctionalZoneTransitActionString)
			}
			v := VerdictFrom(res, tc.q.FromZone, tc.q.ToZone)
			if !v.FunctionalZoneTransit || v.Matched || v.DefaultUsed || v.Action != FunctionalZoneTransitActionString {
				t.Fatalf("VerdictFrom = %+v, want FunctionalZoneTransit with FunctionalZoneTransitActionString", v)
			}
		})
	}
}

// TestFunctionalZoneHostInboundExempt19294 pins #19240/#19294 parity on the
// `to-zone junos-host` path: functional-zone management is policy-exempt
// (returns HostInboundUnmatched with HostInbound populated, mirroring Rust
// evaluate_junos_host_policy_l3_aware returning None) even under wildcard,
// global, lenient explicit, and non-first-fragment host-bound denies.
func TestFunctionalZoneHostInboundExempt19294(t *testing.T) {
	cfg := functionalZoneTestCfg19294(true, config.PolicyDeny, true)
	src := net.ParseIP("192.168.100.10")
	dst := net.ParseIP("192.168.100.1")

	for _, tc := range []struct {
		name string
		q    Query
	}{
		{
			name: "ssh from functional zone exempt from exact/wildcard/global host denies",
			q:    Query{FromZone: "management", ToZone: JunosHostZone, SrcIP: src, DstIP: dst, Protocol: "tcp", SrcPort: PortPtr(54321), DstPort: PortPtr(22)},
		},
		{
			name: "non-first fragment from functional zone exempt from port-bearing host deny",
			q:    Query{FromZone: "management", ToZone: JunosHostZone, SrcIP: src, DstIP: dst, Protocol: "tcp", NonFirstFragment: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := Match(cfg, tc.q)
			if !res.HostInboundUnmatched || res.Matched || res.FunctionalZoneTransit || res.FragmentAssociatedDeny {
				t.Fatalf("functional host-bound query must return HostInboundUnmatched (policy-exempt), got %+v", res)
			}
			if res.HostInbound == nil {
				t.Fatalf("HostInbound must still be populated for management host-bound query; res = %+v", res)
			}
		})
	}

	// Verify ssh host-inbound admission is specifically admitted on management.
	sshRes := Match(cfg, Query{
		FromZone: "management", ToZone: JunosHostZone,
		SrcIP: src, DstIP: dst, Protocol: "tcp", SrcPort: PortPtr(54321), DstPort: PortPtr(22),
	})
	if sshRes.HostInbound.Status != dpuserspace.HostInboundTokenAdmit {
		t.Fatalf("management ssh HostInbound.Status = %v, want HostInboundTokenAdmit", sshRes.HostInbound.Status)
	}

	// Positive control: regular zone trust IS denied by `any -> junos-host` deny.
	trustRes := Match(cfg, Query{
		FromZone: "trust", ToZone: JunosHostZone,
		SrcIP: net.ParseIP("10.0.1.5"), DstIP: net.ParseIP("10.0.1.1"),
		Protocol: "tcp", SrcPort: PortPtr(54321), DstPort: PortPtr(22),
	})
	if !trustRes.Matched || trustRes.Action != config.PolicyDeny || trustRes.PolicyName != "host-any-deny" {
		t.Fatalf("control: trust -> junos-host must match host-any-deny, got %+v", trustRes)
	}

	// Host-originated precedence: `from-zone junos-host to-zone management` stays HostOriginated.
	ho := Match(cfg, Query{FromZone: JunosHostZone, ToZone: "management", Protocol: "tcp", DstPort: PortPtr(22)})
	if !ho.HostOriginated || ho.FunctionalZoneTransit {
		t.Fatalf("from-zone junos-host -> management must remain HostOriginated, got %+v", ho)
	}
}

// TestFunctionalZoneTwinControl19294 proves that an ordinary `security-zone
// management` (Functional == false) continues to match transit and host rules.
func TestFunctionalZoneTwinControl19294(t *testing.T) {
	cfg := functionalZoneTestCfg19294(false, config.PolicyDeny, true)
	src := net.ParseIP("192.168.100.10")
	dst := net.ParseIP("10.0.2.5")

	transit := Match(cfg, Query{
		FromZone: "management", ToZone: "trust",
		SrcIP: src, DstIP: dst, Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(80),
	})
	if !transit.Matched || transit.Action != config.PolicyPermit || transit.PolicyName != "mgmt-to-trust-permit" || transit.FunctionalZoneTransit {
		t.Fatalf("ordinary security-zone management must match mgmt-to-trust-permit, got %+v", transit)
	}

	host := Match(cfg, Query{
		FromZone: "management", ToZone: JunosHostZone,
		SrcIP: src, DstIP: net.ParseIP("192.168.100.1"), Protocol: "tcp", SrcPort: PortPtr(12345), DstPort: PortPtr(22),
	})
	if !host.Matched || host.Action != config.PolicyDeny || host.PolicyName != "mgmt-host-deny" {
		t.Fatalf("ordinary security-zone management must match mgmt-host-deny, got %+v", host)
	}
}

// TestFunctionalZoneSiblingConsumers19294 pins consistency across
// ZoneDetailPolicySummary, AnalyzePolicyShadowing, ZonePairPolicyFilter,
// DefinedZoneNames, GlobalPolicyAppliesToZonePairInZones, and
// globalScopeSetMatches so functional zones are excluded everywhere transit
// zones are enumerated (mirroring Rust's concrete_zone_ids).
func TestFunctionalZoneSiblingConsumers19294(t *testing.T) {
	t.Run("ZoneDetailPolicySummary", func(t *testing.T) {
		cfg := functionalZoneTestCfg19294(true, config.PolicyPermit, true)
		mgmtLines := strings.Join(ZoneDetailPolicySummary(cfg, "management", nil, false), "\n")
		if !strings.Contains(mgmtLines, "functional zone") || !strings.Contains(mgmtLines, "host-only") {
			t.Fatalf("management ZoneDetailPolicySummary must explain host-only/policy-exempt posture:\n%s", mgmtLines)
		}
		for _, forbidden := range []string{"wild-from-any", "wild-to-any", "wild-both-any", "g-permit-all", "mgmt-to-trust-permit", "[default]"} {
			if strings.Contains(mgmtLines, forbidden) {
				t.Fatalf("functional zone summary must not list %q:\n%s", forbidden, mgmtLines)
			}
		}

		trustLines := strings.Join(ZoneDetailPolicySummary(cfg, "trust", nil, false), "\n")
		for _, dead := range []string{"mgmt-to-trust-permit", "trust-to-mgmt-permit", "g-mgmt-permit"} {
			if strings.Contains(trustLines, dead) {
				t.Fatalf("regular zone trust summary must not list dead functional rule %q:\n%s", dead, trustLines)
			}
		}
		for _, live := range []string{"wild-from-any", "wild-to-any", "wild-both-any", "g-permit-all", "[default]"} {
			if !strings.Contains(trustLines, live) {
				t.Fatalf("regular zone trust summary dropped live entry %q:\n%s", live, trustLines)
			}
		}

		// #12896 edge case: when viewing a quarantined zone (zzq8100), a
		// lenient global mixing the quarantined zone with functional management
		// must stay visible as a diagnostic row under zzq8100.
		if config.StableZoneID("zzq17760") != config.StableZoneID("zzq8100") {
			t.Fatal("test premise broken: zzq17760/zzq8100 no longer collide")
		}
		anyMatch := config.PolicyMatch{
			SourceAddresses:      []string{"any"},
			DestinationAddresses: []string{"any"},
			Applications:         []string{"any"},
		}
		qCfg := &config.Config{Security: config.SecurityConfig{
			DefaultPolicy: config.PolicyDeny,
			Zones: map[string]*config.ZoneConfig{
				"zzq17760":   {Name: "zzq17760"},
				"zzq8100":    {Name: "zzq8100"},
				"management": {Name: "management", Functional: true},
			},
			GlobalPolicies: []*config.Policy{{
				Name:   "g-quarantined-plus-mgmt",
				Action: config.PolicyDeny,
				Match: config.PolicyMatch{
					FromZones:            []string{"zzq8100", "management"},
					SourceAddresses:      anyMatch.SourceAddresses,
					DestinationAddresses: anyMatch.DestinationAddresses,
					Applications:         anyMatch.Applications,
				},
			}},
		}}
		qLines := strings.Join(ZoneDetailPolicySummary(qCfg, "zzq8100", nil, false), "\n")
		if !strings.Contains(qLines, "g-quarantined-plus-mgmt") {
			t.Fatalf("quarantined zone summary dropped mixed diagnostic global:\n%s", qLines)
		}
	})

	t.Run("AnalyzePolicyShadowing excludes functional zone from concrete universe", func(t *testing.T) {
		anyMatch := config.PolicyMatch{
			SourceAddresses:      []string{"any"},
			DestinationAddresses: []string{"any"},
			Applications:         []string{"any"},
		}
		cfg := &config.Config{Security: config.SecurityConfig{
			DefaultPolicy: config.PolicyDeny,
			Zones: map[string]*config.ZoneConfig{
				"trust":      {Name: "trust"},
				"untrust":    {Name: "untrust"},
				"management": {Name: "management", Functional: true},
			},
			Policies: []*config.ZonePairPolicies{
				{FromZone: "trust", ToZone: "untrust", Policies: []*config.Policy{{Name: "t-u", Action: config.PolicyPermit, Match: anyMatch}}},
				{FromZone: "untrust", ToZone: "untrust", Policies: []*config.Policy{{Name: "u-u", Action: config.PolicyPermit, Match: anyMatch}}},
				// Leniently-loaded dead stanza naming functional management must not be credited.
				{FromZone: "management", ToZone: "untrust", Policies: []*config.Policy{{Name: "m-u", Action: config.PolicyPermit, Match: anyMatch}}},
			},
			GlobalPolicies: []*config.Policy{
				// Lenient global scoped only to functional management comes first so
				// the within-list pass stays quiet and isolates the cross-tier pass:
				// zero concrete pairs -> silent (m-u must not be credited).
				{
					Name:   "g-mgmt-only",
					Action: config.PolicyPermit,
					Match: config.PolicyMatch{
						FromZones:            []string{"management"},
						ToZones:              []string{"untrust"},
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
					},
				},
				// Scoped to all-from -> untrust: only {trust, untrust} x {untrust} are concrete
				// transit pairs, and BOTH are covered by t-u / u-u -> SHADOWED (not PARTIALLY SHADOWED 2 of 3).
				{
					Name:   "g-all-to-untrust",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						FromZones:            []string{"any"},
						ToZones:              []string{"untrust"},
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
					},
				},
			},
		}}
		findings := strings.Join(AnalyzePolicyShadowing(cfg), "\n")
		if !strings.Contains(findings, `policy "g-all-to-untrust" is SHADOWED:`) || strings.Contains(findings, "PARTIALLY SHADOWED") {
			t.Fatalf("g-all-to-untrust must be fully SHADOWED over concrete zones {trust,untrust} (excluding functional management), got:\n%s", findings)
		}
		if strings.Contains(findings, "g-mgmt-only") {
			t.Fatalf("g-mgmt-only has no concrete transit pairs and must stay silent, got:\n%s", findings)
		}
	})

	t.Run("ZonePairPolicyFilter and DefinedZoneNames and globalScopeSetMatches", func(t *testing.T) {
		cfg := functionalZoneTestCfg19294(true, config.PolicyPermit, true)

		for _, pair := range [][2]string{
			{"management", "trust"},
			{"trust", "management"},
			{"management", ""},
			{"", "management"},
			{"management", JunosHostZone},
		} {
			f := NewZonePairPolicyFilter(cfg, pair[0], pair[1])
			for _, st := range [][2]string{
				{"management", "trust"},
				{"trust", "management"},
				{"any", "trust"},
				{"trust", "any"},
				{"any", "any"},
				{"any", JunosHostZone},
				{"management", JunosHostZone},
			} {
				if ZonePairPolicyAppliesToFilterPair(f, st[0], st[1]) {
					t.Fatalf("filter (%q,%q) must exclude stanza (%q,%q) for functional management", pair[0], pair[1], st[0], st[1])
				}
			}
		}

		// Single-axis regular-zone filter ("trust", "") must exclude lenient
		// dead functional-zone stanzas while keeping live regular/wildcard ones.
		trustFilter := NewZonePairPolicyFilter(cfg, "trust", "")
		for _, dead := range [][2]string{
			{"trust", "management"},
			{"management", "trust"},
			{"any", "management"},
			{"management", "any"},
		} {
			if ZonePairPolicyAppliesToFilterPair(trustFilter, dead[0], dead[1]) {
				t.Fatalf("single-axis trust filter must exclude dead functional stanza (%q,%q)", dead[0], dead[1])
			}
		}
		for _, live := range [][2]string{
			{"trust", "untrust"},
			{"any", "untrust"},
			{"trust", "any"},
			{"any", "any"},
		} {
			if !ZonePairPolicyAppliesToFilterPair(trustFilter, live[0], live[1]) {
				t.Fatalf("single-axis trust filter dropped live stanza (%q,%q)", live[0], live[1])
			}
		}

		defined := DefinedZoneNames(cfg)
		if defined["management"] {
			t.Fatalf("DefinedZoneNames must exclude functional zone management: %v", defined)
		}
		if !defined["trust"] || !defined["untrust"] {
			t.Fatalf("DefinedZoneNames dropped concrete security zones: %v", defined)
		}
		if GlobalPolicyAppliesToZonePairInZones(nil, nil, "management", "trust", defined) {
			t.Fatal("unscoped global must not apply to functional management -> trust")
		}
		if GlobalPolicyAppliesToZonePairInZones(nil, nil, "trust", "management", defined) {
			t.Fatal("unscoped global must not apply to trust -> functional management")
		}
		if !GlobalPolicyAppliesToZonePairInZones(nil, nil, "trust", "untrust", defined) {
			t.Fatal("control: unscoped global must still apply to trust -> untrust")
		}

		// GlobalPolicyAppliesToZonePairForConfig (#19294 R1 MAJOR): functional
		// management -> junos-host must return false for BOTH unscoped-from
		// host globals AND lenient explicit `from-zone management to-zone
		// junos-host` globals (#19240), while genuinely unknown ingress keeps
		// the #12895 carve-out.
		if GlobalPolicyAppliesToZonePairForConfig(cfg, nil, []string{JunosHostZone}, "management", JunosHostZone) {
			t.Fatal("unscoped-from host global must not apply to functional management -> junos-host")
		}
		if GlobalPolicyAppliesToZonePairForConfig(cfg, []string{"management"}, []string{JunosHostZone}, "management", JunosHostZone) {
			t.Fatal("explicit from-zone management host global must not apply to functional management -> junos-host")
		}
		if !GlobalPolicyAppliesToZonePairForConfig(cfg, nil, []string{JunosHostZone}, "ghost", JunosHostZone) {
			t.Fatal("control (#12895): unknown ingress ghost -> junos-host must keep unscoped-from host global")
		}
		if !GlobalPolicyAppliesToZonePairForConfig(cfg, nil, []string{JunosHostZone}, "trust", JunosHostZone) {
			t.Fatal("control: regular zone trust -> junos-host must keep unscoped-from host global")
		}
		// Single-axis regular-zone filter ("trust", "") excludes functional-only
		// globals while keeping live unscoped and mixed globals.
		if GlobalPolicyAppliesToZonePairForConfig(cfg, []string{"trust"}, []string{"management"}, "trust", "") {
			t.Fatal("single-axis trust filter must exclude functional-only to-zone management global")
		}
		if !GlobalPolicyAppliesToZonePairForConfig(cfg, []string{"trust"}, []string{"management", "untrust"}, "trust", "") {
			t.Fatal("single-axis trust filter must keep mixed global with live untrust member")
		}
		if !GlobalPolicyAppliesToZonePairForConfig(cfg, nil, nil, "trust", "") {
			t.Fatal("single-axis trust filter must keep unscoped global")
		}
		if !GlobalPolicyAppliesToZonePairForConfig(cfg, []string{"management"}, nil, "", "") {
			t.Fatal("unfiltered view must keep authored globals visible")
		}

		if globalScopeSetMatches(cfg, []string{"management"}, "management") {
			t.Fatal("globalScopeSetMatches must reject functional zone member")
		}
		if !globalScopeSetMatches(cfg, []string{"management", "trust"}, "trust") {
			t.Fatal("globalScopeSetMatches must keep surviving non-functional member trust")
		}
	})
}
