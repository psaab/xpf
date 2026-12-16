package policymatch

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestZoneDetailPolicySummaryQualifiesPoisonedZones_20449 pins #20449:
// When viewing a healthy zone, zone-pair and scoped-global policy rows
// referencing a DroppedEnforcementChild-poisoned non-reserved peer zone must
// be marked/pruned identically to the runtime policy scrub, while live rows
// and reserved-sentinel rows (e.g. junos-host) stay unqualified.
func TestZoneDetailPolicySummaryQualifiesPoisonedZones_20449(t *testing.T) {
	anyMatch := func() config.PolicyMatch {
		return config.PolicyMatch{
			SourceAddresses:      []string{"any"},
			DestinationAddresses: []string{"any"},
			Applications:         []string{"any"},
		}
	}

	cfg := &config.Config{
		Security: config.SecurityConfig{
			DefaultPolicy: config.PolicyDeny,
			Zones: map[string]*config.ZoneConfig{
				"trust":      {Name: "trust"},
				"untrust":    {Name: "untrust"},
				"badzone":    {Name: "badzone", DroppedEnforcementChild: true},
				"junos-host": {Name: "junos-host", DroppedEnforcementChild: true},
				// Poisoned earlier-sorting collider must not quarantine healthy peer zzq8100.
				"zzq17760": {Name: "zzq17760", DroppedEnforcementChild: true},
				"zzq8100":  {Name: "zzq8100"},
			},
			Policies: []*config.ZonePairPolicies{
				{
					FromZone: "trust", ToZone: "badzone",
					Policies: []*config.Policy{{Name: "exact-poisoned-peer", Action: config.PolicyPermit, Match: anyMatch()}},
				},
				{
					FromZone: "any", ToZone: "badzone",
					Policies: []*config.Policy{{Name: "wild-poisoned-peer", Action: config.PolicyPermit, Match: anyMatch()}},
				},
				{
					FromZone: "trust", ToZone: "untrust",
					Policies: []*config.Policy{{Name: "live-peer", Action: config.PolicyPermit, Match: anyMatch()}},
				},
				{
					FromZone: "trust", ToZone: "junos-host",
					Policies: []*config.Policy{{Name: "host-sentinel-live", Action: config.PolicyPermit, Match: anyMatch()}},
				},
				{
					FromZone: "trust", ToZone: "zzq17760",
					Policies: []*config.Policy{{Name: "poisoned-collider", Action: config.PolicyPermit, Match: anyMatch()}},
				},
				{
					FromZone: "trust", ToZone: "zzq8100",
					Policies: []*config.Policy{{Name: "healthy-collider-survivor", Action: config.PolicyPermit, Match: anyMatch()}},
				},
			},
			GlobalPolicies: []*config.Policy{
				{
					Name:   "g-poisoned-only",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
						FromZones:            []string{"trust"},
						ToZones:              []string{"badzone"},
					},
				},
				{
					Name:   "g-poisoned-mixed",
					Action: config.PolicyDeny,
					Match: config.PolicyMatch{
						SourceAddresses:      []string{"any"},
						DestinationAddresses: []string{"any"},
						Applications:         []string{"any"},
						ToZones:              []string{"trust", "badzone"},
					},
				},
				{
					Name:   "g-live-unscoped",
					Action: config.PolicyDeny,
					Match:  anyMatch(),
				},
			},
		},
	}

	qual := config.ZoneQuarantinePoliciesQualifier
	lines := ZoneDetailPolicySummary(cfg, "trust", nil, false)
	findLine := func(needle string) string {
		t.Helper()
		for _, l := range lines {
			if strings.Contains(l, needle) {
				return l
			}
		}
		t.Fatalf("missing line %q in:\n%s", needle, strings.Join(lines, "\n"))
		return ""
	}

	// Poisoned peer zone-pair rows MUST be marked quarantined.
	if l := findLine("exact-poisoned-peer"); !strings.Contains(l, qual) {
		t.Fatalf("exact trust->badzone row printed as live (missing qualifier):\n%s", l)
	}
	if l := findLine("wild-poisoned-peer"); !strings.Contains(l, qual) {
		t.Fatalf("wildcard any->badzone row printed as live (missing qualifier):\n%s", l)
	}
	if l := findLine("poisoned-collider"); !strings.Contains(l, qual) {
		t.Fatalf("poisoned collider row missing qualifier:\n%s", l)
	}

	// Scoped global touching poisoned zone MUST be qualified and pruned.
	if l := findLine("g-poisoned-only"); !strings.Contains(l, qual) {
		t.Fatalf("scoped global emptied by poisoned zone missing qualifier:\n%s", l)
	}
	lMixed := findLine("g-poisoned-mixed")
	if !strings.Contains(lMixed, qual) || strings.Contains(lMixed, "badzone") {
		t.Fatalf("scoped global with mixed poisoned+live members not pruned/qualified:\n%s", lMixed)
	}

	// Live rows and reserved sentinel junos-host row MUST stay unqualified.
	for _, live := range []string{"live-peer", "host-sentinel-live", "healthy-collider-survivor", "g-live-unscoped"} {
		if l := findLine(live); strings.Contains(l, qual) {
			t.Fatalf("live row %q wrongly marked quarantined:\n%s", live, l)
		}
	}
}
