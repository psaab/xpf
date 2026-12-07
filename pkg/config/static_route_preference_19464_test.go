package config

import (
	"math"
	"strconv"
	"testing"
)

// #19464: StaticRouteNextHopTiers must bound tolerant-path preferences into
// [0, MaxStaticRoutePreference] (normalizing negatives and explicit zero to
// DefaultStaticRoutePreference = 5, clamping >254 to 254, preserving implicit
// Go zero value 0) so userspace QNH grouping matches FRR and ManagementPrio
// never overflows int64 or Linux u32 even when preference is math.MaxInt64.
//
// FAIL-ON-REVERT: reverting the preference clamp in StaticRouteNextHopTiers
// lets tier.Preference exceed 254 / i32::MAX, splits 255 and MaxInt32+1 into
// separate tiers instead of ECMP at 254, and overflows int64 ManagementPrio
// on two metrics at preference math.MaxInt64.
func TestStaticRouteNextHopTiersBoundsPreferenceAndManagementPrio_19464(t *testing.T) {
	// Two distinct metrics at math.MaxInt64 used to overflow int64
	// (lastManagementPrio + 1 -> math.MinInt64) and bypass the u32 shift.
	rMax := &StaticRoute{
		Destination:   "10.0.0.0/8",
		Preference:    math.MaxInt64,
		HasPreference: true,
		NextHops: []NextHopEntry{
			{Address: "192.0.2.1", Metric: 0, HasMetric: true},
			{Address: "192.0.2.2", Metric: 10, HasMetric: true},
		},
	}
	tiers := StaticRouteNextHopTiers(rMax)
	if len(tiers) != 2 {
		t.Fatalf("expected 2 metric tiers, got %d: %+v", len(tiers), tiers)
	}
	for i, tier := range tiers {
		if tier.Preference != MaxStaticRoutePreference {
			t.Errorf("tier[%d].Preference = %d, want %d", i, tier.Preference, MaxStaticRoutePreference)
		}
		if tier.ManagementPrio < 0 || int64(tier.ManagementPrio) > math.MaxUint32 {
			t.Errorf("tier[%d].ManagementPrio = %d, out of Linux u32 range", i, tier.ManagementPrio)
		}
	}
	if !(tiers[0].ManagementPrio < tiers[1].ManagementPrio) {
		t.Fatalf("metric tier ManagementPrio must stay strictly ordered: %+v", tiers)
	}

	// Distinct out-of-range high preferences (255, MaxInt32+1, MaxUint32) with
	// equal metric collapse into one ECMP tier at 254, matching FRR.
	rHigh := &StaticRoute{
		Destination: "10.1.0.0/16",
		Preference:  5,
		NextHops: []NextHopEntry{
			{Address: "192.0.2.1", Preference: 255, HasPreference: true},
			{Address: "192.0.2.2", Preference: math.MaxInt32 + 1, HasPreference: true},
			{Address: "192.0.2.3", Preference: math.MaxUint32, HasPreference: true},
		},
	}
	highTiers := StaticRouteNextHopTiers(rHigh)
	if len(highTiers) != 1 || highTiers[0].Preference != MaxStaticRoutePreference || len(highTiers[0].NextHops) != 3 {
		t.Fatalf("high out-of-range QNHs must collapse to 1 ECMP tier at 254, got %+v", highTiers)
	}

	// Negative and explicitly-zero preferences normalize to default 5 and do
	// not sort ahead of preference 1.
	rNeg := &StaticRoute{
		Destination: "10.2.0.0/16",
		Preference:  -5,
		NextHops: []NextHopEntry{
			{Address: "192.0.2.1"},
			{Address: "192.0.2.2", Preference: 0, HasPreference: true},
			{Address: "192.0.2.3", Preference: math.MinInt64, HasPreference: true},
			{Address: "192.0.2.4", Preference: 1, HasPreference: true},
		},
	}
	negTiers := StaticRouteNextHopTiers(rNeg)
	if len(negTiers) != 2 {
		t.Fatalf("expected 2 tiers (pref 1, then normalized pref 5), got %+v", negTiers)
	}
	if negTiers[0].Preference != 1 || len(negTiers[0].NextHops) != 1 || negTiers[0].NextHops[0].Address != "192.0.2.4" {
		t.Fatalf("tier[0] = %+v, want pref 1 with 192.0.2.4", negTiers[0])
	}
	if negTiers[1].Preference != DefaultStaticRoutePreference || len(negTiers[1].NextHops) != 3 {
		t.Fatalf("tier[1] = %+v, want pref 5 with 3 normalized hops", negTiers[1])
	}

	// Implicit Go zero-value Preference (HasPreference == false) stays 0 so
	// hand-built structs and fmtPref(0)="-" remain unchanged.
	rZero := &StaticRoute{
		Destination: "10.3.0.0/16",
		NextHops:    []NextHopEntry{{Address: "192.0.2.1"}},
	}
	zeroTiers := StaticRouteNextHopTiers(rZero)
	if len(zeroTiers) != 1 || zeroTiers[0].Preference != 0 {
		t.Fatalf("implicit zero-value preference altered: %+v", zeroTiers)
	}
}

// #19464: strict SchemaValidate / CompileConfig must reject out-of-range
// preference values (including i32/u32/i64 extremes and negatives) across
// global static, rib inet6.0 static, routing-instance static, QNH, and
// generate routes, while CompileConfigLenient admits them with warnings.
func TestStaticRoutePreferenceAllScopesStrictVsLenient_19464(t *testing.T) {
	outOfRange := []int64{
		math.MinInt64,
		math.MinInt32 - 1,
		-1,
		0,
		255,
		math.MaxInt32 + 1,
		math.MaxUint32,
		math.MaxInt64,
	}
	for _, raw := range outOfRange {
		val := strconv.FormatInt(raw, 10)
		scopes := []struct {
			name  string
			lines []string
		}{
			{"global-v4-static", []string{
				"set routing-options static route 10.0.0.0/8 next-hop 192.0.2.1 preference " + val,
			}},
			{"global-v4-qnh", []string{
				"set routing-options static route 10.0.0.0/8 qualified-next-hop 192.0.2.1 preference " + val,
			}},
			{"global-v6-rib-static", []string{
				"set routing-options rib inet6.0 static route 2001:db8:1::/48 next-hop 2001:db8::1 preference " + val,
			}},
			{"ri-v4-static", []string{
				"set routing-instances blue instance-type virtual-router",
				"set routing-instances blue routing-options static route 10.1.0.0/16 next-hop 192.0.2.1 preference " + val,
			}},
			{"ri-v6-qnh", []string{
				"set routing-instances blue instance-type virtual-router",
				"set routing-instances blue routing-options rib blue.inet6.0 static route 2001:db8:2::/48 qualified-next-hop 2001:db8::1 preference " + val,
			}},
			{"generate-route", []string{
				"set routing-options generate route 10.9.0.0/16 discard preference " + val,
			}},
		}
		for _, sc := range scopes {
			tree := flatTreeFromSets(t, sc.lines...)
			if err := SchemaValidate(tree); err == nil {
				t.Errorf("%s raw=%s: strict SchemaValidate unexpectedly succeeded", sc.name, val)
			}
			// Lenient load path (#1960): SchemaValidateCollectTypedLeaves
			// records warnings instead of aborting, and CompileConfigLenient
			// succeeds without bricking startup/sync.
			if warns, err := SchemaValidateCollectTypedLeaves(tree, tree); err != nil || len(warns) == 0 {
				t.Errorf("%s raw=%s: SchemaValidateCollectTypedLeaves = (%v, %v), want >=1 warning and nil err", sc.name, val, warns, err)
			}
			if _, err := CompileConfigLenient(tree); err != nil {
				t.Errorf("%s raw=%s: CompileConfigLenient failed: %v", sc.name, val, err)
			}
		}
	}
}
