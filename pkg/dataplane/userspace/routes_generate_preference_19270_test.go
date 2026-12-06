package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// #19270: userspace-dp route snapshots must publish policy-less generate
// routes at Junos default preference 130 (or explicit preference 1..254),
// never zero-value 0. Otherwise same-prefix static (5) loses in Rust FIB
// sorting and kernel-learned OSPF (10) / IS-IS (15) / RIP (100) routes are
// suppressed by configuredPreference=0.
func TestGenerateRouteSnapshotPreferenceMatchesJunos19270(t *testing.T) {
	origRules := ruleListFn
	t.Cleanup(func() { ruleListFn = origRules })
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }
	withLearnedRoutes(t, fixedLearned())

	cfg := &config.Config{}
	cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{{
		Destination: "0.0.0.0/0",
		Preference:  5,
		NextHops:    []config.NextHopEntry{{Address: "198.51.100.1"}},
	}}
	cfg.RoutingOptions.Inet6StaticRoutes = []*config.StaticRoute{{
		Destination: "::/0",
		Preference:  5,
		NextHops:    []config.NextHopEntry{{Address: "2001:db8::1"}},
	}}
	cfg.RoutingOptions.GenerateRoutes = []*config.GenerateRoute{
		// Omitted/zero preference normalizes to 130.
		{Prefix: "0.0.0.0/0", Discard: true},
		// Explicit default 130 stays 130.
		{Prefix: "::/0", Discard: true, Preference: config.DefaultGenerateRoutePreference},
		// Explicit preference preserved.
		{Prefix: "10.0.0.0/8", Discard: true, Preference: 210, HasPreference: true},
		// Out-of-range preference clamps to 254, matching FRR.
		{Prefix: "10.1.0.0/16", Discard: true, Preference: 255, HasPreference: true},
	}

	routes, _, err := buildRouteSnapshots(cfg, nil, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}

	findDiscard := func(table, dest string) *RouteSnapshot {
		for i := range routes {
			r := &routes[i]
			if r.Table == table && r.Destination == dest && r.Discard {
				return r
			}
		}
		return nil
	}
	findForward := func(table, dest string) *RouteSnapshot {
		for i := range routes {
			r := &routes[i]
			if r.Table == table && r.Destination == dest && !r.Discard && !r.Reject {
				return r
			}
		}
		return nil
	}

	for _, tc := range []struct {
		table string
		dest  string
		want  int
	}{
		{"inet.0", "0.0.0.0/0", 130},
		{"inet6.0", "::/0", 130},
		{"inet.0", "10.0.0.0/8", 210},
		{"inet.0", "10.1.0.0/16", 254},
	} {
		got := findDiscard(tc.table, tc.dest)
		if got == nil {
			t.Fatalf("missing discard snapshot for %s %s in %+v", tc.table, tc.dest, routes)
		}
		if got.Preference != tc.want {
			t.Errorf("%s %s discard Preference = %d, want %d", tc.table, tc.dest, got.Preference, tc.want)
		}
	}

	for _, tc := range []struct {
		table string
		dest  string
	}{
		{"inet.0", "0.0.0.0/0"},
		{"inet6.0", "::/0"},
	} {
		fwd := findForward(tc.table, tc.dest)
		disc := findDiscard(tc.table, tc.dest)
		if fwd == nil || disc == nil {
			t.Fatalf("%s %s missing forward or discard row: fwd=%+v disc=%+v", tc.table, tc.dest, fwd, disc)
		}
		if !(fwd.Preference < disc.Preference) {
			t.Errorf("%s %s static pref %d must be strictly less than generate discard pref %d",
				tc.table, tc.dest, fwd.Preference, disc.Preference)
		}
	}
}

// #19270: a default generate discard (pref 130) must NOT suppress same-prefix
// kernel-learned OSPF (10), IS-IS (15), or RIP (100) routes; and raising the
// generate preference above BGP (170) or DHCP (200) must let those learned
// routes import ahead of the discard.
func TestGenerateRouteDoesNotSuppressBetterLearnedRoutes19270(t *testing.T) {
	origRules := ruleListFn
	t.Cleanup(func() { ruleListFn = origRules })
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }
	withLearnedRoutes(t, fixedLearned(
		routing.LearnedRoute{
			TableID: 254, Family: netlink.FAMILY_V4, Destination: "0.0.0.0/0",
			Protocol: "ospf", NextHops: []string{"192.0.2.10"},
		},
		routing.LearnedRoute{
			TableID: 254, Family: netlink.FAMILY_V4, Destination: "10.10.0.0/16",
			Protocol: "isis", NextHops: []string{"192.0.2.15"},
		},
		routing.LearnedRoute{
			TableID: 254, Family: netlink.FAMILY_V4, Destination: "10.20.0.0/16",
			Protocol: "rip", NextHops: []string{"192.0.2.100"},
		},
		// BGP (170) loses to default generate (130), wins against pref 180.
		routing.LearnedRoute{
			TableID: 254, Family: netlink.FAMILY_V4, Destination: "10.30.0.0/16",
			Protocol: "bgp", NextHops: []string{"192.0.2.170"},
		},
		routing.LearnedRoute{
			TableID: 254, Family: netlink.FAMILY_V4, Destination: "10.40.0.0/16",
			Protocol: "bgp", NextHops: []string{"192.0.2.171"},
		},
		// DHCP default / learned static (200) loses to 130, wins against 210.
		routing.LearnedRoute{
			TableID: 254, Family: netlink.FAMILY_V6, Destination: "::/0",
			Protocol: "static", NextHops: []string{"2001:db8::200"},
		},
	))

	cfg := &config.Config{}
	cfg.RoutingOptions.GenerateRoutes = []*config.GenerateRoute{
		{Prefix: "0.0.0.0/0", Discard: true},
		{Prefix: "10.10.0.0/16", Discard: true},
		{Prefix: "10.20.0.0/16", Discard: true},
		{Prefix: "10.30.0.0/16", Discard: true},
		{Prefix: "10.40.0.0/16", Discard: true, Preference: 180, HasPreference: true},
		{Prefix: "::/0", Discard: true, Preference: 210, HasPreference: true},
	}

	routes, _, err := buildRouteSnapshots(cfg, nil, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}

	findForward := func(table, dest string) *RouteSnapshot {
		for i := range routes {
			r := &routes[i]
			if r.Table == table && r.Destination == dest && !r.Discard && !r.Reject {
				return r
			}
		}
		return nil
	}

	for _, tc := range []struct {
		table    string
		dest     string
		wantPref int
		wantNH   string
	}{
		{"inet.0", "0.0.0.0/0", 10, "192.0.2.10"},
		{"inet.0", "10.10.0.0/16", 15, "192.0.2.15"},
		{"inet.0", "10.20.0.0/16", 100, "192.0.2.100"},
		{"inet.0", "10.40.0.0/16", 170, "192.0.2.171"},
		{"inet6.0", "::/0", 200, "2001:db8::200"},
	} {
		fwd := findForward(tc.table, tc.dest)
		if fwd == nil {
			t.Fatalf("expected learned route %s %s to coexist ahead of generate discard, got %+v", tc.table, tc.dest, routes)
		}
		if fwd.Preference != tc.wantPref || len(fwd.NextHops) != 1 || fwd.NextHops[0] != tc.wantNH {
			t.Errorf("%s %s learned route = %+v, want pref=%d nh=%s", tc.table, tc.dest, fwd, tc.wantPref, tc.wantNH)
		}
	}

	// Control: BGP (170) is still suppressed by default generate (130).
	if bgp := findForward("inet.0", "10.30.0.0/16"); bgp != nil {
		t.Errorf("BGP (170) should not outrank default generate discard (130), got %+v", bgp)
	}
}

// #17735/#19270: on lenient load / HA peer-sync with active global IS-IS,
// renderGenerateRoutes withholds generate blackholes whose effective
// preference falls in 15..114. buildRouteSnapshots must mirror that gate so
// userspace-dp neither blackholes traffic FRR forwards nor suppresses a live
// IS-IS route at preference 15 (`15 <= 15`). Preferences outside 15..114
// (14 and default 130) remain published.
func TestGenerateRouteISISConflictWithheldInSnapshot19270(t *testing.T) {
	origRules := ruleListFn
	t.Cleanup(func() { ruleListFn = origRules })
	ruleListFn = func(int) ([]netlink.Rule, error) { return nil, nil }
	withLearnedRoutes(t, fixedLearned(
		routing.LearnedRoute{
			TableID: 254, Family: netlink.FAMILY_V4, Destination: "10.15.0.0/16",
			Protocol: "isis", NextHops: []string{"192.0.2.15"},
		},
		routing.LearnedRoute{
			TableID: 254, Family: netlink.FAMILY_V4, Destination: "10.20.0.0/16",
			Protocol: "isis", NextHops: []string{"192.0.2.20"},
		},
	))

	cfg := &config.Config{}
	cfg.Protocols.ISIS = &config.ISISConfig{
		NET:        "49.0001.0000.0000.0001.00",
		Interfaces: []*config.ISISInterface{{Name: "ge-0-0-0"}},
	}
	cfg.RoutingOptions.StaticRoutes = []*config.StaticRoute{{
		Destination: "0.0.0.0/0",
		Preference:  5,
		NextHops:    []config.NextHopEntry{{Address: "198.51.100.1"}},
	}}
	cfg.RoutingOptions.GenerateRoutes = []*config.GenerateRoute{
		// Conflicting 15..114 -> withheld; live IS-IS route & default fallback survive.
		{Prefix: "10.15.0.0/16", Discard: true, Preference: 15, HasPreference: true},
		{Prefix: "10.20.0.0/16", Discard: true, Preference: 20, HasPreference: true},
		// Non-conflicting boundaries -> still published.
		{Prefix: "10.14.0.0/16", Discard: true, Preference: 14, HasPreference: true},
		{Prefix: "10.130.0.0/16", Discard: true},
	}

	routes, _, err := buildRouteSnapshots(cfg, nil, nil)
	if err != nil {
		t.Fatalf("buildRouteSnapshots: %v", err)
	}

	find := func(dest string, discard bool) *RouteSnapshot {
		for i := range routes {
			r := &routes[i]
			if r.Table == "inet.0" && r.Destination == dest && r.Discard == discard {
				return r
			}
		}
		return nil
	}

	for _, withheld := range []string{"10.15.0.0/16", "10.20.0.0/16"} {
		if got := find(withheld, true); got != nil {
			t.Errorf("IS-IS-conflicting generate route %s must be withheld from snapshot, got %+v", withheld, got)
		}
	}
	for _, tc := range []struct {
		dest   string
		wantNH string
	}{
		{"10.15.0.0/16", "192.0.2.15"},
		{"10.20.0.0/16", "192.0.2.20"},
	} {
		// With the conflicting generate discard withheld, no configured route
		// competes at this prefix, so addLearnedRouteSnapshots imports the live
		// IS-IS route at LearnedRouteImportPreference (200).
		fwd := find(tc.dest, false)
		if fwd == nil || fwd.Preference != routing.LearnedRouteImportPreference || len(fwd.NextHops) != 1 || fwd.NextHops[0] != tc.wantNH {
			t.Errorf("live IS-IS route %s was suppressed or wrong: %+v", tc.dest, fwd)
		}
	}
	if got := find("0.0.0.0/0", false); got == nil || got.Preference != 5 {
		t.Errorf("default static fallback missing: %+v", got)
	}
	for _, tc := range []struct {
		dest     string
		wantPref int
	}{
		{"10.14.0.0/16", 14},
		{"10.130.0.0/16", 130},
	} {
		got := find(tc.dest, true)
		if got == nil || got.Preference != tc.wantPref {
			t.Errorf("non-conflicting generate route %s = %+v, want discard pref %d", tc.dest, got, tc.wantPref)
		}
	}
}
