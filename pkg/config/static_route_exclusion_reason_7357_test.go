package config

import (
	"strings"
	"testing"
)

// #7357 items 3-5: the SUBSTANCE tests for the shared static-route drop
// predicate. The builder (buildRouteSnapshots) and the `show routing-options` /
// `show routing-instances` renderers both consult this, so what it decides is
// the contract between them.

func srExclCfg7357(global, globalV6 []*StaticRoute, instances []*RoutingInstanceConfig) *Config {
	cfg := &Config{}
	// #9810: one unclaimed unit (N=1) so each leak costs one slot, as the window boundary below assumes.
	cfg.Interfaces.Interfaces = map[string]*InterfaceConfig{
		"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*InterfaceUnit{0: {Number: 0}}},
	}
	cfg.RoutingOptions.StaticRoutes = global
	cfg.RoutingOptions.Inet6StaticRoutes = globalV6
	cfg.RoutingInstances = instances
	return cfg
}

func TestStaticRouteExcludedReasonPerRouteCauses_7357(t *testing.T) {
	defined := map[string]struct{}{"vrf-a": {}}

	for _, tc := range []struct {
		name        string
		sr          *StaticRoute
		perInstance bool
		wantSubstr  string // "" means MUST NOT be excluded
	}{
		{
			name:       "eligible global next-table is NOT excluded",
			sr:         &StaticRoute{Destination: "10.0.0.0/8", NextTable: "vrf-a"},
			wantSubstr: "",
		},
		{
			// The control that stops an unconditional "excluded" from passing
			// every other row: an ordinary next-hop route has no next-table and
			// is never this predicate's business.
			name:       "plain next-hop route is NOT excluded",
			sr:         &StaticRoute{Destination: "10.1.0.0/16", NextHops: []NextHopEntry{{Address: "10.0.0.1"}}},
			wantSubstr: "",
		},
		{
			name:       "undefined target instance",
			sr:         &StaticRoute{Destination: "10.0.0.0/8", NextTable: "nope"},
			wantSubstr: "not defined",
		},
		{
			name:       "unparseable destination",
			sr:         &StaticRoute{Destination: "not-a-cidr", NextTable: "vrf-a"},
			wantSubstr: "does not parse",
		},
		{
			name:        "per-instance next-table with defined target is admitted 19587",
			sr:          &StaticRoute{Destination: "10.0.0.0/8", NextTable: "vrf-a"},
			perInstance: true,
			wantSubstr:  "",
		},
		{
			name:        "per-instance next-table with undefined target is still excluded 19587",
			sr:          &StaticRoute{Destination: "10.0.0.0/8", NextTable: "nope"},
			perInstance: true,
			wantSubstr:  "not defined",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := StaticRouteExcludedReason(tc.sr, tc.perInstance, defined)
			if tc.wantSubstr == "" {
				if got != "" {
					t.Fatalf("StaticRouteExcludedReason = %q, want \"\" — this route IS installed, "+
						"and annotating it would tell the operator a live route is dead", got)
				}
				return
			}
			if !strings.Contains(got, tc.wantSubstr) {
				t.Fatalf("StaticRouteExcludedReason = %q, want a reason containing %q", got, tc.wantSubstr)
			}
		})
	}
}

func TestStaticRouteExclusionsBoundsTheNextTableWindow_7357(t *testing.T) {
	// #19587 lifted the legacy 100-entry next-table window cap: all eligible
	// global next-table leaks are published without truncation.
	var global []*StaticRoute
	for i := 0; i < NextTableRuleWindow+2; i++ {
		global = append(global, &StaticRoute{
			Destination: "10.0.0.0/8",
			NextTable:   "vrf-a",
		})
	}
	cfg := srExclCfg7357(global, nil, []*RoutingInstanceConfig{{Name: "vrf-a"}})

	excl := StaticRouteExclusions(cfg)
	for i := 0; i < len(global); i++ {
		if reason := excl[global[i]]; reason != "" {
			t.Fatalf("route %d must not be window-excluded after #19587: %q", i, reason)
		}
	}
}

func TestStaticRouteExclusionsWindowIgnoresPerInstanceRoutes_7357(t *testing.T) {
	var global []*StaticRoute
	for i := 0; i < NextTableRuleWindow; i++ {
		global = append(global, &StaticRoute{Destination: "10.0.0.0/8", NextTable: "vrf-a"})
	}
	var perInst []*StaticRoute
	for i := 0; i < 10; i++ {
		perInst = append(perInst, &StaticRoute{Destination: "10.0.0.0/8", NextTable: "vrf-a"})
	}
	cfg := srExclCfg7357(global, nil, []*RoutingInstanceConfig{
		{Name: "vrf-a", StaticRoutes: perInst},
	})

	excl := StaticRouteExclusions(cfg)
	for i, sr := range global {
		if reason := excl[sr]; reason != "" {
			t.Fatalf("global route %d was excluded (%q)", i, reason)
		}
	}
	// #19587: valid per-instance next-table routes are now admitted too.
	for i, sr := range perInst {
		if reason := excl[sr]; reason != "" {
			t.Errorf("per-instance route %d was unexpectedly excluded: %q", i, reason)
		}
	}
}
