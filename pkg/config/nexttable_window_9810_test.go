package config

import (
	"fmt"
	"testing"
)

// STEP-0 RED cells for #9810 (SYN-WIN-01 counting unit + N==0 agreement).
// Each route/ingress pair consumes one admission slot; the applier expands it
// into a target lookup and unreachable shadow. Separate static main-table
// exceptions do not consume admission slots. The strict gate and
// StaticRouteExclusions use the same route/ingress accounting. With N=4 and
// L=30, only 25 routes fit.

// mk9810LeakCfg builds a config with n unclaimed default-instance ingress
// units (ge-0/0/0..n-1 unit 0) and L global next-table leaks at DISTINCT
// destinations (distinct: shared fixtures also feed the FIB dedupe key).
func mk9810LeakCfg(n, l int) *Config {
	cfg := &Config{}
	cfg.Interfaces.Interfaces = map[string]*InterfaceConfig{}
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("ge-0/0/%d", i)
		cfg.Interfaces.Interfaces[name] = &InterfaceConfig{
			Name:  name,
			Units: map[int]*InterfaceUnit{0: {Number: 0}},
		}
	}
	cfg.RoutingInstances = []*RoutingInstanceConfig{{Name: "vrf-a", TableID: 100}}
	for i := 0; i < l; i++ {
		cfg.RoutingOptions.StaticRoutes = append(cfg.RoutingOptions.StaticRoutes,
			&StaticRoute{
				Destination: fmt.Sprintf("10.%d.%d.0/24", i/256, i%256),
				NextTable:   "vrf-a",
			})
	}
	return cfg
}

func TestStrictGateCountsPerIngressInterface_9810(t *testing.T) {
	// #19587 lifted the legacy 100-slot global next-table window cap.
	if err := validateRoutingRuleWindowsStrict(mk9810LeakCfg(4, 30)); err != nil {
		t.Fatalf("30 leaks over 4 ingress interfaces must be admitted after #19587, got %v", err)
	}
	if err := validateRoutingRuleWindowsStrict(mk9810LeakCfg(4, 25)); err != nil {
		t.Fatalf("25 leaks over 4 ingress interfaces must pass, got %v", err)
	}
}

func TestStrictGateNoIngressRejectsLeaks_9810(t *testing.T) {
	// #19587 lifted the legacy global-only 100-slot window cap; userspace-dp
	// resolves next-table directly in the FIB without kernel ip-rule slots.
	if err := validateRoutingRuleWindowsStrict(mk9810LeakCfg(0, 1)); err != nil {
		t.Fatalf("next-table leak with no kernel ip-rule window cap must pass (#19587), got %v", err)
	}
	if err := validateRoutingRuleWindowsStrict(mk9810LeakCfg(0, 0)); err != nil {
		t.Fatalf("no leaks must pass silently, got %v", err)
	}
}

func TestStaticRouteExclusionsCostPerIngress_9810(t *testing.T) {
	cfg := mk9810LeakCfg(4, 30)
	excl := StaticRouteExclusions(cfg)
	for i, sr := range cfg.RoutingOptions.StaticRoutes {
		if reason := excl[sr]; reason != "" {
			t.Errorf("leak %d must not be window-excluded after #19587: %q", i, reason)
		}
	}
}

func TestStaticRouteExclusionsNoIngressExcludesAll_9810(t *testing.T) {
	cfg := mk9810LeakCfg(0, 2)
	excl := StaticRouteExclusions(cfg)
	for _, sr := range cfg.RoutingOptions.StaticRoutes {
		if reason := excl[sr]; reason != "" {
			t.Errorf("leak %s must not be excluded after #19587: %q", sr.Destination, reason)
		}
	}
}

func TestStaticRouteExclusionsFamilyOrderMatchesApplier_9810(t *testing.T) {
	cfg := mk9810LeakCfg(1, 0)
	v6dst := &StaticRoute{Destination: "2001:db8::/32", NextTable: "vrf-a"}
	cfg.RoutingOptions.StaticRoutes = append(cfg.RoutingOptions.StaticRoutes, v6dst)
	for i := 0; i < 99; i++ {
		cfg.RoutingOptions.StaticRoutes = append(cfg.RoutingOptions.StaticRoutes,
			&StaticRoute{
				Destination: fmt.Sprintf("10.10.%d.0/24", i),
				NextTable:   "vrf-a",
			})
	}
	v4tail := &StaticRoute{Destination: "10.200.0.0/24", NextTable: "vrf-a"}
	cfg.RoutingOptions.Inet6StaticRoutes = []*StaticRoute{v4tail}

	excl := StaticRouteExclusions(cfg)
	if reason := excl[v6dst]; reason != "" {
		t.Errorf("v6 leak #101 must be published after #19587 lifted 100-entry cap, got %q", reason)
	}
	if reason := excl[v4tail]; reason != "" {
		t.Errorf("v4 leak must be published, got %q", reason)
	}
}

func TestStrictGateNoIngressEndToEnd_9810(t *testing.T) {
	sets := []string{
		"set routing-instances vr instance-type virtual-router",
		"set routing-options static route 10.9.0.0/24 next-table vr.inet.0",
	}
	t.Run("strict admits 19587", func(t *testing.T) {
		tree := flatTreeFromSets(t, sets...)
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("strict commit must admit next-table leak after #19587, got %v", err)
		}
	})
	t.Run("lenient admits 19587", func(t *testing.T) {
		tree := flatTreeFromSets(t, sets...)
		if _, err := CompileConfigLenient(tree); err != nil {
			t.Fatalf("tolerant load must NOT reject next-table leak, got %v", err)
		}
	})
}
