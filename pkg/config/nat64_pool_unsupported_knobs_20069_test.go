package config

import (
	"strings"
	"testing"
)

// TestNAT64RejectsPoolRoutingInstanceAndOverloadingFactor20069 proves #20069:
// NAT64 must reject source pools carrying `routing-instance` or
// `port-overloading-factor` at strict commit (since the NAT64 wire snapshot
// ignores both knobs), downgrade to a warning on tolerant load, and leave
// ordinary source NAT pools carrying those knobs unaffected (#19581).
func TestNAT64RejectsPoolRoutingInstanceAndOverloadingFactor20069(t *testing.T) {
	t.Run("nat64-pool-routing-instance-rejected", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set routing-instances vrf-egress instance-type virtual-router",
			"set security nat source pool p64 address 203.0.113.10/32",
			"set security nat source pool p64 routing-instance vrf-egress",
			"set security nat nat64 rule-set rs64 prefix 64:ff9b::/96",
			"set security nat nat64 rule-set rs64 source-pool p64",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatalf("expected NAT64 reference to pool with routing-instance to fail strict commit")
		}
		if !strings.Contains(err.Error(), "routing-instance") || !strings.Contains(err.Error(), "p64") {
			t.Fatalf("error %q must name routing-instance and pool p64", err.Error())
		}
		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		found := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "routing-instance") && strings.Contains(w, "p64") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected lenient warning naming routing-instance and p64, got %v", cfg.Warnings)
		}
	})

	t.Run("nat64-pool-port-overloading-factor-rejected", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set security nat source pool p64 address 203.0.113.10/32",
			"set security nat source pool p64 port-overloading-factor 4",
			"set security nat nat64 rule-set rs64 prefix 64:ff9b::/96",
			"set security nat nat64 rule-set rs64 source-pool p64",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatalf("expected NAT64 reference to pool with port-overloading-factor to fail strict commit")
		}
		if !strings.Contains(err.Error(), "port-overloading-factor") || !strings.Contains(err.Error(), "p64") {
			t.Fatalf("error %q must name port-overloading-factor and pool p64", err.Error())
		}
	})

	t.Run("ordinary-snat-pool-with-both-knobs-still-clean", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set routing-instances vrf-egress instance-type virtual-router",
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security nat source pool psnat address 203.0.113.20/32",
			"set security nat source pool psnat routing-instance vrf-egress",
			"set security nat source pool psnat port-overloading-factor 4",
			"set security nat source rule-set rs1 from zone trust",
			"set security nat source rule-set rs1 to zone untrust",
			"set security nat source rule-set rs1 rule r1 match source-address 10.0.0.0/24",
			"set security nat source rule-set rs1 rule r1 then source-nat pool psnat",
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("ordinary source NAT pool with routing-instance + port-overloading-factor must still compile cleanly: %v", err)
		}
	})

	t.Run("clean-nat64-pool-still-compiles", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set security nat source pool p64 address 203.0.113.10/32",
			"set security nat nat64 rule-set rs64 prefix 64:ff9b::/96",
			"set security nat nat64 rule-set rs64 source-pool p64",
		})
		if _, err := CompileConfig(tree); err != nil {
			t.Fatalf("clean NAT64 source pool must compile: %v", err)
		}
	})
}
