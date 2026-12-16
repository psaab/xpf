package config

import (
	"strings"
	"testing"
)

// TestSourceNATPoolExcludeEffectiveGatesAndCapacity20286 proves #20286:
// pool `exclude-address` must be subtracted across strict emptiness validation,
// SourceNATPoolUnusableReason, SourceNATPoolReportableAddresses, and
// SourceNATPoolExpandedAddresses so an all-excluded pool is rejected at strict
// commit (and reports empty_pool / 0 capacity on lenient load) and a partially
// excluded pool reports its exact post-exclusion cardinality.
func TestSourceNATPoolExcludeEffectiveGatesAndCapacity20286(t *testing.T) {
	t.Run("all-excluded-single-host-rejected-strict-and-empty-lenient", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security nat source pool p1 address 203.0.113.100/32",
			"set security nat source pool p1 exclude 203.0.113.100/32",
			"set security nat source rule-set rs1 from zone trust",
			"set security nat source rule-set rs1 to zone untrust",
			"set security nat source rule-set rs1 rule r1 match source-address 10.0.0.0/24",
			"set security nat source rule-set rs1 rule r1 then source-nat pool p1",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatalf("expected all-excluded referenced source-nat pool to fail strict commit")
		}
		if !strings.Contains(err.Error(), "excluded") {
			t.Fatalf("error %q must name pool exclusion", err.Error())
		}

		cfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		pool := cfg.Security.NAT.SourcePools["p1"]
		if reason := SourceNATPoolUnusableReason(pool); reason != "empty_pool" {
			t.Fatalf("SourceNATPoolUnusableReason = %q, want empty_pool", reason)
		}
		count, reason := SourceNATPoolReportableAddresses(pool, "p1", nil)
		if count != 0 || reason != "empty_pool" {
			t.Fatalf("SourceNATPoolReportableAddresses = (%d, %q), want (0, empty_pool)", count, reason)
		}
		if addrs, ok := SourceNATPoolExpandedAddresses(pool); ok || len(addrs) != 0 {
			t.Fatalf("SourceNATPoolExpandedAddresses = (%v, %v), want (nil, false)", addrs, ok)
		}
	})

	t.Run("all-excluded-prefix-by-range-rejected", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security nat source pool p1 address 203.0.113.0/30",
			"set security nat source pool p1 exclude 203.0.113.0 to 203.0.113.3",
			"set security nat source rule-set rs1 from zone trust",
			"set security nat source rule-set rs1 to zone untrust",
			"set security nat source rule-set rs1 rule r1 match source-address 10.0.0.0/24",
			"set security nat source rule-set rs1 rule r1 then source-nat pool p1",
		})
		if _, err := CompileConfig(tree); err == nil {
			t.Fatalf("expected /30 completely covered by exclude range to fail strict commit")
		}
	})

	t.Run("half-excluded-prefix-counts-exact-remaining", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security nat source pool p1 address 203.0.113.0/28",
			"set security nat source pool p1 exclude 203.0.113.0/29",
			"set security nat source pool p1 exclude 203.0.113.10 to 203.0.113.11",
			"set security nat source rule-set rs1 from zone trust",
			"set security nat source rule-set rs1 to zone untrust",
			"set security nat source rule-set rs1 rule r1 match source-address 10.0.0.0/24",
			"set security nat source rule-set rs1 rule r1 then source-nat pool p1",
		})
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("partially excluded pool must compile cleanly: %v", err)
		}
		pool := cfg.Security.NAT.SourcePools["p1"]
		if reason := SourceNATPoolUnusableReason(pool); reason != "" {
			t.Fatalf("SourceNATPoolUnusableReason = %q, want empty", reason)
		}
		// /28 = 16 addrs; minus /29 (8 addrs: .0..7) minus .10..11 (2 addrs) = 6 addrs.
		count, reason := SourceNATPoolReportableAddresses(pool, "p1", nil)
		if count != 6 || reason != "" {
			t.Fatalf("SourceNATPoolReportableAddresses = (%d, %q), want (6, \"\")", count, reason)
		}
		expanded, ok := SourceNATPoolExpandedAddresses(pool)
		if !ok || len(expanded) != 6 {
			t.Fatalf("SourceNATPoolExpandedAddresses = (%d addrs, ok=%v), want (6, true)", len(expanded), ok)
		}
	})

	t.Run("overlapping-members-and-excludes-deduplicated", func(t *testing.T) {
		pool := &NATPool{
			Addresses:        []string{"203.0.113.0/30", "203.0.113.2/31"},
			ExcludeAddresses: []string{"203.0.113.1/32", "203.0.113.1 to 203.0.113.2"},
		}
		// Union of members is .0, .1, .2, .3 (4 addrs); excluded is .1, .2 -> 2 left (.0, .3).
		count, reason := SourceNATPoolReportableAddresses(pool, "p-ov", nil)
		if count != 2 || reason != "" {
			t.Fatalf("SourceNATPoolReportableAddresses = (%d, %q), want (2, \"\")", count, reason)
		}
	})

	t.Run("zone-scoped-and-malformed-exclude-rejected-and-invalid-pool", func(t *testing.T) {
		for _, badExclude := range []string{"fe80::1%eth0", "fe80::1%eth0 to fe80::2%eth0", "not-an-ip"} {
			tree := buildTree(t, []string{
				"set security zones security-zone trust",
				"set security zones security-zone untrust",
				"set security nat source pool p1 address 2001:db8::/126",
				"set security nat source pool p1 exclude " + badExclude,
				"set security nat source rule-set rs1 from zone trust",
				"set security nat source rule-set rs1 to zone untrust",
				"set security nat source rule-set rs1 rule r1 match source-address 2001:db8:1::/64",
				"set security nat source rule-set rs1 rule r1 then source-nat pool p1",
			})
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("expected strict commit to reject bad/zone-scoped exclude %q", badExclude)
			}
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient(%q): %v", badExclude, err)
			}
			pool := cfg.Security.NAT.SourcePools["p1"]
			if reason := SourceNATPoolUnusableReason(pool); reason != "invalid_pool" {
				t.Fatalf("SourceNATPoolUnusableReason(%q) = %q, want invalid_pool", badExclude, reason)
			}
		}
	})

	t.Run("dual-stack-pool-with-v4-fully-excluded-fails-family-gate-and-deterministic", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set security zones security-zone trust",
			"set security zones security-zone untrust",
			"set security nat source pool pdual address 203.0.113.10/32",
			"set security nat source pool pdual address 2001:db8::10/128",
			"set security nat source pool pdual exclude 203.0.113.10/32",
			"set security nat source rule-set rs1 from zone trust",
			"set security nat source rule-set rs1 to zone untrust",
			"set security nat source rule-set rs1 rule r1 match source-address 10.0.0.0/24",
			"set security nat source rule-set rs1 rule r1 then source-nat pool pdual",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatalf("expected dual-stack pool with all IPv4 addresses excluded to fail #16600 family gate")
		}
		if !strings.Contains(err.Error(), "WrongAddressFamily") {
			t.Fatalf("error %q must report WrongAddressFamily", err.Error())
		}

		// DeterministicPoolEnforcedWithRef must return false when all IPv4 hosts
		// in a dual-stack deterministic pool are excluded.
		detPool := &NATPool{
			Addresses:        []string{"203.0.113.10/32", "2001:db8::10/128"},
			ExcludeAddresses: []string{"203.0.113.10/32"},
			Deterministic: &DeterministicNATConfig{
				BlockSize:   64,
				HostAddress: "10.0.0.0/24",
			},
		}
		if DeterministicPoolEnforcedWithRef(detPool, DeterministicPoolRefState{SNAT: true}) {
			t.Fatalf("DeterministicPoolEnforcedWithRef must be false when all IPv4 hosts are excluded")
		}
	})
}
