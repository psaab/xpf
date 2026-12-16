package userspace

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestNAT64SnapshotFailsClosedOnUnsupportedPoolKnobs20069 proves #20069
// lenient-load defense in depth: if a NAT64 config referencing a source pool
// with `routing-instance` or `port-overloading-factor` arrives via tolerant
// load / HA peer-sync, buildNAT64Snapshots marks the pool unusable with a
// distinct PoolUnusableReason and clears PoolAddresses instead of silently
// ignoring either knob.
func TestNAT64SnapshotFailsClosedOnUnsupportedPoolKnobs20069(t *testing.T) {
	compileLenient := func(t *testing.T, cmds []string) *config.Config {
		t.Helper()
		tree := &config.ConfigTree{}
		for _, cmd := range cmds {
			if err := tree.SetPath(strings.Fields(cmd)[1:]); err != nil {
				t.Fatalf("SetPath(%q): %v", cmd, err)
			}
		}
		cfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		return cfg
	}

	t.Run("routing-instance-fails-closed", func(t *testing.T) {
		cfg := compileLenient(t, []string{
			"set routing-instances vrf-egress instance-type virtual-router",
			"set security nat source pool p64 address 203.0.113.10/32",
			"set security nat source pool p64 routing-instance vrf-egress",
			"set security nat nat64 rule-set rs64 prefix 64:ff9b::/96",
			"set security nat nat64 rule-set rs64 source-pool p64",
		})
		snaps := buildNAT64Snapshots(cfg)
		if len(snaps) != 1 {
			t.Fatalf("expected 1 NAT64 snapshot, got %d", len(snaps))
		}
		if !snaps[0].PoolUnusable || len(snaps[0].PoolAddresses) != 0 {
			t.Fatalf("expected fail-closed PoolUnusable=true & empty PoolAddresses, got %+v", snaps[0])
		}
		if snaps[0].PoolUnusableReason != "nat64_routing_instance_unsupported" {
			t.Fatalf("PoolUnusableReason = %q, want nat64_routing_instance_unsupported", snaps[0].PoolUnusableReason)
		}
	})

	t.Run("port-overloading-factor-fails-closed", func(t *testing.T) {
		cfg := compileLenient(t, []string{
			"set security nat source pool p64 address 203.0.113.10/32",
			"set security nat source pool p64 port-overloading-factor 4",
			"set security nat nat64 rule-set rs64 prefix 64:ff9b::/96",
			"set security nat nat64 rule-set rs64 source-pool p64",
		})
		snaps := buildNAT64Snapshots(cfg)
		if len(snaps) != 1 {
			t.Fatalf("expected 1 NAT64 snapshot, got %d", len(snaps))
		}
		if !snaps[0].PoolUnusable || len(snaps[0].PoolAddresses) != 0 {
			t.Fatalf("expected fail-closed PoolUnusable=true & empty PoolAddresses, got %+v", snaps[0])
		}
		if snaps[0].PoolUnusableReason != "nat64_port_overloading_unsupported" {
			t.Fatalf("PoolUnusableReason = %q, want nat64_port_overloading_unsupported", snaps[0].PoolUnusableReason)
		}
	})

	t.Run("clean-nat64-pool-control-usable", func(t *testing.T) {
		cfg := compileLenient(t, []string{
			"set security nat source pool p64 address 203.0.113.10/32",
			"set security nat nat64 rule-set rs64 prefix 64:ff9b::/96",
			"set security nat nat64 rule-set rs64 source-pool p64",
		})
		snaps := buildNAT64Snapshots(cfg)
		if len(snaps) != 1 || snaps[0].PoolUnusable || len(snaps[0].PoolAddresses) != 1 {
			t.Fatalf("clean NAT64 pool control must remain usable, got %+v", snaps)
		}
	})
}
