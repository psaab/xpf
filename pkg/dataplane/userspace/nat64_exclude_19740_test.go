package userspace

import (
	"slices"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestNAT64SnapshotAppliesSourcePoolExclusionsAndFailsClosed19740(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				SourcePools: map[string]*config.NATPool{
					"two-host": {
						Name:             "two-host",
						Addresses:        []string{"203.0.113.1/32", "203.0.113.2/32"},
						ExcludeAddresses: []string{"203.0.113.1/32"},
					},
					"range-excl": {
						Name:             "range-excl",
						Addresses:        []string{"203.0.113.10/32", "203.0.113.11/32", "203.0.113.12/32"},
						ExcludeAddresses: []string{"203.0.113.10 to 203.0.113.11"},
					},
					"all-excl": {
						Name:             "all-excl",
						Addresses:        []string{"203.0.113.20/32", "203.0.113.21/32"},
						ExcludeAddresses: []string{"203.0.113.20/31"},
						Deterministic: &config.DeterministicNATConfig{
							BlockSize:   512,
							HostAddress: "2001:db8:1::/64",
						},
					},
					"bad-excl": {
						Name:             "bad-excl",
						Addresses:        []string{"203.0.113.30/32"},
						ExcludeAddresses: []string{"not-an-ip"},
					},
				},
				NAT64: []*config.NAT64RuleSet{
					{Name: "n1", Prefix: "64:ff9b::/96", SourcePool: "two-host"},
					{Name: "n2", Prefix: "64:ff9b:1::/96", SourcePool: "range-excl"},
					{Name: "n3", Prefix: "64:ff9b:2::/96", SourcePool: "all-excl"},
					{Name: "n4", Prefix: "64:ff9b:3::/96", SourcePool: "bad-excl"},
				},
			},
		},
	}

	snaps := buildNAT64Snapshots(cfg)
	if len(snaps) != 4 {
		t.Fatalf("len(snaps) = %d, want 4", len(snaps))
	}

	// Two-host pool excluding .1 must ship only .2.
	if snaps[0].PoolUnusable {
		t.Fatalf("two-host marked unusable: %s", snaps[0].PoolUnusableReason)
	}
	if !slices.Equal(snaps[0].PoolAddresses, []string{"203.0.113.2/32"}) {
		t.Fatalf("two-host PoolAddresses = %v, want [203.0.113.2/32]", snaps[0].PoolAddresses)
	}

	// Range exclusion removes .10 and .11, leaving only .12.
	if snaps[1].PoolUnusable {
		t.Fatalf("range-excl marked unusable: %s", snaps[1].PoolUnusableReason)
	}
	if !slices.Equal(snaps[1].PoolAddresses, []string{"203.0.113.12/32"}) {
		t.Fatalf("range-excl PoolAddresses = %v, want [203.0.113.12/32]", snaps[1].PoolAddresses)
	}

	// All-excluded pool MUST fail closed (unusable, empty members, no deterministic params).
	if !snaps[2].PoolUnusable || snaps[2].PoolUnusableReason != "all_addresses_excluded" {
		t.Fatalf("all-excl PoolUnusable=%v reason=%q, want true/all_addresses_excluded", snaps[2].PoolUnusable, snaps[2].PoolUnusableReason)
	}
	if len(snaps[2].PoolAddresses) != 0 || snaps[2].DeterministicBlockSize != 0 {
		t.Fatalf("all-excl must clear PoolAddresses and deterministic params: addrs=%v det=%d", snaps[2].PoolAddresses, snaps[2].DeterministicBlockSize)
	}

	// Malformed exclude spec MUST fail closed.
	if !snaps[3].PoolUnusable || snaps[3].PoolUnusableReason != "invalid_pool_exclude" {
		t.Fatalf("bad-excl PoolUnusable=%v reason=%q, want true/invalid_pool_exclude", snaps[3].PoolUnusable, snaps[3].PoolUnusableReason)
	}
}
