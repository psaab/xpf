package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestNAT64SnapshotFailsClosedOnLenientPBAPool19741(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				SourcePools: map[string]*config.NATPool{
					"nat64-pba": {
						Name:      "nat64-pba",
						Addresses: []string{"203.0.113.10/32"},
						BlockAllocation: &config.PortBlockAllocationConfig{
							BlockSize:            64,
							MaximumBlocksPerHost: 1,
						},
					},
				},
				NAT64: []*config.NAT64RuleSet{
					{Name: "n64", Prefix: "64:ff9b::/96", SourcePool: "nat64-pba"},
				},
			},
		},
	}

	snaps := buildNAT64Snapshots(cfg)
	if len(snaps) != 1 {
		t.Fatalf("len(snaps) = %d, want 1", len(snaps))
	}
	if !snaps[0].PoolUnusable || snaps[0].PoolUnusableReason != "nat64_pba_unsupported" {
		t.Fatalf("PoolUnusable=%v reason=%q, want true/nat64_pba_unsupported", snaps[0].PoolUnusable, snaps[0].PoolUnusableReason)
	}
	if len(snaps[0].PoolAddresses) != 0 {
		t.Fatalf("PoolAddresses = %v, want empty on fail-closed NAT64 PBA pool", snaps[0].PoolAddresses)
	}
}
