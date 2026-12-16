package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestBridgeDomainSnapshotBVIMACMatchesConfigSSOT20005 pins byte-for-byte
// parity between userspace-dp's BridgeDomainSnapshot.BviMAC and the shared
// config.BridgeDomainEffectiveBVIMAC stamped onto br-<bd> by compiler_iface.go
// and networkd (#20005).
func TestBridgeDomainSnapshotBVIMACMatchesConfigSSOT20005(t *testing.T) {
	cfg := &config.Config{
		BridgeDomains: []*config.BridgeDomainConfig{
			{Name: "bd-derived-0", VlanIDs: []int{100}, RoutingInterface: "irb.10"},
			{Name: "bd-explicit-1", VlanIDs: []int{200}, RoutingInterface: "irb.20", BviMAC: "02:aa:bb:cc:dd:20"},
			{Name: "bd-derived-2", VlanIDs: []int{300}, RoutingInterface: "irb.30"},
		},
	}

	snaps := buildBridgeDomainSnapshots(cfg, nil)
	if len(snaps) != len(cfg.BridgeDomains) {
		t.Fatalf("len(snaps) = %d, want %d", len(snaps), len(cfg.BridgeDomains))
	}
	for i, bd := range cfg.BridgeDomains {
		want := config.BridgeDomainEffectiveBVIMAC(bd, i)
		if snaps[i].BviMAC != want {
			t.Fatalf("bd[%d] (%s): snapshot BviMAC = %q, want config SSOT %q", i, bd.Name, snaps[i].BviMAC, want)
		}
	}
}
