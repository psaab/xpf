package cluster

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/l2announce"
)

// garpRG builds an RG with an explicit gratuitous-arp-count. A count of 0 means
// "no explicit count" — AnnounceBurstCount falls back to the default burst (3).
func garpRG(id, garpCount int) *config.RedundancyGroup {
	return &config.RedundancyGroup{
		ID:                 id,
		NodePriorities:     map[int]int{0: 200},
		GratuitousARPCount: garpCount,
	}
}

func fullConfigWithCluster(cc *config.ClusterConfig) *config.Config {
	return &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: cc,
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.0.0.1/24"}},
					},
				},
				"ge-0/0/0": {
					Name:            "ge-0/0/0",
					RedundantParent: "reth0",
				},
			},
		},
	}
}

// TestAnnounceBurstCountLifecycle_6027_20543 pins GARP burst-count derivation
// through the real production consumer AnnounceBurstCount and AnnounceTargets
// (#20543 removed the dead write-only Manager.garpCounts map that #6027 had
// previously inspected). Across RG add (explicit count), RG removal, same-ID
// re-add with default count, and over-clamp values, AnnounceBurstCount and the
// emitted VIP AnnounceTargets must reflect the current config without latching
// prior incarnations.
func TestAnnounceBurstCountLifecycle_6027_20543(t *testing.T) {
	m := NewManager(0, 1)

	// Add RG 1 with an explicit non-default GARP count.
	addCC := makeConfig(garpRG(1, 7))
	m.UpdateConfig(addCC)
	drainEvents(m, 4)

	addCfg := fullConfigWithCluster(addCC)
	if count, configured, clamped := AnnounceBurstCount(addCfg, 1); count != 7 || configured != 7 || clamped {
		t.Fatalf("after add: AnnounceBurstCount = (%d, %d, %v), want (7, 7, false)", count, configured, clamped)
	}
	if targets := AnnounceTargets(addCfg, 1, nil); len(targets) != 1 || targets[0].Burst != 7 {
		t.Fatalf("after add: AnnounceTargets = %+v, want 1 target with Burst=7", targets)
	}

	// Remove RG 1 from config: AnnounceBurstCount falls back to default.
	rmCC := makeConfig()
	m.UpdateConfig(rmCC)
	drainEvents(m, 4)
	if m.GroupState(1) != nil {
		t.Fatalf("RG 1 should be gone after removal, still present")
	}
	rmCfg := fullConfigWithCluster(rmCC)
	if count, configured, clamped := AnnounceBurstCount(rmCfg, 1); count != l2announce.DefaultAnnounceBurstCount || configured != l2announce.DefaultAnnounceBurstCount || clamped {
		t.Fatalf("after remove: AnnounceBurstCount = (%d, %d, %v), want (%d, %d, false)",
			count, configured, clamped, l2announce.DefaultAnnounceBurstCount, l2announce.DefaultAnnounceBurstCount)
	}

	// Re-add RG 1 with no explicit gratuitous-arp-count: must use default burst.
	readdCC := makeConfig(garpRG(1, 0))
	m.UpdateConfig(readdCC)
	drainEvents(m, 4)
	if m.GroupState(1) == nil {
		t.Fatalf("RG 1 should be present after re-add")
	}
	readdCfg := fullConfigWithCluster(readdCC)
	if count, configured, clamped := AnnounceBurstCount(readdCfg, 1); count != l2announce.DefaultAnnounceBurstCount || configured != l2announce.DefaultAnnounceBurstCount || clamped {
		t.Fatalf("after same-id re-add with default: AnnounceBurstCount = (%d, %d, %v), want (%d, %d, false)",
			count, configured, clamped, l2announce.DefaultAnnounceBurstCount, l2announce.DefaultAnnounceBurstCount)
	}
	if targets := AnnounceTargets(readdCfg, 1, nil); len(targets) != 1 || targets[0].Burst != l2announce.DefaultAnnounceBurstCount {
		t.Fatalf("after re-add: AnnounceTargets = %+v, want 1 target with Burst=%d", targets, l2announce.DefaultAnnounceBurstCount)
	}

	// Over-limit count must clamp to GratuitousARPBurstClamp and report clamped=true.
	over := config.GratuitousARPBurstClamp + 25
	clampedCfg := fullConfigWithCluster(makeConfig(garpRG(1, over)))
	if count, configured, clamped := AnnounceBurstCount(clampedCfg, 1); count != config.GratuitousARPBurstClamp || configured != over || !clamped {
		t.Fatalf("over-limit: AnnounceBurstCount = (%d, %d, %v), want (%d, %d, true)",
			count, configured, clamped, config.GratuitousARPBurstClamp, over)
	}
}
