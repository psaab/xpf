package daemon

import (
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ra"
)

// TestClusterRAConfigSetsSingleOwnershipWalk_19907 verifies #19907:
// clusterRAConfigSets must perform exactly ONE RETH ownership walk regardless
// of how many redundancy groups are configured (1, 4, 16), while preserving
// active/inactive selection, tagged VLAN units, inactive shared-source silent
// suppression, and ambiguous shared-name precedence.
func TestClusterRAConfigSetsSingleOwnershipWalk_19907(t *testing.T) {
	for _, rgCount := range []int{1, 4, 16} {
		t.Run(fmt.Sprintf("rgs=%d", rgCount), func(t *testing.T) {
			ifaces := make(map[string]*config.InterfaceConfig)
			var raIfaces []*config.RAInterfaceConfig
			masters := make(map[int]bool)

			for rg := 1; rg <= rgCount; rg++ {
				rethName := fmt.Sprintf("reth%d", rg-1)
				physName := fmt.Sprintf("ge-0/0/%d", rg-1)
				vlanID := 100 + rg
				ifaces[physName] = &config.InterfaceConfig{
					Name:            physName,
					RedundantParent: rethName,
				}
				ifaces[rethName] = &config.InterfaceConfig{
					Name:            rethName,
					RedundancyGroup: rg,
					Units: map[int]*config.InterfaceUnit{
						0:      {Number: 0, Addresses: []string{fmt.Sprintf("2001:db8:%x::1/64", rg)}},
						vlanID: {Number: vlanID, VlanID: vlanID, Addresses: []string{fmt.Sprintf("2001:db8:1%x::1/64", rg)}},
					},
				}
				// Odd RGs are active (owned); even RGs are inactive.
				masters[rg] = rg%2 == 1
				raIfaces = append(raIfaces,
					&config.RAInterfaceConfig{
						Interface:       fmt.Sprintf("%s.0", rethName),
						SourceLinkLocal: cluster.StableRethLinkLocal(1, rg-1).String(),
						Prefixes:        []*config.RAPrefix{{Prefix: fmt.Sprintf("2001:db8:%x::/64", rg)}},
					},
					&config.RAInterfaceConfig{
						Interface:       fmt.Sprintf("%s.%d", rethName, vlanID),
						SourceLinkLocal: cluster.StableRethLinkLocal(1, rg-1).String(),
						Prefixes:        []*config.RAPrefix{{Prefix: fmt.Sprintf("2001:db8:1%x::/64", rg)}},
					},
				)
			}
			// Add a node-local interface (no RG) to confirm it stays desired.
			ifaces["ge-0/0/99"] = &config.InterfaceConfig{
				Name: "ge-0/0/99",
				Units: map[int]*config.InterfaceUnit{
					0: {Number: 0, Addresses: []string{"2001:db8:ff::1/64"}},
				},
			}
			raIfaces = append(raIfaces, &config.RAInterfaceConfig{
				Interface: "ge-0/0/99.0",
				Prefixes:  []*config.RAPrefix{{Prefix: "2001:db8:ff::/64"}},
			})

			cfg := &config.Config{
				Chassis: config.ChassisConfig{
					Cluster: &config.ClusterConfig{ClusterID: 1, NodeID: 0},
				},
				Interfaces: config.InterfacesConfig{Interfaces: ifaces},
				Protocols:  config.ProtocolsConfig{RouterAdvertisement: raIfaces},
			}

			var walks atomic.Int32
			origWalk := clusterRAOwnershipWalkFn
			clusterRAOwnershipWalkFn = func(c *config.Config) (map[string]int, map[string]string) {
				walks.Add(1)
				return origWalk(c)
			}
			t.Cleanup(func() { clusterRAOwnershipWalkFn = origWalk })

			d := &Daemon{
				rgStates:   make(map[int]*rgStateMachine),
				raStatusFn: func() []ra.SenderInfo { return nil },
			}
			for rg, active := range masters {
				d.getOrCreateRGState(rg).SetVRRP(fmt.Sprintf("reth%d", rg-1), active)
			}

			desired, silentStop := d.clusterRAConfigSets(cfg)
			if got := walks.Load(); got != 1 {
				t.Fatalf("RG count %d: ownership walks = %d, want 1 (#19907)", rgCount, got)
			}

			wantActiveRGs := (rgCount + 1) / 2
			wantInactiveRGs := rgCount / 2
			// Each active RG has 2 units (untagged + tagged) plus 1 node-local interface.
			if got, want := len(desired), wantActiveRGs*2+1; got != want {
				t.Fatalf("RG count %d: len(desired) = %d, want %d", rgCount, got, want)
			}
			// Each inactive RG has 2 units with shared stable RETH link-local.
			if got, want := len(silentStop), wantInactiveRGs*2; got != want {
				t.Fatalf("RG count %d: len(silentStop) = %d, want %d", rgCount, got, want)
			}
		})
	}
}

// TestClusterRAConfigSetsSharedNameAmbiguityPreserved_19907 confirms that if an
// active RETH and an inactive RETH ever resolve to the same Linux name, the
// interface remains desired and is NOT silently stopped (matching pre-#19907).
func TestClusterRAConfigSetsSharedNameAmbiguityPreserved_19907(t *testing.T) {
	sharedSource := cluster.StableRethLinkLocal(1, 0).String()
	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{ClusterID: 1, NodeID: 0},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				// reth0 (RG 1, active) resolves to member reth1; reth1 (RG 2,
				// inactive, nominal reth with no members) resolves to itself ("reth1").
				"reth0": {
					Name:            "reth0",
					RedundancyGroup: 1,
					Units:           map[int]*config.InterfaceUnit{0: {Number: 0}},
				},
				"reth1": {
					Name:            "reth1",
					RedundancyGroup: 2,
					RedundantParent: "reth0",
					Units:           map[int]*config.InterfaceUnit{0: {Number: 0}},
				},
			},
		},
		Protocols: config.ProtocolsConfig{
			RouterAdvertisement: []*config.RAInterfaceConfig{
				{Interface: "reth0.0", SourceLinkLocal: sharedSource},
			},
		},
	}

	d := &Daemon{
		rgStates: make(map[int]*rgStateMachine),
		raStatusFn: func() []ra.SenderInfo {
			return []ra.SenderInfo{{Interface: "reth1", State: "active", SrcAddr: sharedSource}}
		},
	}
	d.getOrCreateRGState(1).SetVRRP("reth0", true)
	d.getOrCreateRGState(2).SetVRRP("reth1", false)

	desired, silentStop := d.clusterRAConfigSets(cfg)
	if len(desired) != 1 || desired[0].Interface != "reth1" {
		t.Fatalf("desired = %+v, want [reth1]", desired)
	}
	if len(silentStop) != 0 {
		t.Fatalf("silentStop = %v, want empty when ownedIfaces also contains the shared name", silentStop)
	}
}
