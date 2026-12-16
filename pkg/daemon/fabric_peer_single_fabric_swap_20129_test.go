package daemon

import (
	"context"
	"log/slog"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
)

// TestSingleFabricSplitStanzaPeerMemberSwap20129 verifies #20129 in the
// shipped single-fabric split-stanza topology (fab0={ge-0/0/0}, fab1={ge-7/0/0})
// where node 0 selects FabricInterface="fab0" and node 1 selects
// FabricInterface="fab1":
//   - When node 1 swaps its fabric NIC (ge-7/0/0 -> ge-7/0/1) with no
//     incarnation change, node 0 (observer) opens the peer-MAC rotation window,
//     rotates cleanly to node 1's new reachable MAC, and raises zero takeover
//     conflict alarm.
//   - On the same commit, node 1 (swapping node) must NOT open a spurious
//     rotation window for node 0's unchanged peer MAC: a competing decoy MAC on
//     node 1 is still rejected and triggers a conflict alarm.
func TestSingleFabricSplitStanzaPeerMemberSwap20129(t *testing.T) {
	const newNode1MAC = "02:00:00:00:00:dd"

	compileSplitSingleFabric := func(nodeID int, fab0Member, fab1Member, peerIP string) *config.Config {
		localFab := "fab0"
		fab0Local, fab1Local := fab0Member, ""
		if nodeID == 1 {
			localFab = "fab1"
			fab0Local, fab1Local = "", fab1Member
		}
		return &config.Config{
			Chassis: config.ChassisConfig{
				Cluster: &config.ClusterConfig{
					ClusterID:         1,
					NodeID:            nodeID,
					FabricInterface:   localFab,
					FabricPeerAddress: peerIP,
				},
			},
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"fab0": {Name: "fab0", LocalFabricMember: fab0Local, FabricMembers: []string{fab0Member}},
					"fab1": {Name: "fab1", LocalFabricMember: fab1Local, FabricMembers: []string{fab1Member}},
				},
			},
		}
	}

	t.Run("observer node 0 rotates cleanly when peer node 1 swaps fab1 member", func(t *testing.T) {
		f := newTakeoverTestFixture19489(t, 0)
		f.d.daemonCtx = context.Background()
		f.d.cluster = cluster.NewManager(0, 1)
		ch0 := make(chan struct{}, 4)
		f.d.clusterCommsMu.Lock()
		f.d.fabricSlots[0].refreshCh = ch0
		f.d.clusterCommsMu.Unlock()

		// Seed initial boot config and pin node 1's initial MAC.
		cfgBefore := compileSplitSingleFabric(0, "ge-0/0/0", "ge-7/0/0", f.peerIP)
		f.d.reconcileFabricMemberPins(cfgBefore)
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 100, bootEpochLatched: true})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh on node 0 failed")
		}
		drainChan19489(ch0)

		// Live swap of node 1's fab1 member (ge-7/0/0 -> ge-7/0/1), same incarnation.
		cfgAfter := compileSplitSingleFabric(0, "ge-0/0/0", "ge-7/0/1", f.peerIP)
		f.d.reconcileFabricMemberPins(cfgAfter)
		if n := drainChan19489(ch0); n != 1 {
			t.Fatalf("node 0 observer refreshCh wakes = %d, want 1 after peer fab1 member swap", n)
		}

		// Hitless before peer switches NIC: old MAC still reachable stays pinned.
		if !f.refresh() {
			t.Fatal("hitless refresh before peer switches NIC failed")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != fabPeerTestPeerMAC {
			t.Fatalf("pin before peer switches NIC = %v, want %s", got, fabPeerTestPeerMAC)
		}

		// Peer switches NIC -> new MAC becomes NUD_REACHABLE, old MAC gone.
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, newNode1MAC))
		if !f.refresh() {
			t.Fatal("observer node 0 failed to rotate to swapped peer MAC")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != newNode1MAC {
			t.Fatalf("node 0 pin after peer NIC swap = %v, want %s", got, newNode1MAC)
		}
		if alarms := f.mon.Alarms(); len(alarms) != 0 {
			t.Fatalf("unexpected takeover conflict alarms on legitimate peer NIC swap: %v", alarms)
		}
		if warns := f.logs.count(slog.LevelWarn, "competing"); warns != 0 {
			t.Fatalf("unexpected competing-MAC warnings on legitimate peer NIC swap: %d", warns)
		}
	})

	t.Run("swapping node 1 does NOT open spurious rotation window for unchanged node 0", func(t *testing.T) {
		f := newTakeoverTestFixture19489(t, 0)
		f.d.daemonCtx = context.Background()
		f.d.cluster = cluster.NewManager(1, 1)
		ch0 := make(chan struct{}, 4)
		f.d.clusterCommsMu.Lock()
		f.d.fabricSlots[0].refreshCh = ch0
		f.d.clusterCommsMu.Unlock()

		// Seed initial boot config on node 1 and pin node 0's MAC.
		cfgBefore := compileSplitSingleFabric(1, "ge-0/0/0", "ge-7/0/0", f.peerIP)
		f.d.reconcileFabricMemberPins(cfgBefore)
		f.setIncarnation(fabricPeerIncarnation{bootEpoch: 200, bootEpochLatched: true})
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestPeerMAC))
		if !f.refresh() {
			t.Fatal("initial refresh on node 1 failed")
		}
		drainChan19489(ch0)

		// Node 1 swaps its OWN local fab1 member (ge-7/0/0 -> ge-7/0/1);
		// node 0's fab0 member is UNCHANGED.
		cfgAfter := compileSplitSingleFabric(1, "ge-0/0/0", "ge-7/0/1", f.peerIP)
		f.d.reconcileFabricMemberPins(cfgAfter)
		if n := drainChan19489(ch0); n != 0 {
			t.Fatalf("swapping node 1 unexpectedly opened rotation window (wakes=%d) for unchanged peer node 0", n)
		}

		// A competing decoy MAC claiming node 0's peer IP must still be rejected
		// (refresh retains the pinned MAC without programming the intruder).
		f.setOverlayV4(fabPeerNeigh(t, f.peerIP, fabPeerTestDecoyMAC))
		if !f.refresh() {
			t.Fatal("refreshFabricFwdSlot returned false; expected retain on populated slot without redirecting to decoy")
		}
		if got := f.d.fabricPeerMACHint(0); got == nil || got.String() != fabPeerTestPeerMAC {
			t.Fatalf("node 1 pin after decoy = %v, want retained %s", got, fabPeerTestPeerMAC)
		}
		for _, m := range f.rec.programmedPeerMACs() {
			if m == fabPeerTestDecoyMAC {
				t.Fatalf("decoy MAC %s was programmed as fabric peer after local-only member swap", fabPeerTestDecoyMAC)
			}
		}
		if alarms := f.mon.Alarms(); len(alarms) == 0 {
			t.Fatal("expected takeover conflict alarm when decoy claimed unchanged peer on swapping node")
		}
	})
}

// TestDualFabricPeerMemberSignatureIsolation20129 verifies that in dual-fabric
// topologies, fabricPeerMemberSignature tracks only the remote peer's members
// per slot so local-only member changes do not open rotation windows and
// slot-1 peer swaps affect only slot 1.
func TestDualFabricPeerMemberSignatureIsolation20129(t *testing.T) {
	cfg := &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ClusterID:        1,
				NodeID:           0,
				FabricInterface:  "fab0",
				Fabric1Interface: "fab1",
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"fab0": {Name: "fab0", LocalFabricMember: "ge-0/0/0", FabricMembers: []string{"ge-0/0/0", "ge-7/0/0"}},
				"fab1": {Name: "fab1", LocalFabricMember: "ge-0/0/1", FabricMembers: []string{"ge-0/0/1", "ge-7/0/1"}},
			},
		},
	}

	if got := fabricPeerMemberSignature(cfg, nil, 0); got != "ge-7/0/0" {
		t.Fatalf("slot 0 peer sig = %q, want ge-7/0/0", got)
	}
	if got := fabricPeerMemberSignature(cfg, nil, 1); got != "ge-7/0/1" {
		t.Fatalf("slot 1 peer sig = %q, want ge-7/0/1", got)
	}

	// Local-only member swap on fab0 leaves both peer signatures unchanged.
	cfg.Interfaces.Interfaces["fab0"].LocalFabricMember = "ge-0/0/2"
	cfg.Interfaces.Interfaces["fab0"].FabricMembers = []string{"ge-0/0/2", "ge-7/0/0"}
	if got := fabricPeerMemberSignature(cfg, nil, 0); got != "ge-7/0/0" {
		t.Fatalf("slot 0 peer sig after local swap = %q, want unchanged ge-7/0/0", got)
	}

	// Peer member swap on fab1 changes only slot 1.
	cfg.Interfaces.Interfaces["fab1"].FabricMembers = []string{"ge-0/0/1", "ge-7/0/2"}
	if got := fabricPeerMemberSignature(cfg, nil, 0); got != "ge-7/0/0" {
		t.Fatalf("slot 0 peer sig after fab1 peer swap = %q, want unchanged ge-7/0/0", got)
	}
	if got := fabricPeerMemberSignature(cfg, nil, 1); got != "ge-7/0/2" {
		t.Fatalf("slot 1 peer sig after fab1 peer swap = %q, want ge-7/0/2", got)
	}
}
