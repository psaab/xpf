package daemon

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

// Compile-time pin: the production userspace adapter satisfies the per-RG
// takeover-readiness interface (#19176).
var _ userspacePeerRGAwareTakeoverReadiness = (*dpuserspace.LegacyDataPlaneAdapter)(nil)

// #19176: daemon readiness wiring passes rgID and peerAlive to
// TakeoverReadyForPeerRG so a broken RETH member on RG2 never marks RG1
// not-ready, while peer-down (#16844), node-global blockers, and unmapped RETH
// members behave accurately.

const twoRGUserspaceSet19176 = "" +
	"set system dataplane-type userspace\n" +
	memberShimSet19140

type rgCall19176 struct {
	peerAlive bool
	rgID      int
}

type rgAwareDP19176 struct {
	dataplane.RuntimeDataPlane
	globalReason string
	rgReasons    map[int][]string
	rgCalls      []rgCall19176
	peerCalls    int
}

func (r *rgAwareDP19176) TakeoverReady() (bool, []string) {
	return r.TakeoverReadyForPeer(true)
}

func (r *rgAwareDP19176) TakeoverReadyForPeer(peerAlive bool) (bool, []string) {
	r.peerCalls++
	return r.TakeoverReadyForPeerRG(peerAlive, 0)
}

func (r *rgAwareDP19176) TakeoverReadyForPeerRG(peerAlive bool, rgID int) (bool, []string) {
	r.rgCalls = append(r.rgCalls, rgCall19176{peerAlive: peerAlive, rgID: rgID})
	if r.globalReason != "" {
		return false, []string{r.globalReason}
	}
	if !peerAlive {
		return true, nil
	}
	if rgID <= 0 {
		var all []string
		for _, rs := range r.rgReasons {
			all = append(all, rs...)
		}
		if len(all) > 0 {
			return false, all
		}
		return true, nil
	}
	if rs := r.rgReasons[rgID]; len(rs) > 0 {
		return false, rs
	}
	return true, nil
}

func TestCheckUserspaceTakeoverReadinessForUsesPerRGQuery19176(t *testing.T) {
	st := fenceTestStore(t, twoRGUserspaceSet19176)
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(&config.ClusterConfig{
		ControlInterface: "em0",
		RedundancyGroups: []*config.RedundancyGroup{
			{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
			{ID: 2, NodePriorities: map[int]int{0: 200, 1: 100}},
		},
	})
	t.Cleanup(cm.Stop)

	dp := &rgAwareDP19176{
		rgReasons: map[int][]string{
			2: {"userspace data interface ge-0-0-1 has no XDP shim attached (not-attached, ifindex 30)"},
		},
	}
	d := &Daemon{store: st, cluster: cm}
	d.setDataplane(dp)

	// Peer down (cold boot / lone owner): checkUserspaceTakeoverReadiness and
	// takeoverReadinessForRG must forward peerAlive=false (#16844) so neither
	// RG1 nor RG2 is blocked by peer-alive-only member reasons.
	if cm.PeerAlive() {
		t.Fatal("precondition: peer must not be alive yet")
	}
	if ready, reasons := d.takeoverReadinessForRG(dp, 1, true, nil, true, false); !ready {
		t.Fatalf("peer-down RG1 = false (%v), want true", reasons)
	}
	if ready, reasons := d.takeoverReadinessForRG(dp, 2, true, nil, true, false); !ready {
		t.Fatalf("peer-down RG2 = false (%v), want true (#16844 lone owner)", reasons)
	}
	if ready, reasons := d.checkUserspaceTakeoverReadiness(2); !ready {
		t.Fatalf("peer-down checkUserspaceTakeoverReadiness(2) = false (%v), want true", reasons)
	}
	if len(dp.rgCalls) != 3 ||
		dp.rgCalls[0] != (rgCall19176{peerAlive: false, rgID: 1}) ||
		dp.rgCalls[1] != (rgCall19176{peerAlive: false, rgID: 2}) ||
		dp.rgCalls[2] != (rgCall19176{peerAlive: false, rgID: 2}) {
		t.Fatalf("peer-down calls = %+v, want peerAlive=false for RG 1, 2, 2", dp.rgCalls)
	}

	// Admit a peer heartbeat so PeerAlive() becomes true.
	dp.rgCalls = nil
	cm.HandlePeerHeartbeatForTesting(&cluster.HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups: []cluster.HeartbeatGroup{
			{GroupID: 0, Priority: 100, Weight: 255, State: uint8(cluster.StateSecondary)},
			{GroupID: 1, Priority: 100, Weight: 255, State: uint8(cluster.StateSecondary)},
			{GroupID: 2, Priority: 100, Weight: 255, State: uint8(cluster.StateSecondary)},
		},
	})
	if !cm.PeerAlive() {
		t.Fatal("precondition: peer must be alive after heartbeat")
	}

	// Peer alive: RG1 is ready, RG2 is not ready (names ge-0-0-1).
	if ready, reasons := d.takeoverReadinessForRG(dp, 1, true, nil, true, false); !ready {
		t.Fatalf("peer-alive RG1 = false (%v), want true when only RG2 member is broken", reasons)
	}
	if ready, reasons := d.takeoverReadinessForRG(dp, 2, true, nil, true, false); ready || len(reasons) == 0 || !strings.Contains(reasons[0], "ge-0-0-1") {
		t.Fatalf("peer-alive RG2 = (%v, %v), want false naming ge-0-0-1", ready, reasons)
	}
	if dp.peerCalls != 0 {
		t.Fatalf("TakeoverReadyForPeer called %d times, want 0 (must prefer TakeoverReadyForPeerRG)", dp.peerCalls)
	}
	if len(dp.rgCalls) != 2 ||
		dp.rgCalls[0] != (rgCall19176{peerAlive: true, rgID: 1}) ||
		dp.rgCalls[1] != (rgCall19176{peerAlive: true, rgID: 2}) {
		t.Fatalf("peer-alive TakeoverReadyForPeerRG calls = %+v, want [{true 1} {true 2}]", dp.rgCalls)
	}

	// Node-global reason blocks BOTH RG1 and RG2.
	dp.globalReason = "userspace helper not running"
	for _, rgID := range []int{1, 2} {
		ready, reasons := d.takeoverReadinessForRG(dp, rgID, true, nil, true, false)
		if ready || !strings.Contains(strings.Join(reasons, ";"), "helper not running") {
			t.Fatalf("node-global RG%d = (%v, %v), want false with helper not running", rgID, ready, reasons)
		}
	}
}

// Fallback: a backend implementing only TakeoverReadyForPeer (not per-RG) keeps
// working without regression.
func TestCheckUserspaceTakeoverReadinessForFallsBackToPeerAware19176(t *testing.T) {
	st := fenceTestStore(t, twoRGUserspaceSet19176)
	d := &Daemon{store: st}
	dp := &fabricPeerDP16844{}
	if ready, _ := d.checkUserspaceTakeoverReadinessFor(dp, 1, true); ready {
		t.Fatal("peer-aware-only backend reported ready with unresolved fabric")
	}
	if ready, reasons := d.checkUserspaceTakeoverReadinessFor(dp, 1, false); !ready {
		t.Fatalf("peer-aware-only backend peer-down = false (%v), want true", reasons)
	}
}

// memberShimTransferReadiness fails closed to all data RGs when a configured
// RETH data member has no determinable positive RG (both on matching config
// and across the activeCfg != v.Config mismatch path), while continuing to
// scope mapped RETH members strictly to their own RG.
func TestMemberShimTransferReadinessUnknownRGFailsClosed19176(t *testing.T) {
	f := newShimFixture19140(t)
	// Add a third local RETH member whose RETH has no redundancy-group.
	f.cfg.Interfaces.Interfaces["ge-0/0/2"] = &config.InterfaceConfig{
		Name: "ge-0/0/2", RedundantParent: "reth9",
	}

	publishWith := func(states map[string]dpuserspace.DataMemberShimStatus) {
		v := dpuserspace.DataMemberShimVerdict{Config: f.cfg, At: f.now, Checked: true}
		for _, name := range []string{"ge-0-0-0", "ge-0-0-1", "ge-0-0-2"} {
			st, ok := states[name]
			if !ok {
				st = dpuserspace.DataMemberShimAttached
			}
			v.Members = append(v.Members, dpuserspace.DataMemberShimState{
				LinuxName: name, Status: st, Detail: st.String(),
			})
		}
		f.dp.mu.Lock()
		f.dp.v, f.dp.ok = v, true
		f.dp.mu.Unlock()
	}

	// Mapped RG2 broken, unmapped ge-0-0-2 healthy -> RG1 ready, RG2 refused.
	publishWith(map[string]dpuserspace.DataMemberShimStatus{"ge-0-0-1": missing19140})
	if ready, reasons := f.d.memberShimTransferReadiness(1); !ready {
		t.Fatalf("RG1 refused when only RG2 is missing and unknown-RG member is attached: %v", reasons)
	}
	if ready, reasons := f.d.memberShimTransferReadiness(2); ready || !strings.Contains(strings.Join(reasons, ";"), "ge-0-0-1") {
		t.Fatalf("RG2 = (%v, %v), want refused naming ge-0-0-1", ready, reasons)
	}

	// Unmapped ge-0-0-2 broken -> BOTH RG1 and RG2 refused (fail-closed).
	publishWith(map[string]dpuserspace.DataMemberShimStatus{"ge-0-0-2": missing19140})
	for _, rgID := range []int{1, 2} {
		ready, reasons := f.d.memberShimTransferReadiness(rgID)
		if ready || !strings.Contains(strings.Join(reasons, ";"), "ge-0-0-2") {
			t.Fatalf("RG%d = (%v, %v), want fail-closed refusal naming ge-0-0-2", rgID, ready, reasons)
		}
	}

	// Unmapped ge-0-0-2 unverified -> BOTH RG1 and RG2 refused (fail-closed).
	publishWith(map[string]dpuserspace.DataMemberShimStatus{"ge-0-0-2": unverified19140})
	for _, rgID := range []int{1, 2} {
		ready, reasons := f.d.memberShimTransferReadiness(rgID)
		if ready || !strings.Contains(strings.Join(reasons, ";"), "ge-0-0-2") {
			t.Fatalf("RG%d unverified = (%v, %v), want fail-closed refusal naming ge-0-0-2", rgID, ready, reasons)
		}
	}

	// activeCfg != v.Config branch: an active config with an unknown-RG member
	// fails closed for every RG, while an active config carrying only RG2
	// blocks RG2 and leaves RG1 unblocked.
	t.Run("active-config-mismatch-unknown-rg", func(t *testing.T) {
		publishWith(nil) // verdict built against f.cfg (all attached)
		stUnknown := fenceTestStore(t, ""+
			"set chassis cluster cluster-id 1\n"+
			"set chassis cluster authentication-key test-cluster-psk-19140\n"+
			"set chassis cluster control-interface em0\n"+
			"set chassis cluster peer-address 10.99.0.2\n"+
			"set interfaces em0 unit 0 family inet address 10.99.0.1/24\n"+
			"set chassis cluster redundancy-group 2 node 0 priority 200\n"+
			"set chassis cluster redundancy-group 2 node 1 priority 100\n"+
			"set interfaces reth1 redundant-ether-options redundancy-group 2\n"+
			"set interfaces ge-0/0/1 gigether-options redundant-parent reth1\n"+
			"set interfaces ge-7/0/1 gigether-options redundant-parent reth1\n"+
			"set interfaces reth1 unit 0 family inet address 10.0.1.1/24\n")
		// Attach active store whose config has only RG2 -> RG1 allowed, RG2 refused.
		f.d.store = stUnknown
		t.Cleanup(func() { f.d.store = nil })
		if ready, reasons := f.d.memberShimTransferReadiness(1); !ready {
			t.Fatalf("activeCfg without RG1 or unknown-RG refused RG1: %v", reasons)
		}
		if ready, reasons := f.d.memberShimTransferReadiness(2); ready || !strings.Contains(strings.Join(reasons, ";"), "not yet observed") {
			t.Fatalf("activeCfg mismatch for RG2 = (%v, %v), want not-yet-observed refusal", ready, reasons)
		}
		// Now add an unmapped RETH member to activeCfg -> RG1 must also fail closed.
		stUnknown.ActiveConfig().Interfaces.Interfaces["ge-0/0/2"] = &config.InterfaceConfig{
			Name: "ge-0/0/2", RedundantParent: "reth9",
		}
		for _, rgID := range []int{1, 2} {
			ready, reasons := f.d.memberShimTransferReadiness(rgID)
			if ready || !strings.Contains(strings.Join(reasons, ";"), "not yet observed") {
				t.Fatalf("activeCfg mismatch with unknown-RG for RG%d = (%v, %v), want fail-closed refusal", rgID, ready, reasons)
			}
		}
	})

	// Nil config on checked verdict -> fail-closed on missing member with unknown RG.
	f.dp.mu.Lock()
	f.dp.v = dpuserspace.DataMemberShimVerdict{
		Config:  nil,
		At:      f.now,
		Checked: true,
		Members: []dpuserspace.DataMemberShimState{
			{LinuxName: "ge-0-0-2", Status: missing19140, Detail: "not-attached", RGUnknown: true},
		},
	}
	f.dp.ok = true
	f.dp.mu.Unlock()
	for _, rgID := range []int{1, 2} {
		ready, reasons := f.d.memberShimTransferReadiness(rgID)
		if ready || !strings.Contains(strings.Join(reasons, ";"), "ge-0-0-2") {
			t.Fatalf("nil-config RG%d = (%v, %v), want fail-closed refusal naming ge-0-0-2", rgID, ready, reasons)
		}
	}
}
