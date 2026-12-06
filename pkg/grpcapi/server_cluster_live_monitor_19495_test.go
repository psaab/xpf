package grpcapi

import (
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// mutableLinkOps19495 is a thread-safe fake link table shared between
// pkg/routing (one-shot apply sample) and pkg/cluster.Monitor (continuous poll).
type mutableLinkOps19495 struct {
	mu    sync.RWMutex
	links map[string]netlink.Link
}

func (o *mutableLinkOps19495) setLink(name string, operState netlink.LinkOperState) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.links == nil {
		o.links = make(map[string]netlink.Link)
	}
	o.links[name] = &monWeightFakeLink{attrs: netlink.LinkAttrs{
		Name:      name,
		OperState: operState,
	}}
}

func (o *mutableLinkOps19495) LinkByName(name string) (netlink.Link, error) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if l, ok := o.links[name]; ok {
		return l, nil
	}
	return nil, net.UnknownNetworkError("not found: " + name)
}

func (o *mutableLinkOps19495) LinkAdd(netlink.Link) error                     { return nil }
func (o *mutableLinkOps19495) LinkDel(netlink.Link) error                     { return nil }
func (o *mutableLinkOps19495) LinkSetUp(netlink.Link) error                   { return nil }
func (o *mutableLinkOps19495) LinkSetDown(netlink.Link) error                 { return nil }
func (o *mutableLinkOps19495) LinkSetMaster(netlink.Link, netlink.Link) error { return nil }
func (o *mutableLinkOps19495) LinkSetNoMaster(netlink.Link) error             { return nil }
func (o *mutableLinkOps19495) LinkSetMTU(netlink.Link, int) error             { return nil }
func (o *mutableLinkOps19495) LinkList() ([]netlink.Link, error)              { return nil, nil }
func (o *mutableLinkOps19495) AddrAdd(netlink.Link, *netlink.Addr) error      { return nil }
func (o *mutableLinkOps19495) AddrDel(netlink.Link, *netlink.Addr) error      { return nil }
func (o *mutableLinkOps19495) AddrList(netlink.Link, int) ([]netlink.Addr, error) {
	return nil, nil
}

// findMonitorRow19495 returns all lines in FormatInterfaces output that belong
// to iface in the Interface Monitoring table.
func findMonitorRows19495(out, iface string) []string {
	var rows []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == iface {
			rows = append(rows, line)
		}
	}
	return rows
}

// TestBuildInterfacesInput_PostApplyLinkDropRendersDown19495 pins #19495 on the
// gRPC `show chassis cluster interfaces` path:
//
//  1. Apply interface monitors while ge-0/0/0 is OperUp (routing's one-shot
//     apply sample records Up:true and never refreshes on its own).
//  2. Transition ge-0/0/0 to OperDown post-apply and run cluster.Monitor's poll
//     WITHOUT re-running config apply or routing.ApplyInterfaceMonitors.
//  3. Assert buildInterfacesInput() and FormatInterfaces() immediately render
//     ge-0/0/0 as Down (Down / Down) from cluster.Monitor's live local statuses
//     even though routing.InterfaceMonitorStatuses() still holds stale Up.
//  4. Recover ge-0/0/0 to OperUp, poll again without config re-apply, and
//     assert it renders Up again.
func TestBuildInterfacesInput_PostApplyLinkDropRendersDown19495(t *testing.T) {
	store := clusterMonitorStore(t,
		"                ge-0/0/0 weight 255;\n                ge-7/0/0 weight 200;")
	cfg := store.ActiveConfig()
	cc := cfg.Chassis.Cluster

	ops := &mutableLinkOps19495{}
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperUp)

	rm := routing.NewManagerWithLinkOpsForTest(ops)
	cm := cluster.NewManager(0, 1)
	mon := cluster.NewMonitor(cm, cc.RedundancyGroups)
	cm.SetMonitorForTesting(mon, ops.LinkByName)
	t.Cleanup(mon.Stop)

	rm.ApplyInterfaceMonitors(cc.RedundancyGroups)
	cm.UpdateConfig(cc)

	s := &Server{store: store, routing: rm, cluster: cm}

	// Step 1: initially Up.
	input := s.buildInterfacesInput()
	if len(input.Monitors) != 1 || input.Monitors[0].Interface != "ge-0/0/0" || !input.Monitors[0].Up {
		t.Fatalf("initial Monitors = %+v, want single ge-0/0/0 Up=true", input.Monitors)
	}
	outUp := cm.FormatInterfaces(input)
	rows := findMonitorRows19495(outUp, "ge-0/0/0")
	if len(rows) != 1 || !strings.Contains(rows[0], "Up  /  Up") {
		t.Fatalf("initial ge-0/0/0 rows = %q, want 1 row with Up / Up:\n%s", rows, outUp)
	}

	// Step 2: drop ge-0/0/0 post-apply with NO config re-apply and NO routing refresh.
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperDown)
	mon.PollNow()

	if stale := rm.InterfaceMonitorStatuses()[1]; len(stale) != 1 || !stale[0].Up {
		t.Fatalf("precondition: routing apply-time snapshot expected stale Up=true, got %+v", stale)
	}

	// Step 3: gRPC buildInterfacesInput + FormatInterfaces must render Down
	// on the ge-0/0/0 row, with peer ge-7/0/0 strictly in PeerMonitors.
	inputDown := s.buildInterfacesInput()
	if len(inputDown.Monitors) != 1 || inputDown.Monitors[0].Interface != "ge-0/0/0" || inputDown.Monitors[0].Up {
		t.Fatalf("post-drop Monitors = %+v, want single ge-0/0/0 Up=false (#19495)", inputDown.Monitors)
	}
	if len(inputDown.PeerMonitors) != 1 || inputDown.PeerMonitors[0].Interface != "ge-7/0/0" || inputDown.PeerMonitors[0].Up {
		t.Fatalf("post-drop PeerMonitors = %+v, want single ge-7/0/0 Up=false", inputDown.PeerMonitors)
	}
	outDown := cm.FormatInterfaces(inputDown)
	rows = findMonitorRows19495(outDown, "ge-0/0/0")
	if len(rows) != 1 || !strings.Contains(rows[0], "Down  /  Down") || strings.Contains(rows[0], "Up  /  Up") {
		t.Fatalf("post-drop ge-0/0/0 rows = %q, want single Down / Down row:\n%s", rows, outDown)
	}

	// Step 4: recover ge-0/0/0 without config re-apply.
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperUp)
	mon.PollNow()
	inputRec := s.buildInterfacesInput()
	if len(inputRec.Monitors) != 1 || inputRec.Monitors[0].Interface != "ge-0/0/0" || !inputRec.Monitors[0].Up {
		t.Fatalf("post-recovery Monitors = %+v, want single ge-0/0/0 Up=true", inputRec.Monitors)
	}
	outRec := cm.FormatInterfaces(inputRec)
	rows = findMonitorRows19495(outRec, "ge-0/0/0")
	if len(rows) != 1 || !strings.Contains(rows[0], "Up  /  Up") {
		t.Fatalf("post-recovery ge-0/0/0 rows = %q, want single Up / Up row:\n%s", rows, outRec)
	}
}

// TestBuildInterfacesInput_ApplyDownThenRecoverRendersUp19495 verifies the
// opposite stale direction: applied while OperDown (routing stays stale Down),
// link recovers post-apply, and FormatInterfaces renders Up / Up without a
// config re-apply.
func TestBuildInterfacesInput_ApplyDownThenRecoverRendersUp19495(t *testing.T) {
	store := clusterMonitorStore(t, "                ge-0/0/0 weight 255;")
	cc := store.ActiveConfig().Chassis.Cluster

	ops := &mutableLinkOps19495{}
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperDown)

	rm := routing.NewManagerWithLinkOpsForTest(ops)
	cm := cluster.NewManager(0, 1)
	mon := cluster.NewMonitor(cm, cc.RedundancyGroups)
	cm.SetMonitorForTesting(mon, ops.LinkByName)
	t.Cleanup(mon.Stop)

	rm.ApplyInterfaceMonitors(cc.RedundancyGroups)
	cm.UpdateConfig(cc)

	s := &Server{store: store, routing: rm, cluster: cm}
	if in := s.buildInterfacesInput(); len(in.Monitors) != 1 || in.Monitors[0].Up {
		t.Fatalf("initial Down Monitors = %+v, want single ge-0/0/0 Up=false", in.Monitors)
	}

	// Recover post-apply without re-running routing.ApplyInterfaceMonitors.
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperUp)
	mon.PollNow()

	if stale := rm.InterfaceMonitorStatuses()[1]; len(stale) != 1 || stale[0].Up {
		t.Fatalf("precondition: routing snapshot expected stale Up=false, got %+v", stale)
	}

	in := s.buildInterfacesInput()
	if len(in.Monitors) != 1 || !in.Monitors[0].Up {
		t.Fatalf("post-recovery Monitors = %+v, want single ge-0/0/0 Up=true", in.Monitors)
	}
	out := cm.FormatInterfaces(in)
	rows := findMonitorRows19495(out, "ge-0/0/0")
	if len(rows) != 1 || !strings.Contains(rows[0], "Up  /  Up") {
		t.Fatalf("post-recovery ge-0/0/0 rows = %q, want single Up / Up row:\n%s", rows, out)
	}
}

// TestBuildInterfacesInput_AttachedUnpolledMonitorFallsBackToRouting19495
// verifies that an attached cluster.Monitor that has not completed its first
// poll cleanly falls back to routing.InterfaceMonitorStatuses().
func TestBuildInterfacesInput_AttachedUnpolledMonitorFallsBackToRouting19495(t *testing.T) {
	store := clusterMonitorStore(t, "                ge-0/0/0 weight 255;")
	cc := store.ActiveConfig().Chassis.Cluster

	ops := &mutableLinkOps19495{}
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperUp)

	rm := routing.NewManagerWithLinkOpsForTest(ops)
	rm.ApplyInterfaceMonitors(cc.RedundancyGroups)

	cm := cluster.NewManager(0, 1)
	mon := cluster.NewMonitor(cm, cc.RedundancyGroups)
	cm.SetMonitorForTesting(mon, ops.LinkByName)
	t.Cleanup(mon.Stop)
	// Deliberately do NOT call cm.UpdateConfig or mon.PollNow.

	s := &Server{store: store, routing: rm, cluster: cm}
	in := s.buildInterfacesInput()
	if len(in.Monitors) != 1 || in.Monitors[0].Interface != "ge-0/0/0" || !in.Monitors[0].Up {
		t.Fatalf("unpolled fallback Monitors = %+v, want single ge-0/0/0 Up=true from routing", in.Monitors)
	}
}

// TestBuildInterfacesInput_PartialLiveCoverageRemovedAndWeightEdit19495 pins
// per-(rg.ID, interface) reconciliation:
//   - adding a second local monitor ge-0/0/1 when liveLocal only has ge-0/0/0
//     falls back per monitor (routing Up when sampled, or #4480 Up:false in
//     Monitors when unsampled) and NEVER leaks ge-0/0/1 into PeerMonitors;
//   - a monitor removed from active config while still in liveLocal is not shown;
//   - a weight edit in active config takes precedence over stale liveLocal weight.
func TestBuildInterfacesInput_PartialLiveCoverageRemovedAndWeightEdit19495(t *testing.T) {
	// Live cluster.Monitor was polled against an older config with ge-0/0/0 (weight 255)
	// and ge-0/0/2 (weight 100, later removed from active config).
	ops := &mutableLinkOps19495{}
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperUp)
	ops.setLink(config.LinuxIfName("ge-0/0/1"), netlink.OperUp)
	ops.setLink(config.LinuxIfName("ge-0/0/2"), netlink.OperUp)

	oldRGs := []*config.RedundancyGroup{{
		ID:             1,
		NodePriorities: map[int]int{0: 200, 1: 100},
		InterfaceMonitors: []*config.InterfaceMonitor{
			{Interface: "ge-0/0/0", Weight: 255},
			{Interface: "ge-0/0/2", Weight: 100},
		},
	}}
	cm := cluster.NewManager(0, 1)
	mon := cluster.NewMonitor(cm, oldRGs)
	cm.SetMonitorForTesting(mon, ops.LinkByName)
	t.Cleanup(mon.Stop)
	mon.PollNow() // liveLocal now holds ge-0/0/0 (255) and ge-0/0/2 (100) only.

	// Active config has ge-0/0/0 (weight edited to 120) and NEW local ge-0/0/1
	// (weight 80); ge-0/0/2 was removed.
	store := clusterMonitorStore(t,
		"                ge-0/0/0 weight 120;\n                ge-0/0/1 weight 80;")
	cc := store.ActiveConfig().Chassis.Cluster

	t.Run("new local monitor falls back to routing Up", func(t *testing.T) {
		rm := routing.NewManagerWithLinkOpsForTest(ops)
		rm.ApplyInterfaceMonitors(cc.RedundancyGroups)

		s := &Server{store: store, routing: rm, cluster: cm}
		in := s.buildInterfacesInput()
		if len(in.PeerMonitors) != 0 {
			t.Fatalf("new local monitor leaked into PeerMonitors: %+v", in.PeerMonitors)
		}
		if len(in.Monitors) != 2 {
			t.Fatalf("Monitors = %+v, want 2 (ge-0/0/0, ge-0/0/1)", in.Monitors)
		}
		if in.Monitors[0].Interface != "ge-0/0/0" || !in.Monitors[0].Up || in.Monitors[0].Weight != 120 {
			t.Fatalf("Monitors[0] = %+v, want ge-0/0/0 Up=true Weight=120", in.Monitors[0])
		}
		if in.Monitors[1].Interface != "ge-0/0/1" || !in.Monitors[1].Up || in.Monitors[1].Weight != 80 {
			t.Fatalf("Monitors[1] = %+v, want ge-0/0/1 Up=true Weight=80", in.Monitors[1])
		}
	})

	t.Run("new local monitor without routing sample stays local Up=false", func(t *testing.T) {
		s := &Server{store: store, routing: nil, cluster: cm}
		in := s.buildInterfacesInput()
		if len(in.PeerMonitors) != 0 {
			t.Fatalf("new local monitor leaked into PeerMonitors: %+v", in.PeerMonitors)
		}
		if len(in.Monitors) != 2 {
			t.Fatalf("Monitors = %+v, want 2 (ge-0/0/0, ge-0/0/1)", in.Monitors)
		}
		if in.Monitors[0].Interface != "ge-0/0/0" || !in.Monitors[0].Up || in.Monitors[0].Weight != 120 {
			t.Fatalf("Monitors[0] = %+v, want ge-0/0/0 Up=true Weight=120", in.Monitors[0])
		}
		if in.Monitors[1].Interface != "ge-0/0/1" || in.Monitors[1].Up || in.Monitors[1].Weight != 80 {
			t.Fatalf("Monitors[1] = %+v, want ge-0/0/1 Up=false (#4480) Weight=80", in.Monitors[1])
		}
	})
}

// TestBuildInterfacesInput_PeerSlotOnlyRGAndCrossRGPeerKeying19495 pins:
//  1. A peer-slot-only RG (ge-7/0/0 on node 0) with live peer heartbeat Up:true
//     renders ONLY the single peer Up / Up row — zero duplicate local Down row.
//  2. Multi-RG (rgID, iface) map keying: when RG 1 and RG 2 both monitor peer
//     ge-7/0/0 and peer heartbeat only reports RG 1, RG 2 still gets its
//     config-only peer fallback row instead of being suppressed by iface-only keying.
func TestBuildInterfacesInput_PeerSlotOnlyRGAndCrossRGPeerKeying19495(t *testing.T) {
	t.Run("peer-slot-only RG has zero duplicate local Down row", func(t *testing.T) {
		store := clusterMonitorStore(t, "                ge-7/0/0 weight 200;")
		cc := store.ActiveConfig().Chassis.Cluster

		cm := cluster.NewManager(0, 1)
		cm.UpdateConfig(cc)
		// Deliver a peer heartbeat advertising ge-7/0/0 Up on RG 1.
		cm.HandlePeerHeartbeatForTesting(&cluster.HeartbeatPacket{
			NodeID:    1,
			ClusterID: 1,
			Monitors: []cluster.HeartbeatMonitor{{
				RGID:      1,
				Interface: "ge-7/0/0",
				Weight:    200,
				Up:        true,
			}},
		})

		s := &Server{store: store, cluster: cm}
		in := s.buildInterfacesInput()
		if len(in.Monitors) != 0 {
			t.Fatalf("peer-slot-only RG produced duplicate local Monitors: %+v", in.Monitors)
		}
		if len(in.PeerMonitors) != 1 || in.PeerMonitors[0].Interface != "ge-7/0/0" || !in.PeerMonitors[0].Up {
			t.Fatalf("PeerMonitors = %+v, want single ge-7/0/0 Up=true", in.PeerMonitors)
		}
		out := cm.FormatInterfaces(in)
		rows := findMonitorRows19495(out, "ge-7/0/0")
		if len(rows) != 1 || !strings.Contains(rows[0], "Up  /  Up") {
			t.Fatalf("peer-slot-only ge-7/0/0 rows = %q, want single Up / Up row:\n%s", rows, out)
		}
	})

	t.Run("multi-RG live + fallback and cross-RG peer keying", func(t *testing.T) {
		store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
		rawCfg := `
chassis {
    cluster {
        authentication-key test-cluster-psk-6611;
        control-interface em0;
        peer-address 10.99.0.2;
        cluster-id 1;
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
            interface-monitor {
                ge-0/0/0 weight 255;
                ge-7/0/0 weight 200;
            }
        }
        redundancy-group 2 {
            node 0 priority 200;
            node 1 priority 100;
            interface-monitor {
                ge-0/0/1 weight 150;
                ge-7/0/0 weight 200;
            }
        }
    }
}
`
		cfg, err := store.SyncApply(rawCfg, nil)
		if err != nil {
			t.Fatalf("SyncApply: %v", err)
		}
		cc := cfg.Chassis.Cluster

		ops := &mutableLinkOps19495{}
		ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperDown)
		ops.setLink(config.LinuxIfName("ge-0/0/1"), netlink.OperUp)

		rm := routing.NewManagerWithLinkOpsForTest(ops)
		rm.ApplyInterfaceMonitors(cc.RedundancyGroups)

		cm := cluster.NewManager(0, 1)
		// Monitor polled ONLY RG 1 so RG 2 falls back to routing.
		mon := cluster.NewMonitor(cm, []*config.RedundancyGroup{cc.RedundancyGroups[0]})
		cm.SetMonitorForTesting(mon, ops.LinkByName)
		t.Cleanup(mon.Stop)
		mon.PollNow()

		// Peer heartbeat reports ge-7/0/0 Up for RG 1 only; RG 2 must still get
		// its own config-only Down peer row (keyed by (rgID, iface)).
		cm.HandlePeerHeartbeatForTesting(&cluster.HeartbeatPacket{
			NodeID:    1,
			ClusterID: 1,
			Monitors: []cluster.HeartbeatMonitor{{
				RGID:      1,
				Interface: "ge-7/0/0",
				Weight:    200,
				Up:        true,
			}},
		})

		s := &Server{store: store, routing: rm, cluster: cm}
		in := s.buildInterfacesInput()

		if len(in.Monitors) != 2 {
			t.Fatalf("Monitors = %+v, want 2 (RG1 ge-0/0/0 Down, RG2 ge-0/0/1 Up)", in.Monitors)
		}
		if in.Monitors[0].RedundancyGroup != 1 || in.Monitors[0].Interface != "ge-0/0/0" || in.Monitors[0].Up {
			t.Fatalf("Monitors[0] = %+v, want RG1 ge-0/0/0 Up=false", in.Monitors[0])
		}
		if in.Monitors[1].RedundancyGroup != 2 || in.Monitors[1].Interface != "ge-0/0/1" || !in.Monitors[1].Up {
			t.Fatalf("Monitors[1] = %+v, want RG2 ge-0/0/1 Up=true", in.Monitors[1])
		}
		if len(in.PeerMonitors) != 2 {
			t.Fatalf("PeerMonitors = %+v, want 2 (RG1 ge-7/0/0 Up + RG2 ge-7/0/0 Down)", in.PeerMonitors)
		}
		if in.PeerMonitors[0].RedundancyGroup != 1 || !in.PeerMonitors[0].Up {
			t.Fatalf("PeerMonitors[0] = %+v, want RG1 ge-7/0/0 Up=true", in.PeerMonitors[0])
		}
		if in.PeerMonitors[1].RedundancyGroup != 2 || in.PeerMonitors[1].Up {
			t.Fatalf("PeerMonitors[1] = %+v, want RG2 ge-7/0/0 Up=false", in.PeerMonitors[1])
		}
	})
}

// TestBuildInterfacesInput_LiveMonitorPreservesClampedWeight6589_19495 verifies
// that sourcing local monitors from cluster.Monitor preserves #6589 clamp
// visibility (Weight, ConfiguredWeight, Clamped, and rendered CLAMPED note)
// across a post-apply link drop.
func TestBuildInterfacesInput_LiveMonitorPreservesClampedWeight6589_19495(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	rawCfg := `
chassis {
    cluster {
        authentication-key test-cluster-psk-6611;
        control-interface em0;
        fabric-interface fab0;
        reth-count 2;
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
            interface-monitor {
                ge-0/0/0 weight -100;
                ge-0/0/1 weight 100000;
            }
        }
    }
}
`
	cfg, err := store.SyncApply(rawCfg, nil)
	if err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	cc := cfg.Chassis.Cluster

	ops := &mutableLinkOps19495{}
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperUp)
	ops.setLink(config.LinuxIfName("ge-0/0/1"), netlink.OperUp)

	rm := routing.NewManagerWithLinkOpsForTest(ops)
	cm := cluster.NewManager(0, 1)
	mon := cluster.NewMonitor(cm, cc.RedundancyGroups)
	cm.SetMonitorForTesting(mon, ops.LinkByName)
	t.Cleanup(mon.Stop)

	rm.ApplyInterfaceMonitors(cc.RedundancyGroups)
	cm.UpdateConfig(cc)

	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperDown)
	mon.PollNow()

	s := &Server{store: store, routing: rm, cluster: cm}
	input := s.buildInterfacesInput()

	if len(input.Monitors) != 2 {
		t.Fatalf("Monitors = %+v, want 2", input.Monitors)
	}
	m0 := input.Monitors[0]
	if m0.Interface != "ge-0/0/0" || m0.Up || m0.Weight != 0 || m0.ConfiguredWeight != -100 || !m0.Clamped {
		t.Fatalf("Monitors[0] = %+v, want ge-0/0/0 Up=false Weight=0 ConfiguredWeight=-100 Clamped=true", m0)
	}
	m1 := input.Monitors[1]
	if m1.Interface != "ge-0/0/1" || !m1.Up || m1.Weight != 255 || m1.ConfiguredWeight != 100000 || !m1.Clamped {
		t.Fatalf("Monitors[1] = %+v, want ge-0/0/1 Up=true Weight=255 ConfiguredWeight=100000 Clamped=true", m1)
	}

	out := cm.FormatInterfaces(input)
	r0 := findMonitorRows19495(out, "ge-0/0/0")
	if len(r0) != 1 || !strings.Contains(r0[0], "0 (cfg -100)") || !strings.Contains(r0[0], "Down  /  Down") {
		t.Fatalf("ge-0/0/0 row = %q, want 0 (cfg -100) and Down / Down:\n%s", r0, out)
	}
	r1 := findMonitorRows19495(out, "ge-0/0/1")
	if len(r1) != 1 || !strings.Contains(r1[0], "255 (cfg 100000)") || !strings.Contains(r1[0], "Up  /  Up") {
		t.Fatalf("ge-0/0/1 row = %q, want 255 (cfg 100000) and Up / Up:\n%s", r1, out)
	}
	if !strings.Contains(out, "CLAMPED") {
		t.Errorf("FormatInterfaces missing CLAMPED note:\n%s", out)
	}
}
