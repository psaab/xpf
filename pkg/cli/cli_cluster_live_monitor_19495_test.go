package cli

import (
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// cliMutableLinkOps19495 is a thread-safe fake link table shared between
// pkg/routing (one-shot apply sample) and pkg/cluster.Monitor (continuous poll).
type cliMutableLinkOps19495 struct {
	mu    sync.RWMutex
	links map[string]netlink.Link
}

func (o *cliMutableLinkOps19495) setLink(name string, operState netlink.LinkOperState) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.links == nil {
		o.links = make(map[string]netlink.Link)
	}
	o.links[name] = &cliMonWeightFakeLink{attrs: netlink.LinkAttrs{
		Name:      name,
		OperState: operState,
	}}
}

func (o *cliMutableLinkOps19495) LinkByName(name string) (netlink.Link, error) {
	o.mu.RLock()
	defer o.mu.RUnlock()
	if l, ok := o.links[name]; ok {
		return l, nil
	}
	return nil, net.UnknownNetworkError("not found: " + name)
}

func (o *cliMutableLinkOps19495) LinkAdd(netlink.Link) error                     { return nil }
func (o *cliMutableLinkOps19495) LinkDel(netlink.Link) error                     { return nil }
func (o *cliMutableLinkOps19495) LinkSetUp(netlink.Link) error                   { return nil }
func (o *cliMutableLinkOps19495) LinkSetDown(netlink.Link) error                 { return nil }
func (o *cliMutableLinkOps19495) LinkSetMaster(netlink.Link, netlink.Link) error { return nil }
func (o *cliMutableLinkOps19495) LinkSetNoMaster(netlink.Link) error             { return nil }
func (o *cliMutableLinkOps19495) LinkSetMTU(netlink.Link, int) error             { return nil }
func (o *cliMutableLinkOps19495) LinkList() ([]netlink.Link, error)              { return nil, nil }
func (o *cliMutableLinkOps19495) AddrAdd(netlink.Link, *netlink.Addr) error      { return nil }
func (o *cliMutableLinkOps19495) AddrDel(netlink.Link, *netlink.Addr) error      { return nil }
func (o *cliMutableLinkOps19495) AddrList(netlink.Link, int) ([]netlink.Addr, error) {
	return nil, nil
}

func cliFindMonitorRows19495(out, iface string) []string {
	var rows []string
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == iface {
			rows = append(rows, line)
		}
	}
	return rows
}

func cliClusterMonitorStore19495(t *testing.T, monitorBody string) *configstore.Store {
	t.Helper()
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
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
` + monitorBody + `
            }
        }
    }
}
`
	if _, err := store.SyncApply(rawCfg, nil); err != nil {
		t.Fatalf("SyncApply: %v", err)
	}
	return store
}

// TestCLIBuildInterfacesInput_PostApplyLinkDropRendersDown19495 pins #19495 on
// the CLI `show chassis cluster interfaces` path: after a monitored local link
// transitions from OperUp to OperDown post-apply (while routing's apply-time
// snapshot stays Up), c.buildInterfacesInput() and FormatInterfaces() render
// Down immediately on the ge-0/0/0 row without a config re-apply.
func TestCLIBuildInterfacesInput_PostApplyLinkDropRendersDown19495(t *testing.T) {
	store := cliClusterMonitorStore19495(t,
		"                ge-0/0/0 weight 255;\n                ge-7/0/0 weight 200;")
	cc := store.ActiveConfig().Chassis.Cluster

	ops := &cliMutableLinkOps19495{}
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperUp)

	rm := routing.NewManagerWithLinkOpsForTest(ops)
	cm := cluster.NewManager(0, 1)
	mon := cluster.NewMonitor(cm, cc.RedundancyGroups)
	cm.SetMonitorForTesting(mon, ops.LinkByName)
	t.Cleanup(mon.Stop)

	rm.ApplyInterfaceMonitors(cc.RedundancyGroups)
	cm.UpdateConfig(cc)

	c := &CLI{store: store, routing: rm, cluster: cm}

	// Initially Up.
	inputUp := c.buildInterfacesInput()
	if len(inputUp.Monitors) != 1 || inputUp.Monitors[0].Interface != "ge-0/0/0" || !inputUp.Monitors[0].Up {
		t.Fatalf("initial CLI Monitors = %+v, want single ge-0/0/0 Up=true", inputUp.Monitors)
	}

	// Drop link post-apply without config re-apply or routing refresh.
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperDown)
	mon.PollNow()

	if stale := rm.InterfaceMonitorStatuses()[1]; len(stale) != 1 || !stale[0].Up {
		t.Fatalf("precondition: routing apply-time snapshot expected stale Up=true, got %+v", stale)
	}

	inputDown := c.buildInterfacesInput()
	if len(inputDown.Monitors) != 1 || inputDown.Monitors[0].Interface != "ge-0/0/0" || inputDown.Monitors[0].Up {
		t.Fatalf("post-drop CLI Monitors = %+v, want single ge-0/0/0 Up=false (#19495)", inputDown.Monitors)
	}
	if len(inputDown.PeerMonitors) != 1 || inputDown.PeerMonitors[0].Interface != "ge-7/0/0" || inputDown.PeerMonitors[0].Up {
		t.Fatalf("post-drop CLI PeerMonitors = %+v, want single ge-7/0/0 Up=false", inputDown.PeerMonitors)
	}
	outDown := cm.FormatInterfaces(inputDown)
	rows := cliFindMonitorRows19495(outDown, "ge-0/0/0")
	if len(rows) != 1 || !strings.Contains(rows[0], "Down  /  Down") || strings.Contains(rows[0], "Up  /  Up") {
		t.Fatalf("CLI post-drop ge-0/0/0 rows = %q, want single Down / Down row:\n%s", rows, outDown)
	}

	// Recover link without config re-apply.
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperUp)
	mon.PollNow()
	inputRec := c.buildInterfacesInput()
	if len(inputRec.Monitors) != 1 || inputRec.Monitors[0].Interface != "ge-0/0/0" || !inputRec.Monitors[0].Up {
		t.Fatalf("CLI post-recovery Monitors = %+v, want single ge-0/0/0 Up=true", inputRec.Monitors)
	}
	outRec := cm.FormatInterfaces(inputRec)
	rows = cliFindMonitorRows19495(outRec, "ge-0/0/0")
	if len(rows) != 1 || !strings.Contains(rows[0], "Up  /  Up") {
		t.Fatalf("CLI post-recovery ge-0/0/0 rows = %q, want single Up / Up row:\n%s", rows, outRec)
	}
}

// TestCLIBuildInterfacesInput_ApplyDownThenRecoverRendersUp19495 verifies the
// opposite stale direction on CLI: applied while OperDown (routing stays stale
// Down), link recovers post-apply, and FormatInterfaces renders Up / Up.
func TestCLIBuildInterfacesInput_ApplyDownThenRecoverRendersUp19495(t *testing.T) {
	store := cliClusterMonitorStore19495(t, "                ge-0/0/0 weight 255;")
	cc := store.ActiveConfig().Chassis.Cluster

	ops := &cliMutableLinkOps19495{}
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperDown)

	rm := routing.NewManagerWithLinkOpsForTest(ops)
	cm := cluster.NewManager(0, 1)
	mon := cluster.NewMonitor(cm, cc.RedundancyGroups)
	cm.SetMonitorForTesting(mon, ops.LinkByName)
	t.Cleanup(mon.Stop)

	rm.ApplyInterfaceMonitors(cc.RedundancyGroups)
	cm.UpdateConfig(cc)

	c := &CLI{store: store, routing: rm, cluster: cm}
	if in := c.buildInterfacesInput(); len(in.Monitors) != 1 || in.Monitors[0].Up {
		t.Fatalf("initial CLI Down Monitors = %+v, want single ge-0/0/0 Up=false", in.Monitors)
	}

	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperUp)
	mon.PollNow()

	if stale := rm.InterfaceMonitorStatuses()[1]; len(stale) != 1 || stale[0].Up {
		t.Fatalf("precondition: routing snapshot expected stale Up=false, got %+v", stale)
	}
	in := c.buildInterfacesInput()
	if len(in.Monitors) != 1 || !in.Monitors[0].Up {
		t.Fatalf("CLI post-recovery Monitors = %+v, want single ge-0/0/0 Up=true", in.Monitors)
	}
	out := cm.FormatInterfaces(in)
	rows := cliFindMonitorRows19495(out, "ge-0/0/0")
	if len(rows) != 1 || !strings.Contains(rows[0], "Up  /  Up") {
		t.Fatalf("CLI post-recovery ge-0/0/0 rows = %q, want single Up / Up row:\n%s", rows, out)
	}
}

// TestCLIBuildInterfacesInput_AttachedUnpolledMonitorFallsBackToRouting19495
// verifies that an attached but unpolled cluster.Monitor falls back cleanly to
// routing.InterfaceMonitorStatuses() on CLI.
func TestCLIBuildInterfacesInput_AttachedUnpolledMonitorFallsBackToRouting19495(t *testing.T) {
	store := cliClusterMonitorStore19495(t, "                ge-0/0/0 weight 255;")
	cc := store.ActiveConfig().Chassis.Cluster

	ops := &cliMutableLinkOps19495{}
	ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperUp)

	rm := routing.NewManagerWithLinkOpsForTest(ops)
	rm.ApplyInterfaceMonitors(cc.RedundancyGroups)

	cm := cluster.NewManager(0, 1)
	mon := cluster.NewMonitor(cm, cc.RedundancyGroups)
	cm.SetMonitorForTesting(mon, ops.LinkByName)
	t.Cleanup(mon.Stop)

	c := &CLI{store: store, routing: rm, cluster: cm}
	in := c.buildInterfacesInput()
	if len(in.Monitors) != 1 || in.Monitors[0].Interface != "ge-0/0/0" || !in.Monitors[0].Up {
		t.Fatalf("CLI unpolled fallback Monitors = %+v, want single ge-0/0/0 Up=true from routing", in.Monitors)
	}
}

// TestCLIBuildInterfacesInput_PartialLiveCoverageRemovedAndWeightEdit19495 pins
// per-(rg.ID, interface) reconciliation on CLI.
func TestCLIBuildInterfacesInput_PartialLiveCoverageRemovedAndWeightEdit19495(t *testing.T) {
	ops := &cliMutableLinkOps19495{}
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
	mon.PollNow()

	store := cliClusterMonitorStore19495(t,
		"                ge-0/0/0 weight 120;\n                ge-0/0/1 weight 80;")
	cc := store.ActiveConfig().Chassis.Cluster

	t.Run("new local monitor falls back to routing Up", func(t *testing.T) {
		rm := routing.NewManagerWithLinkOpsForTest(ops)
		rm.ApplyInterfaceMonitors(cc.RedundancyGroups)

		c := &CLI{store: store, routing: rm, cluster: cm}
		in := c.buildInterfacesInput()
		if len(in.PeerMonitors) != 0 {
			t.Fatalf("CLI new local monitor leaked into PeerMonitors: %+v", in.PeerMonitors)
		}
		if len(in.Monitors) != 2 || in.Monitors[0].Weight != 120 || !in.Monitors[0].Up ||
			in.Monitors[1].Interface != "ge-0/0/1" || !in.Monitors[1].Up || in.Monitors[1].Weight != 80 {
			t.Fatalf("CLI partial live Monitors = %+v, want [ge-0/0/0 Up 120, ge-0/0/1 Up 80]", in.Monitors)
		}
	})

	t.Run("new local monitor without routing sample stays local Up=false", func(t *testing.T) {
		c := &CLI{store: store, routing: nil, cluster: cm}
		in := c.buildInterfacesInput()
		if len(in.PeerMonitors) != 0 {
			t.Fatalf("CLI new local monitor leaked into PeerMonitors: %+v", in.PeerMonitors)
		}
		if len(in.Monitors) != 2 || in.Monitors[0].Weight != 120 || !in.Monitors[0].Up ||
			in.Monitors[1].Interface != "ge-0/0/1" || in.Monitors[1].Up || in.Monitors[1].Weight != 80 {
			t.Fatalf("CLI partial live fallback Monitors = %+v, want [ge-0/0/0 Up 120, ge-0/0/1 Down 80]", in.Monitors)
		}
	})
}

// TestCLIBuildInterfacesInput_PeerSlotOnlyRGAndCrossRGPeerKeying19495 mirrors
// the gRPC peer-slot-only and multi-RG (rgID, iface) keying test on CLI.
func TestCLIBuildInterfacesInput_PeerSlotOnlyRGAndCrossRGPeerKeying19495(t *testing.T) {
	t.Run("peer-slot-only RG has zero duplicate local Down row", func(t *testing.T) {
		store := cliClusterMonitorStore19495(t, "                ge-7/0/0 weight 200;")
		cc := store.ActiveConfig().Chassis.Cluster

		cm := cluster.NewManager(0, 1)
		cm.UpdateConfig(cc)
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

		c := &CLI{store: store, cluster: cm}
		in := c.buildInterfacesInput()
		if len(in.Monitors) != 0 {
			t.Fatalf("CLI peer-slot-only RG produced duplicate local Monitors: %+v", in.Monitors)
		}
		if len(in.PeerMonitors) != 1 || in.PeerMonitors[0].Interface != "ge-7/0/0" || !in.PeerMonitors[0].Up {
			t.Fatalf("CLI PeerMonitors = %+v, want single ge-7/0/0 Up=true", in.PeerMonitors)
		}
		out := cm.FormatInterfaces(in)
		rows := cliFindMonitorRows19495(out, "ge-7/0/0")
		if len(rows) != 1 || !strings.Contains(rows[0], "Up  /  Up") {
			t.Fatalf("CLI peer-slot-only ge-7/0/0 rows = %q, want single Up / Up row:\n%s", rows, out)
		}
	})

	t.Run("multi-RG live + fallback and cross-RG peer keying", func(t *testing.T) {
		store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
		if err != nil {
			t.Fatalf("configstore.New: %v", err)
		}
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

		ops := &cliMutableLinkOps19495{}
		ops.setLink(config.LinuxIfName("ge-0/0/0"), netlink.OperDown)
		ops.setLink(config.LinuxIfName("ge-0/0/1"), netlink.OperUp)

		rm := routing.NewManagerWithLinkOpsForTest(ops)
		rm.ApplyInterfaceMonitors(cc.RedundancyGroups)

		cm := cluster.NewManager(0, 1)
		mon := cluster.NewMonitor(cm, []*config.RedundancyGroup{cc.RedundancyGroups[0]})
		cm.SetMonitorForTesting(mon, ops.LinkByName)
		t.Cleanup(mon.Stop)
		mon.PollNow()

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

		c := &CLI{store: store, routing: rm, cluster: cm}
		in := c.buildInterfacesInput()
		if len(in.Monitors) != 2 || in.Monitors[0].Up || !in.Monitors[1].Up {
			t.Fatalf("CLI multi-RG Monitors = %+v, want [RG1 ge-0/0/0 Down, RG2 ge-0/0/1 Up]", in.Monitors)
		}
		if len(in.PeerMonitors) != 2 || in.PeerMonitors[0].RedundancyGroup != 1 || !in.PeerMonitors[0].Up ||
			in.PeerMonitors[1].RedundancyGroup != 2 || in.PeerMonitors[1].Up {
			t.Fatalf("CLI multi-RG PeerMonitors = %+v, want [RG1 ge-7/0/0 Up, RG2 ge-7/0/0 Down]", in.PeerMonitors)
		}
	})
}

// TestCLIBuildInterfacesInput_FallbackHonestDown4480_19495 pins the #4480
// fail-closed local fallback on the CLI path: when neither cluster.Monitor nor
// routing has a live status for the RG, cli_helpers.go must report Up:false
// (unknown as Down), never the former hardcoded Up:true.
func TestCLIBuildInterfacesInput_FallbackHonestDown4480_19495(t *testing.T) {
	store := cliClusterMonitorStore19495(t, "                ge-9/0/9 weight 255;")

	for _, tc := range []struct {
		name string
		cli  *CLI
	}{
		{name: "nil cluster and routing", cli: &CLI{store: store}},
		{name: "cluster without monitor", cli: &CLI{store: store, cluster: cluster.NewManager(0, 1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.cli.buildInterfacesInput()
			if len(input.Monitors) != 1 {
				t.Fatalf("Monitors = %d, want 1 (%+v)", len(input.Monitors), input.Monitors)
			}
			mon := input.Monitors[0]
			if mon.Interface != "ge-9/0/9" {
				t.Errorf("monitor interface = %q, want ge-9/0/9", mon.Interface)
			}
			if mon.Up {
				t.Errorf("CLI config-only fallback Up = true, want false (#4480/#19495); mon=%+v", mon)
			}
		})
	}
}

// TestCLIBuildInterfacesInput_LiveMonitorPreservesClampedWeight6589_19495
// verifies #6589 clamp visibility through live cluster.Monitor statuses on the
// CLI path across a post-apply link drop.
func TestCLIBuildInterfacesInput_LiveMonitorPreservesClampedWeight6589_19495(t *testing.T) {
	store := cliClusterMonitorStore19495(t,
		"                ge-0/0/0 weight -100;\n                ge-0/0/1 weight 100000;")
	cc := store.ActiveConfig().Chassis.Cluster

	ops := &cliMutableLinkOps19495{}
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

	c := &CLI{store: store, routing: rm, cluster: cm}
	input := c.buildInterfacesInput()

	if len(input.Monitors) != 2 {
		t.Fatalf("CLI Monitors = %+v, want 2", input.Monitors)
	}
	m0 := input.Monitors[0]
	if m0.Interface != "ge-0/0/0" || m0.Up || m0.Weight != 0 || m0.ConfiguredWeight != -100 || !m0.Clamped {
		t.Fatalf("CLI Monitors[0] = %+v, want ge-0/0/0 Up=false Weight=0 ConfiguredWeight=-100 Clamped=true", m0)
	}
	m1 := input.Monitors[1]
	if m1.Interface != "ge-0/0/1" || !m1.Up || m1.Weight != 255 || m1.ConfiguredWeight != 100000 || !m1.Clamped {
		t.Fatalf("CLI Monitors[1] = %+v, want ge-0/0/1 Up=true Weight=255 ConfiguredWeight=100000 Clamped=true", m1)
	}

	out := cm.FormatInterfaces(input)
	r0 := cliFindMonitorRows19495(out, "ge-0/0/0")
	if len(r0) != 1 || !strings.Contains(r0[0], "0 (cfg -100)") || !strings.Contains(r0[0], "Down  /  Down") {
		t.Fatalf("CLI ge-0/0/0 row = %q, want 0 (cfg -100) and Down / Down:\n%s", r0, out)
	}
	r1 := cliFindMonitorRows19495(out, "ge-0/0/1")
	if len(r1) != 1 || !strings.Contains(r1[0], "255 (cfg 100000)") || !strings.Contains(r1[0], "Up  /  Up") {
		t.Fatalf("CLI ge-0/0/1 row = %q, want 255 (cfg 100000) and Up / Up:\n%s", r1, out)
	}
	if !strings.Contains(out, "CLAMPED") {
		t.Errorf("CLI FormatInterfaces missing CLAMPED note:\n%s", out)
	}
}
