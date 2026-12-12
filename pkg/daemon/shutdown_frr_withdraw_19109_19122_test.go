package daemon

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/psaab/xpf/pkg/vrrp"
)

func haWithdrawConfigBody19109(hitless bool) string {
	hitlessLine := ""
	if hitless {
		hitlessLine = "hitless-restart;"
	}
	return `
chassis {
    cluster {
        cluster-id 1;
        control-interface em0;
        peer-address 10.99.0.2;
        node 0;
        authentication-key "cyaLE6jUXcHqZBB6xSJP7CVc5S9dHRBAtF5vTBqFEss=";
        ` + hitlessLine + `
        redundancy-group 0 {
            node 0 priority 200;
            node 1 priority 100;
        }
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}
interfaces {
    reth0 {
        redundant-ether-options {
            redundancy-group 1;
        }
        unit 0 {
            family inet {
                address 172.16.50.10/24;
            }
            family inet6 {
                address 2001:db8:50::10/64;
            }
        }
    }
    ge-0/0/2 {
        gigether-options {
            redundant-parent reth0;
        }
    }
    ge-7/0/2 {
        gigether-options {
            redundant-parent reth0;
        }
    }
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 203.0.113.1/24;
            }
            family inet6 {
                address 2001:db8:99::1/64;
            }
        }
    }
    lo0 {
        unit 0 {
            family inet {
                address 192.0.2.1/32;
            }
        }
    }
}
routing-options {
    static {
        route 198.51.100.0/24 next-hop 172.16.50.1;
        route 198.51.100.64/26 {
            qualified-next-hop 172.16.50.1 {
                interface reth0.0;
            }
        }
        route 198.51.100.128/26 next-hop reth0.0;
        route 10.88.0.0/24 {
            qualified-next-hop 203.0.113.254 {
                interface ge-0/0/1.0;
            }
        }
    }
    rib inet6.0 {
        static {
            route 2001:db8:1::/64 next-hop 2001:db8:50::1;
            route 2001:db8:2::/64 {
                qualified-next-hop fe80::1 {
                    interface reth0.0;
                }
            }
        }
    }
}
protocols {
    bgp {
        local-as 65000;
        group data-reth {
            neighbor 172.16.50.2 {
                peer-as 65001;
                local-address 172.16.50.10;
            }
        }
        group global-rg0 {
            neighbor 203.0.113.2 {
                peer-as 65002;
                local-address 192.0.2.1;
            }
        }
    }
    ospf {
        router-id 192.0.2.1;
        area 0.0.0.0 {
            interface reth0.0;
            interface ge-0/0/1.0;
        }
    }
    ospf3 {
        router-id 192.0.2.1;
        area 0.0.0.0 {
            interface reth0.0;
            interface ge-0/0/1.0;
        }
    }
    isis {
        net 49.0001.0100.0000.0001.00;
        interface lo0.0;
    }
}
`
}

func flattenBatches19109(batches [][]string) string {
	var all []string
	for _, b := range batches {
		all = append(all, b...)
	}
	return strings.Join(all, "\n")
}

func runDaemonShutdownWithWithdrawStates19109(
	t *testing.T,
	cfgBody string,
	rgStates map[int]cluster.NodeState,
) (*frr.RecordingExecutor, string, []byte) {
	t.Helper()
	seamTransitClose9686(t)
	store := commitShutdownFixture9686(t, cfgBody)
	cfg := store.ActiveConfig()

	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg.Chassis.Cluster)
	t.Cleanup(cm.Stop)
	// Admit a live peer heartbeat covering every configured redundancy group.
	hbGroups := make([]cluster.HeartbeatGroup, 0, len(cfg.Chassis.Cluster.RedundancyGroups))
	for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
		peerState := cluster.StateSecondary
		if rgStates[rg.ID] == cluster.StateSecondary {
			peerState = cluster.StatePrimary
		}
		hbGroups = append(hbGroups, cluster.HeartbeatGroup{
			GroupID:  uint8(rg.ID),
			Priority: 100,
			Weight:   255,
			State:    uint8(peerState),
		})
	}
	cm.HandlePeerHeartbeatForTesting(&cluster.HeartbeatPacket{
		NodeID:    1,
		ClusterID: 1,
		Groups:    hbGroups,
	})
	for rgID, st := range rgStates {
		cm.SetGroupStateForTesting(rgID, st)
	}

	confPath := filepath.Join(t.TempDir(), "frr.conf")
	frrRec := &frr.RecordingExecutor{}
	frrMgr := frr.NewForTest(confPath, frrRec)
	t.Cleanup(frrMgr.Stop)

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	t.Cleanup(daemonCancel)
	applyCtx, applyCancel := context.WithCancel(context.Background())
	t.Cleanup(applyCancel)

	dp := &budgetTestDP19108{ha: &budgetTestHA19108{}}
	d := &Daemon{
		store:              store,
		applySem:           semaphore.NewWeighted(1),
		daemonCtx:          daemonCtx,
		applyCancelContext: applyCtx,
		applyCancel:        applyCancel,
		cluster:            cm,
		frr:                frrMgr,
	}
	d.setDataplane(dp)
	d.dataplaneArmed.Store(true)

	// Seed frr.conf with the live pre-shutdown render so we also assert
	// frr.conf and ReloadCalls stay completely untouched by shutdown.
	if err := frrMgr.ApplyFull(d.assembleFRRConfig(cfg, nil)); err != nil {
		t.Fatalf("precondition ApplyFull: %v", err)
	}
	beforeConf, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("read frr.conf: %v", err)
	}
	beforeReloads := frrRec.ReloadCalls

	var runWg sync.WaitGroup
	if err := d.runShutdownSequence(context.Background(), &runWg, func() {}, nil); err != nil {
		t.Fatalf("runShutdownSequence: %v", err)
	}
	if applyCtx.Err() == nil {
		t.Error("precondition: expected applyCancelContext to be cancelled in Tier 0")
	}
	if frrRec.ReloadCalls != beforeReloads {
		t.Errorf("shutdown ran frr-reload.py (%d -> %d)", beforeReloads, frrRec.ReloadCalls)
	}
	return frrRec, confPath, beforeConf
}

// TestPeeredPrimaryShutdownWithdrawsFRR19109And19122 drives the full
// runShutdownSequence for both fail-closed and hitless-restart peered HA stops
// and verifies:
//   - per-section isolated withdrawal batches ran (BGP -> IGP -> statics);
//   - ShutdownBatchCtxCanceled are all false (fresh ctx, not applyCancelCtx);
//   - ShutdownBatchHasDeadline are all true (bounded by frrBudget);
//   - RG0-following OSPF/OSPFv3/IS-IS/BGP and #19122 IFNAME-class statics are
//     withdrawn without `neighbor shutdown`;
//   - #19083 plain-v4 statics, global-v6 gw+ifname statics, and node-local
//     statics are excluded;
//   - frr.conf is untouched.
func TestPeeredPrimaryShutdownWithdrawsFRR19109And19122(t *testing.T) {
	for _, tc := range []struct {
		name    string
		hitless bool
	}{
		{name: "peered fail-closed HA stop", hitless: false},
		{name: "peered hitless-restart HA stop", hitless: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			frrRec, confPath, beforeConf := runDaemonShutdownWithWithdrawStates19109(
				t,
				haWithdrawConfigBody19109(tc.hitless),
				map[int]cluster.NodeState{0: cluster.StatePrimary, 1: cluster.StatePrimary},
			)

			batches := frrRec.ShutdownBatchesSnapshot()
			if len(batches) != 3 {
				t.Fatalf("ShutdownBatches count = %d (%q), want 3 (BGP, IGP, IFNAME statics)", len(batches), batches)
			}
			canceled, hasDeadline := frrRec.ShutdownBatchMetaSnapshot()
			if len(canceled) != len(batches) || len(hasDeadline) != len(batches) {
				t.Fatalf("meta lens = (%d, %d), want %d", len(canceled), len(hasDeadline), len(batches))
			}
			for i := range batches {
				if canceled[i] {
					t.Errorf("batch %d ShutdownBatchCtxCanceled = true, want false", i)
				}
				if !hasDeadline[i] {
					t.Errorf("batch %d ShutdownBatchHasDeadline = false, want true", i)
				}
			}

			joined := flattenBatches19109(batches)
			for _, want := range []string{
				"router bgp 65000",
				"no neighbor 203.0.113.2",
				"interface ge-0-0-1",
				"no ip ospf area 0.0.0.0",
				"no ipv6 ospf6 area 0.0.0.0",
				"interface lo0",
				"no ip router isis xpf",
				"no ipv6 router isis xpf",
				"no ip route 198.51.100.64/26 172.16.50.1 ge-0-0-2 5",
				"no ip route 198.51.100.128/26 ge-0-0-2 5",
				"no ipv6 route 2001:db8:2::/64 fe80::1 ge-0-0-2 5",
			} {
				if !strings.Contains(joined, want) {
					t.Errorf("withdrawal batches missing %q:\n%s", want, joined)
				}
			}
			for _, forbidden := range []string{
				"shutdown",
				"198.51.100.0/24", // #19083 plain v4 gateway
				"2001:db8:1::/64", // zebra global v6 gw+ifname
				"10.88.0.0/24",    // node-local static
			} {
				if strings.Contains(joined, forbidden) {
					t.Errorf("withdrawal batches unexpectedly contained %q:\n%s", forbidden, joined)
				}
			}

			afterConf, err := os.ReadFile(confPath)
			if err != nil {
				t.Fatalf("read frr.conf: %v", err)
			}
			if string(afterConf) != string(beforeConf) {
				t.Errorf("frr.conf was mutated during shutdown")
			}
		})
	}
}

// TestPeeredCleanStandbyShutdownEmitsZeroBatches19109 verifies that a clean
// peered standby (RG0=Secondary, RG1=Secondary, peerAlive=true) runs zero FRR
// withdrawal batches on shutdown.
func TestPeeredCleanStandbyShutdownEmitsZeroBatches19109(t *testing.T) {
	frrRec, confPath, beforeConf := runDaemonShutdownWithWithdrawStates19109(
		t,
		haWithdrawConfigBody19109(false),
		map[int]cluster.NodeState{0: cluster.StateSecondary, 1: cluster.StateSecondary},
	)
	if got := frrRec.ShutdownBatchesSnapshot(); len(got) != 0 {
		t.Fatalf("clean peered standby emitted %d withdrawal batches (%q), want 0", len(got), got)
	}
	if afterConf, _ := os.ReadFile(confPath); string(afterConf) != string(beforeConf) {
		t.Error("frr.conf was mutated during clean standby shutdown")
	}
}

// TestPartialAndMultiRGSplitShutdownWithdrawsOnlyOwnedRGs19109 pins that on
// partial-RG and multi-RG active/active splits, only the RGs this node owned
// before resign are withdrawn — unowned RG0 peerings and unowned RG2 statics
// are NEVER emitted.
func TestPartialAndMultiRGSplitShutdownWithdrawsOnlyOwnedRGs19109(t *testing.T) {
	multiRGConfig := `
chassis {
    cluster {
        cluster-id 1;
        control-interface em0;
        peer-address 10.99.0.2;
        node 0;
        authentication-key "cyaLE6jUXcHqZBB6xSJP7CVc5S9dHRBAtF5vTBqFEss=";
        redundancy-group 0 {
            node 0 priority 100;
            node 1 priority 200;
        }
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
        redundancy-group 2 {
            node 0 priority 100;
            node 1 priority 200;
        }
    }
}
interfaces {
    reth0 {
        redundant-ether-options {
            redundancy-group 1;
        }
        unit 0 {
            family inet {
                address 172.16.50.10/24;
            }
        }
    }
    ge-0/0/2 {
        gigether-options {
            redundant-parent reth0;
        }
    }
    ge-7/0/2 {
        gigether-options {
            redundant-parent reth0;
        }
    }
    reth1 {
        redundant-ether-options {
            redundancy-group 2;
        }
        unit 0 {
            family inet {
                address 172.16.60.10/24;
            }
        }
    }
    ge-0/0/3 {
        gigether-options {
            redundant-parent reth1;
        }
    }
    ge-7/0/3 {
        gigether-options {
            redundant-parent reth1;
        }
    }
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 203.0.113.1/24;
            }
        }
    }
    lo0 {
        unit 0 {
            family inet {
                address 192.0.2.1/32;
            }
        }
    }
}
routing-options {
    static {
        route 198.51.100.64/26 {
            qualified-next-hop 172.16.50.1 {
                interface reth0.0;
            }
        }
        route 198.51.200.64/26 {
            qualified-next-hop 172.16.60.1 {
                interface reth1.0;
            }
        }
    }
}
protocols {
    bgp {
        local-as 65000;
        group global-rg0 {
            neighbor 203.0.113.2 {
                peer-as 65002;
                local-address 192.0.2.1;
            }
        }
    }
    ospf {
        router-id 192.0.2.1;
        area 0.0.0.0 {
            interface ge-0/0/1.0;
        }
    }
}
`
	t.Run("RG0=Secondary RG1=Primary (partial RG)", func(t *testing.T) {
		frrRec, _, _ := runDaemonShutdownWithWithdrawStates19109(
			t,
			haWithdrawConfigBody19109(false),
			map[int]cluster.NodeState{0: cluster.StateSecondary, 1: cluster.StatePrimary},
		)
		joined := flattenBatches19109(frrRec.ShutdownBatchesSnapshot())
		if !strings.Contains(joined, "no ip route 198.51.100.64/26 172.16.50.1 ge-0-0-2 5") {
			t.Errorf("expected RG1 IFNAME static withdrawal, got:\n%s", joined)
		}
		for _, unownedRG0 := range []string{"203.0.113.2", "interface ge-0-0-1", "interface lo0"} {
			if strings.Contains(joined, unownedRG0) {
				t.Errorf("RG0=Secondary unexpectedly emitted RG0 item %q:\n%s", unownedRG0, joined)
			}
		}
	})

	t.Run("RG0=Secondary RG1=Primary RG2=Secondary (multi-RG split)", func(t *testing.T) {
		frrRec, _, _ := runDaemonShutdownWithWithdrawStates19109(
			t,
			multiRGConfig,
			map[int]cluster.NodeState{
				0: cluster.StateSecondary,
				1: cluster.StatePrimary,
				2: cluster.StateSecondary,
			},
		)
		joined := flattenBatches19109(frrRec.ShutdownBatchesSnapshot())
		if !strings.Contains(joined, "no ip route 198.51.100.64/26 172.16.50.1 ge-0-0-2 5") {
			t.Errorf("expected owned RG1 IFNAME static withdrawal, got:\n%s", joined)
		}
		for _, unowned := range []string{"198.51.200.64/26", "203.0.113.2", "interface ge-0-0-1"} {
			if strings.Contains(joined, unowned) {
				t.Errorf("multi-RG split unexpectedly emitted unowned RG0/RG2 item %q:\n%s", unowned, joined)
			}
		}
	})
}

// TestRETHBearingVRFNonRETHPeeringsWithdrawn19109 pins that a virtual-router
// VRF containing BOTH a RETH interface (RG1) AND non-RETH IGP/BGP peerings
// (which follow anyHARGActive(instanceGroups), not globalActive) has its
// non-RETH VRF OSPF interface and BGP neighbor withdrawn on graceful HA stop.
func TestRETHBearingVRFNonRETHPeeringsWithdrawn19109(t *testing.T) {
	vrfConfig := `
chassis {
    cluster {
        cluster-id 1;
        control-interface em0;
        peer-address 10.99.0.2;
        node 0;
        authentication-key "cyaLE6jUXcHqZBB6xSJP7CVc5S9dHRBAtF5vTBqFEss=";
        redundancy-group 0 {
            node 0 priority 200;
            node 1 priority 100;
        }
        redundancy-group 1 {
            node 0 priority 200;
            node 1 priority 100;
        }
    }
}
interfaces {
    reth0 {
        vlan-tagging;
        redundant-ether-options {
            redundancy-group 1;
        }
        unit 50 {
            vlan-id 50;
            family inet {
                address 172.16.50.10/24;
            }
        }
    }
    ge-0/0/2 {
        gigether-options {
            redundant-parent reth0;
        }
    }
    ge-7/0/2 {
        gigether-options {
            redundant-parent reth0;
        }
    }
    ge-0/0/4 {
        unit 0 {
            family inet {
                address 192.0.2.1/24;
            }
        }
    }
}
routing-instances {
    BLUE {
        instance-type virtual-router;
        interface reth0.50;
        interface ge-0/0/4.0;
        protocols {
            ospf {
                router-id 192.0.2.1;
                area 0.0.0.1 {
                    interface reth0.50;
                    interface ge-0/0/4.0;
                }
            }
            bgp {
                local-as 65010;
                group peer {
                    neighbor 192.0.2.5 {
                        peer-as 65011;
                        local-address 192.0.2.1;
                    }
                }
            }
        }
    }
}
`
	frrRec, _, _ := runDaemonShutdownWithWithdrawStates19109(
		t,
		vrfConfig,
		map[int]cluster.NodeState{0: cluster.StateSecondary, 1: cluster.StatePrimary},
	)
	joined := flattenBatches19109(frrRec.ShutdownBatchesSnapshot())
	for _, want := range []string{
		"router bgp 65010 vrf vrf-BLUE",
		"no neighbor 192.0.2.5",
		"interface ge-0-0-4",
		"no ip ospf area 0.0.0.1",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("RETH-bearing VRF non-RETH peering withdrawal missing %q:\n%s", want, joined)
		}
	}
}

// TestLoneNodeShutdownNeverWithdrawsFRRAndKeepsCommitConfirmed19109 verifies
// that a lone HA node (!peerAlive) with a pending `commit confirmed` (#12171,
// #18540) neither resigns RG0 nor withdraws FRR peerings/statics on stop, and
// leaves the commit-confirmed rollback window pending.
func TestLoneNodeShutdownNeverWithdrawsFRRAndKeepsCommitConfirmed19109(t *testing.T) {
	seamTransitClose9686(t)
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(haWithdrawConfigBody19109(false)); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit base: %v", err)
	}
	if err := store.SetFromInput("system host-name LoneNodePending"); err != nil {
		t.Fatalf("SetFromInput: %v", err)
	}
	if _, err := store.CommitConfirmed(1); err != nil {
		t.Fatalf("CommitConfirmed: %v", err)
	}
	if !store.IsConfirmPending() {
		t.Fatal("fixture: commit-confirmed window must be pending")
	}
	cfg := store.ActiveConfig()

	// Lone node: no peer heartbeat admitted (!peerAlive), holding RG0+RG1 primary
	// as a cluster node whose peer is down for maintenance (#12171/#18540).
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg.Chassis.Cluster)
	t.Cleanup(cm.Stop)
	cm.SetGroupStateForTesting(0, cluster.StatePrimary)
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)

	confPath := filepath.Join(t.TempDir(), "frr.conf")
	frrRec := &frr.RecordingExecutor{}
	frrMgr := frr.NewForTest(confPath, frrRec)
	t.Cleanup(frrMgr.Stop)

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	t.Cleanup(daemonCancel)
	d := &Daemon{
		store:                      store,
		applySem:                   semaphore.NewWeighted(1),
		daemonCtx:                  daemonCtx,
		cluster:                    cm,
		vrrpMgr:                    vrrp.NewManager(),
		frr:                        frrMgr,
		rgStates:                   make(map[int]*rgStateMachine),
		blackholeRoutes:            make(map[int][]netlink.Route),
		opts:                       Options{NoDataplane: true},
		failoverActuations:         failoverActuationRegistry{timeout: 2 * time.Second},
		userspaceDemotionPrepUntil: make(map[int]time.Time),
	}
	drainClusterEvents18540(t, d)
	if !cm.IsLocalPrimary(0) {
		t.Fatal("fixture: lone node must own RG0")
	}
	if err := frrMgr.ApplyFull(d.assembleFRRConfig(cfg, nil)); err != nil {
		t.Fatalf("precondition ApplyFull: %v", err)
	}

	var runWg sync.WaitGroup
	if err := d.runShutdownSequence(context.Background(), &runWg, func() {}, nil); err != nil {
		t.Fatalf("runShutdownSequence: %v", err)
	}
	drainClusterEvents18540(t, d)

	if got := frrRec.ShutdownBatchesSnapshot(); len(got) != 0 {
		t.Fatalf("lone-node shutdown ran %d withdrawal batches (%q), want 0", len(got), got)
	}
	if !cm.IsLocalPrimary(0) {
		t.Error("lone-node shutdown demoted RG0")
	}
	if !store.IsConfirmPending() {
		t.Error("lone-node shutdown confirmed the pending commit-confirmed window (#12171/#18540)")
	}
}

// TestStandaloneShutdownNeverWithdrawsFRR19109 verifies standalone stops never
// emit any HA withdrawal batch.
func TestStandaloneShutdownNeverWithdrawsFRR19109(t *testing.T) {
	seamTransitClose9686(t)
	store := commitShutdownFixture9686(t, `
interfaces {
    ge-0/0/1 {
        unit 0 {
            family inet {
                address 203.0.113.1/24;
            }
        }
    }
}
routing-options {
    static {
        route 198.51.100.64/26 {
            qualified-next-hop 203.0.113.2 {
                interface ge-0/0/1.0;
            }
        }
    }
}
protocols {
    bgp {
        local-as 65000;
        group ext {
            neighbor 203.0.113.2 {
                peer-as 65002;
            }
        }
    }
}
`)
	confPath := filepath.Join(t.TempDir(), "frr.conf")
	frrRec := &frr.RecordingExecutor{}
	frrMgr := frr.NewForTest(confPath, frrRec)
	t.Cleanup(frrMgr.Stop)

	daemonCtx, daemonCancel := context.WithCancel(context.Background())
	t.Cleanup(daemonCancel)
	d := &Daemon{
		store:     store,
		applySem:  semaphore.NewWeighted(1),
		daemonCtx: daemonCtx,
		frr:       frrMgr,
	}
	if err := frrMgr.ApplyFull(d.assembleFRRConfig(store.ActiveConfig(), nil)); err != nil {
		t.Fatalf("precondition ApplyFull: %v", err)
	}

	var runWg sync.WaitGroup
	if err := d.runShutdownSequence(context.Background(), &runWg, func() {}, nil); err != nil {
		t.Fatalf("runShutdownSequence: %v", err)
	}
	if got := frrRec.ShutdownBatchesSnapshot(); len(got) != 0 {
		t.Fatalf("standalone shutdown ran %d withdrawal batches (%q), want 0", len(got), got)
	}
}
