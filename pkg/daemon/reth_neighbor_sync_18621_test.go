package daemon

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func testRethNeighborStore(t *testing.T, node0 bool) (*configstore.Store, *config.Config) {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	nodeLine := "chassis cluster node 0"
	if !node0 {
		nodeLine = "chassis cluster node 1"
	}
	lines := []string{
		"chassis cluster cluster-id 1",
		nodeLine,
		"chassis cluster authentication-key test-cluster-secret-key-18621",
		"chassis cluster control-interface fxp0",
		"chassis cluster peer-address 10.99.0.2",
		"chassis cluster reth-count 2",
		"chassis cluster redundancy-group 0 node 0 priority 200",
		"chassis cluster redundancy-group 1 node 0 priority 200",
		"chassis cluster redundancy-group 2 node 0 priority 200",
		"interfaces ge-0/0/1 gigether-options redundant-parent reth0",
		"interfaces ge-7/0/1 gigether-options redundant-parent reth0",
		"interfaces ge-0/0/2 gigether-options redundant-parent reth1",
		"interfaces ge-7/0/2 gigether-options redundant-parent reth1",
		"interfaces reth0 redundant-ether-options redundancy-group 1",
		"interfaces reth0 vlan-tagging",
		"interfaces reth0 unit 0 family inet address 10.0.61.1/24",
		"interfaces reth0 unit 0 family inet6 address 2001:559:8585:ef00::1/64",
		"interfaces reth0 unit 100 vlan-id 100",
		"interfaces reth0 unit 100 family inet address 10.0.100.1/24",
		"interfaces reth1 redundant-ether-options redundancy-group 2",
		"interfaces reth1 unit 0 family inet address 172.16.80.1/24",
		"security nat source pool snat-pool address 10.0.61.200/32",
		"security nat proxy-arp interface reth0.0 address 10.0.61.201/32",
	}
	for _, line := range lines {
		if err := store.SetFromInput(line); err != nil {
			t.Fatalf("set %q: %v", line, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
	cfg := store.ActiveConfig()
	if cfg == nil {
		t.Fatal("ActiveConfig() == nil after Commit")
	}
	return store, cfg
}

func fakeLinkWithIndex(name string, index int) netlink.Link {
	return &netlink.Dummy{
		LinkAttrs: netlink.LinkAttrs{
			Name:  name,
			Index: index,
		},
	}
}

func TestBuildOwnedRethNeighborSnapshotFiltersAndSorts18621(t *testing.T) {
	t.Parallel()

	_, cfg := testRethNeighborStore(t, true)
	d := &Daemon{
		linkByNameFn: func(name string) (netlink.Link, error) {
			switch name {
			case "ge-0-0-1":
				return fakeLinkWithIndex(name, 11), nil
			case "ge-0-0-1.100":
				return fakeLinkWithIndex(name, 12), nil
			case "ge-0-0-2":
				return fakeLinkWithIndex(name, 13), nil
			default:
				return nil, netlink.LinkNotFoundError{}
			}
		},
		neighListFn: func(ifindex, family int) ([]netlink.Neigh, error) {
			switch {
			case ifindex == 11 && family == netlink.FAMILY_V4:
				return []netlink.Neigh{
					// Valid publishable host.
					{LinkIndex: 11, IP: net.ParseIP("10.0.61.102"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x10}, State: netlink.NUD_REACHABLE},
					// Cluster-owned RETH VIP: must be excluded.
					{LinkIndex: 11, IP: net.ParseIP("10.0.61.1"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}, State: netlink.NUD_REACHABLE},
					// SNAT pool address: must be excluded.
					{LinkIndex: 11, IP: net.ParseIP("10.0.61.200"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x20}, State: netlink.NUD_REACHABLE},
					// Proxy-ARP address: must be excluded.
					{LinkIndex: 11, IP: net.ParseIP("10.0.61.201"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x21}, State: netlink.NUD_REACHABLE},
					// Directed broadcast: must be excluded.
					{LinkIndex: 11, IP: net.ParseIP("10.0.61.255"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0xff}, State: netlink.NUD_REACHABLE},
					// Multicast MAC: must be excluded.
					{LinkIndex: 11, IP: net.ParseIP("10.0.61.103"), HardwareAddr: net.HardwareAddr{0x01, 0, 0x5e, 0, 0, 1}, State: netlink.NUD_REACHABLE},
					// FAILED state: must be excluded.
					{LinkIndex: 11, IP: net.ParseIP("10.0.61.104"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x14}, State: netlink.NUD_FAILED},
					// Finding 6: NTF_PROXY entry must be excluded.
					{LinkIndex: 11, IP: net.ParseIP("10.0.61.105"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x15}, State: netlink.NUD_PERMANENT, Flags: netlink.NTF_PROXY},
				}, nil
			case ifindex == 11 && family == netlink.FAMILY_V6:
				return []netlink.Neigh{
					{LinkIndex: 11, IP: net.ParseIP("2001:559:8585:ef00::102"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x60}, State: netlink.NUD_STALE},
					{LinkIndex: 11, IP: net.ParseIP("ff02::1"), HardwareAddr: net.HardwareAddr{0x33, 0x33, 0, 0, 0, 1}, State: netlink.NUD_NOARP},
				}, nil
			case ifindex == 12 && family == netlink.FAMILY_V4:
				return []netlink.Neigh{
					{LinkIndex: 12, IP: net.ParseIP("10.0.100.50"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x50}, State: netlink.NUD_REACHABLE},
				}, nil
			case ifindex == 13 && family == netlink.FAMILY_V4:
				// RG2 is STANDBY locally -> must NOT be collected!
				return []netlink.Neigh{
					{LinkIndex: 13, IP: net.ParseIP("172.16.80.10"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x80}, State: netlink.NUD_REACHABLE},
				}, nil
			default:
				return nil, nil
			}
		},
	}
	d.rethNeighSync.rgPrimaryFn = func(rg int) bool { return rg == 1 }
	d.neighborWarmPlanInputs = neighborWarmPlanInputs{
		rgPrimary:  func(rg int) bool { return rg == 1 },
		localAddrs: func(string) []netip.Prefix { return nil },
	}

	snap := d.buildOwnedRethNeighborSnapshot(cfg)
	if len(snap.OwnerRGIDs) != 1 || snap.OwnerRGIDs[0] != 1 {
		t.Fatalf("OwnerRGIDs = %v, want [1]", snap.OwnerRGIDs)
	}
	if len(snap.Entries) != 3 {
		t.Fatalf("Entries len = %d, want 3: %+v", len(snap.Entries), snap.Entries)
	}
	if snap.Entries[0].RethName != "reth0" || snap.Entries[0].Unit != 0 || snap.Entries[0].Family != 4 || !snap.Entries[0].IP.Equal(net.ParseIP("10.0.61.102")) {
		t.Errorf("entry[0] = %+v, want reth0.0 v4 10.0.61.102", snap.Entries[0])
	}
	if snap.Entries[1].RethName != "reth0" || snap.Entries[1].Unit != 0 || snap.Entries[1].Family != 6 || !snap.Entries[1].IP.Equal(net.ParseIP("2001:559:8585:ef00::102")) {
		t.Errorf("entry[1] = %+v, want reth0.0 v6 2001:559:8585:ef00::102", snap.Entries[1])
	}
	if snap.Entries[2].RethName != "reth0" || snap.Entries[2].Unit != 100 || snap.Entries[2].VlanID != 100 || !snap.Entries[2].IP.Equal(net.ParseIP("10.0.100.50")) {
		t.Errorf("entry[2] = %+v, want reth0.100 vlan 100 10.0.100.50", snap.Entries[2])
	}
}

func TestApplyReceivedRethNeighborsResolvesLocalIfindexAndDropsInvalid18621(t *testing.T) {
	t.Parallel()

	// Node 1 is STANDBY for RG1 and PRIMARY for RG2.
	store, _ := testRethNeighborStore(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var gotMu sync.Mutex
	var gotRGs []int
	var gotNeighbors []dpuserspace.NeighborSnapshot
	appliedCh := make(chan struct{}, 1)
	d := &Daemon{
		store: store,
		linkByNameFn: func(name string) (netlink.Link, error) {
			switch name {
			case "ge-7-0-1":
				return fakeLinkWithIndex(name, 71), nil
			case "ge-7-0-1.100":
				return fakeLinkWithIndex(name, 72), nil
			case "ge-7-0-2":
				return fakeLinkWithIndex(name, 73), nil
			default:
				return nil, netlink.LinkNotFoundError{}
			}
		},
		rethNeighSync: rethNeighborSyncState{
			recvCh: make(chan struct{}, 1),
		},
	}
	d.rethNeighSync.rgPrimaryFn = func(rg int) bool { return rg == 2 }
	d.neighborWarmPlanInputs = neighborWarmPlanInputs{
		rgPrimary:  func(rg int) bool { return rg == 2 },
		localAddrs: func(string) []netip.Prefix { return nil },
	}
	d.rethNeighSync.syncStandbyNeighborsFn = func(rgIDs []int, neighbors []dpuserspace.NeighborSnapshot) error {
		gotMu.Lock()
		gotRGs = append([]int(nil), rgIDs...)
		gotNeighbors = append([]dpuserspace.NeighborSnapshot(nil), neighbors...)
		gotMu.Unlock()
		select {
		case appliedCh <- struct{}{}:
		default:
		}
		return nil
	}
	go d.runRethNeighborApplyLoop(ctx)

	ss := cluster.NewSessionSync(":0", "10.0.0.1:4785", nil)
	d.wireRethNeighborSyncCallbacks(ss)
	if ss.OnRethNeighborsReceived == nil {
		t.Fatal("wireRethNeighborSyncCallbacks did not install OnRethNeighborsReceived")
	}

	goodMAC := net.HardwareAddr{0x02, 0xde, 0xad, 0xbe, 0xef, 0x01}
	ss.OnRethNeighborsReceived(cluster.RethNeighborSnapshot{
		OwnerRGIDs: []int{0, 1, 2}, // 0 dropped, 2 dropped (locally primary), 1 kept
		Entries: []cluster.SyncedRethNeighbor{
			// Valid RG1 untagged -> resolves to ge-7-0-1 (ifindex 71).
			{RethName: "reth0", Unit: 0, VlanID: 0, RGID: 1, Family: 4, IP: net.IPv4(10, 0, 61, 102).To4(), MAC: goodMAC},
			// Valid RG1 VLAN 100 -> resolves to ge-7-0-1.100 (ifindex 72).
			{RethName: "reth0", Unit: 100, VlanID: 100, RGID: 1, Family: 4, IP: net.IPv4(10, 0, 100, 50).To4(), MAC: goodMAC},
			// Mismatched VLAN (unit 100 has VlanID 100, not 200) -> dropped.
			{RethName: "reth0", Unit: 100, VlanID: 200, RGID: 1, Family: 4, IP: net.IPv4(10, 0, 100, 51).To4(), MAC: goodMAC},
			// Locally primary RG2 -> dropped.
			{RethName: "reth1", Unit: 0, VlanID: 0, RGID: 2, Family: 4, IP: net.IPv4(172, 16, 80, 10).To4(), MAC: goodMAC},
			// Cluster VIP -> dropped.
			{RethName: "reth0", Unit: 0, VlanID: 0, RGID: 1, Family: 4, IP: net.IPv4(10, 0, 61, 1).To4(), MAC: goodMAC},
			// Directed broadcast -> dropped.
			{RethName: "reth0", Unit: 0, VlanID: 0, RGID: 1, Family: 4, IP: net.IPv4(10, 0, 61, 255).To4(), MAC: goodMAC},
			// RGID 0 -> dropped.
			{RethName: "reth0", Unit: 0, VlanID: 0, RGID: 0, Family: 4, IP: net.IPv4(10, 0, 61, 105).To4(), MAC: goodMAC},
		},
	})

	select {
	case <-appliedCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async RETH neighbor apply")
	}

	gotMu.Lock()
	defer gotMu.Unlock()
	if len(gotRGs) != 1 || gotRGs[0] != 1 {
		t.Fatalf("gotRGs = %v, want [1]", gotRGs)
	}
	if len(gotNeighbors) != 2 {
		t.Fatalf("gotNeighbors len = %d, want 2: %+v", len(gotNeighbors), gotNeighbors)
	}
	if gotNeighbors[0].Ifindex != 71 || gotNeighbors[0].Interface != "ge-7-0-1" || gotNeighbors[0].IP != "10.0.61.102" {
		t.Errorf("gotNeighbors[0] = %+v, want ifindex 71 ge-7-0-1 10.0.61.102", gotNeighbors[0])
	}
	if gotNeighbors[1].Ifindex != 72 || gotNeighbors[1].Interface != "ge-7-0-1.100" || gotNeighbors[1].IP != "10.0.100.50" {
		t.Errorf("gotNeighbors[1] = %+v, want ifindex 72 ge-7-0-1.100 10.0.100.50", gotNeighbors[1])
	}
}

func TestRethNeighborReceiveDecoupledLatestWinsAndClearOnDisconnect18621(t *testing.T) {
	t.Parallel()

	store, _ := testRethNeighborStore(t, false)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	firstStarted := make(chan struct{})
	releaseFirst := make(chan struct{})
	var callNum atomic.Int32
	var receivedIPsMu sync.Mutex
	var receivedIPs []string
	secondDone := make(chan struct{})
	var clearCalls atomic.Int32

	d := &Daemon{
		store: store,
		linkByNameFn: func(name string) (netlink.Link, error) {
			if name == "ge-7-0-1" {
				return fakeLinkWithIndex(name, 71), nil
			}
			return nil, netlink.LinkNotFoundError{}
		},
		rethNeighSync: rethNeighborSyncState{
			recvCh:                  make(chan struct{}, 1),
			rgPrimaryFn:             func(rg int) bool { return rg == 2 },
			clearStandbyNeighborsFn: func() { clearCalls.Add(1) },
		},
		neighborWarmPlanInputs: neighborWarmPlanInputs{
			rgPrimary:  func(rg int) bool { return rg == 2 },
			localAddrs: func(string) []netip.Prefix { return nil },
		},
	}
	d.rethNeighSync.syncStandbyNeighborsFn = func(rgIDs []int, neighbors []dpuserspace.NeighborSnapshot) error {
		n := callNum.Add(1)
		receivedIPsMu.Lock()
		if len(neighbors) == 1 {
			receivedIPs = append(receivedIPs, neighbors[0].IP)
		}
		receivedIPsMu.Unlock()
		if n == 1 {
			close(firstStarted)
			<-releaseFirst
		} else if n == 2 {
			close(secondDone)
		}
		return nil
	}
	go d.runRethNeighborApplyLoop(ctx)

	ss := cluster.NewSessionSync(":0", "10.0.0.1:4785", nil)
	d.wireRethNeighborSyncCallbacks(ss)

	goodMAC := net.HardwareAddr{0x02, 0xde, 0xad, 0xbe, 0xef, 0x01}
	mkSnap := func(lastOctet byte) cluster.RethNeighborSnapshot {
		return cluster.RethNeighborSnapshot{
			OwnerRGIDs: []int{1},
			Entries: []cluster.SyncedRethNeighbor{{
				RethName: "reth0", Unit: 0, VlanID: 0, RGID: 1, Family: 4,
				IP: net.IPv4(10, 0, 61, lastOctet).To4(), MAC: goodMAC,
			}},
		}
	}

	// Enqueue snap 1; worker starts and blocks inside syncStandbyNeighborsFn.
	ss.OnRethNeighborsReceived(mkSnap(10))
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not start first apply")
	}

	// Enqueue snap 2 and snap 3 while worker is blocked: OnRethNeighborsReceived
	// must return immediately (never block receiveLoop) and coalesce latest-wins.
	doneEnqueue := make(chan struct{})
	go func() {
		ss.OnRethNeighborsReceived(mkSnap(20))
		ss.OnRethNeighborsReceived(mkSnap(30))
		close(doneEnqueue)
	}()
	select {
	case <-doneEnqueue:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("OnRethNeighborsReceived blocked on slow apply worker")
	}

	close(releaseFirst)
	select {
	case <-secondDone:
	case <-time.After(2 * time.Second):
		t.Fatal("worker did not deliver coalesced latest snapshot")
	}

	receivedIPsMu.Lock()
	got := append([]string(nil), receivedIPs...)
	receivedIPsMu.Unlock()
	if len(got) != 2 || got[0] != "10.0.61.10" || got[1] != "10.0.61.30" {
		t.Fatalf("delivered IPs = %v, want [10.0.61.10 10.0.61.30] (latest-wins coalescing)", got)
	}

	// Finding 2: peer disconnect clears standby neighbor cache immediately.
	d.onSessionSyncPeerDisconnected()
	if clearCalls.Load() < 1 {
		t.Fatalf("clearStandbyNeighborsFn calls = %d after disconnect, want >= 1", clearCalls.Load())
	}
}

func TestBuildAndApplyRethNeighborPreFilterHygiene18621(t *testing.T) {
	t.Parallel()

	// Finding 6: applyReceivedRethNeighbors must return without calling syncFn
	// when d.cluster == nil and no rgPrimaryFn override is installed.
	store, _ := testRethNeighborStore(t, false)
	var called bool
	dNoCluster := &Daemon{
		store: store,
		rethNeighSync: rethNeighborSyncState{
			syncStandbyNeighborsFn: func([]int, []dpuserspace.NeighborSnapshot) error {
				called = true
				return nil
			},
		},
	}
	dNoCluster.applyReceivedRethNeighbors(cluster.RethNeighborSnapshot{
		OwnerRGIDs: []int{1},
		Entries: []cluster.SyncedRethNeighbor{{
			RethName: "reth0", Unit: 0, VlanID: 0, RGID: 1, Family: 4,
			IP:  net.IPv4(10, 0, 61, 102).To4(),
			MAC: net.HardwareAddr{0x02, 0, 0, 0, 0, 1},
		}},
	})
	if called {
		t.Fatal("applyReceivedRethNeighbors must not run when d.cluster == nil and rgPrimaryFn == nil")
	}

	// Finding 6: sender filters rg > 0xffff, len(rethName) > 64, and caps
	// OwnerRGIDs at 256.
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: make(map[string]*config.InterfaceConfig),
		},
	}
	for rg := 1; rg <= 260; rg++ {
		name := fmt.Sprintf("reth%d", rg)
		cfg.Interfaces.Interfaces[name] = &config.InterfaceConfig{
			Name:            name,
			RedundancyGroup: rg,
			Units:           map[int]*config.InterfaceUnit{0: {Number: 0}},
		}
	}
	cfg.Interfaces.Interfaces["reth_bad_rg"] = &config.InterfaceConfig{
		Name:            "reth_bad_rg",
		RedundancyGroup: 70000,
		Units:           map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	longName := "reth_" + strings.Repeat("a", 65)
	cfg.Interfaces.Interfaces[longName] = &config.InterfaceConfig{
		Name:            longName,
		RedundancyGroup: 300,
		Units:           map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	dSender := &Daemon{
		linkByNameFn: func(string) (netlink.Link, error) { return nil, netlink.LinkNotFoundError{} },
		rethNeighSync: rethNeighborSyncState{
			rgPrimaryFn: func(int) bool { return true },
		},
	}
	snap := dSender.buildOwnedRethNeighborSnapshot(cfg)
	if len(snap.OwnerRGIDs) != maxSyncedOwnerRGIDs {
		t.Fatalf("OwnerRGIDs len = %d, want cap %d", len(snap.OwnerRGIDs), maxSyncedOwnerRGIDs)
	}
	for _, rg := range snap.OwnerRGIDs {
		if rg <= 0 || rg > 0xffff {
			t.Fatalf("unexpected out-of-range RG %d in OwnerRGIDs", rg)
		}
	}
}

func TestRunRethNeighborSyncLoopNudgeAndDisconnectedGuard18621(t *testing.T) {
	t.Parallel()

	store, _ := testRethNeighborStore(t, true)
	senderSS := cluster.NewSessionSync(":0", "10.0.0.2:4785", nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	d := &Daemon{
		store:       store,
		sessionSync: senderSS,
		linkByNameFn: func(name string) (netlink.Link, error) {
			if name == "ge-0-0-1" {
				return fakeLinkWithIndex(name, 11), nil
			}
			return nil, netlink.LinkNotFoundError{}
		},
		neighListFn: func(ifindex, family int) ([]netlink.Neigh, error) {
			if ifindex == 11 && family == netlink.FAMILY_V4 {
				return []netlink.Neigh{
					{LinkIndex: 11, IP: net.ParseIP("10.0.61.102"), HardwareAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x10}, State: netlink.NUD_REACHABLE},
				}, nil
			}
			return nil, nil
		},
		rethNeighSync: rethNeighborSyncState{
			nudgeCh:     make(chan struct{}, 1),
			immediateCh: make(chan struct{}, 1),
			rgPrimaryFn: func(rg int) bool { return rg == 1 },
		},
		neighborWarmPlanInputs: neighborWarmPlanInputs{
			rgPrimary:  func(rg int) bool { return rg == 1 },
			localAddrs: func(string) []netip.Prefix { return nil },
		},
	}

	if d.pushOwnedRethNeighborsOnce(true) {
		t.Fatal("pushOwnedRethNeighborsOnce must return false while SessionSync is disconnected")
	}
	go d.runRethNeighborSyncLoop(ctx)
	d.nudgeRethNeighborSync()
	d.nudgeRethNeighborSyncImmediate()
	time.Sleep(20 * time.Millisecond)
	cancel()
}
