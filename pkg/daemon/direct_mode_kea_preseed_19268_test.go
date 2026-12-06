package daemon

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcpserver"
)

// #19268: direct-mode takeover must never hold directVIPMu across
// applyRethServicesForRG or block VIP install, first GARP/NA, FRR fast-install,
// or the serialized cluster-event loop behind a sibling RG's Kea systemctl
// restart / dhcpserver.Manager.mu.

func waitForCondition19268(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func threeRGDirectModeDHCPDaemon19268(t *testing.T, mgr *dhcpserver.Manager) *Daemon {
	t.Helper()
	store := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster control-interface em0",
		"set chassis cluster peer-address 10.99.0.2",
		"set chassis cluster authentication-key test-cluster-psk-19268",
		"set chassis cluster node 0",
		"set chassis cluster dhcp-lease-synchronization",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 2 node 0 priority 200",
		"set chassis cluster redundancy-group 3 node 0 priority 200",
		"set interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"set interfaces reth0 redundant-ether-options redundancy-group 1",
		"set interfaces reth0 unit 0 family inet address 10.0.61.1/24",
		"set interfaces ge-0/0/0 gigether-options redundant-parent reth0",
		"set interfaces reth1 redundant-ether-options redundancy-group 2",
		"set interfaces reth1 unit 0 family inet address 10.0.62.1/24",
		"set interfaces ge-0/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth2 redundant-ether-options redundancy-group 3",
		"set interfaces reth2 unit 0 family inet address 10.0.63.1/24",
		"set interfaces ge-0/0/2 gigether-options redundant-parent reth2",
		"set system services dhcp-local-server group rg1-pool interface reth0.0",
		"set system services dhcp-local-server group rg1-pool pool p1 subnet 10.0.61.0/24",
		"set system services dhcp-local-server group rg1-pool pool p1 address-range low 10.0.61.100 high 10.0.61.199",
		"set system services dhcp-local-server group rg2-pool interface reth1.0",
		"set system services dhcp-local-server group rg2-pool pool p2 subnet 10.0.62.0/24",
		"set system services dhcp-local-server group rg2-pool pool p2 address-range low 10.0.62.100 high 10.0.62.199",
	})
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(store.ActiveConfig().Chassis.Cluster)
	applyCtx, applyCancel := context.WithCancel(context.Background())
	d := &Daemon{
		store:                  store,
		cluster:                cm,
		rgStates:               make(map[int]*rgStateMachine),
		directVIPOwned:         make(map[int]bool),
		dhcpServer:             mgr,
		sessionSync:            cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil),
		dhcpLeaseSync:          dhcpLeaseSyncState{nowCh: make(chan struct{}, 1)},
		applyCancelContext:     applyCtx,
		applyCancel:            applyCancel,
		directAddVIPsFn:        func(int) int { return 1 },
		directRemoveVIPsFn:     func(int) int { return 1 },
		directAddStableLLFn:    func(int) {},
		directRemoveStableLLFn: func(int) {},
	}
	t.Cleanup(func() {
		applyCancel()
		d.dhcpLeaseSync.seedWG.Wait()
	})
	if !d.isNoRethVRRP() {
		t.Fatal("fixture must run in direct mode (default private-rg-election)")
	}
	return d
}

// TestDirectModeTakeoverDoesNotBlockBehindSiblingKeaRestart19268 proves the
// core #19268 acceptance criteria:
//  1. While RG1's ApplyAsync holds dhcpserver.Manager.mu inside a blocked
//     systemctl restart, promoting RG2 via applyDirectVIPOwnership completes
//     immediately without waiting for systemctl release.
//  2. RG2's directSendGARPsFn and frrFastInstallFn fire immediately with
//     directVIPMu already unlocked.
//  3. Promoting sibling RG3 (DHCP-less) on the same serialized goroutine also
//     completes immediately and fires RG3's GARP/NA and FRR fast-install while
//     RG1's systemctl is still blocked (and coalescing RG3 does not drop RG2's
//     queued lease pre-seed).
//  4. Once RG1's systemctl releases, RG2's memfile pre-seed runs strictly
//     BEFORE RG2's Kea restart, and ApplyAsync converges cleanly.
func TestDirectModeTakeoverDoesNotBlockBehindSiblingKeaRestart19268(t *testing.T) {
	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea-dhcp4.conf")
	conf6 := filepath.Join(dir, "kea-dhcp6.conf")
	lease4 := filepath.Join(dir, "kea-leases4.csv")
	lease6 := filepath.Join(dir, "kea-leases6.csv")

	var restartNum atomic.Int32
	rg1RestartEntered := make(chan struct{})
	rg1RestartRelease := make(chan struct{})
	rg2RestartEntered := make(chan struct{})
	rg2RestartRelease := make(chan struct{})
	var rg2SawPreSeededLease atomic.Bool

	var rg1ReleaseOnce, rg2ReleaseOnce sync.Once
	releaseRG1 := func() { rg1ReleaseOnce.Do(func() { close(rg1RestartRelease) }) }
	releaseRG2 := func() { rg2ReleaseOnce.Do(func() { close(rg2RestartRelease) }) }
	releaseAll := func() {
		releaseRG1()
		releaseRG2()
	}

	mgr := dhcpserver.NewManagerForTesting(
		conf4, conf6,
		func(args ...string) error {
			if len(args) >= 2 && args[0] == "restart" && args[1] == "kea-dhcp4-server" {
				switch restartNum.Add(1) {
				case 1:
					close(rg1RestartEntered)
					<-rg1RestartRelease
				case 2:
					if raw, err := os.ReadFile(lease4); err == nil && strings.Contains(string(raw), "10.0.62.77") {
						rg2SawPreSeededLease.Store(true)
					}
					close(rg2RestartEntered)
					<-rg2RestartRelease
				}
			}
			return nil
		},
		func(string) bool { return false },
	)
	mgr.SetLeaseSyncSeamsForTesting(
		unixDialer(),
		filepath.Join(dir, "missing4.sock"),
		filepath.Join(dir, "missing6.sock"),
		lease4,
		lease6,
	)
	t.Cleanup(func() {
		releaseAll()
		_ = mgr.Shutdown()
	})

	d := threeRGDirectModeDHCPDaemon19268(t, mgr)
	d.sessionSync.SetPeerDHCPLeaseSnapshotForTesting(4, dhcpserver.LeaseSyncSnapshot{
		Received:   true,
		Generation: 11,
		Leases: []dhcpserver.SyncLease{
			{
				Family:    4,
				Address:   "10.0.62.77",
				HWAddress: "02:00:00:00:62:77",
				SubnetID:  2,
				Remaining: 3600,
				ValidLife: 3600,
				State:     0,
			},
		},
		Scopes: []dhcpserver.LeaseScopeAuthority{
			{Family: 4, CIDR: "10.0.61.0/24", RGID: 1, Generation: 11, Served: false, Applied: true},
			{Family: 4, CIDR: "10.0.62.0/24", RGID: 2, Generation: 11, Served: true, Applied: true},
		},
	})

	garpCh := make(chan int, 8)
	frrCh := make(chan int, 8)
	var lockHeldInCallback atomic.Bool
	d.directSendGARPsFn = func(rgID int) {
		if !d.directVIPMu.TryLock() {
			lockHeldInCallback.Store(true)
		} else {
			d.directVIPMu.Unlock()
		}
		garpCh <- rgID
	}
	d.frrFastInstallFn = func(rgID int, _ uint64) {
		if !d.directVIPMu.TryLock() {
			lockHeldInCallback.Store(true)
		} else {
			d.directVIPMu.Unlock()
		}
		frrCh <- rgID
	}

	// Step 1: Promote RG1 so applyAsyncWorker acquires dhcpserver.Manager.mu and
	// blocks inside RG1's Kea systemctl restart.
	d.getOrCreateRGState(1).SetCluster(true)
	d.applyDirectVIPOwnership(1, true, "cluster-primary")
	select {
	case <-rg1RestartEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("RG1 ApplyAsync did not enter blocked systemctl restart")
	}
	if got := <-garpCh; got != 1 {
		t.Fatalf("RG1 GARP rg = %d, want 1", got)
	}
	if got := <-frrCh; got != 1 {
		t.Fatalf("RG1 FRR fast-install rg = %d, want 1", got)
	}

	// Step 2: While RG1's systemctl restart STILL holds dhcpserver.Manager.mu,
	// promote RG2 (DHCP RG with peer leases) and RG3 (DHCP-less sibling RG) on
	// the same serialized goroutine (modeling watchClusterEvents).
	d.getOrCreateRGState(2).SetCluster(true)
	d.getOrCreateRGState(3).SetCluster(true)
	promoteDone := make(chan struct{})
	go func() {
		d.applyDirectVIPOwnership(2, true, "cluster-primary")
		d.applyDirectVIPOwnership(3, true, "cluster-primary")
		close(promoteDone)
	}()

	select {
	case <-promoteDone:
	case <-time.After(2 * time.Second):
		releaseAll()
		<-promoteDone
		t.Fatal("#19268: direct-mode promotion of RG2/RG3 blocked behind RG1's systemctl restart")
	}

	if lockHeldInCallback.Load() {
		t.Fatal("#19268: directVIPMu was held during GARP/NA or FRR fast-install callback")
	}
	if !d.directVIPMu.TryLock() {
		t.Fatal("#19268: directVIPMu still held after applyDirectVIPOwnership returned")
	}
	d.directVIPMu.Unlock()

	for _, wantRG := range []int{2, 3} {
		select {
		case got := <-garpCh:
			if got != wantRG {
				t.Fatalf("GARP order = %d, want %d", got, wantRG)
			}
		default:
			t.Fatalf("#19268: GARP/NA for RG %d did not fire before systemctl release", wantRG)
		}
		select {
		case got := <-frrCh:
			if got != wantRG {
				t.Fatalf("FRR fast-install order = %d, want %d", got, wantRG)
			}
		default:
			t.Fatalf("#19268: FRR fast-install for RG %d did not fire before systemctl release", wantRG)
		}
	}

	// Step 3: Release RG1's systemctl restart; the async worker must now run
	// RG2's coalesced memfile pre-seed strictly BEFORE restarting Kea with the
	// combined {RG1, RG2} config.
	releaseRG1()
	select {
	case <-rg2RestartEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("RG2 coalesced ApplyAsync did not enter second systemctl restart")
	}
	if !rg2SawPreSeededLease.Load() {
		raw, _ := os.ReadFile(lease4)
		t.Fatalf("#19268: RG2 Kea restart ran before memfile pre-seed wrote 10.0.62.77 (memfile=%q)", string(raw))
	}
	releaseRG2()

	waitForCondition19268(t, "AppliedGeneration(4) >= 3", func() bool {
		return mgr.AppliedGeneration(4) >= 3
	})
	cfgBytes, err := os.ReadFile(conf4)
	if err != nil {
		t.Fatalf("read kea4 config: %v", err)
	}
	if !strings.Contains(string(cfgBytes), "10.0.61.0/24") || !strings.Contains(string(cfgBytes), "10.0.62.0/24") {
		t.Fatalf("final Kea config missing RG1 or RG2 subnet: %s", string(cfgBytes))
	}
}

// TestDirectModeTakeoverDemoteBeforePreSeedSkipsStalePreSeed19268 proves that
// if RG2 promotes and then demotes while RG1's systemctl restart is still
// holding dhcpserver.Manager.mu:
//  1. Demotion (clearRethServicesForRG -> enqueueDHCPApplyWithAuthorityState)
//     does not block behind the pending pre-seed or ddnsResetMu.
//  2. Once RG1's restart finishes, zero pre-seed control-socket dials run for
//     demoted RG2, its stale lease is NOT written into the memfile, and the
//     converged Kea config serves only RG1.
func TestDirectModeTakeoverDemoteBeforePreSeedSkipsStalePreSeed19268(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "demote19268")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sock4 := filepath.Join(sockDir, "k4.sock")

	var (
		postRG1PreSeedCmds atomic.Int32
		countPreSeedCmds   atomic.Bool
	)
	ln, err := net.Listen("unix", sock4)
	if err != nil {
		t.Fatalf("listen %s: %v", sock4, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req struct {
					Command string `json:"command"`
				}
				if err := json.NewDecoder(c).Decode(&req); err != nil {
					return
				}
				if countPreSeedCmds.Load() && (req.Command == "dhcp-disable" || req.Command == "lease4-get-all") {
					postRG1PreSeedCmds.Add(1)
				}
				if req.Command == "lease4-get-all" {
					_, _ = c.Write([]byte(`{"result":0,"arguments":{"leases":[]}}`))
					return
				}
				_, _ = c.Write([]byte(`{"result":0,"text":"ok"}`))
			}(c)
		}
	}()

	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea-dhcp4.conf")
	conf6 := filepath.Join(dir, "kea-dhcp6.conf")
	lease4 := filepath.Join(dir, "kea-leases4.csv")
	lease6 := filepath.Join(dir, "kea-leases6.csv")

	var restartNum atomic.Int32
	rg1RestartEntered := make(chan struct{})
	rg1RestartRelease := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(rg1RestartRelease) }) }

	mgr := dhcpserver.NewManagerForTesting(
		conf4, conf6,
		func(args ...string) error {
			if len(args) >= 2 && args[0] == "restart" && args[1] == "kea-dhcp4-server" {
				if restartNum.Add(1) == 1 {
					close(rg1RestartEntered)
					<-rg1RestartRelease
				}
			}
			return nil
		},
		func(string) bool { return true },
	)
	mgr.SetLeaseSyncSeamsForTesting(
		unixDialer(),
		sock4,
		filepath.Join(sockDir, "missing6.sock"),
		lease4,
		lease6,
	)
	mgr.SetUnitActiveForTesting(func(string) (bool, error) { return true, nil })
	t.Cleanup(func() {
		release()
		_ = mgr.Shutdown()
	})

	d := threeRGDirectModeDHCPDaemon19268(t, mgr)
	d.directSendGARPsFn = func(int) {}
	d.sessionSync.SetPeerDHCPLeaseSnapshotForTesting(4, dhcpserver.LeaseSyncSnapshot{
		Received:   true,
		Generation: 5,
		Leases: []dhcpserver.SyncLease{
			{Family: 4, Address: "10.0.62.88", HWAddress: "02:00:00:00:62:88", SubnetID: 2, Remaining: 3600, ValidLife: 3600},
		},
		Scopes: []dhcpserver.LeaseScopeAuthority{
			{Family: 4, CIDR: "10.0.62.0/24", RGID: 2, Generation: 5, Served: true, Applied: true},
		},
	})

	d.getOrCreateRGState(1).SetCluster(true)
	d.applyDirectVIPOwnership(1, true, "cluster-primary")
	select {
	case <-rg1RestartEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("RG1 did not enter blocked restart")
	}

	// Count dhcp-disable / lease4-get-all commands on the live Kea stub WITHOUT
	// cancelling d.applyCancelCtx() so PrunePendingPreSeedRG is exercised live
	// rather than masked by context cancellation.
	countPreSeedCmds.Store(true)

	// Promote then immediately demote RG2 while RG1's restart is blocked.
	done := make(chan struct{})
	go func() {
		d.getOrCreateRGState(2).SetCluster(true)
		d.applyDirectVIPOwnership(2, true, "cluster-primary")
		d.getOrCreateRGState(2).SetCluster(false)
		d.applyDirectVIPOwnership(2, false, "cluster-secondary")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		release()
		<-done
		t.Fatal("promote+demote of RG2 blocked while RG1 systemctl restart was held")
	}
	if mgr.HasPendingPreSeedForTesting() {
		release()
		t.Fatal("#19268: demotion did not prune RG2 from pendingAsync pre-seed")
	}
	if d.applyCancelCtx().Err() != nil {
		t.Fatal("applyCancelCtx must stay live while verifying demotion pruning")
	}

	release()
	waitForCondition19268(t, "AppliedGeneration(4) >= 3", func() bool {
		return mgr.AppliedGeneration(4) >= 3
	})
	if got := postRG1PreSeedCmds.Load(); got != 0 {
		t.Fatalf("#19268: pruned RG2 pre-seed still issued %d dhcp-disable/lease4-get-all commands", got)
	}
	if raw, err := os.ReadFile(lease4); err == nil && strings.Contains(string(raw), "10.0.62.88") {
		t.Fatalf("demoted RG2 lease was pre-seeded into memfile: %s", string(raw))
	}
	cfgBytes, err := os.ReadFile(conf4)
	if err != nil {
		t.Fatalf("read kea4 config: %v", err)
	}
	if strings.Contains(string(cfgBytes), "10.0.62.0/24") {
		t.Fatalf("demoted RG2 subnet remained in final Kea config: %s", string(cfgBytes))
	}
}

// TestDirectModeTakeoverShutdownDuringBlockedKeaRestart19268 proves clean
// interaction with #19357 direct-VIP shutdown and #6787 Kea shutdown when a
// sibling RG's systemctl restart is blocked:
//  1. Promoting RG2 completes immediately (bounded so a regression fails fast).
//  2. directShutdownRemoveVIPs completes immediately without directVIPMu stall.
//  3. The spawned peer-seed goroutine joins immediately on applyCancel().
//  4. After the blocked restart releases, the queued pre-seed is skipped and
//     Kea shutdown lands cleanly with no memfile resurrection.
func TestDirectModeTakeoverShutdownDuringBlockedKeaRestart19268(t *testing.T) {
	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea-dhcp4.conf")
	conf6 := filepath.Join(dir, "kea-dhcp6.conf")
	lease4 := filepath.Join(dir, "kea-leases4.csv")
	lease6 := filepath.Join(dir, "kea-leases6.csv")

	var restartNum atomic.Int32
	rg1RestartEntered := make(chan struct{})
	rg1RestartRelease := make(chan struct{})
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(rg1RestartRelease) }) }

	mgr := dhcpserver.NewManagerForTesting(
		conf4, conf6,
		func(args ...string) error {
			if len(args) >= 2 && args[0] == "restart" && args[1] == "kea-dhcp4-server" {
				if restartNum.Add(1) == 1 {
					close(rg1RestartEntered)
					<-rg1RestartRelease
				}
			}
			return nil
		},
		func(string) bool { return false },
	)
	mgr.SetLeaseSyncSeamsForTesting(
		unixDialer(),
		filepath.Join(dir, "missing4.sock"),
		filepath.Join(dir, "missing6.sock"),
		lease4,
		lease6,
	)
	t.Cleanup(func() {
		release()
		_ = mgr.Shutdown()
	})

	d := threeRGDirectModeDHCPDaemon19268(t, mgr)
	d.directSendGARPsFn = func(int) {}
	d.sessionSync.SetPeerDHCPLeaseSnapshotForTesting(4, dhcpserver.LeaseSyncSnapshot{
		Received:   true,
		Generation: 9,
		Leases: []dhcpserver.SyncLease{
			{Family: 4, Address: "10.0.62.99", HWAddress: "02:00:00:00:62:99", SubnetID: 2, Remaining: 3600, ValidLife: 3600},
		},
		Scopes: []dhcpserver.LeaseScopeAuthority{
			{Family: 4, CIDR: "10.0.62.0/24", RGID: 2, Generation: 9, Served: true, Applied: true},
		},
	})

	d.getOrCreateRGState(1).SetCluster(true)
	d.applyDirectVIPOwnership(1, true, "cluster-primary")
	select {
	case <-rg1RestartEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("RG1 did not enter blocked restart")
	}

	d.getOrCreateRGState(2).SetCluster(true)
	rg2Done := make(chan struct{})
	go func() {
		d.applyDirectVIPOwnership(2, true, "cluster-primary")
		close(rg2Done)
	}()
	select {
	case <-rg2Done:
	case <-time.After(2 * time.Second):
		release()
		<-rg2Done
		t.Fatal("#19268: RG2 promotion blocked behind RG1 systemctl restart")
	}

	// Trigger shutdown sequence actions while RG1's systemctl restart is blocked.
	d.applyCancel()
	d.beginDirectVIPShutdown()

	shutdownVIPDone := make(chan struct{})
	go func() {
		d.directShutdownRemoveVIPs(1)
		d.directShutdownRemoveVIPs(2)
		close(shutdownVIPDone)
	}()
	select {
	case <-shutdownVIPDone:
	case <-time.After(2 * time.Second):
		release()
		<-shutdownVIPDone
		t.Fatal("#19268/#19357: directShutdownRemoveVIPs stalled while Kea restart was blocked")
	}

	seedJoined := make(chan struct{})
	go func() {
		d.dhcpLeaseSync.seedWG.Wait()
		close(seedJoined)
	}()
	select {
	case <-seedJoined:
	case <-time.After(2 * time.Second):
		release()
		t.Fatal("peer-seed goroutine leaked after applyCancel()")
	}

	keaShutdownDone := make(chan error, 1)
	go func() {
		keaShutdownDone <- mgr.Shutdown()
	}()
	release()
	select {
	case err := <-keaShutdownDone:
		if err != nil {
			t.Fatalf("mgr.Shutdown(): %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("mgr.Shutdown() did not finish after releasing RG1 restart")
	}

	if raw, err := os.ReadFile(lease4); err == nil && strings.Contains(string(raw), "10.0.62.99") {
		t.Fatalf("pre-seed ran after shutdown latched: %s", string(raw))
	}
	if _, err := os.Stat(conf4); !os.IsNotExist(err) {
		t.Fatalf("expected kea4 config removed after shutdown, stat err = %v", err)
	}
}

// TestDirectModePromoteRaceWithDemoteSkipsStaleRethServices19268 verifies that
// if a demotion races between directVIPMu.Unlock() and applyRethServicesForRG
// (observed via the #19050 ownership epoch), the superseded promotion skips
// applyRethServicesForRG.
func TestDirectModePromoteRaceWithDemoteSkipsStaleRethServices19268(t *testing.T) {
	rec := &recordingDHCPApplier9349{}
	store := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster control-interface em0",
		"set chassis cluster peer-address 10.99.0.2",
		"set chassis cluster authentication-key test-cluster-psk-19268",
		"set chassis cluster node 0",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"set interfaces reth0 redundant-ether-options redundancy-group 1",
		"set interfaces reth0 unit 0 family inet address 10.0.61.1/24",
		"set interfaces ge-0/0/0 gigether-options redundant-parent reth0",
		"set system services dhcp-local-server group rg1-pool interface reth0.0",
		"set system services dhcp-local-server group rg1-pool pool p1 subnet 10.0.61.0/24",
		"set system services dhcp-local-server group rg1-pool pool p1 address-range low 10.0.61.100 high 10.0.61.199",
	})
	d := &Daemon{
		store:                  store,
		cluster:                cluster.NewManager(0, 1),
		rgStates:               make(map[int]*rgStateMachine),
		directVIPOwned:         make(map[int]bool),
		dhcpServer:             rec,
		directAddVIPsFn:        func(int) int { return 1 },
		directRemoveVIPsFn:     func(int) int { return 1 },
		directAddStableLLFn:    func(int) {},
		directRemoveStableLLFn: func(int) {},
	}
	d.getOrCreateRGState(1).SetCluster(true)

	// Simulate a racing demotion firing while the promotion is emitting burst 0
	// GARP/NA (after directVIPMu.Unlock() and before applyRethServicesForRG).
	d.directSendGARPsFn = func(rgID int) {
		d.getOrCreateRGState(rgID).SetCluster(false)
		d.applyDirectVIPOwnership(rgID, false, "racing-demote")
	}

	d.applyDirectVIPOwnership(1, true, "cluster-primary")

	if d.directVIPOwnershipApplied(1) {
		t.Fatal("directVIPOwned[1] must be false after racing demotion")
	}
	if d.rethServicesAppliedFor(1) {
		t.Fatal("#19268: superseded promotion still drove applyRethServicesForRG after racing demotion")
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	for i, cfg := range rec.authorityAsyncCfg {
		if cfg != nil {
			t.Fatalf("#19268: superseded promotion enqueued active DHCP config at idx=%d after racing demotion", i)
		}
	}
}

// TestDirectModePromoteRaceWithDemoteDuringRethServicesConverges19268 pins R1
// Finding 4: even when a racing demotion runs AFTER beginRethServicesEdgeWithEpoch
// claimed the promotion edge (inside reconcileClusterRAServices, before DHCP
// enqueue), the stale promotion must refuse to enqueue an active DHCP config
// on the stale #19050 epoch, keep rethServices pending, and direct-mode
// convergeRethServices must heal it cleanly.
func TestDirectModePromoteRaceWithDemoteDuringRethServicesConverges19268(t *testing.T) {
	rec := &recordingDHCPApplier9349{}
	store := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1",
		"set chassis cluster control-interface em0",
		"set chassis cluster peer-address 10.99.0.2",
		"set chassis cluster authentication-key test-cluster-psk-19268",
		"set chassis cluster node 0",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"set interfaces reth0 redundant-ether-options redundancy-group 1",
		"set interfaces reth0 unit 0 family inet address 10.0.61.1/24",
		"set interfaces ge-0/0/0 gigether-options redundant-parent reth0",
		"set protocols router-advertisement interface reth0.0 prefix 2001:db8:61::/64",
		"set system services dhcp-local-server group rg1-pool interface reth0.0",
		"set system services dhcp-local-server group rg1-pool pool p1 subnet 10.0.61.0/24",
		"set system services dhcp-local-server group rg1-pool pool p1 address-range low 10.0.61.100 high 10.0.61.199",
	})
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(store.ActiveConfig().Chassis.Cluster)
	d := &Daemon{
		store:                  store,
		cluster:                cm,
		rgStates:               make(map[int]*rgStateMachine),
		directVIPOwned:         make(map[int]bool),
		dhcpServer:             rec,
		directSendGARPsFn:      func(int) {},
		directAddVIPsFn:        func(int) int { return 1 },
		directRemoveVIPsFn:     func(int) int { return 1 },
		directAddStableLLFn:    func(int) {},
		directRemoveStableLLFn: func(int) {},
	}
	d.getOrCreateRGState(1).SetCluster(true)

	// Fire a racing demotion AFTER beginRethServicesEdgeWithEpoch has claimed
	// active=true, right before DHCP enqueue. Because reconcileClusterRAServices
	// holds raReconcileMu, spawn the demotion and wait for VIP removal
	// (epoch bump) while RA apply yields; then clearRethServicesForRG completes
	// after raReconcileMu unlocks.
	var demoteOnce sync.Once
	demoteDone := make(chan struct{})
	d.raApplyFn = func([]*config.RAInterfaceConfig) error {
		demoteOnce.Do(func() {
			vipRemoved := make(chan struct{})
			d.directRemoveVIPsFn = func(int) int {
				close(vipRemoved)
				return 1
			}
			go func() {
				d.getOrCreateRGState(1).SetCluster(false)
				d.applyDirectVIPOwnership(1, false, "racing-demote-mid-services")
				close(demoteDone)
			}()
			<-vipRemoved
			// Wait until directVIPMu unlock has completed (epoch bumped).
			waitForCondition19268(t, "demotion bumped directVIPEpoch19050", func() bool {
				return d.directVIPEpoch19050(1) >= 2
			})
		})
		return nil
	}

	d.applyDirectVIPOwnership(1, true, "cluster-primary")
	select {
	case <-demoteDone:
	case <-time.After(3 * time.Second):
		t.Fatal("racing demotion did not complete")
	}

	// The stale promotion must NOT have enqueued any active DHCP config.
	rec.mu.Lock()
	for i, cfg := range rec.authorityAsyncCfg {
		if cfg != nil {
			rec.mu.Unlock()
			t.Fatalf("#19268: stale promotion enqueued active DHCP config at idx=%d after epoch moved", i)
		}
	}
	rec.mu.Unlock()

	// Direct-mode convergeRethServices must converge any pending tail cleanly
	// to active=false, pending=false.
	d.convergeRethServices(1)
	st := d.rethServicesStateFor(1)
	if st.active || st.pending {
		t.Fatalf("after direct-mode convergeRethServices, state = %+v, want active=false pending=false", st)
	}
}

// TestConcurrentAsyncDHCPEnqueueGenerationMonotonic19268 pins R1 Finding 2:
// concurrent HA callers of enqueueDHCPApplyWithPreSeedAndAuthorityState must
// serialize (authority.Generation, dhcpserver.Manager.applyGen) via enqueueMu
// so AppliedGeneration converges to the maximum allocated generation without
// generation inversion.
func TestConcurrentAsyncDHCPEnqueueGenerationMonotonic19268(t *testing.T) {
	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea-dhcp4.conf")
	conf6 := filepath.Join(dir, "kea-dhcp6.conf")
	lease4 := filepath.Join(dir, "kea-leases4.csv")
	lease6 := filepath.Join(dir, "kea-leases6.csv")

	var restartNum atomic.Int32
	firstEntered := make(chan struct{})
	firstRelease := make(chan struct{})
	var releaseOnce sync.Once
	releaseFirst := func() { releaseOnce.Do(func() { close(firstRelease) }) }

	mgr := dhcpserver.NewManagerForTesting(
		conf4, conf6,
		func(args ...string) error {
			if len(args) >= 2 && args[0] == "restart" && args[1] == "kea-dhcp4-server" {
				if restartNum.Add(1) == 1 {
					close(firstEntered)
					<-firstRelease
				}
			}
			return nil
		},
		func(string) bool { return false },
	)
	mgr.SetLeaseSyncSeamsForTesting(
		unixDialer(),
		filepath.Join(dir, "missing4.sock"),
		filepath.Join(dir, "missing6.sock"),
		lease4,
		lease6,
	)
	t.Cleanup(func() {
		releaseFirst()
		_ = mgr.Shutdown()
	})

	d := threeRGDirectModeDHCPDaemon19268(t, mgr)
	d.getOrCreateRGState(1).SetCluster(true)
	d.getOrCreateRGState(2).SetCluster(true)
	cfg := d.store.ActiveConfig()
	masters := d.snapshotRethMasterState()
	dhcpCfg := d.desiredClusterDHCPConfigWithMasters(cfg, masters)

	// Prime the async worker so all concurrent enqueues race on pendingAsync.
	d.enqueueDHCPApplyWithPreSeedAndAuthorityState(dhcpCfg, "prime", cfg, masters, false, 0, 0)
	select {
	case <-firstEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("prime apply did not block in restart")
	}

	const workers = 16
	var (
		wg     sync.WaitGroup
		maxGen atomic.Uint64
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			gen, fenced := d.enqueueDHCPApplyWithPreSeedAndAuthorityState(
				dhcpCfg, "concurrent", cfg, masters, i%2 == 0, 2, 0,
			)
			if fenced || gen == 0 {
				t.Errorf("worker %d: unexpected gen=%d fenced=%v", i, gen, fenced)
				return
			}
			for {
				cur := maxGen.Load()
				if gen <= cur || maxGen.CompareAndSwap(cur, gen) {
					break
				}
			}
		}(i)
	}
	wg.Wait()
	releaseFirst()

	wantGen := maxGen.Load()
	waitForCondition19268(t, "AppliedGeneration(4) reaches max allocated generation", func() bool {
		return mgr.AppliedGeneration(4) == wantGen
	})
}

// TestDirectModeTakeoverRacesSyncClusterCommitNoBlackout19268 is the daemon-level
// end-to-end test for R1 Finding 1: while RG1's restart holds m.mu, RG2
// promotes in direct mode and a synchronous ApplyClusterCommitWithLeaseAuthority
// races the queued async takeover. Proves RG2's lease is pre-seeded before Kea
// restarts and Kea is never left in dhcp-disable.
func TestDirectModeTakeoverRacesSyncClusterCommitNoBlackout19268(t *testing.T) {
	sockDir, err := os.MkdirTemp("", "dkea19268")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sock4 := filepath.Join(sockDir, "k4.sock")

	var (
		evMu         sync.Mutex
		events       []string
		restartCount atomic.Int32
		rg1Entered   = make(chan struct{})
		rg1Release   = make(chan struct{})
		releaseOnce  sync.Once
		releaseRG1   = func() { releaseOnce.Do(func() { close(rg1Release) }) }
	)

	ln, err := net.Listen("unix", sock4)
	if err != nil {
		t.Fatalf("listen %s: %v", sock4, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var req struct {
					Command string `json:"command"`
				}
				if err := json.NewDecoder(c).Decode(&req); err != nil {
					return
				}
				switch req.Command {
				case "dhcp-disable":
					evMu.Lock()
					events = append(events, "dhcp-disable")
					evMu.Unlock()
					_, _ = c.Write([]byte(`{"result":0,"text":"ok"}`))
				case "lease4-get-all":
					_, _ = c.Write([]byte(`{"result":0,"arguments":{"leases":[]}}`))
				default:
					_, _ = c.Write([]byte(`{"result":0,"text":"ok"}`))
				}
			}(c)
		}
	}()

	dir := t.TempDir()
	conf4 := filepath.Join(dir, "kea-dhcp4.conf")
	conf6 := filepath.Join(dir, "kea-dhcp6.conf")
	lease4 := filepath.Join(dir, "kea-leases4.csv")
	lease6 := filepath.Join(dir, "kea-leases6.csv")

	mgr := dhcpserver.NewManagerForTesting(
		conf4, conf6,
		func(args ...string) error {
			if len(args) >= 2 && args[0] == "restart" && args[1] == "kea-dhcp4-server" {
				n := restartCount.Add(1)
				evMu.Lock()
				events = append(events, "restart")
				evMu.Unlock()
				if n == 1 {
					close(rg1Entered)
					<-rg1Release
				}
			}
			return nil
		},
		func(string) bool { return true },
	)
	mgr.SetLeaseSyncSeamsForTesting(unixDialer(), sock4, filepath.Join(sockDir, "missing6.sock"), lease4, lease6)
	mgr.SetUnitActiveForTesting(func(string) (bool, error) { return true, nil })
	t.Cleanup(func() {
		releaseRG1()
		_ = mgr.Shutdown()
	})

	d := threeRGDirectModeDHCPDaemon19268(t, mgr)
	d.directSendGARPsFn = func(int) {}
	d.sessionSync.SetPeerDHCPLeaseSnapshotForTesting(4, dhcpserver.LeaseSyncSnapshot{
		Received:   true,
		Generation: 15,
		Leases: []dhcpserver.SyncLease{
			{Family: 4, Address: "10.0.62.55", HWAddress: "02:00:00:00:62:55", SubnetID: 2, Remaining: 3600, ValidLife: 3600},
		},
		Scopes: []dhcpserver.LeaseScopeAuthority{
			{Family: 4, CIDR: "10.0.62.0/24", RGID: 2, Generation: 15, Served: true, Applied: true},
		},
	})

	d.getOrCreateRGState(1).SetCluster(true)
	d.applyDirectVIPOwnership(1, true, "cluster-primary")
	select {
	case <-rg1Entered:
	case <-time.After(3 * time.Second):
		t.Fatal("RG1 restart did not block")
	}

	d.getOrCreateRGState(2).SetCluster(true)
	rg2PromoteDone := make(chan struct{})
	go func() {
		d.applyDirectVIPOwnership(2, true, "cluster-primary")
		close(rg2PromoteDone)
	}()
	select {
	case <-rg2PromoteDone:
	case <-time.After(2 * time.Second):
		releaseRG1()
		<-rg2PromoteDone
		t.Fatal("#19268: RG2 promotion blocked behind RG1 systemctl restart")
	}
	if !mgr.HasPendingPreSeedForTesting() {
		t.Fatal("expected RG2 pending pre-seed to be queued before racing sync commit")
	}

	// Race a synchronous cluster commit while RG1's restart is still holding m.mu.
	cfg := d.store.ActiveConfig()
	masters := d.snapshotRethMasterState()
	dhcpCfg := d.desiredClusterDHCPConfigWithMasters(cfg, masters)
	auth := d.nextDHCPLeaseApplyAuthority(cfg, masters)
	commitDone := make(chan error, 1)
	go func() {
		commitDone <- mgr.ApplyClusterCommitWithLeaseAuthority(dhcpCfg, auth)
	}()
	// Synchronize deterministically until the sync commit steals RG2's queued
	// pre-seed slot before releasing RG1's restart.
	waitForCondition19268(t, "sync commit stole RG2 pending pre-seed", func() bool {
		return !mgr.HasPendingPreSeedForTesting()
	})

	releaseRG1()
	select {
	case err := <-commitDone:
		if err != nil {
			t.Fatalf("ApplyClusterCommitWithLeaseAuthority: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("sync cluster commit did not finish")
	}

	waitForCondition19268(t, "AppliedGeneration(4) >= sync commit gen", func() bool {
		return mgr.AppliedGeneration(4) >= auth.Generation
	})
	raw, err := os.ReadFile(lease4)
	if err != nil || !strings.Contains(string(raw), "10.0.62.55") {
		t.Fatalf("RG2 lease missing from memfile after sync commit race (err=%v raw=%q)", err, string(raw))
	}
	evMu.Lock()
	gotEvents := append([]string(nil), events...)
	evMu.Unlock()
	if len(gotEvents) == 0 || gotEvents[len(gotEvents)-1] != "restart" {
		t.Fatalf("Kea left in dhcp-disable after sync commit race: events=%v", gotEvents)
	}
}
