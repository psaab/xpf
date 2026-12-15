package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dhcpserver"
)

type gatedLeaseReadApplier19890 struct {
	*recordingDHCPApplier9349

	mu            sync.Mutex
	resultGen     uint64
	resultScopes  []dhcpserver.LeaseScopeAuthority
	resultApplied bool

	read4Fn func(ctx context.Context, now time.Time) ([]dhcpserver.SyncLease, bool, error)
}

func (g *gatedLeaseReadApplier19890) LeaseAuthorityResult(family int) (uint64, []dhcpserver.LeaseScopeAuthority, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if family != 4 {
		return 0, nil, false
	}
	return g.resultGen, append([]dhcpserver.LeaseScopeAuthority(nil), g.resultScopes...), g.resultApplied
}

func (g *gatedLeaseReadApplier19890) GetSyncLeases4WithSource(ctx context.Context, now time.Time) ([]dhcpserver.SyncLease, bool, error) {
	if g.read4Fn != nil {
		return g.read4Fn(ctx, now)
	}
	return nil, true, nil
}

func (g *gatedLeaseReadApplier19890) setResult(gen uint64, scopes []dhcpserver.LeaseScopeAuthority, applied bool) {
	g.mu.Lock()
	g.resultGen = gen
	g.resultScopes = append([]dhcpserver.LeaseScopeAuthority(nil), scopes...)
	g.resultApplied = applied
	g.mu.Unlock()
}

func buildRethDHCPClusterDaemon(t *testing.T, setLines string, mgr dhcpApplier) *Daemon {
	t.Helper()
	dir := t.TempDir()
	s, err := configstore.New(filepath.Join(dir, "xpf.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadSet(setLines); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	s.ExitConfigure()
	ss := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	applyCtx, applyCancel := context.WithCancel(context.Background())
	d := &Daemon{
		store:              s,
		applySem:           semaphore.NewWeighted(1),
		rgStates:           make(map[int]*rgStateMachine),
		cluster:            cluster.NewManager(0, 1),
		dhcpServer:         mgr,
		sessionSync:        ss,
		dhcpLeaseSync:      dhcpLeaseSyncState{nowCh: make(chan struct{}, 1), authorityGeneration: 1},
		applyCancelContext: applyCtx,
		applyCancel:        applyCancel,
	}
	t.Cleanup(func() {
		applyCancel()
		d.dhcpLeaseSync.seedWG.Wait()
	})
	return d
}

func TestPushDHCPLeasesRejectsObservationSpanningSameScopeApply19890(t *testing.T) {
	baseSet := "" +
		"set chassis cluster cluster-id 1\n" +
		"set chassis cluster node 0\n" +
		"set chassis cluster authentication-key test-cluster-psk-6611\n" +
		"set chassis cluster no-private-rg-election\n" +
		"set chassis cluster dhcp-lease-synchronization\n" +
		"set chassis cluster redundancy-group 1 node 0 priority 200\n" +
		"set interfaces reth1 redundant-ether-options redundancy-group 1\n" +
		"set interfaces reth1 unit 0 family inet address 10.0.2.1/24\n" +
		"set system services dhcp-local-server group g1 interface reth1.0\n" +
		"set system services dhcp-local-server group g1 pool p1 subnet 10.0.2.0/24\n"

	applier := &gatedLeaseReadApplier19890{recordingDHCPApplier9349: &recordingDHCPApplier9349{}}
	d := buildRethDHCPClusterDaemon(t, baseSet, applier)
	d.getOrCreateRGState(1).SetCluster(true)

	scopesGen1 := []dhcpserver.LeaseScopeAuthority{
		{Family: 4, CIDR: "10.0.2.0/24", RGID: 1, Generation: 1, Served: true, Applied: true},
	}
	scopesGen2 := []dhcpserver.LeaseScopeAuthority{
		{Family: 4, CIDR: "10.0.2.0/24", RGID: 1, Generation: 2, Served: true, Applied: true},
	}
	applier.setResult(1, scopesGen1, true)

	readEntered := make(chan struct{})
	releaseRead := make(chan struct{})
	oldRows := []dhcpserver.SyncLease{{Family: 4, Address: "10.0.2.10", HWAddress: "aa:bb:cc:dd:ee:01", ValidLife: 600}}
	newRows := []dhcpserver.SyncLease{{Family: 4, Address: "10.0.2.20", HWAddress: "aa:bb:cc:dd:ee:02", ValidLife: 600}}

	var callNum atomic.Int32
	applier.read4Fn = func(context.Context, time.Time) ([]dhcpserver.SyncLease, bool, error) {
		if callNum.Add(1) == 1 {
			close(readEntered)
			<-releaseRead
			return oldRows, true, nil
		}
		return newRows, true, nil
	}

	// Capture whether maybePushFamily mutated lastSent4 (only happens when a snapshot is published).
	pushDone := make(chan struct{})
	go func() {
		d.pushDHCPLeasesOnce(context.Background(), true)
		close(pushDone)
	}()

	<-readEntered
	// Interleave a generation-2 apply with identical CIDR/RG/Served scope identity.
	d.dhcpLeaseSync.authorityMu.Lock()
	d.dhcpLeaseSync.authorityGeneration = 2
	d.dhcpLeaseSync.authorityMu.Unlock()
	applier.setResult(2, scopesGen2, true)
	close(releaseRead)
	<-pushDone

	d.dhcpLeaseSync.lastSentMu.Lock()
	sentAfterInterleaved := d.dhcpLeaseSync.lastSent4
	d.dhcpLeaseSync.lastSentMu.Unlock()
	if sentAfterInterleaved != "" {
		t.Fatalf("#19890: interleaved pre-apply read was published as gen-2 authority (lastSent4=%q)", sentAfterInterleaved)
	}
	// Discard must reschedule a fresh observation via nowCh.
	select {
	case <-d.dhcpLeaseSync.nowCh:
	default:
		t.Fatal("#19890: expected nudgeDHCPLeaseSync reschedule after discarding interleaved observation")
	}

	// Control: a stable read at gen 2 publishes normally with newRows.
	d.pushDHCPLeasesOnce(context.Background(), true)
	d.dhcpLeaseSync.lastSentMu.Lock()
	sentAfterStable := d.dhcpLeaseSync.lastSent4
	d.dhcpLeaseSync.lastSentMu.Unlock()
	if want := dhcpLeaseSetFingerprint(newRows); sentAfterStable != want {
		t.Fatalf("stable gen-2 read did not publish expected rows: got %q want %q", sentAfterStable, want)
	}
}

func TestPostStartSeedRechecksConfigAndOwnershipAfterWait19891(t *testing.T) {
	initialSet := "" +
		"set chassis cluster cluster-id 1\n" +
		"set chassis cluster node 0\n" +
		"set chassis cluster authentication-key test-cluster-psk-6611\n" +
		"set chassis cluster no-private-rg-election\n" +
		"set chassis cluster dhcp-lease-synchronization\n" +
		"set chassis cluster redundancy-group 1 node 0 priority 200\n" +
		"set chassis cluster redundancy-group 2 node 0 priority 100\n" +
		"set interfaces reth1 redundant-ether-options redundancy-group 1\n" +
		"set interfaces reth1 unit 0 family inet address 10.0.1.1/24\n" +
		"set interfaces reth2 redundant-ether-options redundancy-group 2\n" +
		"set interfaces reth2 unit 0 family inet address 10.0.2.1/24\n" +
		"set system services dhcp-local-server group g1 interface reth1.0\n" +
		"set system services dhcp-local-server group g1 pool p1 subnet 10.0.1.0/24\n" +
		"set system services dhcp-local-server group g1 pool p2 subnet 10.0.2.0/24\n"

	sock4 := shortTmpSocket(t, "k4.sock")
	sock6 := shortTmpSocket(t, "k6.sock")
	kea4 := &stubKeaServer{}
	defer kea4.start(t, sock4)()

	confDir := t.TempDir()
	mgr := dhcpserver.NewManagerForTesting(
		filepath.Join(confDir, "kea-dhcp4.conf"),
		filepath.Join(confDir, "kea-dhcp6.conf"),
		func(args ...string) error { return nil },
		func(string) bool { return true },
	)
	mgr.SetLeaseSyncSeamsForTesting(unixDialer(), sock4, sock6, "", "")

	d := buildRethDHCPClusterDaemon(t, initialSet, mgr)
	d.getOrCreateRGState(1).SetCluster(true)
	d.getOrCreateRGState(2).SetCluster(false)

	// Peer holds leases for both 10.0.1.0/24 (RG1) and 10.0.2.0/24 (originally RG1).
	d.sessionSync.SetPeerDHCPLeasesForTesting(4, []dhcpserver.SyncLease{
		{Family: 4, Address: "10.0.1.50", HWAddress: "aa:bb:cc:dd:ee:01", SubnetID: 1, Remaining: 3600, PreferredRemaining: 3600, State: 0},
		{Family: 4, Address: "10.0.2.50", HWAddress: "aa:bb:cc:dd:ee:02", SubnetID: 2, Remaining: 3600, PreferredRemaining: 3600, State: 0},
	})

	// Start seed waiting on gen 2 while nothing is applied yet.
	seedDone := make(chan struct{})
	go func() {
		d.seedDHCPLeasesFromPeerGenWithWait(d.applyCancelCtx(), 2, 50*time.Millisecond)
		close(seedDone)
	}()
	waitForDHCPApplyWaitStack17884(t, 1)

	// While seed is blocked waiting for apply gen 2, commit a new config that
	// moves 10.0.2.0/24 into group g2 on unowned RG 2 while keeping 10.0.1.0/24
	// served on RG 1 (so the v4 control socket remains active).
	if err := d.store.EnterConfigure(); err != nil {
		t.Fatal(err)
	}
	if err := d.store.DeleteFromInput("system services dhcp-local-server group g1 pool p2"); err != nil {
		t.Fatalf("DeleteFromInput: %v", err)
	}
	moveSet := "" +
		"set system services dhcp-local-server group g2 interface reth2.0\n" +
		"set system services dhcp-local-server group g2 pool p2 subnet 10.0.2.0/24\n"
	if _, err := d.store.LoadSet(moveSet); err != nil {
		t.Fatalf("LoadSet move: %v", err)
	}
	if _, err := d.store.Commit(); err != nil {
		t.Fatalf("Commit move: %v", err)
	}

	// Complete a newer apply (gen 2) for the moved config.
	cfgAfter := d.store.ActiveConfig()
	masters := d.snapshotRethMasterState()
	gen, _ := d.enqueueDHCPApplyWithAuthorityState(
		d.desiredClusterDHCPConfigWithMasters(cfgAfter, masters),
		"commit move p2 to unowned rg2", cfgAfter, masters)
	if gen < 2 {
		t.Fatalf("expected apply gen >= 2, got %d", gen)
	}

	select {
	case <-seedDone:
	case <-time.After(3 * time.Second):
		t.Fatal("seed did not complete after newer apply")
	}

	adds := kea4.adds()
	if len(adds) != 1 {
		t.Fatalf("#19891: expected exactly 1 lease4-add (only locally owned 10.0.1.50), got %d: %+v", len(adds), adds)
	}
	if got := adds[0]["ip-address"]; got != "10.0.1.50" {
		t.Fatalf("#19891: seeded ip-address = %v, want 10.0.1.50 (obsolete unowned 10.0.2.50 must not be seeded)", got)
	}
}

func TestRepeatedTakeoversCoalesceSeedWaitersPerFamily19892(t *testing.T) {
	sock4 := shortTmpSocket(t, "k4.sock")
	sock6 := shortTmpSocket(t, "k6.sock")
	kea4 := &stubKeaServer{}
	kea6 := &stubKeaServer{}
	defer kea4.start(t, sock4)()
	defer kea6.start(t, sock6)()

	d := leaseSyncTestDaemon(t, sock4, sock6, true)
	confDir := t.TempDir()
	var failV4 atomic.Bool
	failV4.Store(true)

	mgr := dhcpserver.NewManagerForTesting(
		filepath.Join(confDir, "kea-dhcp4.conf"),
		filepath.Join(confDir, "kea-dhcp6.conf"),
		func(args ...string) error {
			if len(args) >= 2 && args[0] == "restart" && args[1] == "kea-dhcp4-server" && failV4.Load() {
				return errors.New("persistent v4 restart failure")
			}
			return nil
		},
		func(string) bool { return true },
	)
	mgr.SetLeaseSyncSeamsForTesting(unixDialer(), sock4, sock6, "", "")
	d.dhcpServer = mgr

	d.sessionSync.SetPeerDHCPLeasesForTesting(4, []dhcpserver.SyncLease{
		{Family: 4, Address: "10.0.62.151", HWAddress: "aa:bb:cc:dd:ee:97",
			SubnetID: 1, Remaining: 3600, PreferredRemaining: 3600, State: 0},
	})
	d.sessionSync.SetPeerDHCPLeasesForTesting(6, []dhcpserver.SyncLease{
		{Family: 6, Address: "2001:db8:62::151", DUID: "00:01:00:01:aa:bb:cc:dd:ee:97",
			IAID: 97, LeaseType: "IA_NA", SubnetID: 1, Remaining: 3600, PreferredRemaining: 3600, State: 0},
	})

	// Trigger 12 superseding takeover edges while v4 persistently fails and v6 succeeds.
	var lastGen uint64
	for i := 0; i < 12; i++ {
		gen, _ := d.enqueueDHCPApplyWithAuthorityState(
			d.desiredClusterDHCPConfigWithMasters(d.store.ActiveConfig(), map[int]bool{1: true}),
			"vrrp MASTER edge", d.store.ActiveConfig(), nil)
		if gen == 0 {
			t.Fatal("enqueue returned generation 0")
		}
		lastGen = gen
		d.spawnDHCPLeaseSeed(d.applyCancelCtx(), gen, 50*time.Millisecond)
	}

	// Healthy v6 must still make progress independently of broken v4.
	waitFor(t, 3*time.Second, "v6 seed progress", func() bool {
		return len(kea6.adds()) >= 1
	})
	waitForDHCPApplyWaitStack17884(t, 1)
	time.Sleep(120 * time.Millisecond)

	// Exactly ONE waiter stack must exist for the broken v4 family, not 12.
	stack := make([]byte, 4<<20)
	n := runtime.Stack(stack, true)
	waitStacks := strings.Count(string(stack[:n]), "waitForDHCPApplyGen(")
	if waitStacks != 1 {
		t.Fatalf("#19892: waitForDHCPApplyGen stacks = %d after 12 takeovers, want 1 (coalesced per family)", waitStacks)
	}
	if len(kea4.adds()) != 0 {
		t.Fatalf("broken v4 received premature lease4-add commands: %+v", kea4.adds())
	}

	// Recover v4 by allowing restart and applying a new generation >= lastGen.
	failV4.Store(false)
	recGen, _ := d.enqueueDHCPApplyWithAuthorityState(
		d.desiredClusterDHCPConfigWithMasters(d.store.ActiveConfig(), map[int]bool{1: true}),
		"v4 recovery apply", d.store.ActiveConfig(), nil)
	if recGen <= lastGen {
		t.Fatalf("recovery gen %d <= lastGen %d", recGen, lastGen)
	}

	waitFor(t, 3*time.Second, "v4 recovered seed", func() bool {
		return len(kea4.adds()) >= 1
	})
	// Wait for seed worker to finish cleanly (no stuck waiter after recovery).
	done := make(chan struct{})
	go func() {
		d.dhcpLeaseSync.seedWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("#19892: coalesced seed worker did not exit after recovery")
	}

	// Recovery must produce ONE seed pass (1 add), not 12 duplicate passes.
	if got := len(kea4.adds()); got != 1 {
		t.Fatalf("#19892: v4 recovered lease4-add count = %d, want 1 (single coalesced recovery pass)", got)
	}
}

func TestPushDHCPLeasesMultiPoolSameSubnetStableNoSpinLoop19890(t *testing.T) {
	// Leniently-loaded / pre-#9785 multi-pool same-subnet configuration: two
	// pools under one group sharing 10.0.2.0/24 on reth1.0 (RG 1).
	baseSet := "" +
		"set chassis cluster cluster-id 1\n" +
		"set chassis cluster node 0\n" +
		"set chassis cluster authentication-key test-cluster-psk-6611\n" +
		"set chassis cluster no-private-rg-election\n" +
		"set chassis cluster dhcp-lease-synchronization\n" +
		"set chassis cluster redundancy-group 1 node 0 priority 200\n" +
		"set interfaces reth1 redundant-ether-options redundancy-group 1\n" +
		"set interfaces reth1 unit 0 family inet address 10.0.2.1/24\n" +
		"set system services dhcp-local-server group g1 interface reth1.0\n" +
		"set system services dhcp-local-server group g1 pool p1 subnet 10.0.2.0/24\n" +
		"set system services dhcp-local-server group g1 pool p1 address-range low 10.0.2.10 high 10.0.2.50\n"

	applier := &gatedLeaseReadApplier19890{recordingDHCPApplier9349: &recordingDHCPApplier9349{}}
	d := buildRethDHCPClusterDaemon(t, baseSet, applier)
	d.getOrCreateRGState(1).SetCluster(true)
	// Model a leniently-loaded multi-pool same-subnet active config (#9785).
	g1 := d.store.ActiveConfig().System.DHCPServer.DHCPLocalServer.Groups["g1"]
	g1.Pools = append(g1.Pools, &config.DHCPPool{
		Name:      "p2",
		Subnet:    "10.0.2.0/24",
		RangeLow:  "10.0.2.100",
		RangeHigh: "10.0.2.150",
	})

	rows := []dhcpserver.SyncLease{
		{Family: 4, Address: "10.0.2.20", HWAddress: "aa:bb:cc:dd:ee:11", ValidLife: 600},
		{Family: 4, Address: "10.0.2.120", HWAddress: "aa:bb:cc:dd:ee:22", ValidLife: 600},
	}
	applier.read4Fn = func(context.Context, time.Time) ([]dhcpserver.SyncLease, bool, error) {
		return rows, true, nil
	}
	applier.setResult(1, []dhcpserver.LeaseScopeAuthority{
		{Family: 4, CIDR: "10.0.2.0/24", RGID: 1, Generation: 1, Served: true, Applied: true},
		{Family: 4, CIDR: "10.0.2.0/24", RGID: 1, Generation: 1, Served: true, Applied: true},
	}, true)

	d.pushDHCPLeasesOnce(context.Background(), true)

	d.dhcpLeaseSync.lastSentMu.Lock()
	gotSent := d.dhcpLeaseSync.lastSent4
	d.dhcpLeaseSync.lastSentMu.Unlock()
	if want := dhcpLeaseSetFingerprint(rows); gotSent != want {
		t.Fatalf("#19890: multi-pool same-subnet stable read was dropped: got %q want %q", gotSent, want)
	}
	select {
	case <-d.dhcpLeaseSync.nowCh:
		t.Fatal("#19890: stable multi-pool same-subnet read must not self-nudge into a spin loop")
	default:
	}
}

func TestFilterPostStartSeedLeasesMultiPoolSameSubnet19891(t *testing.T) {
	t.Run("MultiPoolServedAttributionCompleteRetainsLeases", func(t *testing.T) {
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
				"reth1": {Name: "reth1", RedundancyGroup: 1},
			}},
			System: config.SystemConfig{DHCPServer: config.DHCPServerConfig{DHCPLocalServer: &config.DHCPLocalServerConfig{
				Groups: map[string]*config.DHCPServerGroup{
					"g1": {
						Interfaces: []string{"reth1.0"},
						Pools: []*config.DHCPPool{
							{Name: "p1", Subnet: "10.0.2.0/24"},
							{Name: "p2", Subnet: "10.0.2.0/24"},
						},
					},
				},
			}}},
		}
		scopes := dhcpLeaseScopeAuthorities(cfg, 4, 1, true, map[int]bool{1: true})
		if len(scopes) != 2 {
			t.Fatalf("expected 2 duplicate CIDR scopes for multi-pool config, got %+v", scopes)
		}
		leases := []dhcpserver.SyncLease{
			{Family: 4, Address: "10.0.2.25", HWAddress: "aa:bb:cc:dd:ee:01"},
			{Family: 4, Address: "10.0.9.25", HWAddress: "aa:bb:cc:dd:ee:02"},
		}
		got := filterPostStartSeedLeasesForLocalEligibility(leases, cfg, 4, scopes)
		if len(got) != 1 || got[0].Address != "10.0.2.25" {
			t.Fatalf("#19891: multi-pool served filter = %+v, want only 10.0.2.25", got)
		}
	})

	t.Run("MultiPoolUnownedAttributionIncompleteExcludesUnownedAndKeepsLocal", func(t *testing.T) {
		cfg := &config.Config{
			Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
				"reth2":    {Name: "reth2", RedundancyGroup: 2},
				"ge-0-0-1": {Name: "ge-0-0-1"},
			}},
			System: config.SystemConfig{DHCPServer: config.DHCPServerConfig{DHCPLocalServer: &config.DHCPLocalServerConfig{
				Groups: map[string]*config.DHCPServerGroup{
					"g-unowned": {
						Interfaces: []string{"reth2.0"},
						Pools: []*config.DHCPPool{
							{Name: "p1", Subnet: "10.0.2.0/24"},
							{Name: "p2", Subnet: "10.0.2.0/24"},
						},
					},
					"g-local": {
						Interfaces: []string{"ge-0-0-1.0"},
						Pools:      []*config.DHCPPool{{Name: "plocal", Subnet: "10.0.99.0/24"}},
					},
				},
			}}},
		}
		if dhcpScopeAttributionComplete(cfg, 4) {
			t.Fatal("expected attributionComplete=false with non-RETH group g-local")
		}
		scopes := dhcpLeaseScopeAuthorities(cfg, 4, 1, true, map[int]bool{2: false})
		leases := []dhcpserver.SyncLease{
			{Family: 4, Address: "10.0.2.25", HWAddress: "aa:bb:cc:dd:ee:01"},
			{Family: 4, Address: "10.0.99.25", HWAddress: "aa:bb:cc:dd:ee:02"},
		}
		got := filterPostStartSeedLeasesForLocalEligibility(leases, cfg, 4, scopes)
		if len(got) != 1 || got[0].Address != "10.0.99.25" {
			t.Fatalf("#19891: multi-pool unowned filter = %+v, want only 10.0.99.25 (unowned 10.0.2.25 must be dropped)", got)
		}
	})
}

type socketWaitTrackingApplier19892 struct {
	*recordingDHCPApplier9349

	wait4Fn func(ctx context.Context, timeout time.Duration) bool
	seed4Fn func(ctx context.Context, leases []dhcpserver.SyncLease, now time.Time) (int, error)
}

func (a *socketWaitTrackingApplier19892) WaitControlSocket4(ctx context.Context, timeout time.Duration) bool {
	if a.wait4Fn != nil {
		return a.wait4Fn(ctx, timeout)
	}
	return true
}

func (a *socketWaitTrackingApplier19892) SeedSyncLeases4(ctx context.Context, leases []dhcpserver.SyncLease, now time.Time) (int, error) {
	if a.seed4Fn != nil {
		return a.seed4Fn(ctx, leases, now)
	}
	return len(leases), nil
}

func TestCoalescedSeedReRunsWaitControlSocketOnSupersedingTakeover19892(t *testing.T) {
	baseSet := "" +
		"set chassis cluster cluster-id 1\n" +
		"set chassis cluster node 0\n" +
		"set chassis cluster authentication-key test-cluster-psk-6611\n" +
		"set chassis cluster no-private-rg-election\n" +
		"set chassis cluster dhcp-lease-synchronization\n" +
		"set chassis cluster redundancy-group 1 node 0 priority 200\n" +
		"set interfaces reth1 redundant-ether-options redundancy-group 1\n" +
		"set interfaces reth1 unit 0 family inet address 10.0.2.1/24\n" +
		"set system services dhcp-local-server group g1 interface reth1.0\n" +
		"set system services dhcp-local-server group g1 pool p1 subnet 10.0.2.0/24\n"

	rec := &recordingDHCPApplier9349{}
	rec.markAppliedGenerationForTest(1)

	var (
		waitCalls        atomic.Int32
		seedCalls        atomic.Int32
		waitCountAtSeed  atomic.Int32
		firstWaitEntered = make(chan struct{})
		releaseFirstWait = make(chan struct{})
	)
	applier := &socketWaitTrackingApplier19892{
		recordingDHCPApplier9349: rec,
		wait4Fn: func(_ context.Context, _ time.Duration) bool {
			n := waitCalls.Add(1)
			if n == 1 {
				close(firstWaitEntered)
				<-releaseFirstWait
			}
			return true
		},
		seed4Fn: func(_ context.Context, leases []dhcpserver.SyncLease, _ time.Time) (int, error) {
			waitCountAtSeed.Store(waitCalls.Load())
			seedCalls.Add(1)
			return len(leases), nil
		},
	}

	d := buildRethDHCPClusterDaemon(t, baseSet, applier)
	d.getOrCreateRGState(1).SetCluster(true)
	d.sessionSync.SetPeerDHCPLeasesForTesting(4, []dhcpserver.SyncLease{
		{Family: 4, Address: "10.0.2.50", HWAddress: "aa:bb:cc:dd:ee:50", SubnetID: 1, Remaining: 3600, PreferredRemaining: 3600, State: 0},
	})

	// Takeover 1 (gen=1 already applied) enters WaitControlSocket4.
	d.spawnDHCPLeaseSeed(d.applyCancelCtx(), 1, 50*time.Millisecond)
	<-firstWaitEntered

	// Takeover 2 (gen=2) arrives while takeover 1 is inside WaitControlSocket4.
	d.spawnDHCPLeaseSeed(d.applyCancelCtx(), 2, 50*time.Millisecond)
	rec.markAppliedGenerationForTest(2)
	close(releaseFirstWait)

	done := make(chan struct{})
	go func() {
		d.dhcpLeaseSync.seedWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("coalesced seed worker did not complete")
	}

	if got := seedCalls.Load(); got != 1 {
		t.Fatalf("#19892: seedCalls = %d, want 1", got)
	}
	if got := waitCountAtSeed.Load(); got < 2 {
		t.Fatalf("#19892: WaitControlSocket4 called %d time(s) before SeedSyncLeases4, want >= 2 (must re-wait for restarted Kea on superseding gen 2)", got)
	}
}
