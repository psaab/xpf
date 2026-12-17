package daemon

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/pcp"
)

func waitCond20010(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func makePrimaryStandbySyncPair20010(t *testing.T, primary, standby *Daemon) (*cluster.SessionSync, *cluster.SessionSync) {
	t.Helper()
	addr0 := freeTCPAddr18648(t)
	addr1 := freeTCPAddr18648(t)
	if netip.MustParseAddrPort(addr1).Port() > netip.MustParseAddrPort(addr0).Port() {
		addr0, addr1 = addr1, addr0
	}
	ssPrimary := cluster.NewSessionSync(addr0, addr1, nil)
	ssStandby := cluster.NewSessionSync(addr1, addr0, nil)
	ssPrimary.SetLocalSnapshotProtocolVersion(1)
	ssStandby.SetLocalSnapshotProtocolVersion(1)

	primary.wirePCPLeaseSyncCallbacks(ssPrimary)
	standby.wirePCPLeaseSyncCallbacks(ssStandby)
	primary.sessionSync = ssPrimary
	standby.sessionSync = ssStandby

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		ssStandby.Stop()
		ssPrimary.Stop()
	})
	if err := ssPrimary.Start(ctx); err != nil {
		t.Fatalf("start primary SessionSync: %v", err)
	}
	if err := ssStandby.Start(ctx); err != nil {
		t.Fatalf("start standby SessionSync: %v", err)
	}
	waitCond20010(t, 5*time.Second, "SessionSync TCP connection", func() bool {
		return ssPrimary.IsConnected() && ssStandby.IsConnected() &&
			ssPrimary.PCPLeaseSyncCapable() && ssStandby.PCPLeaseSyncCapable()
	})
	return ssPrimary, ssStandby
}

func TestDaemonPCPHASyncLiveReplicationAndFailoverContinuity20010(t *testing.T) {
	primaryDP := newDrainingTestPCPClient19869()
	standbyDP := newDrainingTestPCPClient19869()
	primary, cfg := testPCPDaemonFor19869(t, primaryDP)
	standby, _ := testPCPDaemonFor19869(t, standbyDP)
	defer primary.stopPCP()
	defer standby.stopPCP()

	// Configure realistic HA primary vs pure standby RG ownership so standby
	// cannot echo local expiries back and prunes stale disconnect-window leases.
	primary.cluster = cluster.NewManager(0, 1)
	standby.cluster = cluster.NewManager(1, 1)
	primary.rgStates = map[int]*rgStateMachine{1: {active: true}}
	standby.rgStates = map[int]*rgStateMachine{1: {active: false}}

	makePrimaryStandbySyncPair20010(t, primary, standby)

	primary.reconcilePCP(cfg)
	standby.reconcilePCP(cfg)
	primary.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})
	standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

	// Elevate primary epoch before creating a mapping so epoch continuity is unambiguous.
	primary.pcpMu.Lock()
	primarySrv := primary.pcpSrv
	primary.pcpMu.Unlock()
	primarySrv.SyncEpoch(3600, time.Now())

	// 1. Live MAP creation on primary must replicate to standby server AND helper pins.
	sendMapCreate19869(t, primarySrv, "10.0.1.10", 5060, 0x42)

	waitCond20010(t, 3*time.Second, "standby PCP lease + helper pin replication", func() bool {
		standby.pcpMu.Lock()
		srv := standby.pcpSrv
		standby.pcpMu.Unlock()
		return srv != nil && len(srv.Leases()) == 1 && standbyDP.livePinCount() == 1
	})

	standby.pcpMu.Lock()
	standbySrv := standby.pcpSrv
	standby.pcpMu.Unlock()
	if ep := standbySrv.Epoch(time.Now()); ep < 3600 {
		t.Fatalf("standby epoch = %d, want >= 3600 for RFC 6887 failover continuity", ep)
	}
	standbyLeases := standbySrv.Leases()
	if len(standbyLeases) != 1 || standbyLeases[0].External != netip.MustParseAddrPort("198.51.100.10:41000") {
		t.Fatalf("standby replicated leases = %+v, want pinned 198.51.100.10:41000", standbyLeases)
	}

	// 2. Simulate failover before client renewal: standby answers ANNOUNCE with monotonic epoch >= 3600.
	annReq := pcp.EncodeRequest(&pcp.Request{
		Version:  pcp.Version,
		Opcode:   pcp.OpAnnounce,
		ClientIP: netip.MustParseAddr("10.0.1.10"),
	})
	annRespBytes := standbySrv.Handle(time.Now(), annReq, netip.MustParseAddrPort("10.0.1.10:55000"), 1)
	annResp, _, err := pcp.DecodeResponse(annRespBytes)
	if err != nil || annResp.Result != pcp.ResultSuccess || annResp.Epoch < 3600 {
		t.Fatalf("standby ANNOUNCE after replication: resp=%+v err=%v, want ResultSuccess & Epoch>=3600", annResp, err)
	}

	// 3. Live deletion (MAP lifetime=0) on primary must delete + unpin on standby with no echo loop.
	delPkt := pcp.EncodeRequest(&pcp.Request{
		Version:      pcp.Version,
		Opcode:       pcp.OpMap,
		Lifetime:     0,
		ClientIP:     netip.MustParseAddr("10.0.1.10"),
		Nonce:        pcp.Nonce{0x42},
		Protocol:     17,
		InternalPort: 5060,
	})
	primarySrv.Handle(time.Now(), delPkt, netip.MustParseAddrPort("10.0.1.10:55000"), 1)

	waitCond20010(t, 3*time.Second, "standby PCP lease delete + unpin replication", func() bool {
		return len(standbySrv.Leases()) == 0 && standbyDP.livePinCount() == 0
	})
}

func TestDaemonPCPHASyncBootOrderPendingAndSnapshotPrune20010(t *testing.T) {
	primaryDP := newDrainingTestPCPClient19869()
	standbyDP := newDrainingTestPCPClient19869()
	primary, cfg := testPCPDaemonFor19869(t, primaryDP)
	standby, _ := testPCPDaemonFor19869(t, standbyDP)
	defer primary.stopPCP()
	defer standby.stopPCP()

	primary.cluster = cluster.NewManager(0, 1)
	standby.cluster = cluster.NewManager(1, 1)
	primary.rgStates = map[int]*rgStateMachine{1: {active: true}}
	standby.rgStates = map[int]*rgStateMachine{1: {active: false}}

	makePrimaryStandbySyncPair20010(t, primary, standby)

	// Primary enables PCP and creates a lease BEFORE standby has reconciled PCP.
	primary.reconcilePCP(cfg)
	primary.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})
	primary.pcpMu.Lock()
	primarySrv := primary.pcpSrv
	primary.pcpMu.Unlock()
	primarySrv.SyncEpoch(5000, time.Now())
	sendMapCreate19869(t, primarySrv, "10.0.1.10", 5060, 0x55)

	// Explicit snapshot nudge while standby.pcpSrv is still nil must buffer in pending.
	primary.nudgePCPLeaseSync()
	waitCond20010(t, 3*time.Second, "standby pending buffer to capture early snapshot", func() bool {
		standby.pcpHASync.mu.Lock()
		n := len(standby.pcpHASync.pending)
		standby.pcpHASync.mu.Unlock()
		return n > 0
	})

	// Once standby reconciles PCP, buffered snapshot replays immediately into standby.pcpSrv.
	standby.reconcilePCP(cfg)
	standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})
	waitCond20010(t, 3*time.Second, "standby pending snapshot replay", func() bool {
		standby.pcpMu.Lock()
		srv := standby.pcpSrv
		standby.pcpMu.Unlock()
		return srv != nil && len(srv.Leases()) == 1 && srv.Epoch(time.Now()) >= 5000 && standbyDP.livePinCount() == 1
	})

	// Inject a stale extra lease directly on pure standby (simulating a missed delete during disconnect),
	// then nudge a fresh primary snapshot: pure standby must prune the stale lease.
	standby.pcpMu.Lock()
	standbySrv := standby.pcpSrv
	standby.pcpMu.Unlock()
	stale := pcp.SyncLease{
		Opcode:       pcp.OpMap,
		Proto:        17,
		Rule:         "rs1/r1",
		Pool:         "cgnat",
		Nonce:        pcp.Nonce{0x99},
		Internal:     netip.MustParseAddrPort("10.0.1.99:9999"),
		External:     netip.MustParseAddrPort("198.51.100.10:41099"),
		Client:       netip.MustParseAddr("10.0.1.99"),
		RemainingSec: 300,
		Epoch:        5000,
	}
	if !standbySrv.ImportSyncLease(time.Now(), stale) {
		t.Fatal("failed to seed stale lease on standby")
	}
	if len(standbySrv.Leases()) != 2 {
		t.Fatalf("expected 2 leases on standby before prune snapshot, got %d", len(standbySrv.Leases()))
	}

	primary.nudgePCPLeaseSync()
	waitCond20010(t, 3*time.Second, "pure standby stale lease pruning on complete snapshot", func() bool {
		return len(standbySrv.Leases()) == 1
	})
}

func TestDaemonPCPHASyncStandbyAnnounceGateStaleInstanceAndOverflow20010(t *testing.T) {
	dp := newDrainingTestPCPClient19869()
	standby, _ := testPCPDaemonFor19869(t, dp)
	defer standby.stopPCP()

	var announceCalls atomic.Int32
	standby.pcpBackend.listener = &pcpListenerState{
		retryInterval: 15 * time.Millisecond,
		listenFn: func(pcp.ListenBinding) (*net.UDPConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		},
		announceSendFn: func(pcp.ListenBinding, *net.UDPConn, *net.UDPAddr, []byte) error {
			announceCalls.Add(1)
			return nil
		},
	}
	standby.pcpIfIndexFn = func(dev string) (uint16, bool) {
		if dev == "dev-a" {
			return 10, true
		}
		return 0, false
	}

	standby.cluster = cluster.NewManager(1, 1)
	standby.rgStates = map[int]*rgStateMachine{1: {active: false}}

	cfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				PCP: &config.PCPConfig{
					Enabled:          true,
					ListenInterfaces: []string{"dev-a"},
				},
			},
		},
	}

	// Pure HA standby must NOT emit cold-startup or helper-reset Epoch=0 unsolicited ANNOUNCE.
	standby.reconcilePCP(cfg)
	if got := announceCalls.Load(); got != 0 {
		t.Fatalf("pure standby emitted %d cold-startup ANNOUNCE datagrams, want 0", got)
	}
	if standby.pcpStartupAnnounced {
		t.Fatal("pure standby latched pcpStartupAnnounced=true while passive")
	}
	dp.gen.Store(2)
	standby.reconcilePCPHelperGenerationNow()
	if got := announceCalls.Load(); got != 0 {
		t.Fatalf("pure standby emitted %d helper-reset ANNOUNCE datagrams, want 0", got)
	}

	// Stale SessionSync instance callback must be ignored after replacement.
	ssOld := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	ssNew := cluster.NewSessionSync("127.0.0.1:0", "127.0.0.1:0", nil)
	standby.wirePCPLeaseSyncCallbacks(ssOld)
	standby.clusterCommsMu.Lock()
	standby.setSessionSyncLocked(ssNew)
	standby.clusterCommsMu.Unlock()
	ssOld.OnPCPLeaseSync(cluster.PCPLeaseSyncMsg{
		Op:    cluster.PCPLeaseSyncSnapshot,
		Epoch: 9999,
	})
	time.Sleep(30 * time.Millisecond)
	standby.pcpMu.Lock()
	srv := standby.pcpSrv
	standby.pcpMu.Unlock()
	if ep := srv.Epoch(time.Now()); ep >= 9999 {
		t.Fatalf("stale SessionSync callback mutated epoch to %d", ep)
	}

	// Saturated inCh must still admit a complete PCPLeaseSyncSnapshot by evicting stale pre-snapshot deltas.
	standby.stopPCPHASyncWorkers()
	standby.pcpHASync.mu.Lock()
	inCh := make(chan queuedPCPLeaseSyncMsg, 2)
	standby.pcpHASync.running = true
	standby.pcpHASync.inCh = inCh
	standby.pcpHASync.mu.Unlock()
	defer func() {
		standby.pcpHASync.mu.Lock()
		standby.pcpHASync.running = false
		standby.pcpHASync.inCh = nil
		standby.pcpHASync.mu.Unlock()
	}()

	standby.enqueuePeerPCPLeaseSync(cluster.PCPLeaseSyncMsg{Op: cluster.PCPLeaseSyncUpsert, Epoch: 10})
	standby.enqueuePeerPCPLeaseSync(cluster.PCPLeaseSyncMsg{Op: cluster.PCPLeaseSyncUpsert, Epoch: 11})
	standby.enqueuePeerPCPLeaseSync(cluster.PCPLeaseSyncMsg{Op: cluster.PCPLeaseSyncSnapshot, Epoch: 2222})
	if got := len(inCh); got != 1 {
		t.Fatalf("inCh len after snapshot overflow recovery = %d, want 1", got)
	}
	recovered := <-inCh
	if recovered.msg.Op != cluster.PCPLeaseSyncSnapshot || recovered.msg.Epoch != 2222 {
		t.Fatalf("recovered queued message = %+v, want Snapshot epoch=2222", recovered.msg)
	}
}
