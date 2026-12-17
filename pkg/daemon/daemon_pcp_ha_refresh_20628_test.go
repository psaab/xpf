package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
)

type refreshTestPCPClient20628 struct {
	mu       sync.Mutex
	gen      atomic.Uint64
	failPin  atomic.Bool
	onChange func(uint64)
	nextInc  uint64
	nextPort uint16
	pins     map[string]netip.AddrPort // internalIP:port -> externalIP:port
}

func newRefreshTestPCPClient20628() *refreshTestPCPClient20628 {
	c := &refreshTestPCPClient20628{
		nextPort: 41000,
		pins:     make(map[string]netip.AddrPort),
	}
	c.gen.Store(1)
	return c
}

func (c *refreshTestPCPClient20628) HelperGeneration() uint64 { return c.gen.Load() }

func (c *refreshTestPCPClient20628) SetOnHelperGenerationChanged(fn func(uint64)) {
	c.mu.Lock()
	c.onChange = fn
	c.mu.Unlock()
}

func (c *refreshTestPCPClient20628) simulateHelperRestart(newGen uint64) {
	c.mu.Lock()
	clear(c.pins)
	c.gen.Store(newGen)
	fn := c.onChange
	c.mu.Unlock()
	if fn != nil {
		fn(newGen)
	}
}

func (c *refreshTestPCPClient20628) PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error) {
	if c.gen.Load() == 0 || c.failPin.Load() {
		return nil, errors.New("userspace dataplane helper unavailable")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextInc++
	extIP := "198.51.100.10"
	if req.SuggestedIP != "" {
		extIP = req.SuggestedIP
	}
	extPort := req.SuggestedPort
	if extPort == 0 {
		extPort = c.nextPort
		c.nextPort++
	}
	key := fmt.Sprintf("%s:%d", req.InternalIP, req.InternalPort)
	c.pins[key] = netip.AddrPortFrom(netip.MustParseAddr(extIP), extPort)
	return &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     req.PoolName,
		ExternalIP:   extIP,
		ExternalPort: extPort,
		Created:      true,
		Incarnation:  c.nextInc,
	}, nil
}

func (c *refreshTestPCPClient20628) PCPUnpin(req dpuserspace.PCPUnpinControlRequest) (bool, error) {
	if c.gen.Load() == 0 {
		return false, errors.New("userspace dataplane helper not running")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := fmt.Sprintf("%s:%d", req.InternalIP, req.InternalPort)
	if _, ok := c.pins[key]; !ok {
		return false, nil
	}
	delete(c.pins, key)
	return true, nil
}

func (c *refreshTestPCPClient20628) livePinCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pins)
}

func (c *refreshTestPCPClient20628) pinFor(internal string) (netip.AddrPort, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ap, ok := c.pins[internal]
	return ap, ok
}

func newRefreshTestDaemon20628(t *testing.T, dp *refreshTestPCPClient20628) (*Daemon, *config.Config) {
	t.Helper()
	d := &Daemon{}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	d.pcpBackend.retryInterval = 15 * time.Millisecond
	d.pcpIfIndexFn = func(dev string) (uint16, bool) { return 0, false }
	d.pcpHASync.refresh.minInterval = 25 * time.Millisecond
	d.pcpHASync.refresh.retryBase = 20 * time.Millisecond
	d.pcpHASync.refresh.retryMax = 120 * time.Millisecond
	d.pcpHASync.refresh.peerReqMinInterval = 25 * time.Millisecond
	cfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				PCP: &config.PCPConfig{Enabled: true},
				SourcePools: map[string]*config.NATPool{
					"cgnat": {Name: "cgnat", Addresses: []string{"198.51.100.10/32"}},
				},
				Source: []*config.NATRuleSet{
					{
						Name:     "rs1",
						FromZone: "trust",
						Rules: []*config.NATRule{
							{Name: "r1", Then: config.NATThen{PoolName: "cgnat"}},
						},
					},
				},
			},
		},
	}
	return d, cfg
}

func makePrimaryStandbySyncPairWithHooks20628(
	t *testing.T,
	primary, standby *Daemon,
	observePrimary func(cluster.PCPLeaseSyncMsg),
	observeStandby func(cluster.PCPLeaseSyncMsg),
) (*cluster.SessionSync, *cluster.SessionSync) {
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
	if observePrimary != nil {
		orig := ssPrimary.OnPCPLeaseSync
		ssPrimary.OnPCPLeaseSync = func(msg cluster.PCPLeaseSyncMsg) {
			observePrimary(msg)
			orig(msg)
		}
	}
	if observeStandby != nil {
		orig := ssStandby.OnPCPLeaseSync
		ssStandby.OnPCPLeaseSync = func(msg cluster.PCPLeaseSyncMsg) {
			observeStandby(msg)
			orig(msg)
		}
	}
	primary.clusterCommsMu.Lock()
	primary.setSessionSyncLocked(ssPrimary)
	primary.clusterCommsMu.Unlock()
	standby.clusterCommsMu.Lock()
	standby.setSessionSyncLocked(ssStandby)
	standby.clusterCommsMu.Unlock()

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
	waitCond20010(t, 5*time.Second, "SessionSync TCP connection + PCP snapshot request cap", func() bool {
		return ssPrimary.IsConnected() && ssStandby.IsConnected() &&
			ssPrimary.PCPLeaseSyncCapable() && ssStandby.PCPLeaseSyncCapable() &&
			ssPrimary.PCPLeaseSnapshotRequestCapable() && ssStandby.PCPLeaseSnapshotRequestCapable()
	})
	return ssPrimary, ssStandby
}

func TestDaemonPCPStandbyHelperRestartRefreshesLeasesAndEpoch20628(t *testing.T) {
	primaryDP := newRefreshTestPCPClient20628()
	standbyDP := newRefreshTestPCPClient20628()
	primary, cfg := newRefreshTestDaemon20628(t, primaryDP)
	standby, _ := newRefreshTestDaemon20628(t, standbyDP)
	defer primary.stopPCP()
	defer standby.stopPCP()

	// Wire a standby listener announce counter to prove zero unsolicited
	// ANNOUNCE datagrams are emitted during standby helper reset/recovery.
	var standbyAnnounceCalls atomic.Int32
	standby.pcpBackend.listener = &pcpListenerState{
		retryInterval: 15 * time.Millisecond,
		listenFn: func(pcp.ListenBinding) (*net.UDPConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		},
		announceSendFn: func(pcp.ListenBinding, *net.UDPConn, *net.UDPAddr, []byte) error {
			standbyAnnounceCalls.Add(1)
			return nil
		},
	}
	standby.pcpIfIndexFn = func(dev string) (uint16, bool) {
		if dev == "dev-a" {
			return 1, true
		}
		return 0, false
	}
	standbyCfg := *cfg
	standbyPCPCfg := *cfg.Security.NAT.PCP
	standbyPCPCfg.ListenInterfaces = []string{"dev-a"}
	standbyCfg.Security.NAT.PCP = &standbyPCPCfg

	primary.cluster = cluster.NewManager(0, 1)
	standby.cluster = cluster.NewManager(1, 1)
	primary.rgStates = map[int]*rgStateMachine{1: {active: true}}
	standby.rgStates = map[int]*rgStateMachine{1: {active: false}}

	// Observe every PCP sync frame reaching the primary: standby may send only
	// PCPLeaseSyncSnapshotRequest and MUST NEVER push empty snapshots/upserts/deletes.
	var primaryReqCount atomic.Int32
	var primaryUnexpectedOp atomic.Int32
	ssPrimary, ssStandby := makePrimaryStandbySyncPairWithHooks20628(t, primary, standby,
		func(msg cluster.PCPLeaseSyncMsg) {
			if msg.Op == cluster.PCPLeaseSyncSnapshotRequest {
				primaryReqCount.Add(1)
			} else {
				primaryUnexpectedOp.Add(1)
			}
		}, nil)

	primary.reconcilePCP(cfg)
	standby.reconcilePCP(&standbyCfg)
	primary.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})
	standby.pcpBackend.updateConfig(&standbyCfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

	primary.pcpMu.Lock()
	primarySrv := primary.pcpSrv
	primary.pcpMu.Unlock()
	standby.pcpMu.Lock()
	standbySrv := standby.pcpSrv
	standby.pcpMu.Unlock()

	primarySrv.SyncEpoch(3600, time.Now())
	sendMapCreate19869(t, primarySrv, "10.0.1.10", 5060, 0x11)
	sendMapCreate19869(t, primarySrv, "10.0.1.11", 5061, 0x22)

	waitCond20010(t, 3*time.Second, "initial 2-lease replication to standby", func() bool {
		return len(standbySrv.Leases()) == 2 && standbyDP.livePinCount() == 2 && standbySrv.Epoch(time.Now()) >= 3600
	})

	// Restart ONLY the standby helper over the stable, healthy HA connection
	// (zero disconnects, zero primary activity).
	standbyDP.simulateHelperRestart(2)

	waitCond20010(t, 3*time.Second, "standby refresh request and full 2-lease + epoch recovery", func() bool {
		if primaryReqCount.Load() == 0 {
			return false
		}
		if len(standbySrv.Leases()) != 2 || standbyDP.livePinCount() != 2 {
			return false
		}
		return standbySrv.Epoch(time.Now()) >= 3600
	})

	// Verify exact pin restoration before promotion.
	for _, want := range []struct {
		internal string
		external string
	}{
		{"10.0.1.10:5060", "198.51.100.10:41000"},
		{"10.0.1.11:5061", "198.51.100.10:41001"},
	} {
		got, ok := standbyDP.pinFor(want.internal)
		if !ok || got != netip.MustParseAddrPort(want.external) {
			t.Fatalf("standby pin[%s] = (%v, %v), want %s", want.internal, got, ok, want.external)
		}
	}
	if !ssPrimary.IsConnected() || !ssStandby.IsConnected() {
		t.Fatal("SessionSync connection did not remain healthy during standby helper restart")
	}
	if got := standbyAnnounceCalls.Load(); got != 0 {
		t.Fatalf("standby emitted %d unsolicited ANNOUNCE datagrams, want 0", got)
	}
	if got := primaryUnexpectedOp.Load(); got != 0 {
		t.Fatalf("primary received %d non-request PCP frames from standby (empty-table republish forbidden)", got)
	}
	if got := len(primarySrv.Leases()); got != 2 || primaryDP.livePinCount() != 2 {
		t.Fatalf("primary leases/pins disturbed: leases=%d pins=%d, want 2/2", got, primaryDP.livePinCount())
	}

	// Verify RFC 6887 epoch continuity on standby before/upon failover.
	annReq := pcp.EncodeRequest(&pcp.Request{
		Version:  pcp.Version,
		Opcode:   pcp.OpAnnounce,
		ClientIP: netip.MustParseAddr("10.0.1.10"),
	})
	annRespBytes := standbySrv.Handle(time.Now(), annReq, netip.MustParseAddrPort("10.0.1.10:55000"), 1)
	annResp, _, err := pcp.DecodeResponse(annRespBytes)
	if err != nil || annResp.Result != pcp.ResultSuccess || annResp.Epoch < 3600 {
		t.Fatalf("standby ANNOUNCE after helper-restart recovery: resp=%+v err=%v, want ResultSuccess & Epoch>=3600", annResp, err)
	}
}

func TestDaemonPCPStandbyHelperCrashAndUnavailableImportRetry20628(t *testing.T) {
	primaryDP := newRefreshTestPCPClient20628()
	standbyDP := newRefreshTestPCPClient20628()
	primary, cfg := newRefreshTestDaemon20628(t, primaryDP)
	standby, _ := newRefreshTestDaemon20628(t, standbyDP)
	defer primary.stopPCP()
	defer standby.stopPCP()

	primary.cluster = cluster.NewManager(0, 1)
	standby.cluster = cluster.NewManager(1, 1)
	primary.rgStates = map[int]*rgStateMachine{1: {active: true}}
	standby.rgStates = map[int]*rgStateMachine{1: {active: false}}

	var primaryReqCount atomic.Int32
	var primaryUnexpectedOp atomic.Int32
	makePrimaryStandbySyncPairWithHooks20628(t, primary, standby,
		func(msg cluster.PCPLeaseSyncMsg) {
			if msg.Op == cluster.PCPLeaseSyncSnapshotRequest {
				primaryReqCount.Add(1)
			} else {
				primaryUnexpectedOp.Add(1)
			}
		}, nil)

	primary.reconcilePCP(cfg)
	standby.reconcilePCP(cfg)
	primary.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})
	standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

	primary.pcpMu.Lock()
	primarySrv := primary.pcpSrv
	primary.pcpMu.Unlock()
	standby.pcpMu.Lock()
	standbySrv := standby.pcpSrv
	standby.pcpMu.Unlock()

	primarySrv.SyncEpoch(4200, time.Now())
	sendMapCreate19869(t, primarySrv, "10.0.1.10", 5060, 0x31)
	sendMapCreate19869(t, primarySrv, "10.0.1.11", 5061, 0x32)
	waitCond20010(t, 3*time.Second, "initial 2-lease replication", func() bool {
		return len(standbySrv.Leases()) == 2 && standbyDP.livePinCount() == 2
	})

	// Step 1: Standby helper crashes (gen 1 -> 0). Leases reset locally and NO
	// snapshot request should be sent while helper is departed (gen == 0).
	standbyDP.simulateHelperRestart(0)
	if got := len(standbySrv.Leases()); got != 0 {
		t.Fatalf("standby leases after helper crash = %d, want 0", got)
	}
	time.Sleep(80 * time.Millisecond)
	if got := primaryReqCount.Load(); got != 0 {
		t.Fatalf("standby sent %d snapshot requests while helper was down (gen=0), want 0", got)
	}

	// Step 2: Standby helper respawns (gen 0 -> 2), but PCPPin fails transiently
	// (e.g. helper pool configuration still initializing). Standby must request
	// and keep retrying while ImportSyncLease fails.
	standbyDP.failPin.Store(true)
	standbyDP.simulateHelperRestart(2)
	waitCond20010(t, 3*time.Second, "standby retries snapshot request while PCPPin fails", func() bool {
		return primaryReqCount.Load() >= 2
	})
	if got := standbyDP.livePinCount(); got != 0 {
		t.Fatalf("standby pins while failPin=true = %d, want 0", got)
	}

	// Step 3: Helper becomes ready; retry must converge both pins + epoch >= 4200
	// and clear refreshNeeded cleanly.
	standbyDP.failPin.Store(false)
	waitCond20010(t, 3*time.Second, "standby retry recovery after PCPPin becomes available", func() bool {
		return len(standbySrv.Leases()) == 2 && standbyDP.livePinCount() == 2 && standbySrv.Epoch(time.Now()) >= 4200
	})
	waitCond20010(t, 2*time.Second, "standby clears refreshNeeded after complete import", func() bool {
		standby.pcpHASync.mu.Lock()
		needed := standby.pcpHASync.refresh.needed
		standby.pcpHASync.mu.Unlock()
		return !needed
	})
	if got := primaryUnexpectedOp.Load(); got != 0 {
		t.Fatalf("primary received %d non-request PCP frames from standby, want 0", got)
	}
}

func TestDaemonPCPStandbyRefreshRollingUpgradeLegacyPeer20628(t *testing.T) {
	standbyDP := newRefreshTestPCPClient20628()
	standby, cfg := newRefreshTestDaemon20628(t, standbyDP)
	defer standby.stopPCP()

	standby.cluster = cluster.NewManager(1, 1)
	standby.rgStates = map[int]*rgStateMachine{1: {active: false}}

	// Start a raw TCP peer that speaks the pre-#20628 (#20645) capabilities
	// frame: capFlag2PCPLeaseSync (bit 7) + capFlag3PCPLeaseSnapshotChunkMeta
	// (bit 0), WITHOUT capFlag3PCPLeaseSnapshotRequest (bit 1).
	legacyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen legacy peer: %v", err)
	}
	defer legacyLn.Close()
	standbyAddr := freeTCPAddr18648(t)

	const (
		wireHeaderSize       = 12
		wireMsgPeerCaps      = 29
		wireMsgPCPLeaseSync  = 58
		legacyFlags2PCP      = uint8(1 << 7)
		legacyFlags3Chunk    = uint8(1 << 0)
		upgradedFlags3ReqBit = uint8(1 << 1)
	)
	writeSyncFrame := func(c net.Conn, msgType uint8, payload []byte) error {
		frame := make([]byte, wireHeaderSize+len(payload))
		copy(frame[:4], "BPSY")
		frame[4] = msgType
		binary.LittleEndian.PutUint32(frame[8:12], uint32(len(payload)))
		copy(frame[12:], payload)
		_, werr := c.Write(frame)
		return werr
	}
	makeCapsPayload := func(flags3 uint8) []byte {
		p := make([]byte, 5+16+8+8+2)
		binary.LittleEndian.PutUint16(p[0:2], 1)
		binary.LittleEndian.PutUint16(p[3:5], cluster.SessionSyncWireVersion)
		p[5+16+8+8] = legacyFlags2PCP
		p[5+16+8+8+1] = flags3
		return p
	}

	var legacyPCPFrames atomic.Int32
	upgradeCh := make(chan struct{}, 1)
	peerDone := make(chan struct{})
	go func() {
		defer close(peerDone)
		conn, aerr := legacyLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		if werr := writeSyncFrame(conn, wireMsgPeerCaps, makeCapsPayload(legacyFlags3Chunk)); werr != nil {
			return
		}
		go func() {
			<-upgradeCh
			_ = writeSyncFrame(conn, wireMsgPeerCaps, makeCapsPayload(legacyFlags3Chunk|upgradedFlags3ReqBit))
		}()
		var hdr [wireHeaderSize]byte
		for {
			if _, rerr := io.ReadFull(conn, hdr[:]); rerr != nil {
				return
			}
			plen := binary.LittleEndian.Uint32(hdr[8:12])
			if plen > 0 {
				if _, rerr := io.CopyN(io.Discard, conn, int64(plen)); rerr != nil {
					return
				}
			}
			if hdr[4] == wireMsgPCPLeaseSync {
				legacyPCPFrames.Add(1)
			}
		}
	}()

	ssStandby := cluster.NewSessionSync(standbyAddr, legacyLn.Addr().String(), nil)
	ssStandby.SetLocalSnapshotProtocolVersion(1)
	standby.wirePCPLeaseSyncCallbacks(ssStandby)
	ssStandby.OnPeerCapabilitiesChanged = func() {
		if ssStandby.PCPLeaseSnapshotRequestCapable() {
			standby.nudgeStandbyPCPLeaseRefresh()
		}
	}
	standby.clusterCommsMu.Lock()
	standby.setSessionSyncLocked(ssStandby)
	standby.clusterCommsMu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		ssStandby.Stop()
		_ = legacyLn.Close()
		select {
		case upgradeCh <- struct{}{}:
		default:
		}
		<-peerDone
	})
	if err := ssStandby.Start(ctx); err != nil {
		t.Fatalf("start standby SessionSync: %v", err)
	}
	waitCond20010(t, 5*time.Second, "standby connected to legacy pre-#20628 peer", func() bool {
		return ssStandby.IsConnected() && ssStandby.PCPLeaseSyncCapable() && ssStandby.PCPLeaseSnapshotChunkMetaCapable()
	})
	if ssStandby.PCPLeaseSnapshotRequestCapable() {
		t.Fatal("PCPLeaseSnapshotRequestCapable = true against pre-#20628 legacy peer")
	}

	standby.reconcilePCP(cfg)
	standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

	standby.pcpMu.Lock()
	standbySrv := standby.pcpSrv
	standby.pcpMu.Unlock()

	now := time.Now()
	seed := pcp.SyncLease{
		Opcode:       pcp.OpMap,
		Proto:        17,
		Rule:         "rs1/r1",
		Pool:         "cgnat",
		Nonce:        pcp.Nonce{0xaa},
		Internal:     netip.MustParseAddrPort("10.0.1.10:5060"),
		External:     netip.MustParseAddrPort("198.51.100.10:41000"),
		Client:       netip.MustParseAddr("10.0.1.10"),
		RemainingSec: 300,
		Epoch:        5100,
	}
	if !standbySrv.ImportSyncLease(now, seed) {
		t.Fatal("failed to seed lease on standby")
	}

	// Helper restart against the connected pre-#20628 peer: standby marks
	// refreshNeeded=true and MUST withhold op 6 over the live socket so the
	// legacy peer receives zero syncMsgPCPLeaseSync frames.
	standbyDP.simulateHelperRestart(2)
	if got := len(standbySrv.Leases()); got != 0 {
		t.Fatalf("standby leases after helper restart = %d, want 0", got)
	}
	time.Sleep(80 * time.Millisecond)
	standby.pcpHASync.mu.Lock()
	neededBefore := standby.pcpHASync.refresh.needed
	sentBefore := standby.pcpHASync.refresh.lastSentAt
	standby.pcpHASync.mu.Unlock()
	if !neededBefore {
		t.Fatal("refreshNeeded = false before snapshot recovery against legacy peer")
	}
	if !sentBefore.IsZero() {
		t.Fatalf("standby sent snapshot request to legacy pre-#20628 peer at %v", sentBefore)
	}
	if got := legacyPCPFrames.Load(); got != 0 {
		t.Fatalf("legacy pre-#20628 peer received %d syncMsgPCPLeaseSync frames, want 0", got)
	}
	if drops := ssStandby.Stats().MalformedRecordsDropped; drops != 0 {
		t.Fatalf("MalformedRecordsDropped = %d, want 0", drops)
	}

	// Once peer upgrades capabilities to advertise capFlag3PCPLeaseSnapshotRequest,
	// OnPeerCapabilitiesChanged immediately drives the pending refresh request.
	upgradeCh <- struct{}{}
	waitCond20010(t, 3*time.Second, "upgraded peer receives deferred standby refresh request", func() bool {
		return ssStandby.PCPLeaseSnapshotRequestCapable() && legacyPCPFrames.Load() >= 1
	})

	// Delivering the snapshot converges standby state and clears refreshNeeded.
	standby.enqueuePeerPCPLeaseSync(cluster.PCPLeaseSyncMsg{
		Op:     cluster.PCPLeaseSyncSnapshot,
		Epoch:  5100,
		Leases: []pcp.SyncLease{seed},
	})
	waitCond20010(t, 3*time.Second, "standby convergence from peer snapshot", func() bool {
		standby.pcpHASync.mu.Lock()
		needed := standby.pcpHASync.refresh.needed
		standby.pcpHASync.mu.Unlock()
		return !needed && len(standbySrv.Leases()) == 1 && standbyDP.livePinCount() == 1 && standbySrv.Epoch(time.Now()) >= 5100
	})
}

func TestDaemonPCPStandbyRefreshRateLimitAndCoalescing20628(t *testing.T) {
	primaryDP := newRefreshTestPCPClient20628()
	standbyDP := newRefreshTestPCPClient20628()
	primary, cfg := newRefreshTestDaemon20628(t, primaryDP)
	standby, _ := newRefreshTestDaemon20628(t, standbyDP)
	defer primary.stopPCP()
	defer standby.stopPCP()

	// Use wide enough cooldown windows so bursts deterministically coalesce
	// while keeping the test fast under -race.
	standby.pcpHASync.refresh.minInterval = 200 * time.Millisecond
	standby.pcpHASync.refresh.retryBase = 50 * time.Millisecond
	standby.pcpHASync.refresh.retryMax = 400 * time.Millisecond
	primary.pcpHASync.refresh.peerReqMinInterval = 200 * time.Millisecond

	primary.cluster = cluster.NewManager(0, 1)
	standby.cluster = cluster.NewManager(1, 1)
	primary.rgStates = map[int]*rgStateMachine{1: {active: true}}
	standby.rgStates = map[int]*rgStateMachine{1: {active: false}}

	var reqsAtPrimary atomic.Int32
	var snapsAtStandby atomic.Int32
	makePrimaryStandbySyncPairWithHooks20628(t, primary, standby,
		func(msg cluster.PCPLeaseSyncMsg) {
			if msg.Op == cluster.PCPLeaseSyncSnapshotRequest {
				reqsAtPrimary.Add(1)
			}
		},
		func(msg cluster.PCPLeaseSyncMsg) {
			if msg.Op == cluster.PCPLeaseSyncSnapshot {
				snapsAtStandby.Add(1)
			}
		})

	primary.reconcilePCP(cfg)
	standby.reconcilePCP(cfg)
	primary.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})
	standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

	primary.pcpMu.Lock()
	primarySrv := primary.pcpSrv
	primary.pcpMu.Unlock()
	standby.pcpMu.Lock()
	standbySrv := standby.pcpSrv
	standby.pcpMu.Unlock()

	primarySrv.SyncEpoch(6000, time.Now())
	sendMapCreate19869(t, primarySrv, "10.0.1.10", 5060, 0x61)
	sendMapCreate19869(t, primarySrv, "10.0.1.11", 5061, 0x62)
	waitCond20010(t, 3*time.Second, "initial 2-lease replication", func() bool {
		return len(standbySrv.Leases()) == 2 && standbyDP.livePinCount() == 2
	})

	// 1. Standby-side coalescing: 8 rapid helper restarts inside 20ms must
	// coalesce into at most 2 outbound requests (1 immediate + 1 after cooldown)
	// while still converging completely after the final restart.
	reqsAtPrimary.Store(0)
	for g := uint64(2); g <= 9; g++ {
		standbyDP.simulateHelperRestart(g)
		time.Sleep(2 * time.Millisecond)
	}
	waitCond20010(t, 3*time.Second, "standby convergence after coalesced helper restart storm", func() bool {
		standby.pcpHASync.mu.Lock()
		needed := standby.pcpHASync.refresh.needed
		standby.pcpHASync.mu.Unlock()
		return !needed && len(standbySrv.Leases()) == 2 && standbyDP.livePinCount() == 2 && standbySrv.Epoch(time.Now()) >= 6000
	})
	if got := reqsAtPrimary.Load(); got < 1 || got > 2 {
		t.Fatalf("rapid 8x standby helper restart sent %d requests, want 1..2 (coalesced)", got)
	}

	// 2. Primary-side coalescing: a burst of 10 inbound snapshot requests
	// inside 10ms must coalesce into at most 2 outbound snapshots.
	time.Sleep(220 * time.Millisecond) // let prior cooldown expire
	snapsAtStandby.Store(0)
	for i := 0; i < 10; i++ {
		primary.enqueuePeerPCPLeaseSync(cluster.PCPLeaseSyncMsg{Op: cluster.PCPLeaseSyncSnapshotRequest})
		time.Sleep(1 * time.Millisecond)
	}
	waitCond20010(t, 3*time.Second, "primary serves coalesced snapshot request burst", func() bool {
		return snapsAtStandby.Load() >= 1
	})
	time.Sleep(260 * time.Millisecond)
	if got := snapsAtStandby.Load(); got < 1 || got > 2 {
		t.Fatalf("burst of 10 peer snapshot requests produced %d snapshots, want 1..2 (rate-limited)", got)
	}
}

func TestDaemonPCPStandbyRefreshChunkCensusAndEdgeCases20628(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	makeLease := func(idx byte, epoch uint32) pcp.SyncLease {
		addr := netip.AddrFrom4([4]byte{10, 0, 1, 10 + idx})
		return pcp.SyncLease{
			Opcode:       pcp.OpMap,
			Proto:        17,
			Rule:         "rs1/r1",
			Pool:         "cgnat",
			Nonce:        pcp.Nonce{idx + 1},
			Internal:     netip.AddrPortFrom(addr, uint16(5000+int(idx))),
			External:     netip.AddrPortFrom(netip.MustParseAddr("198.51.100.10"), uint16(41000+int(idx))),
			Client:       addr,
			RemainingSec: 600,
			Epoch:        epoch,
		}
	}

	t.Run("capped_census_chunked_snapshot_clears_refresh_without_pruning", func(t *testing.T) {
		standbyDP := newRefreshTestPCPClient20628()
		standby, cfg := newRefreshTestDaemon20628(t, standbyDP)
		defer standby.stopPCP()
		standby.cluster = cluster.NewManager(1, 1)
		standby.rgStates = map[int]*rgStateMachine{1: {active: false}}
		standby.pcpHASync.nowFn = func() time.Time { return now }
		standby.pcpHASync.refresh.censusKeyCap = 3 // small cap to trigger pruneCapped deterministically
		standby.reconcilePCP(cfg)
		standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

		standby.pcpMu.Lock()
		srv := standby.pcpSrv
		standby.pcpMu.Unlock()

		// Seed a stale lease that MUST survive because the census hits pruneCapped.
		stale := makeLease(99, 7000)
		if !srv.ImportSyncLease(now, stale) {
			t.Fatal("failed to seed stale lease")
		}
		// Mark standby refresh needed (as after a helper reset / import gap).
		standby.markStandbyPCPLeaseRefreshNeeded("test capped census")

		// 3 chunks of 2 leases each (6 > censusKeyCap=3): chunk 1 crosses the
		// cap, sets pruneCapped=true and drops keep, while chunk 2 still
		// completes the stream and clears refresh.needed without pruning stale.
		for ci := uint32(0); ci < 3; ci++ {
			standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
				msg: cluster.PCPLeaseSyncMsg{
					Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
					Epoch:       7100,
					SnapshotID:  401,
					ChunkIndex:  ci,
					ChunkTotal:  3,
					RecvEpoch:   1,
					Incarnation: 10,
					Leases:      []pcp.SyncLease{makeLease(byte(ci*2), 7100), makeLease(byte(ci*2+1), 7100)},
				},
				receivedAt: now,
			})
			if ci == 1 {
				standby.pcpHASync.mu.Lock()
				c := standby.pcpHASync.chunkCensus
				standby.pcpHASync.mu.Unlock()
				if c == nil || !c.pruneCapped || c.keep != nil {
					t.Fatalf("after capped chunk 1: census=%+v, want non-nil pruneCapped=true keep=nil", c)
				}
			}
		}

		standby.pcpHASync.mu.Lock()
		needed := standby.pcpHASync.refresh.needed
		census := standby.pcpHASync.chunkCensus
		standby.pcpHASync.mu.Unlock()
		if needed {
			t.Fatal("refresh.needed stayed true after complete capped-census chunked snapshot")
		}
		if census != nil {
			t.Fatalf("chunkCensus not cleared on completion: %+v", census)
		}
		// All 6 active leases + 1 stale lease preserved (no pruning on capped census).
		if got := len(srv.Leases()); got != 7 {
			t.Fatalf("leases after capped-census snapshot = %d, want 7 (6 active + 1 unpruned stale)", got)
		}

		// Also verify single-chunk (ChunkTotal == 1) exceeding cap clears refresh without pruning.
		standby.markStandbyPCPLeaseRefreshNeeded("test single-chunk capped census")
		standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
			msg: cluster.PCPLeaseSyncMsg{
				Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
				Epoch:       7200,
				SnapshotID:  402,
				ChunkIndex:  0,
				ChunkTotal:  1,
				RecvEpoch:   1,
				Incarnation: 10,
				Leases:      []pcp.SyncLease{makeLease(10, 7200), makeLease(11, 7200), makeLease(12, 7200), makeLease(13, 7200)},
			},
			receivedAt: now,
		})
		standby.pcpHASync.mu.Lock()
		neededSingle := standby.pcpHASync.refresh.needed
		standby.pcpHASync.mu.Unlock()
		if neededSingle {
			t.Fatal("refresh.needed stayed true after single-chunk capped snapshot")
		}
		if got := len(srv.Leases()); got != 11 {
			t.Fatalf("leases after single-chunk capped snapshot = %d, want 11 (stale preserved)", got)
		}
	})

	t.Run("mid_chunked_snapshot_import_failure_keeps_refresh_needed", func(t *testing.T) {
		standbyDP := newRefreshTestPCPClient20628()
		standby, cfg := newRefreshTestDaemon20628(t, standbyDP)
		defer standby.stopPCP()
		standby.cluster = cluster.NewManager(1, 1)
		standby.rgStates = map[int]*rgStateMachine{1: {active: false}}
		standby.pcpHASync.nowFn = func() time.Time { return now }
		standby.reconcilePCP(cfg)
		standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

		standby.markStandbyPCPLeaseRefreshNeeded("test mid-chunk failure")

		// Chunk 0 (1 of 3): succeeds.
		standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
			msg: cluster.PCPLeaseSyncMsg{
				Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
				Epoch:       7300,
				SnapshotID:  501,
				ChunkIndex:  0,
				ChunkTotal:  3,
				RecvEpoch:   1,
				Incarnation: 10,
				Leases:      []pcp.SyncLease{makeLease(0, 7300)},
			},
			receivedAt: now,
		})

		// Chunk 1 (2 of 3): PCPPin fails -> ImportSyncLease returns false.
		standbyDP.failPin.Store(true)
		standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
			msg: cluster.PCPLeaseSyncMsg{
				Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
				Epoch:       7300,
				SnapshotID:  501,
				ChunkIndex:  1,
				ChunkTotal:  3,
				RecvEpoch:   1,
				Incarnation: 10,
				Leases:      []pcp.SyncLease{makeLease(1, 7300)},
			},
			receivedAt: now,
		})

		// Chunk 2 (3 of 3): PCPPin recovers and succeeds, completing the 3-chunk
		// stream — refresh.needed MUST remain true because chunk 2 of 3 failed.
		standbyDP.failPin.Store(false)
		standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
			msg: cluster.PCPLeaseSyncMsg{
				Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
				Epoch:       7300,
				SnapshotID:  501,
				ChunkIndex:  2,
				ChunkTotal:  3,
				RecvEpoch:   1,
				Incarnation: 10,
				Leases:      []pcp.SyncLease{makeLease(2, 7300)},
			},
			receivedAt: now,
		})

		standby.pcpHASync.mu.Lock()
		needed := standby.pcpHASync.refresh.needed
		standby.pcpHASync.mu.Unlock()
		if !needed {
			t.Fatal("refresh.needed cleared despite ImportSyncLease failure on chunk 2 of 3")
		}
	})

	t.Run("mid_chunked_snapshot_helper_restart_rejects_stale_refresh_gen", func(t *testing.T) {
		standbyDP := newRefreshTestPCPClient20628()
		standby, cfg := newRefreshTestDaemon20628(t, standbyDP)
		defer standby.stopPCP()
		standby.cluster = cluster.NewManager(1, 1)
		standby.rgStates = map[int]*rgStateMachine{1: {active: false}}
		standby.pcpHASync.nowFn = func() time.Time { return now }
		standby.reconcilePCP(cfg)
		standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

		standby.markStandbyPCPLeaseRefreshNeeded("test mid-chunk helper restart")
		staleGen := standby.currentPCPStandbyRefreshGen()

		// Chunk 0 of 2 arrives on gen 1.
		standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
			msg: cluster.PCPLeaseSyncMsg{
				Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
				Epoch:       7400,
				SnapshotID:  601,
				ChunkIndex:  0,
				ChunkTotal:  2,
				RecvEpoch:   1,
				Incarnation: 10,
				Leases:      []pcp.SyncLease{makeLease(0, 7400)},
			},
			receivedAt: now,
		})

		// Helper restarts mid-snapshot (gen 1 -> 2): bumps refresh.gen and drops
		// partial census so chunk 1 cannot satisfy refresh.
		standbyDP.simulateHelperRestart(2)
		newGen := standby.currentPCPStandbyRefreshGen()
		if newGen <= staleGen {
			t.Fatalf("refresh.gen did not advance on helper restart: stale=%d new=%d", staleGen, newGen)
		}

		standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
			msg: cluster.PCPLeaseSyncMsg{
				Op:          cluster.PCPLeaseSyncSnapshotChunkMeta,
				Epoch:       7400,
				SnapshotID:  601,
				ChunkIndex:  1,
				ChunkTotal:  2,
				RecvEpoch:   1,
				Incarnation: 10,
				Leases:      []pcp.SyncLease{makeLease(1, 7400)},
			},
			receivedAt: now,
		})

		// Direct stale-gen completion check must also refuse to clear refresh.needed.
		standby.completeStandbyPCPLeaseRefresh(staleGen)
		standby.pcpHASync.mu.Lock()
		needed := standby.pcpHASync.refresh.needed
		standby.pcpHASync.mu.Unlock()
		if !needed {
			t.Fatal("stale refresh generation cleared refresh.needed after mid-snapshot helper restart")
		}
	})

	t.Run("empty_snapshot_satisfies_standby_refresh_and_syncs_epoch", func(t *testing.T) {
		standbyDP := newRefreshTestPCPClient20628()
		standby, cfg := newRefreshTestDaemon20628(t, standbyDP)
		defer standby.stopPCP()
		standby.cluster = cluster.NewManager(1, 1)
		standby.rgStates = map[int]*rgStateMachine{1: {active: false}}
		standby.pcpHASync.nowFn = func() time.Time { return now }
		standby.reconcilePCP(cfg)
		standby.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

		standby.pcpMu.Lock()
		srv := standby.pcpSrv
		standby.pcpMu.Unlock()

		standbyDP.simulateHelperRestart(2)
		standby.pcpHASync.mu.Lock()
		neededBefore := standby.pcpHASync.refresh.needed
		standby.pcpHASync.mu.Unlock()
		if !neededBefore {
			t.Fatal("refresh.needed = false after standby helper restart")
		}

		standby.applyPeerPCPLeaseSyncMsg(queuedPCPLeaseSyncMsg{
			msg: cluster.PCPLeaseSyncMsg{
				Op:     cluster.PCPLeaseSyncSnapshot,
				Epoch:  8800,
				Leases: nil,
			},
			receivedAt: now,
		})

		standby.pcpHASync.mu.Lock()
		neededAfter := standby.pcpHASync.refresh.needed
		standby.pcpHASync.mu.Unlock()
		if neededAfter {
			t.Fatal("refresh.needed stayed true after authoritative empty snapshot")
		}
		if got := srv.Epoch(now); got < 8800 {
			t.Fatalf("standby epoch = %d after empty snapshot, want >= 8800", got)
		}
		if got := len(srv.Leases()); got != 0 {
			t.Fatalf("standby leases = %d after empty snapshot, want 0", got)
		}
	})
}
