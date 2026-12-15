package daemon

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
)

type atomicFakePCPDataplane struct {
	mu           sync.Mutex
	pins         map[string]dpuserspace.WireFixed12Bytes
	pinInc       map[string]uint64
	nextInc      uint64
	unpinErr     error
	unpinResult  bool
	unpinCalls   int
	lastUnpinReq dpuserspace.PCPUnpinControlRequest
	unpinHook    func()
}

func newAtomicFakePCPDataplane() *atomicFakePCPDataplane {
	return &atomicFakePCPDataplane{
		pins:        make(map[string]dpuserspace.WireFixed12Bytes),
		pinInc:      make(map[string]uint64),
		unpinResult: true,
	}
}

func (f *atomicFakePCPDataplane) PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextInc++
	f.pins[req.InternalIP] = req.Nonce
	f.pinInc[req.InternalIP] = f.nextInc
	return &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     req.PoolName,
		ExternalIP:   "198.51.100.10",
		ExternalPort: 42000,
		Created:      true,
		Incarnation:  f.nextInc,
	}, nil
}

func (f *atomicFakePCPDataplane) PCPUnpin(req dpuserspace.PCPUnpinControlRequest) (bool, error) {
	f.mu.Lock()
	hook := f.unpinHook
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unpinCalls++
	f.lastUnpinReq = req
	if f.unpinErr != nil {
		return false, f.unpinErr
	}
	if cur, ok := f.pins[req.InternalIP]; ok && req.Nonce != nil && cur == *req.Nonce {
		if req.ExpectedIncarnation != nil && *req.ExpectedIncarnation != f.pinInc[req.InternalIP] {
			return false, nil
		}
		delete(f.pins, req.InternalIP)
		delete(f.pinInc, req.InternalIP)
		return true, nil
	}
	return f.unpinResult, nil
}

func TestDaemonPCPFailedClearUnpinRetriesAutomaticallyOnRecovery19735(t *testing.T) {
	dp := newAtomicFakePCPDataplane()
	backend := newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	cfg := &config.Config{
		Security: config.SecurityConfig{
			NAT: config.NATConfig{
				SourcePools: map[string]*config.NATPool{
					"cgnat": {Name: "cgnat", Addresses: []string{"198.51.100.10/32"}},
				},
				Source: []*config.NATRuleSet{
					{
						Name:     "rs1",
						FromZone: "trust",
						ToZone:   "untrust",
						Rules: []*config.NATRule{
							{
								Name:  "r1",
								Match: config.NATMatch{SourceAddress: "100.64.0.0/16"},
								Then:  config.NATThen{PoolName: "cgnat"},
							},
						},
					},
				},
			},
		},
	}
	backend.updateConfig(cfg, map[uint16]pcpInsideMeta{
		10: {configName: "ge-0/0/1.0", devName: "ge-0-0-1", zone: "trust"},
	})
	backend.startUnpinRetryLoop(context.Background())
	defer backend.stopUnpinRetryLoop()

	now := time.Now()
	srv := pcp.New(pcp.DefaultConfig(), backend, now)

	sub := netip.MustParseAddr("100.64.0.10")
	req := &pcp.Request{
		Version:      pcp.Version,
		Opcode:       pcp.OpMap,
		Lifetime:     300,
		ClientIP:     sub,
		Nonce:        pcp.Nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12},
		Protocol:     17,
		InternalPort: 5060,
	}
	respBytes := srv.Handle(now, pcp.EncodeRequest(req), netip.AddrPortFrom(sub, 55000), 10)
	resp, _, err := pcp.DecodeResponse(respBytes)
	if err != nil || resp.Result != pcp.ResultSuccess {
		t.Fatalf("pin resp = %+v err=%v", resp, err)
	}

	// Inject transient RPC failure during operator Clear.
	dp.mu.Lock()
	dp.unpinErr = errors.New("transient helper rpc error")
	dp.mu.Unlock()

	if cleared := srv.Clear(netip.Addr{}, now.Add(time.Second)); cleared != 1 {
		t.Fatalf("Clear = %d, want 1", cleared)
	}
	if got := backend.pendingUnpinCount(); got != 1 {
		t.Fatalf("pendingUnpinCount after failed Clear = %d, want 1", got)
	}

	// Recover RPC: without any second Clear command, retry owner must reclaim
	// the dataplane pin and clean up backend metadata automatically.
	dp.mu.Lock()
	dp.unpinErr = nil
	dp.mu.Unlock()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if backend.pendingUnpinCount() == 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := backend.pendingUnpinCount(); got != 0 {
		t.Fatalf("pendingUnpinCount after RPC recovery = %d, want 0", got)
	}
	backend.mu.RLock()
	metaCount := len(backend.pinMetaByID)
	backend.mu.RUnlock()
	if metaCount != 0 {
		t.Fatalf("pinMetaByID count = %d, want 0", metaCount)
	}
	dp.mu.Lock()
	remainingPins := len(dp.pins)
	dp.mu.Unlock()
	if remainingPins != 0 {
		t.Fatalf("dataplane still holds %d stranded pins after recovery", remainingPins)
	}
}

func TestDaemonPCPPendingUnpinAlreadyAbsentAndNonceFencing19735(t *testing.T) {
	dp := newAtomicFakePCPDataplane()
	dp.unpinResult = false // simulate already-absent/expired on helper
	clock := time.Unix(1700000000, 0)
	backend := newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	backend.nowFn = func() time.Time { return clock }

	nonceOld := pcp.Nonce{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	nonceNew := pcp.Nonce{2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2}
	gOld, st := backend.Pin(pcp.PinReq{
		Pool: "cgnat", Proto: 17, InAddr: netip.MustParseAddr("100.64.0.20"), InPort: 5060, LifetimeSec: 300, Nonce: nonceOld, Opcode: pcp.OpMap,
	})
	if st != pcp.PinOK {
		t.Fatalf("old pin status = %v", st)
	}

	// Fail initial unpin of old grant.
	dp.unpinErr = errors.New("rpc down")
	backend.Unpin(gOld)
	if backend.pendingUnpinCount() != 1 {
		t.Fatalf("pendingUnpinCount = %d, want 1", backend.pendingUnpinCount())
	}

	// Helper recovers and a replacement grant with a different nonce is installed.
	// Pin() immediately cancels the queued pending unpin for the same tuple.
	dp.unpinErr = nil
	_, st = backend.Pin(pcp.PinReq{
		Pool: "cgnat", Proto: 17, InAddr: netip.MustParseAddr("100.64.0.20"), InPort: 5060, LifetimeSec: 300, Nonce: nonceNew, Opcode: pcp.OpMap,
	})
	if st != pcp.PinOK {
		t.Fatalf("new pin status = %v", st)
	}
	if backend.pendingUnpinCount() != 0 {
		t.Fatalf("pendingUnpinCount after replacement Pin = %d, want 0", backend.pendingUnpinCount())
	}

	// Verify already-absent reconciliation still retires a non-replaced pending unpin.
	gOther, st := backend.Pin(pcp.PinReq{
		Pool: "cgnat", Proto: 17, InAddr: netip.MustParseAddr("100.64.0.21"), InPort: 5061, LifetimeSec: 300, Nonce: nonceOld, Opcode: pcp.OpMap,
	})
	if st != pcp.PinOK {
		t.Fatalf("other pin status = %v", st)
	}
	dp.unpinErr = errors.New("rpc down")
	backend.Unpin(gOther)
	dp.mu.Lock()
	delete(dp.pins, "100.64.0.21") // expired independently on helper
	dp.unpinErr = nil
	dp.mu.Unlock()

	clock = clock.Add(time.Second)
	retired := backend.flushPendingUnpins(clock)
	if retired != 1 || backend.pendingUnpinCount() != 0 {
		t.Fatalf("retired=%d pending=%d, want 1 and 0", retired, backend.pendingUnpinCount())
	}
	if cur, ok := dp.pins["100.64.0.20"]; !ok || cur != dpuserspace.WireFixed12Bytes(nonceNew) {
		t.Fatalf("replacement pin was clobbered: ok=%v nonce=%v", ok, cur)
	}
}

func TestDaemonPCPUnpinSameNonceRecreationAndResetPinsRace19735(t *testing.T) {
	dp := newAtomicFakePCPDataplane()
	clock := time.Unix(1700000000, 0)
	backend := newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	backend.nowFn = func() time.Time { return clock }

	sameNonce := pcp.Nonce{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}
	g1, st := backend.Pin(pcp.PinReq{
		Pool: "cgnat", Proto: 17, InAddr: netip.MustParseAddr("100.64.0.30"), InPort: 5060, LifetimeSec: 300, Nonce: sameNonce, Opcode: pcp.OpMap,
	})
	if st != pcp.PinOK {
		t.Fatalf("g1 pin status = %v", st)
	}

	// Capture an in-flight unpin for g1 while the client recreates the EXACT
	// same (key, nonce) tuple: ExpectedIncarnation fences g1 so g2 survives.
	inUnpin := make(chan struct{})
	releaseUnpin := make(chan struct{})
	dp.mu.Lock()
	dp.unpinHook = func() {
		close(inUnpin)
		<-releaseUnpin
	}
	dp.mu.Unlock()

	unpinDone := make(chan struct{})
	go func() {
		defer close(unpinDone)
		backend.Unpin(g1)
	}()
	<-inUnpin

	// Recreate with identical 96-bit nonce while g1's unpin is in flight.
	g2, st := backend.Pin(pcp.PinReq{
		Pool: "cgnat", Proto: 17, InAddr: netip.MustParseAddr("100.64.0.30"), InPort: 5060, LifetimeSec: 300, Nonce: sameNonce, Opcode: pcp.OpMap,
	})
	if st != pcp.PinOK {
		t.Fatalf("g2 pin status = %v", st)
	}
	close(releaseUnpin)
	<-unpinDone

	dp.mu.Lock()
	if dp.lastUnpinReq.ExpectedIncarnation == nil || *dp.lastUnpinReq.ExpectedIncarnation != 1 {
		dp.mu.Unlock()
		t.Fatalf("expected ExpectedIncarnation=1 on g1 unpin, got %v", dp.lastUnpinReq.ExpectedIncarnation)
	}
	if _, alive := dp.pins["100.64.0.30"]; !alive {
		dp.mu.Unlock()
		t.Fatal("same-nonce replacement pin g2 was clobbered by in-flight g1 unpin")
	}
	// Now race a failing Unpin(g2) against resetPins() (helper restart):
	// dead-generation unpin must NOT be re-enqueued into pendingUnpins.
	dp.unpinErr = errors.New("helper crashed")
	inUnpin2 := make(chan struct{})
	releaseUnpin2 := make(chan struct{})
	dp.unpinHook = func() {
		close(inUnpin2)
		<-releaseUnpin2
	}
	dp.mu.Unlock()

	unpin2Done := make(chan struct{})
	go func() {
		defer close(unpin2Done)
		backend.Unpin(g2)
	}()
	<-inUnpin2
	backend.resetPins()
	close(releaseUnpin2)
	<-unpin2Done

	if got := backend.pendingUnpinCount(); got != 0 {
		t.Fatalf("dead-generation unpin re-enqueued across resetPins(): pending=%d, want 0", got)
	}
}
