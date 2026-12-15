package daemon

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
)

type drainingTestPCPClient19869 struct {
	mu       sync.Mutex
	gen      atomic.Uint64
	failUnp  atomic.Bool
	nextInc  uint64
	pins     map[string]uint64 // internalIP:port -> active incarnation
	unpinReq []dpuserspace.PCPUnpinControlRequest
}

func newDrainingTestPCPClient19869() *drainingTestPCPClient19869 {
	c := &drainingTestPCPClient19869{
		pins: make(map[string]uint64),
	}
	c.gen.Store(1)
	return c
}

func (c *drainingTestPCPClient19869) HelperGeneration() uint64 { return c.gen.Load() }

func (c *drainingTestPCPClient19869) PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nextInc++
	key := fmt.Sprintf("%s:%d", req.InternalIP, req.InternalPort)
	c.pins[key] = c.nextInc
	return &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     req.PoolName,
		ExternalIP:   "198.51.100.10",
		ExternalPort: 41000,
		Created:      true,
		Incarnation:  c.nextInc,
	}, nil
}

func (c *drainingTestPCPClient19869) PCPUnpin(req dpuserspace.PCPUnpinControlRequest) (bool, error) {
	if c.failUnp.Load() {
		return false, errors.New("transient transport failure before send")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.unpinReq = append(c.unpinReq, req)
	key := fmt.Sprintf("%s:%d", req.InternalIP, req.InternalPort)
	cur, ok := c.pins[key]
	if !ok {
		return false, nil
	}
	if req.ExpectedIncarnation != nil && *req.ExpectedIncarnation != cur {
		return false, nil
	}
	delete(c.pins, key)
	return true, nil
}

func (c *drainingTestPCPClient19869) livePinCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pins)
}

func testPCPDaemonFor19869(t *testing.T, dp *drainingTestPCPClient19869) (*Daemon, *config.Config) {
	t.Helper()
	d := &Daemon{}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	d.pcpBackend.retryInterval = 15 * time.Millisecond
	d.pcpIfIndexFn = func(dev string) (uint16, bool) { return 0, false } // avoid real UDP socket binds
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

func sendMapCreate19869(t *testing.T, srv *pcp.Server, clientIP string, port uint16, nonceByte byte) {
	t.Helper()
	addr := netip.MustParseAddr(clientIP)
	var nonce pcp.Nonce
	nonce[0] = nonceByte
	pkt := pcp.EncodeRequest(&pcp.Request{
		Version:      pcp.Version,
		Opcode:       pcp.OpMap,
		Lifetime:     300,
		ClientIP:     addr,
		Nonce:        nonce,
		Protocol:     17,
		InternalPort: port,
	})
	respBytes := srv.Handle(time.Now(), pkt, netip.AddrPortFrom(addr, 5350), 1)
	resp, _, err := pcp.DecodeResponse(respBytes)
	if err != nil || resp.Result != pcp.ResultSuccess {
		t.Fatalf("create MAP failed: resp=%+v err=%v", resp, err)
	}
}

// #19869: Disabling PCP after a transient failed-before-send unpin must keep a
// draining retry loop alive so the helper pin is released once transport
// recovers without re-enabling PCP; healthy disable must stop immediately;
// and a replacement grant must survive an older incarnation's retry.
func TestDaemonPCPDisableDrainsFailedUnpinsAndFencesReplacement19869(t *testing.T) {
	t.Run("transient_unpin_failure_drains_without_reenable", func(t *testing.T) {
		dp := newDrainingTestPCPClient19869()
		d, cfg := testPCPDaemonFor19869(t, dp)
		defer d.stopPCP()

		d.reconcilePCP(cfg)
		d.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

		sendMapCreate19869(t, d.pcpSrv, "10.0.1.10", 5060, 0x42)
		if dp.livePinCount() != 1 {
			t.Fatalf("live pins = %d, want 1", dp.livePinCount())
		}

		// Fail transport before disabling PCP.
		dp.failUnp.Store(true)
		d.reconcilePCP(&config.Config{}) // disable PCP

		if d.pcpSrv != nil {
			t.Fatalf("expected pcpSrv cleared on disable")
		}
		if d.pcpBackend.pendingUnpinCount() != 1 {
			t.Fatalf("pendingUnpinCount = %d, want 1 retained during draining disable", d.pcpBackend.pendingUnpinCount())
		}
		if !d.pcpBackend.retryLoopRunning() {
			t.Fatalf("expected draining retry loop to remain active while pending unpins exist")
		}

		// Recover transport WITHOUT re-enabling PCP: helper pin must be released
		// and the draining retry worker must self-exit cleanly.
		dp.failUnp.Store(false)
		deadline := time.Now().Add(2 * time.Second)
		for dp.livePinCount() > 0 || d.pcpBackend.retryLoopRunning() {
			if time.Now().After(deadline) {
				t.Fatalf("draining disable did not converge: livePins=%d pending=%d running=%v",
					dp.livePinCount(), d.pcpBackend.pendingUnpinCount(), d.pcpBackend.retryLoopRunning())
			}
			time.Sleep(10 * time.Millisecond)
		}
	})

	t.Run("healthy_disable_drains_immediately_with_no_worker", func(t *testing.T) {
		dp := newDrainingTestPCPClient19869()
		d, cfg := testPCPDaemonFor19869(t, dp)
		defer d.stopPCP()

		d.reconcilePCP(cfg)
		d.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

		sendMapCreate19869(t, d.pcpSrv, "10.0.1.11", 5061, 0x43)

		d.reconcilePCP(&config.Config{}) // healthy disable
		if dp.livePinCount() != 0 {
			t.Fatalf("healthy disable left %d helper pins", dp.livePinCount())
		}
		if d.pcpBackend.pendingUnpinCount() != 0 {
			t.Fatalf("healthy disable left %d pending unpins", d.pcpBackend.pendingUnpinCount())
		}
		if d.pcpBackend.retryLoopRunning() {
			t.Fatalf("healthy disable must stop retry worker immediately")
		}
	})

	t.Run("replacement_grant_survives_old_incarnation_retry", func(t *testing.T) {
		dp := newDrainingTestPCPClient19869()
		d, cfg := testPCPDaemonFor19869(t, dp)
		defer d.stopPCP()

		d.reconcilePCP(cfg)
		d.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})

		sendMapCreate19869(t, d.pcpSrv, "10.0.1.12", 5062, 0x51)

		// Disable while unpin fails -> incarnation 1 queued for draining retry.
		dp.failUnp.Store(true)
		d.reconcilePCP(&config.Config{})
		if d.pcpBackend.pendingUnpinCount() != 1 || !d.pcpBackend.retryLoopRunning() {
			t.Fatalf("expected 1 draining pending unpin while disabled, got pending=%d running=%v",
				d.pcpBackend.pendingUnpinCount(), d.pcpBackend.retryLoopRunning())
		}

		// Install replacement incarnation 2 directly on the helper while PCP remains disabled!
		repResp, err := dp.PCPPin(dpuserspace.PCPPinControlRequest{
			PoolName:     "cgnat",
			Protocol:     17,
			InternalIP:   "10.0.1.12",
			InternalPort: 5062,
		})
		if err != nil || repResp.Incarnation != 2 {
			t.Fatalf("direct replacement PCPPin failed: resp=%+v err=%v", repResp, err)
		}

		// Recover transport: draining retry MUST transmit ExpectedIncarnation=1,
		// drain cleanly to 0 pending + stopped worker, AND leave replacement inc 2 intact!
		dp.failUnp.Store(false)
		deadline := time.Now().Add(2 * time.Second)
		for d.pcpBackend.pendingUnpinCount() > 0 || d.pcpBackend.retryLoopRunning() {
			if time.Now().After(deadline) {
				t.Fatalf("draining retry did not finish: pending=%d running=%v",
					d.pcpBackend.pendingUnpinCount(), d.pcpBackend.retryLoopRunning())
			}
			time.Sleep(10 * time.Millisecond)
		}
		dp.mu.Lock()
		sawInc1 := false
		for _, req := range dp.unpinReq {
			if req.ExpectedIncarnation != nil && *req.ExpectedIncarnation == 1 {
				sawInc1 = true
				break
			}
		}
		curInc, stillLive := dp.pins["10.0.1.12:5062"]
		dp.mu.Unlock()
		if !sawInc1 {
			t.Fatalf("expected draining retry to send PCPUnpin with ExpectedIncarnation=1")
		}
		if !stillLive || curInc != 2 {
			t.Fatalf("replacement grant (inc 2) was disturbed by stale inc-1 retry: live=%v inc=%d", stillLive, curInc)
		}
	})
}
