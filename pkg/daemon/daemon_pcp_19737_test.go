package daemon

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
)

type genFencedPCPDataplane struct {
	mu       sync.Mutex
	gen      atomic.Uint64
	onChange func(uint64)
	pinCount int
}

func (f *genFencedPCPDataplane) HelperGeneration() uint64 {
	return f.gen.Load()
}

func (f *genFencedPCPDataplane) SetOnHelperGenerationChanged(fn func(uint64)) {
	f.mu.Lock()
	f.onChange = fn
	f.mu.Unlock()
}

func (f *genFencedPCPDataplane) simulateHelperRestart(newGen uint64) {
	f.gen.Store(newGen)
	f.mu.Lock()
	fn := f.onChange
	f.mu.Unlock()
	if fn != nil {
		fn(newGen)
	}
}

func (f *genFencedPCPDataplane) PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error) {
	f.mu.Lock()
	f.pinCount++
	port := uint16(43000 + f.pinCount)
	f.mu.Unlock()
	return &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     req.PoolName,
		ExternalIP:   "198.51.100.10",
		ExternalPort: port,
		Created:      true,
		Incarnation:  1,
	}, nil
}

func (f *genFencedPCPDataplane) PCPUnpin(_ dpuserspace.PCPUnpinControlRequest) (bool, error) {
	return true, nil
}

func TestDaemonPCPResetsLeasesTokensAndEpochOnHelperStateLoss19737(t *testing.T) {
	dp := &genFencedPCPDataplane{}
	dp.gen.Store(1)

	d := &Daemon{
		pcpIfIndexFn: func(string) (uint16, bool) { return 0, false },
	}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	defer d.stopPCP()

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

	d.reconcilePCP(cfg)
	d.pcpBackend.updateConfig(cfg, map[uint16]pcpInsideMeta{
		10: {configName: "ge-0/0/1.0", devName: "ge-0-0-1", zone: "trust"},
	})

	sub := netip.MustParseAddr("100.64.0.10")
	src := netip.AddrPortFrom(sub, 55000)
	t0 := time.Now()

	// Create an idle MAP on helper generation 1.
	mapReq := &pcp.Request{
		Version:      pcp.Version,
		Opcode:       pcp.OpMap,
		Lifetime:     300,
		ClientIP:     sub,
		Nonce:        pcp.Nonce{1, 2, 3, 4},
		Protocol:     17,
		InternalPort: 5060,
	}
	respBytes := d.pcpSrv.Handle(t0, pcp.EncodeRequest(mapReq), src, 10)
	resp, _, err := pcp.DecodeResponse(respBytes)
	if err != nil || resp.Result != pcp.ResultSuccess {
		t.Fatalf("initial MAP = %+v err=%v", resp, err)
	}
	if len(d.PCPLeases()) != 1 {
		t.Fatalf("leases before helper restart = %d, want 1", len(d.PCPLeases()))
	}

	// Verify ANNOUNCE at t0+120s reports epoch >= 120 before helper restart.
	annReq := &pcp.Request{Version: pcp.Version, Opcode: pcp.OpAnnounce, ClientIP: sub}
	annBeforeBytes := d.pcpSrv.Handle(t0.Add(120*time.Second), pcp.EncodeRequest(annReq), src, 10)
	annBefore, _, err := pcp.DecodeResponse(annBeforeBytes)
	if err != nil || annBefore.Result != pcp.ResultSuccess || annBefore.Epoch < 120 {
		t.Fatalf("ANNOUNCE before restart = %+v err=%v, want epoch >= 120", annBefore, err)
	}

	// Simulate userspace helper restart (gen 1 -> gen 2) while daemon stays up:
	// leases and stale tokens MUST be cleared and epoch restarted per RFC 6887 §8.5.
	dp.gen.Store(2)
	tRestart := t0.Add(125 * time.Second)

	// Synchronous fence on ANNOUNCE: must immediately reset epoch to 0 and empty leases.
	annAfterBytes := d.pcpSrv.Handle(tRestart, pcp.EncodeRequest(annReq), src, 10)
	annAfter, _, err := pcp.DecodeResponse(annAfterBytes)
	if err != nil || annAfter.Result != pcp.ResultSuccess {
		t.Fatalf("ANNOUNCE after restart = %+v err=%v", annAfter, err)
	}
	if annAfter.Epoch >= annBefore.Epoch {
		t.Fatalf("ANNOUNCE epoch did not reset across helper restart: before=%d after=%d", annBefore.Epoch, annAfter.Epoch)
	}
	if got := len(d.pcpSrv.LeasesAt(tRestart)); got != 0 {
		t.Fatalf("leases after helper restart = %d, want 0 (no undeliverable advertised MAP)", got)
	}
	d.pcpBackend.mu.RLock()
	metaCount := len(d.pcpBackend.pinMetaByID)
	d.pcpBackend.mu.RUnlock()
	if metaCount != 0 {
		t.Fatalf("stale backend pinMetaByID count = %d, want 0", metaCount)
	}

	// Re-create a mapping on generation 2, then verify async helper-departure
	// callback (gen 2 -> 0) also clears immediately without waiting for a packet.
	resp2Bytes := d.pcpSrv.Handle(tRestart.Add(time.Second), pcp.EncodeRequest(mapReq), src, 10)
	resp2, _, err := pcp.DecodeResponse(resp2Bytes)
	if err != nil || resp2.Result != pcp.ResultSuccess {
		t.Fatalf("gen2 MAP = %+v err=%v", resp2, err)
	}
	if got := len(d.pcpSrv.Leases()); got != 1 {
		t.Fatalf("leases on gen2 = %d, want 1", got)
	}
	dp.simulateHelperRestart(0)
	if got := len(d.pcpSrv.Leases()); got != 0 {
		t.Fatalf("leases after async helper crash callback = %d, want 0", got)
	}
}

func TestDaemonPCPReconcileHelperGenerationIgnoresStaleConcurrentSample19737(t *testing.T) {
	dp := &genFencedPCPDataplane{}
	dp.gen.Store(1)
	d := &Daemon{}
	d.pcpBackend = newDaemonPCPBackend(func() pcpDataplaneClient { return dp })
	d.pcpBackend.updateConfig(&config.Config{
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
						Rules: []*config.NATRule{{
							Name:  "r1",
							Match: config.NATMatch{SourceAddress: "100.64.0.0/24"},
							Then:  config.NATThen{Type: config.NATSource, PoolName: "cgnat"},
						}},
					},
				},
			},
		},
	}, map[uint16]pcpInsideMeta{10: {configName: "ge-0/0/1.0", devName: "ge-0-0-1", zone: "trust"}})
	d.pcpSrv = pcp.New(pcp.DefaultConfig(), d.pcpBackend, time.Now())
	d.pcpBackend.trackedHelperGen.Store(1)

	// Hold genMu so a concurrent reconciler stalls after observing gen=1 != 2,
	// then advance helper to gen=2 and install a live gen-2 lease.
	d.pcpBackend.genMu.Lock()
	dp.gen.Store(2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.pcpBackend.reconcileHelperGeneration(d.pcpSrv, time.Now())
	}()

	// Advance trackedHelperGen to 2 and create a gen-2 lease before releasing genMu.
	d.pcpBackend.trackedHelperGen.Store(2)
	sub := netip.MustParseAddr("100.64.0.10")
	req := &pcp.Request{
		Version:      pcp.Version,
		Opcode:       pcp.OpMap,
		Lifetime:     300,
		ClientIP:     sub,
		Nonce:        pcp.Nonce{5, 6, 7, 8},
		Protocol:     17,
		InternalPort: 5060,
	}
	respBytes := d.pcpSrv.Handle(time.Now(), pcp.EncodeRequest(req), netip.AddrPortFrom(sub, 55000), 10)
	resp, _, err := pcp.DecodeResponse(respBytes)
	if err != nil || resp.Result != pcp.ResultSuccess {
		d.pcpBackend.genMu.Unlock()
		t.Fatalf("gen2 MAP = %+v err=%v", resp, err)
	}
	d.pcpBackend.genMu.Unlock()
	<-done

	if got := d.pcpBackend.trackedHelperGen.Load(); got != 2 {
		t.Fatalf("trackedHelperGen regressed to %d, want 2", got)
	}
	if got := len(d.pcpSrv.Leases()); got != 1 {
		t.Fatalf("stale concurrent reconciler wiped live gen-2 lease: leases=%d, want 1", got)
	}
}
