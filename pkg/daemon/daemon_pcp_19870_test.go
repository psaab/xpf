package daemon

import (
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
)

type incarnationHelper19870 struct {
	mu      sync.Mutex
	nextInc uint64
	pins    map[string]uint64 // internalIP:port -> current incarnation
}

func newIncarnationHelper19870() *incarnationHelper19870 {
	return &incarnationHelper19870{pins: make(map[string]uint64)}
}

func (h *incarnationHelper19870) PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nextInc++
	key := fmt.Sprintf("%s:%d", req.InternalIP, req.InternalPort)
	_, existed := h.pins[key]
	h.pins[key] = h.nextInc
	return &dpuserspace.PCPPinControlResponse{
		Status:       "ok",
		PoolName:     req.PoolName,
		ExternalIP:   "198.51.100.10",
		ExternalPort: 42000,
		Created:      !existed,
		Incarnation:  h.nextInc,
	}, nil
}

func (h *incarnationHelper19870) PCPUnpin(req dpuserspace.PCPUnpinControlRequest) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	key := fmt.Sprintf("%s:%d", req.InternalIP, req.InternalPort)
	cur, ok := h.pins[key]
	if !ok {
		return false, nil
	}
	// Mirror Rust pcp.rs:855-862 expected-incarnation fencing.
	if req.ExpectedIncarnation != nil && *req.ExpectedIncarnation != cur {
		return false, nil
	}
	delete(h.pins, key)
	return true, nil
}

func (h *incarnationHelper19870) livePinCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.pins)
}

func (h *incarnationHelper19870) pinIncarnation(ip string, port uint16) (uint64, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	inc, ok := h.pins[fmt.Sprintf("%s:%d", ip, port)]
	return inc, ok
}

func setupPCPServer19870(t *testing.T, h *incarnationHelper19870, t0 time.Time) (*pcp.Server, *daemonPCPBackend) {
	t.Helper()
	b := newDaemonPCPBackend(func() pcpDataplaneClient { return h })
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
						Rules: []*config.NATRule{
							{Name: "r1", Then: config.NATThen{PoolName: "cgnat"}},
						},
					},
				},
			},
		},
	}
	b.updateConfig(cfg, map[uint16]pcpInsideMeta{1: {zone: "trust"}})
	srv := pcp.New(pcp.DefaultConfig(), b, t0)
	return srv, b
}

// #19870: Barrier the exact interval after PCPPin returns (helper incremented
// incarnation 1 -> 2) and before backend metadata reacquisition; fire Expire
// and Clear in that window and verify the invariant: either 1 owned live lease
// matching the 1 helper pin (whose later expiry cleanly leaves 0 helper pins),
// or 0 live leases and 0 helper pins (never an orphaned renewed helper pin).
func TestPCPRenewRetirementHandshakeNeverOrphansHelperPin19870(t *testing.T) {
	t0 := time.Date(2026, 12, 15, 6, 0, 0, 0, time.UTC)
	sub := netip.MustParseAddr("10.0.1.50")
	src := netip.AddrPortFrom(sub, 55000)
	var nonce pcp.Nonce
	nonce[0] = 0x77

	mkReq := func(lifetime uint32) []byte {
		return pcp.EncodeRequest(&pcp.Request{
			Version:      pcp.Version,
			Opcode:       pcp.OpMap,
			Lifetime:     lifetime,
			ClientIP:     sub,
			Nonce:        nonce,
			Protocol:     17,
			InternalPort: 5060,
		})
	}

	t.Run("expire_in_barrier_handshakes_with_renew_and_tracks_refreshed_incarnation", func(t *testing.T) {
		h := newIncarnationHelper19870()
		srv, b := setupPCPServer19870(t, h, t0)

		// Create lease expiring at t0 + 120s (incarnation 1).
		resp, _, err := pcp.DecodeResponse(srv.Handle(t0, mkReq(120), src, 1))
		if err != nil || resp.Result != pcp.ResultSuccess {
			t.Fatalf("create failed: resp=%+v err=%v", resp, err)
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		b.afterRenewPinHook = func() {
			close(entered)
			<-release
		}

		// Start renewal right before expiry (helper advances incarnation 1 -> 2).
		renewDone := make(chan []byte, 1)
		go func() {
			renewDone <- srv.Handle(t0.Add(119*time.Second), mkReq(300), src, 1)
		}()

		// Wait until PCPPin returned (helper at inc 2) BEFORE backend reacquires b.mu.
		<-entered
		if inc, ok := h.pinIncarnation("10.0.1.50", 5060); !ok || inc != 2 {
			t.Fatalf("expected helper at incarnation 2 in barrier, got ok=%v inc=%d", ok, inc)
		}

		// Run Expire past original expiry while Renew is parked in the barrier.
		srv.Expire(t0.Add(125 * time.Second))
		close(release)

		renewResp, _, err := pcp.DecodeResponse(<-renewDone)
		if err != nil || renewResp.Result != pcp.ResultSuccess {
			t.Fatalf("timely renew failed: resp=%+v err=%v", renewResp, err)
		}

		// Invariant: exactly 1 owned live lease and 1 helper pin (incarnation 2).
		leases := srv.LeasesAt(t0.Add(125 * time.Second))
		if len(leases) != 1 || h.livePinCount() != 1 {
			t.Fatalf("post-renew invariant violated: leases=%d helperPins=%d", len(leases), h.livePinCount())
		}
		// Later expiry of the renewed lease MUST unpin incarnation 2 cleanly -> 0 helper pins!
		srv.Expire(t0.Add(500 * time.Second))
		if len(srv.LeasesAt(t0.Add(500*time.Second))) != 0 || h.livePinCount() != 0 {
			t.Fatalf("post-expiry cleanup leaked helper pin: leases=%d helperPins=%d",
				len(srv.LeasesAt(t0.Add(500*time.Second))), h.livePinCount())
		}
	})

	t.Run("clear_in_barrier_fenced_releases_refreshed_incarnation", func(t *testing.T) {
		h := newIncarnationHelper19870()
		srv, b := setupPCPServer19870(t, h, t0)

		resp, _, err := pcp.DecodeResponse(srv.Handle(t0, mkReq(120), src, 1))
		if err != nil || resp.Result != pcp.ResultSuccess {
			t.Fatalf("create failed: resp=%+v err=%v", resp, err)
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		b.afterRenewPinHook = func() {
			close(entered)
			<-release
		}

		renewDone := make(chan []byte, 1)
		go func() {
			renewDone <- srv.Handle(t0.Add(60*time.Second), mkReq(300), src, 1)
		}()

		// Wait until helper incremented incarnation 1 -> 2.
		<-entered
		// Clear removes the Go lease and attempts Unpin(inc 1) which helper rejects!
		srv.Clear(netip.Addr{}, t0.Add(61*time.Second))
		if h.livePinCount() != 1 {
			t.Fatalf("expected Clear's stale inc-1 unpin to be fenced by helper at inc 2")
		}
		close(release)
		<-renewDone

		// Renew sees cur==nil/resetGen changed and MUST fenced-release inc 2 -> 0 leases, 0 helper pins!
		if leases := srv.LeasesAt(t0.Add(62 * time.Second)); len(leases) != 0 {
			t.Fatalf("expected 0 live leases after Clear+Renew, got %d", len(leases))
		}
		if h.livePinCount() != 0 {
			t.Fatalf("renewed helper pin (inc 2) was orphaned after Clear in barrier: livePins=%d", h.livePinCount())
		}
	})

	t.Run("replacement_incarnation_fencing_survives_stale_renew_release", func(t *testing.T) {
		h := newIncarnationHelper19870()
		srv, b := setupPCPServer19870(t, h, t0)

		if resp, _, err := pcp.DecodeResponse(srv.Handle(t0, mkReq(120), src, 1)); err != nil || resp.Result != pcp.ResultSuccess {
			t.Fatalf("create failed: resp=%+v err=%v", resp, err)
		}

		entered := make(chan struct{})
		release := make(chan struct{})
		b.afterRenewPinHook = func() {
			close(entered)
			<-release
		}

		renewDone := make(chan []byte, 1)
		go func() {
			renewDone <- srv.Handle(t0.Add(60*time.Second), mkReq(300), src, 1)
		}()

		<-entered
		// Clear removes Go lease, and a new pin directly on the helper advances inc 2 -> 3.
		srv.Clear(netip.Addr{}, t0.Add(61*time.Second))
		if _, err := h.PCPPin(dpuserspace.PCPPinControlRequest{
			PoolName: "cgnat", InternalIP: "10.0.1.50", InternalPort: 5060,
		}); err != nil {
			t.Fatalf("replacement PCPPin: %v", err)
		}
		close(release)
		<-renewDone

		// Compensating release of inc 2 MUST NOT delete replacement inc 3!
		if inc, ok := h.pinIncarnation("10.0.1.50", 5060); !ok || inc != 3 {
			t.Fatalf("replacement incarnation 3 was disturbed: ok=%v inc=%d", ok, inc)
		}
	})
}
