package pcp

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestServerOwnsExpiryIndependentOfListenerAndReclaimsQuota19736(t *testing.T) {
	be := newFakeBackend()
	cfg := DefaultConfig()
	cfg.RatePerClient = 0
	cfg.MaxMappings = 1
	cfg.MinLifetime = 10

	var clockMu sync.Mutex
	curTime := time.Unix(1700000000, 0)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	srv := New(cfg, be, nowFn())
	srv.StartExpiry(context.Background(), 20*time.Millisecond, nowFn)
	defer srv.StopExpiry()

	// Calling StartExpiry again must be idempotent (single owner).
	srv.StartExpiry(context.Background(), 20*time.Millisecond, nowFn)

	client := netip.MustParseAddr("100.64.0.10")
	resp, _, ok := sendReq(t, srv, nowFn(), "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     30,
		ClientIP:     client,
		Nonce:        Nonce{1, 2, 3, 4},
		Protocol:     17,
		InternalPort: 5060,
	})
	if !ok || resp.Result != ResultSuccess {
		t.Fatalf("initial MAP = %+v ok=%v", resp, ok)
	}
	if len(srv.Leases()) != 1 {
		t.Fatalf("leases = %d, want 1", len(srv.Leases()))
	}

	// Advance clock past deadline with ZERO listeners attached: server-owned
	// expiry loop MUST expire the lease, unpin backend, and release quota.
	clockMu.Lock()
	curTime = curTime.Add(35 * time.Second)
	clockMu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(srv.Leases()) == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := len(srv.Leases()); got != 0 {
		t.Fatalf("leases after zero-listener expiry = %d, want 0", got)
	}
	be.mu.Lock()
	remainingPins := len(be.pins)
	be.mu.Unlock()
	if remainingPins != 0 {
		t.Fatalf("backend pins = %d, want 0 after server expiry", remainingPins)
	}

	// A new MAP on the same socket with a DIFFERENT nonce and MaxMappings=1
	// MUST succeed immediately (no stale nonce or quota leak).
	resp2, _, ok := sendReq(t, srv, nowFn(), "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     30,
		ClientIP:     client,
		Nonce:        Nonce{9, 8, 7, 6},
		Protocol:     17,
		InternalPort: 5060,
	})
	if !ok || resp2.Result != ResultSuccess {
		t.Fatalf("post-expiry MAP with new nonce = %+v ok=%v", resp2, ok)
	}
}

func TestServerHandleDefensivelyExpiresBeforeFirstTick19736(t *testing.T) {
	be := newFakeBackend()
	cfg := DefaultConfig()
	cfg.RatePerClient = 0
	cfg.MaxMappings = 1
	cfg.MinLifetime = 10

	t0 := time.Unix(1700000000, 0)
	srv := New(cfg, be, t0) // Note: expiry ticker NOT started (simulates before first tick)
	client := netip.MustParseAddr("100.64.0.10")

	resp1, _, ok := sendReq(t, srv, t0, "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     30,
		ClientIP:     client,
		Nonce:        Nonce{1, 1, 1, 1},
		Protocol:     17,
		InternalPort: 5060,
	})
	if !ok || resp1.Result != ResultSuccess {
		t.Fatalf("initial MAP = %+v ok=%v", resp1, ok)
	}

	// Immediately after deadline (before any ticker fires), a new request with
	// a different nonce and MaxMappings=1 must defensively expire the old lease
	// and succeed cleanly rather than returning NOT_AUTHORIZED or USER_EX_QUOTA.
	t1 := t0.Add(31 * time.Second)
	resp2, _, ok := sendReq(t, srv, t1, "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     30,
		ClientIP:     client,
		Nonce:        Nonce{2, 2, 2, 2},
		Protocol:     17,
		InternalPort: 5060,
	})
	if !ok || resp2.Result != ResultSuccess {
		t.Fatalf("post-deadline MAP before first tick = %+v ok=%v", resp2, ok)
	}
	if leases := srv.LeasesAt(t1.Add(35 * time.Second)); len(leases) != 0 {
		t.Fatalf("LeasesAt after expiry = %d, want 0", len(leases))
	}
}
