package pcp

import (
	"net/netip"
	"testing"
	"time"
)

func TestPerClientFloodDoesNotExhaustGlobalBudget20012(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	be := newFakeBackend()
	cfg := DefaultConfig()
	cfg.RatePerClient = 2 // burst = 8
	cfg.RateGlobal = 10   // burst = 40
	srv := New(cfg, be, now)

	clientA := netip.MustParseAddrPort("10.0.1.10:5350")
	clientB := netip.MustParseAddrPort("10.0.1.20:5350")
	be.subs[clientA.Addr()] = Subscriber{Rule: "r1", Pool: "p1", VRF: 0}
	be.subs[clientB.Addr()] = Subscriber{Rule: "r1", Pool: "p1", VRF: 0}

	reqA := EncodeRequest(&Request{Version: Version, Opcode: OpAnnounce, ClientIP: clientA.Addr()})
	reqB := EncodeRequest(&Request{Version: Version, Opcode: OpAnnounce, ClientIP: clientB.Addr()})

	// Client A floods 100 packets at the same instant (> global burst of 40).
	admittedA := 0
	for range 100 {
		if resp := srv.Handle(now, reqA, clientA, 1); len(resp) > 0 {
			admittedA++
		}
	}
	if admittedA != 8 {
		t.Fatalf("client A admitted = %d, want 8 (4 * RatePerClient)", admittedA)
	}

	// Client B must still be admitted because Client A's 92 per-client-denied
	// requests must NOT have drained the global token bucket.
	admittedB := 0
	for range 8 {
		if resp := srv.Handle(now, reqB, clientB, 1); len(resp) > 0 {
			admittedB++
		}
	}
	if admittedB != 8 {
		t.Fatalf("client B admitted = %d, want 8 (global bucket was poisoned by client A flood)", admittedB)
	}
}

func TestGlobalAggregateCapStillEnforcedAcrossManyClients20012(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	be := newFakeBackend()
	cfg := DefaultConfig()
	cfg.RatePerClient = 4 // burst = 16
	cfg.RateGlobal = 5    // burst = 20
	srv := New(cfg, be, now)

	// 30 distinct clients each send 1 request (well within per-client burst 16).
	// Aggregate global burst of 20 must still cap total admitted requests to 20.
	admitted := 0
	for i := 1; i <= 30; i++ {
		ip := netip.AddrFrom4([4]byte{10, 0, 2, byte(i)})
		be.subs[ip] = Subscriber{Rule: "r1", Pool: "p1", VRF: 0}
		src := netip.AddrPortFrom(ip, 5350)
		pkt := EncodeRequest(&Request{Version: Version, Opcode: OpAnnounce, ClientIP: ip})
		if resp := srv.Handle(now, pkt, src, 1); len(resp) > 0 {
			admitted++
		}
	}
	if admitted != 20 {
		t.Fatalf("admitted across 30 clients = %d, want 20 (global burst cap)", admitted)
	}
}

func TestDisabledLimitersAndClientTableBound20012(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	be := newFakeBackend()

	// Per-client disabled, global active.
	cfg := DefaultConfig()
	cfg.RatePerClient = 0
	cfg.RateGlobal = 2 // burst = 8
	srv := New(cfg, be, now)
	client := netip.MustParseAddrPort("100.64.0.10:5350")
	pkt := EncodeRequest(&Request{Version: Version, Opcode: OpAnnounce, ClientIP: client.Addr()})
	admitted := 0
	for range 20 {
		if resp := srv.Handle(now, pkt, client, 1); len(resp) > 0 {
			admitted++
		}
	}
	if admitted != 8 {
		t.Fatalf("per-client disabled global cap admitted = %d, want 8", admitted)
	}

	// Global disabled, per-client active.
	cfg2 := DefaultConfig()
	cfg2.RatePerClient = 2 // burst = 8
	cfg2.RateGlobal = 0
	srv2 := New(cfg2, be, now)
	admitted = 0
	for range 20 {
		if resp := srv2.Handle(now, pkt, client, 1); len(resp) > 0 {
			admitted++
		}
	}
	if admitted != 8 {
		t.Fatalf("global disabled per-client cap admitted = %d, want 8", admitted)
	}
}
