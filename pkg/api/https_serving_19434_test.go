package api

import (
	"net/http"
	"testing"
)

// TestHTTPSServingHonorsDesiredAddrFloor19434 pins the #19434 desired-address
// floor in Server.HTTPSServing: when tlsDesiredConfigured is true and
// len(httpsDesiredAddrs) exceeds len(httpsServers) (e.g., NewServer broke out
// of dual-stack HTTPS cert planning after planning only the first family),
// HTTPSServing MUST return false even though every planned template leg is
// serving.
//
// FAIL-ON-REVERT: remove the httpsDesiredAddrs floor in HTTPSServing and
// legsAllServing(s.httpsLegs, len(s.httpsServers)) returns true on the 1-of-2
// case below.
func TestHTTPSServingHonorsDesiredAddrFloor19434(t *testing.T) {
	ln0 := newStubLn()
	t.Cleanup(func() { _ = ln0.Close() })
	srv0 := &http.Server{Addr: "10.0.0.1:443"}
	leg0 := &listenerLeg{srv: srv0, ln: ln0}

	s := &Server{
		httpsServers:      []*http.Server{srv0},
		httpsLegs:         []*listenerLeg{leg0},
		httpsDesiredAddrs: []string{"10.0.0.1:443", "[2001:db8::1]:443"},
	}
	s.tlsDesiredConfigured.Store(true)

	if s.HTTPSServing() {
		t.Fatal("HTTPSServing = true with 1/2 desired HTTPS legs serving; must be false when len(httpsDesiredAddrs) > len(httpsServers) (#19434)")
	}

	// Control: once httpsDesiredAddrs matches the 1 serving leg, HTTPSServing is true.
	s.lifeMu.Lock()
	s.httpsDesiredAddrs = []string{"10.0.0.1:443"}
	s.lifeMu.Unlock()
	if !s.HTTPSServing() {
		t.Fatal("HTTPSServing = false when all desired HTTPS legs are serving")
	}
}

// TestServingHTTPSBindingsPreservesSlotIndex19434 pins that
// Server.ServingHTTPSBindings records each live leg's positional slot index
// even when earlier slots are nil holes (failed binds), so callers can align
// retained legs to their dual-stack family slot without cross-family theft.
func TestServingHTTPSBindingsPreservesSlotIndex19434(t *testing.T) {
	ln1 := newStubLn()
	t.Cleanup(func() { _ = ln1.Close() })
	srv1 := &http.Server{Addr: "[2001:db8::1]:443"}
	leg1 := &listenerLeg{srv: srv1, ln: ln1}

	s := &Server{
		httpsLegs: []*listenerLeg{nil, leg1},
	}

	got := s.ServingHTTPSBindings()
	if len(got) != 1 {
		t.Fatalf("ServingHTTPSBindings = %+v, want 1 entry", got)
	}
	if got[0].Slot != 1 || got[0].Requested != "[2001:db8::1]:443" || got[0].Bound != ln1.Addr().String() {
		t.Fatalf("ServingHTTPSBindings[0] = %+v, want Slot=1 Requested=[2001:db8::1]:443 Bound=%q", got[0], ln1.Addr().String())
	}
}
