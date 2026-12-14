package bmp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/forwarding"
)

func TestStaleExpiryMeasuredFromDisconnectNotLastPublish19649(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	const (
		settle = 2 * time.Second
		expiry = 5 * time.Minute
	)
	tr := NewTracker(settle, expiry, 100)

	// Publish a quiet RIB at t0+2s.
	tr.Connected(t0)
	tr.PeerUp(t0)
	tr.Route(netip.MustParsePrefix("203.0.113.0/24"), 0b01, false, t0)
	if !tr.Tick(t0.Add(settle)) {
		t.Fatal("expected initial settle publish")
	}
	if tr.State() != forwarding.EligFresh {
		t.Fatalf("state after settle = %v, want fresh", tr.State())
	}

	// Feed stays healthy and quiet for 10 minutes (> 5m expiry).
	if tr.Tick(t0.Add(10 * time.Minute)) {
		t.Fatal("quiet healthy feed should not change state on tick")
	}
	if tr.State() != forwarding.EligFresh {
		t.Fatalf("state during quiet healthy feed = %v, want fresh", tr.State())
	}

	// Disconnect at t0+10m: must receive the full 5m post-disconnect grace window.
	discAt := t0.Add(10 * time.Minute)
	tr.Disconnected(discAt)
	if tr.State() != forwarding.EligStale {
		t.Fatalf("state after disconnect = %v, want stale", tr.State())
	}

	// Immediate next tick (250ms later) and 4m59s after disconnect must stay STALE.
	if tr.Tick(discAt.Add(250 * time.Millisecond)) {
		t.Fatal("quiet RIB expired immediately after disconnect instead of honoring post-disconnect window")
	}
	if tr.State() != forwarding.EligStale {
		t.Fatalf("state at disconnect+250ms = %v, want stale", tr.State())
	}

	// An incomplete/failed reconnect midway through the grace window MUST NOT
	// restart or extend the stale deadline.
	tr.Connected(discAt.Add(2 * time.Minute))
	tr.PeerUp(discAt.Add(2 * time.Minute))
	tr.Route(netip.MustParsePrefix("198.51.100.0/24"), 0b01, false, discAt.Add(2*time.Minute))
	tr.Disconnected(discAt.Add(2*time.Minute + 30*time.Second))

	if tr.Tick(discAt.Add(expiry - time.Second)) {
		t.Fatal("RIB expired before disconnect+expiry")
	}
	if tr.State() != forwarding.EligStale || tr.Table().LookupAddr(netip.MustParseAddr("203.0.113.1")) != 0b01 {
		t.Fatalf("RIB must remain usable until disconnect+expiry (state=%v)", tr.State())
	}

	// At exactly disconnect+expiry (5m after the first disconnect, NOT 5m after
	// the failed reconnect), expiry MUST fire.
	if !tr.Tick(discAt.Add(expiry)) {
		t.Fatal("expected stale RIB to expire at first disconnect + expiry")
	}
	if tr.State() != forwarding.EligExpired {
		t.Fatalf("state at disconnect+expiry = %v, want expired", tr.State())
	}
	if tr.Table().LookupAddr(netip.MustParseAddr("203.0.113.1")) != 0 {
		t.Fatal("expired table must be empty")
	}
}

func TestStaleClockResetsOnlyAfterFreshSettledPublishAndPreservesAcrossAdopt19649(t *testing.T) {
	t0 := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	const (
		settle = 2 * time.Second
		expiry = 5 * time.Minute
	)
	tr := NewTracker(settle, expiry, 100)
	tr.Connected(t0)
	tr.PeerUp(t0)
	tr.Route(netip.MustParsePrefix("203.0.113.0/24"), 0b01, false, t0)
	if !tr.Tick(t0.Add(settle)) {
		t.Fatal("expected initial settle")
	}

	// Disconnect after 10m quiet, then adopt into a restarted tracker.
	discAt := t0.Add(10 * time.Minute)
	tr.Disconnected(discAt)
	snap := tr.Snapshot()
	if !snap.StaleSince.Equal(discAt) {
		t.Fatalf("Snapshot.StaleSince = %v, want %v", snap.StaleSince, discAt)
	}

	tr2 := NewTracker(settle, expiry, 100)
	tr2.AdoptWithStaleSince(snap.Table, snap.CompletedAt, snap.StaleSince)
	if tr2.Tick(discAt.Add(expiry - time.Second)) {
		t.Fatal("adopted tracker expired early")
	}

	// Complete a fresh settled reconnect before expiry -> resets staleSince.
	recAt := discAt.Add(3 * time.Minute)
	tr2.Connected(recAt)
	tr2.PeerUp(recAt)
	tr2.Route(netip.MustParsePrefix("203.0.113.0/24"), 0b01, false, recAt)
	if !tr2.Tick(recAt.Add(settle)) {
		t.Fatal("expected settled republish")
	}
	if tr2.State() != forwarding.EligFresh {
		t.Fatalf("state after settled reconnect = %v, want fresh", tr2.State())
	}

	// A later disconnect after another 10m quiet gets a brand-new 5m window.
	disc2 := recAt.Add(10 * time.Minute)
	tr2.Disconnected(disc2)
	if tr2.Tick(disc2.Add(expiry - time.Second)) {
		t.Fatal("second disconnect expired early")
	}
	if !tr2.Tick(disc2.Add(expiry)) || tr2.State() != forwarding.EligExpired {
		t.Fatalf("second disconnect failed to expire at disc2+expiry (state=%v)", tr2.State())
	}
}
