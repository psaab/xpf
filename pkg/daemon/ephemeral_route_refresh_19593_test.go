package daemon

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/coalesce"
	"github.com/psaab/xpf/pkg/routing"
)

// TestEphemeralRIBOnChangeMarksRouteListenerImmediately19593 proves that
// attachRoutingManagerCallbacks wires EphemeralRIB.SetOnChange to the daemon's
// route-listener coalescer so helper FIB snapshots converge on add,
// replacement, and expiry without waiting for a config commit or debounce
// window, while skipping shutdown teardown noise.
//
// RED on revert: removing the SetOnChange wiring in attachRoutingManagerCallbacks
// leaves actuations at 0 after ephemeral route add/replace/expire.
func TestEphemeralRIBOnChangeMarksRouteListenerImmediately19593(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	getNow := func() time.Time { return now }

	var actuations atomic.Int32
	loop := coalesce.New(func(context.Context) bool {
		actuations.Add(1)
		return true
	})
	loop.SetClock(getNow)
	loop.SetTimings(time.Second, 3*time.Second)

	d := &Daemon{}
	d.setRouteListenerLoop(loop)

	rib := routing.NewEphemeralRIB(routing.EphemeralRIBOptions{
		MinTTL: time.Second,
		MaxTTL: time.Hour,
		Now:    getNow,
	})
	rm := routing.NewManagerWithEphemeralRIBForTest(rib, nil)
	d.attachRoutingManagerCallbacks(rm)

	if _, err := rib.RegisterSource("anycast", 120, 10*time.Second); err != nil {
		t.Fatalf("RegisterSource: %v", err)
	}
	if _, err := rib.UpsertRoutes("anycast", []routing.EphemeralRoute{{
		Prefix:   netip.MustParsePrefix("198.51.100.10/32"),
		NextHops: []routing.EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.2")}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes: %v", err)
	}

	// MarkImmediately bypasses the 1s debounce, so Tick at the same timestamp
	// actuates immediately.
	loop.Tick(context.Background())
	if got := actuations.Load(); got != 1 {
		t.Fatalf("actuations after add = %d, want 1", got)
	}

	// Replacement past throttle triggers another immediate republish.
	now = now.Add(4 * time.Second)
	if _, err := rib.UpsertRoutes("anycast", []routing.EphemeralRoute{{
		Prefix:   netip.MustParsePrefix("198.51.100.10/32"),
		NextHops: []routing.EphemeralNextHop{{Address: netip.MustParseAddr("10.0.0.3")}},
	}}); err != nil {
		t.Fatalf("UpsertRoutes replace: %v", err)
	}
	loop.Tick(context.Background())
	if got := actuations.Load(); got != 2 {
		t.Fatalf("actuations after replace = %d, want 2", got)
	}

	// Expiry triggers withdrawal republish.
	now = now.Add(15 * time.Second)
	expired := rib.ExpireNow(now)
	if len(expired) != 1 || expired[0] != "anycast" {
		t.Fatalf("ExpireNow = %v, want [anycast]", expired)
	}
	loop.Tick(context.Background())
	if got := actuations.Load(); got != 3 {
		t.Fatalf("actuations after expire = %d, want 3", got)
	}

	// Shutdown Close() must NOT spuriously mark the route listener.
	now = now.Add(4 * time.Second)
	if _, err := rib.RegisterSource("shut-test", 120, 10*time.Second); err != nil {
		t.Fatalf("RegisterSource shut-test: %v", err)
	}
	if _, err := rib.UpsertRoutes("shut-test", []routing.EphemeralRoute{{
		Prefix:  netip.MustParsePrefix("198.51.100.99/32"),
		Discard: true,
	}}); err != nil {
		t.Fatalf("UpsertRoutes shut-test: %v", err)
	}
	loop.Tick(context.Background())
	beforeClose := actuations.Load()

	now = now.Add(4 * time.Second)
	rib.Close()
	loop.Tick(context.Background())
	if got := actuations.Load(); got != beforeClose {
		t.Fatalf("Close() triggered unexpected route listener actuation: before=%d after=%d", beforeClose, got)
	}
}
