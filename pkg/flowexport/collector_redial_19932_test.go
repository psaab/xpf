package flowexport

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// TestCollectorRedial_ParkedStaleFailingOldSocketRecovers19932 pins #19932:
// when a healthy socket's source is renumbered away and the initial replacement
// dial fails, the collector parks unhealthy+stale. If the old socket continues
// failing writes (e.g. IPv4 EADDRNOTAVAIL), expiring the backoff MUST trigger a
// fresh replacement dial BEFORE writing, install the new socket, close the old
// retired-source socket, and deliver on the new socket — even while inside
// staleSourceGrace.
func TestCollectorRedial_ParkedStaleFailingOldSocketRecovers19932(t *testing.T) {
	origProbe := unhealthyProbeInterval
	unhealthyProbeInterval = 30 * time.Second
	t.Cleanup(func() { unhealthyProbeInterval = origProbe })
	// Deliberately keep default staleSourceGrace (2m) to verify known-stale
	// backoff recovery is not suppressed by staleSourceGrace.

	withLocalAddrs(t, assignedAddrs("192.0.2.2"))

	var dialCount atomic.Int64
	var dialErr atomic.Value
	dialErr.Store(errBox{err: errors.New("dial collector 192.0.2.99:2055: network is unreachable")})

	first := &renumberConn{local: "192.0.2.1:40001"}
	first.setErr(errors.New("write udp 192.0.2.1:40001->192.0.2.99:2055: sendto: cannot assign requested address"))
	second := &renumberConn{local: "192.0.2.2:40002"}

	origCtx := dialUDPContext
	origResolved := dialUDPResolvedContext
	origResolve := resolveUDPAddrContext
	dialUDPContext = func(_ context.Context, _ string, _ *net.UDPAddr, _ string) (net.Conn, error) {
		n := dialCount.Add(1)
		if n == 1 {
			return first, nil
		}
		if box, _ := dialErr.Load().(errBox); box.err != nil {
			return nil, box.err
		}
		return second, nil
	}
	dialUDPResolvedContext = func(ctx context.Context, network string, laddr, raddr *net.UDPAddr) (net.Conn, error) {
		return dialUDPContext(ctx, network, laddr, raddr.String())
	}
	resolveUDPAddrContext = func(_ context.Context, _, address string) (*net.UDPAddr, error) {
		return net.ResolveUDPAddr("udp", address)
	}
	t.Cleanup(func() {
		dialUDPContext, dialUDPResolvedContext, resolveUDPAddrContext = origCtx, origResolved, origResolve
	})

	cc, err := dialCollectors([]CollectorConfig{{Address: "192.0.2.99:2055"}})
	if err != nil {
		t.Fatalf("dialCollectors: %v", err)
	}
	defer cc.close()

	// 1. Stale canary redial fails -> parks unhealthy + stale without writing old socket.
	if ok := cc.writeAll([]byte("a"), "send"); ok {
		t.Fatal("writeAll = true on failed replacement dial, want false")
	}
	if got := dialCount.Load(); got != 2 {
		t.Fatalf("dialCount after initial stale failure = %d, want 2", got)
	}
	if got := first.writes.Load(); got != 0 {
		t.Fatalf("retired-source first conn writes = %d, want 0", got)
	}

	// 2. Inside backoff window: no dial spin and no writes to the dead socket.
	cc.writeAll([]byte("b"), "send")
	cc.writeAll([]byte("c"), "send")
	if got := dialCount.Load(); got != 2 {
		t.Fatalf("dialCount spun inside backoff = %d, want 2", got)
	}
	if got := first.writes.Load(); got != 0 {
		t.Fatalf("retired-source first conn writes inside backoff = %d, want 0", got)
	}

	// 3. Replacement address becomes usable and backoff expires.
	dialErr.Store(errBox{})
	cc.conns[0].mu.Lock()
	cc.conns[0].nextRetryAt = time.Now().Add(-time.Second)
	cc.conns[0].mu.Unlock()

	if ok := cc.writeAll([]byte("d"), "send"); !ok {
		t.Fatal("writeAll = false after backoff expiry; parked stale exporter failed to redial onto live source (#19932)")
	}
	if got := dialCount.Load(); got != 3 {
		t.Fatalf("dialCount after recovery = %d, want 3 (build + failed redial + recovery redial)", got)
	}
	if !first.closed.Load() {
		t.Fatal("retired-source first conn was not closed on recovery swap")
	}
	if got := first.writes.Load(); got != 0 {
		t.Fatalf("retired-source first conn writes after recovery = %d, want 0 (must redial before writing)", got)
	}
	if got := second.writes.Load(); got != 1 {
		t.Fatalf("replacement second conn writes = %d, want 1", got)
	}
	if h := cc.health(); len(h) != 1 || !h[0].Healthy {
		t.Fatalf("health after recovery = %+v, want Healthy=true", h)
	}
}

// TestCollectorRedial_WriteFailureFailedRedialRecoversAfterBackoff19932 pins
// the write-failure leg of #19932: if renumbering happens between preflight
// and Write, causing the write-failure redial to fail, the collector must be
// marked stale so the next due probe redials onto the replacement socket.
func TestCollectorRedial_WriteFailureFailedRedialRecoversAfterBackoff19932(t *testing.T) {
	origProbe := unhealthyProbeInterval
	unhealthyProbeInterval = 30 * time.Second
	t.Cleanup(func() { unhealthyProbeInterval = origProbe })
	origGrace := staleSourceGrace
	staleSourceGrace = 0
	t.Cleanup(func() { staleSourceGrace = origGrace })

	var addrCalls atomic.Int64
	withLocalAddrs(t, func() ([]net.Addr, error) {
		if addrCalls.Add(1) == 1 {
			return assignedAddrs("192.0.2.1")()
		}
		return assignedAddrs("192.0.2.2")()
	})

	var dialCount atomic.Int64
	var dialErr atomic.Value
	dialErr.Store(errBox{err: errors.New("temporary dial failure")})
	first := &renumberConn{local: "192.0.2.1:40001"}
	first.setErr(errors.New("sendto: cannot assign requested address"))
	second := &renumberConn{local: "192.0.2.2:40002"}

	origCtx := dialUDPContext
	dialUDPContext = func(_ context.Context, _ string, _ *net.UDPAddr, _ string) (net.Conn, error) {
		n := dialCount.Add(1)
		if n == 1 {
			return first, nil
		}
		if box, _ := dialErr.Load().(errBox); box.err != nil {
			return nil, box.err
		}
		return second, nil
	}
	t.Cleanup(func() { dialUDPContext = origCtx })

	cc, err := dialCollectors([]CollectorConfig{{Address: "192.0.2.99:2055"}})
	if err != nil {
		t.Fatalf("dialCollectors: %v", err)
	}
	defer cc.close()

	// Preflight sees 192.0.2.1 assigned; Write fails; fresh check sees 192.0.2.2; redial fails.
	if ok := cc.writeAll([]byte("a"), "send"); ok {
		t.Fatal("writeAll = true on failed write-path redial, want false")
	}
	if got := dialCount.Load(); got != 2 {
		t.Fatalf("dialCount = %d, want 2", got)
	}

	// Expire backoff and allow replacement dial to succeed.
	dialErr.Store(errBox{})
	cc.conns[0].mu.Lock()
	cc.conns[0].nextRetryAt = time.Now().Add(-time.Second)
	cc.conns[0].mu.Unlock()

	if ok := cc.writeAll([]byte("b"), "send"); !ok {
		t.Fatal("writeAll = false after backoff expiry on write-failure stale recovery")
	}
	if got := dialCount.Load(); got != 3 {
		t.Fatalf("dialCount = %d, want 3", got)
	}
	if got := second.writes.Load(); got != 1 {
		t.Fatalf("second conn writes = %d, want 1", got)
	}
}

// TestCollectorRedial_OrdinaryFailureLiveSourceDoesNotRedialAfterBackoff19932
// is the control for #19932: an ordinary write failure whose source remains
// assigned must probe the existing socket after backoff without dialing.
func TestCollectorRedial_OrdinaryFailureLiveSourceDoesNotRedialAfterBackoff19932(t *testing.T) {
	origProbe := unhealthyProbeInterval
	unhealthyProbeInterval = 30 * time.Second
	t.Cleanup(func() { unhealthyProbeInterval = origProbe })
	origGrace := staleSourceGrace
	staleSourceGrace = 0
	t.Cleanup(func() { staleSourceGrace = origGrace })

	withLocalAddrs(t, assignedAddrs("192.0.2.1"))
	dials, made := withDialSeams15073(t, []string{"192.0.2.1:40001", "192.0.2.2:40002"})

	cc, err := dialCollectors([]CollectorConfig{{Address: "192.0.2.99:2055"}})
	if err != nil {
		t.Fatalf("dialCollectors: %v", err)
	}
	defer cc.close()

	first := made()[0]
	first.setErr(errors.New("write udp: connection refused"))
	if ok := cc.writeAll([]byte("a"), "send"); ok {
		t.Fatal("writeAll = true on refused write, want false")
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials after ordinary failure = %d, want 1", got)
	}

	// Expire backoff and clear destination error: must recover via write probe, no redial.
	first.setErr(nil)
	cc.conns[0].mu.Lock()
	cc.conns[0].nextRetryAt = time.Now().Add(-time.Second)
	cc.conns[0].mu.Unlock()

	if ok := cc.writeAll([]byte("b"), "send"); !ok {
		t.Fatal("writeAll = false after ordinary recovery, want true")
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("dials after ordinary recovery = %d, want 1 (no redial when source remains assigned)", got)
	}
	if got := first.writes.Load(); got != 2 {
		t.Fatalf("first conn writes = %d, want 2", got)
	}
}
