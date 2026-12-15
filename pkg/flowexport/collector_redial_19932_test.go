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

// TestCollectorRedial_ClockSkewAcrossLoop1DoesNotWriteStaleSocket19932 pins
// #19932's Loop 1 -> Loop 2 clock-skew race: when collector 0 is parked stale
// inside backoff at Loop 1 entry, and collector 1's Loop 1 redial takes longer
// than collector 0's remaining backoff, Loop 2 MUST NOT write to collector 0's
// retired-source socket (using the shared fanoutNow timestamp and c.stale gate),
// and collector 0 must recover via redial on the next due flush.
func TestCollectorRedial_ClockSkewAcrossLoop1DoesNotWriteStaleSocket19932(t *testing.T) {
	origProbe := unhealthyProbeInterval
	unhealthyProbeInterval = 30 * time.Second
	t.Cleanup(func() { unhealthyProbeInterval = origProbe })
	origGrace := staleSourceGrace
	staleSourceGrace = 0
	t.Cleanup(func() { staleSourceGrace = origGrace })

	withLocalAddrs(t, assignedAddrs("192.0.2.2"))

	staleConn0 := &renumberConn{local: "192.0.2.1:40001"}
	staleConn0.setErr(errors.New("write udp 192.0.2.1:40001->192.0.2.90:2055: sendto: cannot assign requested address"))
	replConn0 := &renumberConn{local: "192.0.2.2:40002"}

	staleConn1 := &renumberConn{local: "192.0.2.1:40011"}
	replConn1 := &renumberConn{local: "192.0.2.2:40012"}

	var dials0, dials1 atomic.Int64
	origCtx := dialUDPContext
	dialUDPContext = func(_ context.Context, _ string, _ *net.UDPAddr, address string) (net.Conn, error) {
		switch address {
		case "192.0.2.90:2055":
			dials0.Add(1)
			return replConn0, nil
		case "192.0.2.91:2055":
			dials1.Add(1)
			// Exceed collector 0's remaining backoff while Loop 1 is still running.
			time.Sleep(60 * time.Millisecond)
			return replConn1, nil
		default:
			return nil, errors.New("unexpected collector " + address)
		}
	}
	t.Cleanup(func() { dialUDPContext = origCtx })

	cc := &collectorConns{
		conns: []*collectorConn{
			{
				addr:        "192.0.2.90:2055",
				conn:        staleConn0,
				healthy:     false,
				stale:       true,
				lastError:   "dial failed",
				nextRetryAt: time.Now().Add(30 * time.Millisecond),
			},
			{
				addr:    "192.0.2.91:2055",
				conn:    staleConn1,
				healthy: true,
			},
		},
	}
	defer cc.close()

	// Flush 1: collector 0 is inside backoff at Loop 1 entry; collector 1 redials
	// for 60ms (crossing collector 0's 30ms nextRetryAt). Loop 2 must STILL skip
	// collector 0 (0 writes to staleConn0) while delivering collector 1 on replConn1.
	outcomes1 := cc.writeAllDetailed([]byte("pkt1"), "send")
	if len(outcomes1) != 2 {
		t.Fatalf("outcomes1 len = %d, want 2", len(outcomes1))
	}
	if !outcomes1[0].skipped {
		t.Fatalf("collector 0 outcome1 = %+v, want skipped during clock-skew flush", outcomes1[0])
	}
	if !outcomes1[1].sent {
		t.Fatalf("collector 1 outcome1 = %+v, want sent", outcomes1[1])
	}
	if got := staleConn0.writes.Load(); got != 0 {
		t.Fatalf("retired-source staleConn0 received %d write(s) across Loop 1->Loop 2 clock skew, want 0 (#19932)", got)
	}
	if got := dials0.Load(); got != 0 {
		t.Fatalf("collector 0 dialed %d times inside backoff, want 0", got)
	}
	if got := dials1.Load(); got != 1 || replConn1.writes.Load() != 1 {
		t.Fatalf("collector 1 dials=%d replWrites=%d, want 1/1", dials1.Load(), replConn1.writes.Load())
	}

	// Flush 2: collector 0's backoff has expired at Loop 1 entry -> redials onto
	// replConn0, closes staleConn0 with 0 writes, and delivers on replConn0.
	outcomes2 := cc.writeAllDetailed([]byte("pkt2"), "send")
	if !outcomes2[0].sent {
		t.Fatalf("collector 0 outcome2 = %+v, want sent after due stale recovery", outcomes2[0])
	}
	if got := dials0.Load(); got != 1 {
		t.Fatalf("collector 0 recovery dials = %d, want 1", got)
	}
	if !staleConn0.closed.Load() || staleConn0.writes.Load() != 0 {
		t.Fatalf("staleConn0 closed=%v writes=%d, want closed=true writes=0", staleConn0.closed.Load(), staleConn0.writes.Load())
	}
	if got := replConn0.writes.Load(); got != 1 {
		t.Fatalf("replConn0 writes = %d, want 1", got)
	}
	if h := cc.health(); len(h) != 2 || !h[0].Healthy || !h[1].Healthy {
		t.Fatalf("health after recovery = %+v, want both healthy", h)
	}
}
