package grpcapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"golang.org/x/net/http2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// #16478 decisive regression: hold preface-only (pre-auth) connections past
// the fabric bound -> excess must be refused/closed immediately with a
// counted refusal, the held count must stay capped, and an authenticated
// peer must still connect during the flood.
//
// This drives the REAL path: NewServer (gate installed) ->
// fabricBoundListener -> buildFabricServer -> serveUntilDone over a real
// TCP listener, with the production limits shrunk through the same vars
// production reads (restored via cleanup). Holding connections are REAL
// HTTP/2 connections that completed the handshake (preface + SETTINGS via
// x/net/http2 Transport) and then send no RPC, so the interceptors never
// run — exactly the attack shape. The flood dials from 127.0.0.2
// (non-peer) while the authenticated peer is a real production dialPeer
// call (PSK credentials, GetStatus probe) from 127.0.0.1, which
// fabricPeerAddrFn names as the peer — so the reserve split is exercised
// end-to-end over real sockets, and pinned again with synthetic
// addresses by TestFabricGateReserveSplit16478.

// FAIL-ON-REVERT: with the gate unwrapped (fabricBoundListener passthrough)
// every holding conn is admitted by grpc.Server, FabricConnActive grows to
// the flood count, refusals stays 0, and the held-count assertions red.
// With KeepaliveParams removed, TestFabricIdleReaped16478 reds.

func fabricBoundTestServer16478(t *testing.T) *Server {
	t.Helper()
	s := NewServer("127.0.0.1:0", Config{
		Store:            newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf")),
		FabricPeerAddrFn: func() []string { return []string{"127.0.0.1"} },
	})
	s.fabricAuthKeyFn = func() []byte { return []byte(fabricTestKey) }
	return s
}

func shrinkFabricLimits16478(t *testing.T, total, reserve int) {
	t.Helper()
	origTotal, origReserve := fabricMaxConnsTotal, fabricPeerReserve
	fabricMaxConnsTotal, fabricPeerReserve = total, reserve
	t.Cleanup(func() { fabricMaxConnsTotal, fabricPeerReserve = origTotal, origReserve })
}

// holdPrefaceOnly16478 opens one TCP connection from srcIP (empty = OS
// default source) and completes the HTTP/2 client handshake (preface +
// SETTINGS), then holds it without any RPC. Distinct loopback sources
// (127.0.0.2 flood vs 127.0.0.1 peer) let one host present both the
// non-peer and peer classes to the gate.
func holdPrefaceOnly16478(t *testing.T, addr, srcIP string) (*http2.ClientConn, net.Conn) {
	t.Helper()
	d := net.Dialer{Timeout: 2 * time.Second}
	if srcIP != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(srcIP)}
	}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	tr := &http2.Transport{}
	cc, err := tr.NewClientConn(c)
	if err != nil {
		c.Close()
		t.Fatalf("http2 handshake %s: %v", addr, err)
	}
	return cc, c
}

func ccUsable16478(cc *http2.ClientConn) bool {
	if cc == nil || !cc.CanTakeNewRequest() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return cc.Ping(ctx) == nil
}

func TestFabricPreAuthFloodCappedAndPeerAdmitted16478(t *testing.T) {
	const total, reserve = 8, 2
	shrinkFabricLimits16478(t, total, reserve)
	s := fabricBoundTestServer16478(t)
	// Re-store the gate at shrunk limits with the production classifier.
	s.fabricConnGate.Store(newFabricConnGate(total, reserve, s.isFabricPeerRemote))

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s.serveUntilDone(ctx, s.buildFabricServer(), s.fabricBoundListener(lis))
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
	addr := lis.Addr().String()

	// Flood from a NON-peer source (127.0.0.2): total+6 preface-only
	// connections. Only total-reserve may be admitted; the rest are
	// refused at Accept.
	const flood = total + 6
	held := make([]*http2.ClientConn, 0, flood)
	raws := make([]net.Conn, 0, flood)
	for range flood {
		cc, raw := holdPrefaceOnly16478(t, addr, "127.0.0.2")
		held = append(held, cc)
		raws = append(raws, raw)
	}
	defer func() {
		for _, r := range raws {
			r.Close()
		}
	}()

	usable := 0
	for _, cc := range held {
		if ccUsable16478(cc) {
			usable++
		}
	}
	if want := total - reserve; usable != want {
		t.Fatalf("usable non-peer preface-only conns = %d, want %d (total %d - reserve %d)", usable, want, total, reserve)
	}
	if got, want := s.FabricConnActive(), int64(total-reserve); got != want {
		t.Fatalf("FabricConnActive = %d, want %d (held count uncapped or reserve leaked to flood)", got, want)
	}
	if got, want := s.FabricConnRefusals(), uint64(flood-(total-reserve)); got != want {
		t.Fatalf("FabricConnRefusals = %d, want %d (one per excess conn)", got, want)
	}

	// Authenticated peer still connects DURING the flood, consuming the
	// reserve: real production dialPeer (PSK + GetStatus probe) from the
	// peer source 127.0.0.1. peerFabricGRPCPort is rebound to the test
	// listener's port.
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	oldPort := peerFabricGRPCPort
	peerFabricGRPCPort = port
	t.Cleanup(func() { peerFabricGRPCPort = oldPort })
	conn, err := s.dialPeer(context.Background())
	if err != nil {
		t.Fatalf("authenticated peer dialPeer during flood: %v (reserve denied peer)", err)
	}
	defer conn.Close()
	rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer rcancel()
	if _, err := pb.NewBpfrxServiceClient(conn).GetStatus(rctx, &pb.GetStatusRequest{}); err != nil {
		t.Fatalf("authenticated peer GetStatus during flood: %v", err)
	}
	_ = conn.Close()

	// Drain the flood; slots must free exactly once per close.
	for _, r := range raws {
		r.Close()
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s.FabricConnActive() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := s.FabricConnActive(); got != 0 {
		t.Fatalf("FabricConnActive = %d after flood drain, want 0 (slot leak)", got)
	}
}

func TestFabricGateReserveSplit16478(t *testing.T) {
	// Synthetic-address unit pin for the reserve: non-peer sources stop at
	// limit-reserve even while slots remain; peer sources may consume the
	// reserve; release frees exactly one slot (double Close safe).
	peerIP := "10.99.1.2"
	g := newFabricConnGate(8, 2, func(a net.Addr) bool {
		return a != nil && fabricPeerIP(a.String()) == fabricPeerIP(peerIP)
	})
	nonPeer := &net.TCPAddr{IP: net.ParseIP("10.99.9.9"), Port: 40000}
	peer := &net.TCPAddr{IP: net.ParseIP(peerIP), Port: 40001}

	admitted := 0
	for range 8 {
		if ok, isPeer := g.tryAcquire(nonPeer); ok {
			if isPeer {
				t.Fatal("non-peer address classified as peer")
			}
			admitted++
		}
	}
	if admitted != 6 {
		t.Fatalf("non-peer admitted %d, want 6 (limit 8 - reserve 2)", admitted)
	}
	// Reserve still available to the peer.
	ok1, peer1 := g.tryAcquire(peer)
	ok2, peer2 := g.tryAcquire(peer)
	if !ok1 || !ok2 || !peer1 || !peer2 {
		t.Fatalf("peer reserve acquire = (%v,%v) (%v,%v), want all true", ok1, peer1, ok2, peer2)
	}
	if ok, _ := g.tryAcquire(peer); ok {
		t.Fatal("peer admitted past total limit 8")
	}
	if got := g.activeCount(); got != 8 {
		t.Fatalf("active = %d, want 8", got)
	}
	if got := g.peerHeld.Load(); got != 2 {
		t.Fatalf("peerHeld = %d, want 2", got)
	}
	// Release exactly once per conn even on double Close.
	c1, c2 := &fabricGatedConn{Conn: &fabricStubConn16478{remote: nonPeer}, gate: g, peer: false},
		&fabricGatedConn{Conn: &fabricStubConn16478{remote: peer}, gate: g, peer: true}
	_ = c1.Close()
	_ = c1.Close()
	if got := g.activeCount(); got != 7 {
		t.Fatalf("active after double Close = %d, want 7 (exactly-once release)", got)
	}
	_ = c2.Close()
	if got := g.activeCount(); got != 6 {
		t.Fatalf("active after peer Close = %d, want 6", got)
	}
	if got := g.peerHeld.Load(); got != 1 {
		t.Fatalf("peerHeld after one peer Close = %d, want 1", got)
	}

	// Single-evaluation classification pin (#19347): toggling isPeer between
	// Accept and Close must not drift peerHeld.
	var dynamicPeer atomic.Bool
	dynamicPeer.Store(true)
	dg := newFabricConnGate(2, 1, func(net.Addr) bool { return dynamicPeer.Load() })
	dl := &fabricBoundedListener{
		Listener: &fabricStubListener19347{conn: &fabricStubConn16478{remote: peer}},
		gate:     dg,
	}
	accDyn, err := dl.Accept()
	if err != nil {
		t.Fatalf("dynamic Accept: %v", err)
	}
	if got := dg.peerHeld.Load(); got != 1 {
		t.Fatalf("dynamic peerHeld after Accept = %d, want 1", got)
	}
	dynamicPeer.Store(false)
	_ = accDyn.Close()
	if got := dg.peerHeld.Load(); got != 0 {
		t.Fatalf("dynamic peerHeld after Close with toggled isPeer = %d, want 0 (drift)", got)
	}
	if got := dg.activeCount(); got != 0 {
		t.Fatalf("dynamic active after Close = %d, want 0", got)
	}
}

// TestFabricConnGateRejectsInvalidReserve17687 pins the reserve as a
// required, bounded partition: zero disables peer recovery capacity,
// negative values over-admit non-peer sources, and values above the total
// make the non-peer limit negative.
//
// FAIL-ON-REVERT: the old constructor accepted every invalid shape below.
func TestFabricConnGateRejectsInvalidReserve17687(t *testing.T) {
	for _, tc := range []struct {
		name           string
		limit, reserve int
	}{
		{name: "zero", limit: 4, reserve: 0},
		{name: "negative", limit: 4, reserve: -1},
		{name: "above-total", limit: 4, reserve: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("newFabricConnGate(%d, %d) did not reject invalid reserve", tc.limit, tc.reserve)
				}
			}()
			_ = newFabricConnGate(tc.limit, tc.reserve, nil)
		})
	}
	// In-package struct literals can bypass the constructor; a positive
	// total isolates the reserve check from the global-cap check.
	for _, tc := range []struct {
		name           string
		limit, reserve int
	}{
		{name: "zero", limit: 4, reserve: 0},
		{name: "negative", limit: 4, reserve: -1},
	} {
		t.Run("bypass-"+tc.name, func(t *testing.T) {
			bypass := &fabricConnGate{limit: tc.limit, reserve: tc.reserve}
			if ok, _ := bypass.tryAcquire(&net.TCPAddr{IP: net.ParseIP("192.0.2.1")}); ok {
				t.Fatalf("invalid direct gate (limit=%d reserve=%d) admitted a non-peer", tc.limit, tc.reserve)
			}
			if got := bypass.activeCount(); got != 0 {
				t.Fatalf("active = %d after invalid-gate refusal, want 0", got)
			}
		})
	}

	// A positive reserve within the total remains usable for non-peer traffic.
	g := newFabricConnGate(2, 1, nil)
	nonPeer := &net.TCPAddr{IP: net.ParseIP("192.0.2.1"), Port: 40000}
	if ok, _ := g.tryAcquire(nonPeer); !ok {
		t.Fatal("valid (2, 1) gate refused its one non-peer slot")
	}
	if ok, _ := g.tryAcquire(nonPeer); ok {
		t.Fatal("valid (2, 1) gate admitted a non-peer into the reserved slot")
	}
	g.release(false)
}

type fabricStubConn16478 struct{ remote net.Addr }

func (c *fabricStubConn16478) Read([]byte) (int, error)         { return 0, errors.New("stub") }
func (c *fabricStubConn16478) Write(b []byte) (int, error)      { return len(b), nil }
func (c *fabricStubConn16478) Close() error                     { return nil }
func (c *fabricStubConn16478) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *fabricStubConn16478) RemoteAddr() net.Addr             { return c.remote }
func (c *fabricStubConn16478) SetDeadline(time.Time) error      { return nil }
func (c *fabricStubConn16478) SetReadDeadline(time.Time) error  { return nil }
func (c *fabricStubConn16478) SetWriteDeadline(time.Time) error { return nil }

// fabricStubListener19347 returns one conn or synthetic error from Accept.
type fabricStubListener19347 struct {
	conn net.Conn
	err  error
}

func (l *fabricStubListener19347) Accept() (net.Conn, error) {
	if l.err != nil {
		return nil, l.err
	}
	return l.conn, nil
}
func (l *fabricStubListener19347) Close() error   { return nil }
func (l *fabricStubListener19347) Addr() net.Addr { return &net.TCPAddr{} }

// acceptErrorObserverListener19347 wraps a bounded listener passed into
// grpc.Server.Serve to structurally verify that Accept never surfaces a
// Temporary() or unexpected non-shutdown error (which would trigger grpc-go's
// 5ms->1s tempDelay accept backoff) while serving under refusal floods (#8218).
type acceptErrorObserverListener19347 struct {
	net.Listener
	shuttingDown atomic.Bool
	acceptErrors atomic.Int64
	tempErrors   atomic.Int64
}

func (l *acceptErrorObserverListener19347) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil && !l.shuttingDown.Load() && !errors.Is(err, net.ErrClosed) {
		l.acceptErrors.Add(1)
		var ne net.Error
		if errors.As(err, &ne) && ne.Temporary() {
			l.tempErrors.Add(1)
		}
	}
	return c, err
}

func assertRefusedClose19347(t *testing.T, c net.Conn, label string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, rerr := c.Read(make([]byte, 1))
	_ = c.Close()
	if n > 0 || rerr == nil || errors.Is(rerr, os.ErrDeadlineExceeded) {
		t.Fatalf("%s: refused conn not closed server-side (n=%d err=%v)", label, n, rerr)
	}
}

func waitUntilFabric19347(timeout time.Duration, pred func() bool) bool {
	if pred() {
		return true
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
		if pred() {
			return true
		}
	}
	return pred()
}

func dialFromIP19347(t *testing.T, addr, srcIP string) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: 2 * time.Second}
	if srcIP != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(srcIP)}
	}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("dial %s from %s: %v", addr, srcIP, err)
	}
	return c
}

func TestFabricBoundedListenerRefusalLoopsInternally16478(t *testing.T) {
	// Serve-loop contract (#19347): refused connections are closed and counted
	// INSIDE fabricBoundedListener.Accept without returning a Temporary()
	// net.Error to grpc.Server.Serve (which would otherwise sleep 5ms->1s per
	// refusal and starve the peer's reserved slots). Real listener errors
	// (both non-closed OS errors and net.ErrClosed on shutdown) still propagate
	// immediately without looping or incrementing refusals.
	//
	// FAIL-ON-REVERT: returning fabricTemporaryAcceptError makes the single
	// Accept call below return early on the first refused non-peer dial
	// instead of continuing to admit the subsequent peer dial.
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var bgWG sync.WaitGroup
	t.Cleanup(func() {
		_ = inner.Close()
		bgWG.Wait()
	})

	// Also pin nil-addr safety in noteRefusal on a fresh gate.
	nilAddrGate := newFabricConnGate(2, 1, nil)
	nilAddrGate.noteRefusal(nil)
	if got := nilAddrGate.refusalsCount(); got != 1 {
		t.Fatalf("noteRefusal(nil) count = %d, want 1", got)
	}

	// Non-closed listener error propagates immediately without looping or
	// counting as a gate refusal.
	errSynth := errors.New("synthetic accept failure")
	synthGate := newFabricConnGate(2, 1, nil)
	synthBL := &fabricBoundedListener{
		Listener: &fabricStubListener19347{err: errSynth},
		gate:     synthGate,
	}
	if c, aerr := synthBL.Accept(); c != nil || !errors.Is(aerr, errSynth) {
		t.Fatalf("synthetic error Accept = (%v, %v), want (nil, %v)", c, aerr, errSynth)
	}
	if got := synthGate.refusalsCount(); got != 0 {
		t.Fatalf("synthetic error incremented refusals to %d, want 0", got)
	}

	g := newFabricConnGate(2, 1, func(a net.Addr) bool {
		return fabricRemoteIP(a) == fabricPeerIP("127.0.0.1")
	})
	bl := &fabricBoundedListener{Listener: inner, gate: g}

	// Fill the single non-peer general slot from 127.0.0.2.
	c1 := dialFromIP19347(t, inner.Addr().String(), "127.0.0.2")
	t.Cleanup(func() { _ = c1.Close() })
	accepted1, err := bl.Accept()
	if err != nil {
		t.Fatalf("first Accept: %v", err)
	}
	t.Cleanup(func() { _ = accepted1.Close() })
	if got := g.activeCount(); got != 1 {
		t.Fatalf("active after first Accept = %d, want 1", got)
	}

	// Start ONE Accept call in the background. Three excess non-peer dials
	// must all be refused and closed internally without returning from Accept,
	// and the subsequent peer dial (127.0.0.1) must be admitted by that same
	// Accept call.
	type acceptRes struct {
		c   net.Conn
		err error
	}
	resCh := make(chan acceptRes, 1)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		c, err := bl.Accept()
		resCh <- acceptRes{c: c, err: err}
	}()

	for i := range 3 {
		excess := dialFromIP19347(t, inner.Addr().String(), "127.0.0.2")
		assertRefusedClose19347(t, excess, fmt.Sprintf("excess non-peer %d", i))
		select {
		case res := <-resCh:
			if res.c != nil {
				_ = res.c.Close()
			}
			t.Fatalf("Accept returned on non-peer refusal %d (%v, %v) instead of looping internally", i, res.c, res.err)
		default:
		}
	}
	if !waitUntilFabric19347(2*time.Second, func() bool { return g.refusalsCount() == 3 }) {
		t.Fatalf("refusals = %d, want 3", g.refusalsCount())
	}
	if got := g.activeCount(); got != 1 {
		t.Fatalf("active after 3 refusals = %d, want 1", got)
	}

	peerDial := dialFromIP19347(t, inner.Addr().String(), "127.0.0.1")
	t.Cleanup(func() { _ = peerDial.Close() })
	var acceptedPeer net.Conn
	select {
	case res := <-resCh:
		if res.err != nil {
			t.Fatalf("Accept returned error on peer dial after refusals: %v", res.err)
		}
		acceptedPeer = res.c
	case <-time.After(3 * time.Second):
		t.Fatal("Accept did not admit peer connection after absorbing non-peer refusals")
	}
	t.Cleanup(func() { _ = acceptedPeer.Close() })
	if got := g.activeCount(); got != 2 {
		t.Fatalf("active after peer Accept = %d, want 2", got)
	}
	if got := g.peerHeld.Load(); got != 1 {
		t.Fatalf("peerHeld after peer Accept = %d, want 1", got)
	}

	// With all slots full, another Accept absorbs a peer refusal and then
	// exits immediately with net.ErrClosed when the underlying listener closes.
	closeResCh := make(chan acceptRes, 1)
	bgWG.Add(1)
	go func() {
		defer bgWG.Done()
		c, err := bl.Accept()
		closeResCh <- acceptRes{c: c, err: err}
	}()
	excessPeer := dialFromIP19347(t, inner.Addr().String(), "127.0.0.1")
	assertRefusedClose19347(t, excessPeer, "excess peer")
	if !waitUntilFabric19347(2*time.Second, func() bool { return g.refusalsCount() == 4 }) {
		t.Fatalf("refusals after excess peer = %d, want 4", g.refusalsCount())
	}
	if err := inner.Close(); err != nil {
		t.Fatalf("inner.Close: %v", err)
	}
	select {
	case res := <-closeResCh:
		if !errors.Is(res.err, net.ErrClosed) {
			t.Fatalf("Accept after Close = (%v, %v), want net.ErrClosed", res.c, res.err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Accept did not return promptly on listener Close")
	}

	// Nil-gate listener passes through cleanly without panicking.
	innerNil, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen nil-gate: %v", err)
	}
	t.Cleanup(func() { _ = innerNil.Close() })
	nilBL := &fabricBoundedListener{Listener: innerNil, gate: nil}
	cNil := dialFromIP19347(t, innerNil.Addr().String(), "127.0.0.1")
	t.Cleanup(func() { _ = cNil.Close() })
	accNil, err := nilBL.Accept()
	if err != nil {
		t.Fatalf("nil-gate Accept: %v", err)
	}
	_ = accNil.Close()
}

// #19347 decisive regression: when non-peer preface-only connections fill the
// general pool and a non-peer host continuously dials excess connections,
// fabricBoundedListener.Accept absorbs refusals internally without returning a
// Temporary() error to grpc.Server.Serve. A structural listener observer
// verifies zero non-shutdown Accept errors reach grpc.Server.Serve (preventing
// its 5ms->1s tempDelay accept backoff) while concurrent authenticated peer
// probes (dialPeer + GetStatus) succeed over the #16478 reserved slots.
//
// FAIL-ON-REVERT: returning fabricTemporaryAcceptError surfaces Temporary()
// errors to the observer on every refusal (tempErrors > 0) and stalls
// grpc.Server.Serve's accept loop at 1 accept/s, starving the continuous
// flooder and concurrent dialPeer probes.
func TestFabricConnBoundPeerNotStarvedUnderContinuousRefusalFlood19347(t *testing.T) {
	const total, reserve = 6, 2
	const generalSlots = total - reserve
	shrinkFabricLimits16478(t, total, reserve)
	s := fabricBoundTestServer16478(t)
	s.fabricConnGate.Store(newFabricConnGate(total, reserve, s.isFabricPeerRemote))

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	obs := &acceptErrorObserverListener19347{Listener: s.fabricBoundListener(lis)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s.serveUntilDone(ctx, s.buildFabricServer(), obs)
		close(done)
	}()
	var serverStopped bool
	t.Cleanup(func() {
		obs.shuttingDown.Store(true)
		cancel()
		if !serverStopped {
			<-done
		}
	})
	addr := lis.Addr().String()

	// Register socket cleanup before dialing so a mid-loop fatal never leaks fds.
	heldCC := make([]*http2.ClientConn, 0, generalSlots)
	heldRaw := make([]net.Conn, 0, generalSlots)
	t.Cleanup(func() {
		for _, r := range heldRaw {
			_ = r.Close()
		}
	})
	for range generalSlots {
		cc, raw := holdPrefaceOnly16478(t, addr, "127.0.0.2")
		heldCC = append(heldCC, cc)
		heldRaw = append(heldRaw, raw)
	}
	for i, cc := range heldCC {
		if !ccUsable16478(cc) {
			t.Fatalf("initial non-peer preface conn %d not usable", i)
		}
	}
	if got := s.FabricConnActive(); got != generalSlots {
		t.Fatalf("FabricConnActive = %d, want %d", got, generalSlots)
	}

	// Drive 10 rapid excess non-peer refusals and verify structurally that
	// zero Temporary() or unexpected Accept errors reached grpc.Server.Serve.
	const primeRefusals = 10
	for i := range primeRefusals {
		c := dialFromIP19347(t, addr, "127.0.0.2")
		assertRefusedClose19347(t, c, fmt.Sprintf("priming non-peer dial %d", i))
	}
	if !waitUntilFabric19347(3*time.Second, func() bool { return s.FabricConnRefusals() >= primeRefusals }) {
		t.Fatalf("FabricConnRefusals = %d after priming, want >= %d", s.FabricConnRefusals(), primeRefusals)
	}
	if errs, temps := obs.acceptErrors.Load(), obs.tempErrors.Load(); errs != 0 || temps != 0 {
		t.Errorf("priming burst surfaced acceptErrors=%d tempErrors=%d to grpc.Server.Serve, want 0/0", errs, temps)
	}

	// Start a continuous non-peer dialer (127.0.0.2, one closed-on-EOF socket
	// at a time) matching the #19347 attack shape while dialing from the
	// peer-classified address via production dialPeer + GetStatus concurrently.
	floodCtx, stopFlood := context.WithCancel(context.Background())
	var floodWG sync.WaitGroup
	floodWG.Add(1)
	go func() {
		defer floodWG.Done()
		d := net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")},
			Timeout:   2 * time.Second,
		}
		for floodCtx.Err() == nil {
			c, derr := d.DialContext(floodCtx, "tcp", addr)
			if derr != nil {
				continue
			}
			stopClose := context.AfterFunc(floodCtx, func() { _ = c.Close() })
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			_, _ = c.Read(make([]byte, 1))
			stopClose()
			_ = c.Close()
		}
	}()
	stopFloodOnce := func() {
		stopFlood()
		floodWG.Wait()
	}
	t.Cleanup(stopFloodOnce)

	beforeContinuous := s.FabricConnRefusals()
	if !waitUntilFabric19347(3*time.Second, func() bool { return s.FabricConnRefusals() >= beforeContinuous+3 }) {
		t.Fatalf("continuous non-peer flooder did not generate refusals (count=%d)", s.FabricConnRefusals())
	}

	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	oldPort := peerFabricGRPCPort
	peerFabricGRPCPort = port
	t.Cleanup(func() { peerFabricGRPCPort = oldPort })

	beforeProbes := s.FabricConnRefusals()
	for i := range 3 {
		pctx, pcancel := context.WithTimeout(context.Background(), 5*time.Second)
		conn, derr := s.dialPeer(pctx)
		if derr != nil {
			pcancel()
			t.Fatalf("peer dialPeer %d under continuous non-peer refusal flood failed: %v", i, derr)
		}
		_, gerr := pb.NewBpfrxServiceClient(conn).GetStatus(pctx, &pb.GetStatusRequest{})
		_ = conn.Close()
		pcancel()
		if gerr != nil {
			t.Fatalf("peer GetStatus %d under continuous non-peer refusal flood failed: %v", i, gerr)
		}
		// Wait for server-side teardown of the probe connection(s) so the next
		// dialPeer starts with both peer reserve slots free.
		if !waitUntilFabric19347(3*time.Second, func() bool { return s.FabricConnActive() == generalSlots }) {
			t.Fatalf("FabricConnActive = %d after peer probe %d, want %d", s.FabricConnActive(), i, generalSlots)
		}
	}
	if afterProbes := s.FabricConnRefusals(); afterProbes <= beforeProbes {
		t.Fatalf("FabricConnRefusals did not advance during peer probes (before=%d after=%d); flood did not overlap", beforeProbes, afterProbes)
	}
	if errs, temps := obs.acceptErrors.Load(), obs.tempErrors.Load(); errs != 0 || temps != 0 {
		t.Fatalf("continuous flood surfaced acceptErrors=%d tempErrors=%d to grpc.Server.Serve, want 0/0", errs, temps)
	}

	stopFloodOnce()
	for _, r := range heldRaw {
		_ = r.Close()
	}
	heldRaw = heldRaw[:0]
	if !waitUntilFabric19347(5*time.Second, func() bool { return s.FabricConnActive() == 0 }) {
		t.Fatalf("FabricConnActive = %d after flood drain, want 0 (slot leak)", s.FabricConnActive())
	}

	obs.shuttingDown.Store(true)
	cancel()
	serverStopped = true
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("fabric server did not shut down promptly after continuous refusal flood")
	}
}

// #19347 regression (total-cap): rapid refusals against the full total cap
// (including peer reserve) must not surface Accept errors to grpc.Server.Serve
// or stall subsequent peer admission once reserve slots free, must count
// accurately, must not leak slots, and must shut down cleanly.
func TestFabricConnBoundTotalCapRefusalNoBackoff19347(t *testing.T) {
	// total=4, reserve=2 gives 2 non-peer general slots and 2 peer reserve
	// slots so freeing both peer slots lets s.dialPeer's 2-socket sequence
	// (ProbeFabricTCP + grpc.NewClient) admit deterministically without racing
	// on a single slot's server-side teardown.
	const total, reserve = 4, 2
	const generalSlots = total - reserve
	shrinkFabricLimits16478(t, total, reserve)
	s := fabricBoundTestServer16478(t)
	s.fabricConnGate.Store(newFabricConnGate(total, reserve, s.isFabricPeerRemote))

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	obs := &acceptErrorObserverListener19347{Listener: s.fabricBoundListener(lis)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s.serveUntilDone(ctx, s.buildFabricServer(), obs)
		close(done)
	}()
	var serverStopped bool
	t.Cleanup(func() {
		obs.shuttingDown.Store(true)
		cancel()
		if !serverStopped {
			<-done
		}
	})
	addr := lis.Addr().String()

	// Fill all 4 slots: 2 non-peer (general) + 2 peer (reserve).
	generalRaw := make([]net.Conn, 0, generalSlots)
	peerRaw := make([]net.Conn, 0, reserve)
	t.Cleanup(func() {
		for _, r := range peerRaw {
			_ = r.Close()
		}
		for _, r := range generalRaw {
			_ = r.Close()
		}
	})
	for i := range generalSlots {
		cc, raw := holdPrefaceOnly16478(t, addr, "127.0.0.2")
		generalRaw = append(generalRaw, raw)
		if !ccUsable16478(cc) {
			t.Fatalf("initial general conn %d not usable", i)
		}
	}
	for i := range reserve {
		cc, raw := holdPrefaceOnly16478(t, addr, "127.0.0.1")
		peerRaw = append(peerRaw, raw)
		if !ccUsable16478(cc) {
			t.Fatalf("initial reserve conn %d not usable", i)
		}
	}
	if got := s.FabricConnActive(); got != total {
		t.Fatalf("FabricConnActive = %d, want %d", got, total)
	}

	const excess = 12
	for i := range excess {
		srcIP := "127.0.0.2"
		if i%2 == 1 {
			srcIP = "127.0.0.1"
		}
		c := dialFromIP19347(t, addr, srcIP)
		assertRefusedClose19347(t, c, fmt.Sprintf("total-cap excess dial %d", i))
	}
	if !waitUntilFabric19347(3*time.Second, func() bool { return s.FabricConnRefusals() == excess }) {
		t.Fatalf("FabricConnRefusals = %d, want %d", s.FabricConnRefusals(), excess)
	}
	if errs, temps := obs.acceptErrors.Load(), obs.tempErrors.Load(); errs != 0 || temps != 0 {
		t.Fatalf("total-cap burst surfaced acceptErrors=%d tempErrors=%d to grpc.Server.Serve, want 0/0", errs, temps)
	}

	// Free both peer reserve slots and verify immediate peer re-admission.
	for _, r := range peerRaw {
		_ = r.Close()
	}
	peerRaw = peerRaw[:0]
	if !waitUntilFabric19347(3*time.Second, func() bool { return s.FabricConnActive() == generalSlots }) {
		t.Fatalf("FabricConnActive = %d after closing peer slots, want %d", s.FabricConnActive(), generalSlots)
	}

	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	oldPort := peerFabricGRPCPort
	peerFabricGRPCPort = port
	t.Cleanup(func() { peerFabricGRPCPort = oldPort })

	pctx, pcancel := context.WithTimeout(context.Background(), 5*time.Second)
	conn, err := s.dialPeer(pctx)
	if err != nil {
		pcancel()
		t.Fatalf("post-refusal dialPeer failed: %v", err)
	}
	_, err = pb.NewBpfrxServiceClient(conn).GetStatus(pctx, &pb.GetStatusRequest{})
	_ = conn.Close()
	pcancel()
	if err != nil {
		t.Fatalf("post-refusal GetStatus failed: %v", err)
	}
	if got := s.FabricConnRefusals(); got != excess {
		t.Fatalf("FabricConnRefusals changed to %d after admission, want %d", got, excess)
	}
	if errs, temps := obs.acceptErrors.Load(), obs.tempErrors.Load(); errs != 0 || temps != 0 {
		t.Fatalf("post-refusal admission saw acceptErrors=%d tempErrors=%d, want 0/0", errs, temps)
	}

	for _, r := range generalRaw {
		_ = r.Close()
	}
	generalRaw = generalRaw[:0]
	if !waitUntilFabric19347(5*time.Second, func() bool { return s.FabricConnActive() == 0 }) {
		t.Fatalf("FabricConnActive = %d after draining all conns, want 0", s.FabricConnActive())
	}

	obs.shuttingDown.Store(true)
	cancel()
	serverStopped = true
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("fabric server did not shut down promptly after total-cap refusals")
	}
}

func TestFabricConnBoundDefaults16478(t *testing.T) {
	// Pin the shipped values so a leaked test override cannot retune
	// production (mirrors TestRESTConnBoundDefault16081).
	if fabricMaxConnsTotal != 32 {
		t.Fatalf("fabricMaxConnsTotal = %d, want 32", fabricMaxConnsTotal)
	}
	if fabricPeerReserve != 4 {
		t.Fatalf("fabricPeerReserve = %d, want 4", fabricPeerReserve)
	}
	if fabricMaxConnectionIdle != 5*time.Minute {
		t.Fatalf("fabricMaxConnectionIdle = %v, want 5m", fabricMaxConnectionIdle)
	}
	if fabricMaxConnectionAge != time.Hour {
		t.Fatalf("fabricMaxConnectionAge = %v, want 1h", fabricMaxConnectionAge)
	}
	if fabricConnectionTimeout != 30*time.Second {
		t.Fatalf("fabricConnectionTimeout = %v, want 30s", fabricConnectionTimeout)
	}
}

func TestFabricIdleReaped16478(t *testing.T) {
	// MaxConnectionIdle complement: a preface-only connection with no RPC
	// is GOAWAY-drained by the production buildFabricServer once idle past
	// the (shrunk) bound, without any gate refusal. RED if KeepaliveParams
	// is removed from buildFabricServer.
	origIdle := fabricMaxConnectionIdle
	fabricMaxConnectionIdle = 300 * time.Millisecond
	t.Cleanup(func() { fabricMaxConnectionIdle = origIdle })

	s := fabricBoundTestServer16478(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s.serveUntilDone(ctx, s.buildFabricServer(), s.fabricBoundListener(lis))
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })

	cc, raw := holdPrefaceOnly16478(t, lis.Addr().String(), "")
	defer raw.Close()
	if !ccUsable16478(cc) {
		t.Fatal("preface-only conn not usable immediately after handshake")
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !cc.CanTakeNewRequest() {
			return // GOAWAY received: idle reaped.
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("idle preface-only conn still takes requests after MaxConnectionIdle; KeepaliveParams missing?")
}

func TestFabricPeerReserveClassifier16478(t *testing.T) {
	s := &Server{fabricPeerAddrFn: func() []string { return []string{"10.99.1.2", "2001:db8::2"} }}
	cases := []struct {
		remote string
		want   bool
	}{
		{"10.99.1.2:50051", true},
		{"10.99.1.2:1", true}, // ephemeral source port still peer
		{"[2001:db8::2]:50051", true},
		{"10.99.1.3:50051", false},
		{"10.99.9.9:50051", false},
		{"", false},
	}
	for _, tc := range cases {
		var a net.Addr
		if tc.remote != "" {
			ta, err := net.ResolveTCPAddr("tcp", tc.remote)
			if err != nil {
				t.Fatalf("ResolveTCPAddr %q: %v", tc.remote, err)
			}
			a = ta
		}
		if got := s.isFabricPeerRemote(a); got != tc.want {
			t.Errorf("isFabricPeerRemote(%q) = %v, want %v", tc.remote, got, tc.want)
		}
	}
	// No peer fn (standalone / bare server): nobody is peer, reserve
	// unreachable, general pool still applies — fail-closed.
	bare := &Server{}
	if bare.isFabricPeerRemote(&net.TCPAddr{IP: net.ParseIP("10.99.1.2"), Port: 1}) {
		t.Error("bare server classified a peer with no fabricPeerAddrFn")
	}
	// Real authenticated client (grpc) still works through the gate at
	// production limits: compile-time exercised by the flood test; here
	// assert the production client dial options are unchanged in shape by
	// a live insecure dial against the fabric server.
	s2 := fabricBoundTestServer16478(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s2.serveUntilDone(ctx, s2.buildFabricServer(), s2.fabricBoundListener(lis))
		close(done)
	}()
	defer func() { cancel(); <-done }()
	conn, err := grpc.NewClient(lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithPerRPCCredentials(NewFabricAuthCreds(func() []byte { return []byte(fabricTestKey) })),
		grpc.WithUnaryInterceptor(FabricAuthUnaryClientInterceptor),
		grpc.WithStreamInterceptor(FabricAuthStreamClientInterceptor),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer conn.Close()
	cctx, ccancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer ccancel()
	if _, err := pb.NewBpfrxServiceClient(conn).GetStatus(cctx, &pb.GetStatusRequest{}); err != nil {
		t.Fatalf("authenticated GetStatus through gate: %v", err)
	}
}
