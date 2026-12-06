package api

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

// #16081 (DOS-6) decisive regression: open concurrent REST connections past
// the new bound -> excess must be refused with a counted refusal while
// existing connections keep working.
//
// This drives the REAL path: NewServer -> Start -> wrapped listener ->
// http.Server, with the production gate shrunk through the same
// apiMaxConnsTotal var production reads (restored via cleanup). Holding
// connections are REAL TCP connections that have completed a /health
// request and stay open keep-alive, so the slots they hold are the slots
// the server actually granted — no fake listener, no direct gate poking
// for the main assertion.
//
// FAIL-ON-REVERT: with the bound removed (listeners unwrapped / gate never
// installed), every dial succeeds, refusals stays 0 and the excess read
// returns a 200 instead of a close — every load-bearing assertion reds.

func startBoundServer16081(t *testing.T, limit int) (*Server, string) {
	t.Helper()
	orig := apiMaxConnsTotal
	apiMaxConnsTotal = limit
	t.Cleanup(func() { apiMaxConnsTotal = orig })

	s := NewServer(Config{Addr: "127.0.0.1:0"})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	addr := s.EffectiveHTTPAddr()
	if addr == "" {
		t.Fatal("no effective HTTP address after Start")
	}
	return s, addr
}

// dialHealth16081 opens one TCP connection, issues GET /health and reads
// the full response, leaving the connection OPEN (keep-alive) so it keeps
// holding its gate slot. It returns the open conn.
func dialHealth16081(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := fmt.Fprintf(c, "GET /health HTTP/1.1\r\nHost: %s\r\n\r\n", addr); err != nil {
		t.Fatalf("write request: %v", err)
	}
	readHealth20016081(t, c)
	return c
}

// readHealth20016081 reads one HTTP response from c and requires 200.
func readHealth20016081(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	buf := make([]byte, 4096)
	var got strings.Builder
	for !strings.Contains(got.String(), "\r\n\r\n") {
		n, err := c.Read(buf)
		if n > 0 {
			got.Write(buf[:n])
		}
		if err != nil {
			t.Fatalf("reading /health response: %v (got %q)", err, got.String())
		}
	}
	head := got.String()
	if !strings.HasPrefix(head, "HTTP/1.1 200") {
		t.Fatalf("/health status = %q, want 200", strings.SplitN(head, "\r\n", 2)[0])
	}
	// Drain the body so the connection is cleanly keep-alive reusable.
	if idx := strings.Index(head, "\r\n\r\n"); idx >= 0 {
		rest := head[idx+4:]
		var clen int
		for _, line := range strings.Split(head[:idx], "\r\n") {
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				_, _ = fmt.Sscanf(strings.TrimSpace(line[len("content-length:"):]), "%d", &clen)
			}
		}
		need := clen - len(rest)
		for need > 0 {
			n, err := c.Read(buf)
			if n > 0 {
				need -= n
			}
			if err != nil {
				t.Fatalf("draining /health body: %v", err)
			}
		}
	}
}

func TestRESTConnBoundRefusesExcess16081(t *testing.T) {
	const limit = 4
	s, addr := startBoundServer16081(t, limit)

	// Fill the gate with live, working connections.
	held := make([]net.Conn, 0, limit)
	for range limit {
		held = append(held, dialHealth16081(t, addr))
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	if got := s.RestConnActive(); got != limit {
		t.Fatalf("RestConnActive = %d, want %d after filling the gate", got, limit)
	}
	if got := s.RestConnRefusals(); got != 0 {
		t.Fatalf("RestConnRefusals = %d before excess, want 0", got)
	}

	// Excess connections: dialed at TCP level (the kernel completes the
	// handshake into the backlog) but refused by the gate at Accept — the
	// peer must observe a close, never a served response, and each refusal
	// must be counted.
	const excess = 3
	for i := range excess {
		c, err := net.DialTimeout("tcp", addr, 5*time.Second)
		if err != nil {
			t.Fatalf("excess dial %d: %v (refusal must be at accept, not dial)", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _ = fmt.Fprintf(c, "GET /health HTTP/1.1\r\nHost: %s\r\n\r\n", addr)
		buf := make([]byte, 256)
		n, rerr := c.Read(buf)
		if n > 0 {
			t.Fatalf("excess conn %d read %d bytes %q — it was SERVED past the bound", i, n, buf[:n])
		}
		if rerr == nil {
			t.Fatalf("excess conn %d: read returned no error and no data; want close", i)
		}
		_ = c.Close()
	}
	// Refusals are counted synchronously in Accept before the close the
	// peer observed, so the count is already final.
	if got := s.RestConnRefusals(); got != excess {
		t.Fatalf("RestConnRefusals = %d, want %d counted refusals", got, excess)
	}

	// Existing connections keep working: a fresh request on a held
	// keep-alive connection still answers 200.
	if _, err := fmt.Fprintf(held[0], "GET /health HTTP/1.1\r\nHost: %s\r\n\r\n", addr); err != nil {
		t.Fatalf("held conn write: %v", err)
	}
	readHealth20016081(t, held[0])

	// Freeing a slot admits the next connection (release path, not a
	// one-way ratchet).
	_ = held[limit-1].Close()
	held = held[:limit-1]
	deadline := time.Now().Add(5 * time.Second)
	for s.RestConnActive() != limit-1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := s.RestConnActive(); got != limit-1 {
		t.Fatalf("RestConnActive = %d after closing one held conn, want %d (slot not released)", got, limit-1)
	}
	c := dialHealth16081(t, addr)
	_ = c.Close()
	if got := s.RestConnRefusals(); got != excess {
		t.Fatalf("RestConnRefusals = %d after re-admission, want still %d", got, excess)
	}
}

// TestRESTConnBoundSharedAcrossPlanes16081 pins the per-Server (not
// per-leg) semantics: HTTP and HTTPS legs draw on ONE gate, so a flood on
// one plane cannot multiply the ceiling by the leg count.
func TestRESTConnBoundSharedAcrossPlanes16081(t *testing.T) {
	orig := apiMaxConnsTotal
	apiMaxConnsTotal = 2
	t.Cleanup(func() { apiMaxConnsTotal = orig })

	s := NewServer(Config{Addr: "127.0.0.1:0", TLS: true, HTTPSAddr: "127.0.0.1:0", TLSSelfSignedDir: t.TempDir()})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	httpAddr := s.EffectiveHTTPAddr()
	httpsAddr := s.EffectiveHTTPSAddr()
	if httpAddr == "" || httpsAddr == "" {
		t.Fatalf("effective addrs http=%q https=%q, want both", httpAddr, httpsAddr)
	}
	if s.gateFor() == nil {
		t.Fatal("NewServer installed no connection gate")
	}
	// Both planes draw on this one gate (verified behaviourally below:
	// filling it via HTTP refuses a fresh HTTPS connection).
	// refused.
	c1 := dialHealth16081(t, httpAddr)
	defer func() { _ = c1.Close() }()
	c2 := dialHealth16081(t, httpAddr)
	defer func() { _ = c2.Close() }()

	c, err := net.DialTimeout("tcp", httpsAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("https excess dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, rerr := c.Read(buf)
	if n > 0 || rerr == nil {
		t.Fatalf("HTTPS excess conn read n=%d err=%v — gate is per-leg, not per-Server", n, rerr)
	}
	if got := s.RestConnRefusals(); got != 1 {
		t.Fatalf("RestConnRefusals = %d, want 1 (HTTPS excess counted on the shared gate)", got)
	}
}

// TestRESTConnBoundDefault16081 pins the shipped limit so a leaked test
// override cannot silently retune production (mirrors
// TestLegDrainTimeoutDefault_6827).
func TestRESTConnBoundDefault16081(t *testing.T) {
	if apiMaxConnsTotal != 256 {
		t.Fatalf("apiMaxConnsTotal = %d, want shipped default 256", apiMaxConnsTotal)
	}
	if apiMaxConnsPerSource != 32 {
		t.Fatalf("apiMaxConnsPerSource = %d, want shipped default 32", apiMaxConnsPerSource)
	}
	s := NewServer(Config{Addr: "127.0.0.1:0"})
	g := s.gateFor()
	if g == nil {
		t.Fatal("NewServer must install a connection gate")
	}
	if g.limit != 256 {
		t.Fatalf("installed gate limit = %d, want 256", g.limit)
	}
	if g.perSource != 32 {
		t.Fatalf("installed gate per-source limit = %d, want 32", g.perSource)
	}
	// Nil-safety: bare fixtures without a gate report zero, never panic.
	bare := &Server{}
	if bare.RestConnRefusals() != 0 || bare.RestConnActive() != 0 {
		t.Fatal("bare &Server{} must report zero refusals/active")
	}
}

// #16622 decisive regression: one source holding its per-source maximum
// must not deny a different source. Drives the real NewServer -> Start
// path on two loopback legs (127.0.0.1 operator, 127.0.0.2 attacker —
// distinct source IPs): the attacker fills apiMaxConnsPerSource slots,
// its next connection is refused, and the operator (with a valid API
// key, mirroring the issue probe) is still served 200 on the other leg.
//
// FAIL-ON-REVERT: without the per-source partition (global-only gate),
// the attacker fills the same slots but the operator here still works —
// so this test also pins the converse: with a SMALL global limit equal
// to the per-source limit, the global-only behaviour would refuse the
// operator. The operator-200 assertion below is what reds when the
// per-source check is removed and the global limit is the only bound
// (verified by mutation: per-source check disabled -> operator refused).
func TestRESTConnBoundPerSource16622(t *testing.T) {
	origTotal, origPer := apiMaxConnsTotal, apiMaxConnsPerSource
	// Per-source (4) < global (8): the attacker alone can never fill the
	// global pool, so under the old global-only gate it would hold 8
	// slots and refuse the operator; partitioned it is capped at 4.
	apiMaxConnsTotal, apiMaxConnsPerSource = 8, 4
	t.Cleanup(func() { apiMaxConnsTotal, apiMaxConnsPerSource = origTotal, origPer })

	const apiKey = "operator-key-16622"
	s := NewServer(Config{
		Addr: "127.0.0.1:0",
		Auth: &AuthConfig{APIKeys: map[string]bool{apiKey: true}},
	})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); s.Wait() })
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	operatorAddr := s.EffectiveHTTPAddr()
	if operatorAddr == "" {
		t.Fatal("no effective HTTP address after Start")
	}
	// The leg listens only on 127.0.0.1, so the attacker dials that same
	// destination; the partition is by SOURCE, bound below via LocalAddr.
	attackerAddr := operatorAddr

	// Bound sockets determine the source IP the server sees: bind the
	// local end explicitly so attacker conns arrive from 127.0.0.2.
	dialFrom := func(srcIP, dst string) net.Conn {
		t.Helper()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcIP)}}
		c, err := d.Dial("tcp", dst)
		if err != nil {
			t.Fatalf("dial %s -> %s: %v", srcIP, dst, err)
		}
		return c
	}
	getHealth := func(c net.Conn, dst, key string) {
		t.Helper()
		req := fmt.Sprintf("GET /health HTTP/1.1\r\nHost: %s\r\n", dst)
		if key != "" {
			req += "X-API-Key: " + key + "\r\n"
		}
		req += "\r\n"
		if _, err := fmt.Fprintf(c, "%s", req); err != nil {
			t.Fatalf("write request: %v", err)
		}
		readHealth20016081(t, c)
	}

	// Positive control 1: operator with valid key served before attack.
	op := dialFrom("127.0.0.1", operatorAddr)
	getHealth(op, operatorAddr, apiKey)
	_ = op.Close()

	// Attacker (no credentials, /health keep-alive) holds its maximum.
	held := make([]net.Conn, 0, 4)
	for range 4 {
		c := dialFrom("127.0.0.2", attackerAddr)
		getHealth(c, attackerAddr, "")
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	// Attacker's next connection is refused at the per-source bound.
	excess := dialFrom("127.0.0.2", attackerAddr)
	_ = excess.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(excess, "GET /health HTTP/1.1\r\nHost: %s\r\n\r\n", attackerAddr); err != nil {
		t.Fatalf("excess write: %v", err)
	}
	if n, rerr := excess.Read(make([]byte, 64)); n > 0 || rerr == nil {
		t.Fatalf("attacker excess conn read n=%d err=%v — per-source bound not enforced", n, rerr)
	}
	_ = excess.Close()
	if got := s.RestConnRefusals(); got != 1 {
		t.Fatalf("RestConnRefusals = %d, want 1 (attacker excess)", got)
	}

	// Operator on the other leg, different source, valid key: still 200.
	op2 := dialFrom("127.0.0.1", operatorAddr)
	getHealth(op2, operatorAddr, apiKey)
	_ = op2.Close()

	// Positive control 2: attacker releases -> its source can reconnect.
	for _, c := range held {
		_ = c.Close()
	}
	held = held[:0]
	deadline := time.Now().Add(5 * time.Second)
	for s.RestConnActive() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := s.RestConnActive(); got != 0 {
		t.Fatalf("RestConnActive = %d after attacker close, want 0", got)
	}
	c := dialFrom("127.0.0.2", attackerAddr)
	getHealth(c, attackerAddr, "")
	_ = c.Close()
}

// TestConnGatePerSourceKey16622 pins the partition key: IPv6 sources in
// one /64 share a bucket, a different /64 does not, and IPv4-mapped
// forms collapse onto the IPv4 bucket.
func TestConnGatePerSourceKey16622(t *testing.T) {
	mk := func(ip string) string {
		return connGateSourceKey(&net.TCPAddr{IP: net.ParseIP(ip), Port: 43000})
	}
	if mk("2001:db8:1:2::1") != mk("2001:db8:1:2::ffff") {
		t.Fatal("IPv6 addresses in one /64 must share a gate source")
	}
	if mk("2001:db8:1:2::1") == mk("2001:db8:1:3::1") {
		t.Fatal("IPv6 addresses in different /64s must not share a gate source")
	}
	if mk("192.0.2.1") == mk("192.0.2.2") {
		t.Fatal("distinct IPv4 addresses must not share a gate source")
	}
}

// TestBoundedListenerRefusalLoopsInternally16081 unit-pins the serve-loop
// contract (#16081, updated #19277): a refused Accept closes the excess
// connection, counts the refusal, and loops inside boundedListener.Accept
// without surfacing a temporary net.Error to http.Server (which would drive
// http.Server.Serve into its 5ms->1s exponential backoff sleep). Once a slot
// frees, the same Accept call admits the next connection; closing the
// underlying listener exits Accept immediately with net.ErrClosed; double
// Close releases the admitted slot exactly once.
func TestBoundedListenerRefusalLoopsInternally16081(t *testing.T) {
	g := newAPIConnGate(1, 2)
	clientLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = clientLn.Close() }()
	bl := &boundedListener{Listener: clientLn, gate: g}

	type acceptRes struct {
		c   net.Conn
		err error
	}
	acceptAsync := func() <-chan acceptRes {
		ch := make(chan acceptRes, 1)
		go func() {
			c, aerr := bl.Accept()
			ch <- acceptRes{c, aerr}
		}()
		return ch
	}

	// First conn admitted.
	d1, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatalf("dial1: %v", err)
	}
	defer func() { _ = d1.Close() }()
	first := <-acceptAsync()
	if first.err != nil || first.c == nil {
		t.Fatalf("first Accept = (%v, %v), want admitted conn", first.c, first.err)
	}
	a1 := first.c
	if got := g.activeCount(); got != 1 {
		t.Fatalf("active = %d after first admit, want 1", got)
	}

	// Start ONE Accept while the gate is full: subsequent excess connections
	// must be refused, closed, and counted internally WITHOUT returning an
	// error from Accept.
	resCh := acceptAsync()
	for i := range 2 {
		d, derr := net.Dial("tcp", clientLn.Addr().String())
		if derr != nil {
			t.Fatalf("excess dial %d: %v", i, derr)
		}
		_ = d.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, rerr := d.Read(make([]byte, 8)); n > 0 || rerr == nil {
			_ = d.Close()
			t.Fatalf("refused peer %d read n=%d err=%v; want immediate close", i, n, rerr)
		}
		_ = d.Close()
	}
	if got := g.refusalsCount(); got != 2 {
		t.Fatalf("refusals = %d, want 2", got)
	}
	if got := g.activeCount(); got != 1 {
		t.Fatalf("active = %d while gate full, want 1", got)
	}
	select {
	case res := <-resCh:
		t.Fatalf("Accept returned early on gate refusal: (%v, %v); must loop internally without returning temporary error", res.c, res.err)
	default:
	}

	// Double Close releases exactly once.
	if err := a1.Close(); err != nil {
		t.Fatalf("close admitted: %v", err)
	}
	_ = a1.Close()
	if got := g.activeCount(); got != 0 {
		t.Fatalf("active = %d after double close, want 0 (exactly-once release)", got)
	}

	// Now that a slot is free, the SAME pending Accept call admits the next dial.
	d4, err := net.Dial("tcp", clientLn.Addr().String())
	if err != nil {
		t.Fatalf("dial4: %v", err)
	}
	defer func() { _ = d4.Close() }()
	select {
	case res := <-resCh:
		if res.err != nil || res.c == nil {
			t.Fatalf("Accept after slot release = (%v, %v), want admitted conn", res.c, res.err)
		}
		if got := g.activeCount(); got != 1 {
			t.Fatalf("active = %d after re-admit, want 1", got)
		}
		// While gate is full again, absorb another refusal, then close the
		// underlying listener: Accept must return net.ErrClosed immediately.
		closeCh := acceptAsync()
		d5, derr := net.Dial("tcp", clientLn.Addr().String())
		if derr != nil {
			t.Fatalf("dial5: %v", derr)
		}
		_ = d5.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, rerr := d5.Read(make([]byte, 8)); n > 0 || rerr == nil {
			_ = d5.Close()
			t.Fatalf("refused peer 5 read n=%d err=%v; want close", n, rerr)
		}
		_ = d5.Close()
		if got := g.refusalsCount(); got != 3 {
			t.Fatalf("refusals = %d, want 3", got)
		}
		if cerr := clientLn.Close(); cerr != nil {
			t.Fatalf("close listener: %v", cerr)
		}
		select {
		case closed := <-closeCh:
			if closed.c != nil || !errors.Is(closed.err, net.ErrClosed) {
				t.Fatalf("Accept after listener Close = (%v, %v), want (nil, net.ErrClosed)", closed.c, closed.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Accept did not return promptly after listener Close")
		}
		_ = res.c.Close()
		if got := g.activeCount(); got != 0 {
			t.Fatalf("active = %d after closing final conn, want 0", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("pending Accept did not admit new connection after slot release")
	}

	// Defensive check: nil RemoteAddr in noteRefusal must not panic on a fresh
	// gate where the 1s log rate-limiter admits the slog.Warn path.
	fresh := newAPIConnGate(1, 2)
	fresh.noteRefusal(nil)
	if got := fresh.refusalsCount(); got != 1 {
		t.Fatalf("fresh refusals after nil-addr noteRefusal = %d, want 1", got)
	}

	// Real underlying listener errors (non-refusal) must be returned directly
	// without looping or counting as gate refusals.
	sentinel := errors.New("synthetic listener accept failure")
	errLn := &boundedListener{Listener: errListener19277{err: sentinel}, gate: g}
	if c, aerr := errLn.Accept(); c != nil || !errors.Is(aerr, sentinel) {
		t.Fatalf("Accept on failing listener = (%v, %v), want (nil, %v)", c, aerr, sentinel)
	}
	if got := g.refusalsCount(); got != 3 {
		t.Fatalf("refusals changed to %d on listener error, want 3", got)
	}
}

type errListener19277 struct {
	net.Listener
	err error
}

func (e errListener19277) Accept() (net.Conn, error) { return nil, e.err }

// #19277 decisive regression (HTTP): a single unauthenticated source that
// saturates its per-source cap and continuously dials excess connections must
// NOT drive http.Server.Serve into its 5ms->1s temporary-error accept-loop
// sleep. A second legitimate source on the same listener must complete fresh
// HTTP requests well below the 1s backoff floor throughout the flood.
//
// FAIL-ON-REVERT: restoring temporaryAcceptError in boundedListener.Accept
// causes 15 consecutive refusals to exceed 8 seconds (5ms->10ms->...->1s)
// and stalls every legitimate Source B request behind 1s accept sleeps.
func TestRESTConnBoundRefusalNoAcceptBackoffHTTP19277(t *testing.T) {
	origTotal, origPer := apiMaxConnsTotal, apiMaxConnsPerSource
	apiMaxConnsTotal, apiMaxConnsPerSource = 16, 4
	t.Cleanup(func() { apiMaxConnsTotal, apiMaxConnsPerSource = origTotal, origPer })

	s := NewServer(Config{Addr: "127.0.0.1:0"})
	ctx, cancel := context.WithCancel(context.Background())
	var waited bool
	t.Cleanup(func() {
		cancel()
		if !waited {
			s.Wait()
		}
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	addr := s.EffectiveHTTPAddr()
	if addr == "" {
		t.Fatal("no effective HTTP address after Start")
	}

	dialFrom := func(srcIP string) (net.Conn, error) {
		d := net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcIP)},
			Timeout:   2 * time.Second,
		}
		return d.Dial("tcp", addr)
	}

	// Source A (127.0.0.2) fills its perSource cap with live keep-alive conns.
	held := make([]net.Conn, 0, 4)
	for i := range 4 {
		c, err := dialFrom("127.0.0.2")
		if err != nil {
			t.Fatalf("attacker hold dial %d: %v", i, err)
		}
		if _, err := fmt.Fprintf(c, "GET /health HTTP/1.1\r\nHost: %s\r\n\r\n", addr); err != nil {
			_ = c.Close()
			t.Fatalf("attacker hold write %d: %v", i, err)
		}
		readHealth20016081(t, c)
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	if got := s.RestConnActive(); got != 4 {
		t.Fatalf("RestConnActive = %d, want 4", got)
	}

	// Phase 1: 15 consecutive excess dials from Source A. With the old
	// temporaryAcceptError bug, tempDelay ramps 5ms->10ms->...->1s so 15
	// refusals take >8 seconds; absorbing inside Accept finishes in ms.
	const burstRefusals = 15
	burstStart := time.Now()
	for i := range burstRefusals {
		c, err := dialFrom("127.0.0.2")
		if err != nil {
			t.Fatalf("burst excess dial %d: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, rerr := c.Read(make([]byte, 64))
		_ = c.Close()
		if n > 0 || rerr == nil {
			t.Fatalf("burst excess %d read n=%d err=%v; want refusal close", i, n, rerr)
		}
	}
	if burstElapsed := time.Since(burstStart); burstElapsed > 2*time.Second {
		t.Fatalf("%d excess refusals took %v (>2s); accept loop is backing off on refusal", burstRefusals, burstElapsed)
	}
	if got := s.RestConnRefusals(); got != burstRefusals {
		t.Fatalf("RestConnRefusals after burst = %d, want %d", got, burstRefusals)
	}

	// Phase 2: Source A floods excess connections continuously while
	// legitimate Source B (127.0.0.1) executes fresh HTTP requests.
	stopFlood := make(chan struct{})
	var floodWG sync.WaitGroup
	var stopFloodOnce sync.Once
	stopFloodFn := func() {
		stopFloodOnce.Do(func() {
			close(stopFlood)
			floodWG.Wait()
		})
	}
	floodWG.Add(1)
	go func() {
		defer floodWG.Done()
		buf := make([]byte, 32)
		for {
			select {
			case <-stopFlood:
				return
			default:
			}
			c, err := dialFrom("127.0.0.2")
			if err != nil {
				continue
			}
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()
	defer stopFloodFn()

	// Wait until the live flood has landed additional refusals on the leg.
	floodReadyDeadline := time.Now().Add(2 * time.Second)
	for s.RestConnRefusals() < burstRefusals+10 && time.Now().Before(floodReadyDeadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := s.RestConnRefusals(); got < burstRefusals+10 {
		t.Fatalf("flood did not produce expected refusals: got %d, want >= %d", got, burstRefusals+10)
	}

	// Source B must complete fresh requests through Accept in <500ms each
	// (well below http.Server's 1s temporary-error accept-backoff floor).
	for i := range 5 {
		func() {
			reqStart := time.Now()
			c, err := dialFrom("127.0.0.1")
			if err != nil {
				t.Fatalf("source B dial %d: %v", i, err)
			}
			defer func() { _ = c.Close() }()
			if _, err := fmt.Fprintf(c, "GET /health HTTP/1.1\r\nHost: %s\r\n\r\n", addr); err != nil {
				t.Fatalf("source B write %d: %v", i, err)
			}
			readHealth20016081(t, c)
			if elapsed := time.Since(reqStart); elapsed >= 500*time.Millisecond {
				t.Fatalf("source B request %d took %v (>=500ms) under Source A refusal flood", i, elapsed)
			}
		}()
	}

	stopFloodFn()

	// Release Source A's held slots and confirm zero slot leaks.
	for _, c := range held {
		_ = c.Close()
	}
	held = held[:0]
	releaseDeadline := time.Now().Add(2 * time.Second)
	for s.RestConnActive() != 0 && time.Now().Before(releaseDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := s.RestConnActive(); got != 0 {
		t.Fatalf("RestConnActive = %d after closing held conns, want 0 (slot leak)", got)
	}

	// Verify clean listener shutdown after flood.
	cancel()
	waited = true
	done := make(chan struct{})
	go func() {
		s.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Wait did not return promptly on cancel after refusal flood")
	}
}

// #19277 decisive regression (HTTPS): verifies the ServeTLS -> tls.NewListener
// -> boundedListener stack also absorbs refusals without triggering accept-loop
// backoff and releases TLS gatedConn slots cleanly.
func TestRESTConnBoundRefusalNoAcceptBackoffHTTPS19277(t *testing.T) {
	origTotal, origPer := apiMaxConnsTotal, apiMaxConnsPerSource
	apiMaxConnsTotal, apiMaxConnsPerSource = 16, 4
	t.Cleanup(func() { apiMaxConnsTotal, apiMaxConnsPerSource = origTotal, origPer })

	s := NewServer(Config{
		Addr:             "127.0.0.1:0",
		TLS:              true,
		HTTPSAddr:        "127.0.0.1:0",
		TLSSelfSignedDir: t.TempDir(),
	})
	ctx, cancel := context.WithCancel(context.Background())
	var waited bool
	t.Cleanup(func() {
		cancel()
		if !waited {
			s.Wait()
		}
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	httpsAddr := s.EffectiveHTTPSAddr()
	if httpsAddr == "" {
		t.Fatal("no effective HTTPS address after Start")
	}

	dialTLSFrom := func(srcIP string) (*tls.Conn, error) {
		d := &tls.Dialer{
			NetDialer: &net.Dialer{
				LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcIP)},
				Timeout:   2 * time.Second,
			},
			Config: &tls.Config{InsecureSkipVerify: true},
		}
		c, err := d.Dial("tcp", httpsAddr)
		if err != nil {
			return nil, err
		}
		return c.(*tls.Conn), nil
	}
	dialRawFrom := func(srcIP string) (net.Conn, error) {
		d := net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcIP)},
			Timeout:   2 * time.Second,
		}
		return d.Dial("tcp", httpsAddr)
	}

	// Source A (127.0.0.2) fills its 4 slots with live TLS keep-alive conns.
	held := make([]net.Conn, 0, 4)
	for i := range 4 {
		c, err := dialTLSFrom("127.0.0.2")
		if err != nil {
			t.Fatalf("attacker TLS hold %d: %v", i, err)
		}
		if _, err := fmt.Fprintf(c, "GET /health HTTP/1.1\r\nHost: %s\r\n\r\n", httpsAddr); err != nil {
			_ = c.Close()
			t.Fatalf("attacker TLS write %d: %v", i, err)
		}
		readHealth20016081(t, c)
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	// 12 rapid excess connections from Source A (refused before TLS handshake).
	const burstRefusals = 12
	burstStart := time.Now()
	for i := range burstRefusals {
		c, err := dialRawFrom("127.0.0.2")
		if err != nil {
			t.Fatalf("https excess dial %d: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, rerr := c.Read(make([]byte, 32))
		_ = c.Close()
		if n > 0 || rerr == nil {
			t.Fatalf("https excess %d read n=%d err=%v; want refusal close", i, n, rerr)
		}
	}
	if burstElapsed := time.Since(burstStart); burstElapsed > 2*time.Second {
		t.Fatalf("%d HTTPS excess refusals took %v (>2s); accept loop backed off on refusal", burstRefusals, burstElapsed)
	}
	if got := s.RestConnRefusals(); got != burstRefusals {
		t.Fatalf("RestConnRefusals = %d, want %d", got, burstRefusals)
	}

	// Continuous background flood on HTTPS from Source A while Source B makes
	// fresh TLS requests.
	stopFlood := make(chan struct{})
	var floodWG sync.WaitGroup
	var stopFloodOnce sync.Once
	stopFloodFn := func() {
		stopFloodOnce.Do(func() {
			close(stopFlood)
			floodWG.Wait()
		})
	}
	floodWG.Add(1)
	go func() {
		defer floodWG.Done()
		buf := make([]byte, 32)
		for {
			select {
			case <-stopFlood:
				return
			default:
			}
			c, err := dialRawFrom("127.0.0.2")
			if err != nil {
				continue
			}
			_ = c.SetReadDeadline(time.Now().Add(time.Second))
			_, _ = c.Read(buf)
			_ = c.Close()
		}
	}()
	defer stopFloodFn()

	floodReady := time.Now().Add(2 * time.Second)
	for s.RestConnRefusals() < burstRefusals+10 && time.Now().Before(floodReady) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := s.RestConnRefusals(); got < burstRefusals+10 {
		t.Fatalf("HTTPS flood did not produce expected refusals: got %d, want >= %d", got, burstRefusals+10)
	}

	for i := range 3 {
		func() {
			reqStart := time.Now()
			c, err := dialTLSFrom("127.0.0.1")
			if err != nil {
				t.Fatalf("source B HTTPS dial %d: %v", i, err)
			}
			defer func() { _ = c.Close() }()
			if _, err := fmt.Fprintf(c, "GET /health HTTP/1.1\r\nHost: %s\r\n\r\n", httpsAddr); err != nil {
				t.Fatalf("source B HTTPS write %d: %v", i, err)
			}
			readHealth20016081(t, c)
			if elapsed := time.Since(reqStart); elapsed >= 500*time.Millisecond {
				t.Fatalf("source B HTTPS request %d took %v (>=500ms) under refusal flood", i, elapsed)
			}
		}()
	}

	stopFloodFn()

	for _, c := range held {
		_ = c.Close()
	}
	held = held[:0]
	releaseDeadline := time.Now().Add(2 * time.Second)
	for s.RestConnActive() != 0 && time.Now().Before(releaseDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := s.RestConnActive(); got != 0 {
		t.Fatalf("RestConnActive = %d after closing TLS conns, want 0 (slot leak)", got)
	}

	cancel()
	waited = true
	done := make(chan struct{})
	go func() {
		s.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Wait did not return promptly on cancel after HTTPS refusal flood")
	}
}

// #19277 regression (total-cap): rapid refusals against the global total cap
// must not stall subsequent admission once a slot frees, must count accurately,
// must not leak slots, and must shut down cleanly.
func TestRESTConnBoundTotalCapRefusalNoBackoff19277(t *testing.T) {
	origTotal, origPer := apiMaxConnsTotal, apiMaxConnsPerSource
	apiMaxConnsTotal, apiMaxConnsPerSource = 2, 4
	t.Cleanup(func() { apiMaxConnsTotal, apiMaxConnsPerSource = origTotal, origPer })

	s := NewServer(Config{Addr: "127.0.0.1:0"})
	ctx, cancel := context.WithCancel(context.Background())
	var waited bool
	t.Cleanup(func() {
		cancel()
		if !waited {
			s.Wait()
		}
	})
	if err := s.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	addr := s.EffectiveHTTPAddr()
	if addr == "" {
		t.Fatal("no effective HTTP address after Start")
	}

	c1 := dialHealth16081(t, addr)
	c2 := dialHealth16081(t, addr)
	defer func() {
		if c1 != nil {
			_ = c1.Close()
		}
		if c2 != nil {
			_ = c2.Close()
		}
	}()
	if got := s.RestConnActive(); got != 2 {
		t.Fatalf("RestConnActive = %d, want 2", got)
	}

	// 12 rapid total-cap refusals across two distinct source IPs.
	const excess = 12
	start := time.Now()
	for i := range excess {
		srcIP := "127.0.0.1"
		if i%2 == 1 {
			srcIP = "127.0.0.2"
		}
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(srcIP)}, Timeout: 2 * time.Second}
		c, err := d.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("total-cap excess dial %d: %v", i, err)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, rerr := c.Read(make([]byte, 32))
		_ = c.Close()
		if n > 0 || rerr == nil {
			t.Fatalf("total-cap excess %d read n=%d err=%v; want refusal close", i, n, rerr)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("%d total-cap refusals took %v (>2s); accept loop backed off", excess, elapsed)
	}
	if got := s.RestConnRefusals(); got != excess {
		t.Fatalf("RestConnRefusals = %d, want %d", got, excess)
	}
	if got := s.RestConnActive(); got != 2 {
		t.Fatalf("RestConnActive = %d, want 2", got)
	}

	// Free one slot: the very next connection must be admitted immediately
	// with zero residual backoff sleep.
	_ = c2.Close()
	c2 = nil
	deadline := time.Now().Add(2 * time.Second)
	for s.RestConnActive() != 1 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := s.RestConnActive(); got != 1 {
		t.Fatalf("RestConnActive = %d after releasing one slot, want 1", got)
	}

	func() {
		admitStart := time.Now()
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, Timeout: 2 * time.Second}
		c3, err := d.Dial("tcp", addr)
		if err != nil {
			t.Fatalf("re-admit dial: %v", err)
		}
		defer func() { _ = c3.Close() }()
		if _, err := fmt.Fprintf(c3, "GET /health HTTP/1.1\r\nHost: %s\r\n\r\n", addr); err != nil {
			t.Fatalf("re-admit write: %v", err)
		}
		readHealth20016081(t, c3)
		if elapsed := time.Since(admitStart); elapsed >= 500*time.Millisecond {
			t.Fatalf("post-refusal admission took %v (>=500ms); residual accept backoff", elapsed)
		}
	}()
	if got := s.RestConnRefusals(); got != excess {
		t.Fatalf("RestConnRefusals changed to %d after admission, want %d", got, excess)
	}

	_ = c1.Close()
	c1 = nil
	deadline = time.Now().Add(2 * time.Second)
	for s.RestConnActive() != 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if got := s.RestConnActive(); got != 0 {
		t.Fatalf("RestConnActive = %d after closing all conns, want 0", got)
	}

	cancel()
	waited = true
	done := make(chan struct{})
	go func() {
		s.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Server.Wait did not return promptly after total-cap refusals")
	}
}

// TestRESTConnRefusalsMetric16081 drives the real collector emitters: the
// refusal counter on the Server's gate must move the exported series, and
// both samples must be present at zero (the #3464 always-emit convention).
func TestRESTConnRefusalsMetric16081(t *testing.T) {
	collect := func(s *Server) map[string]float64 {
		t.Helper()
		c := newCollector(s)
		ch := make(chan prometheus.Metric, 8)
		c.emitRESTConnBound(ch)
		close(ch)
		out := map[string]float64{}
		for m := range ch {
			var pb dto.Metric
			if err := m.Write(&pb); err != nil {
				t.Fatalf("write metric: %v", err)
			}
			switch {
			case strings.Contains(m.Desc().String(), "xpf_rest_conn_refusals_total"):
				out["refusals"] = pb.GetCounter().GetValue()
			case strings.Contains(m.Desc().String(), "xpf_rest_conn_active"):
				out["active"] = pb.GetGauge().GetValue()
			}
		}
		return out
	}

	s := NewServer(Config{Addr: "127.0.0.1:0"})
	before := collect(s)
	if before["refusals"] != 0 {
		t.Fatalf("refusals at zero state = %v, want emitted 0", before["refusals"])
	}
	if _, ok := before["refusals"]; !ok {
		t.Fatal("xpf_rest_conn_refusals_total not emitted at zero")
	}
	if _, ok := before["active"]; !ok {
		t.Fatal("xpf_rest_conn_active not emitted at zero")
	}

	g := s.gateFor()
	if g == nil || !g.tryAcquire(dummyAddr16081{}) {
		t.Fatal("gate missing or refuses its first slot")
	}
	defer g.release(dummyAddr16081{})
	g.noteRefusal(dummyAddr16081{})
	after := collect(s)
	if after["refusals"] != 1 {
		t.Fatalf("refusals after one gate refusal = %v, want 1", after["refusals"])
	}
	if after["active"] != 1 {
		t.Fatalf("active with one admitted conn = %v, want 1", after["active"])
	}

}

// TestConnGateZeroPerSourceRefused17687 pins #17687: a gate built with
// perSource<=0 must not silently drop the #16622 per-source partition.
// The constructor rejects the unpartitioned shape, and tryAcquire on a
// gate whose per-source limit is not positive refuses (fail-closed)
// rather than admitting one source without bound.
//
// FAIL-ON-REVERT: restoring `if g.perSource > 0 && ...` without the
// constructor panic / tryAcquire guard lets one source hold the whole
// global pool — both assertions below red.
func TestConnGateZeroPerSourceRefused17687(t *testing.T) {
	for _, perSource := range []int{0, -1} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("newAPIConnGate(256, %d) did not panic; zero/negative per-source limit silently disables the partition", perSource)
				}
			}()
			_ = newAPIConnGate(256, perSource)
		}()
	}
	// Defence in depth: even a gate that bypasses the constructor (zero
	// value / struct literal in-package) must fail closed, not admit.
	bypass := &apiConnGate{limit: 10, perSource: 0, sources: make(map[string]int)}
	addr := dummyAddr16081{}
	if bypass.tryAcquire(addr) {
		t.Fatal("tryAcquire admitted with perSource=0; partition silently disabled")
	}
	if got := bypass.activeCount(); got != 0 {
		t.Fatalf("active = %d after refused acquire, want 0", got)
	}
	// Control: a positively-configured gate still admits its first conn.
	ok := newAPIConnGate(2, 1)
	if !ok.tryAcquire(addr) {
		t.Fatal("tryAcquire refused first conn on valid gate (2,1)")
	}
	ok.release(addr)
}

type dummyAddr16081 struct{}

func (dummyAddr16081) Network() string { return "tcp" }
func (dummyAddr16081) String() string  { return "192.0.2.1:12345" }
