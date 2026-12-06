// icmp_cancel_19515_test.go — #19515: probeICMP reply wait must be immediately
// interruptible when the probe context is cancelled (Manager.StopAll, config
// re-apply, HA gating transition, daemon shutdown) instead of blocking in
// conn.ReadFrom for up to icmpProbeTimeout (3s) while callers hold rpmMu and
// applySem.
package rpm

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// deadlineAwareICMPConn models a real net.PacketConn whose blocked ReadFrom
// wakes immediately when SetReadDeadline moves the deadline into the past
// (or when Close is called). It also tracks SetReadDeadline / Close calls so
// tests can verify hoisted deadline setup, zero AfterFunc leaks, and clean
// socket teardown under -race.
type deadlineAwareICMPConn struct {
	mu              sync.Mutex
	deadline        time.Time
	deadlineChanged chan struct{}
	closedCh        chan struct{}
	closeOnce       sync.Once
	writtenCh       chan struct{}
	writeOnce       sync.Once
	inReadCh        chan struct{}
	readOnce        sync.Once
	readCalls       atomic.Int32
	readNotify      chan int32
	replies         chan fakeReply
	respond         func(b []byte, dst net.Addr) []fakeReply
	failFast        bool

	closeCount      atomic.Int32
	readDeadlineOps atomic.Int32
	postCloseOps    atomic.Int32
	closed          atomic.Bool
}

func newDeadlineAwareICMPConn(respond func(b []byte, dst net.Addr) []fakeReply) *deadlineAwareICMPConn {
	return &deadlineAwareICMPConn{
		deadlineChanged: make(chan struct{}, 1),
		closedCh:        make(chan struct{}),
		writtenCh:       make(chan struct{}),
		inReadCh:        make(chan struct{}),
		readNotify:      make(chan int32, 16),
		replies:         make(chan fakeReply, 8),
		respond:         respond,
	}
}

func (c *deadlineAwareICMPConn) WriteTo(b []byte, addr net.Addr) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	cp := append([]byte(nil), b...)
	if c.respond != nil {
		for _, r := range c.respond(cp, addr) {
			c.replies <- r
		}
	}
	c.writeOnce.Do(func() { close(c.writtenCh) })
	return len(b), nil
}

func (c *deadlineAwareICMPConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n := c.readCalls.Add(1)
	c.readOnce.Do(func() { close(c.inReadCh) })
	select {
	case c.readNotify <- n:
	default:
	}
	if c.failFast {
		select {
		case r := <-c.replies:
			copied := copy(b, r.data)
			return copied, r.peer, nil
		default:
			return 0, nil, &net.OpError{Op: "read", Err: timeoutError{}}
		}
	}
	for {
		if c.closed.Load() {
			return 0, nil, &net.OpError{Op: "read", Err: net.ErrClosed}
		}
		c.mu.Lock()
		deadline := c.deadline
		c.mu.Unlock()

		var timer *time.Timer
		var timeout <-chan time.Time
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, nil, &net.OpError{Op: "read", Err: timeoutError{}}
			}
			timer = time.NewTimer(d)
			timeout = timer.C
		}

		select {
		case r := <-c.replies:
			if timer != nil {
				timer.Stop()
			}
			n := copy(b, r.data)
			return n, r.peer, nil
		case <-timeout:
			return 0, nil, &net.OpError{Op: "read", Err: timeoutError{}}
		case <-c.deadlineChanged:
			if timer != nil {
				timer.Stop()
			}
			// Re-evaluate updated deadline on next iteration.
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, &net.OpError{Op: "read", Err: net.ErrClosed}
		}
	}
}

func (c *deadlineAwareICMPConn) SetReadDeadline(t time.Time) error {
	if c.closed.Load() {
		c.postCloseOps.Add(1)
		return net.ErrClosed
	}
	c.readDeadlineOps.Add(1)
	c.mu.Lock()
	c.deadline = t
	c.mu.Unlock()
	select {
	case c.deadlineChanged <- struct{}{}:
	default:
	}
	return nil
}

func (c *deadlineAwareICMPConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *deadlineAwareICMPConn) SetWriteDeadline(t time.Time) error {
	if c.closed.Load() {
		c.postCloseOps.Add(1)
		return net.ErrClosed
	}
	return nil
}
func (c *deadlineAwareICMPConn) LocalAddr() net.Addr { return &net.IPAddr{} }

func (c *deadlineAwareICMPConn) Close() error {
	c.closeCount.Add(1)
	c.closed.Store(true)
	c.closeOnce.Do(func() { close(c.closedCh) })
	return nil
}

// realNetpollPacketConn wraps a real kernel *net.UDPConn so ReadFrom and
// SetReadDeadline exercise Go's actual internal/poll.FD + Linux epoll
// netpoller without requiring CAP_NET_RAW. WriteTo succeeds locally and
// notifies writtenCh; ReadFrom signals inReadCh before blocking in the kernel.
type realNetpollPacketConn struct {
	net.PacketConn
	writtenCh chan struct{}
	writeOnce sync.Once
	inReadCh  chan struct{}
	readOnce  sync.Once
}

func (r *realNetpollPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	r.writeOnce.Do(func() { close(r.writtenCh) })
	return len(b), nil
}

func (r *realNetpollPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	r.readOnce.Do(func() { close(r.inReadCh) })
	return r.PacketConn.ReadFrom(b)
}

// TestStopAllInterruptsInflightICMPRead19515 is the #19515 acceptance test:
// an active icmp-ping test waiting on a blackholed target (3s read deadline)
// must be interrupted promptly when Manager.StopAll cancels probeCtx, returning
// well under 200ms while preserving #5852 neutral-cancellation semantics (zero
// events, zero transitions) and closing the socket cleanly.
func TestStopAllInterruptsInflightICMPRead19515(t *testing.T) {
	conn := newDeadlineAwareICMPConn(nil) // blackholed: never replies
	m := New()
	m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
		return conn, nil
	}

	var transitions, events atomic.Int32
	m.SetTransitionCallback(func(Transition) { transitions.Add(1) })
	m.SetEventCallback(func(Event) { events.Add(1) })

	cfg := &config.RPMConfig{
		Probes: map[string]*config.RPMProbe{
			"WAN": {
				Name: "WAN",
				Tests: map[string]*config.RPMTest{
					"ping": {
						Name:                "ping",
						ProbeType:           "icmp-ping",
						Target:              "192.0.2.10",
						ProbeCount:          1,
						ProbeInterval:       1,
						TestInterval:        60,
						ThresholdSuccessive: 1,
					},
				},
			},
		},
	}

	m.Apply(context.Background(), cfg)

	select {
	case <-conn.writtenCh:
	case <-time.After(2 * time.Second):
		m.StopAll()
		t.Fatal("timed out waiting for ICMP echo WriteTo")
	}
	select {
	case <-conn.inReadCh:
	case <-time.After(2 * time.Second):
		m.StopAll()
		t.Fatal("timed out waiting for ICMP ReadFrom")
	}

	start := time.Now()
	m.StopAll()
	elapsed := time.Since(start)

	const budget = 200 * time.Millisecond
	if elapsed >= budget {
		t.Fatalf("Manager.StopAll took %v while ICMP probe blocked in ReadFrom, want < %v (#19515)", elapsed, budget)
	}
	if got := transitions.Load(); got != 0 {
		t.Fatalf("StopAll fired %d transitions during cancel, want 0 (#5852 neutral cancel)", got)
	}
	if got := events.Load(); got != 0 {
		t.Fatalf("StopAll fired %d events during cancel, want 0 (#5852 neutral cancel)", got)
	}
	if got := conn.closeCount.Load(); got != 1 {
		t.Fatalf("conn.Close called %d times, want 1", got)
	}
}

// TestApplyReapplyPreservesPassingVerdictOnCancel19515 verifies the real
// daemon re-apply path: a passing icmp-ping test whose next cycle is blocked
// on a dead uplink stops promptly on re-Apply, carries its "pass" verdict
// (#6561), and fires no spurious fail transition or loss event (#5852).
func TestApplyReapplyPreservesPassingVerdictOnCancel19515(t *testing.T) {
	target := net.ParseIP("192.0.2.10")
	var call atomic.Int32
	conn1 := newDeadlineAwareICMPConn(func(b []byte, _ net.Addr) []fakeReply {
		return []fakeReply{echoReply(t, b, false, false, target)}
	})
	conn2 := newDeadlineAwareICMPConn(nil) // blackholed on second probe
	conn3 := newDeadlineAwareICMPConn(nil) // third probe started by re-Apply

	m := New()
	m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
		switch call.Add(1) {
		case 1:
			return conn1, nil
		case 2:
			return conn2, nil
		default:
			return conn3, nil
		}
	}

	passCh := make(chan struct{}, 1)
	var failTransitions, failEvents atomic.Int32
	m.SetTransitionCallback(func(tr Transition) {
		if tr.Status == "pass" {
			select {
			case passCh <- struct{}{}:
			default:
			}
		} else {
			failTransitions.Add(1)
		}
	})
	m.SetEventCallback(func(ev Event) {
		if ev.Name == "ping_probe_failed" || ev.Name == "ping_test_failed" {
			failEvents.Add(1)
		}
	})

	cfg := &config.RPMConfig{
		Probes: map[string]*config.RPMProbe{
			"WAN": {
				Name: "WAN",
				Tests: map[string]*config.RPMTest{
					"ping": {
						Name:                "ping",
						ProbeType:           "icmp-ping",
						Target:              "192.0.2.10",
						ProbeCount:          1,
						ProbeInterval:       1,
						TestInterval:        1,
						ThresholdSuccessive: 1,
					},
				},
			},
		},
	}

	m.Apply(context.Background(), cfg)
	defer m.StopAll()

	select {
	case <-passCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for initial passing probe")
	}

	// Wait for the second cycle's blackholed probe to block in ReadFrom.
	select {
	case <-conn2.inReadCh:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for second cycle ICMP ReadFrom")
	}

	start := time.Now()
	m.Apply(context.Background(), cfg)
	elapsed := time.Since(start)

	const budget = 200 * time.Millisecond
	if elapsed >= budget {
		t.Fatalf("re-Apply took %v while ICMP probe blocked in ReadFrom, want < %v (#19515)", elapsed, budget)
	}
	if got := failTransitions.Load(); got != 0 {
		t.Fatalf("re-Apply cancel fired %d fail transitions, want 0 (#5852)", got)
	}
	if got := failEvents.Load(); got != 0 {
		t.Fatalf("re-Apply cancel fired %d fail events, want 0 (#5852)", got)
	}
	results := m.Results()
	if len(results) != 1 || results[0].LastStatus != "pass" {
		t.Fatalf("carried result after re-Apply = %+v, want LastStatus=pass (#6561)", results)
	}
}

// TestProbeICMPCancelDuringReadFrom19515 verifies direct probeICMP
// cancellation for both IPv4 and IPv6 targets while blocked in ReadFrom.
func TestProbeICMPCancelDuringReadFrom19515(t *testing.T) {
	cases := []struct {
		name   string
		target string
	}{
		{name: "ipv4", target: "192.0.2.10"},
		{name: "ipv6", target: "2001:db8::10"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn := newDeadlineAwareICMPConn(nil)
			m := New()
			m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
				return conn, nil
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			errCh := make(chan error, 1)
			go func() {
				_, err := m.probeICMP(ctx, &config.RPMTest{Name: "t", Target: tc.target}, probeSockOpts{})
				errCh <- err
			}()

			select {
			case <-conn.inReadCh:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for ReadFrom")
			}

			start := time.Now()
			cancel()

			select {
			case err := <-errCh:
				elapsed := time.Since(start)
				if elapsed >= 200*time.Millisecond {
					t.Fatalf("probeICMP(%s) took %v after cancel, want < 200ms", tc.name, elapsed)
				}
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("probeICMP(%s) err = %v, want context.Canceled", tc.name, err)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("probeICMP(%s) did not return after cancel", tc.name)
			}

			if got := conn.closeCount.Load(); got != 1 {
				t.Fatalf("conn.Close called %d times, want 1", got)
			}
		})
	}
}

// TestProbeICMPAlreadyCanceledCtx19515 verifies that an already-cancelled ctx
// returns context.Canceled immediately without opening a socket or sending.
func TestProbeICMPAlreadyCanceledCtx19515(t *testing.T) {
	var listens atomic.Int32
	m := New()
	m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
		listens.Add(1)
		return newDeadlineAwareICMPConn(nil), nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := m.probeICMP(ctx, &config.RPMTest{Name: "t", Target: "192.0.2.10"}, probeSockOpts{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("probeICMP with already-cancelled ctx err = %v, want context.Canceled", err)
	}
	if got := listens.Load(); got != 0 {
		t.Fatalf("probeICMP opened %d sockets for already-cancelled ctx, want 0", got)
	}
}

// TestProbeICMPNormalReplyNoPrematureDeadline19515 verifies that a delayed
// valid reply succeeds cleanly and that stopping the context AfterFunc on
// normal return prevents any subsequent context cancel from touching the
// closed socket (no leaked AfterFunc closures on long-lived contexts).
func TestProbeICMPNormalReplyNoPrematureDeadline19515(t *testing.T) {
	target := net.ParseIP("192.0.2.10")
	conn := newDeadlineAwareICMPConn(nil)
	conn.respond = func(b []byte, _ net.Addr) []fakeReply {
		reply := echoReply(t, b, false, false, target)
		go func() {
			time.Sleep(25 * time.Millisecond)
			conn.replies <- reply
		}()
		return nil
	}

	m := New()
	m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
		return conn, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	rtt, err := m.probeICMP(ctx, &config.RPMTest{Name: "t", Target: "192.0.2.10"}, probeSockOpts{})
	if err != nil {
		t.Fatalf("probeICMP normal reply failed: %v", err)
	}
	if rtt < 20*time.Millisecond {
		t.Fatalf("probeICMP rtt = %v, want >= 20ms", rtt)
	}
	if got := conn.closeCount.Load(); got != 1 {
		t.Fatalf("conn.Close called %d times, want 1", got)
	}

	// Cancel the parent context AFTER probeICMP returned: the AfterFunc must
	// have been stopped cleanly and never touch the closed conn.
	cancel()
	time.Sleep(20 * time.Millisecond)
	if got := conn.postCloseOps.Load(); got != 0 {
		t.Fatalf("post-close SetReadDeadline calls = %d, want 0 (leaked AfterFunc)", got)
	}
}

// TestProbeICMPCancelBetweenForeignReplies19515 verifies the hoisted
// SetReadDeadline invariant: the read loop must NOT re-arm SetReadDeadline
// after every foreign packet (which could overwrite an expired cancel deadline
// back to +3s), and cancelling after foreign packets wakes ReadFrom promptly.
func TestProbeICMPCancelBetweenForeignReplies19515(t *testing.T) {
	target := net.ParseIP("192.0.2.10")
	other := net.ParseIP("192.0.2.99")
	conn := newDeadlineAwareICMPConn(func(b []byte, _ net.Addr) []fakeReply {
		return []fakeReply{
			echoReply(t, b, false, true, target), // mismatched ID
			echoReply(t, b, false, false, other), // wrong peer
		}
	})

	m := New()
	m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
		return conn, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		_, err := m.probeICMP(ctx, &config.RPMTest{Name: "t", Target: "192.0.2.10"}, probeSockOpts{})
		errCh <- err
	}()

	// Wait deterministically for WriteTo and for the 3rd ReadFrom entry (after
	// both foreign replies have been consumed and rejected).
	select {
	case <-conn.writtenCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WriteTo")
	}
	waitTimer := time.NewTimer(2 * time.Second)
	defer waitTimer.Stop()
	for conn.readCalls.Load() < 3 {
		select {
		case <-conn.readNotify:
		case <-waitTimer.C:
			t.Fatalf("timed out waiting for 3rd ReadFrom after foreign replies (got %d)", conn.readCalls.Load())
		}
	}

	if ops := conn.readDeadlineOps.Load(); ops != 1 {
		t.Fatalf("SetReadDeadline called %d times across foreign replies, want 1 (must be hoisted before loop)", ops)
	}

	start := time.Now()
	cancel()

	select {
	case err := <-errCh:
		if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
			t.Fatalf("probeICMP took %v after cancel following foreign replies, want < 200ms", elapsed)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("probeICMP err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("probeICMP hung after cancel following foreign replies")
	}
}

// TestProbeICMPRealNetpollSocketCancel19515 exercises Go's real netpoller
// (internal/poll.FD + epoll on Linux) via an unprivileged udp4 PacketConn
// wrapped so WriteTo is local while ReadFrom/SetReadDeadline/Close run on the
// genuine OS socket.
func TestProbeICMPRealNetpollSocketCancel19515(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket(udp4): %v", err)
	}
	defer pc.Close()
	wrapped := &realNetpollPacketConn{
		PacketConn: pc,
		writtenCh:  make(chan struct{}),
		inReadCh:   make(chan struct{}),
	}

	m := New()
	m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
		return wrapped, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		_, err := m.probeICMP(ctx, &config.RPMTest{Name: "t", Target: "192.0.2.10"}, probeSockOpts{})
		errCh <- err
	}()

	select {
	case <-wrapped.writtenCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WriteTo on real netpoll conn")
	}
	select {
	case <-wrapped.inReadCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for ReadFrom on real netpoll conn")
	}

	start := time.Now()
	cancel()

	select {
	case err := <-errCh:
		if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
			t.Fatalf("real netpoll ReadFrom took %v after cancel, want < 200ms (#19515)", elapsed)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("real netpoll probeICMP err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("real netpoll probeICMP did not unblock after cancel")
	}
}

// TestProbeICMPGenuineTimeoutStillCountsAsLoss19515 guards against
// over-neutralization on both timeout branches:
//   - live_ctx_socket_timeout_counts_as_loss: a socket-level timeout while the
//     shared context stays live (ctx.Err() == nil) must return a "timed out"
//     error (not context.Canceled, not ErrProbeSetup) AND count as genuine
//     path loss in runSingleTest (#5852).
//   - ctx_deadline_exceeded_preserves_timed_out: a context deadline must still
//     return a "timed out" error wrapping context.DeadlineExceeded.
func TestProbeICMPGenuineTimeoutStillCountsAsLoss19515(t *testing.T) {
	t.Run("live_ctx_socket_timeout_counts_as_loss", func(t *testing.T) {
		m := New()
		m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
			c := newDeadlineAwareICMPConn(nil)
			c.failFast = true
			return c, nil
		}

		ctx := context.Background()
		test := &config.RPMTest{Name: "t", Target: "192.0.2.10"}
		_, err := m.probeICMP(ctx, test, probeSockOpts{})
		if err == nil {
			t.Fatal("probeICMP returned nil on live-ctx socket timeout, want error")
		}
		if ctx.Err() != nil {
			t.Fatalf("live context unexpectedly done: %v", ctx.Err())
		}
		if errors.Is(err, context.Canceled) {
			t.Fatalf("probeICMP live-ctx timeout err = %v, must not be context.Canceled", err)
		}
		if errors.Is(err, ErrProbeSetup) {
			t.Fatalf("probeICMP live-ctx timeout err = %v, must not be ErrProbeSetup", err)
		}
		if !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("probeICMP live-ctx timeout err = %v, want 'timed out'", err)
		}

		var transitions, events atomic.Int32
		m.SetTransitionCallback(func(tr Transition) {
			if tr.Status == "fail" {
				transitions.Add(1)
			}
		})
		m.SetEventCallback(func(Event) { events.Add(1) })
		seedPassingResult(m)

		m.runSingleTest(ctx, "WAN", test, "WAN/t", 1, 0, 1)

		r := m.results["WAN/t"]
		if r.TotalSent != 1 || r.SuccFail != 1 || r.LastStatus != "fail" {
			t.Fatalf("live-ctx socket timeout did not count as path loss: %+v", r)
		}
		if got := transitions.Load(); got != 1 {
			t.Fatalf("live-ctx socket timeout fired %d fail transitions, want 1", got)
		}
		if got := events.Load(); got != 2 {
			t.Fatalf("live-ctx socket timeout fired %d events, want 2 (probe_failed + test_failed)", got)
		}
	})

	t.Run("ctx_deadline_exceeded_preserves_timed_out", func(t *testing.T) {
		var listens atomic.Int32
		m := New()
		m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
			listens.Add(1)
			return newDeadlineAwareICMPConn(nil), nil
		}

		// Already-expired deadline deterministically exercises icmpCtxErr's
		// DeadlineExceeded branch without racing two equal timers.
		expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancelExpired()

		_, err := m.probeICMP(expiredCtx, &config.RPMTest{Name: "t", Target: "192.0.2.10"}, probeSockOpts{})
		if err == nil {
			t.Fatal("probeICMP returned nil on expired ctx deadline, want error")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("probeICMP expired-ctx err = %v, want context.DeadlineExceeded", err)
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, ErrProbeSetup) {
			t.Fatalf("probeICMP expired-ctx err = %v, must not be Canceled or ErrProbeSetup", err)
		}
		if !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("probeICMP expired-ctx err = %v, want 'timed out'", err)
		}
		if got := listens.Load(); got != 0 {
			t.Fatalf("probeICMP opened %d sockets for already-expired ctx, want 0", got)
		}

		// A short in-flight WithTimeout also completes with a non-cancel
		// "timed out" error after opening the socket and sending the echo.
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
		defer cancel()

		_, err = m.probeICMP(ctx, &config.RPMTest{Name: "t", Target: "192.0.2.10"}, probeSockOpts{})
		if err == nil {
			t.Fatal("probeICMP returned nil on WithTimeout, want error")
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, ErrProbeSetup) {
			t.Fatalf("probeICMP WithTimeout err = %v, must not be Canceled or ErrProbeSetup", err)
		}
		if !strings.Contains(err.Error(), "timed out") {
			t.Fatalf("probeICMP WithTimeout err = %v, want 'timed out'", err)
		}
	})
}

// TestCancelThenStopAllInterruptsICMP19515 mirrors the daemon shutdown Tier 0
// -> Tier 2 sequence (#19108): Cancel() cancels probeCtx without waiting, and
// StopAll() joins the goroutine well inside shutdownRPMStopCap (300ms).
func TestCancelThenStopAllInterruptsICMP19515(t *testing.T) {
	conn := newDeadlineAwareICMPConn(nil)
	m := New()
	m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
		return conn, nil
	}

	cfg := &config.RPMConfig{
		Probes: map[string]*config.RPMProbe{
			"WAN": {
				Name: "WAN",
				Tests: map[string]*config.RPMTest{
					"ping": {
						Name:                "ping",
						ProbeType:           "icmp-ping",
						Target:              "192.0.2.10",
						ProbeCount:          1,
						ProbeInterval:       1,
						TestInterval:        60,
						ThresholdSuccessive: 1,
					},
				},
			},
		},
	}

	m.Apply(context.Background(), cfg)
	select {
	case <-conn.inReadCh:
	case <-time.After(2 * time.Second):
		m.StopAll()
		t.Fatal("timed out waiting for ICMP ReadFrom")
	}

	start := time.Now()
	m.Cancel()
	m.StopAll()
	if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
		t.Fatalf("Cancel+StopAll took %v, want < 200ms (#19515)", elapsed)
	}
	if got := conn.closeCount.Load(); got != 1 {
		t.Fatalf("conn.Close called %d times, want 1", got)
	}
}

// TestProbeICMPCancelRacesReplyNoRaceOrDeadlock19515 stresses the boundary
// where context cancellation races a concurrent matching reply and defer
// conn.Close(): stopCancel()/cancelDone must never deadlock and must never
// allow AfterFunc to touch conn after Close().
func TestProbeICMPCancelRacesReplyNoRaceOrDeadlock19515(t *testing.T) {
	target := net.ParseIP("192.0.2.10")
	test := &config.RPMTest{Name: "t", Target: "192.0.2.10"}

	for range 50 {
		conn := newDeadlineAwareICMPConn(nil)
		ctx, cancel := context.WithCancel(context.Background())
		conn.respond = func(b []byte, _ net.Addr) []fakeReply {
			reply := echoReply(t, b, false, false, target)
			go cancel()
			return []fakeReply{reply}
		}

		m := New()
		m.icmpListen = func(network, laddr string, opts probeSockOpts) (net.PacketConn, error) {
			return conn, nil
		}

		_, err := m.probeICMP(ctx, test, probeSockOpts{})
		cancel()
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("unexpected error in cancel-vs-reply race: %v", err)
		}
		if got := conn.closeCount.Load(); got != 1 {
			t.Fatalf("conn.Close called %d times, want 1", got)
		}
		if got := conn.postCloseOps.Load(); got != 0 {
			t.Fatalf("post-close SetReadDeadline calls = %d, want 0", got)
		}
	}
}
