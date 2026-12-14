package flowexport

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type interruptibleBlockingConn struct {
	net.Conn
	started chan struct{}
	closed  chan struct{}
	once    sync.Once
	start   sync.Once
	mu      sync.Mutex
	dl      time.Time
	writes  atomic.Int32
}

func (c *interruptibleBlockingConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.dl = t
	c.mu.Unlock()
	return nil
}

func (c *interruptibleBlockingConn) Write(b []byte) (int, error) {
	c.writes.Add(1)
	c.start.Do(func() { close(c.started) })
	c.mu.Lock()
	dl := c.dl
	c.mu.Unlock()
	timer := time.NewTimer(time.Until(dl))
	defer timer.Stop()
	select {
	case <-c.closed:
		return 0, net.ErrClosed
	case <-timer.C:
		return 0, timeoutError{}
	}
}

func (c *interruptibleBlockingConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *interruptibleBlockingConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
}

// TestCollectorConnsCloseDoesNotBlockBehindMultiCollectorWrites_19703 pins
// #19703: when writeAll is stalled inside blocking collector writes with a long
// per-collector timeout across multiple collectors, cc.close() must return
// promptly (independent of collector count), interrupt the active blocked
// write immediately, skip remaining collectors, and prevent any post-close
// redial.
func TestCollectorConnsCloseDoesNotBlockBehindMultiCollectorWrites_19703(t *testing.T) {
	origTimeout := collectorWriteTimeout
	collectorWriteTimeout = 3 * time.Second
	t.Cleanup(func() { collectorWriteTimeout = origTimeout })

	const numCollectors = 4
	conns := make([]*interruptibleBlockingConn, numCollectors)
	entries := make([]*collectorConn, numCollectors)
	for i := 0; i < numCollectors; i++ {
		bc := &interruptibleBlockingConn{
			started: make(chan struct{}),
			closed:  make(chan struct{}),
		}
		conns[i] = bc
		entries[i] = &collectorConn{
			addr:    "192.0.2.1:4739",
			conn:    bc,
			healthy: true,
		}
	}
	cc := &collectorConns{conns: entries}

	writeDone := make(chan bool, 1)
	go func() {
		writeDone <- cc.writeAll([]byte("ipfix-test"), "test write failed")
	}()

	// Wait until the first collector's blocking Write is active.
	select {
	case <-conns[0].started:
	case <-time.After(2 * time.Second):
		t.Fatal("first collector Write did not start")
	}

	// Close must return almost immediately (well below 1x collectorWriteTimeout,
	// let alone 4x) and interrupt the blocked write.
	start := time.Now()
	cc.close()
	closeElapsed := time.Since(start)
	if closeElapsed > 250*time.Millisecond {
		t.Fatalf("cc.close() blocked for %v behind active collector writes (want <250ms)", closeElapsed)
	}

	select {
	case ok := <-writeDone:
		if ok {
			t.Fatal("writeAll succeeded despite close")
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("blocked writeAll did not return promptly after cc.close()")
	}

	// Subsequent collectors must not have been written after close.
	for i := 1; i < numCollectors; i++ {
		if w := conns[i].writes.Load(); w != 0 {
			t.Fatalf("collector[%d] received %d writes after close, want 0", i, w)
		}
	}
}

// TestCollectorConnsCloseFencesInFlightRedial_19703 ensures a stale-source
// redial racing cc.close() closes the newly dialed socket immediately and never
// installs it or dials again after close.
func TestCollectorConnsCloseFencesInFlightRedial_19703(t *testing.T) {
	origLocalAddrs := localAddrsFn
	origDial := dialUDPContext
	origGrace := staleSourceGrace
	t.Cleanup(func() {
		localAddrsFn = origLocalAddrs
		dialUDPContext = origDial
		staleSourceGrace = origGrace
	})
	staleSourceGrace = 0
	// Report no assigned local addresses so sourceStale() triggers a redial.
	localAddrsFn = func() ([]net.Addr, error) {
		_, ipn, _ := net.ParseCIDR("198.51.100.99/32")
		return []net.Addr{ipn}, nil
	}

	dialEntered := make(chan struct{})
	dialRelease := make(chan struct{})
	var dialCount atomic.Int32
	var dialedClosed atomic.Bool
	dialedConn := &interruptibleBlockingConn{
		started: make(chan struct{}),
		closed:  make(chan struct{}),
	}
	dialUDPContext = func(_ context.Context, _ string, _ *net.UDPAddr, _ string) (net.Conn, error) {
		dialCount.Add(1)
		close(dialEntered)
		<-dialRelease
		return &closeTrackingConn{Conn: dialedConn, onClose: func() { dialedClosed.Store(true) }}, nil
	}

	origConn := &interruptibleBlockingConn{
		started: make(chan struct{}),
		closed:  make(chan struct{}),
	}
	cc := &collectorConns{conns: []*collectorConn{{
		addr:     "192.0.2.5:4739",
		conn:     origConn,
		healthy:  true,
		dialedAt: time.Now().Add(-time.Hour),
	}}}

	writeDone := make(chan struct{})
	go func() {
		defer close(writeDone)
		_ = cc.writeAll([]byte("pkt"), "test")
	}()

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("stale-source redial did not start")
	}

	// Close while redial is in flight: must return immediately, not wait on dial.
	start := time.Now()
	cc.close()
	if d := time.Since(start); d > 250*time.Millisecond {
		t.Fatalf("cc.close() blocked for %v behind in-flight redial", d)
	}

	// Release redial; newly dialed socket must be closed immediately and never installed.
	close(dialRelease)
	select {
	case <-writeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("writeAll did not exit after redial finished")
	}
	if !dialedClosed.Load() {
		t.Fatal("redialed socket leaked instead of being closed after concurrent cc.close()")
	}

	// Subsequent writeAll after close must not redial.
	if cc.writeAll([]byte("pkt2"), "test") {
		t.Fatal("post-close writeAll unexpectedly succeeded")
	}
	if got := dialCount.Load(); got != 1 {
		t.Fatalf("dialCount = %d after post-close writeAll, want 1 (no post-close redial)", got)
	}
}

type closeTrackingConn struct {
	net.Conn
	onClose func()
}

func (c *closeTrackingConn) Close() error {
	if c.onClose != nil {
		c.onClose()
	}
	return c.Conn.Close()
}
