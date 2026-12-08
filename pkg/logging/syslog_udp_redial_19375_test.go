package logging

import (
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type fakeClock19375 struct {
	mu  sync.Mutex
	cur time.Time
}

func newFakeClock19375() *fakeClock19375 {
	return &fakeClock19375{cur: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}
}

func (fc *fakeClock19375) Now() time.Time {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	return fc.cur
}

func (fc *fakeClock19375) Advance(d time.Duration) {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	fc.cur = fc.cur.Add(d)
}

type udpRedialConn19375 struct {
	mu         sync.Mutex
	localAddr  net.Addr
	remoteAddr net.Addr
	writeErr   error
	writes     [][]byte
	closed     atomic.Bool
	closeCount atomic.Int64
	onClose    chan struct{}
	closeOnce  sync.Once
}

func newUDPRedialConn19375(local, remote string) *udpRedialConn19375 {
	var la, ra net.Addr
	if local != "" {
		la, _ = net.ResolveUDPAddr("udp", local)
	}
	if remote != "" {
		ra, _ = net.ResolveUDPAddr("udp", remote)
	}
	return &udpRedialConn19375{localAddr: la, remoteAddr: ra}
}

func (c *udpRedialConn19375) Read([]byte) (int, error) { return 0, nil }
func (c *udpRedialConn19375) Write(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	cp := append([]byte(nil), b...)
	c.writes = append(c.writes, cp)
	return len(b), nil
}
func (c *udpRedialConn19375) Close() error {
	c.closed.Store(true)
	c.closeCount.Add(1)
	if c.onClose != nil {
		c.closeOnce.Do(func() { close(c.onClose) })
	}
	return nil
}
func (c *udpRedialConn19375) LocalAddr() net.Addr              { return c.localAddr }
func (c *udpRedialConn19375) RemoteAddr() net.Addr             { return c.remoteAddr }
func (c *udpRedialConn19375) SetDeadline(time.Time) error      { return nil }
func (c *udpRedialConn19375) SetReadDeadline(time.Time) error  { return nil }
func (c *udpRedialConn19375) SetWriteDeadline(time.Time) error { return nil }
func (c *udpRedialConn19375) setWriteErr(err error) {
	c.mu.Lock()
	c.writeErr = err
	c.mu.Unlock()
}
func (c *udpRedialConn19375) writeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.writes)
}

func withSyslogLocalAddrs19375(t *testing.T, fn func() ([]net.Addr, error)) {
	t.Helper()
	prev := syslogLocalAddrsFn
	syslogLocalAddrsFn = fn
	t.Cleanup(func() { syslogLocalAddrsFn = prev })
}

func ipNetList19375(cidrs ...string) []net.Addr {
	out := make([]net.Addr, 0, len(cidrs))
	for _, s := range cidrs {
		ip, ipNet, err := net.ParseCIDR(s)
		if err == nil {
			out = append(out, &net.IPNet{IP: ip, Mask: ipNet.Mask})
			continue
		}
		if parsed := net.ParseIP(s); parsed != nil {
			bits := 32
			if parsed.To4() == nil {
				bits = 128
			}
			out = append(out, &net.IPNet{IP: parsed, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return out
}

func wrapUDPOpErr19375(errno syscall.Errno) error {
	return &net.OpError{
		Op:  "write",
		Net: "udp",
		Err: os.NewSyscallError("write", errno),
	}
}

// TestUDPSyslogRedialOnWriteErrors19375 verifies that connected UDP SyslogClient
// has zero socket churn and zero extra local-address checks on healthy writes,
// re-dials immediately when Write returns source/route errnos (ENETUNREACH,
// EADDRNOTAVAIL, EINVAL, EHOSTUNREACH), closes the stale conn (no FD leak),
// retries the failed datagram on both Send and SendBinary, and resumes steady
// delivery without further churn (#19375).
func TestUDPSyslogRedialOnWriteErrors19375(t *testing.T) {
	cases := []struct {
		name   string
		errno  syscall.Errno
		binary bool
	}{
		{name: "ENETUNREACH_text", errno: syscall.ENETUNREACH},
		{name: "EADDRNOTAVAIL_text", errno: syscall.EADDRNOTAVAIL},
		{name: "EINVAL_text", errno: syscall.EINVAL},
		{name: "EHOSTUNREACH_text", errno: syscall.EHOSTUNREACH},
		{name: "EADDRNOTAVAIL_binary", errno: syscall.EADDRNOTAVAIL, binary: true},
		{name: "EINVAL_binary", errno: syscall.EINVAL, binary: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fc := newFakeClock19375()
			var addrLookups atomic.Int64
			withSyslogLocalAddrs19375(t, func() ([]net.Addr, error) {
				addrLookups.Add(1)
				return ipNetList19375("192.0.2.1/24"), nil
			})

			oldConn := newUDPRedialConn19375("192.0.2.1:41001", "192.0.2.99:514")
			newConn := newUDPRedialConn19375("192.0.2.2:41002", "192.0.2.99:514")
			var dials atomic.Int64

			c := &SyslogClient{
				hostname:           "fw1",
				remoteAddr:         "192.0.2.99:514",
				protocol:           "udp",
				Facility:           FacilityLocal0,
				writeTimeout:       defaultWriteTimeout,
				reconnectCooldown:  defaultReconnectCooldown,
				conn:               oldConn,
				udpLastSourceCheck: fc.Now(),
				nowFn:              fc.Now,
				dialFn: func() (net.Conn, error) {
					dials.Add(1)
					return newConn, nil
				},
			}

			// Healthy steady-state writes: zero re-dials, zero InterfaceAddrs lookups.
			for i := 0; i < 5; i++ {
				if tc.binary {
					if err := c.SendBinary([]byte{1, 2, 3, 0, 5}); err != nil {
						t.Fatalf("healthy SendBinary %d: %v", i, err)
					}
				} else {
					if err := c.Send(SyslogInfo, "healthy"); err != nil {
						t.Fatalf("healthy Send %d: %v", i, err)
					}
				}
			}
			if got := dials.Load(); got != 0 {
				t.Fatalf("healthy writes dialed %d times, want 0", got)
			}
			if got := addrLookups.Load(); got != 0 {
				t.Fatalf("healthy writes called localAddrsFn %d times, want 0", got)
			}
			if oldConn.closed.Load() {
				t.Fatal("healthy conn was closed")
			}

			// Fault injection: stale-source / route error triggers immediate re-dial + retry.
			oldConn.setWriteErr(wrapUDPOpErr19375(tc.errno))
			var sendErr error
			if tc.binary {
				sendErr = c.SendBinary([]byte{9, 8, 7, 0, 5})
			} else {
				sendErr = c.Send(SyslogInfo, "after-renumber")
			}
			if sendErr != nil {
				t.Fatalf("send after %v returned error %v, want immediate redial+retry recovery", tc.errno, sendErr)
			}
			if got := dials.Load(); got != 1 {
				t.Fatalf("dials after %v = %d, want 1", tc.errno, got)
			}
			if !oldConn.closed.Load() {
				t.Fatal("stale UDP conn was not closed after re-dial swap (FD leak)")
			}
			if got := newConn.writeCount(); got != 1 {
				t.Fatalf("newConn writes = %d, want 1 (retried datagram)", got)
			}
			if c.DroppedWrites() != 0 || c.DroppedDials() != 0 || c.DroppedCooldown() != 0 {
				t.Fatalf("unexpected drops after immediate recovery: writes=%d dials=%d cooldown=%d",
					c.DroppedWrites(), c.DroppedDials(), c.DroppedCooldown())
			}

			// Steady writes after recovery: stay on newConn with zero further dials.
			for i := 0; i < 3; i++ {
				if tc.binary {
					if err := c.SendBinary([]byte{4, 5, 6, 0, 5}); err != nil {
						t.Fatalf("post-recovery SendBinary %d: %v", i, err)
					}
				} else {
					if err := c.Send(SyslogInfo, "steady-after-recovery"); err != nil {
						t.Fatalf("post-recovery Send %d: %v", i, err)
					}
				}
			}
			if got := dials.Load(); got != 1 {
				t.Fatalf("dials after steady post-recovery writes = %d, want 1 (no churn)", got)
			}
			if got := newConn.writeCount(); got != 4 {
				t.Fatalf("newConn writes = %d, want 4", got)
			}
		})
	}
}

// TestUDPSyslogRedialBackoffAndRecovery19375 proves that persistent network
// outages or failed post-redial retry writes arm capped exponential backoff
// (preventing tight-loop re-dial storms) and recover cleanly once the network
// returns (#19375).
func TestUDPSyslogRedialBackoffAndRecovery19375(t *testing.T) {
	fc := newFakeClock19375()
	origMax := udpMaxRedialBackoff
	udpMaxRedialBackoff = 4 * time.Second
	t.Cleanup(func() { udpMaxRedialBackoff = origMax })

	withSyslogLocalAddrs19375(t, func() ([]net.Addr, error) {
		return ipNetList19375("192.0.2.1/24"), nil
	})

	oldConn := newUDPRedialConn19375("192.0.2.1:41001", "192.0.2.99:514")
	oldConn.setWriteErr(wrapUDPOpErr19375(syscall.ENETUNREACH))

	var dials atomic.Int64
	var dialFail atomic.Bool
	dialFail.Store(true)
	recoveredConn := newUDPRedialConn19375("192.0.2.2:41002", "192.0.2.99:514")

	c := &SyslogClient{
		hostname:           "fw1",
		remoteAddr:         "192.0.2.99:514",
		protocol:           "udp",
		Facility:           FacilityLocal0,
		writeTimeout:       defaultWriteTimeout,
		reconnectCooldown:  1 * time.Second,
		conn:               oldConn,
		udpLastSourceCheck: fc.Now(),
		nowFn:              fc.Now,
		dialFn: func() (net.Conn, error) {
			dials.Add(1)
			if dialFail.Load() {
				return nil, syscall.ENETUNREACH
			}
			return recoveredConn, nil
		},
	}

	// t=0s: first failure attempts dial #1 -> fails -> backoff armed for 1s.
	if err := c.Send(SyslogInfo, "m0"); err == nil {
		t.Fatal("m0: expected dial error")
	}
	if dials.Load() != 1 || c.DroppedDials() != 1 {
		t.Fatalf("after m0: dials=%d droppedDials=%d, want 1/1", dials.Load(), c.DroppedDials())
	}
	if oldConn.closed.Load() {
		t.Fatal("oldConn must stay attached when re-dial fails")
	}

	// t=0.2s, 0.9s: suppressed by 1s backoff (no dial storm).
	fc.Advance(200 * time.Millisecond)
	_ = c.Send(SyslogInfo, "m1")
	fc.Advance(700 * time.Millisecond)
	_ = c.Send(SyslogInfo, "m2")
	if dials.Load() != 1 {
		t.Fatalf("dials during 1s backoff = %d, want 1", dials.Load())
	}
	if c.DroppedWrites() != 2 {
		t.Fatalf("droppedWrites during backoff = %d, want 2", c.DroppedWrites())
	}

	// t=1.0s: backoff expires -> dial #2 fails -> backoff doubles to 2s (until t=3.0s).
	fc.Advance(100 * time.Millisecond)
	if err := c.Send(SyslogInfo, "m3"); err == nil {
		t.Fatal("m3: expected dial error")
	}
	if dials.Load() != 2 {
		t.Fatalf("dials at t=1s = %d, want 2", dials.Load())
	}

	// t=2.5s: still inside 2s backoff -> no dial.
	fc.Advance(1500 * time.Millisecond)
	_ = c.Send(SyslogInfo, "m4")
	if dials.Load() != 2 {
		t.Fatalf("dials inside 2s backoff = %d, want 2", dials.Load())
	}

	// t=3.0s: dial #3 returns a conn whose retry-write ALSO fails -> arms 4s backoff.
	badNewConn := newUDPRedialConn19375("192.0.2.3:41003", "192.0.2.99:514")
	badNewConn.setWriteErr(wrapUDPOpErr19375(syscall.EHOSTUNREACH))
	c.dialFn = func() (net.Conn, error) {
		n := dials.Add(1)
		if n == 3 {
			return badNewConn, nil
		}
		return recoveredConn, nil
	}
	fc.Advance(500 * time.Millisecond)
	if err := c.Send(SyslogInfo, "m5"); err == nil {
		t.Fatal("m5: expected retry-write error")
	}
	if dials.Load() != 3 {
		t.Fatalf("dials at t=3s = %d, want 3", dials.Load())
	}
	if !oldConn.closed.Load() {
		t.Fatal("oldConn not closed when replaced by badNewConn")
	}

	// t=6.9s: still inside 4s backoff (t=3s + 4s = 7s) -> no dial.
	fc.Advance(3900 * time.Millisecond)
	_ = c.Send(SyslogInfo, "m6")
	if dials.Load() != 3 {
		t.Fatalf("dials inside 4s retry-write backoff = %d, want 3", dials.Load())
	}

	// t=7.0s: dial #4 succeeds with recoveredConn -> delivers and resets backoff!
	fc.Advance(100 * time.Millisecond)
	if err := c.Send(SyslogInfo, "m7-recovered"); err != nil {
		t.Fatalf("m7: expected recovery, got %v", err)
	}
	if dials.Load() != 4 {
		t.Fatalf("dials at t=7s = %d, want 4", dials.Load())
	}
	if !badNewConn.closed.Load() {
		t.Fatal("badNewConn not closed on recovery swap")
	}
	if recoveredConn.writeCount() != 1 {
		t.Fatalf("recoveredConn writes = %d, want 1", recoveredConn.writeCount())
	}

	// Backoff was reset on recovery: a subsequent failure re-dials immediately at t=7.0s.
	finalConn := newUDPRedialConn19375("192.0.2.4:41004", "192.0.2.99:514")
	c.dialFn = func() (net.Conn, error) {
		dials.Add(1)
		return finalConn, nil
	}
	recoveredConn.setWriteErr(wrapUDPOpErr19375(syscall.EINVAL))
	if err := c.Send(SyslogInfo, "m8-immediate"); err != nil {
		t.Fatalf("m8: expected immediate redial after backoff reset, got %v", err)
	}
	if dials.Load() != 5 {
		t.Fatalf("dials after backoff reset = %d, want 5", dials.Load())
	}
}

// TestUDPSyslogRedialSilentStaleSourceCanary19375 covers Linux IPv6 silent
// renumbering (where Write keeps returning nil from a removed source address)
// and exact-IP same-subnet detection (192.0.2.1/24 -> 192.0.2.2/24, #16757).
func TestUDPSyslogRedialSilentStaleSourceCanary19375(t *testing.T) {
	fc := newFakeClock19375()
	origInterval := udpSourceCheckInterval
	udpSourceCheckInterval = 30 * time.Second
	t.Cleanup(func() { udpSourceCheckInterval = origInterval })

	var mu sync.Mutex
	assigned := []string{"192.0.2.1/24", "2001:db8::1/64"}
	var lookups atomic.Int64
	withSyslogLocalAddrs19375(t, func() ([]net.Addr, error) {
		lookups.Add(1)
		mu.Lock()
		defer mu.Unlock()
		return ipNetList19375(assigned...), nil
	})

	oldConn := newUDPRedialConn19375("[2001:db8::1]:42001", "[2001:db8::99]:514")
	newConn := newUDPRedialConn19375("[2001:db8::2]:42002", "[2001:db8::99]:514")
	var dials atomic.Int64
	var failDial atomic.Bool

	c := &SyslogClient{
		hostname:           "fw1",
		remoteAddr:         "[2001:db8::99]:514",
		protocol:           "udp",
		Facility:           FacilityLocal0,
		writeTimeout:       defaultWriteTimeout,
		reconnectCooldown:  1 * time.Second,
		conn:               oldConn,
		udpLastSourceCheck: fc.Now(),
		nowFn:              fc.Now,
		dialFn: func() (net.Conn, error) {
			dials.Add(1)
			if failDial.Load() {
				return nil, syscall.ENETUNREACH
			}
			return newConn, nil
		},
	}

	// Within the 30s interval: zero lookups, zero dials.
	fc.Advance(29 * time.Second)
	if err := c.Send(SyslogInfo, "before-interval"); err != nil {
		t.Fatalf("before-interval: %v", err)
	}
	if lookups.Load() != 0 || dials.Load() != 0 {
		t.Fatalf("within interval: lookups=%d dials=%d, want 0/0", lookups.Load(), dials.Load())
	}

	// At 30s with source still assigned: 1 lookup, 0 dials (zero churn!).
	fc.Advance(1 * time.Second)
	if err := c.Send(SyslogInfo, "still-assigned"); err != nil {
		t.Fatalf("still-assigned: %v", err)
	}
	if lookups.Load() != 1 || dials.Load() != 0 {
		t.Fatalf("still assigned: lookups=%d dials=%d, want 1/0", lookups.Load(), dials.Load())
	}

	// Same-subnet renumber on both families (old IP gone, new IP in same prefix).
	// Also verify syslogAddrIsAssigned does NOT match prefix containment (#16757).
	mu.Lock()
	assigned = []string{"192.0.2.2/24", "2001:db8::2/64"}
	mu.Unlock()
	if syslogAddrIsAssigned("192.0.2.1") {
		t.Fatal("syslogAddrIsAssigned matched same-subnet removed IPv4 192.0.2.1 against 192.0.2.2/24")
	}

	// First canary tick sees stale source, dial fails -> returns dial error
	// instead of sending from the deleted IP, and arms 1s backoff.
	failDial.Store(true)
	fc.Advance(30 * time.Second)
	if err := c.Send(SyslogInfo, "stale-dial-fails"); err == nil {
		t.Fatal("expected dial error when canary redial fails")
	}
	if dials.Load() != 1 || oldConn.writeCount() != 2 {
		t.Fatalf("after failed canary redial: dials=%d oldConnWrites=%d, want 1/2", dials.Load(), oldConn.writeCount())
	}

	// Next tick after 1s backoff elapses (NOT another 30s!) recovers onto newConn.
	failDial.Store(false)
	fc.Advance(1 * time.Second)
	if err := c.Send(SyslogInfo, "stale-recovers"); err != nil {
		t.Fatalf("stale-recovers: %v", err)
	}
	if dials.Load() != 2 {
		t.Fatalf("dials after canary recovery = %d, want 2", dials.Load())
	}
	if !oldConn.closed.Load() {
		t.Fatal("old stale IPv6 conn was not closed")
	}
	if newConn.writeCount() != 1 {
		t.Fatalf("newConn writes = %d, want 1", newConn.writeCount())
	}
}

// TestUDPSyslogRedialHostnameDNSMove19375 verifies that a hostname collector
// re-dials on ECONNREFUSED (picking up a DNS move), whereas an IP-literal
// collector with a still-assigned local IP does NOT re-dial (#9165 control).
func TestUDPSyslogRedialHostnameDNSMove19375(t *testing.T) {
	fc := newFakeClock19375()
	withSyslogLocalAddrs19375(t, func() ([]net.Addr, error) {
		return ipNetList19375("192.0.2.1/24"), nil
	})

	// Leg 1: Hostname collector gets ECONNREFUSED after DNS cutover -> re-dials.
	oldHost := newUDPRedialConn19375("192.0.2.1:43001", "198.51.100.10:514")
	oldHost.setWriteErr(wrapUDPOpErr19375(syscall.ECONNREFUSED))
	newHost := newUDPRedialConn19375("192.0.2.1:43002", "198.51.100.20:514")
	var hostDials atomic.Int64
	hostClient := &SyslogClient{
		hostname:           "fw1",
		remoteAddr:         "syslog.collector.invalid:514",
		protocol:           "udp",
		Facility:           FacilityLocal0,
		writeTimeout:       defaultWriteTimeout,
		reconnectCooldown:  defaultReconnectCooldown,
		conn:               oldHost,
		udpLastSourceCheck: fc.Now(),
		nowFn:              fc.Now,
		dialFn: func() (net.Conn, error) {
			hostDials.Add(1)
			return newHost, nil
		},
	}
	if err := hostClient.Send(SyslogInfo, "dns-moved"); err != nil {
		t.Fatalf("hostname collector ECONNREFUSED: want redial recovery, got %v", err)
	}
	if hostDials.Load() != 1 || !oldHost.closed.Load() || newHost.writeCount() != 1 {
		t.Fatalf("hostname collector recovery mismatch: dials=%d oldClosed=%v newWrites=%d",
			hostDials.Load(), oldHost.closed.Load(), newHost.writeCount())
	}

	// Leg 2 (Control, #9165): IP-literal collector with live local IP getting
	// ECONNREFUSED must NOT re-dial and must count DroppedWrites only.
	litConn := newUDPRedialConn19375("192.0.2.1:43003", "203.0.113.10:514")
	litConn.setWriteErr(wrapUDPOpErr19375(syscall.ECONNREFUSED))
	var litDials atomic.Int64
	litClient := &SyslogClient{
		hostname:           "fw1",
		remoteAddr:         "203.0.113.10:514",
		protocol:           "udp",
		Facility:           FacilityLocal0,
		writeTimeout:       defaultWriteTimeout,
		reconnectCooldown:  defaultReconnectCooldown,
		conn:               litConn,
		udpLastSourceCheck: fc.Now(),
		nowFn:              fc.Now,
		dialFn: func() (net.Conn, error) {
			litDials.Add(1)
			return newUDPRedialConn19375("192.0.2.1:43004", "203.0.113.10:514"), nil
		},
	}
	if err := litClient.Send(SyslogInfo, "dead-ip-literal"); err == nil {
		t.Fatal("IP-literal dead collector unexpectedly succeeded")
	}
	if litDials.Load() != 0 {
		t.Fatalf("IP-literal collector re-dialed %d times on ECONNREFUSED, want 0", litDials.Load())
	}
	if litClient.DroppedWrites() != 1 || litClient.DroppedDials() != 0 || litClient.DroppedCooldown() != 0 {
		t.Fatalf("IP-literal drops mismatch: writes=%d dials=%d cooldown=%d",
			litClient.DroppedWrites(), litClient.DroppedDials(), litClient.DroppedCooldown())
	}
	if litConn.closed.Load() {
		t.Fatal("IP-literal conn was closed on ordinary ECONNREFUSED")
	}
}

// TestUDPSyslogRedialCloseSafety19375 proves Close() racing an in-flight UDP
// re-dial never resurrects s.conn and never leaks the newly dialed socket
// (#4806 + #19375).
func TestUDPSyslogRedialCloseSafety19375(t *testing.T) {
	fc := newFakeClock19375()
	withSyslogLocalAddrs19375(t, func() ([]net.Addr, error) {
		return ipNetList19375("192.0.2.1/24"), nil
	})

	oldConn := newUDPRedialConn19375("192.0.2.1:44001", "192.0.2.99:514")
	oldConn.onClose = make(chan struct{})
	oldConn.setWriteErr(wrapUDPOpErr19375(syscall.ENETUNREACH))
	racedConn := newUDPRedialConn19375("192.0.2.2:44002", "192.0.2.99:514")

	inDial := make(chan struct{})
	releaseDial := make(chan struct{})
	var dials atomic.Int64

	c := &SyslogClient{
		hostname:           "fw1",
		remoteAddr:         "192.0.2.99:514",
		protocol:           "udp",
		Facility:           FacilityLocal0,
		writeTimeout:       defaultWriteTimeout,
		reconnectCooldown:  defaultReconnectCooldown,
		conn:               oldConn,
		udpLastSourceCheck: fc.Now(),
		nowFn:              fc.Now,
		dialFn: func() (net.Conn, error) {
			dials.Add(1)
			close(inDial)
			<-releaseDial
			return racedConn, nil
		},
	}

	sendDone := make(chan error, 1)
	go func() {
		sendDone <- c.Send(SyslogInfo, "racing-close")
	}()

	select {
	case <-inDial:
	case err := <-sendDone:
		t.Fatalf("Send returned (%v) before entering dialFn; UDP re-dial did not trigger", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for UDP re-dial to enter dialFn")
	}
	closeDone := make(chan error, 1)
	go func() {
		closeDone <- c.Close()
	}()

	// Wait until Close detaches and closes oldConn (after marking closed),
	// then release dial so the race outcome is deterministic with zero sleep.
	select {
	case <-oldConn.onClose:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not close oldConn")
	}
	if !c.Closed() {
		t.Fatal("Close did not mark client closed")
	}
	close(releaseDial)

	if err := <-closeDone; err != nil {
		t.Fatalf("Close returned error: %v", err)
	}
	err := <-sendDone
	if !errors.Is(err, errSyslogClientClosed) && (err == nil || !strings.Contains(err.Error(), "closed")) {
		t.Fatalf("Send racing Close returned %v, want errSyslogClientClosed", err)
	}
	if !oldConn.closed.Load() {
		t.Fatal("oldConn not closed during concurrent Close")
	}
	if !racedConn.closed.Load() {
		t.Fatal("racedConn leaked: not closed after losing race with Close")
	}
	if c.loadConn() != nil {
		t.Fatal("s.conn resurrected after Close")
	}
	// Further Sends after Close never dial.
	if err := c.Send(SyslogInfo, "after-close"); !errors.Is(err, errSyslogClientClosed) {
		t.Fatalf("Send after Close = %v, want errSyslogClientClosed", err)
	}
	if dials.Load() != 1 {
		t.Fatalf("dials after Close = %d, want 1", dials.Load())
	}
}

// TestUDPSyslogECONNREFUSEDThrottlesLocalAddrLookup19375 pins Seat 1 #1:
// repeated ECONNREFUSED writes to a dead IP-literal collector must NOT perform
// a net.InterfaceAddrs() netlink dump on every packet; at most one check per
// udpSourceCheckInterval is allowed, and zero checks during active backoff.
func TestUDPSyslogECONNREFUSEDThrottlesLocalAddrLookup19375(t *testing.T) {
	fc := newFakeClock19375()
	origInterval := udpSourceCheckInterval
	udpSourceCheckInterval = 30 * time.Second
	t.Cleanup(func() { udpSourceCheckInterval = origInterval })

	var lookups atomic.Int64
	withSyslogLocalAddrs19375(t, func() ([]net.Addr, error) {
		lookups.Add(1)
		return ipNetList19375("192.0.2.1/24"), nil
	})

	conn := newUDPRedialConn19375("192.0.2.1:45001", "203.0.113.10:514")
	conn.setWriteErr(wrapUDPOpErr19375(syscall.ECONNREFUSED))
	var dials atomic.Int64

	c := &SyslogClient{
		hostname:           "fw1",
		remoteAddr:         "203.0.113.10:514",
		protocol:           "udp",
		Facility:           FacilityLocal0,
		writeTimeout:       defaultWriteTimeout,
		reconnectCooldown:  1 * time.Second,
		conn:               conn,
		udpLastSourceCheck: fc.Now(),
		nowFn:              fc.Now,
		dialFn: func() (net.Conn, error) {
			dials.Add(1)
			return newUDPRedialConn19375("192.0.2.1:45002", "203.0.113.10:514"), nil
		},
	}

	// Within the initial 30s check window: 20 ECONNREFUSED writes -> 0 lookups, 0 dials.
	for i := 0; i < 20; i++ {
		if err := c.Send(SyslogInfo, "dead-collector"); err == nil {
			t.Fatalf("send %d unexpectedly succeeded", i)
		}
	}
	if got := lookups.Load(); got != 0 {
		t.Fatalf("lookups within initial check window = %d, want 0", got)
	}
	if got := dials.Load(); got != 0 {
		t.Fatalf("dials = %d, want 0", got)
	}

	// Advance past 30s and fire 20 more ECONNREFUSED writes -> at most 1 lookup total.
	fc.Advance(30 * time.Second)
	for i := 0; i < 20; i++ {
		if err := c.Send(SyslogInfo, "dead-collector-after-window"); err == nil {
			t.Fatalf("post-window send %d unexpectedly succeeded", i)
		}
	}
	if got := lookups.Load(); got > 1 {
		t.Fatalf("lookups across 20 ECONNREFUSED sends = %d, want <= 1 (unthrottled netlink dump)", got)
	}
	if got := dials.Load(); got != 0 {
		t.Fatalf("dials after still-assigned ECONNREFUSED = %d, want 0", got)
	}
}

// TestUDPSyslogCanaryNoDoubleDialAndStaleBackoffFailFast19375 pins Seat 1 #2:
//  1. When the pre-write stale-source canary re-dials and the immediate write
//     still fails, Send/SendBinary must NOT re-dial a second time in the same
//     call; it arms backoff and counts dropWrite.
//  2. When the pre-write canary detects a removed source IP and re-dial fails,
//     udpSourceStale latches so subsequent sends inside the backoff window fail
//     fast with zero writes to the removed IPv6 socket, then recover once
//     backoff elapses.
func TestUDPSyslogCanaryNoDoubleDialAndStaleBackoffFailFast19375(t *testing.T) {
	t.Run("no_double_dial_in_single_send", func(t *testing.T) {
		for _, binary := range []bool{false, true} {
			fc := newFakeClock19375()
			origInterval := udpSourceCheckInterval
			udpSourceCheckInterval = 30 * time.Second
			t.Cleanup(func() { udpSourceCheckInterval = origInterval })

			withSyslogLocalAddrs19375(t, func() ([]net.Addr, error) {
				return ipNetList19375("2001:db8::2/64"), nil
			})

			oldConn := newUDPRedialConn19375("[2001:db8::1]:46001", "[2001:db8::99]:514")
			badNewConn := newUDPRedialConn19375("[2001:db8::2]:46002", "[2001:db8::99]:514")
			badNewConn.setWriteErr(wrapUDPOpErr19375(syscall.ENETUNREACH))
			var dials atomic.Int64

			c := &SyslogClient{
				hostname:           "fw1",
				remoteAddr:         "[2001:db8::99]:514",
				protocol:           "udp",
				Facility:           FacilityLocal0,
				writeTimeout:       defaultWriteTimeout,
				reconnectCooldown:  1 * time.Second,
				conn:               oldConn,
				udpLastSourceCheck: fc.Now(),
				nowFn:              fc.Now,
				dialFn: func() (net.Conn, error) {
					dials.Add(1)
					return badNewConn, nil
				},
			}

			fc.Advance(30 * time.Second)
			var err error
			if binary {
				err = c.SendBinary([]byte{1, 2, 3, 0, 5})
			} else {
				err = c.Send(SyslogInfo, "single-dial-only")
			}
			if err == nil {
				t.Fatalf("binary=%v: expected write error", binary)
			}
			if got := dials.Load(); got != 1 {
				t.Fatalf("binary=%v: dials in single Send = %d, want 1 (double-dialed)", binary, got)
			}
			if c.DroppedWrites() != 1 {
				t.Fatalf("binary=%v: droppedWrites = %d, want 1", binary, c.DroppedWrites())
			}
			// Backoff is armed: immediate follow-up inside 1s does not dial either.
			fc.Advance(500 * time.Millisecond)
			if binary {
				_ = c.SendBinary([]byte{1, 2, 3, 0, 5})
			} else {
				_ = c.Send(SyslogInfo, "during-backoff")
			}
			if got := dials.Load(); got != 1 {
				t.Fatalf("binary=%v: dials during backoff = %d, want 1", binary, got)
			}
		}
	})

	t.Run("stale_source_backoff_fails_fast_without_sending", func(t *testing.T) {
		fc := newFakeClock19375()
		origInterval := udpSourceCheckInterval
		udpSourceCheckInterval = 30 * time.Second
		t.Cleanup(func() { udpSourceCheckInterval = origInterval })

		withSyslogLocalAddrs19375(t, func() ([]net.Addr, error) {
			return ipNetList19375("2001:db8::2/64"), nil
		})

		// oldConn silently succeeds on Write (modeling Linux IPv6 connected UDP
		// after 2001:db8::1 is deleted).
		oldConn := newUDPRedialConn19375("[2001:db8::1]:47001", "[2001:db8::99]:514")
		newConn := newUDPRedialConn19375("[2001:db8::2]:47002", "[2001:db8::99]:514")
		var dials atomic.Int64
		var failDial atomic.Bool
		failDial.Store(true)

		c := &SyslogClient{
			hostname:           "fw1",
			remoteAddr:         "[2001:db8::99]:514",
			protocol:           "udp",
			Facility:           FacilityLocal0,
			writeTimeout:       defaultWriteTimeout,
			reconnectCooldown:  1 * time.Second,
			conn:               oldConn,
			udpLastSourceCheck: fc.Now(),
			nowFn:              fc.Now,
			dialFn: func() (net.Conn, error) {
				dials.Add(1)
				if failDial.Load() {
					return nil, syscall.ENETUNREACH
				}
				return newConn, nil
			},
		}

		// Canary detects removed source; redial fails -> latches udpSourceStale.
		fc.Advance(30 * time.Second)
		if err := c.Send(SyslogInfo, "m1"); err == nil {
			t.Fatal("m1: expected dial error")
		}
		if dials.Load() != 1 || oldConn.writeCount() != 0 {
			t.Fatalf("after m1: dials=%d oldWrites=%d, want 1/0", dials.Load(), oldConn.writeCount())
		}

		// Inside 1s backoff: both Send and SendBinary must fail fast with
		// errUDPSourceStale and ZERO writes to the removed IPv6 socket.
		fc.Advance(500 * time.Millisecond)
		if err := c.Send(SyslogInfo, "m2-blocked"); !errors.Is(err, errUDPSourceStale) {
			t.Fatalf("m2 during stale backoff = %v, want errUDPSourceStale", err)
		}
		if err := c.SendBinary([]byte{1, 2, 3, 0, 5}); !errors.Is(err, errUDPSourceStale) {
			t.Fatalf("binary during stale backoff = %v, want errUDPSourceStale", err)
		}
		if oldConn.writeCount() != 0 {
			t.Fatalf("stale IPv6 conn received %d writes during backoff, want 0", oldConn.writeCount())
		}
		if dials.Load() != 1 {
			t.Fatalf("dials during stale backoff = %d, want 1", dials.Load())
		}
		if c.DroppedCooldown() != 2 {
			t.Fatalf("droppedCooldown during stale backoff = %d, want 2", c.DroppedCooldown())
		}

		// Backoff elapses and dial succeeds -> recovers onto newConn!
		failDial.Store(false)
		fc.Advance(500 * time.Millisecond)
		if err := c.Send(SyslogInfo, "m3-recovered"); err != nil {
			t.Fatalf("m3 recovery failed: %v", err)
		}
		if dials.Load() != 2 || !oldConn.closed.Load() || newConn.writeCount() != 1 {
			t.Fatalf("after recovery: dials=%d oldClosed=%v newWrites=%d, want 2/true/1",
				dials.Load(), oldConn.closed.Load(), newConn.writeCount())
		}
	})
}
