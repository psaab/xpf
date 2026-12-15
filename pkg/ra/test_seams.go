package ra

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"
)

// Test-only helpers for pkg/ra so external packages (e.g. pkg/daemon) can
// drive buildRAConfigs + ra.Manager.Apply over the fake ndpConn seam and
// assert wire-encoded Router Advertisements without real NDP sockets or
// netlink calls (#19266). Not for production callers.

// SetClockForTesting overrides timeNowForRA and returns a restore function.
// Callers must not use it from production code paths or parallel tests.
func SetClockForTesting(fn func() time.Time) func() {
	prev := timeNowForRA
	timeNowForRA = fn
	return func() { timeNowForRA = prev }
}

// SetClaimWaitTimeoutForTesting overrides claimWaitTimeout and returns a
// restore function. Callers must not use it from production code or parallel tests.
func SetClaimWaitTimeoutForTesting(d time.Duration) func() {
	prev := claimWaitTimeout
	claimWaitTimeout = d
	return func() { claimWaitTimeout = prev }
}

// FakeListenRecorderForTesting records wire-marshaled Router Advertisements
// written by ra.Manager senders opened while InstallFakeListenForTesting is
// active.
type FakeListenRecorderForTesting struct {
	mu              sync.Mutex
	writes          map[string][]*ndp.RouterAdvertisement
	goodbyeAttempts map[string]int
	failGoodbyes    bool
	closeGate       <-chan struct{}
	closeReached    chan<- struct{}
	notify          chan struct{}
}

// InstallFakeListenForTesting stubs listenFn and ensureLinkLocalFn with a
// recording fake ndpConn that round-trips every RouterAdvertisement through
// ndp.MarshalMessage / ndp.ParseMessage. Call the returned restore func in
// t.Cleanup after stopping the Manager.
func InstallFakeListenForTesting() (*FakeListenRecorderForTesting, func()) {
	origListen := listenFn
	origEnsure := ensureLinkLocalFn
	rec := &FakeListenRecorderForTesting{
		writes:          make(map[string][]*ndp.RouterAdvertisement),
		goodbyeAttempts: make(map[string]int),
		notify:          make(chan struct{}, 1),
	}
	ensureLinkLocalFn = func(*net.Interface) error { return nil }
	listenFn = func(iface *net.Interface, _ ndp.Addr) (ndpConn, netip.Addr, error) {
		c := &recordingFakeConn{
			ifaceName: iface.Name,
			rec:       rec,
			closedCh:  make(chan struct{}),
		}
		return c, netip.MustParseAddr("fe80::1"), nil
	}
	restore := func() {
		listenFn = origListen
		ensureLinkLocalFn = origEnsure
	}
	return rec, restore
}

// SetFailGoodbyes controls whether lifetime-0 goodbye writes fail transiently.
func (r *FakeListenRecorderForTesting) SetFailGoodbyes(fail bool) {
	r.mu.Lock()
	r.failGoodbyes = fail
	r.mu.Unlock()
}

// SetCloseGate blocks the next Close() call until gate closes, signaling
// reached (if non-nil) once Close() is entered. Pass nil to clear.
func (r *FakeListenRecorderForTesting) SetCloseGate(gate <-chan struct{}, reached chan<- struct{}) {
	r.mu.Lock()
	r.closeGate = gate
	r.closeReached = reached
	r.mu.Unlock()
}

// GoodbyeAttempts returns the number of lifetime-0 RA writes attempted on iface
// (including failed attempts).
func (r *FakeListenRecorderForTesting) GoodbyeAttempts(iface string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.goodbyeAttempts[iface]
}

// GoodbyesSent returns the number of lifetime-0 RAs successfully written on iface.
func (r *FakeListenRecorderForTesting) GoodbyesSent(iface string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, ra := range r.writes[iface] {
		if ra.RouterLifetime == 0 {
			n++
		}
	}
	return n
}

// Reset clears all recorded Router Advertisements so subsequent assertions
// inspect only packets emitted after a state transition.
func (r *FakeListenRecorderForTesting) Reset() {
	r.mu.Lock()
	r.writes = make(map[string][]*ndp.RouterAdvertisement)
	r.goodbyeAttempts = make(map[string]int)
	r.mu.Unlock()
}

// WaitWrites waits until at least minCount RAs have been recorded for iface (or
// timeout elapses) and returns a snapshot of the recorded RAs.
func (r *FakeListenRecorderForTesting) WaitWrites(iface string, minCount int, timeout time.Duration) []*ndp.RouterAdvertisement {
	deadline := time.Now().Add(timeout)
	for {
		r.mu.Lock()
		got := append([]*ndp.RouterAdvertisement(nil), r.writes[iface]...)
		r.mu.Unlock()
		if len(got) >= minCount {
			return got
		}
		rem := time.Until(deadline)
		if rem <= 0 {
			return got
		}
		t := time.NewTimer(min(rem, 5*time.Millisecond))
		select {
		case <-r.notify:
			t.Stop()
		case <-t.C:
		}
	}
}

func (r *FakeListenRecorderForTesting) record(iface string, ra *ndp.RouterAdvertisement) {
	r.mu.Lock()
	r.writes[iface] = append(r.writes[iface], ra)
	r.mu.Unlock()
	select {
	case r.notify <- struct{}{}:
	default:
	}
}

type recordingFakeConn struct {
	ifaceName string
	rec       *FakeListenRecorderForTesting
	closeOnce sync.Once
	closedCh  chan struct{}
}

type fakeReadTimeoutErr struct{}

func (fakeReadTimeoutErr) Error() string { return "i/o timeout" }
func (fakeReadTimeoutErr) Timeout() bool { return true }

var errRecordingFakeConnClosed = errors.New("fake ndp conn closed")
var errRecordingFakeGoodbye = errors.New("simulated goodbye write error")

func (c *recordingFakeConn) WriteTo(m ndp.Message, _ *ipv6.ControlMessage, _ netip.Addr) error {
	b, err := ndp.MarshalMessage(m)
	if err != nil {
		return err
	}
	parsed, err := ndp.ParseMessage(b)
	if err != nil {
		return err
	}
	if ra, ok := parsed.(*ndp.RouterAdvertisement); ok {
		if ra.RouterLifetime == 0 {
			c.rec.mu.Lock()
			c.rec.goodbyeAttempts[c.ifaceName]++
			fail := c.rec.failGoodbyes
			c.rec.mu.Unlock()
			if fail {
				return errRecordingFakeGoodbye
			}
		}
		c.rec.record(c.ifaceName, ra)
	}
	return nil
}

func (c *recordingFakeConn) ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error) {
	t := time.NewTimer(10 * time.Millisecond)
	defer t.Stop()
	select {
	case <-c.closedCh:
		return nil, nil, netip.Addr{}, errRecordingFakeConnClosed
	case <-t.C:
		return nil, nil, netip.Addr{}, fakeReadTimeoutErr{}
	}
}

func (c *recordingFakeConn) Close() error {
	c.closeOnce.Do(func() {
		c.rec.mu.Lock()
		gate := c.rec.closeGate
		reached := c.rec.closeReached
		c.rec.closeGate = nil
		c.rec.closeReached = nil
		c.rec.mu.Unlock()
		if reached != nil {
			select {
			case reached <- struct{}{}:
			default:
			}
		}
		if gate != nil {
			<-gate
		}
		close(c.closedCh)
	})
	return nil
}

func (c *recordingFakeConn) SetReadDeadline(time.Time) error                 { return nil }
func (c *recordingFakeConn) SetWriteDeadline(time.Time) error                { return nil }
func (c *recordingFakeConn) JoinGroup(netip.Addr) error                      { return nil }
func (c *recordingFakeConn) SetICMPFilter(*ipv6.ICMPFilter) error            { return nil }
func (c *recordingFakeConn) SetControlMessage(ipv6.ControlFlags, bool) error { return nil }
