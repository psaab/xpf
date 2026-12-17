package ra

import (
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"

	"github.com/psaab/xpf/pkg/config"
)

// rsCaptureConn extends captureConn semantics with on-demand Router
// Solicitation injection and full RA option recording (including RAs that omit
// the Source Link-Layer Address option).
type rsCaptureConn struct {
	mu      sync.Mutex
	writes  []*ndp.RouterAdvertisement
	rsQueue chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func newRSCaptureConn() *rsCaptureConn {
	return &rsCaptureConn{
		rsQueue: make(chan struct{}, 8),
		closed:  make(chan struct{}),
	}
}

func (c *rsCaptureConn) injectRS() {
	c.rsQueue <- struct{}{}
}

func (c *rsCaptureConn) WriteTo(m ndp.Message, _ *ipv6.ControlMessage, _ netip.Addr) error {
	ra, ok := m.(*ndp.RouterAdvertisement)
	if !ok {
		return nil
	}
	c.mu.Lock()
	c.writes = append(c.writes, ra)
	c.mu.Unlock()
	return nil
}

func (c *rsCaptureConn) ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error) {
	select {
	case <-c.closed:
		return nil, nil, netip.Addr{}, errClosed{}
	case <-c.rsQueue:
		return &ndp.RouterSolicitation{}, &ipv6.ControlMessage{HopLimit: 255}, netip.MustParseAddr("fe80::2"), nil
	case <-time.After(20 * time.Millisecond):
		return nil, nil, netip.Addr{}, errTimeout{}
	}
}

func (c *rsCaptureConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func (c *rsCaptureConn) SetReadDeadline(time.Time) error                 { return nil }
func (c *rsCaptureConn) SetWriteDeadline(time.Time) error                { return nil }
func (c *rsCaptureConn) JoinGroup(netip.Addr) error                      { return nil }
func (c *rsCaptureConn) SetICMPFilter(*ipv6.ICMPFilter) error            { return nil }
func (c *rsCaptureConn) SetControlMessage(ipv6.ControlFlags, bool) error { return nil }

func (c *rsCaptureConn) writeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.writes)
}

func (c *rsCaptureConn) sllasSince(idx int) []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, ra := range c.writes[idx:] {
		found := ""
		for _, opt := range ra.Options {
			if lla, ok := opt.(*ndp.LinkLayerAddress); ok && lla.Direction == ndp.Source {
				found = lla.Addr.String()
			}
		}
		out = append(out, found)
	}
	return out
}

func installRSRARefreshSeams(t *testing.T, newConn func(*net.Interface) ndpConn, ifByName func(string) (*net.Interface, error)) {
	t.Helper()
	oL, oE, oI := listenFn, ensureLinkLocalFn, interfaceByNameFn
	t.Cleanup(func() {
		listenFn, ensureLinkLocalFn, interfaceByNameFn = oL, oE, oI
	})
	ensureLinkLocalFn = func(*net.Interface) error { return nil }
	listenFn = func(iface *net.Interface, _ ndp.Addr) (ndpConn, netip.Addr, error) {
		return newConn(iface), netip.MustParseAddr("fe80::1"), nil
	}
	interfaceByNameFn = ifByName
}

// TestFailedBurstRefreshRetainsDebtAcrossTimerAndRS20711 verifies that after
// one failed burst refresh lookup, refresh debt stays pending across later
// periodic timer and Router Solicitation sends without requiring a second
// burst: recovering with a new MAC emits the new MAC (never the old cached
// MAC), continued lookup failure suppresses stale SLLA options, and an ifindex
// change marks the sender dead so the manager reopens it (#20711).
func TestFailedBurstRefreshRetainsDebtAcrossTimerAndRS20711(t *testing.T) {
	macA := net.HardwareAddr{0x02, 0xbf, 0x72, 0x20, 0x71, 0x0a}
	macB := net.HardwareAddr{0x02, 0xbf, 0x72, 0x20, 0x71, 0x0b}

	t.Run("timer_path_refreshes_without_second_burst", func(t *testing.T) {
		var failOnce atomic.Bool
		failOnce.Store(true)
		var lookupCalls atomic.Int32

		cc := newRSCaptureConn()
		installRSRARefreshSeams(t, func(*net.Interface) ndpConn { return cc }, func(name string) (*net.Interface, error) {
			lookupCalls.Add(1)
			if failOnce.Swap(false) {
				return nil, errors.New("transient netlink lookup error")
			}
			return &net.Interface{Index: 7, Name: name, HardwareAddr: macB}, nil
		})

		// MaxAdvInterval=1 hits minAdvInterval=1s so the periodic advTimer fires quickly.
		cfg := &config.RAInterfaceConfig{Interface: "ra-20711-t", MaxAdvInterval: 1}
		s := newSender(cfg, &net.Interface{Index: 7, Name: "ra-20711-t", HardwareAddr: macA})
		go s.run()
		defer s.stop()

		// Wait for startup burst (3 RAs) to finish.
		if !waitFor5302(func() bool { return cc.writeCount() >= startupBurstCount }) {
			t.Fatalf("startup burst did not complete: writes=%d", cc.writeCount())
		}
		time.Sleep(150 * time.Millisecond)
		mark := cc.writeCount()

		// Trigger ONE burst that fails its interface lookup.
		s.requestBurst()
		if !waitFor5302(func() bool { return lookupCalls.Load() >= 1 }) {
			t.Fatal("burst never attempted interface refresh")
		}
		// Wait for the periodic timer to fire WITHOUT issuing another burst.
		if !waitFor5302(func() bool { return cc.writeCount() > mark }) {
			t.Fatal("periodic timer never sent RA after failed burst")
		}
		sllas := cc.sllasSince(mark)
		if len(sllas) == 0 {
			t.Fatal("expected at least one periodic RA after failed burst")
		}
		for i, got := range sllas {
			if got == macA.String() {
				t.Fatalf("periodic RA #%d leaked stale MAC %s (all=%v)", i, macA, sllas)
			}
		}
		if sllas[0] != macB.String() {
			t.Fatalf("first periodic RA SLLA = %q, want refreshed MAC %s (all=%v)", sllas[0], macB, sllas)
		}
	})

	t.Run("solicitation_path_refreshes_without_second_burst", func(t *testing.T) {
		var failOnce atomic.Bool
		failOnce.Store(true)
		var lookupCalls atomic.Int32

		cc := newRSCaptureConn()
		installRSRARefreshSeams(t, func(*net.Interface) ndpConn { return cc }, func(name string) (*net.Interface, error) {
			lookupCalls.Add(1)
			if failOnce.Swap(false) {
				return nil, errors.New("transient netlink lookup error")
			}
			return &net.Interface{Index: 7, Name: name, HardwareAddr: macB}, nil
		})

		cfg := &config.RAInterfaceConfig{Interface: "ra-20711-rs", MaxAdvInterval: 1800}
		s := newSender(cfg, &net.Interface{Index: 7, Name: "ra-20711-rs", HardwareAddr: macA})
		go s.run()
		defer s.stop()

		if !waitFor5302(func() bool { return cc.writeCount() >= startupBurstCount }) {
			t.Fatalf("startup burst did not complete: writes=%d", cc.writeCount())
		}
		time.Sleep(150 * time.Millisecond)
		mark := cc.writeCount()

		// Fail the single burst lookup; lookup recovers to macB on the next call.
		s.requestBurst()
		if !waitFor5302(func() bool { return lookupCalls.Load() >= 1 }) {
			t.Fatal("burst never attempted interface refresh")
		}
		// Bypass minRAMulticastDelay so the injected RS responds immediately.
		s.setLastRA(time.Now().Add(-minRAMulticastDelay - time.Second))
		cc.injectRS()

		if !waitFor5302(func() bool { return cc.writeCount() > mark }) {
			t.Fatal("solicitation path never emitted RA after failed burst")
		}
		sllas := cc.sllasSince(mark)
		for i, got := range sllas {
			if got == macA.String() {
				t.Fatalf("solicited RA #%d leaked stale MAC %s (all=%v)", i, macA, sllas)
			}
		}
		if sllas[0] != macB.String() {
			t.Fatalf("solicited RA SLLA = %q, want refreshed MAC %s (all=%v)", sllas[0], macB, sllas)
		}
	})

	t.Run("continued_lookup_failure_suppresses_stale_slla", func(t *testing.T) {
		cc := newRSCaptureConn()
		installRSRARefreshSeams(t, func(*net.Interface) ndpConn { return cc }, func(string) (*net.Interface, error) {
			return nil, errors.New("interface still unavailable")
		})

		cfg := &config.RAInterfaceConfig{Interface: "ra-20711-sup", MaxAdvInterval: 1800}
		s := newSender(cfg, &net.Interface{Index: 7, Name: "ra-20711-sup", HardwareAddr: macA})
		s.conn = cc

		if s.refreshInterfaceForBurst() {
			t.Fatal("expected refreshInterfaceForBurst to fail")
		}
		if !s.macRefreshPending.Load() {
			t.Fatal("expected macRefreshPending=true after failed burst refresh")
		}
		s.sendRA()
		if cc.writeCount() != 1 {
			t.Fatalf("writes = %d, want 1", cc.writeCount())
		}
		if got := cc.sllasSince(0)[0]; got != "" {
			t.Fatalf("continued lookup failure emitted stale SLLA %q, want omitted SLLA", got)
		}
		if !s.macRefreshPending.Load() {
			t.Fatal("macRefreshPending must remain true while lookup keeps failing")
		}
	})

	t.Run("ifindex_change_marks_sender_dead_for_manager_reopen", func(t *testing.T) {
		loIface, err := net.InterfaceByName("lo")
		if err != nil {
			t.Fatalf("InterfaceByName(lo): %v", err)
		}
		var mu sync.Mutex
		curIdx := loIface.Index
		curMAC := macA
		failBurst := false

		var openConns []*rsCaptureConn
		var openMu sync.Mutex
		installRSRARefreshSeams(t, func(iface *net.Interface) ndpConn {
			c := newRSCaptureConn()
			openMu.Lock()
			openConns = append(openConns, c)
			openMu.Unlock()
			return c
		}, func(name string) (*net.Interface, error) {
			mu.Lock()
			defer mu.Unlock()
			if failBurst {
				failBurst = false
				return nil, errors.New("netdev recreating")
			}
			return &net.Interface{Index: curIdx, Name: name, HardwareAddr: curMAC}, nil
		})

		mgr := New()
		defer mgr.Clear()
		cfg := []*config.RAInterfaceConfig{{Interface: "lo", MaxAdvInterval: 1800}}
		if err := mgr.Apply(cfg); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		if !waitFor5302(func() bool {
			openMu.Lock()
			defer openMu.Unlock()
			return len(openConns) == 1 && openConns[0].writeCount() >= startupBurstCount
		}) {
			t.Fatal("initial sender did not finish startup burst")
		}

		// Simulate netdev recreation: burst lookup fails, then netdev returns
		// with a new ifindex and new MAC B.
		mu.Lock()
		failBurst = true
		curIdx = loIface.Index + 100
		curMAC = macB
		mu.Unlock()

		mgr.ResendBurst()
		time.Sleep(150 * time.Millisecond)

		// Next send (RS) retries refresh, observes ifindex change, skips writing
		// on the stale socket, and marks the sender dead for manager reopen.
		mgr.mu.Lock()
		s0 := mgr.senders["lo"]
		mgr.mu.Unlock()
		s0.setLastRA(time.Now().Add(-minRAMulticastDelay - time.Second))
		openMu.Lock()
		c0 := openConns[0]
		beforeC0 := c0.writeCount()
		openMu.Unlock()
		c0.injectRS()

		if !waitFor5302(func() bool { return mgr.HasDeadSenders() }) {
			t.Fatal("expected HasDeadSenders()=true after ifindex change")
		}
		if got := c0.writeCount(); got != beforeC0 {
			t.Fatalf("stale-ifindex socket wrote %d RA(s) after ifindex change, want 0", got-beforeC0)
		}

		// Subsequent RS and ResendBurst before manager reopen must ALSO stay
		// silent on the stale-ifindex socket (#20711).
		s0.setLastRA(time.Now().Add(-minRAMulticastDelay - time.Second))
		c0.injectRS()
		mgr.ResendBurst()
		time.Sleep(600 * time.Millisecond)
		if got := c0.writeCount(); got != beforeC0 {
			t.Fatalf("stale-ifindex socket wrote %d RA(s) on later RS/burst before reopen, want 0", got-beforeC0)
		}

		// Manager reconcile rebuilds the dead sender on the new connection.
		if err := mgr.Apply(cfg); err != nil {
			t.Fatalf("reconcile Apply: %v", err)
		}
		if !waitFor5302(func() bool {
			openMu.Lock()
			defer openMu.Unlock()
			return len(openConns) >= 2 && openConns[1].writeCount() >= startupBurstCount
		}) {
			t.Fatal("reopened sender never started burst on replacement connection")
		}
		if mgr.HasDeadSenders() {
			t.Fatal("HasDeadSenders()=true after manager reopened sender")
		}
	})
}
