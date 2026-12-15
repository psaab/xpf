package ra

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func configChangedSecond19902(name string) *config.RAInterfaceConfig {
	cfg := configChanged(name)
	cfg.DefaultLifetime = 2400
	cfg.DefaultLifetimeSet = true
	cfg.LinkMTU = 1420
	return cfg
}

// TestSecondDeferredApplyNotStrandedAfterDrainTimeout_19902 reproduces #19902:
// Apply #1 times out joining the wedged old owner and arms the reclaimer at E1.
// Apply #2 bumps the global epoch to E2, defers behind the same tombstone, and
// also times out waiting for the tombstone to clear. When the old owner finally
// exits, the E1 reclaimer rejects its obsolete E1 replacement, and must start
// exactly ONE sender using Apply #2's latest desired configuration rather than
// stranding the interface senderless.
func TestSecondDeferredApplyNotStrandedAfterDrainTimeout_19902(t *testing.T) {
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skip("lo interface unavailable")
	}
	fl := newFakeListen(t)
	m := New()
	if err := m.Apply([]*config.RAInterfaceConfig{testCfg("lo")}); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	old := waitConn(t, fl.getConn, "lo")
	waitWrites(t, old, 1)

	wedge := make(chan struct{})
	reached := make(chan struct{})
	var once sync.Once
	old.setBeforeClose(func() {
		once.Do(func() { close(reached) })
		<-wedge
	})

	orig := claimWaitTimeout
	claimWaitTimeout = 80 * time.Millisecond
	defer func() { claimWaitTimeout = orig }()

	// Apply #1 (E1): changed-config restart -> join times out -> arms reclaimer.
	if err := m.Apply([]*config.RAInterfaceConfig{configChanged("lo")}); err != nil {
		t.Fatalf("Apply #1: %v", err)
	}
	<-reached

	// Apply #2 (E2): bumps epoch, defers behind the same tombstone, and also
	// times out waiting for the tombstone to clear.
	cfg2 := configChangedSecond19902("lo")
	if err := m.Apply([]*config.RAInterfaceConfig{cfg2}); err != nil {
		t.Fatalf("Apply #2: %v", err)
	}

	// Still wedged: ≤1 live conn invariant must hold.
	if lc := fl.liveCount(); lc != 1 {
		t.Fatalf("live conns during double-timeout wedge = %d, want 1", lc)
	}

	// Release old owner; reclaimer must start exactly one sender with cfg2.
	close(wedge)
	newC := waitReplacementConn(t, fl, "lo", old)
	waitWrites(t, newC, 1)
	waitDrainCleared(t, m, "lo")

	if lc := fl.liveCount(); lc != 1 {
		t.Fatalf("after heal: live conns = %d, want 1", lc)
	}
	m.mu.Lock()
	s := m.senders["lo"]
	m.mu.Unlock()
	if s == nil {
		t.Fatal("interface left senderless after two timed-out applies (#19902)")
	}
	if !configEqual(s.cfg, cfg2) {
		t.Fatalf("reclaimed sender config = %+v, want latest Apply #2 config %+v", s.cfg, cfg2)
	}
	_ = m.Clear()
}

// TestSecondDeferredApplySuppressedByWithdrawal_19902 confirms that an explicit
// Withdraw() after the second timed-out Apply still suppresses the deferred
// replacement and emits the owed goodbye instead.
func TestSecondDeferredApplySuppressedByWithdrawal_19902(t *testing.T) {
	if _, err := net.InterfaceByName("lo"); err != nil {
		t.Skip("lo interface unavailable")
	}
	fl := newFakeListen(t)
	m := New()
	if err := m.Apply([]*config.RAInterfaceConfig{testCfg("lo")}); err != nil {
		t.Fatalf("initial Apply: %v", err)
	}
	old := waitConn(t, fl.getConn, "lo")
	waitWrites(t, old, 1)

	wedge := make(chan struct{})
	reached := make(chan struct{})
	var once sync.Once
	old.setBeforeClose(func() {
		once.Do(func() { close(reached) })
		<-wedge
	})

	orig := claimWaitTimeout
	claimWaitTimeout = 80 * time.Millisecond
	defer func() { claimWaitTimeout = orig }()

	if err := m.Apply([]*config.RAInterfaceConfig{configChanged("lo")}); err != nil {
		t.Fatalf("Apply #1: %v", err)
	}
	<-reached
	if err := m.Apply([]*config.RAInterfaceConfig{configChangedSecond19902("lo")}); err != nil {
		t.Fatalf("Apply #2: %v", err)
	}

	// Explicit withdrawal must supersede the handed-off deferred replacement.
	_ = m.Withdraw()

	close(wedge)
	waitDrainCleared(t, m, "lo")

	m.mu.Lock()
	_, live := m.senders["lo"]
	m.mu.Unlock()
	if live {
		t.Fatal("deferred replacement started despite explicit Withdraw (#19902)")
	}
	if total, conns := fl.goodbyeStats("lo"); conns != 1 || total == 0 {
		t.Fatalf("expected standalone goodbye after withdrawal, got conns=%d writes=%d", conns, total)
	}
}
