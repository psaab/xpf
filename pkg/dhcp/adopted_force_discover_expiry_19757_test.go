package dhcp

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestAdoptedLeaseWithForceDiscoverExpiresOnFailedDORA19757(t *testing.T) {
	prevDebounce := recompileDebounce
	recompileDebounce = 20 * time.Millisecond
	t.Cleanup(func() { recompileDebounce = prevDebounce })

	stateDir := t.TempDir()
	key := clientKey{iface: "wan0", family: AFInet}
	adopted := &Lease{
		Interface: "wan0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.55/24"),
		Gateway:   netip.MustParseAddr("192.0.2.1"),
		DNS:       []netip.Addr{netip.MustParseAddr("192.0.2.53")},
		serverID:  netip.MustParseAddr("192.0.2.1"),
		LeaseTime: 300 * time.Millisecond,
		Obtained:  time.Now().UTC(), // persisted timestamp has no monotonic clock
	}

	var notifyCount atomic.Int32
	var attempts atomic.Int32
	m := &Manager{
		leases:       map[clientKey]*Lease{key: adopted},
		delegatedPDs: map[string][]DelegatedPrefix{},
		v4opts: map[string]*DHCPv4Options{
			"wan0": {
				ForceDiscover:          true,
				RetransmissionInterval: 1,
				RetransmissionAttempt:  10,
			},
		},
		stateDir: stateDir,
		onAddressChange: func() {
			notifyCount.Add(1)
		},
		afterForTest: immediateAfter,
	}
	if !m.persistLease(key, adopted) {
		t.Fatal("failed to persist initial adopted lease")
	}
	leaseFile, err := m.leaseStatePath(key.iface, key.family)
	if err != nil {
		t.Fatalf("leaseStatePath: %v", err)
	}
	if _, err := os.Stat(leaseFile); err != nil {
		t.Fatalf("persisted lease file missing before run: %v", err)
	}

	// Simulate repeated DORA failures: first returns immediate error (must not
	// extend the adopted deadline), subsequent calls block until acquireCtx
	// deadline or parent cancellation.
	m.doV4ExchangeForTest = func(exCtx context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
		if mode != exchangeAcquire {
			t.Errorf("force-discover exchange mode = %v, want exchangeAcquire", mode)
		}
		n := attempts.Add(1)
		if n == 1 {
			return nil, errors.New("no DHCP offer")
		}
		<-exCtx.Done()
		return nil, exCtx.Err()
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.runDHCPv4(ctx, "wan0")
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("runDHCPv4 did not exit after cancel")
		}
	}()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if m.LeaseFor("wan0", AFInet) == nil && len(m.Leases()) == 0 && notifyCount.Load() >= 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if got := m.LeaseFor("wan0", AFInet); got != nil {
		t.Fatalf("adopted force-discover lease still active past expiry: %+v", got)
	}
	if got := len(m.Leases()); got != 0 {
		t.Fatalf("Leases() count = %d, want 0 after expiry", got)
	}
	if notifyCount.Load() < 1 {
		t.Fatalf("onAddressChange notify count = %d, want >= 1", notifyCount.Load())
	}
	if _, err := os.Stat(leaseFile); !os.IsNotExist(err) {
		t.Fatalf("persisted lease file still exists after expiry: err=%v", err)
	}
}
