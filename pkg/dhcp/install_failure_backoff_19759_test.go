package dhcp

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLocalInstallFailureHonorsAcquisitionBackoffV4AndV619759(t *testing.T) {
	t.Run("DHCPv4LocalInstallFailureUsesBackoffAndTerminalRetryThenRecovers", func(t *testing.T) {
		var (
			mu            sync.Mutex
			attemptTimes  []time.Time
			terminalWaits []time.Duration
			applyCalls    atomic.Int32
		)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:       map[clientKey]*Lease{},
			delegatedPDs: map[string][]DelegatedPrefix{},
			v4opts: map[string]*DHCPv4Options{
				"wan0": {
					RetransmissionInterval: 1, // 1s base backoff
					RetransmissionAttempt:  2, // 2nd failure triggers terminalRetryBackoff
				},
			},
			afterForTest: func(d time.Duration) <-chan time.Time {
				mu.Lock()
				terminalWaits = append(terminalWaits, d)
				mu.Unlock()
				// Let terminalRetryBackoff fire immediately after recording it,
				// while blocking T1 wait once the lease finally succeeds.
				if d == terminalRetryBackoff {
					return immediateAfter(d)
				}
				return make(chan time.Time)
			},
			doV4ExchangeForTest: func(_ context.Context, _ string, _ dhcpExchangeMode, _ *Lease) (*Lease, error) {
				mu.Lock()
				attemptTimes = append(attemptTimes, time.Now())
				mu.Unlock()
				return &Lease{
					Interface: "wan0",
					Family:    AFInet,
					Address:   netip.MustParsePrefix("192.0.2.88/24"),
					LeaseTime: time.Hour,
					Obtained:  time.Now(),
				}, nil
			},
			applyAddressForTest: func(_ string, _ *Lease) error {
				if applyCalls.Add(1) <= 2 {
					return errors.New("netlink addr replace: EBUSY")
				}
				return nil
			},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			m.runDHCPv4(ctx, "wan0")
		}()
		defer func() {
			cancel()
			<-done
		}()

		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if m.LeaseFor("wan0", AFInet) != nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if got := m.LeaseFor("wan0", AFInet); got == nil {
			t.Fatal("DHCPv4 lease did not recover after transient local install failures")
		}

		mu.Lock()
		times := append([]time.Time(nil), attemptTimes...)
		waits := append([]time.Duration(nil), terminalWaits...)
		mu.Unlock()

		if len(times) < 3 {
			t.Fatalf("attempt count = %d, want >= 3", len(times))
		}
		gap := times[1].Sub(times[0])
		if gap < 800*time.Millisecond {
			t.Fatalf("gap between 1st and 2nd DORA = %v, want >= 800ms (1s backoff was skipped)", gap)
		}
		sawTerminal := false
		for _, w := range waits {
			if w == terminalRetryBackoff {
				sawTerminal = true
				break
			}
		}
		if !sawTerminal {
			t.Fatalf("terminalRetryBackoff (%v) not invoked after maxAttempts local install failures; waits=%v",
				terminalRetryBackoff, waits)
		}
	})

	t.Run("DHCPv6LocalInstallFailureUsesBackoffThenRecovers", func(t *testing.T) {
		var (
			mu           sync.Mutex
			attemptTimes []time.Time
			applyCalls   atomic.Int32
		)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := &Manager{
			leases:       map[clientKey]*Lease{},
			delegatedPDs: map[string][]DelegatedPrefix{},
			v6opts:       map[string]*DHCPv6Options{"wan0": {}},
			waitLinkLocalForTest: func(context.Context, string, time.Duration) error {
				return nil
			},
			afterForTest: func(time.Duration) <-chan time.Time {
				return make(chan time.Time)
			},
			doV6ExchangeForTest: func(_ context.Context, _ string, _ dhcpExchangeMode, _ *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
				mu.Lock()
				attemptTimes = append(attemptTimes, time.Now())
				mu.Unlock()
				return &dhcpv6Result{
					lease: &Lease{
						Interface: "wan0",
						Family:    AFInet6,
						Address:   netip.MustParsePrefix("2001:db8::88/128"),
						LeaseTime: time.Hour,
						Obtained:  time.Now(),
					},
				}, nil
			},
			applyAddressForTest: func(_ string, _ *Lease) error {
				if applyCalls.Add(1) == 1 {
					return errors.New("netlink addr replace: EBUSY")
				}
				return nil
			},
		}

		done := make(chan struct{})
		go func() {
			defer close(done)
			m.runDHCPv6(ctx, "wan0")
		}()
		defer func() {
			cancel()
			<-done
		}()

		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if m.LeaseFor("wan0", AFInet6) != nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if got := m.LeaseFor("wan0", AFInet6); got == nil {
			t.Fatal("DHCPv6 lease did not recover after transient local install failure")
		}

		mu.Lock()
		times := append([]time.Time(nil), attemptTimes...)
		mu.Unlock()
		if len(times) < 2 {
			t.Fatalf("attempt count = %d, want >= 2", len(times))
		}
		gap := times[1].Sub(times[0])
		if gap < 800*time.Millisecond {
			t.Fatalf("gap between 1st and 2nd Solicit = %v, want >= 800ms (1s backoff was skipped)", gap)
		}
	})
}
