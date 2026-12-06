package dhcp

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// #19283: DHCPv4 runV4RenewalCycle must anchor T1 and T2 to (*committed).Obtained
// (matching its leaseCtx expiry deadline and DHCPv6's #14998 path) instead of
// waiting a full relative t1/t2Remaining from process start. Without anchoring,
// any persisted lease re-adopted past half-life (or past T1) hits Obtained+LeaseTime
// expiry without ever attempting RENEW or REBIND.

func TestAnchoredRenewalDeadlinesAndRemainingTimerCapped19283(t *testing.T) {
	base := time.Date(2026, 12, 6, 6, 0, 0, 0, time.UTC)

	t.Run("default 100s lease across all elapsed-age regimes", func(t *testing.T) {
		leaseTime := 100 * time.Second
		t1, t2Rem, ok := renewalSchedule(leaseTime, nil, 0, 0)
		if !ok || t1 != 50*time.Second || t2Rem != 37500*time.Millisecond {
			t.Fatalf("renewalSchedule(100s) = (%v, %v, %v), want (50s, 37.5s, true)", t1, t2Rem, ok)
		}

		cases := []struct {
			name        string
			elapsed     time.Duration
			wantT1Wait  time.Duration
			wantT2Wait  time.Duration
			wantPastT2  bool
			wantExpired bool
		}{
			{
				name:       "fresh lease 0%",
				elapsed:    0,
				wantT1Wait: 50 * time.Second,
				wantT2Wait: 37500 * time.Millisecond, // capped at t2Remaining
			},
			{
				name:       "pre-T1 25%",
				elapsed:    25 * time.Second,
				wantT1Wait: 25 * time.Second,
				wantT2Wait: 37500 * time.Millisecond, // capped at t2Remaining
			},
			{
				name:       "exact T1 50%",
				elapsed:    50 * time.Second,
				wantT1Wait: 0,
				wantT2Wait: 37500 * time.Millisecond,
			},
			{
				name:       "past T1 before T2 60%",
				elapsed:    60 * time.Second,
				wantT1Wait: 0,
				wantT2Wait: 27500 * time.Millisecond,
			},
			{
				name:       "exact T2 87.5%",
				elapsed:    87500 * time.Millisecond,
				wantT1Wait: 0,
				wantT2Wait: 0,
				wantPastT2: true,
			},
			{
				name:       "past T2 before expiry 90%",
				elapsed:    90 * time.Second,
				wantT1Wait: 0,
				wantT2Wait: 0,
				wantPastT2: true,
			},
			{
				name:        "exact expiry 100%",
				elapsed:     100 * time.Second,
				wantT1Wait:  0,
				wantT2Wait:  0,
				wantPastT2:  true,
				wantExpired: true,
			},
			{
				name:        "past expiry 110%",
				elapsed:     110 * time.Second,
				wantT1Wait:  0,
				wantT2Wait:  0,
				wantPastT2:  true,
				wantExpired: true,
			},
			{
				name:       "backward clock jump Obtained in future",
				elapsed:    -2 * time.Hour,
				wantT1Wait: 50 * time.Second,
				wantT2Wait: 37500 * time.Millisecond,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				obtained := base.Add(-tc.elapsed)
				t1At, t2At, expiryAt := anchoredRenewalDeadlines(obtained, base, t1, t2Rem, leaseTime)

				if got := remainingTimerCapped(t1At, base, t1); got != tc.wantT1Wait {
					t.Errorf("t1Wait = %v, want %v", got, tc.wantT1Wait)
				}
				if got := remainingTimerCapped(t2At, base, t2Rem); got != tc.wantT2Wait {
					t.Errorf("t2Wait = %v, want %v", got, tc.wantT2Wait)
				}
				if got := !base.Before(t2At); got != tc.wantPastT2 {
					t.Errorf("pastT2 = %v, want %v (t2At=%v, now=%v)", got, tc.wantPastT2, t2At, base)
				}
				if got := !base.Before(expiryAt); got != tc.wantExpired {
					t.Errorf("expired = %v, want %v (expiryAt=%v, now=%v)", got, tc.wantExpired, expiryAt, base)
				}
			})
		}
	})

	t.Run("zero Obtained anchors at now", func(t *testing.T) {
		t1, t2Rem, ok := renewalSchedule(100*time.Second, nil, 0, 0)
		if !ok {
			t.Fatal("renewalSchedule failed")
		}
		t1At, t2At, expiryAt := anchoredRenewalDeadlines(time.Time{}, base, t1, t2Rem, 100*time.Second)
		if !t1At.Equal(base.Add(50 * time.Second)) {
			t.Errorf("t1At = %v, want %v", t1At, base.Add(50*time.Second))
		}
		if !t2At.Equal(base.Add(87500 * time.Millisecond)) {
			t.Errorf("t2At = %v, want %v", t2At, base.Add(87500*time.Millisecond))
		}
		if !expiryAt.Equal(base.Add(100 * time.Second)) {
			t.Errorf("expiryAt = %v, want %v", expiryAt, base.Add(100*time.Second))
		}
	})

	t.Run("Option 58/59 custom and degenerate server timers preserved", func(t *testing.T) {
		// Explicit valid Option 58 (20s) / Option 59 (60s) on a 100s lease.
		t1, t2Rem, ok := renewalSchedule(100*time.Second, nil, 20*time.Second, 60*time.Second)
		if !ok || t1 != 20*time.Second || t2Rem != 40*time.Second {
			t.Fatalf("custom schedule = (%v, %v, %v), want (20s, 40s, true)", t1, t2Rem, ok)
		}
		// At 30s elapsed: past T1 (20s), 30s left until T2 (60s).
		t1At, t2At, expiryAt := anchoredRenewalDeadlines(base.Add(-30*time.Second), base, t1, t2Rem, 100*time.Second)
		if got := remainingTimerCapped(t1At, base, t1); got != 0 {
			t.Errorf("t1Wait at 30s = %v, want 0", got)
		}
		if got := remainingTimerCapped(t2At, base, t2Rem); got != 30*time.Second {
			t.Errorf("t2Wait at 30s = %v, want 30s", got)
		}
		if !base.Before(t2At) || !base.Before(expiryAt) {
			t.Errorf("at 30s expected now < t2At < expiryAt")
		}

		// Degenerate server timers (T1 > T2 > LeaseTime) still clamped to 0 < T1 < T2 < LeaseTime.
		ct1, ct2Rem, ok := renewalSchedule(100*time.Second, nil, 150*time.Second, 120*time.Second)
		if !ok || ct1 <= 0 || ct2Rem <= 0 || ct1+ct2Rem >= 100*time.Second {
			t.Fatalf("degenerate schedule not clamped: (%v, %v, %v)", ct1, ct2Rem, ok)
		}
	})

	t.Run("mid-cycle backward clock jump capped at tier duration", func(t *testing.T) {
		t1At, t2At, _ := anchoredRenewalDeadlines(base, base, 50*time.Second, 37500*time.Millisecond, 100*time.Second)
		jumpedBack := base.Add(-5 * time.Hour)
		if got := remainingTimerCapped(t1At, jumpedBack, 50*time.Second); got != 50*time.Second {
			t.Errorf("t1Wait after backward jump = %v, want capped 50s", got)
		}
		if got := remainingTimerCapped(t2At, jumpedBack, 37500*time.Millisecond); got != 37500*time.Millisecond {
			t.Errorf("t2Wait after backward jump = %v, want capped 37.5s", got)
		}
	})

	t.Run("infinite sentinel does not overflow", func(t *testing.T) {
		t1, t2Rem, ok := renewalSchedule(infiniteLifetime, nil, 0, 0)
		if !ok {
			t.Fatal("infinite renewalSchedule failed")
		}
		t1At, t2At, expiryAt := anchoredRenewalDeadlines(base.Add(-time.Hour), base, t1, t2Rem, infiniteLifetime)
		if !base.Before(t1At) || !t1At.Before(t2At) || !t2At.Before(expiryAt) {
			t.Fatalf("infinite deadlines out of order: now=%v t1=%v t2=%v exp=%v", base, t1At, t2At, expiryAt)
		}
	})

	t.Run("persisted time.Unix leases preserve monotonic clock on all deadlines", func(t *testing.T) {
		now := time.Now()
		if !strings.Contains(now.String(), "m=") {
			t.Fatalf("time.Now() missing monotonic reading: %q", now.String())
		}
		cases := []struct {
			name            string
			obtained        time.Time
			leaseTime       time.Duration
			expiryMonotonic bool
		}{
			{"fresh 0%", time.Unix(now.Unix(), 0), 100 * time.Second, true},
			{"pre-T1 25%", time.Unix(now.Add(-25*time.Second).Unix(), 0), 100 * time.Second, true},
			{"past-T1 60%", time.Unix(now.Add(-60*time.Second).Unix(), 0), 100 * time.Second, true},
			{"past-T2 90%", time.Unix(now.Add(-90*time.Second).Unix(), 0), 100 * time.Second, true},
			{"expired 110%", time.Unix(now.Add(-110*time.Second).Unix(), 0), 100 * time.Second, true},
			{"backward clock jump", time.Unix(now.Add(2*time.Hour).Unix(), 0), 100 * time.Second, true},
			{"extreme 350y forward skew", time.Date(1670, 1, 1, 0, 0, 0, 0, time.UTC), 100 * time.Second, true},
			{"long 30d lease", time.Unix(now.Add(-24*time.Hour).Unix(), 0), 30 * 24 * time.Hour, true},
			// infiniteLifetime (+136y) pushes expiryAt past Go's 2157 33-bit
			// monotonic wall-clock ceiling; t1At/t2At still retain monotonic readings.
			{"infinite sentinel", time.Unix(now.Add(-time.Hour).Unix(), 0), infiniteLifetime, false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if strings.Contains(tc.obtained.String(), "m=") {
					t.Fatalf("fixture obtained unexpectedly carries monotonic clock: %q", tc.obtained.String())
				}
				t1, t2Rem, ok := renewalSchedule(tc.leaseTime, nil, 0, 0)
				if !ok {
					t.Fatal("renewalSchedule failed")
				}
				t1At, t2At, expiryAt := anchoredRenewalDeadlines(tc.obtained, now, t1, t2Rem, tc.leaseTime)
				checks := map[string]time.Time{"t1At": t1At, "t2At": t2At}
				if tc.expiryMonotonic {
					checks["expiryAt"] = expiryAt
				}
				for label, ts := range checks {
					if !strings.Contains(ts.String(), "m=") {
						t.Errorf("%s lost monotonic reading: %q", label, ts.String())
					}
				}
				if !tc.expiryMonotonic && !t2At.Before(expiryAt) {
					t.Errorf("infinite expiryAt = %v must stay after t2At = %v", expiryAt, t2At)
				}
			})
		}
	})
}

// TestDHCPv4ReadoptedPastT1RenewsImmediately19283 verifies that a persisted
// DHCPv4 lease re-adopted at 60% elapsed age (past T1=50%, before T2=87.5%)
// requests a ~0 T1 wait and immediately runs RENEW before lease expiry, then
// waits only the remaining t2At-now (~27.5s, not 37.5s) if RENEW fails.
func TestDHCPv4ReadoptedPastT1RenewsImmediately19283(t *testing.T) {
	t.Run("persisted readopt 60% age wait is 0 and T2 wait is remaining", func(t *testing.T) {
		dir := t.TempDir()
		key := clientKey{iface: "wan0", family: AFInet}
		base := time.Now().Truncate(time.Second)
		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.50/24"),
			Gateway:   netip.MustParseAddr("192.0.2.1"),
			LeaseTime: 100 * time.Second,
			Obtained:  base.Add(-60 * time.Second), // 60% elapsed (past T1=50s, before T2=87.5s)
			serverID:  netip.MustParseAddr("192.0.2.1"),
		}

		m1 := persistTestManager(t, dir)
		t.Cleanup(func() { disarmRecompile(m1) })
		if err := m1.commitLease(key, lease, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}

		m2 := persistTestManager(t, dir)
		t.Cleanup(func() { disarmRecompile(m2) })
		m2.v4opts["wan0"] = &DHCPv4Options{}
		m2.nowForTest = func() time.Time { return base }

		var mu sync.Mutex
		var waits []time.Duration
		var modes []dhcpExchangeMode
		reached := make(chan struct{}, 1)

		m2.afterForTest = func(d time.Duration) <-chan time.Time {
			mu.Lock()
			waits = append(waits, d)
			mu.Unlock()
			ch := make(chan time.Time, 1)
			ch <- base
			return ch
		}
		m2.doV4ExchangeForTest = func(exCtx context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
			mu.Lock()
			modes = append(modes, mode)
			n := len(modes)
			mu.Unlock()
			switch n {
			case 1:
				// Transient T1 failure to inspect T2 wait anchoring.
				return nil, errors.New("transient renew timeout")
			case 2:
				// Rebind succeeds and resets Obtained to base; stop on next T1 wait.
				renewed := *lease
				renewed.Obtained = base
				return &renewed, nil
			default:
				select {
				case reached <- struct{}{}:
				default:
				}
				<-exCtx.Done()
				return nil, exCtx.Err()
			}
		}

		if !m2.Start(context.Background(), "wan0", AFInet) {
			t.Fatal("Start refused")
		}
		defer m2.StopAll()

		select {
		case <-reached:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for third exchange")
		}
		m2.StopAll()

		mu.Lock()
		gotWaits := append([]time.Duration(nil), waits...)
		gotModes := append([]dhcpExchangeMode(nil), modes...)
		mu.Unlock()

		if len(gotModes) < 2 || gotModes[0] != exchangeRenew || gotModes[1] != exchangeRebind {
			t.Fatalf("exchange modes = %v, want [renew, rebind, ...]", gotModes)
		}
		if len(gotWaits) < 3 {
			t.Fatalf("recorded waits = %v, want at least 3 (T1=0, T2=27.5s, next T1=50s)", gotWaits)
		}
		if gotWaits[0] != 0 {
			t.Errorf("first wait (past-T1 at 60%%) = %v, want 0", gotWaits[0])
		}
		if gotWaits[1] != 27500*time.Millisecond {
			t.Errorf("second wait (T2 remainder at 60%%) = %v, want 27.5s (not full 37.5s)", gotWaits[1])
		}
		if gotWaits[2] != 50*time.Second {
			t.Errorf("post-rebind T1 wait = %v, want full 50s", gotWaits[2])
		}
	})

	// Real-timer defect proof: without immediateAfter, a 2s lease re-adopted at
	// 60% age (~800ms remaining, T1=1s) would have slept 1s > 800ms and expired
	// with ZERO exchanges pre-fix. Post-fix, RENEW runs immediately before expiry.
	t.Run("real timer at 60% age renews before expiry instead of abandoning", func(t *testing.T) {
		m := NewManagerForTesting(nil)
		t.Cleanup(func() { disarmRecompile(m) })
		key := clientKey{iface: "wan0", family: AFInet}

		var removeCalls atomic.Int32
		m.removeAddressForTest = func(_ string, l *Lease) {
			if l != nil {
				removeCalls.Add(1)
			}
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var gotMode atomic.Int32
		gotMode.Store(-1)
		m.doV4ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
			gotMode.Store(int32(mode))
			cancel()
			return nil, context.Canceled
		}

		// No afterForTest override -> uses real time.After(t1Wait)!
		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.51/24"),
			LeaseTime: 2 * time.Second,
			Obtained:  time.Now().Add(-1200 * time.Millisecond), // 60% elapsed, 800ms left < 1s full T1
			serverID:  netip.MustParseAddr("192.0.2.1"),
		}
		if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		disarmRecompile(m)

		committed := lease
		var leaseExpiryAt time.Time
		var leaseExpiryPending bool

		start := time.Now()
		cont := m.runV4RenewalCycle(ctx, "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, false)
		elapsed := time.Since(start)

		if cont {
			t.Fatal("runV4RenewalCycle returned true (lease expired before RENEW!), want false from test cancel inside RENEW")
		}
		if mode := dhcpExchangeMode(gotMode.Load()); mode != exchangeRenew {
			t.Fatalf("first exchange mode = %v, want renew", mode)
		}
		if elapsed > 400*time.Millisecond {
			t.Errorf("past-T1 RENEW took %v, want immediate (<400ms)", elapsed)
		}
		// One removeAddress from parent ctx cancel teardown is expected; zero expiry abandonment.
		if got := removeCalls.Load(); got != 1 {
			t.Errorf("removeAddress calls = %d, want 1 (cancel teardown only)", got)
		}
	})
}

// TestDHCPv4ReadoptedPastT2RebindsImmediately19283 verifies that a persisted
// DHCPv4 lease re-adopted at 90% age (past T2=87.5%, before expiry) skips T1
// RENEW completely, requests a 0 wait, and immediately runs broadcast REBIND
// before deadline.
func TestDHCPv4ReadoptedPastT2RebindsImmediately19283(t *testing.T) {
	t.Run("persisted readopt 90% age skips RENEW and runs REBIND immediately", func(t *testing.T) {
		dir := t.TempDir()
		key := clientKey{iface: "wan0", family: AFInet}
		base := time.Now().Truncate(time.Second)
		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.60/24"),
			Gateway:   netip.MustParseAddr("192.0.2.1"),
			LeaseTime: 100 * time.Second,
			Obtained:  base.Add(-90 * time.Second), // 90% elapsed (past T2=87.5s, 10s left)
			serverID:  netip.MustParseAddr("192.0.2.1"),
		}

		m1 := persistTestManager(t, dir)
		t.Cleanup(func() { disarmRecompile(m1) })
		if err := m1.commitLease(key, lease, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}

		m2 := persistTestManager(t, dir)
		t.Cleanup(func() { disarmRecompile(m2) })
		m2.v4opts["wan0"] = &DHCPv4Options{}
		m2.nowForTest = func() time.Time { return base }

		var mu sync.Mutex
		var waits []time.Duration
		var modes []dhcpExchangeMode
		reached := make(chan struct{}, 1)

		m2.afterForTest = func(d time.Duration) <-chan time.Time {
			mu.Lock()
			waits = append(waits, d)
			mu.Unlock()
			ch := make(chan time.Time, 1)
			ch <- base
			return ch
		}
		m2.doV4ExchangeForTest = func(exCtx context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
			mu.Lock()
			modes = append(modes, mode)
			n := len(modes)
			mu.Unlock()
			if n == 1 {
				renewed := *lease
				renewed.Obtained = base
				return &renewed, nil
			}
			select {
			case reached <- struct{}{}:
			default:
			}
			<-exCtx.Done()
			return nil, exCtx.Err()
		}

		if !m2.Start(context.Background(), "wan0", AFInet) {
			t.Fatal("Start refused")
		}
		defer m2.StopAll()

		select {
		case <-reached:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for second exchange")
		}
		m2.StopAll()

		mu.Lock()
		gotWaits := append([]time.Duration(nil), waits...)
		gotModes := append([]dhcpExchangeMode(nil), modes...)
		mu.Unlock()

		if len(gotModes) < 2 || gotModes[0] != exchangeRebind || gotModes[1] != exchangeRenew {
			t.Fatalf("exchange modes = %v, want [rebind, renew] (must skip RENEW at 90%%, then resume RENEW after rebind)", gotModes)
		}
		if len(gotWaits) < 2 {
			t.Fatalf("recorded waits = %v, want at least 2 ([0, 50s])", gotWaits)
		}
		if gotWaits[0] != 0 {
			t.Errorf("past-T2 wait = %v, want 0", gotWaits[0])
		}
		if gotWaits[1] != 50*time.Second {
			t.Errorf("post-rebind next T1 wait = %v, want full 50s", gotWaits[1])
		}
	})

	// Real-timer proof at 90% age: 2s lease with 200ms left must immediately
	// run REBIND before leaseCtx expires.
	t.Run("real timer at 90% age rebinds before expiry", func(t *testing.T) {
		m := NewManagerForTesting(nil)
		t.Cleanup(func() { disarmRecompile(m) })
		key := clientKey{iface: "wan0", family: AFInet}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var gotMode atomic.Int32
		gotMode.Store(-1)
		m.doV4ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
			gotMode.Store(int32(mode))
			cancel()
			return nil, context.Canceled
		}

		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.61/24"),
			LeaseTime: 2 * time.Second,
			Obtained:  time.Now().Add(-1800 * time.Millisecond), // 90% elapsed, 200ms left
			serverID:  netip.MustParseAddr("192.0.2.1"),
		}
		if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		disarmRecompile(m)

		committed := lease
		var leaseExpiryAt time.Time
		var leaseExpiryPending bool

		cont := m.runV4RenewalCycle(ctx, "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, false)
		if cont {
			t.Fatal("runV4RenewalCycle returned true (lease expired before REBIND!), want false from cancel inside REBIND")
		}
		if mode := dhcpExchangeMode(gotMode.Load()); mode != exchangeRebind {
			t.Fatalf("first exchange mode = %v, want rebind", mode)
		}
	})
}

// TestDHCPv4ReadoptedBeforeT1WaitsRemainder19283 verifies that a re-adopted
// lease before T1 (25% elapsed) waits only t1 - elapsed (NOT a full t1), and
// that explicit server Option 58/59 timers are anchored identically across all
// elapsed-age regimes.
func TestDHCPv4ReadoptedBeforeT1WaitsRemainder19283(t *testing.T) {
	t.Run("25% elapsed waits remaining t1 then full t2-t1 at T1", func(t *testing.T) {
		base := time.Now().Truncate(time.Second)
		var clockMu sync.Mutex
		curNow := base

		m := NewManagerForTesting(nil)
		t.Cleanup(func() { disarmRecompile(m) })
		m.nowForTest = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}

		var waits []time.Duration
		var modes []dhcpExchangeMode
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m.afterForTest = func(d time.Duration) <-chan time.Time {
			waits = append(waits, d)
			// Simulate the T1 wait actually elapsing so T2 sees clock at T1 (50%).
			if len(waits) == 1 {
				clockMu.Lock()
				curNow = curNow.Add(d)
				clockMu.Unlock()
			}
			ch := make(chan time.Time, 1)
			ch <- base
			return ch
		}
		m.doV4ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
			modes = append(modes, mode)
			if mode == exchangeRenew {
				return nil, errors.New("transient renew timeout")
			}
			cancel()
			return nil, context.Canceled
		}

		key := clientKey{iface: "wan0", family: AFInet}
		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.70/24"),
			LeaseTime: 100 * time.Second,
			Obtained:  base.Add(-25 * time.Second), // 25% elapsed
			serverID:  netip.MustParseAddr("192.0.2.1"),
		}
		if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		disarmRecompile(m)

		committed := lease
		var leaseExpiryAt time.Time
		var leaseExpiryPending bool
		m.runV4RenewalCycle(ctx, "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, false)

		if len(modes) != 2 || modes[0] != exchangeRenew || modes[1] != exchangeRebind {
			t.Fatalf("modes = %v, want [renew, rebind]", modes)
		}
		if len(waits) != 2 {
			t.Fatalf("waits = %v, want 2 entries", waits)
		}
		if waits[0] != 25*time.Second {
			t.Errorf("T1 wait at 25%% elapsed = %v, want 25s (not full 50s)", waits[0])
		}
		if waits[1] != 37500*time.Millisecond {
			t.Errorf("T2 wait after T1 elapsed = %v, want 37.5s (t2 - t1)", waits[1])
		}
	})

	t.Run("server Option 58/59 anchored across pre-T1, T1..T2, and past-T2", func(t *testing.T) {
		cases := []struct {
			name      string
			elapsed   time.Duration
			wantWaits []time.Duration
			wantModes []dhcpExchangeMode
		}{
			{
				name:      "10s elapsed (< Option 58 20s)",
				elapsed:   10 * time.Second,
				wantWaits: []time.Duration{10 * time.Second},
				wantModes: []dhcpExchangeMode{exchangeRenew},
			},
			{
				name:      "30s elapsed (between Option 58 20s and Option 59 60s)",
				elapsed:   30 * time.Second,
				wantWaits: []time.Duration{0, 30 * time.Second},
				wantModes: []dhcpExchangeMode{exchangeRenew, exchangeRebind},
			},
			{
				name:      "70s elapsed (past Option 59 60s)",
				elapsed:   70 * time.Second,
				wantWaits: []time.Duration{0},
				wantModes: []dhcpExchangeMode{exchangeRebind},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				base := time.Now().Truncate(time.Second)
				m := NewManagerForTesting(nil)
				t.Cleanup(func() { disarmRecompile(m) })
				m.nowForTest = func() time.Time { return base }

				var waits []time.Duration
				var modes []dhcpExchangeMode
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()

				m.afterForTest = func(d time.Duration) <-chan time.Time {
					waits = append(waits, d)
					ch := make(chan time.Time, 1)
					ch <- base
					return ch
				}
				m.doV4ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
					modes = append(modes, mode)
					if len(modes) < len(tc.wantModes) {
						return nil, errors.New("transient failure")
					}
					cancel()
					return nil, context.Canceled
				}

				key := clientKey{iface: "wan0", family: AFInet}
				lease := &Lease{
					Interface: "wan0",
					Family:    AFInet,
					Address:   netip.MustParsePrefix("192.0.2.71/24"),
					LeaseTime: 100 * time.Second,
					RenewAt:   20 * time.Second,
					RebindAt:  60 * time.Second,
					Obtained:  base.Add(-tc.elapsed),
					serverID:  netip.MustParseAddr("192.0.2.1"),
				}
				if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
					t.Fatalf("commitLease: %v", err)
				}
				disarmRecompile(m)

				committed := lease
				var leaseExpiryAt time.Time
				var leaseExpiryPending bool
				m.runV4RenewalCycle(ctx, "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, false)

				if len(modes) != len(tc.wantModes) {
					t.Fatalf("modes = %v, want %v", modes, tc.wantModes)
				}
				for i, w := range tc.wantModes {
					if modes[i] != w {
						t.Errorf("mode[%d] = %v, want %v", i, modes[i], w)
					}
				}
				if len(waits) != len(tc.wantWaits) {
					t.Fatalf("waits = %v, want %v", waits, tc.wantWaits)
				}
				for i, w := range tc.wantWaits {
					if waits[i] != w {
						t.Errorf("wait[%d] = %v, want %v", i, waits[i], w)
					}
				}
			})
		}
	})
}

// TestDHCPv4ReadoptedExpiredFallsBackToDiscover19283 verifies that an already-
// expired lease is discarded on disk during adoption and, if it expires just
// before runV4RenewalCycle starts, is abandoned cleanly and falls back to
// DISCOVER with zero renewal waits or RENEW/REBIND exchanges.
func TestDHCPv4ReadoptedExpiredFallsBackToDiscover19283(t *testing.T) {
	t.Run("expired persisted file discarded and Start runs DISCOVER", func(t *testing.T) {
		dir := t.TempDir()
		key := clientKey{iface: "wan0", family: AFInet}
		expired := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.80/24"),
			LeaseTime: 100 * time.Second,
			Obtained:  time.Now().Add(-105 * time.Second),
			serverID:  netip.MustParseAddr("192.0.2.1"),
		}
		m1 := persistTestManager(t, dir)
		t.Cleanup(func() { disarmRecompile(m1) })
		m1.persistLease(key, expired)

		m2 := persistTestManager(t, dir)
		t.Cleanup(func() { disarmRecompile(m2) })
		m2.v4opts["wan0"] = &DHCPv4Options{}

		var gotMode atomic.Int32
		gotMode.Store(-1)
		reached := make(chan struct{}, 1)
		m2.doV4ExchangeForTest = func(exCtx context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
			gotMode.CompareAndSwap(-1, int32(mode))
			select {
			case reached <- struct{}{}:
			default:
			}
			<-exCtx.Done()
			return nil, exCtx.Err()
		}
		if !m2.Start(context.Background(), "wan0", AFInet) {
			t.Fatal("Start refused")
		}
		defer m2.StopAll()

		select {
		case <-reached:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for DISCOVER exchange")
		}
		m2.StopAll()

		if mode := dhcpExchangeMode(gotMode.Load()); mode != exchangeAcquire {
			t.Fatalf("first exchange for expired persisted lease = %v, want acquire (DISCOVER)", mode)
		}
		if _, err := os.Stat(filepath.Join(dir, "dhcp-lease-wan0-v4")); !os.IsNotExist(err) {
			t.Errorf("expired lease state file still exists, stat err=%v", err)
		}
	})

	t.Run("lease expired right before runV4RenewalCycle abandons and returns true", func(t *testing.T) {
		m := NewManagerForTesting(nil)
		t.Cleanup(func() { disarmRecompile(m) })
		key := clientKey{iface: "wan0", family: AFInet}

		var removeCalls atomic.Int32
		m.removeAddressForTest = func(_ string, l *Lease) {
			if l != nil {
				removeCalls.Add(1)
			}
		}
		m.afterForTest = func(d time.Duration) <-chan time.Time {
			t.Fatalf("unexpected after(%v) for already-expired lease", d)
			return nil
		}
		m.doV4ExchangeForTest = func(context.Context, string, dhcpExchangeMode, *Lease) (*Lease, error) {
			t.Fatal("unexpected v4Exchange for already-expired lease")
			return nil, nil
		}

		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.81/24"),
			LeaseTime: 100 * time.Second,
			Obtained:  time.Now().Add(-101 * time.Second),
			serverID:  netip.MustParseAddr("192.0.2.1"),
		}
		if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		disarmRecompile(m)

		committed := lease
		var leaseExpiryAt time.Time
		leaseExpiryPending := true

		cont := m.runV4RenewalCycle(context.Background(), "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, false)
		if !cont {
			t.Fatal("runV4RenewalCycle returned false for expired lease, want true (re-enter DISCOVER)")
		}
		if committed != nil || leaseExpiryPending {
			t.Fatalf("post-expiry committed=%v leaseExpiryPending=%v, want nil/false", committed, leaseExpiryPending)
		}
		if got := removeCalls.Load(); got != 1 {
			t.Fatalf("removeAddress calls = %d, want 1", got)
		}
		if got := m.LeaseFor("wan0", AFInet); got != nil {
			t.Fatalf("stored lease = %+v, want nil", got)
		}
	})
}

// TestDHCPv4ClockSkewBackwardClamped19283 verifies that when wall clock jumps
// backward (Obtained > now, and even a second backward jump mid-cycle), renewal
// waits are clamped to t1 and t2Remaining rather than growing unboundedly.
func TestDHCPv4ClockSkewBackwardClamped19283(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	var clockMu sync.Mutex
	curNow := base

	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.nowForTest = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	var waits []time.Duration
	var modes []dhcpExchangeMode
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m.afterForTest = func(d time.Duration) <-chan time.Time {
		waits = append(waits, d)
		ch := make(chan time.Time, 1)
		ch <- base
		return ch
	}
	m.doV4ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
		modes = append(modes, mode)
		if mode == exchangeRenew {
			// Simulate a second backward clock jump of 3 hours before T2 wait.
			clockMu.Lock()
			curNow = curNow.Add(-3 * time.Hour)
			clockMu.Unlock()
			return nil, errors.New("transient renew timeout")
		}
		cancel()
		return nil, context.Canceled
	}

	key := clientKey{iface: "wan0", family: AFInet}
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.90/24"),
		LeaseTime: 100 * time.Second,
		Obtained:  base.Add(2 * time.Hour), // Obtained lies 2h in the future
		serverID:  netip.MustParseAddr("192.0.2.1"),
	}
	if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease: %v", err)
	}
	disarmRecompile(m)

	committed := lease
	var leaseExpiryAt time.Time
	var leaseExpiryPending bool
	m.runV4RenewalCycle(ctx, "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, false)

	if len(modes) != 2 || modes[0] != exchangeRenew || modes[1] != exchangeRebind {
		t.Fatalf("modes = %v, want [renew, rebind]", modes)
	}
	if len(waits) != 2 {
		t.Fatalf("waits = %v, want 2 entries", waits)
	}
	if waits[0] != 50*time.Second {
		t.Errorf("T1 wait with Obtained 2h in future = %v, want clamped 50s", waits[0])
	}
	if waits[1] != 37500*time.Millisecond {
		t.Errorf("T2 wait after mid-cycle 3h backward jump = %v, want clamped 37.5s", waits[1])
	}
}

// TestDHCPv4RenewBoundedByT2YieldsToRebind19283 verifies that a unicast RENEW
// to an unresponsive granting server is bounded by t2At so the client transitions
// cleanly into broadcast REBIND before the lease expires at Obtained+LeaseTime.
func TestDHCPv4RenewBoundedByT2YieldsToRebind19283(t *testing.T) {
	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	key := clientKey{iface: "wan0", family: AFInet}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var modes []dhcpExchangeMode
	var rebindOK atomic.Bool

	// No afterForTest override: exercises real time.After(0) and real deadlines.
	m.doV4ExchangeForTest = func(exCtx context.Context, _ string, mode dhcpExchangeMode, prev *Lease) (*Lease, error) {
		mu.Lock()
		modes = append(modes, mode)
		mu.Unlock()
		switch mode {
		case exchangeRenew:
			// Simulate dead granting server: block until renewCtx deadline (t2At).
			<-exCtx.Done()
			return nil, exCtx.Err()
		case exchangeRebind:
			// Failover partner answers REBIND before leaseCtx expires!
			if exCtx.Err() != nil {
				return nil, exCtx.Err()
			}
			rebindOK.Store(true)
			renewed := *prev
			renewed.Obtained = time.Now()
			cancel()
			return &renewed, nil
		default:
			return nil, errors.New("unexpected acquire")
		}
	}

	// LeaseTime=2s (T1=1s, T2=1.75s), 80% elapsed (1.6s ago):
	// t1At = -600ms (immediate RENEW), t2At = +150ms, expiry = +400ms.
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.95/24"),
		LeaseTime: 2 * time.Second,
		Obtained:  time.Now().Add(-1600 * time.Millisecond),
		serverID:  netip.MustParseAddr("192.0.2.1"),
	}
	if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease: %v", err)
	}
	disarmRecompile(m)

	committed := lease
	var leaseExpiryAt time.Time
	var leaseExpiryPending bool
	m.runV4RenewalCycle(ctx, "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, false)

	mu.Lock()
	gotModes := append([]dhcpExchangeMode(nil), modes...)
	mu.Unlock()

	if len(gotModes) != 2 || gotModes[0] != exchangeRenew || gotModes[1] != exchangeRebind {
		t.Fatalf("modes = %v, want [renew, rebind]", gotModes)
	}
	if !rebindOK.Load() {
		t.Fatal("REBIND did not receive a live leaseCtx after renewCtx expired at t2At")
	}
}

// TestDHCPv4FreshAcquisitionAndPostRenewCadence19283 verifies that a freshly
// acquired lease (Obtained == now) waits the full T1 (50%), and after a
// successful RENEW returning a fresh Obtained the next cycle resets cleanly to
// a full T1 wait.
func TestDHCPv4FreshAcquisitionAndPostRenewCadence19283(t *testing.T) {
	base := time.Now().Truncate(time.Second)
	var clockMu sync.Mutex
	curNow := base

	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.v4opts["wan0"] = &DHCPv4Options{}
	m.nowForTest = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	var mu sync.Mutex
	var waits []time.Duration
	var modes []dhcpExchangeMode
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	m.afterForTest = func(d time.Duration) <-chan time.Time {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		clockMu.Lock()
		curNow = curNow.Add(d)
		clockMu.Unlock()
		ch := make(chan time.Time, 1)
		ch <- base
		return ch
	}
	m.doV4ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, prev *Lease) (*Lease, error) {
		mu.Lock()
		modes = append(modes, mode)
		n := len(modes)
		mu.Unlock()
		clockMu.Lock()
		now := curNow
		clockMu.Unlock()
		switch n {
		case 1: // Fresh DORA acquire
			return &Lease{
				Interface: "wan0",
				Family:    AFInet,
				Address:   netip.MustParsePrefix("192.0.2.99/24"),
				LeaseTime: 100 * time.Second,
				Obtained:  now,
				serverID:  netip.MustParseAddr("192.0.2.1"),
			}, nil
		case 2: // First T1 RENEW succeeds with fresh Obtained
			renewed := *prev
			renewed.Obtained = now
			return &renewed, nil
		default: // Second T1 RENEW: stop
			cancel()
			return nil, context.Canceled
		}
	}

	done := make(chan struct{})
	go func() {
		m.runDHCPv4(ctx, "wan0")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		cancel()
		<-done
		t.Fatal("runDHCPv4 did not terminate")
	}

	mu.Lock()
	gotWaits := append([]time.Duration(nil), waits...)
	gotModes := append([]dhcpExchangeMode(nil), modes...)
	mu.Unlock()

	wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRenew}
	if len(gotModes) != len(wantModes) {
		t.Fatalf("modes = %v, want %v", gotModes, wantModes)
	}
	for i, w := range wantModes {
		if gotModes[i] != w {
			t.Errorf("mode[%d] = %v, want %v", i, gotModes[i], w)
		}
	}
	if len(gotWaits) != 2 || gotWaits[0] != 50*time.Second || gotWaits[1] != 50*time.Second {
		t.Fatalf("waits = %v, want [50s, 50s]", gotWaits)
	}
}

// TestDHCPv4MidCycleClockStepRenewBudgetAndRebind19283 verifies that:
//  1. A mid-cycle backward wall-clock jump before RENEW cannot inflate
//     renewCtx past t2Remaining — renewCtx still expires within t2Remaining
//     and yields to broadcast REBIND before leaseCtx expires.
//  2. A mid-cycle forward jump past T2 during the T1 wait skips the stale
//     unicast RENEW and enters REBIND immediately with t2Wait == 0.
//  3. A persisted lease decoded via persistedLease.toLease() (wall-only
//     time.Unix Obtained) inherits monotonic clock readings on t1At, t2At,
//     and expiryAt when anchored against real time.Now().
func TestDHCPv4MidCycleClockStepRenewBudgetAndRebind19283(t *testing.T) {
	t.Run("backward step before RENEW caps renewCtx at t2Remaining and yields to REBIND", func(t *testing.T) {
		base := time.Unix(time.Now().Unix(), 0) // wall-only, like persisted lease
		var clockMu sync.Mutex
		curNow := base

		m := NewManagerForTesting(nil)
		t.Cleanup(func() { disarmRecompile(m) })
		m.nowForTest = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}

		// LeaseTime=1s (t1=500ms, t2Remaining=375ms), 50% elapsed ->
		// t1At=base (t1Wait=0), t2At=base+375ms, expiry=base+500ms.
		leaseTime := time.Second
		t2Remaining := 375 * time.Millisecond

		var mu sync.Mutex
		var modes []dhcpExchangeMode
		var renewUntil time.Duration
		var rebindOK atomic.Bool

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var afterCalls atomic.Int32
		m.afterForTest = func(d time.Duration) <-chan time.Time {
			n := afterCalls.Add(1)
			if n == 1 {
				// Simulate a 2-hour backward wall-clock step right before renewNow := m.now().
				clockMu.Lock()
				curNow = curNow.Add(-2 * time.Hour)
				clockMu.Unlock()
			}
			ch := make(chan time.Time, 1)
			ch <- base
			return ch
		}
		m.doV4ExchangeForTest = func(exCtx context.Context, _ string, mode dhcpExchangeMode, prev *Lease) (*Lease, error) {
			mu.Lock()
			modes = append(modes, mode)
			mu.Unlock()
			switch mode {
			case exchangeRenew:
				dl, ok := exCtx.Deadline()
				if !ok {
					return nil, errors.New("renewCtx missing deadline")
				}
				mu.Lock()
				renewUntil = time.Until(dl)
				mu.Unlock()
				// Block until renewCtx expires (must happen within t2Remaining, not 2h!).
				<-exCtx.Done()
				// Restore clock past T2 so t2Wait is 0 and REBIND runs before expiry.
				clockMu.Lock()
				curNow = base.Add(400 * time.Millisecond)
				clockMu.Unlock()
				return nil, exCtx.Err()
			case exchangeRebind:
				if exCtx.Err() != nil {
					return nil, exCtx.Err()
				}
				rebindOK.Store(true)
				renewed := *prev
				renewed.Obtained = time.Now()
				cancel()
				return &renewed, nil
			default:
				return nil, errors.New("unexpected exchange mode")
			}
		}

		key := clientKey{iface: "wan0", family: AFInet}
		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.96/24"),
			LeaseTime: leaseTime,
			Obtained:  base.Add(-500 * time.Millisecond),
			serverID:  netip.MustParseAddr("192.0.2.1"),
		}
		if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		disarmRecompile(m)

		committed := lease
		var leaseExpiryAt time.Time
		var leaseExpiryPending bool

		done := make(chan struct{})
		go func() {
			m.runV4RenewalCycle(ctx, "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, false)
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cancel()
			<-done
			t.Fatal("runV4RenewalCycle hung: renewCtx budget was inflated by backward wall-clock jump")
		}

		mu.Lock()
		gotModes := append([]dhcpExchangeMode(nil), modes...)
		gotRenewUntil := renewUntil
		mu.Unlock()

		if len(gotModes) != 2 || gotModes[0] != exchangeRenew || gotModes[1] != exchangeRebind {
			t.Fatalf("modes = %v, want [renew, rebind]", gotModes)
		}
		if gotRenewUntil <= 0 || gotRenewUntil > t2Remaining+50*time.Millisecond {
			t.Fatalf("renewCtx remaining budget = %v, want capped <= %v (not inflated by 2h backward jump)", gotRenewUntil, t2Remaining)
		}
		if !rebindOK.Load() {
			t.Fatal("REBIND did not receive a live leaseCtx after capped renewCtx expired")
		}
	})

	t.Run("forward step past T2 during T1 wait skips RENEW and rebinds immediately", func(t *testing.T) {
		base := time.Date(2026, 12, 6, 6, 0, 0, 0, time.UTC)
		var clockMu sync.Mutex
		curNow := base

		m := NewManagerForTesting(nil)
		t.Cleanup(func() { disarmRecompile(m) })
		m.nowForTest = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}

		var waits []time.Duration
		var modes []dhcpExchangeMode
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m.afterForTest = func(d time.Duration) <-chan time.Time {
			waits = append(waits, d)
			if len(waits) == 1 {
				// Jump clock to 90% age (past T2=87.5s, before expiry=100s) during T1 wait.
				clockMu.Lock()
				curNow = base.Add(65 * time.Second)
				clockMu.Unlock()
			}
			ch := make(chan time.Time, 1)
			ch <- base
			return ch
		}
		m.doV4ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
			modes = append(modes, mode)
			cancel()
			return nil, context.Canceled
		}

		key := clientKey{iface: "wan0", family: AFInet}
		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.97/24"),
			LeaseTime: 100 * time.Second,
			Obtained:  base.Add(-25 * time.Second), // starts at 25% age; jumps to 90% during T1 wait
			serverID:  netip.MustParseAddr("192.0.2.1"),
		}
		if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		disarmRecompile(m)

		committed := lease
		var leaseExpiryAt time.Time
		var leaseExpiryPending bool
		m.runV4RenewalCycle(ctx, "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, false)

		if len(modes) != 1 || modes[0] != exchangeRebind {
			t.Fatalf("modes = %v, want [rebind] (stale RENEW must be skipped once clock passed T2)", modes)
		}
		if len(waits) != 2 || waits[0] != 25*time.Second || waits[1] != 0 {
			t.Fatalf("waits = %v, want [25s, 0]", waits)
		}
	})

	t.Run("persisted toLease round-trip inherits monotonic clock when anchored to time.Now", func(t *testing.T) {
		orig := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.98/24"),
			LeaseTime: 100 * time.Second,
			Obtained:  time.Now().Add(-60 * time.Second),
			serverID:  netip.MustParseAddr("192.0.2.1"),
		}
		restored, _, err := orig.toPersisted(nil).toLease()
		if err != nil {
			t.Fatalf("toLease: %v", err)
		}
		if strings.Contains(restored.Obtained.String(), "m=") {
			t.Fatalf("restored Obtained unexpectedly has monotonic clock: %q", restored.Obtained.String())
		}
		t1, t2Rem, ok := renewalSchedule(restored.LeaseTime, nil, restored.RenewAt, restored.RebindAt)
		if !ok {
			t.Fatal("renewalSchedule failed")
		}
		now := time.Now()
		t1At, t2At, expiryAt := anchoredRenewalDeadlines(restored.Obtained, now, t1, t2Rem, restored.LeaseTime)
		for label, ts := range map[string]time.Time{"t1At": t1At, "t2At": t2At, "expiryAt": expiryAt} {
			if !strings.Contains(ts.String(), "m=") {
				t.Errorf("restored lease %s lost monotonic clock: %q", label, ts.String())
			}
		}
	})
}

// TestDHCPv4PreCancelledCtxWithExpiredLease19283 verifies that when parent ctx
// is already cancelled upon entering runV4RenewalCycle alongside an already-
// expired lease, cancellation teardown (cleanupV4OnCancel -> return false)
// takes precedence over expiry abandonment (abandonLeaseAfterExpiry -> true).
func TestDHCPv4PreCancelledCtxWithExpiredLease19283(t *testing.T) {
	var gwChanges atomic.Int32
	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.onGatewayChange = func() { gwChanges.Add(1) }

	var removeCalls atomic.Int32
	m.removeAddressForTest = func(_ string, l *Lease) {
		if l != nil {
			removeCalls.Add(1)
		}
	}

	key := clientKey{iface: "wan0", family: AFInet}
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("192.0.2.100/24"),
		Gateway:   netip.MustParseAddr("192.0.2.1"),
		LeaseTime: 100 * time.Second,
		Obtained:  time.Now().Add(-200 * time.Second), // already expired
		serverID:  netip.MustParseAddr("192.0.2.1"),
	}
	if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease: %v", err)
	}
	disarmRecompile(m)
	gwChanges.Store(0)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	committed := lease
	var leaseExpiryAt time.Time
	var leaseExpiryPending bool
	cont := m.runV4RenewalCycle(ctx, "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, false)
	if cont {
		t.Fatal("runV4RenewalCycle returned true on pre-cancelled ctx, want false")
	}
	if got := removeCalls.Load(); got != 1 {
		t.Fatalf("removeAddress calls = %d, want 1", got)
	}
	if got := gwChanges.Load(); got != 0 {
		t.Fatalf("onGatewayChange calls = %d, want 0 (cancel teardown, not expiry abandonment)", got)
	}
	if stored := m.LeaseFor("wan0", AFInet); stored != nil {
		t.Fatalf("stored lease = %+v, want nil", stored)
	}
}
