package dhcp

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// #19282: DHCPv6 t1WaitLoop/t2WaitLoop previously ended the waitOutcomeDone
// lease-expiry arm with an unlabeled `break` inside a `switch`, which exited
// only the switch and spun forever in the wait loop with `*committed = nil`
// (and panicked on the next parent ctx cancel). The DHCPv4 T1/T2 select waits
// had the same unlabeled `break` inside `select`, falling through into
// v4Exchange with `*committed == nil` and a cancelled leaseCtx.

const leaseExpiryMargin19282 = 200 * time.Millisecond

func TestRunV6RenewalCycleLeaseExpiryDuringT1Wait19282(t *testing.T) {
	var gwChanges atomic.Int32
	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.onGatewayChange = func() { gwChanges.Add(1) }
	m.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes:  []string{"ia-na", "ia-pd"},
		RAIface:  "lan0",
		PDSubLen: 64,
	})

	var removeCalls atomic.Int32
	m.removeAddressForTest = func(_ string, l *Lease) {
		if l != nil {
			removeCalls.Add(1)
		}
	}

	var afterCalls atomic.Int32
	m.afterForTest = func(time.Duration) <-chan time.Time {
		afterCalls.Add(1)
		return make(chan time.Time) // never fires; leaseCtx deadline wins
	}
	m.raAfterForTest = func(time.Duration) <-chan time.Time {
		return make(chan time.Time)
	}

	var exchangeCalls atomic.Int32
	m.doV6ExchangeForTest = func(context.Context, string, dhcpExchangeMode, *Lease, []DelegatedPrefix) (*dhcpv6Result, error) {
		exchangeCalls.Add(1)
		return nil, errors.New("unexpected exchange after lease expiry")
	}

	key := clientKey{iface: "wan0", family: AFInet6}
	now := time.Now()
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet6,
		Address:   netip.MustParsePrefix("2001:db8::10/128"),
		LeaseTime: leaseExpiryMargin19282,
		Obtained:  now,
	}
	// Longer-lived co-held PD must enter bounded PreferredLifetime=0 deprecation
	// (#19266) when abandonLeaseAfterExpiry fires while live PDs are cleared.
	pd := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2001:db8:1000::/56"),
		PreferredLifetime: 30 * time.Minute,
		ValidLifetime:     time.Hour,
		Obtained:          now,
	}
	if err := m.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("commitLease: %v", err)
	}
	disarmRecompile(m)
	gwChanges.Store(0)

	// Stamp Obtained immediately before launching so the lease starts before
	// T1 and T2 (0% elapsed) while still expiring in leaseExpiryMargin19282
	// (#19282, #19284).
	lease.Obtained = time.Now()

	committed := lease
	committedPDs := []DelegatedPrefix{pd}
	var leaseExpiryAt time.Time
	leaseExpiryPending := true

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan bool, 1)
	go func() {
		done <- m.runV6RenewalCycle(ctx, "wan0", key, &committed, &committedPDs, &leaseExpiryAt, &leaseExpiryPending, false)
	}()

	select {
	case cont := <-done:
		if !cont {
			t.Fatal("runV6RenewalCycle returned false on lease expiry with live parent ctx, want true (re-enter Solicit)")
		}
	case <-time.After(3 * time.Second):
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		t.Fatalf("runV6RenewalCycle hung/spun in t1WaitLoop (afterCalls=%d)", afterCalls.Load())
	}

	if got := afterCalls.Load(); got != 1 {
		t.Fatalf("afterCalls = %d, want 1 (loop must exit immediately without spinning)", got)
	}
	if got := exchangeCalls.Load(); got != 0 {
		t.Fatalf("v6Exchange calls = %d, want 0 (must not fall through to RENEW with nil lease)", got)
	}
	if got := removeCalls.Load(); got != 1 {
		t.Fatalf("removeAddress calls = %d, want 1", got)
	}
	if got := gwChanges.Load(); got != 1 {
		t.Fatalf("onGatewayChange calls = %d, want 1", got)
	}
	if !recompileArmed(m) {
		t.Fatal("abandonLeaseAfterExpiry did not arm recompile")
	}
	if committed != nil {
		t.Fatalf("committed = %v, want nil", committed)
	}
	if committedPDs != nil {
		t.Fatalf("committedPDs = %v, want nil", committedPDs)
	}
	if leaseExpiryPending {
		t.Fatal("leaseExpiryPending = true, want false")
	}
	if stored := m.LeaseFor("wan0", AFInet6); stored != nil {
		t.Fatalf("stored lease = %+v, want nil", stored)
	}
	if live := m.DelegatedPrefixes(); len(live) != 0 {
		t.Fatalf("live delegated PDs = %+v, want empty", live)
	}
	if deps := m.DeprecatedDelegatedPrefixesForRA(); len(deps) != 1 || deps[0].Prefix != pd.Prefix || deps[0].PreferredLifetime != 0 {
		t.Fatalf("deprecated PDs = %+v, want [%s with PreferredLifetime=0]", deps, pd.Prefix)
	}

	// Subsequent parent ctx cancellation with committed == nil must never panic
	// and retains unexpired deprecated PDs with PreferredLifetime=0 (#20382).
	cancel()
	m.cleanupV6OnCancel(key, "wan0", committed)
	if deps := m.DeprecatedDelegatedPrefixesForRA(); len(deps) != 1 || deps[0].Prefix != pd.Prefix || deps[0].PreferredLifetime != 0 {
		t.Fatalf("deprecated PDs after cleanupV6OnCancel = %+v, want [%s with PreferredLifetime=0]", deps, pd.Prefix)
	}
	m.StopAll()
}

func TestRunV6RenewalCycleLeaseExpiryDuringT2Wait19282(t *testing.T) {
	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes: []string{"ia-na"},
	})

	var removeCalls atomic.Int32
	m.removeAddressForTest = func(_ string, l *Lease) {
		if l != nil {
			removeCalls.Add(1)
		}
	}

	var afterCalls atomic.Int32
	m.afterForTest = func(time.Duration) <-chan time.Time {
		n := afterCalls.Add(1)
		if n == 1 {
			// T1 wait fires immediately so we enter T1 RENEW and then t2WaitLoop.
			ch := make(chan time.Time, 1)
			ch <- time.Now()
			return ch
		}
		// T2 wait never fires; leaseCtx deadline wins.
		return make(chan time.Time)
	}
	m.raAfterForTest = func(time.Duration) <-chan time.Time {
		return make(chan time.Time)
	}

	var renewCalls, rebindCalls atomic.Int32
	m.doV6ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, _ *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
		switch mode {
		case exchangeRenew:
			renewCalls.Add(1)
			return nil, errors.New("transient T1 renew timeout")
		case exchangeRebind:
			rebindCalls.Add(1)
			return nil, errors.New("unexpected REBIND after lease expiry")
		default:
			return nil, errors.New("unexpected exchange mode")
		}
	}

	key := clientKey{iface: "wan0", family: AFInet6}
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet6,
		Address:   netip.MustParsePrefix("2001:db8::20/128"),
		LeaseTime: leaseExpiryMargin19282,
		Obtained:  time.Now(),
	}
	if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
		t.Fatalf("commitLease: %v", err)
	}
	disarmRecompile(m)

	// Stamp Obtained immediately before launching so the lease starts before
	// T1 and T2 (0% elapsed) while still expiring in leaseExpiryMargin19282
	// (#19282, #19284).
	lease.Obtained = time.Now()

	committed := lease
	var committedPDs []DelegatedPrefix
	var leaseExpiryAt time.Time
	var leaseExpiryPending bool

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan bool, 1)
	go func() {
		done <- m.runV6RenewalCycle(ctx, "wan0", key, &committed, &committedPDs, &leaseExpiryAt, &leaseExpiryPending, false)
	}()

	select {
	case cont := <-done:
		if !cont {
			t.Fatal("runV6RenewalCycle returned false on T2-wait lease expiry, want true")
		}
	case <-time.After(3 * time.Second):
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		t.Fatalf("runV6RenewalCycle hung/spun in t2WaitLoop (afterCalls=%d)", afterCalls.Load())
	}

	if got := afterCalls.Load(); got != 2 {
		t.Fatalf("afterCalls = %d, want 2 (1 for T1 wait + 1 for T2 wait)", got)
	}
	if got := renewCalls.Load(); got != 1 {
		t.Fatalf("renewCalls = %d, want 1", got)
	}
	if got := rebindCalls.Load(); got != 0 {
		t.Fatalf("rebindCalls = %d, want 0 (must not fall through to REBIND with nil lease)", got)
	}
	if got := removeCalls.Load(); got != 1 {
		t.Fatalf("removeAddress calls = %d, want 1", got)
	}
	if committed != nil || committedPDs != nil {
		t.Fatalf("post-expiry state committed=%v committedPDs=%v, want nil/nil", committed, committedPDs)
	}
	if stored := m.LeaseFor("wan0", AFInet6); stored != nil {
		t.Fatalf("stored lease = %+v, want nil", stored)
	}
}

// TestRunDHCPv6LeaseExpiryDuringRARefreshReentersSolicit19282 reproduces the
// production RA-collection trigger: refreshIPv6RouterState blocks in
// observedRouterAdvertisements while leaseCtx expires with parent ctx live,
// returning waitOutcomeDone. The client must abandon once, exit t1WaitLoop and
// runV6RenewalCycle cleanly, re-enter Solicit, and survive subsequent cancel
// without panicking.
func TestRunDHCPv6LeaseExpiryDuringRARefreshReentersSolicit19282(t *testing.T) {
	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes: []string{"ia-na"},
	})
	m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }

	var removeCalls atomic.Int32
	m.removeAddressForTest = func(_ string, l *Lease) {
		if l != nil {
			removeCalls.Add(1)
		}
	}

	var afterCalls atomic.Int32
	m.afterForTest = func(time.Duration) <-chan time.Time {
		afterCalls.Add(1)
		return make(chan time.Time) // T1 never fires before lease deadline
	}

	var raCalls atomic.Int32
	m.raAfterForTest = func(time.Duration) <-chan time.Time {
		ch := make(chan time.Time, 1)
		if raCalls.Add(1) == 1 {
			ch <- time.Now() // trigger refreshIPv6RouterState immediately
		}
		return ch
	}
	var raObservedCalls atomic.Int32
	m.routerAdvertisementsForTest = func(raCtx context.Context, _ string) []observedRouter {
		raObservedCalls.Add(1)
		// Simulate raCollectWindow spanning the lease deadline.
		<-raCtx.Done()
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var acquireCalls atomic.Int32
	var nonAcquireCalls atomic.Int32
	var secondSolicitPrev *Lease
	var secondSolicitStored *Lease
	m.doV6ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
		if mode != exchangeAcquire {
			nonAcquireCalls.Add(1)
			cancel()
			return nil, errors.New("unexpected non-acquire exchange")
		}
		n := acquireCalls.Add(1)
		if n == 1 {
			return &dhcpv6Result{
				lease: &Lease{
					Interface:          "wan0",
					Family:             AFInet6,
					Address:            netip.MustParsePrefix("2001:db8::30/128"),
					LeaseTime:          leaseExpiryMargin19282,
					Obtained:           time.Now(),
					leaseExpiryApplies: true,
				},
				raSampled: true,
			}, nil
		}
		// Record state on the second Solicit and assert on the test goroutine.
		secondSolicitPrev = prev
		secondSolicitStored = m.LeaseFor("wan0", AFInet6)
		cancel()
		return nil, context.Canceled
	}

	done := make(chan struct{})
	go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
		t.Fatalf("runDHCPv6 hung after RA-refresh lease expiry (afterCalls=%d, acquireCalls=%d, raObservedCalls=%d)",
			afterCalls.Load(), acquireCalls.Load(), raObservedCalls.Load())
	}

	if got := raObservedCalls.Load(); got != 1 {
		t.Fatalf("raObservedCalls = %d, want 1 (must exercise refreshIPv6RouterState)", got)
	}
	if got := acquireCalls.Load(); got != 2 {
		t.Fatalf("acquireCalls = %d, want 2 (initial Solicit + re-entered Solicit)", got)
	}
	if got := nonAcquireCalls.Load(); got != 0 {
		t.Fatalf("nonAcquireCalls = %d, want 0", got)
	}
	if secondSolicitPrev != nil {
		t.Fatalf("second Solicit saw prev=%+v, want nil", secondSolicitPrev)
	}
	if secondSolicitStored != nil {
		t.Fatalf("second Solicit saw stored lease=%+v, want nil", secondSolicitStored)
	}
	if got := afterCalls.Load(); got != 1 {
		t.Fatalf("afterCalls = %d, want 1", got)
	}
	if got := removeCalls.Load(); got != 1 {
		t.Fatalf("removeCalls = %d, want 1", got)
	}
}

func TestRunV6RenewalCycleParentCancelDuringT1AndT2Wait19282(t *testing.T) {
	for _, tc := range []struct {
		name               string
		cancelAtT          int // 1 = t1WaitLoop, 2 = t2WaitLoop
		simultaneousExpiry bool
	}{
		{name: "cancel in t1WaitLoop", cancelAtT: 1},
		{name: "cancel in t2WaitLoop", cancelAtT: 2},
		{name: "cancel in t1WaitLoop with simultaneous lease expiry", cancelAtT: 1, simultaneousExpiry: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			m := NewManagerForTesting(nil)
			t.Cleanup(func() { disarmRecompile(m) })
			m.SetDHCPv6Options("wan0", &DHCPv6Options{
				IATypes:  []string{"ia-na", "ia-pd"},
				RAIface:  "lan0",
				PDSubLen: 64,
			})

			var removeCalls atomic.Int32
			m.removeAddressForTest = func(_ string, l *Lease) {
				if l != nil {
					removeCalls.Add(1)
				}
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var afterCalls atomic.Int32
			m.afterForTest = func(time.Duration) <-chan time.Time {
				n := afterCalls.Add(1)
				if tc.cancelAtT == 2 && n == 1 {
					ch := make(chan time.Time, 1)
					ch <- time.Now()
					return ch
				}
				// Cancel parent ctx once we are inside the target wait loop;
				// when simultaneousExpiry is set, also wait past leaseCtx's
				// deadline so both parent ctx and leaseCtx are done before
				// waitForIPv6TimerOrRAWithPD observes waitOutcomeDone.
				cancel()
				if tc.simultaneousExpiry {
					time.Sleep(leaseExpiryMargin19282 + 20*time.Millisecond)
				}
				return make(chan time.Time)
			}
			m.raAfterForTest = func(time.Duration) <-chan time.Time {
				return make(chan time.Time)
			}
			m.doV6ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, _ *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
				if tc.cancelAtT == 2 && mode == exchangeRenew {
					return nil, errors.New("transient T1 failure")
				}
				return nil, errors.New("unexpected exchange")
			}

			key := clientKey{iface: "wan0", family: AFInet6}
			lease := &Lease{
				Interface: "wan0",
				Family:    AFInet6,
				Address:   netip.MustParsePrefix("2001:db8::40/128"),
				LeaseTime: time.Hour,
				Obtained:  now,
			}
			pd := DelegatedPrefix{
				Interface:         "wan0",
				Prefix:            netip.MustParsePrefix("2001:db8:4000::/56"),
				PreferredLifetime: 30 * time.Minute,
				ValidLifetime:     time.Hour,
				Obtained:          now,
			}
			if err := m.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
				t.Fatalf("commitLease: %v", err)
			}
			disarmRecompile(m)

			if tc.simultaneousExpiry {
				lease.LeaseTime = leaseExpiryMargin19282
				lease.Obtained = time.Now()
			}

			committed := lease
			committedPDs := []DelegatedPrefix{pd}
			var leaseExpiryAt time.Time
			var leaseExpiryPending bool

			cont := m.runV6RenewalCycle(ctx, "wan0", key, &committed, &committedPDs, &leaseExpiryAt, &leaseExpiryPending, false)
			if cont {
				t.Fatal("runV6RenewalCycle returned true on parent cancel, want false")
			}
			if got := removeCalls.Load(); got != 1 {
				t.Fatalf("removeAddress calls = %d, want 1", got)
			}
			if stored := m.LeaseFor("wan0", AFInet6); stored != nil {
				t.Fatalf("stored lease after cancel = %+v, want nil", stored)
			}
			if live := m.DelegatedPrefixes(); len(live) != 0 {
				t.Fatalf("live PDs after cancel = %+v, want empty", live)
			}
			if deps := m.DeprecatedDelegatedPrefixesForRA(); len(deps) != 1 || deps[0].PreferredLifetime != 0 {
				t.Fatalf("deprecated PDs after cancel = %+v, want 1 entry with PreferredLifetime=0 (#20382)", deps)
			}
			defer m.StopAll()
			if !recompileArmed(m) {
				t.Fatal("parent cancel clearing held PD must arm recompile")
			}
		})
	}
}

func TestRunV4RenewalCycleLeaseExpiryDuringT1AndT2Wait19282(t *testing.T) {
	for _, tc := range []struct {
		name          string
		expireAtT     int // 1 = T1 select, 2 = T2 select
		forceDiscover bool
	}{
		{name: "T1 wait expiry", expireAtT: 1, forceDiscover: false},
		{name: "T1 wait expiry force-discover", expireAtT: 1, forceDiscover: true},
		{name: "T2 wait expiry", expireAtT: 2, forceDiscover: false},
		{name: "T2 wait expiry force-discover", expireAtT: 2, forceDiscover: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManagerForTesting(nil)
			t.Cleanup(func() { disarmRecompile(m) })
			var removeCalls atomic.Int32
			m.removeAddressForTest = func(_ string, l *Lease) {
				if l != nil {
					removeCalls.Add(1)
				}
			}

			var afterCalls atomic.Int32
			m.afterForTest = func(time.Duration) <-chan time.Time {
				n := afterCalls.Add(1)
				if tc.expireAtT == 2 && n == 1 {
					ch := make(chan time.Time, 1)
					ch <- time.Now()
					return ch
				}
				return make(chan time.Time) // leaseCtx deadline wins
			}

			var exchangeCalls atomic.Int32
			m.doV4ExchangeForTest = func(_ context.Context, _ string, _ dhcpExchangeMode, _ *Lease) (*Lease, error) {
				n := exchangeCalls.Add(1)
				if tc.expireAtT == 2 && n == 1 {
					return nil, errors.New("transient T1 timeout")
				}
				return nil, errors.New("unexpected exchange after leaseCtx expiry")
			}

			key := clientKey{iface: "wan0", family: AFInet}
			lease := &Lease{
				Interface: "wan0",
				Family:    AFInet,
				Address:   netip.MustParsePrefix("192.0.2.10/24"),
				LeaseTime: leaseExpiryMargin19282,
				Obtained:  time.Now(),
			}
			if err := m.commitLease(key, lease, nil, nil, nil, false); err != nil {
				t.Fatalf("commitLease: %v", err)
			}
			disarmRecompile(m)

			// Stamp Obtained immediately before launching so the lease starts
			// before T1 and T2 (0% elapsed) while still expiring in
			// leaseExpiryMargin19282 (#19282, #19283).
			lease.Obtained = time.Now()

			committed := lease
			var leaseExpiryAt time.Time
			leaseExpiryPending := true

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			done := make(chan bool, 1)
			go func() {
				done <- m.runV4RenewalCycle(ctx, "wan0", key, &committed, &leaseExpiryAt, &leaseExpiryPending, tc.forceDiscover)
			}()

			select {
			case cont := <-done:
				if !cont {
					t.Fatal("runV4RenewalCycle returned false on lease expiry, want true")
				}
			case <-time.After(3 * time.Second):
				cancel()
				select {
				case <-done:
				case <-time.After(time.Second):
				}
				t.Fatal("runV4RenewalCycle hung on lease expiry")
			}

			if got := afterCalls.Load(); got != int32(tc.expireAtT) {
				t.Fatalf("afterCalls = %d, want %d", got, tc.expireAtT)
			}
			wantExchanges := int32(0)
			if tc.expireAtT == 2 {
				wantExchanges = 1
			}
			if got := exchangeCalls.Load(); got != wantExchanges {
				t.Fatalf("v4Exchange calls = %d, want %d (must not fall through select after leaseCtx expiry)", got, wantExchanges)
			}
			if got := removeCalls.Load(); got != 1 {
				t.Fatalf("removeAddress calls = %d, want 1", got)
			}
			if committed != nil || leaseExpiryPending {
				t.Fatalf("post-expiry committed=%v leaseExpiryPending=%v, want nil/false", committed, leaseExpiryPending)
			}
			if stored := m.LeaseFor("wan0", AFInet); stored != nil {
				t.Fatalf("stored lease = %+v, want nil", stored)
			}
		})
	}
}

func TestRunV4RenewalCycleParentCancelDuringT1AndT2Wait19282(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cancelAtT int // 1 = T1 select, 2 = T2 select
	}{
		{name: "cancel in T1 select", cancelAtT: 1},
		{name: "cancel in T2 select", cancelAtT: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManagerForTesting(nil)
			t.Cleanup(func() { disarmRecompile(m) })
			var removeCalls atomic.Int32
			m.removeAddressForTest = func(_ string, l *Lease) {
				if l != nil {
					removeCalls.Add(1)
				}
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var afterCalls atomic.Int32
			m.afterForTest = func(time.Duration) <-chan time.Time {
				n := afterCalls.Add(1)
				if tc.cancelAtT == 2 && n == 1 {
					ch := make(chan time.Time, 1)
					ch <- time.Now()
					return ch
				}
				cancel()
				return make(chan time.Time)
			}
			m.doV4ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, _ *Lease) (*Lease, error) {
				if tc.cancelAtT == 2 && mode == exchangeRenew {
					return nil, errors.New("transient T1 failure")
				}
				return nil, errors.New("unexpected exchange")
			}

			key := clientKey{iface: "wan0", family: AFInet}
			lease := &Lease{
				Interface: "wan0",
				Family:    AFInet,
				Address:   netip.MustParsePrefix("192.0.2.20/24"),
				LeaseTime: time.Hour,
				Obtained:  time.Now(),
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
				t.Fatal("runV4RenewalCycle returned true on parent cancel, want false")
			}
			if got := afterCalls.Load(); got != int32(tc.cancelAtT) {
				t.Fatalf("afterCalls = %d, want %d", got, tc.cancelAtT)
			}
			if got := removeCalls.Load(); got != 1 {
				t.Fatalf("removeAddress calls = %d, want 1", got)
			}
			if stored := m.LeaseFor("wan0", AFInet); stored != nil {
				t.Fatalf("stored lease after cancel = %+v, want nil", stored)
			}
		})
	}
}

func TestRenewalNilSafety19282(t *testing.T) {
	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.removeAddressForTest = func(_ string, l *Lease) {
		t.Fatalf("removeAddress called with nil lease: %v", l)
	}
	v6Key := clientKey{iface: "wan0", family: AFInet6}
	v4Key := clientKey{iface: "wan0", family: AFInet}

	var nilLease *Lease
	var pds []DelegatedPrefix
	var exp time.Time
	var pending bool

	if cont := m.runV6RenewalCycle(context.Background(), "wan0", v6Key, &nilLease, &pds, &exp, &pending, false); !cont {
		t.Fatal("runV6RenewalCycle with nil committed returned false, want true")
	}
	if cont := m.runV4RenewalCycle(context.Background(), "wan0", v4Key, &nilLease, &exp, &pending, false); !cont {
		t.Fatal("runV4RenewalCycle with nil committed returned false, want true")
	}
	if got, ok := m.refreshIPv6RouterState(context.Background(), v6Key, "wan0", nil); got != nil || ok {
		t.Fatalf("refreshIPv6RouterState(nil) = (%v, %v), want (nil, false)", got, ok)
	}
	m.removeAddress("wan0", nil)
	m.cleanupV4OnCancel(v4Key, "wan0", nil)
	m.cleanupV6OnCancel(v6Key, "wan0", nil)
}
