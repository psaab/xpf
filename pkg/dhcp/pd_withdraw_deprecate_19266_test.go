package dhcp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// #19266: withdrawn, refused, or replaced DHCPv6-PD prefixes must be retained
// in a bounded PreferredLifetime=0 deprecation set (ValidLifetime clamped to
// min(remaining, 7200s) per RFC 7084 L-13 / RFC 9096 §3.5) while live
// DelegatedPrefixes()/DelegatedPrefixesForRA() still drop them immediately.

type atomicDHCPClock19266 struct {
	unixNano atomic.Int64
}

func (c *atomicDHCPClock19266) now() time.Time {
	return time.Unix(0, c.unixNano.Load())
}

func (c *atomicDHCPClock19266) set(t time.Time) {
	c.unixNano.Store(t.UnixNano())
}

func pinDHCPClock19266(t *testing.T, initial time.Time) *atomicDHCPClock19266 {
	t.Helper()
	clk := &atomicDHCPClock19266{}
	clk.set(initial)
	restore := SetClockForTesting(clk.now)
	t.Cleanup(restore)
	return clk
}

func TestDeprecatedPDWithdrawAndReplaceLifetimes19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	clk := pinDHCPClock19266(t, t0)

	m := NewManagerForTesting(nil)
	m.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes:  []string{"ia-na", "ia-pd"},
		RAIface:  "lan0",
		PDSubLen: 64,
	})
	key := clientKey{iface: "wan0", family: AFInet6}
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet6,
		Address:   netip.MustParsePrefix("2001:db8::5/128"),
		LeaseTime: 24 * time.Hour,
		Obtained:  t0,
	}

	longPD := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2001:db8:1000::/56"),
		PreferredLifetime: 14400 * time.Second,
		ValidLifetime:     86400 * time.Second,
		Obtained:          t0,
	}
	shortPD := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2001:db8:1100::/56"),
		PreferredLifetime: 1200 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          t0,
	}
	if err := m.commitLease(key, lease, nil, []DelegatedPrefix{longPD, shortPD}, nil, true); err != nil {
		t.Fatalf("initial commitLease: %v", err)
	}
	disarmRecompile(m)
	if got := m.DeprecatedDelegatedPrefixesForRA(); len(got) != 0 {
		t.Fatalf("deprecated before withdrawal = %+v, want empty", got)
	}

	// Advance 600s + 500ms: longPD has >7200s remaining (-> clamp to 7200s),
	// shortPD has 2999.5s remaining (-> truncate down to 2999s so
	// now.Add(depValid) <= old.ExpiresAt(), zero 999ms overshoot).
	t1 := t0.Add(600*time.Second + 500*time.Millisecond)
	clk.set(t1)
	replacementPD := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2001:db8:2000::/56"),
		PreferredLifetime: 14400 * time.Second,
		ValidLifetime:     86400 * time.Second,
		Obtained:          t1,
	}
	if err := m.commitLease(key, lease, lease, []DelegatedPrefix{replacementPD}, []DelegatedPrefix{longPD, shortPD}, true); err != nil {
		t.Fatalf("replacement commitLease: %v", err)
	}
	disarmRecompile(m)

	// Live sets must contain ONLY the replacement prefix (#4874 / commit_test contract).
	if live := m.DelegatedPrefixes(); len(live) != 1 || live[0].Prefix != replacementPD.Prefix {
		t.Fatalf("DelegatedPrefixes() = %+v, want only replacement %s", live, replacementPD.Prefix)
	}
	liveRA, deps := m.DelegatedAndDeprecatedPrefixesForRA()
	if len(liveRA) != 1 || liveRA[0].Prefix != replacementPD.Prefix {
		t.Fatalf("DelegatedAndDeprecatedPrefixesForRA() live = %+v, want only replacement %s", liveRA, replacementPD.Prefix)
	}
	if len(deps) != 2 {
		t.Fatalf("DelegatedAndDeprecatedPrefixesForRA() deprecated = %+v, want 2", deps)
	}
	byPfx := map[netip.Prefix]PDRAMapping{}
	for _, d := range deps {
		byPfx[d.Prefix] = d
		if d.PreferredLifetime != 0 {
			t.Errorf("deprecated %s PreferredLifetime = %v, want 0", d.Prefix, d.PreferredLifetime)
		}
		if d.RAIface != "lan0" || d.SubPrefLen != 64 {
			t.Errorf("deprecated %s RA target = (%q, /%d), want (lan0, /64)", d.Prefix, d.RAIface, d.SubPrefLen)
		}
		if !d.Obtained.Equal(t1) {
			t.Errorf("deprecated %s Obtained = %v, want departure instant %v", d.Prefix, d.Obtained, t1)
		}
	}
	if got := byPfx[longPD.Prefix].ValidLifetime; got != 7200*time.Second {
		t.Errorf("longPD deprecated ValidLifetime = %v, want 7200s (clamped from ~85800s)", got)
	}
	if got := byPfx[shortPD.Prefix].ValidLifetime; got != 2999*time.Second {
		t.Errorf("shortPD deprecated ValidLifetime = %v, want 2999s (truncated down, no 999ms overshoot)", got)
	}
	if byPfx[shortPD.Prefix].ExpiresAt().After(shortPD.ExpiresAt()) {
		t.Errorf("shortPD deprecated expiry %v overshot original expiry %v",
			byPfx[shortPD.Prefix].ExpiresAt(), shortPD.ExpiresAt())
	}

	// Non-vacuous duplicate withdrawal check: drive recordDeprecatedPDsLocked
	// directly with a later-expiring duplicate of shortPD (plus Pinned=true)
	// and prove (a) the expiry is NOT extended, (b) Pinned is preserved, and
	// (c) a shorter duplicate DOES shorten while keeping Pinned=true.
	shortExp := byPfx[shortPD.Prefix].ExpiresAt()
	t2 := t1.Add(400 * time.Second)
	clk.set(t2)
	laterDup := DelegatedPrefix{
		Interface:     "wan0",
		Prefix:        shortPD.Prefix,
		ValidLifetime: 7200 * time.Second,
		Obtained:      t2,
		Pinned:        true,
	}
	m.mu.Lock()
	m.recordDeprecatedPDsLocked("wan0", []DelegatedPrefix{laterDup}, t2)
	m.mu.Unlock()
	for _, d := range m.DeprecatedDelegatedPrefixesForRA() {
		if d.Prefix == shortPD.Prefix {
			if !d.ExpiresAt().Equal(shortExp) {
				t.Fatalf("duplicate withdrawal extended shortPD expiry %v -> %v", shortExp, d.ExpiresAt())
			}
			if !d.Pinned {
				t.Fatal("duplicate withdrawal dropped Pinned flag")
			}
		}
	}
	shorterDup := DelegatedPrefix{
		Interface:     "wan0",
		Prefix:        shortPD.Prefix,
		ValidLifetime: 100 * time.Second,
		Obtained:      t2,
		Pinned:        false, // must preserve Pinned=true from existing record
	}
	m.mu.Lock()
	shortened := m.recordDeprecatedPDsLocked("wan0", []DelegatedPrefix{shorterDup}, t2)
	m.mu.Unlock()
	if !shortened {
		t.Fatal("shortening an existing deprecated entry must report changed=true")
	}
	wantShortExp := t2.Add(100 * time.Second)
	for _, d := range m.DeprecatedDelegatedPrefixesForRA() {
		if d.Prefix == shortPD.Prefix {
			if !d.ExpiresAt().Equal(wantShortExp) {
				t.Fatalf("shortened shortPD expiry = %v, want %v", d.ExpiresAt(), wantShortExp)
			}
			if !d.Pinned {
				t.Fatal("shortening an existing deprecated entry lost Pinned=true")
			}
		}
	}

	// Advance past shortPD's shortened expiry: shortPD prunes (arming
	// recompile), longPD remains until its 7200s window expires.
	disarmRecompile(m)
	clk.set(wantShortExp)
	deps = m.DeprecatedDelegatedPrefixesForRA()
	if len(deps) != 1 || deps[0].Prefix != longPD.Prefix {
		t.Fatalf("after shortPD expiry: deprecated = %+v, want only longPD", deps)
	}
	if !recompileArmed(m) {
		t.Fatal("pruning an expired deprecated PD must arm recompile")
	}
	disarmRecompile(m)

	// Re-delegating longPD during its deprecation window un-deprecates it
	// immediately and fires recompile via depChanged even when prevPDs equals
	// prefixes in a synthetic same-set commit.
	t3 := t1.Add(4000 * time.Second)
	clk.set(t3)
	redelegated := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            longPD.Prefix,
		PreferredLifetime: 14400 * time.Second,
		ValidLifetime:     86400 * time.Second,
		Obtained:          t3,
	}
	if err := m.commitLease(key, lease, lease, []DelegatedPrefix{replacementPD, redelegated}, []DelegatedPrefix{replacementPD, redelegated}, true); err != nil {
		t.Fatalf("re-delegation commitLease: %v", err)
	}
	if !recompileArmed(m) {
		t.Fatal("un-deprecating a re-delegated prefix must arm recompile via depChanged")
	}
	disarmRecompile(m)
	if deps := m.DeprecatedDelegatedPrefixesForRA(); len(deps) != 0 {
		t.Fatalf("after re-delegation: deprecated = %+v, want empty (un-deprecated)", deps)
	}
}

func TestDeprecatedPDNoPrefixAvailRefusalAndExpiryPrune19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	clk := pinDHCPClock19266(t, t0)

	m := NewManagerForTesting(nil)
	m.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes: []string{"ia-pd"},
		RAIface: "lan0",
	})
	key := clientKey{iface: "wan0", family: AFInet6}
	lease := &Lease{Interface: "wan0", Family: AFInet6, LeaseTime: time.Hour, Obtained: t0}
	pd := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2001:db8:3000::/48"),
		PreferredLifetime: time.Hour,
		ValidLifetime:     infiniteLifetime,
		Obtained:          t0,
		Pinned:            true,
	}
	if err := m.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("initial commitLease: %v", err)
	}
	disarmRecompile(m)

	// Simulate PD-only NoPrefixAvail refusal (#15224).
	t1 := t0.Add(5 * time.Minute)
	clk.set(t1)
	m.clearDelegatedPDs(key, lease)

	// #15224 contract preserved: live views are empty immediately.
	if got := m.DelegatedPrefixes(); len(got) != 0 {
		t.Fatalf("DelegatedPrefixes() after NoPrefixAvail = %+v, want empty", got)
	}
	if got := m.DelegatedPrefixesForRA(); len(got) != 0 {
		t.Fatalf("DelegatedPrefixesForRA() after NoPrefixAvail = %+v, want empty", got)
	}
	if !recompileArmed(m) {
		t.Fatal("clearDelegatedPDs must arm recompile")
	}
	disarmRecompile(m)

	// Infinite valid lifetime must be clamped to a finite 2h deprecation window
	// and preserve pin provenance.
	deps := m.DeprecatedDelegatedPrefixesForRA()
	if len(deps) != 1 {
		t.Fatalf("DeprecatedDelegatedPrefixesForRA() = %+v, want 1", deps)
	}
	if deps[0].Prefix != pd.Prefix || deps[0].PreferredLifetime != 0 || deps[0].ValidLifetime != 7200*time.Second {
		t.Fatalf("deprecated entry = %+v, want prefix=%s pref=0 valid=7200s", deps[0], pd.Prefix)
	}
	if !deps[0].Pinned {
		t.Fatal("deprecated entry lost Pinned provenance")
	}

	// nextIPv6WakeDelay must wake at the deprecated PD's expiry when passed
	// allExpiringPDsForWake, and pruneDelegatedFor must prune it and arm recompile.
	wakeDelay := nextIPv6WakeDelay(lease, t1, m.allExpiringPDsForWake("wan0", nil))
	if wakeDelay > 7200*time.Second {
		t.Fatalf("nextIPv6WakeDelay = %v, want <= 7200s", wakeDelay)
	}
	clk.set(t1.Add(7200 * time.Second))
	_, pruned := m.pruneDelegatedFor("wan0", nil, clk.now())
	if !pruned {
		t.Fatal("pruneDelegatedFor did not report pruning of expired deprecated PD")
	}
	if !recompileArmed(m) {
		t.Fatal("pruneDelegatedFor of expired deprecated PD did not arm recompile")
	}
	disarmRecompile(m)
	if got := m.DeprecatedDelegatedPrefixesForRA(); len(got) != 0 {
		t.Fatalf("deprecated after expiry prune = %+v, want empty", got)
	}
}

// TestWaitForIPv6TimerOrRAExpiringDeprecatedPDKeepsLiveLease19266 guards the
// Round-1 CRITICAL finding: when waitForIPv6TimerOrRA wakes because a retained
// deprecated PD expired during Solicit backoff, it must prune the deprecated
// PD (arming recompile) and keep waiting on the backoff timer rather than
// returning waited=false and abandoning a still-live WAN IA_NA lease.
func TestWaitForIPv6TimerOrRAExpiringDeprecatedPDKeepsLiveLease19266(t *testing.T) {
	t0 := time.Now().Truncate(time.Second)
	clk := pinDHCPClock19266(t, t0)

	m := NewManagerForTesting(nil)
	m.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes: []string{"ia-na", "ia-pd"},
		RAIface: "lan0",
	})
	key := clientKey{iface: "wan0", family: AFInet6}
	liveLease := &Lease{
		Interface: "wan0",
		Family:    AFInet6,
		Address:   netip.MustParsePrefix("2606:4700::50/128"),
		LeaseTime: time.Hour,
		Obtained:  t0,
	}
	pd := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2606:4700:1000::/56"),
		PreferredLifetime: 10 * time.Second,
		ValidLifetime:     10 * time.Second,
		Obtained:          t0,
	}
	if err := m.commitLease(key, liveLease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("initial commit: %v", err)
	}
	// Withdraw pd so it sits in deprecatedPDs with 10s expiry.
	if err := m.commitLease(key, liveLease, liveLease, nil, []DelegatedPrefix{pd}, true); err != nil {
		t.Fatalf("withdraw commit: %v", err)
	}
	disarmRecompile(m)

	// Advance past the 10s deprecated expiry (while the 1h IA_NA lease is still live).
	clk.set(t0.Add(15 * time.Second))
	retryTimer := make(chan time.Time, 1)
	var raWakes int
	m.raAfterForTest = func(d time.Duration) <-chan time.Time {
		raWakes++
		if raWakes == 1 {
			// First wake: fire immediately for the expired deprecated PD.
			ch := make(chan time.Time, 1)
			ch <- clk.now()
			return ch
		}
		// After prune, let the retry timer fire.
		retryTimer <- clk.now()
		return make(chan time.Time)
	}

	gotLease, waited := m.waitForIPv6TimerOrRA(context.Background(), retryTimer, key, "wan0", liveLease)
	if !waited {
		t.Fatal("waitForIPv6TimerOrRA returned waited=false on deprecated-PD expiry; would abandon live WAN IA_NA lease")
	}
	if gotLease != liveLease {
		t.Fatalf("returned lease = %v, want liveLease", gotLease)
	}
	if stored := m.LeaseFor("wan0", AFInet6); stored == nil || stored.Address != liveLease.Address {
		t.Fatalf("live WAN IA_NA lease = %+v, want address %s retained", stored, liveLease.Address)
	}
	if deps := m.DeprecatedDelegatedPrefixesForRA(); len(deps) != 0 {
		t.Fatalf("deprecated PDs after wake = %+v, want pruned empty", deps)
	}
	if !recompileArmed(m) {
		t.Fatal("pruning expired deprecated PD during waitForIPv6TimerOrRA must arm recompile")
	}
	disarmRecompile(m)
}

// TestRunDHCPv6PDOnlyValidZeroWithdrawalDeprecates19266 drives the real
// parseV6ReplyChecked -> runV6RenewalCycle path for a PD-only client
// (wantNA=false, wantPD=true) receiving explicit OptIAPrefix{ValidLifetime: 0}
// on RENEW and REBIND, covering both sole-prefix withdrawal (breaks to
// re-acquire) and partial multi-PD withdrawal (preserves co-held live prefix).
func TestRunDHCPv6PDOnlyValidZeroWithdrawalDeprecates19266(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rebind  bool
		partial bool
	}{
		{"renew sole-prefix valid=0", false, false},
		{"rebind sole-prefix valid=0", true, false},
		{"renew partial multi-PD valid=0 preserves sibling", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t0 := time.Now().Truncate(time.Second)
			clk := pinDHCPClock19266(t, t0)

			m := NewManagerForTesting(nil)
			opts := &DHCPv6Options{
				IATypes:  []string{"ia-pd"},
				RAIface:  "lan0",
				PDSubLen: 64,
			}
			m.SetDHCPv6Options("wan0", opts)
			m.afterForTest = immediateAfter
			m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
			m.removeAddressForTest = func(string, *Lease) {}

			p1 := netip.MustParsePrefix("2606:4700:1000::/56")
			p2 := netip.MustParsePrefix("2606:4700:2000::/56")
			leasePD := &Lease{Interface: "wan0", Family: AFInet6, LeaseTime: time.Hour, Obtained: t0}
			initialPDs := []DelegatedPrefix{{
				Interface:         "wan0",
				Prefix:            p1,
				PreferredLifetime: 1800 * time.Second,
				ValidLifetime:     3600 * time.Second,
				Obtained:          t0,
			}}
			if tc.partial {
				initialPDs = append(initialPDs, DelegatedPrefix{
					Interface:         "wan0",
					Prefix:            p2,
					PreferredLifetime: 1800 * time.Second,
					ValidLifetime:     3600 * time.Second,
					Obtained:          t0,
				})
			}

			// Build a real wire Reply carrying ONLY OptIAPrefix{p1, ValidLifetime: 0}.
			withdrawMsg := iaPDReply(t, pdPrefixOpt(t, p1.String(), 0, 0))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var (
				n                int
				observedLive     []PDRAMapping
				observedDep      []PDRAMapping
				observedPrevAtT2 []DelegatedPrefix
				observedMode     dhcpExchangeMode
			)
			m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, prevPDs []DelegatedPrefix) (*dhcpv6Result, error) {
				n++
				switch {
				case n == 1:
					return &dhcpv6Result{lease: leasePD, prefixes: initialPDs}, nil
				case !tc.rebind && n == 2:
					clk.set(t0.Add(60 * time.Second))
					return m.parseV6ReplyChecked(exCtx, iface, withdrawMsg, opts, nil, &v6IAPDIAID, prev)
				case tc.rebind && n == 2:
					// T1 transient timeout -> fall through to T2 REBIND.
					return nil, errors.New("transient T1 failure")
				case tc.rebind && n == 3:
					clk.set(t0.Add(60 * time.Second))
					return m.parseV6ReplyChecked(exCtx, iface, withdrawMsg, opts, nil, &v6IAPDIAID, prev)
				default:
					observedMode = mode
					observedPrevAtT2 = append([]DelegatedPrefix(nil), prevPDs...)
					observedLive, observedDep = m.DelegatedAndDeprecatedPrefixesForRA()
					cancel()
					return nil, context.Canceled
				}
			}

			done := make(chan struct{})
			go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("runDHCPv6 did not terminate")
			}
			defer disarmRecompile(m)

			if tc.partial {
				if observedMode != exchangeRebind {
					t.Fatalf("next exchange after partial PD withdrawal = %s, want rebind", observedMode)
				}
				if len(observedLive) != 1 || observedLive[0].Prefix != p2 {
					t.Fatalf("live PDs after partial withdrawal = %+v, want sibling %s", observedLive, p2)
				}
				if len(observedPrevAtT2) != 1 || observedPrevAtT2[0].Prefix != p2 {
					t.Fatalf("T2 prevPDs after partial withdrawal = %+v, want only surviving %s", observedPrevAtT2, p2)
				}
			} else {
				if observedMode != exchangeAcquire {
					t.Fatalf("next exchange after sole PD withdrawal = %s, want acquire", observedMode)
				}
				if len(observedLive) != 0 {
					t.Fatalf("live PDs after sole withdrawal = %+v, want empty", observedLive)
				}
			}
			if len(observedDep) != 1 || observedDep[0].Prefix != p1 {
				t.Fatalf("deprecated PDs after valid=0 withdrawal = %+v, want %s", observedDep, p1)
			}
			if observedDep[0].PreferredLifetime != 0 || observedDep[0].ValidLifetime != 3540*time.Second {
				t.Fatalf("deprecated lifetimes = pref=%v valid=%v, want 0 / 3540s",
					observedDep[0].PreferredLifetime, observedDep[0].ValidLifetime)
			}
		})
	}
}

// TestRunDHCPv6CommittedNilSolicitBackoffPrunesDeprecatedPD19266 guards the
// Round-1 MAJOR finding: when committed==nil during Solicit backoff, an
// expiring deprecated PD must still wake the wait loop, be pruned, and arm
// recompile so standalone PD-only deprecation RA senders do not linger forever.
func TestRunDHCPv6CommittedNilSolicitBackoffPrunesDeprecatedPD19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	clk := pinDHCPClock19266(t, t0)

	m := NewManagerForTesting(nil)
	m.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes: []string{"ia-pd"},
		RAIface: "lan0",
	})
	m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
	// Seed a deprecated PD expiring at t0 + 10s with no committed lease.
	m.mu.Lock()
	m.recordDeprecatedPDsLocked("wan0", []DelegatedPrefix{{
		Interface:     "wan0",
		Prefix:        netip.MustParsePrefix("2606:4700:5000::/56"),
		ValidLifetime: 10 * time.Second,
		Obtained:      t0,
	}}, t0)
	m.mu.Unlock()
	disarmRecompile(m)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var solicitCalls int
	m.doV6ExchangeForTest = func(context.Context, string, dhcpExchangeMode, *Lease, []DelegatedPrefix) (*dhcpv6Result, error) {
		solicitCalls++
		if solicitCalls == 1 {
			return nil, errors.New("upstream unreachable")
		}
		cancel()
		return nil, context.Canceled
	}
	m.raAfterForTest = func(d time.Duration) <-chan time.Time {
		// Advance clock past deprecated PD expiry and fire immediately; once
		// pruned, stop the client cleanly.
		clk.set(t0.Add(15 * time.Second))
		ch := make(chan time.Time, 1)
		ch <- clk.now()
		return ch
	}

	done := make(chan struct{})
	go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(m.DeprecatedDelegatedPrefixesForRA()) == 0 && recompileArmed(m) {
			cancel()
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("runDHCPv6 did not exit after cancel")
	}
	defer disarmRecompile(m)

	if deps := m.DeprecatedDelegatedPrefixesForRA(); len(deps) != 0 {
		t.Fatalf("deprecated PDs after committed==nil backoff = %+v, want empty", deps)
	}
	if !recompileArmed(m) {
		t.Fatal("pruning expired deprecated PD during committed==nil Solicit backoff must arm recompile")
	}
}

func TestDeprecatedPDAbandonLeaseAndClientTeardownRecompile19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	clk := pinDHCPClock19266(t, t0)

	m := NewManagerForTesting(nil)
	m.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes: []string{"ia-na", "ia-pd"},
		RAIface: "lan0",
	})
	m.removeAddressForTest = func(string, *Lease) {}
	key := clientKey{iface: "wan0", family: AFInet6}
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet6,
		Address:   netip.MustParsePrefix("2606:4700::5/128"),
		LeaseTime: time.Hour,
		Obtained:  t0,
	}
	livePD := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2606:4700:6000::/56"),
		PreferredLifetime: 1800 * time.Second,
		ValidLifetime:     3600 * time.Second,
		Obtained:          t0,
	}
	expiredPD := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2606:4700:6100::/56"),
		PreferredLifetime: 30 * time.Second,
		ValidLifetime:     30 * time.Second,
		Obtained:          t0,
	}
	if err := m.commitLease(key, lease, nil, []DelegatedPrefix{livePD, expiredPD}, nil, true); err != nil {
		t.Fatalf("commitLease: %v", err)
	}
	disarmRecompile(m)

	// At t0+60s: expiredPD already elapsed (skipped); livePD has 3540s left
	// (deprecated when abandonLeaseAfterExpiry fires, e.g. #5927 IA_NA valid=0).
	clk.set(t0.Add(60 * time.Second))
	m.abandonLeaseAfterExpiry(key, lease)
	disarmRecompile(m)
	deps := m.DeprecatedDelegatedPrefixesForRA()
	if len(deps) != 1 || deps[0].Prefix != livePD.Prefix || deps[0].ValidLifetime != 3540*time.Second {
		t.Fatalf("deprecated after abandonLeaseAfterExpiry = %+v, want only livePD (3540s)", deps)
	}

	// #20382: per-client stop via finishClient retains unexpired deprecatedPDs
	// (with PreferredLifetime=0) so LAN RA does not drop the PIO or re-affirm a
	// departed PD-only prefix; full StopAll() clears deprecatedPDs cleanly.
	dc := &dhcpClient{cancel: func() {}, done: make(chan struct{})}
	m.mu.Lock()
	m.clients[key] = dc
	m.mu.Unlock()
	m.finishClient(key, dc)
	disarmRecompile(m)
	if got := m.DeprecatedDelegatedPrefixesForRA(); len(got) != 1 || got[0].Prefix != livePD.Prefix || got[0].PreferredLifetime != 0 {
		t.Fatalf("deprecated after finishClient = %+v, want livePD retained with PreferredLifetime=0", got)
	}

	// Inline ctx.Done() teardown (cleanupV6OnCancel) holding live PDs must
	// transition them to deprecatedPDs AND arm recompile (#20382).
	m.mu.Lock()
	m.delegatedPDs["wan0"] = []DelegatedPrefix{livePD}
	m.mu.Unlock()
	disarmRecompile(m)
	m.cleanupV6OnCancel(key, "wan0", nil)
	if !recompileArmed(m) {
		t.Fatal("cleanupV6OnCancel transitioning live PD to deprecated must arm recompile")
	}
	disarmRecompile(m)
	if got := m.DeprecatedDelegatedPrefixesForRA(); len(got) != 1 || got[0].Prefix != livePD.Prefix || got[0].PreferredLifetime != 0 {
		t.Fatalf("deprecated after cleanupV6OnCancel = %+v, want livePD retained with PreferredLifetime=0", got)
	}
	m.StopAll()
	if got := m.DeprecatedDelegatedPrefixesForRA(); len(got) != 0 {
		t.Fatalf("deprecated after StopAll = %+v, want empty", got)
	}
}

func TestDeprecatedPDBoundedMemoryAndCleanShutdown19266(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	clk := pinDHCPClock19266(t, t0)

	m := NewManagerForTesting(nil)
	m.SetDHCPv6Options("wan0", &DHCPv6Options{
		IATypes: []string{"ia-pd"},
		RAIface: "lan0",
	})
	key := clientKey{iface: "wan0", family: AFInet6}
	lease := &Lease{Interface: "wan0", Family: AFInet6, LeaseTime: time.Hour, Obtained: t0}

	// Rapidly churn through more than maxDeprecatedPDsPerIface prefixes.
	var prevPDs []DelegatedPrefix
	total := maxDeprecatedPDsPerIface + 12
	for i := 0; i < total; i++ {
		now := t0.Add(time.Duration(i) * time.Second)
		clk.set(now)
		nextPD := DelegatedPrefix{
			Interface:         "wan0",
			Prefix:            netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", 0x1000+i)),
			PreferredLifetime: time.Hour,
			ValidLifetime:     2 * time.Hour,
			Obtained:          now,
		}
		if err := m.commitLease(key, lease, lease, []DelegatedPrefix{nextPD}, prevPDs, true); err != nil {
			t.Fatalf("commit %d: %v", i, err)
		}
		prevPDs = []DelegatedPrefix{nextPD}
	}
	disarmRecompile(m)

	deps := m.DeprecatedDelegatedPrefixesForRA()
	if len(deps) != maxDeprecatedPDsPerIface {
		t.Fatalf("deprecated count = %d, want capped at %d", len(deps), maxDeprecatedPDsPerIface)
	}
	oldest := netip.MustParsePrefix("2001:db8:1000::/48")
	newestDeparted := netip.MustParsePrefix(fmt.Sprintf("2001:db8:%x::/48", 0x1000+total-2))
	var sawOldest, sawNewest bool
	for _, d := range deps {
		if d.Prefix == oldest {
			sawOldest = true
		}
		if d.Prefix == newestDeparted {
			sawNewest = true
		}
	}
	if sawOldest {
		t.Errorf("oldest deprecated prefix %s was not evicted under cap", oldest)
	}
	if !sawNewest {
		t.Errorf("most recently departed prefix %s missing after cap eviction", newestDeparted)
	}

	// Per-client stop retains bounded deprecatedPDs for PreferredLifetime=0 RA
	// (#20382); full manager StopAll clears deprecatedPDs on daemon shutdown.
	dc := &dhcpClient{cancel: func() {}, done: make(chan struct{})}
	m.mu.Lock()
	m.clients[key] = dc
	m.mu.Unlock()
	m.finishClient(key, dc)
	disarmRecompile(m)
	if got := m.DeprecatedDelegatedPrefixesForRA(); len(got) != maxDeprecatedPDsPerIface {
		t.Fatalf("deprecated after finishClient = %d, want bounded %d retained", len(got), maxDeprecatedPDsPerIface)
	}
	m.StopAll()
	if got := m.DeprecatedDelegatedPrefixesForRA(); len(got) != 0 {
		t.Fatalf("deprecated after StopAll = %+v, want empty", got)
	}
}
