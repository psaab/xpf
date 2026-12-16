package dhcp

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
)

// #19284: When a DHCPv6 RENEW or REBIND Reply renews IA_PD while carrying
// forward the existing IA_NA via carryForwardV6IANA (omitted IA_NA, non-Success
// status other than NoBinding such as NoAddrsAvail, or locally refused IAADDR),
// Lease.Obtained stays at the old grant instant so the unrenewed IA_NA's valid
// expiry is never silently extended. Previously runV6RenewalCycle anchored T1
// to (*committed).Obtained.Add(t1), which was already in the past, causing an
// immediate back-to-back RENEW storm every ~2s (or 0ms if ndp.Listen failed)
// without ever reaching T2 REBIND — and unbounded for infinite-lifetime IA_NA.

func makeV6ReplyMsg19284(t *testing.T, serverDUID dhcpv6.DUID, iaNA *dhcpv6.OptIANA, iaPD *dhcpv6.OptIAPD) *dhcpv6.Message {
	t.Helper()
	msg, err := dhcpv6.NewMessage()
	if err != nil {
		t.Fatalf("NewMessage: %v", err)
	}
	msg.MessageType = dhcpv6.MessageTypeReply
	if serverDUID != nil {
		msg.AddOption(dhcpv6.OptServerID(serverDUID))
	}
	if iaNA != nil {
		msg.AddOption(iaNA)
	}
	if iaPD != nil {
		msg.AddOption(iaPD)
	}
	return msg
}

func makeV6IANAPrefixOpt19284(addr string, valid, t1, t2 time.Duration) *dhcpv6.OptIANA {
	ia := &dhcpv6.OptIANA{
		IaId: [4]byte{0xaa, 0xbb, 0xcc, 0xdd},
		T1:   t1,
		T2:   t2,
	}
	ia.Options.Add(&dhcpv6.OptIAAddress{
		IPv6Addr:          net.ParseIP(addr),
		PreferredLifetime: valid,
		ValidLifetime:     valid,
	})
	return ia
}

func makeV6IAPDOpt19284(prefix string, prefLen int, valid, t1, t2 time.Duration) *dhcpv6.OptIAPD {
	ia := &dhcpv6.OptIAPD{
		IaId: [4]byte{0, 0, 0, 1},
		T1:   t1,
		T2:   t2,
	}
	ia.Options.Add(&dhcpv6.OptIAPrefix{
		PreferredLifetime: valid / 2,
		ValidLifetime:     valid,
		Prefix: &net.IPNet{
			IP:   net.ParseIP(prefix),
			Mask: net.CIDRMask(prefLen, 128),
		},
	})
	return ia
}

func TestPlanV6RenewalCyclePerBindingAnchors19284(t *testing.T) {
	base := time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)
	naAddr := netip.MustParsePrefix("2606:4700::50/128")
	pdPref := netip.MustParsePrefix("2606:4700:1000::/48")

	t.Run("carried IA_NA after T1 advances to IA_NA T2 REBIND instead of spinning T1", func(t *testing.T) {
		now := base.Add(1800 * time.Second)
		lease := &Lease{
			Interface:          "wan0",
			Family:             AFInet6,
			Address:            naAddr,
			LeaseTime:          3600 * time.Second,
			Obtained:           base,
			RenewAt:            1800 * time.Second,
			RebindAt:           3150 * time.Second,
			ianaCarriedForward: true,
		}
		pds := []DelegatedPrefix{{
			Interface:     "wan0",
			Prefix:        pdPref,
			ValidLifetime: 3600 * time.Second,
			Obtained:      now, // freshly renewed at T0+1800s -> pdT1At = T0+3600s
			RenewAt:       1800 * time.Second,
			RebindAt:      3150 * time.Second,
		}}
		var tracker v6RenewalTracker
		tracker.advance(makeV6AttemptKey(naAddr, base, false), v6StageRenewTried)

		plan := planV6RenewalCycle(lease, pds, now, false, &tracker)
		if !plan.ok || plan.expired {
			t.Fatalf("plan = %+v, want ok=true expired=false", plan)
		}
		if plan.action != v6ActionRebind {
			t.Fatalf("action = %v, want v6ActionRebind (must advance to IA_NA T2, not spin T1)", plan.action)
		}
		if got := remainingTimerCapped(plan.waitUntil, now, plan.waitCap); got != 1350*time.Second {
			t.Fatalf("T2 wait = %v, want 1350s (T0+3150s - T0+1800s)", got)
		}
		if !plan.expiryAt.Equal(base.Add(3600 * time.Second)) {
			t.Fatalf("expiryAt = %v, want true IA_NA expiry %v", plan.expiryAt, base.Add(3600*time.Second))
		}
	})

	t.Run("carried IA_NA with shorter fresh IA_PD schedules PD T1 before IA_NA T2", func(t *testing.T) {
		now := base.Add(1800 * time.Second)
		lease := &Lease{
			Interface:          "wan0",
			Family:             AFInet6,
			Address:            naAddr,
			LeaseTime:          3600 * time.Second,
			Obtained:           base,
			RenewAt:            1800 * time.Second,
			RebindAt:           3150 * time.Second,
			ianaCarriedForward: true,
		}
		pds := []DelegatedPrefix{{
			Interface:     "wan0",
			Prefix:        pdPref,
			ValidLifetime: 100 * time.Second,
			Obtained:      now, // freshly renewed -> pdT1At = T0+1850s < naT2At = T0+3150s
			RenewAt:       50 * time.Second,
			RebindAt:      87500 * time.Millisecond,
		}}
		var tracker v6RenewalTracker
		tracker.advance(makeV6AttemptKey(naAddr, base, false), v6StageRenewTried)

		plan := planV6RenewalCycle(lease, pds, now, false, &tracker)
		if !plan.ok || plan.action != v6ActionRenew {
			t.Fatalf("plan = %+v, want v6ActionRenew for shorter PD T1", plan)
		}
		if got := remainingTimerCapped(plan.waitUntil, now, plan.waitCap); got != 50*time.Second {
			t.Fatalf("wait = %v, want 50s (fresh PD T1, not 0s storm)", got)
		}
	})

	t.Run("carried IA_NA after T2 REBIND does not spin REBIND", func(t *testing.T) {
		now := base.Add(3150 * time.Second)
		lease := &Lease{
			Interface:          "wan0",
			Family:             AFInet6,
			Address:            naAddr,
			LeaseTime:          3600 * time.Second,
			Obtained:           base,
			RenewAt:            1800 * time.Second,
			RebindAt:           3150 * time.Second,
			ianaCarriedForward: true,
		}
		var tracker v6RenewalTracker
		tracker.advance(makeV6AttemptKey(naAddr, base, false), v6StageRebindTried)

		// With fresh PD whose T1 is past IA_NA expiry: waits for PD T1 (bounded by leaseCtx expiry).
		pds := []DelegatedPrefix{{
			Interface:     "wan0",
			Prefix:        pdPref,
			ValidLifetime: 3600 * time.Second,
			Obtained:      now,
			RenewAt:       1800 * time.Second,
			RebindAt:      3150 * time.Second,
		}}
		plan := planV6RenewalCycle(lease, pds, now, false, &tracker)
		if !plan.ok || plan.action != v6ActionRenew {
			t.Fatalf("plan with fresh PD = %+v, want v6ActionRenew at PD T1", plan)
		}
		if got := remainingTimerCapped(plan.waitUntil, now, plan.waitCap); got != 1800*time.Second {
			t.Fatalf("wait with fresh PD = %v, want 1800s (bounded by 450s leaseCtx expiry)", got)
		}
		if got := plan.expiryAt.Sub(now); got != 450*time.Second {
			t.Fatalf("remaining lease expiry = %v, want 450s", got)
		}

		// With no PDs left: enters v6ActionWaitExpiry (zero spin until leaseCtx expiry).
		planNoPD := planV6RenewalCycle(lease, nil, now, false, &tracker)
		if !planNoPD.ok || planNoPD.action != v6ActionWaitExpiry {
			t.Fatalf("plan without PDs = %+v, want v6ActionWaitExpiry", planNoPD)
		}
	})

	t.Run("carried infinite IA_NA with exhausted T1/T2 paces without spinning or hanging", func(t *testing.T) {
		now := base.Add(3150 * time.Second)
		lease := &Lease{
			Interface:          "wan0",
			Family:             AFInet6,
			Address:            naAddr,
			LeaseTime:          infiniteLifetime,
			Obtained:           base,
			RenewAt:            1800 * time.Second,
			RebindAt:           3150 * time.Second,
			ianaCarriedForward: true,
		}
		var tracker v6RenewalTracker
		tracker.advance(makeV6AttemptKey(naAddr, base, false), v6StageRebindTried)

		plan := planV6RenewalCycle(lease, nil, now, false, &tracker)
		if !plan.ok || plan.finiteExp || plan.action != v6ActionRebind {
			t.Fatalf("infinite plan = %+v, want finiteExp=false v6ActionRebind", plan)
		}
		if got := remainingTimerCapped(plan.waitUntil, now, plan.waitCap); got != 1800*time.Second {
			t.Fatalf("infinite paced wait = %v, want 1800s (baseT1)", got)
		}
	})

	t.Run("symmetric omitted IA_PD after IA_NA renew schedules REBIND at PD T2", func(t *testing.T) {
		now := base.Add(1800 * time.Second)
		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet6,
			Address:   naAddr,
			LeaseTime: 3600 * time.Second,
			Obtained:  now, // freshly renewed -> naT1At = T0+3600s
			RenewAt:   1800 * time.Second,
			RebindAt:  3150 * time.Second,
		}
		pds := []DelegatedPrefix{{
			Interface:     "wan0",
			Prefix:        pdPref,
			ValidLifetime: 3600 * time.Second,
			Obtained:      base, // omitted in Reply -> retained at T0
			RenewAt:       1800 * time.Second,
			RebindAt:      3150 * time.Second,
		}}
		var tracker v6RenewalTracker
		tracker.advance(makeV6AttemptKey(pdPref, base, true), v6StageRenewTried)

		plan := planV6RenewalCycle(lease, pds, now, false, &tracker)
		if !plan.ok || plan.action != v6ActionRebind {
			t.Fatalf("symmetric plan = %+v, want v6ActionRebind at PD T2", plan)
		}
		if got := remainingTimerCapped(plan.waitUntil, now, plan.waitCap); got != 1350*time.Second {
			t.Fatalf("PD T2 wait = %v, want 1350s", got)
		}
	})

	t.Run("persisted time.Unix lease and PD preserve monotonic clocks on deadlines", func(t *testing.T) {
		now := time.Now()
		if !strings.Contains(now.String(), "m=") {
			t.Fatalf("time.Now() missing monotonic reading: %q", now.String())
		}
		obtainedWall := time.Unix(now.Add(-25*time.Second).Unix(), 0)
		if strings.Contains(obtainedWall.String(), "m=") {
			t.Fatalf("time.Unix unexpectedly carries monotonic clock: %q", obtainedWall.String())
		}
		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet6,
			Address:   naAddr,
			LeaseTime: 100 * time.Second,
			Obtained:  obtainedWall,
		}
		pds := []DelegatedPrefix{{
			Interface:     "wan0",
			Prefix:        pdPref,
			ValidLifetime: 100 * time.Second,
			Obtained:      obtainedWall,
		}}
		plan := planV6RenewalCycle(lease, pds, now, false, nil)
		if !plan.ok || plan.action != v6ActionRenew {
			t.Fatalf("persisted plan = %+v, want v6ActionRenew", plan)
		}
		for label, ts := range map[string]time.Time{
			"waitUntil": plan.waitUntil,
			"t2At":      plan.t2At,
			"expiryAt":  plan.expiryAt,
		} {
			if !strings.Contains(ts.String(), "m=") {
				t.Errorf("%s lost monotonic reading: %q", label, ts.String())
			}
		}
		// Past-T2 persisted lease skips RENEW directly to immediate REBIND.
		pastT2 := &Lease{
			Interface: "wan0",
			Family:    AFInet6,
			Address:   naAddr,
			LeaseTime: 100 * time.Second,
			Obtained:  time.Unix(now.Add(-90*time.Second).Unix(), 0),
		}
		pastPlan := planV6RenewalCycle(pastT2, nil, now, false, nil)
		if !pastPlan.ok || pastPlan.action != v6ActionRebind {
			t.Fatalf("90%% persisted plan = %+v, want immediate v6ActionRebind", pastPlan)
		}
		if got := remainingTimerCapped(pastPlan.waitUntil, now, pastPlan.waitCap); got != 0 {
			t.Fatalf("90%% persisted REBIND wait = %v, want 0", got)
		}
	})
}

// TestRunDHCPv6IANACarryForwardNoRenewStormAndReachesT2Rebind19284 drives the
// real parseV6ReplyChecked -> runDHCPv6 path for all three IA_NA carry-forward
// triggers (IA_NA omitted, StatusNoAddrsAvail, and locally refused IAADDR).
// Pre-fix: after the T1 RENEW Reply carries IA_NA forward with old Obtained,
// the next wait is 0s and RENEW spins forever without ever reaching T2 REBIND.
// Post-fix: next wait is 1350s (until IA_NA T2), REBIND fires at T2 echoing the
// held IA_NA, and a backup server's REBIND Reply restoring IA_NA resumes the
// normal 1800s T1 cadence.
func TestRunDHCPv6IANACarryForwardNoRenewStormAndReachesT2Rebind19284(t *testing.T) {
	srv1 := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}}
	srv2 := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 2}}

	cases := map[string]*dhcpv6.OptIANA{
		"IA_NA omitted": nil,
		"IA_NA NoAddrsAvail": func() *dhcpv6.OptIANA {
			ia := &dhcpv6.OptIANA{IaId: [4]byte{0xaa, 0xbb, 0xcc, 0xdd}}
			ia.Options.Add(&dhcpv6.OptStatusCode{
				StatusCode:    iana.StatusNoAddrsAvail,
				StatusMessage: "pool exhausted",
			})
			return ia
		}(),
		"IA_NA refused-only IAADDR": func() *dhcpv6.OptIANA {
			ia := &dhcpv6.OptIANA{IaId: [4]byte{0xaa, 0xbb, 0xcc, 0xdd}}
			ia.Options.Add(&dhcpv6.OptIAAddress{
				IPv6Addr:          net.ParseIP("::1"),
				PreferredLifetime: 3600 * time.Second,
				ValidLifetime:     3600 * time.Second,
			})
			return ia
		}(),
	}

	for name, badIANA := range cases {
		t.Run(name, func(t *testing.T) {
			var clockMu sync.Mutex
			curNow := time.Now().Truncate(time.Second)
			nowFn := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return curNow
			}
			advanceClock := func(d time.Duration) time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				curNow = curNow.Add(d)
				return curNow
			}

			m := persistTestManager(t, t.TempDir())
			t.Cleanup(func() { disarmRecompile(m) })
			m.nowForTest = nowFn
			m.v6opts["wan0"] = &DHCPv6Options{
				IATypes: []string{"ia-na", "ia-pd"},
				RAIface: "lan0",
			}
			m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
			m.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

			var unchangedCalls atomic.Int32
			m.onUnchangedLease = func() {
				unchangedCalls.Add(1)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var mu sync.Mutex
			var waits []time.Duration
			var modes []dhcpExchangeMode
			var rebindPrevAddr netip.Prefix
			var rebindPrevObtained time.Time
			t0 := nowFn()

			m.afterForTest = func(d time.Duration) <-chan time.Time {
				mu.Lock()
				waits = append(waits, d)
				mu.Unlock()
				// Advance virtual clock by the exact requested wait so the
				// renewal loop observes genuine T1/T2 passage.
				ts := advanceClock(d)
				ch := make(chan time.Time, 1)
				ch <- ts
				return ch
			}

			m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
				mu.Lock()
				modes = append(modes, mode)
				step := len(modes)
				mu.Unlock()

				opts := m.v6opts[iface]
				switch step {
				case 1: // Initial SOLICIT: grants IA_NA + IA_PD (3600s, T1=1800s, T2=3150s)
					msg := makeV6ReplyMsg19284(t, srv1,
						makeV6IANAPrefixOpt19284("2606:4700::50", 3600*time.Second, 1800*time.Second, 3150*time.Second),
						makeV6IAPDOpt19284("2606:4700:1000::", 48, 3600*time.Second, 1800*time.Second, 3150*time.Second),
					)
					res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil)
					if err != nil {
						return nil, err
					}
					res.raSampled = true
					return res, nil
				case 2: // T1 RENEW at T0+1800s: renews IA_PD only; IA_NA carried forward
					msg := makeV6ReplyMsg19284(t, srv1, badIANA,
						makeV6IAPDOpt19284("2606:4700:1000::", 48, 3600*time.Second, 1800*time.Second, 3150*time.Second),
					)
					res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil, prev)
					if err != nil {
						return nil, err
					}
					res.raSampled = true
					return res, nil
				case 3: // Must be T2 REBIND at T0+3150s! Backup server restores IA_NA + IA_PD.
					if prev != nil {
						rebindPrevAddr = prev.Address
						rebindPrevObtained = prev.Obtained
					}
					msg := makeV6ReplyMsg19284(t, srv2,
						makeV6IANAPrefixOpt19284("2606:4700::50", 3600*time.Second, 1800*time.Second, 3150*time.Second),
						makeV6IAPDOpt19284("2606:4700:1000::", 48, 3600*time.Second, 1800*time.Second, 3150*time.Second),
					)
					res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil, prev)
					if err != nil {
						return nil, err
					}
					res.raSampled = true
					return res, nil
				default: // Step 4: next T1 RENEW after full recovery -> stop test.
					cancel()
					return nil, context.Canceled
				}
			}

			done := make(chan struct{})
			go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				cancel()
				t.Fatal("runDHCPv6 did not terminate")
			}

			mu.Lock()
			gotModes := append([]dhcpExchangeMode(nil), modes...)
			gotWaits := append([]time.Duration(nil), waits...)
			mu.Unlock()

			wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRebind, exchangeRenew}
			if len(gotModes) != len(wantModes) {
				t.Fatalf("modes = %v, want %v (waits=%v)", gotModes, wantModes, gotWaits)
			}
			for i, w := range wantModes {
				if gotModes[i] != w {
					t.Errorf("mode[%d] = %v, want %v (all modes=%v, waits=%v)", i, gotModes[i], w, gotModes, gotWaits)
				}
			}
			wantWaits := []time.Duration{1800 * time.Second, 1350 * time.Second, 1800 * time.Second}
			if len(gotWaits) != len(wantWaits) {
				t.Fatalf("waits = %v, want %v", gotWaits, wantWaits)
			}
			for i, w := range wantWaits {
				if gotWaits[i] != w {
					t.Errorf("wait[%d] = %v, want %v (all waits=%v)", i, gotWaits[i], w, gotWaits)
				}
			}
			if rebindPrevAddr != netip.MustParsePrefix("2606:4700::50/128") {
				t.Errorf("REBIND prev address = %v, want held 2606:4700::50/128", rebindPrevAddr)
			}
			if !rebindPrevObtained.Equal(t0) {
				t.Errorf("REBIND prev Obtained = %v, want original %v (must not silently extend unrenewed IA_NA)", rebindPrevObtained, t0)
			}
			// Exactly 1 unchanged-lease notification at the T1 carry-forward renew
			// (REBIND changed ServerDUID so it fires scheduleRecompile, not unchanged).
			if got := unchangedCalls.Load(); got != 1 {
				t.Errorf("onUnchangedLease calls = %d, want 1 (zero churn between T1 and T2)", got)
			}
		})
	}
}

// TestRunDHCPv6IANACarryForwardRealTimerNoBusySpin19284 uses real time.After
// (no afterForTest override) on a short lease to prove that after a T1 RENEW
// Reply carries IA_NA forward while renewing IA_PD, the loop sleeps cleanly
// until T2 REBIND instead of busy-spinning RENEWs.
func TestRunDHCPv6IANACarryForwardRealTimerNoBusySpin19284(t *testing.T) {
	srv1 := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}}
	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.v6opts["wan0"] = &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}}
	m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
	m.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var renewCount, rebindCount atomic.Int32
	var renewAt, rebindAt time.Time
	var tsMu sync.Mutex

	// Short 2s lease (T1=1s, T2=1.75s) started already at T1 (elapsed=1s) so
	// T1 RENEW fires immediately, T2 REBIND fires ~750ms later, and any 0ms
	// busy-spin would rack up dozens/hundreds of RENEWs in 750ms.
	m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
		switch mode {
		case exchangeAcquire:
			now := time.Now()
			return &dhcpv6Result{
				lease: &Lease{
					Interface:          iface,
					Family:             AFInet6,
					Address:            netip.MustParsePrefix("2606:4700::50/128"),
					LeaseTime:          2 * time.Second,
					Obtained:           now.Add(-1 * time.Second), // at T1 (1s elapsed, T2 in 750ms)
					RenewAt:            1 * time.Second,
					RebindAt:           1750 * time.Millisecond,
					leaseExpiryApplies: true,
					v6ServerDUID:       srv1,
				},
				prefixes: []DelegatedPrefix{{
					Interface:         iface,
					Prefix:            netip.MustParsePrefix("2606:4700:1000::/48"),
					PreferredLifetime: 30 * time.Second,
					ValidLifetime:     60 * time.Second,
					Obtained:          now.Add(-1 * time.Second),
					RenewAt:           30 * time.Second,
					RebindAt:          50 * time.Second,
				}},
				raSampled: true,
			}, nil
		case exchangeRenew:
			n := renewCount.Add(1)
			tsMu.Lock()
			if n == 1 {
				renewAt = time.Now()
			}
			tsMu.Unlock()
			if n > 3 {
				cancel()
				return nil, context.Canceled
			}
			// Address-less Reply renewing only IA_PD -> carryForwardV6IANA.
			msg := makeV6ReplyMsg19284(t, srv1, nil,
				makeV6IAPDOpt19284("2606:4700:1000::", 48, 60*time.Second, 30*time.Second, 50*time.Second),
			)
			res, err := m.parseV6ReplyChecked(exCtx, iface, msg, m.v6opts[iface], nil, nil, prev)
			if err != nil {
				return nil, err
			}
			res.raSampled = true
			return res, nil
		case exchangeRebind:
			rebindCount.Add(1)
			tsMu.Lock()
			rebindAt = time.Now()
			tsMu.Unlock()
			cancel()
			return nil, context.Canceled
		default:
			cancel()
			return nil, context.Canceled
		}
	}

	done := make(chan struct{})
	go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("runDHCPv6 did not reach T2 REBIND in time")
	}

	if got := renewCount.Load(); got != 1 {
		t.Fatalf("renewCount = %d, want 1 (carry-forward must NOT spin RENEW)", got)
	}
	if got := rebindCount.Load(); got != 1 {
		t.Fatalf("rebindCount = %d, want 1 (must reach T2 REBIND)", got)
	}
	tsMu.Lock()
	gap := rebindAt.Sub(renewAt)
	tsMu.Unlock()
	if gap < 450*time.Millisecond {
		t.Fatalf("T1->T2 gap = %v, want ~750ms (must sleep until T2, not fire immediately)", gap)
	}
}

// TestRunDHCPv6IANACarryForwardShortPDStillRenewsBeforeT2_19284 verifies that
// when IA_NA (LeaseTime=1000s, T1=500s, T2=875s) is carried forward alongside
// a shorter IA_PD (Valid=400s, T1=200s, T2=350s), the client continues
// renewing IA_PD every 200s (never spinning at 0s and never letting the short
// PD expire before IA_NA T2) and still fires REBIND at IA_NA T2 (875s).
func TestRunDHCPv6IANACarryForwardShortPDStillRenewsBeforeT2_19284(t *testing.T) {
	srv1 := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}}
	var clockMu sync.Mutex
	curNow := time.Now().Truncate(time.Second)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.nowForTest = nowFn
	m.v6opts["wan0"] = &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}}
	m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
	m.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var waits []time.Duration
	var modes []dhcpExchangeMode

	m.afterForTest = func(d time.Duration) <-chan time.Time {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		clockMu.Lock()
		curNow = curNow.Add(d)
		ts := curNow
		clockMu.Unlock()
		ch := make(chan time.Time, 1)
		ch <- ts
		return ch
	}

	// Start with IA_NA (LeaseTime=1000s, T1=500s, T2=875s) obtained at T0,
	// and IA_PD (Valid=400s, T1=200s, T2=350s) obtained at T0.
	// Timeline:
	//   T0+200s: RENEW (PD T1) -> PD renewed (next PD T1=T0+400s), IA_NA carried (naT1=T0+500s still future!)
	//   T0+400s: RENEW (PD T1) -> PD renewed (next PD T1=T0+600s), IA_NA carried (naT1=T0+500s still future!)
	//   T0+500s: RENEW (IA_NA T1!) -> PD renewed (next PD T1=T0+700s), IA_NA carried (naT1 now tried -> next is naT2=T0+875s)
	//   T0+700s: RENEW (PD T1 < naT2!) -> PD renewed (next PD T1=T0+900s > naT2=T0+875s!), IA_NA still carried
	//   T0+875s: REBIND (IA_NA T2!) -> stop test.
	m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
		mu.Lock()
		modes = append(modes, mode)
		step := len(modes)
		mu.Unlock()

		opts := m.v6opts[iface]
		if step == 1 {
			msg := makeV6ReplyMsg19284(t, srv1,
				makeV6IANAPrefixOpt19284("2606:4700::50", 1000*time.Second, 500*time.Second, 875*time.Second),
				makeV6IAPDOpt19284("2606:4700:1000::", 48, 400*time.Second, 200*time.Second, 350*time.Second),
			)
			res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil)
			if err != nil {
				return nil, err
			}
			res.raSampled = true
			return res, nil
		}
		if mode == exchangeRebind {
			cancel()
			return nil, context.Canceled
		}
		if step > 8 {
			cancel()
			return nil, context.Canceled
		}
		msg := makeV6ReplyMsg19284(t, srv1, nil,
			makeV6IAPDOpt19284("2606:4700:1000::", 48, 400*time.Second, 200*time.Second, 350*time.Second),
		)
		res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil, prev)
		if err != nil {
			return nil, err
		}
		res.raSampled = true
		return res, nil
	}

	done := make(chan struct{})
	go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("runDHCPv6 did not terminate")
	}

	mu.Lock()
	gotModes := append([]dhcpExchangeMode(nil), modes...)
	gotWaits := append([]time.Duration(nil), waits...)
	mu.Unlock()

	wantModes := []dhcpExchangeMode{
		exchangeAcquire,
		exchangeRenew,  // T0+200s (PD T1)
		exchangeRenew,  // T0+400s (PD T1)
		exchangeRenew,  // T0+500s (IA_NA T1 — not prematurely suppressed!)
		exchangeRenew,  // T0+700s (PD T1 < IA_NA T2)
		exchangeRebind, // T0+875s (IA_NA T2 < next PD T1=T0+900s!)
	}
	wantWaits := []time.Duration{
		200 * time.Second,
		200 * time.Second,
		100 * time.Second,
		200 * time.Second,
		175 * time.Second,
	}
	if len(gotModes) != len(wantModes) {
		t.Fatalf("modes = %v, want %v (waits=%v)", gotModes, wantModes, gotWaits)
	}
	for i, w := range wantModes {
		if gotModes[i] != w {
			t.Errorf("mode[%d] = %v, want %v (all=%v)", i, gotModes[i], w, gotModes)
		}
	}
	if len(gotWaits) != len(wantWaits) {
		t.Fatalf("waits = %v, want %v", gotWaits, wantWaits)
	}
	for i, w := range wantWaits {
		if gotWaits[i] != w {
			t.Errorf("wait[%d] = %v, want %v (all=%v)", i, gotWaits[i], w, gotWaits)
		}
	}
}

// TestRunDHCPv6IANACarryForwardExpiresAtTrueDeadlineAndTransitions19284 proves
// that when IA_NA is carried forward on BOTH T1 RENEW and T2 REBIND while IA_PD
// keeps renewing:
//  1. Neither T1 RENEW nor T2 REBIND spins.
//  2. The carried IA_NA expires strictly at its original Obtained+LeaseTime
//     (never silently extended), removing the expired WAN address and
//     deprecating the longer-lived PD (#19266) before re-entering SOLICIT.
//  3. When SOLICIT receives a PD-only Reply (no IA_NA), the client transitions
//     cleanly to an address-less PD-only lease with normal PD T1 scheduling.
func TestRunDHCPv6IANACarryForwardExpiresAtTrueDeadlineAndTransitions19284(t *testing.T) {
	srv1 := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}}
	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.v6opts["wan0"] = &DHCPv6Options{
		IATypes: []string{"ia-na", "ia-pd"},
		RAIface: "lan0",
	}
	m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
	m.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

	var removed []*Lease
	var remMu sync.Mutex
	m.removeAddressForTest = func(_ string, l *Lease) {
		if l != nil {
			remMu.Lock()
			removed = append(removed, l)
			remMu.Unlock()
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var modes []dhcpExchangeMode
	var waits []time.Duration
	var leaseAtSecondSolicit *Lease
	var depCountAtSecondSolicit int

	// Real-timer test with 1.5s IA_NA (T1=750ms, T2=1200ms) and 60s IA_PD:
	//   0ms:     SOLICIT grants IA_NA (1.5s) + IA_PD (60s)
	//   ~750ms:  RENEW carries IA_NA forward, renews IA_PD (60s)
	//   ~1200ms: REBIND carries IA_NA forward, renews IA_PD (60s)
	//   ~1500ms: IA_NA reaches true expiry -> abandonLeaseAfterExpiry -> SOLICIT
	//   SOLICIT returns PD-only -> transitions cleanly -> next T1 wait ~30s -> stop.
	m.afterForTest = func(d time.Duration) <-chan time.Time {
		mu.Lock()
		waits = append(waits, d)
		n := len(waits)
		mu.Unlock()
		if n >= 4 {
			// Post-transition PD-only T1 wait observed (~30s); stop cleanly.
			cancel()
			return make(chan time.Time)
		}
		return time.After(d)
	}

	m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
		mu.Lock()
		modes = append(modes, mode)
		step := len(modes)
		mu.Unlock()

		opts := m.v6opts[iface]
		switch step {
		case 1: // Initial acquire
			now := time.Now()
			return &dhcpv6Result{
				lease: &Lease{
					Interface:          iface,
					Family:             AFInet6,
					Address:            netip.MustParsePrefix("2606:4700::50/128"),
					LeaseTime:          1500 * time.Millisecond,
					Obtained:           now,
					RenewAt:            750 * time.Millisecond,
					RebindAt:           1200 * time.Millisecond,
					leaseExpiryApplies: true,
					v6ServerDUID:       srv1,
				},
				prefixes: []DelegatedPrefix{{
					Interface:         iface,
					Prefix:            netip.MustParsePrefix("2606:4700:1000::/48"),
					PreferredLifetime: 30 * time.Second,
					ValidLifetime:     60 * time.Second,
					Obtained:          now,
					RenewAt:           30 * time.Second,
					RebindAt:          50 * time.Second,
				}},
				raSampled: true,
			}, nil
		case 2, 3: // T1 RENEW and T2 REBIND: both carry IA_NA forward, renew IA_PD
			msg := makeV6ReplyMsg19284(t, srv1, nil,
				makeV6IAPDOpt19284("2606:4700:1000::", 48, 60*time.Second, 30*time.Second, 50*time.Second),
			)
			res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil, prev)
			if err != nil {
				return nil, err
			}
			res.raSampled = true
			return res, nil
		case 4: // Post-expiry SOLICIT: server now grants PD-only (no IA_NA)
			leaseAtSecondSolicit = m.LeaseFor(iface, AFInet6)
			depCountAtSecondSolicit = len(m.DeprecatedDelegatedPrefixesForRA())
			msg := makeV6ReplyMsg19284(t, srv1, nil,
				makeV6IAPDOpt19284("2606:4700:1000::", 48, 60*time.Second, 30*time.Second, 50*time.Second),
			)
			res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil)
			if err != nil {
				return nil, err
			}
			res.raSampled = true
			return res, nil
		default:
			cancel()
			return nil, context.Canceled
		}
	}

	done := make(chan struct{})
	go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		cancel()
		t.Fatal("runDHCPv6 did not complete carry-forward -> expiry -> PD-only transition")
	}

	mu.Lock()
	gotModes := append([]dhcpExchangeMode(nil), modes...)
	gotWaits := append([]time.Duration(nil), waits...)
	mu.Unlock()

	wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRebind, exchangeAcquire}
	if len(gotModes) != len(wantModes) {
		t.Fatalf("modes = %v, want %v (waits=%v)", gotModes, wantModes, gotWaits)
	}
	for i, w := range wantModes {
		if gotModes[i] != w {
			t.Errorf("mode[%d] = %v, want %v (all=%v)", i, gotModes[i], w, gotModes)
		}
	}
	if leaseAtSecondSolicit != nil {
		t.Errorf("stored lease at post-expiry SOLICIT = %+v, want nil (expired IA_NA must be abandoned)", leaseAtSecondSolicit)
	}
	if depCountAtSecondSolicit != 1 {
		t.Errorf("deprecated PDs at post-expiry SOLICIT = %d, want 1 (#19266 deprecation of still-live PD)", depCountAtSecondSolicit)
	}
	remMu.Lock()
	remCount := len(removed)
	remMu.Unlock()
	if remCount != 1 {
		t.Errorf("removeAddress calls = %d, want 1 (expired IA_NA removed once)", remCount)
	}
	if len(gotWaits) < 4 || gotWaits[3] < 25*time.Second || gotWaits[3] > 31*time.Second {
		t.Errorf("post-transition PD-only T1 wait = %v, want ~30s (all waits=%v)", gotWaits, gotWaits)
	}
}

// TestRunDHCPv6InfiniteIANACarryForwardNoUnboundedStorm19284 verifies that an
// infinite-lifetime IA_NA (0xFFFFFFFF s) carried forward on RENEW and REBIND
// alongside a finite IA_PD advances cleanly to T2 REBIND and then paces on the
// IA_PD's T1 cadence instead of spinning forever.
func TestRunDHCPv6InfiniteIANACarryForwardNoUnboundedStorm19284(t *testing.T) {
	srv1 := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}}
	var clockMu sync.Mutex
	curNow := time.Now().Truncate(time.Second)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.nowForTest = nowFn
	m.v6opts["wan0"] = &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}}
	m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
	m.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var waits []time.Duration
	var modes []dhcpExchangeMode

	m.afterForTest = func(d time.Duration) <-chan time.Time {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		clockMu.Lock()
		curNow = curNow.Add(d)
		ts := curNow
		clockMu.Unlock()
		ch := make(chan time.Time, 1)
		ch <- ts
		return ch
	}

	m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
		mu.Lock()
		modes = append(modes, mode)
		step := len(modes)
		mu.Unlock()

		opts := m.v6opts[iface]
		switch step {
		case 1: // Initial acquire: infinite IA_NA (finite T1=1800s, T2=3150s) + 3600s IA_PD
			msg := makeV6ReplyMsg19284(t, srv1,
				makeV6IANAPrefixOpt19284("2606:4700::50", infiniteLifetime, 1800*time.Second, 3150*time.Second),
				makeV6IAPDOpt19284("2606:4700:1000::", 48, 3600*time.Second, 1800*time.Second, 3150*time.Second),
			)
			res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil)
			if err != nil {
				return nil, err
			}
			res.raSampled = true
			return res, nil
		case 2, 3: // T1 RENEW and T2 REBIND: both omit IA_NA, renew IA_PD
			msg := makeV6ReplyMsg19284(t, srv1, nil,
				makeV6IAPDOpt19284("2606:4700:1000::", 48, 3600*time.Second, 1800*time.Second, 3150*time.Second),
			)
			res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil, prev)
			if err != nil {
				return nil, err
			}
			res.raSampled = true
			return res, nil
		default: // Step 4: next IA_PD T1 RENEW (1800s after REBIND) -> stop test.
			cancel()
			return nil, context.Canceled
		}
	}

	done := make(chan struct{})
	go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("runDHCPv6 did not terminate")
	}

	mu.Lock()
	gotModes := append([]dhcpExchangeMode(nil), modes...)
	gotWaits := append([]time.Duration(nil), waits...)
	mu.Unlock()

	wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRebind, exchangeRenew}
	wantWaits := []time.Duration{1800 * time.Second, 1350 * time.Second, 1800 * time.Second}
	if len(gotModes) != len(wantModes) {
		t.Fatalf("modes = %v, want %v (waits=%v)", gotModes, wantModes, gotWaits)
	}
	for i, w := range wantModes {
		if gotModes[i] != w {
			t.Errorf("mode[%d] = %v, want %v", i, gotModes[i], w)
		}
	}
	if len(gotWaits) != len(wantWaits) {
		t.Fatalf("waits = %v, want %v", gotWaits, wantWaits)
	}
	for i, w := range wantWaits {
		if gotWaits[i] != w {
			t.Errorf("wait[%d] = %v, want %v", i, gotWaits[i], w)
		}
	}
}

// TestRunDHCPv6OmittedPDRebindsAtPDT2_19284 verifies the symmetric per-binding
// anchor bug: when a RENEW Reply renews IA_NA (advancing Lease.Obtained) while
// omitting a co-held IA_PD (retained by reconcileDelegatedPDs at its old
// Obtained), the loop schedules T2 REBIND at the omitted PD's own T2 instead
// of waiting for the newly renewed IA_NA's T1 past the PD's expiry.
func TestRunDHCPv6OmittedPDRebindsAtPDT2_19284(t *testing.T) {
	srv1 := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}}
	var clockMu sync.Mutex
	curNow := time.Now().Truncate(time.Second)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	m := NewManagerForTesting(nil)
	t.Cleanup(func() { disarmRecompile(m) })
	m.nowForTest = nowFn
	m.v6opts["wan0"] = &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}}
	m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
	m.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	var waits []time.Duration
	var modes []dhcpExchangeMode

	m.afterForTest = func(d time.Duration) <-chan time.Time {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		clockMu.Lock()
		curNow = curNow.Add(d)
		ts := curNow
		clockMu.Unlock()
		ch := make(chan time.Time, 1)
		ch <- ts
		return ch
	}

	m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
		mu.Lock()
		modes = append(modes, mode)
		step := len(modes)
		mu.Unlock()

		opts := m.v6opts[iface]
		switch step {
		case 1:
			msg := makeV6ReplyMsg19284(t, srv1,
				makeV6IANAPrefixOpt19284("2606:4700::50", 3600*time.Second, 1800*time.Second, 3150*time.Second),
				makeV6IAPDOpt19284("2606:4700:1000::", 48, 3600*time.Second, 1800*time.Second, 3150*time.Second),
			)
			res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil)
			if err != nil {
				return nil, err
			}
			res.raSampled = true
			return res, nil
		case 2: // T1 RENEW renews IA_NA only, omits IA_PD (silence retains PD at T0)
			msg := makeV6ReplyMsg19284(t, srv1,
				makeV6IANAPrefixOpt19284("2606:4700::50", 3600*time.Second, 1800*time.Second, 3150*time.Second),
				nil,
			)
			res, err := m.parseV6ReplyChecked(exCtx, iface, msg, opts, nil, nil, prev)
			if err != nil {
				return nil, err
			}
			res.raSampled = true
			return res, nil
		default: // Must be REBIND at PD's T2 (1350s after T1, NOT 1800s after T1!)
			cancel()
			return nil, context.Canceled
		}
	}

	done := make(chan struct{})
	go func() { m.runDHCPv6(ctx, "wan0"); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("runDHCPv6 did not terminate")
	}

	mu.Lock()
	gotModes := append([]dhcpExchangeMode(nil), modes...)
	gotWaits := append([]time.Duration(nil), waits...)
	mu.Unlock()

	wantModes := []dhcpExchangeMode{exchangeAcquire, exchangeRenew, exchangeRebind}
	wantWaits := []time.Duration{1800 * time.Second, 1350 * time.Second}
	if len(gotModes) != len(wantModes) {
		t.Fatalf("modes = %v, want %v (waits=%v)", gotModes, wantModes, gotWaits)
	}
	for i, w := range wantModes {
		if gotModes[i] != w {
			t.Errorf("mode[%d] = %v, want %v", i, gotModes[i], w)
		}
	}
	if len(gotWaits) != len(wantWaits) {
		t.Fatalf("waits = %v, want %v", gotWaits, wantWaits)
	}
	for i, w := range wantWaits {
		if gotWaits[i] != w {
			t.Errorf("wait[%d] = %v, want %v", i, gotWaits[i], w)
		}
	}
}

// TestRunDHCPv6ReadoptedPersistedLeasePastT1AndT2_19284 verifies that a
// persisted DHCPv6 lease (whose Obtained is decoded via time.Unix without a
// monotonic reading) re-adopted past T1 runs one immediate RENEW and advances
// cleanly to T2 REBIND if IA_NA is carried forward, while one re-adopted past
// T2 skips RENEW and enters REBIND immediately.
func TestRunDHCPv6ReadoptedPersistedLeasePastT1AndT2_19284(t *testing.T) {
	srv1 := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}}
	key := clientKey{iface: "wan0", family: AFInet6}

	t.Run("readopted past T1 with carry-forward sleeps remaining time to T2 REBIND", func(t *testing.T) {
		dir := t.TempDir()
		base := time.Now().Truncate(time.Second)
		origObtained := base.Add(-2500 * time.Second) // 2500s into 3600s lease (past T1=1800s, 650s before T2=3150s)
		lease := &Lease{
			Interface:    "wan0",
			Family:       AFInet6,
			Address:      netip.MustParsePrefix("2606:4700::50/128"),
			LeaseTime:    3600 * time.Second,
			Obtained:     origObtained,
			RenewAt:      1800 * time.Second,
			RebindAt:     3150 * time.Second,
			v6ServerDUID: srv1,
		}
		pds := []DelegatedPrefix{{
			Interface:         "wan0",
			Prefix:            netip.MustParsePrefix("2606:4700:1000::/48"),
			PreferredLifetime: 1800 * time.Second,
			ValidLifetime:     3600 * time.Second,
			Obtained:          base.Add(-700 * time.Second), // renewed at T0+1800s
			RenewAt:           1800 * time.Second,
			RebindAt:          3150 * time.Second,
		}}

		m1 := persistTestManager(t, dir)
		t.Cleanup(func() { disarmRecompile(m1) })
		if err := m1.commitLease(key, lease, nil, pds, nil, true); err != nil {
			t.Fatalf("commitLease: %v", err)
		}

		var clockMu sync.Mutex
		curNow := base
		m2 := persistTestManager(t, dir)
		t.Cleanup(func() { disarmRecompile(m2) })
		m2.nowForTest = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return curNow
		}
		m2.v6opts["wan0"] = &DHCPv6Options{IATypes: []string{"ia-na", "ia-pd"}}
		m2.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
		m2.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

		var mu sync.Mutex
		var waits []time.Duration
		var modes []dhcpExchangeMode
		reached := make(chan struct{}, 1)

		m2.afterForTest = func(d time.Duration) <-chan time.Time {
			mu.Lock()
			waits = append(waits, d)
			mu.Unlock()
			clockMu.Lock()
			curNow = curNow.Add(d)
			ts := curNow
			clockMu.Unlock()
			ch := make(chan time.Time, 1)
			ch <- ts
			return ch
		}
		m2.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			mu.Lock()
			modes = append(modes, mode)
			step := len(modes)
			mu.Unlock()
			if step == 1 {
				// First RENEW after restart carries IA_NA forward, renews IA_PD.
				msg := makeV6ReplyMsg19284(t, srv1, nil,
					makeV6IAPDOpt19284("2606:4700:1000::", 48, 3600*time.Second, 1800*time.Second, 3150*time.Second),
				)
				res, err := m2.parseV6ReplyChecked(exCtx, iface, msg, m2.v6opts[iface], nil, nil, prev)
				if err != nil {
					return nil, err
				}
				res.raSampled = true
				return res, nil
			}
			select {
			case reached <- struct{}{}:
			default:
			}
			<-exCtx.Done()
			return nil, exCtx.Err()
		}

		if !m2.Start(context.Background(), "wan0", AFInet6) {
			t.Fatal("Start refused")
		}
		defer m2.StopAll()

		select {
		case <-reached:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for T2 REBIND after re-adopted carry-forward")
		}
		m2.StopAll()

		mu.Lock()
		gotModes := append([]dhcpExchangeMode(nil), modes...)
		gotWaits := append([]time.Duration(nil), waits...)
		mu.Unlock()

		if len(gotModes) != 2 || gotModes[0] != exchangeRenew || gotModes[1] != exchangeRebind {
			t.Fatalf("modes = %v, want [renew, rebind]", gotModes)
		}
		if len(gotWaits) != 2 || gotWaits[0] != 0 || gotWaits[1] != 650*time.Second {
			t.Fatalf("waits = %v, want [0s, 650s]", gotWaits)
		}
	})

	t.Run("readopted past T2 skips RENEW and runs REBIND immediately", func(t *testing.T) {
		dir := t.TempDir()
		base := time.Now().Truncate(time.Second)
		lease := &Lease{
			Interface:    "wan0",
			Family:       AFInet6,
			Address:      netip.MustParsePrefix("2606:4700::50/128"),
			LeaseTime:    3600 * time.Second,
			Obtained:     base.Add(-3200 * time.Second), // past T2=3150s, 400s left
			RenewAt:      1800 * time.Second,
			RebindAt:     3150 * time.Second,
			v6ServerDUID: srv1,
		}
		m1 := persistTestManager(t, dir)
		t.Cleanup(func() { disarmRecompile(m1) })
		if err := m1.commitLease(key, lease, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}

		m2 := persistTestManager(t, dir)
		t.Cleanup(func() { disarmRecompile(m2) })
		m2.nowForTest = func() time.Time { return base }
		m2.v6opts["wan0"] = &DHCPv6Options{IATypes: []string{"ia-na"}}
		m2.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
		m2.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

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
		m2.doV6ExchangeForTest = func(exCtx context.Context, _ string, mode dhcpExchangeMode, _ *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			mu.Lock()
			modes = append(modes, mode)
			mu.Unlock()
			select {
			case reached <- struct{}{}:
			default:
			}
			<-exCtx.Done()
			return nil, exCtx.Err()
		}

		if !m2.Start(context.Background(), "wan0", AFInet6) {
			t.Fatal("Start refused")
		}
		defer m2.StopAll()

		select {
		case <-reached:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for immediate REBIND")
		}
		m2.StopAll()

		mu.Lock()
		gotModes := append([]dhcpExchangeMode(nil), modes...)
		gotWaits := append([]time.Duration(nil), waits...)
		mu.Unlock()

		if len(gotModes) != 1 || gotModes[0] != exchangeRebind {
			t.Fatalf("modes = %v, want [rebind] (must skip RENEW past T2)", gotModes)
		}
		if len(gotWaits) != 1 || gotWaits[0] != 0 {
			t.Fatalf("waits = %v, want [0s]", gotWaits)
		}
	})
}

// TestRunDHCPv6RenewReplySurvivesRASamplingPastT2_19284 verifies that when a
// valid RENEW Reply arrives with less than the 2s RA collection window left
// before T2, post-Reply RA observation uses leaseCtx (not renewCtx) so the
// valid RENEW Reply is committed instead of being discarded into a spurious
// T2 REBIND. A control subtest verifies that an unreachable granting server
// (no Reply before T2) still times out on renewCtx and yields cleanly to REBIND.
func TestRunDHCPv6RenewReplySurvivesRASamplingPastT2_19284(t *testing.T) {
	srv1 := &dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{0x02, 0, 0, 0, 0, 1}}

	t.Run("valid RENEW Reply committed when post-Reply RA sampling crosses T2", func(t *testing.T) {
		m := NewManagerForTesting(nil)
		t.Cleanup(func() { disarmRecompile(m) })
		m.v6opts["wan0"] = &DHCPv6Options{IATypes: []string{"ia-na"}}
		m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
		m.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

		var raCtxErrAtEnd atomic.Value
		var raCalls atomic.Int32
		m.routerAdvertisementsForTest = func(raCtx context.Context, _ string) []observedRouter {
			raCalls.Add(1)
			// Sleep 300ms — strictly longer than the 150ms remaining until T2
			// (so renewCtx expires during RA sampling), while well inside the
			// 5s leaseCtx deadline.
			select {
			case <-time.After(300 * time.Millisecond):
			case <-raCtx.Done():
			}
			if err := raCtx.Err(); err != nil {
				raCtxErrAtEnd.Store(err.Error())
			} else {
				raCtxErrAtEnd.Store("")
			}
			return []observedRouter{{
				addr:     netip.MustParseAddr("fe80::1"),
				lifetime: 30 * time.Minute,
				pref:     raPrefMedium,
				observed: time.Now(),
			}}
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var mu sync.Mutex
		var modes []dhcpExchangeMode
		var afterCount int
		m.afterForTest = func(d time.Duration) <-chan time.Time {
			mu.Lock()
			afterCount++
			n := afterCount
			mu.Unlock()
			if n >= 2 {
				// Second wait is the next T1 after the committed RENEW — stop.
				cancel()
				return make(chan time.Time)
			}
			ch := make(chan time.Time, 1)
			ch <- time.Now()
			return ch
		}

		// Lease with 5s valid lifetime, T1=1s, T2=4s, started at 3.85s elapsed
		// -> past T1 (immediate RENEW), only 150ms left before T2, 1.15s left
		// before lease expiry.
		m.doV6ExchangeForTest = func(exCtx context.Context, iface string, mode dhcpExchangeMode, prev *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			mu.Lock()
			modes = append(modes, mode)
			mu.Unlock()
			if mode != exchangeRenew {
				cancel()
				return nil, context.Canceled
			}
			// Fast wire Reply (well within the 150ms renewCtx budget), leaving
			// raSampled=false so v6ExchangeWithRA runs observedRouterAdvertisements.
			return &dhcpv6Result{
				lease: &Lease{
					Interface:          iface,
					Family:             AFInet6,
					Address:            netip.MustParsePrefix("2606:4700::50/128"),
					LeaseTime:          time.Hour,
					Obtained:           time.Now(),
					RenewAt:            30 * time.Minute,
					RebindAt:           50 * time.Minute,
					leaseExpiryApplies: true,
					v6ServerDUID:       srv1,
				},
				raSampled: false,
			}, nil
		}

		key := clientKey{iface: "wan0", family: AFInet6}
		initial := &Lease{
			Interface:          "wan0",
			Family:             AFInet6,
			Address:            netip.MustParsePrefix("2606:4700::50/128"),
			LeaseTime:          5 * time.Second,
			Obtained:           time.Now().Add(-3850 * time.Millisecond), // 150ms to T2, 1150ms to expiry
			RenewAt:            time.Second,
			RebindAt:           4 * time.Second,
			leaseExpiryApplies: true,
			v6ServerDUID:       srv1,
		}
		if err := m.commitLease(key, initial, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		disarmRecompile(m)

		committed := initial
		var committedPDs []DelegatedPrefix
		var leaseExpiryAt time.Time
		var leaseExpiryPending bool

		cont := m.runV6RenewalCycle(ctx, "wan0", key, &committed, &committedPDs, &leaseExpiryAt, &leaseExpiryPending, false)
		if cont {
			t.Fatal("runV6RenewalCycle returned true, want false from test cancel on post-RENEW T1 wait")
		}
		mu.Lock()
		gotModes := append([]dhcpExchangeMode(nil), modes...)
		mu.Unlock()
		if len(gotModes) != 1 || gotModes[0] != exchangeRenew {
			t.Fatalf("modes = %v, want [renew] only (must commit valid RENEW Reply, not discard into REBIND)", gotModes)
		}
		if got := raCalls.Load(); got != 1 {
			t.Fatalf("routerAdvertisementsForTest calls = %d, want 1", got)
		}
		if got, _ := raCtxErrAtEnd.Load().(string); got != "" {
			t.Fatalf("raCtx ended with err=%q during 300ms RA window, want nil (raCtx must be leaseCtx, not renewCtx)", got)
		}
		if committed == nil || committed.LeaseTime != time.Hour {
			t.Fatalf("committed lease = %+v, want renewed 1h lease", committed)
		}
		if committed.Gateway != netip.MustParseAddr("fe80::1") {
			t.Fatalf("committed gateway = %v, want fe80::1 from post-Reply RA observation", committed.Gateway)
		}
	})

	t.Run("unreachable granting server still yields to T2 REBIND when renewCtx expires", func(t *testing.T) {
		m := NewManagerForTesting(nil)
		t.Cleanup(func() { disarmRecompile(m) })
		m.v6opts["wan0"] = &DHCPv6Options{IATypes: []string{"ia-na"}}
		m.waitLinkLocalForTest = func(context.Context, string, time.Duration) error { return nil }
		m.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var mu sync.Mutex
		var modes []dhcpExchangeMode
		m.afterForTest = immediateAfter
		m.doV6ExchangeForTest = func(exCtx context.Context, _ string, mode dhcpExchangeMode, _ *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
			mu.Lock()
			modes = append(modes, mode)
			mu.Unlock()
			if mode == exchangeRenew {
				// Simulate unreachable server blocking until renewCtx (T2 budget) fires.
				<-exCtx.Done()
				return nil, exCtx.Err()
			}
			cancel()
			return nil, context.Canceled
		}

		key := clientKey{iface: "wan0", family: AFInet6}
		initial := &Lease{
			Interface:          "wan0",
			Family:             AFInet6,
			Address:            netip.MustParsePrefix("2606:4700::50/128"),
			LeaseTime:          5 * time.Second,
			Obtained:           time.Now().Add(-3850 * time.Millisecond), // 150ms to T2, 1150ms to expiry
			RenewAt:            time.Second,
			RebindAt:           4 * time.Second,
			leaseExpiryApplies: true,
			v6ServerDUID:       srv1,
		}
		if err := m.commitLease(key, initial, nil, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		disarmRecompile(m)

		committed := initial
		var committedPDs []DelegatedPrefix
		var leaseExpiryAt time.Time
		var leaseExpiryPending bool

		start := time.Now()
		cont := m.runV6RenewalCycle(ctx, "wan0", key, &committed, &committedPDs, &leaseExpiryAt, &leaseExpiryPending, false)
		elapsed := time.Since(start)

		if cont {
			t.Fatal("runV6RenewalCycle returned true, want false from cancel in REBIND")
		}
		mu.Lock()
		gotModes := append([]dhcpExchangeMode(nil), modes...)
		mu.Unlock()
		if len(gotModes) != 2 || gotModes[0] != exchangeRenew || gotModes[1] != exchangeRebind {
			t.Fatalf("modes = %v, want [renew, rebind]", gotModes)
		}
		if elapsed > 800*time.Millisecond {
			t.Fatalf("renewCtx T2 yield took %v, want ~150ms (must yield at T2, not wait until lease expiry)", elapsed)
		}
	})
}

// TestRunV6RenewalCycleParentCancelDuringRebindExchange19284 pins the
// runV6RenewalCycle contract on parent ctx cancellation during T2 REBIND:
// it must run cleanupV6OnCancel (removing address, clearing leases/PDs/
// deprecated PDs, deleting persisted lease, arming recompile) and return false.
func TestRunV6RenewalCycleParentCancelDuringRebindExchange19284(t *testing.T) {
	dir := t.TempDir()
	m := persistTestManager(t, dir)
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

	m.afterForTest = immediateAfter
	m.raAfterForTest = func(time.Duration) <-chan time.Time { return make(chan time.Time) }
	var rebindReached atomic.Bool
	m.doV6ExchangeForTest = func(_ context.Context, _ string, mode dhcpExchangeMode, _ *Lease, _ []DelegatedPrefix) (*dhcpv6Result, error) {
		if mode != exchangeRebind {
			t.Errorf("unexpected mode %v, want exchangeRebind", mode)
			cancel()
			return nil, context.Canceled
		}
		rebindReached.Store(true)
		cancel()
		return nil, context.Canceled
	}

	key := clientKey{iface: "wan0", family: AFInet6}
	now := time.Now()
	// Past T2 (90% elapsed) so runV6RenewalCycle enters exchangeRebind directly.
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet6,
		Address:   netip.MustParsePrefix("2606:4700::60/128"),
		LeaseTime: 100 * time.Second,
		Obtained:  now.Add(-90 * time.Second),
	}
	pd := DelegatedPrefix{
		Interface:         "wan0",
		Prefix:            netip.MustParsePrefix("2606:4700:2000::/56"),
		PreferredLifetime: 50 * time.Second,
		ValidLifetime:     100 * time.Second,
		Obtained:          now.Add(-90 * time.Second),
	}
	if err := m.commitLease(key, lease, nil, []DelegatedPrefix{pd}, nil, true); err != nil {
		t.Fatalf("commitLease: %v", err)
	}
	disarmRecompile(m)

	committed := lease
	committedPDs := []DelegatedPrefix{pd}
	var leaseExpiryAt time.Time
	var leaseExpiryPending bool

	cont := m.runV6RenewalCycle(ctx, "wan0", key, &committed, &committedPDs, &leaseExpiryAt, &leaseExpiryPending, false)
	if !rebindReached.Load() {
		t.Fatal("expected runV6RenewalCycle to enter exchangeRebind")
	}
	if cont {
		t.Fatal("runV6RenewalCycle returned true on parent cancel during REBIND, want false")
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
		t.Fatal("parent cancel clearing held PD during REBIND must arm recompile")
	}
}
