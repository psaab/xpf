package ra

// #19523: delegated-prefix RA lifetimes must decay on the monotonic clock
// (matching pkg/dhcp) so forward or backward wall-clock steps (e.g., chrony/NTP
// makestep after WAN PD bring-up) neither deprecate/omit a live prefix nor
// inflate advertised lifetimes above actual remaining lease time (RFC 8415
// §18.2.10.1 / RFC 9096 L-15).

import (
	"math"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func pinSplitClocks19523(t *testing.T, wallNow time.Time, monoNow int64, monoOK bool) {
	t.Helper()
	origWall := timeNowForRA
	origMono := monoNowForRA
	timeNowForRA = func() time.Time { return wallNow }
	monoNowForRA = func() (int64, bool) { return monoNow, monoOK }
	t.Cleanup(func() {
		timeNowForRA = origWall
		monoNowForRA = origMono
	})
}

// TestBuildRA_19523_WallClockStepInvariance proves that both forward (+D) and
// backward (-D) wall-clock steps leave advertised PIO valid/preferred lifetimes
// strictly governed by monotonic elapsed time.
//
// RED-on-revert: without monotonic expiry fields, buildRA subtracts wall clocks
// (time.Unix(0, pfx.ValidExpiresAt).Sub(now)), so +4000s falsely deprecates
// preferred to 0, +10000s / +24h omits the live PIO entirely, and -4000s / -24h
// inflates advertised lifetimes by +D above the granted 7200s/3600s.
func TestBuildRA_19523_WallClockStepInvariance(t *testing.T) {
	obtained := time.Now()
	validExp := obtained.Add(7200 * time.Second)
	prefExp := obtained.Add(3600 * time.Second)

	obtMono, ok := config.MonotonicExpiryNanos(obtained)
	if !ok {
		t.Fatal("time.Now() did not carry a monotonic reading")
	}
	validMono, ok := config.MonotonicDeadlineNanos(obtained, 7200*time.Second)
	if !ok {
		t.Fatal("MonotonicDeadlineNanos(valid) returned ok=false")
	}
	prefMono, ok := config.MonotonicDeadlineNanos(obtained, 3600*time.Second)
	if !ok {
		t.Fatal("MonotonicDeadlineNanos(pref) returned ok=false")
	}

	mkPrefix := func() *config.RAPrefix {
		return &config.RAPrefix{
			Prefix:                    "2606:4700:900d::/64",
			OnLink:                    true,
			Autonomous:                true,
			Delegated:                 true,
			ValidLifetime:             7200,
			PreferredLife:             3600,
			PreferredLifeSet:          true,
			ValidExpiresAt:            validExp.UnixNano(),
			PreferredExpiresAt:        prefExp.UnixNano(),
			ValidExpiresAtMono:        validMono,
			PreferredExpiresAtMono:    prefMono,
			ValidExpiresAtMonoSet:     true,
			PreferredExpiresAtMonoSet: true,
		}
	}

	const elapsed = 60 * time.Second
	const wantValid = uint32(7200 - 60)
	const wantPref = uint32(3600 - 60)

	cases := []struct {
		name     string
		wallStep time.Duration
	}{
		{"no wall step", 0},
		{"forward step +4000s (past wall preferred)", 4000 * time.Second},
		{"forward step +10000s (past wall valid)", 10000 * time.Second},
		{"forward step +24h (NTP makestep after cold boot)", 24 * time.Hour},
		{"backward step -4000s (would inflate past grant)", -4000 * time.Second},
		{"backward step -24h (would massively inflate)", -24 * time.Hour},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			steppedWall := time.Unix(0, obtained.UnixNano()+int64(elapsed+tc.wallStep))
			pinSplitClocks19523(t, steppedWall, obtMono+int64(elapsed), true)

			valid, pref, present := wirePIO15057(t, mkPrefix())
			if !present {
				t.Fatalf("PIO omitted after wall step %v (monotonic elapsed=%v); live prefix lost", tc.wallStep, elapsed)
			}
			if valid != wantValid || pref != wantPref {
				t.Fatalf("wire lifetimes valid=%d pref=%d after wall step %v, want %d/%d",
					valid, pref, tc.wallStep, wantValid, wantPref)
			}
		})
	}
}

// TestBuildRA_19523_MonotonicDecayLifecycle verifies monotonic preferred expiry
// (deprecated pref=0), valid expiry (PIO omitted), preferred > valid clamping,
// deprecated PD (PreferredLife=0, PreferredExpiresAtMonoSet=false), infinite
// valid (0xFFFFFFFF) paired with finite preferred decaying monotonically to 0,
// defense-in-depth capping to granted finite lifetimes, legacy callers with
// monotonic clocks, wall-only clock fallback, and saturating subtraction.
func TestBuildRA_19523_MonotonicDecayLifecycle(t *testing.T) {
	obtained := time.Now()
	obtMono, ok := config.MonotonicExpiryNanos(obtained)
	if !ok {
		t.Fatal("time.Now() missing monotonic reading")
	}
	validExp := obtained.Add(7200 * time.Second)
	prefExp := obtained.Add(3600 * time.Second)
	validMono, _ := config.MonotonicDeadlineNanos(obtained, 7200*time.Second)
	prefMono, _ := config.MonotonicDeadlineNanos(obtained, 3600*time.Second)

	t.Run("monotonic preferred expired while wall stepped backward", func(t *testing.T) {
		wall := time.Unix(0, obtained.UnixNano()-int64(24*time.Hour))
		pinSplitClocks19523(t, wall, obtMono+int64(4000*time.Second), true)
		pfx := &config.RAPrefix{
			Prefix: "2606:4700:900d::/64", OnLink: true, Autonomous: true,
			Delegated: true, ValidLifetime: 7200, PreferredLife: 3600, PreferredLifeSet: true,
			ValidExpiresAt: validExp.UnixNano(), PreferredExpiresAt: prefExp.UnixNano(),
			ValidExpiresAtMono: validMono, PreferredExpiresAtMono: prefMono,
			ValidExpiresAtMonoSet: true, PreferredExpiresAtMonoSet: true,
		}
		valid, pref, present := wirePIO15057(t, pfx)
		if !present || valid != 3200 || pref != 0 {
			t.Fatalf("got present=%v valid=%d pref=%d, want true/3200/0", present, valid, pref)
		}
	})

	t.Run("monotonic valid expired omits PIO even when wall stepped backward", func(t *testing.T) {
		wall := time.Unix(0, obtained.UnixNano()-int64(24*time.Hour))
		pinSplitClocks19523(t, wall, obtMono+int64(7200*time.Second), true)
		pfx := &config.RAPrefix{
			Prefix: "2606:4700:900d::/64", OnLink: true, Autonomous: true,
			Delegated: true, ValidLifetime: 7200, PreferredLife: 3600, PreferredLifeSet: true,
			ValidExpiresAt: validExp.UnixNano(), PreferredExpiresAt: prefExp.UnixNano(),
			ValidExpiresAtMono: validMono, PreferredExpiresAtMono: prefMono,
			ValidExpiresAtMonoSet: true, PreferredExpiresAtMonoSet: true,
		}
		valid, _, present := wirePIO15057(t, pfx)
		if present {
			t.Fatalf("PIO present with valid=%d after monotonic valid expiry, want omitted", valid)
		}
	})

	t.Run("preferred greater than valid clamped to valid", func(t *testing.T) {
		pinSplitClocks19523(t, obtained, obtMono+int64(100*time.Second), true)
		pfx := &config.RAPrefix{
			Prefix: "2606:4700:900d::/64", OnLink: true, Autonomous: true,
			Delegated: true, ValidLifetime: 1000, PreferredLife: 5000, PreferredLifeSet: true,
			ValidExpiresAt:         obtained.Add(1000 * time.Second).UnixNano(),
			PreferredExpiresAt:     obtained.Add(5000 * time.Second).UnixNano(),
			ValidExpiresAtMono:     obtMono + int64(1000*time.Second),
			PreferredExpiresAtMono: obtMono + int64(5000*time.Second),
			ValidExpiresAtMonoSet:  true, PreferredExpiresAtMonoSet: true,
		}
		valid, pref, present := wirePIO15057(t, pfx)
		if !present || valid != 900 || pref != 900 {
			t.Fatalf("got present=%v valid=%d pref=%d, want true/900/900", present, valid, pref)
		}
	})

	t.Run("deprecated PD stays pref=0 and valid invariant under +24h/-24h wall steps", func(t *testing.T) {
		for _, step := range []time.Duration{24 * time.Hour, -24 * time.Hour} {
			wall := time.Unix(0, obtained.UnixNano()+int64(120*time.Second+step))
			pinSplitClocks19523(t, wall, obtMono+int64(120*time.Second), true)
			pfx := &config.RAPrefix{
				Prefix: "2606:4700:900d::/64", OnLink: true, Autonomous: true,
				Delegated: true, ValidLifetime: 7200, PreferredLife: 0, PreferredLifeSet: true,
				ValidExpiresAt: validExp.UnixNano(), ValidExpiresAtMono: validMono, ValidExpiresAtMonoSet: true,
			}
			valid, pref, present := wirePIO15057(t, pfx)
			if !present || valid != 7080 || pref != 0 {
				t.Fatalf("step %v: got present=%v valid=%d pref=%d, want true/7080/0", step, present, valid, pref)
			}
		}
	})

	t.Run("infinite valid with finite preferred decays monotonically under wall steps", func(t *testing.T) {
		pfx := &config.RAPrefix{
			Prefix:                    "2606:4700:900d::/64",
			OnLink:                    true,
			Autonomous:                true,
			Delegated:                 true,
			ValidLifetime:             int(math.MaxUint32),
			PreferredLife:             3600,
			PreferredLifeSet:          true,
			PreferredExpiresAt:        prefExp.UnixNano(),
			PreferredExpiresAtMono:    prefMono,
			PreferredExpiresAtMonoSet: true,
		}
		for _, step := range []time.Duration{24 * time.Hour, -24 * time.Hour} {
			wall := time.Unix(0, obtained.UnixNano()+int64(600*time.Second+step))
			pinSplitClocks19523(t, wall, obtMono+int64(600*time.Second), true)
			valid, pref, present := wirePIO15057(t, pfx)
			if !present || valid != math.MaxUint32 || pref != 3000 {
				t.Fatalf("step %v (600s elapsed): got present=%v valid=%d pref=%d, want true/%d/3000",
					step, present, valid, pref, uint32(math.MaxUint32))
			}
		}
		// Past monotonic preferred expiry (4000s), preferred decays to 0 while
		// infinite valid stays 0xFFFFFFFF even under a -24h backward wall step.
		wall := time.Unix(0, obtained.UnixNano()-int64(24*time.Hour))
		pinSplitClocks19523(t, wall, obtMono+int64(4000*time.Second), true)
		valid, pref, present := wirePIO15057(t, pfx)
		if !present || valid != math.MaxUint32 || pref != 0 {
			t.Fatalf("past preferred expiry: got present=%v valid=%d pref=%d, want true/%d/0",
				present, valid, pref, uint32(math.MaxUint32))
		}
	})

	t.Run("defense-in-depth caps wall-only fallback at granted finite lifetime", func(t *testing.T) {
		// Legacy wall-only prefix under a -4000s backward wall step cannot
		// exceed granted 7200/3600, and 0xFFFFFFFE cannot promote to 0xFFFFFFFF.
		origWall := timeNowForRA
		origMono := monoNowForRA
		monoNowForRA = nil
		timeNowForRA = func() time.Time { return time.Unix(0, obtained.UnixNano()-int64(4000*time.Second)) }
		t.Cleanup(func() {
			timeNowForRA = origWall
			monoNowForRA = origMono
		})
		pfx := &config.RAPrefix{
			Prefix: "2606:4700:900d::/64", OnLink: true, Autonomous: true,
			Delegated: true, ValidLifetime: 7200, PreferredLife: 3600, PreferredLifeSet: true,
			ValidExpiresAt: validExp.UnixNano(), PreferredExpiresAt: prefExp.UnixNano(),
		}
		valid, pref, present := wirePIO15057(t, pfx)
		if !present || valid != 7200 || pref != 3600 {
			t.Fatalf("capped fallback got present=%v valid=%d pref=%d, want true/7200/3600", present, valid, pref)
		}
		nearInf := &config.RAPrefix{
			Prefix: "2606:4700:900e::/64", OnLink: true, Autonomous: true,
			Delegated: true, ValidLifetime: 0xFFFFFFFE, PreferredLife: 3600, PreferredLifeSet: true,
			ValidExpiresAt: obtained.Add(time.Duration(0xFFFFFFFE) * time.Second).UnixNano(),
		}
		valid2, _, present2 := wirePIO15057(t, nearInf)
		if !present2 || valid2 != 0xFFFFFFFE {
			t.Fatalf("0xFFFFFFFE promoted under backward wall step: present=%v valid=0x%x, want 0xFFFFFFFE", present2, valid2)
		}
	})

	t.Run("legacy caller with monotonic clock and ValidExpiresAtMonoSet=false", func(t *testing.T) {
		origWall := timeNowForRA
		origMono := monoNowForRA
		monoNowForRA = nil
		timeNowForRA = func() time.Time { return obtained.Add(300 * time.Second) }
		t.Cleanup(func() {
			timeNowForRA = origWall
			monoNowForRA = origMono
		})
		pfx := &config.RAPrefix{
			Prefix: "2606:4700:900d::/64", OnLink: true, Autonomous: true,
			Delegated: true, ValidLifetime: 7200, PreferredLife: 3600, PreferredLifeSet: true,
			ValidExpiresAt: validExp.UnixNano(), PreferredExpiresAt: prefExp.UnixNano(),
		}
		valid, pref, present := wirePIO15057(t, pfx)
		if !present || valid != 6900 || pref != 3300 {
			t.Fatalf("legacy caller got present=%v valid=%d pref=%d, want true/6900/3300", present, valid, pref)
		}
	})

	t.Run("wall-only clock fallback when now lacks monotonic reading", func(t *testing.T) {
		origWall := timeNowForRA
		origMono := monoNowForRA
		monoNowForRA = nil
		wallNow := time.Unix(0, obtained.UnixNano()+int64(300*time.Second))
		timeNowForRA = func() time.Time { return wallNow }
		t.Cleanup(func() {
			timeNowForRA = origWall
			monoNowForRA = origMono
		})
		pfx := &config.RAPrefix{
			Prefix: "2606:4700:900d::/64", OnLink: true, Autonomous: true,
			Delegated: true, ValidLifetime: 7200, PreferredLife: 3600, PreferredLifeSet: true,
			ValidExpiresAt: validExp.UnixNano(), PreferredExpiresAt: prefExp.UnixNano(),
			ValidExpiresAtMono: validMono, PreferredExpiresAtMono: prefMono,
			ValidExpiresAtMonoSet: true, PreferredExpiresAtMonoSet: true,
		}
		valid, pref, present := wirePIO15057(t, pfx)
		if !present || valid != 6900 || pref != 3300 {
			t.Fatalf("wall-only fallback got present=%v valid=%d pref=%d, want true/6900/3300", present, valid, pref)
		}

		// Mono-only prefix (wallNano==0) under wall-only clock must fail closed.
		monoOnly := &config.RAPrefix{
			Prefix: "2606:4700:900d::/64", OnLink: true, Autonomous: true,
			Delegated: true, ValidLifetime: 7200, PreferredLife: 3600, PreferredLifeSet: true,
			ValidExpiresAtMono: validMono, ValidExpiresAtMonoSet: true,
		}
		if _, _, present := wirePIO15057(t, monoOnly); present {
			t.Fatal("mono-only prefix with wallNano=0 under wall-only clock should fail closed (omitted)")
		}
	})

	t.Run("subMonoSaturating never wraps signed int64 overflow", func(t *testing.T) {
		if got := subMonoSaturating(math.MinInt64, 1); got != math.MinInt64 {
			t.Fatalf("subMonoSaturating(MinInt64, 1) = %d, want MinInt64", got)
		}
		if got := subMonoSaturating(-2, math.MaxInt64); got != math.MinInt64 {
			t.Fatalf("subMonoSaturating(-2, MaxInt64) = %d, want MinInt64", got)
		}
		if got := subMonoSaturating(math.MaxInt64, -1); got != math.MaxInt64 {
			t.Fatalf("subMonoSaturating(MaxInt64, -1) = %d, want MaxInt64", got)
		}
		if got := subMonoSaturating(100, 100); got != 0 {
			t.Fatalf("subMonoSaturating(100, 100) = %d, want 0", got)
		}
	})
}

// TestConfigEqual_19523_MonotonicExpiryIdentity proves that a renewal moving
// only the monotonic deadline (e.g., after a backward wall step where the new
// wall UnixNano collides with the prior expiry) is treated as unequal so Apply
// updates the sender, identical monotonic expiries stay equal, and stale *Mono
// values are ignored when *MonoSet is false.
func TestConfigEqual_19523_MonotonicExpiryIdentity(t *testing.T) {
	mk := func(ve, pe, vm, pm int64, vms, pms bool) *config.RAInterfaceConfig {
		return &config.RAInterfaceConfig{
			Interface: "trust0",
			Prefixes: []*config.RAPrefix{{
				Prefix: "2001:db8::/64", OnLink: true, Autonomous: true,
				Delegated: true, ValidLifetime: 7200, PreferredLife: 3600, PreferredLifeSet: true,
				ValidExpiresAt: ve, PreferredExpiresAt: pe,
				ValidExpiresAtMono: vm, PreferredExpiresAtMono: pm,
				ValidExpiresAtMonoSet: vms, PreferredExpiresAtMonoSet: pms,
			}},
		}
	}

	if !configEqual(mk(100, 50, 1000, 500, true, true), mk(100, 50, 1000, 500, true, true)) {
		t.Error("identical wall+monotonic expiries reported unequal")
	}
	if !configEqual(mk(100, 50, 0, 0, false, false), mk(100, 50, 9999, 8888, false, false)) {
		t.Error("stale monotonic int64 values with *MonoSet=false reported unequal")
	}
	if configEqual(mk(100, 50, 1000, 500, true, true), mk(100, 50, 2000, 500, true, true)) {
		t.Error("different ValidExpiresAtMono with identical wall UnixNano reported equal; renewal after backward wall step would be skipped")
	}
	if configEqual(mk(100, 50, 1000, 500, true, true), mk(100, 50, 1000, 600, true, true)) {
		t.Error("different PreferredExpiresAtMono with identical wall UnixNano reported equal")
	}
	if configEqual(mk(100, 50, 0, 0, false, false), mk(100, 50, 0, 0, true, false)) {
		t.Error("ValidExpiresAtMonoSet transition reported equal")
	}
	if configEqual(mk(100, 50, 1000, 0, true, false), mk(100, 50, 1000, 0, true, true)) {
		t.Error("PreferredExpiresAtMonoSet transition reported equal")
	}
}

// TestManagerApply_19523_WallStepAndRenewalEndToEnd drives ra.Manager.Apply
// over the fake ndpConn seam across a forward +24h wall step, a backward -24h
// wall step, and a T1 renewal whose wall UnixNano collides with the original
// expiry (proving the sender updates to the renewed monotonic deadline).
func TestManagerApply_19523_WallStepAndRenewalEndToEnd(t *testing.T) {
	t0 := time.Now()
	m0, ok := config.MonotonicExpiryNanos(t0)
	if !ok {
		t.Fatal("time.Now() missing monotonic reading")
	}

	var wallNano atomic.Int64
	var monoNano atomic.Int64
	wallNano.Store(t0.UnixNano())
	monoNano.Store(m0)

	origWall := timeNowForRA
	origMono := monoNowForRA
	timeNowForRA = func() time.Time { return time.Unix(0, wallNano.Load()) }
	monoNowForRA = func() (int64, bool) { return monoNano.Load(), true }
	t.Cleanup(func() {
		timeNowForRA = origWall
		monoNowForRA = origMono
	})

	rec, restoreListen := InstallFakeListenForTesting()
	m := New()
	t.Cleanup(func() {
		_ = m.Clear()
		restoreListen()
	})

	initialValidWall := t0.Add(7200 * time.Second).UnixNano()
	initialPrefWall := t0.Add(3600 * time.Second).UnixNano()
	initialValidMono := m0 + int64(7200*time.Second)
	initialPrefMono := m0 + int64(3600*time.Second)

	mkCfg := func(vw, pw, vm, pm int64) []*config.RAInterfaceConfig {
		return []*config.RAInterfaceConfig{{
			Interface: "lo",
			Prefixes: []*config.RAPrefix{{
				Prefix: "2606:4700:1000::/64", OnLink: true, Autonomous: true,
				Delegated: true, ValidLifetime: 7200, PreferredLife: 3600, PreferredLifeSet: true,
				ValidExpiresAt: vw, PreferredExpiresAt: pw,
				ValidExpiresAtMono: vm, PreferredExpiresAtMono: pm,
				ValidExpiresAtMonoSet: true, PreferredExpiresAtMonoSet: true,
			}},
		}}
	}

	// Step wall clock forward +24h (while monotonic advanced only 60s) before Apply.
	wallNano.Store(t0.UnixNano() + int64(60*time.Second+24*time.Hour))
	monoNano.Store(m0 + int64(60*time.Second))

	if err := m.Apply(mkCfg(initialValidWall, initialPrefWall, initialValidMono, initialPrefMono)); err != nil {
		t.Fatalf("Apply after +24h wall step: %v", err)
	}
	ras := rec.WaitWrites("lo", startupBurstCount, 2*time.Second)
	if len(ras) < startupBurstCount {
		t.Fatalf("startup RAs = %d, want >= %d", len(ras), startupBurstCount)
	}
	pi, ok := findWirePIO19266(ras[0], "2606:4700:1000::/64")
	if !ok {
		t.Fatal("PIO omitted on wire after +24h wall step")
	}
	if pi.ValidLifetime != 7140*time.Second || pi.PreferredLifetime != 3540*time.Second {
		t.Fatalf("wire PIO after +24h wall step = valid %v / pref %v, want 7140s/3540s",
			pi.ValidLifetime, pi.PreferredLifetime)
	}

	// Step wall clock backward -24h (while monotonic advanced to 120s) and
	// verify the live sender emits strictly monotonic 7080s/3480s without
	// inflating lifetimes.
	wallNano.Store(t0.UnixNano() + int64(120*time.Second-24*time.Hour))
	monoNano.Store(m0 + int64(120*time.Second))
	m.mu.Lock()
	liveSender := m.senders["lo"]
	m.mu.Unlock()
	if liveSender == nil {
		t.Fatal("missing live sender for lo")
	}
	backRA := liveSender.buildRA()
	piBack, ok := findWirePIO19266(backRA, "2606:4700:1000::/64")
	if !ok {
		t.Fatal("PIO missing after -24h wall step")
	}
	if piBack.ValidLifetime != 7080*time.Second || piBack.PreferredLifetime != 3480*time.Second {
		t.Fatalf("wire PIO after -24h wall step = valid %v / pref %v, want 7080s/3480s",
			piBack.ValidLifetime, piBack.PreferredLifetime)
	}

	// Simulate T1 renewal at mono = m0 + 3600s after a -3600s wall-clock step
	// so the renewed wall expiry equals initialValidWall/initialPrefWall while
	// the monotonic expiry advances by +3600s.
	monoNano.Store(m0 + int64(3600*time.Second))
	wallNano.Store(t0.UnixNano())
	rec.Reset()

	renewedCfg := mkCfg(
		initialValidWall,
		initialPrefWall,
		initialValidMono+int64(3600*time.Second),
		initialPrefMono+int64(3600*time.Second),
	)
	if err := m.Apply(renewedCfg); err != nil {
		t.Fatalf("Apply renewed config: %v", err)
	}
	renewRAs := rec.WaitWrites("lo", startupBurstCount, 2*time.Second)
	if len(renewRAs) < startupBurstCount {
		t.Fatalf("renewed RAs = %d, want >= %d (Apply skipped sender update when only monotonic expiry moved)",
			len(renewRAs), startupBurstCount)
	}
	pi2, ok := findWirePIO19266(renewRAs[0], "2606:4700:1000::/64")
	if !ok {
		t.Fatal("renewed PIO missing on wire")
	}
	if pi2.ValidLifetime != 7200*time.Second || pi2.PreferredLifetime != 3600*time.Second {
		t.Fatalf("renewed wire PIO = valid %v / pref %v, want 7200s/3600s",
			pi2.ValidLifetime, pi2.PreferredLifetime)
	}
}
