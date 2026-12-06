package ipmon

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/rpm"
)

func waitCondition19280(t *testing.T, limit time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out after %v: %s", limit, msg)
}

func waitIdleWaitHour19280(t *testing.T, e *Engine) {
	t.Helper()
	waitCondition19280(t, 2*time.Second, func() bool {
		if e.loop.Dirty() {
			return false
		}
		e.mu.Lock()
		wake := e.nextWakeLocked(e.now())
		e.mu.Unlock()
		return wake == time.Hour
	}, "engine did not converge to 1-hour idle wake")
	// Give run() time to finish nextWakeLocked, call timer.Reset(time.Hour),
	// and park in select on e.kick / timer.C / e.stop.
	time.Sleep(30 * time.Millisecond)
}

func holdDownPolicyConfig19280(holdSecs int) *config.IPMonitoringConfig {
	cfg := testPolicyConfig()
	cfg.Policies["wan-failover"].HoldDownSecs = holdSecs
	return cfg
}

// TestHoldDownWakeOnHandleTransition19280 is the #19280 regression for the
// live run() loop: after failure actuation converges and run() parks on its
// 1-hour idle timer, HandleTransition("pass") newly arming pendingRecoveryAt
// must wake run() to re-arm its timer for the hold-down deadline — without
// marking the overlay dirty / actuating prematurely before hold-down expires.
func TestHoldDownWakeOnHandleTransition19280(t *testing.T) {
	t.Parallel()

	var (
		actuations atomic.Int32
		mu         sync.Mutex
		actTimes   []time.Time
	)
	e := New(func(context.Context) bool {
		actuations.Add(1)
		mu.Lock()
		actTimes = append(actTimes, time.Now())
		mu.Unlock()
		return true
	})
	e.debounce = 10 * time.Millisecond
	e.throttle = 10 * time.Millisecond
	e.Apply(holdDownPolicyConfig19280(1), passResults())
	e.Start()
	defer e.Stop()

	// Drive policy to FAIL and let failover actuation converge into idle 1h park.
	e.HandleTransition(transition("WAN", "wan-a", "fail", passResults()))
	waitCondition19280(t, 2*time.Second, func() bool {
		return actuations.Load() == 1 && e.RoutesApplied() == 2
	}, "failover actuation did not converge")
	waitIdleWaitHour19280(t, e)
	if got := actuations.Load(); got != 1 {
		t.Fatalf("setup: actuations = %d after convergence, want 1", got)
	}

	// Probe recovers: arms 1s hold-down without changing overlay.
	e.HandleTransition(transition("WAN", "wan-a", "pass", passResults()))
	st := e.Status()
	if len(st) != 1 || !st[0].Failed || st[0].PendingRecoveryAt.IsZero() {
		t.Fatalf("after recovery transition: status = %+v, want Failed=true with non-zero PendingRecoveryAt", st)
	}
	pendingAt := st[0].PendingRecoveryAt
	if e.loop.Dirty() {
		t.Fatal("arming hold-down must not mark the coalesce loop dirty")
	}

	// Must NOT prematurely actuate or withdraw routes during hold-down.
	time.Sleep(300 * time.Millisecond)
	if got := actuations.Load(); got != 1 {
		t.Fatalf("premature actuation during hold-down: actuations = %d, want 1", got)
	}
	if got := e.RoutesApplied(); got != 2 {
		t.Fatalf("RoutesApplied = %d during hold-down, want 2", got)
	}
	if len(e.ActiveOverlay()) != 2 || !e.Status()[0].Failed {
		t.Fatalf("failover overlay withdrawn before hold-down expiry: overlay=%+v status=%+v", e.ActiveOverlay(), e.Status())
	}

	// Must wake at hold-down expiry (~1s), NOT stay parked for 1 hour.
	waitCondition19280(t, 3*time.Second, func() bool {
		return actuations.Load() == 2 && e.RoutesApplied() == 0 && !e.Status()[0].Failed
	}, "recovery hold-down did not wake run() to withdraw failover routes")

	mu.Lock()
	recoveryActuateAt := actTimes[1]
	mu.Unlock()
	if recoveryActuateAt.Before(pendingAt) {
		t.Fatalf("recovery actuated at %v before pendingRecoveryAt %v", recoveryActuateAt, pendingAt)
	}
	st = e.Status()
	if !st[0].PendingRecoveryAt.IsZero() || st[0].Transitions != 2 {
		t.Fatalf("post-recovery status = %+v, want zero PendingRecoveryAt and Transitions=2", st[0])
	}
	if got := e.ActiveOverlay(); got != nil {
		t.Fatalf("ActiveOverlay = %+v after recovery, want nil", got)
	}

	// Loop must stay quiescent after withdrawal converges.
	time.Sleep(60 * time.Millisecond)
	if got := actuations.Load(); got != 2 {
		t.Fatalf("actuations = %d after recovery convergence, want quiescent 2", got)
	}
}

// TestHoldDownWakeOnApplyAndApplyVersioned19280 verifies that newly arming
// pendingRecoveryAt via seeded passing results in Apply or ApplyVersioned wakes
// the live run() loop from its 1-hour idle timer without premature actuation.
func TestHoldDownWakeOnApplyAndApplyVersioned19280(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name      string
		versioned bool
	}{
		{name: "Apply", versioned: false},
		{name: "ApplyVersioned", versioned: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var (
				actuations atomic.Int32
				mu         sync.Mutex
				actTimes   []time.Time
			)
			e := New(func(context.Context) bool {
				actuations.Add(1)
				mu.Lock()
				actTimes = append(actTimes, time.Now())
				mu.Unlock()
				return true
			})
			e.debounce = 10 * time.Millisecond
			e.throttle = 10 * time.Millisecond

			cfg := holdDownPolicyConfig19280(1)
			if tc.versioned {
				e.ApplyVersioned(cfg, passResults(), 1)
			} else {
				e.Apply(cfg, passResults())
			}
			e.Start()
			defer e.Stop()

			failTr := transition("WAN", "wan-a", "fail", passResults())
			if tc.versioned {
				failTr.Generation = 2
			}
			e.HandleTransition(failTr)
			waitCondition19280(t, 2*time.Second, func() bool {
				return actuations.Load() == 1 && e.RoutesApplied() == 2
			}, "failover actuation did not converge")
			waitIdleWaitHour19280(t, e)

			// Seed passing results via Apply / ApplyVersioned to newly arm hold-down.
			if tc.versioned {
				e.ApplyVersioned(holdDownPolicyConfig19280(1), passResults(), 3)
			} else {
				e.Apply(holdDownPolicyConfig19280(1), passResults())
			}

			st := e.Status()
			if len(st) != 1 || !st[0].Failed || st[0].PendingRecoveryAt.IsZero() {
				t.Fatalf("after %s with passing seed: status = %+v, want Failed=true with PendingRecoveryAt", tc.name, st)
			}
			pendingAt := st[0].PendingRecoveryAt
			if e.loop.Dirty() {
				t.Fatalf("%s arming hold-down must not mark loop dirty", tc.name)
			}

			// Verify no premature actuation before hold-down expires.
			time.Sleep(300 * time.Millisecond)
			if got := actuations.Load(); got != 1 {
				t.Fatalf("premature actuation during hold-down after %s: actuations = %d, want 1", tc.name, got)
			}
			if got := e.RoutesApplied(); got != 2 {
				t.Fatalf("RoutesApplied = %d during hold-down after %s, want 2", got, tc.name)
			}

			// Must wake and withdraw at hold-down expiry.
			waitCondition19280(t, 3*time.Second, func() bool {
				return actuations.Load() == 2 && e.RoutesApplied() == 0 && !e.Status()[0].Failed
			}, tc.name+" did not wake run() to recover at hold-down expiry")

			mu.Lock()
			recoveryActuateAt := actTimes[1]
			mu.Unlock()
			if recoveryActuateAt.Before(pendingAt) {
				t.Fatalf("%s recovery actuated at %v before pendingRecoveryAt %v", tc.name, recoveryActuateAt, pendingAt)
			}
			if got := e.ActiveOverlay(); got != nil {
				t.Fatalf("ActiveOverlay = %+v after recovery, want nil", got)
			}
		})
	}
}

// TestHoldDownRefailCancelsRecoveryLiveLoop19280 verifies that a re-failure
// during an armed hold-down cancels pendingRecoveryAt and keeps failover routes
// active past the original deadline, and a subsequent pass re-arms and recovers.
func TestHoldDownRefailCancelsRecoveryLiveLoop19280(t *testing.T) {
	t.Parallel()

	var actuations atomic.Int32
	e := New(func(context.Context) bool {
		actuations.Add(1)
		return true
	})
	e.debounce = 10 * time.Millisecond
	e.throttle = 10 * time.Millisecond
	e.Apply(holdDownPolicyConfig19280(1), passResults())
	e.Start()
	defer e.Stop()

	e.HandleTransition(transition("WAN", "wan-a", "fail", passResults()))
	waitCondition19280(t, 2*time.Second, func() bool {
		return actuations.Load() == 1 && e.RoutesApplied() == 2
	}, "failover actuation did not converge")
	waitIdleWaitHour19280(t, e)

	// Pass arms hold-down; re-fail before expiry cancels it.
	e.HandleTransition(transition("WAN", "wan-a", "pass", passResults()))
	if e.Status()[0].PendingRecoveryAt.IsZero() {
		t.Fatal("expected PendingRecoveryAt to be armed")
	}
	time.Sleep(250 * time.Millisecond)
	e.HandleTransition(transition("WAN", "wan-a", "fail", passResults()))
	if !e.Status()[0].PendingRecoveryAt.IsZero() {
		t.Fatal("re-failure did not cancel PendingRecoveryAt")
	}

	// Wait past the original 1s hold-down deadline: failover must stay active
	// with zero withdrawal actuations.
	time.Sleep(1100 * time.Millisecond)
	if got := actuations.Load(); got != 1 {
		t.Fatalf("actuations = %d after cancelled hold-down, want 1", got)
	}
	if !e.Status()[0].Failed || e.RoutesApplied() != 2 || len(e.ActiveOverlay()) != 2 {
		t.Fatalf("failover did not stay active after re-failure: status=%+v applied=%d overlay=%+v",
			e.Status(), e.RoutesApplied(), e.ActiveOverlay())
	}

	// Recover again and confirm run() wakes at the new hold-down expiry.
	e.HandleTransition(transition("WAN", "wan-a", "pass", passResults()))
	if e.Status()[0].PendingRecoveryAt.IsZero() {
		t.Fatal("expected PendingRecoveryAt to be re-armed on second pass")
	}
	waitCondition19280(t, 3*time.Second, func() bool {
		return actuations.Load() == 2 && e.RoutesApplied() == 0 && !e.Status()[0].Failed
	}, "second recovery hold-down did not wake run()")
}

// TestHoldDownStaggeredMultiplePoliciesLiveLoop19280 verifies that with two
// policies having staggered hold-down deadlines — where the LONGER deadline is
// armed first and the SHORTER deadline is armed second — run() wakes at the
// earliest deadline first (withdrawing only that policy's route) and then wakes
// again at the second deadline.
func TestHoldDownStaggeredMultiplePoliciesLiveLoop19280(t *testing.T) {
	t.Parallel()

	cfg := &config.IPMonitoringConfig{Policies: map[string]*config.IPMonitoringPolicy{
		"pol-slow": {
			Name:          "pol-slow",
			MatchRPMProbe: "P-SLOW",
			HoldDownSecs:  3,
			PreferredRoutes: []*config.PreferredRoute{
				{Destination: "198.51.100.0/24", NextHop: "10.0.0.2", PreferredMetric: 10},
			},
		},
		"pol-fast": {
			Name:          "pol-fast",
			MatchRPMProbe: "P-FAST",
			HoldDownSecs:  1,
			PreferredRoutes: []*config.PreferredRoute{
				{Destination: "192.0.2.0/24", NextHop: "10.0.0.1", PreferredMetric: 10},
			},
		},
	}}
	mkResults := func(slow, fast string) []*rpm.ProbeResult {
		return []*rpm.ProbeResult{
			{ProbeName: "P-SLOW", TestName: "t", LastStatus: slow},
			{ProbeName: "P-FAST", TestName: "t", LastStatus: fast},
		}
	}

	var (
		mu       sync.Mutex
		actTimes []time.Time
	)
	e := New(func(context.Context) bool {
		mu.Lock()
		actTimes = append(actTimes, time.Now())
		mu.Unlock()
		return true
	})
	e.debounce = 10 * time.Millisecond
	e.throttle = 10 * time.Millisecond
	e.Apply(cfg, mkResults("pass", "pass"))
	e.Start()
	defer e.Stop()

	// Fail both policies and converge to 1h idle wait.
	e.HandleTransition(rpm.Transition{
		ProbeName: "P-SLOW", TestName: "t", Status: "fail",
		Results: mkResults("fail", "fail"),
	})
	waitCondition19280(t, 2*time.Second, func() bool {
		return e.RoutesApplied() == 2
	}, "both failover routes did not converge")
	waitIdleWaitHour19280(t, e)

	// Arm the LONGER (3s) hold-down first -> wakes run() from 1h to ~3s.
	e.HandleTransition(rpm.Transition{
		ProbeName: "P-SLOW", TestName: "t", Status: "pass",
		Results: mkResults("pass", "fail"),
	})
	// Sleep briefly so run() processes the 3s wake and resets timer to ~3s.
	time.Sleep(100 * time.Millisecond)

	// Now arm the SHORTER (1s) hold-down -> must wake run() again and shorten
	// its timer from ~3s to ~1s.
	e.HandleTransition(rpm.Transition{
		ProbeName: "P-FAST", TestName: "t", Status: "pass",
		Results: mkResults("pass", "pass"),
	})

	byName := func() map[string]PolicyStatus {
		m := make(map[string]PolicyStatus)
		for _, ps := range e.Status() {
			m[ps.Name] = ps
		}
		return m
	}
	st := byName()
	if st["pol-slow"].PendingRecoveryAt.IsZero() || st["pol-fast"].PendingRecoveryAt.IsZero() {
		t.Fatalf("expected both policies armed for recovery: %+v", st)
	}
	slowPendingAt := st["pol-slow"].PendingRecoveryAt

	// First deadline: pol-fast recovers while pol-slow is still FAILED.
	waitCondition19280(t, 2200*time.Millisecond, func() bool {
		return e.RoutesApplied() == 1
	}, "pol-fast did not recover at the earlier 1s hold-down deadline")

	st = byName()
	if st["pol-fast"].Failed {
		t.Fatalf("pol-fast still Failed after its 1s hold-down: %+v", st["pol-fast"])
	}
	if !st["pol-slow"].Failed || st["pol-slow"].PendingRecoveryAt.IsZero() {
		t.Fatalf("pol-slow recovered too early (should wait for 3s deadline): %+v", st["pol-slow"])
	}
	overlay := e.ActiveOverlay()
	if len(overlay) != 1 || overlay[0].Policy != "pol-slow" || overlay[0].Destination != "198.51.100.0/24" {
		t.Fatalf("intermediate overlay = %+v, want only pol-slow", overlay)
	}

	// Second deadline: pol-slow recovers at its 3s deadline.
	waitCondition19280(t, 4*time.Second, func() bool {
		return e.RoutesApplied() == 0 && !byName()["pol-slow"].Failed
	}, "pol-slow did not recover at its 3s hold-down deadline")

	mu.Lock()
	lastActuateAt := actTimes[len(actTimes)-1]
	mu.Unlock()
	if lastActuateAt.Before(slowPendingAt) {
		t.Fatalf("pol-slow recovery actuated at %v before its PendingRecoveryAt %v", lastActuateAt, slowPendingAt)
	}
	if got := e.ActiveOverlay(); got != nil {
		t.Fatalf("ActiveOverlay = %+v after both policies recovered, want nil", got)
	}
}

// TestHoldDownRecomputeShortenLiveLoop19280 verifies that shortening a running
// hold-down via Apply wakes the live run() loop to recover at the shortened
// deadline without premature actuation.
func TestHoldDownRecomputeShortenLiveLoop19280(t *testing.T) {
	t.Parallel()

	var actuations atomic.Int32
	e := New(func(context.Context) bool {
		actuations.Add(1)
		return true
	})
	e.debounce = 10 * time.Millisecond
	e.throttle = 10 * time.Millisecond
	e.Apply(holdDownPolicyConfig19280(60), passResults())
	e.Start()
	defer e.Stop()

	e.HandleTransition(transition("WAN", "wan-a", "fail", passResults()))
	waitCondition19280(t, 2*time.Second, func() bool {
		return actuations.Load() == 1 && e.RoutesApplied() == 2
	}, "failover actuation did not converge")
	waitIdleWaitHour19280(t, e)

	// Arm 60s hold-down.
	e.HandleTransition(transition("WAN", "wan-a", "pass", passResults()))
	time.Sleep(100 * time.Millisecond)
	if !e.Status()[0].Failed || actuations.Load() != 1 {
		t.Fatalf("unexpected early recovery under 60s hold-down: status=%+v actuations=%d", e.Status(), actuations.Load())
	}

	// Shorten hold-down to 1s (~900ms remaining); run() must wake and recover
	// around the 1s mark rather than waiting 60s.
	e.Apply(holdDownPolicyConfig19280(1), passResults())
	if e.loop.Dirty() {
		t.Fatal("shortening to a still-future hold-down must not mark loop dirty")
	}
	time.Sleep(200 * time.Millisecond)
	if actuations.Load() != 1 || !e.Status()[0].Failed {
		t.Fatalf("premature actuation after shortening hold-down: actuations=%d status=%+v", actuations.Load(), e.Status())
	}

	waitCondition19280(t, 3*time.Second, func() bool {
		return actuations.Load() == 2 && e.RoutesApplied() == 0 && !e.Status()[0].Failed
	}, "shortened hold-down did not wake run() at the new 1s deadline")
}

// TestHoldDownStandbyPublishDisabledLiveLoop19280 verifies that while the HA
// publish gate is disabled (standby), hold-down recovery still wakes run() and
// clears st.failed at expiry so a subsequent HA takeover does not inject stale
// failover routes.
func TestHoldDownStandbyPublishDisabledLiveLoop19280(t *testing.T) {
	t.Parallel()

	var actuations atomic.Int32
	e := New(func(context.Context) bool {
		actuations.Add(1)
		return true
	})
	e.debounce = 10 * time.Millisecond
	e.throttle = 10 * time.Millisecond
	e.SetPublishEnabled(false)
	e.Apply(holdDownPolicyConfig19280(1), passResults())
	e.Start()
	defer e.Stop()

	e.HandleTransition(transition("WAN", "wan-a", "fail", passResults()))
	waitCondition19280(t, 2*time.Second, func() bool {
		return actuations.Load() >= 1 && !e.loop.Dirty()
	}, "standby failure actuation did not converge")
	waitIdleWaitHour19280(t, e)
	if got := e.ActiveOverlay(); got != nil {
		t.Fatalf("standby ActiveOverlay = %+v, want nil", got)
	}

	e.HandleTransition(transition("WAN", "wan-a", "pass", passResults()))
	if st := e.Status(); len(st) != 1 || !st[0].Failed || st[0].PendingRecoveryAt.IsZero() {
		t.Fatalf("standby status after pass = %+v, want Failed=true with PendingRecoveryAt", st)
	}

	waitCondition19280(t, 3*time.Second, func() bool {
		return !e.Status()[0].Failed && e.Status()[0].PendingRecoveryAt.IsZero()
	}, "standby hold-down did not wake run() to clear Failed state at expiry")

	// Takeover after hold-down expiry must see clean baseline (no stale failover).
	e.SetPublishEnabled(true)
	if got := e.ActiveOverlay(); got != nil {
		t.Fatalf("ActiveOverlay after post-recovery takeover = %+v, want nil", got)
	}
}

// TestNextWakeLockedEdgeCases19280 pins nextWakeLocked boundary calculations
// and HoldDownSecs == 0 immediate recovery semantics.
func TestNextWakeLockedEdgeCases19280(t *testing.T) {
	t.Parallel()

	e, clock := newTestEngine(nil)
	e.debounce = 100 * time.Millisecond
	e.throttle = 10 * time.Millisecond
	e.loop.SetTimings(e.debounce, e.throttle)
	e.loop.SetClock(clock.Now)

	cfg := &config.IPMonitoringConfig{Policies: map[string]*config.IPMonitoringPolicy{
		"p1": {Name: "p1", MatchRPMProbe: "P1", HoldDownSecs: 10},
		"p2": {Name: "p2", MatchRPMProbe: "P2", HoldDownSecs: 3},
		"p0": {Name: "p0", MatchRPMProbe: "P0", HoldDownSecs: 0},
	}}
	e.Apply(cfg, []*rpm.ProbeResult{
		{ProbeName: "P1", TestName: "t", LastStatus: "pass"},
		{ProbeName: "P2", TestName: "t", LastStatus: "pass"},
		{ProbeName: "P0", TestName: "t", LastStatus: "pass"},
	})

	e.mu.Lock()
	now := e.now()
	if got := e.nextWakeLocked(now); got != time.Hour {
		e.mu.Unlock()
		t.Fatalf("idle nextWakeLocked = %v, want 1h", got)
	}

	// Past deadline (pendingRecoveryAt < now) clamps to 1ms.
	e.policies["p1"].pendingRecoveryAt = now.Add(-5 * time.Second)
	if got := e.nextWakeLocked(now); got != time.Millisecond {
		e.mu.Unlock()
		t.Fatalf("past-deadline nextWakeLocked = %v, want 1ms", got)
	}

	// Exact deadline (pendingRecoveryAt == now) clamps to 1ms.
	e.policies["p1"].pendingRecoveryAt = now
	if got := e.nextWakeLocked(now); got != time.Millisecond {
		e.mu.Unlock()
		t.Fatalf("exact-deadline nextWakeLocked = %v, want 1ms", got)
	}

	// Sub-millisecond remaining clamps to 1ms.
	e.policies["p1"].pendingRecoveryAt = now.Add(500 * time.Microsecond)
	if got := e.nextWakeLocked(now); got != time.Millisecond {
		e.mu.Unlock()
		t.Fatalf("sub-ms nextWakeLocked = %v, want 1ms", got)
	}

	// Multiple policies: earliest wins regardless of map iteration order.
	e.policies["p1"].pendingRecoveryAt = now.Add(10 * time.Second)
	e.policies["p2"].pendingRecoveryAt = now.Add(3 * time.Second)
	if got := e.nextWakeLocked(now); got != 3*time.Second {
		e.mu.Unlock()
		t.Fatalf("multi-policy nextWakeLocked = %v, want 3s", got)
	}

	// Deadline beyond 1h caps at 1h idle ceiling.
	e.policies["p1"].pendingRecoveryAt = now.Add(2 * time.Hour)
	e.policies["p2"].pendingRecoveryAt = time.Time{}
	if got := e.nextWakeLocked(now); got != time.Hour {
		e.mu.Unlock()
		t.Fatalf(">1h deadline nextWakeLocked = %v, want 1h", got)
	}

	// Dirty loop debounce (100ms) vs hold-down: earlier wins.
	e.loop.Mark()
	e.policies["p1"].pendingRecoveryAt = now.Add(5 * time.Second)
	if got := e.nextWakeLocked(now); got != 100*time.Millisecond {
		e.mu.Unlock()
		t.Fatalf("dirty loop vs 5s hold-down: nextWakeLocked = %v, want 100ms", got)
	}
	e.policies["p1"].pendingRecoveryAt = now.Add(20 * time.Millisecond)
	if got := e.nextWakeLocked(now); got != 20*time.Millisecond {
		e.mu.Unlock()
		t.Fatalf("dirty loop vs 20ms hold-down: nextWakeLocked = %v, want 20ms", got)
	}

	// HoldDownSecs == 0 recovers immediately with changed=true, armedHoldDown=false.
	e.policies["p1"].pendingRecoveryAt = time.Time{}
	e.policies["p0"].failed = true
	changed, armed := e.evaluateLocked(now)
	p0Failed := e.policies["p0"].failed
	p0Pending := e.policies["p0"].pendingRecoveryAt
	e.mu.Unlock()
	if !changed || armed || p0Failed || !p0Pending.IsZero() {
		t.Fatalf("HoldDownSecs==0 recovery: changed=%v armed=%v failed=%v pending=%v, want true/false/false/zero",
			changed, armed, p0Failed, p0Pending)
	}
}
