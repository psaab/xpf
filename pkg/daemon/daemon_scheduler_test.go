package daemon

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/scheduler"
	"golang.org/x/sync/semaphore"
)

func TestPolicySchedulerConfigHashIncludesDailyExclude12822(t *testing.T) {
	ordinary := &config.Config{Schedulers: map[string]*config.SchedulerConfig{
		"daily": {Name: "daily", StartTime: "09:00:00", StopTime: "17:00:00"},
	}}
	excluded := &config.Config{Schedulers: map[string]*config.SchedulerConfig{
		"daily": {Name: "daily", StartTime: "09:00:00", StopTime: "17:00:00", DailyExclude: true},
	}}
	ordinaryHash, ordinarySet := policySchedulerConfigHash(ordinary)
	excludedHash, excludedSet := policySchedulerConfigHash(excluded)
	if !ordinarySet || !excludedSet {
		t.Fatal("both scheduler configs must be represented in the hash")
	}
	if ordinaryHash == excludedHash {
		t.Fatal("adding daily exclude must change the scheduler config hash")
	}
	// The hash must also cover the scheduler-level AllDay flag: toggling
	// `daily all-day` alone forces a re-prime (regression: the DailyExclude
	// line once replaced the AllDay line instead of joining it).
	allDay := &config.Config{Schedulers: map[string]*config.SchedulerConfig{
		"daily": {Name: "daily", Daily: true, AllDay: true},
	}}
	bareDaily := &config.Config{Schedulers: map[string]*config.SchedulerConfig{
		"daily": {Name: "daily", Daily: true},
	}}
	allDayHash, _ := policySchedulerConfigHash(allDay)
	bareHash, _ := policySchedulerConfigHash(bareDaily)
	if allDayHash == bareHash {
		t.Fatal("toggling daily all-day must change the scheduler config hash")
	}
}

// #16010: toggling Unresolvable alone must change the generation hash so
// apply re-primes instead of reusing the previous active state.
func TestPolicySchedulerConfigHashIncludesUnresolvable16010(t *testing.T) {
	mk := func(unresolvable bool) *config.Config {
		return &config.Config{Schedulers: map[string]*config.SchedulerConfig{
			"S": {Name: "S", AllDay: true, StartTime: "09:00:00", StopTime: "17:00:00", Unresolvable: unresolvable},
		}}
	}
	markedHash, markedSet := policySchedulerConfigHash(mk(true))
	plainHash, plainSet := policySchedulerConfigHash(mk(false))
	if !markedSet || !plainSet {
		t.Fatal("both scheduler configs must be represented in the hash")
	}
	if markedHash == plainHash {
		t.Fatal("toggling Unresolvable must change the scheduler config hash (#16010)")
	}
}

func TestStartPolicySchedulerLoopLockedWaitsForDaemonContext(t *testing.T) {
	sched, _ := scheduler.NewPrimed(map[string]*config.SchedulerConfig{
		"always": {Name: "always"},
	}, func(context.Context, map[string]bool) error { return nil }, time.Now())

	d := &Daemon{}
	d.scheduler.Store(sched)
	d.startPolicySchedulerLoopLocked()
	if d.schedulerCancel != nil {
		t.Fatal("scheduler loop started before daemon context was available")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.daemonCtx = ctx
	d.startPolicySchedulerLoopLocked()
	if d.schedulerCancel == nil {
		t.Fatal("scheduler loop did not start after daemon context became available")
	}
	d.schedulerCancel()
}

func TestReconcilePolicySchedulerLockedKeepsByteIdenticalScheduler(t *testing.T) {
	cfg := &config.Config{
		Schedulers: map[string]*config.SchedulerConfig{
			"always": {Name: "always"},
		},
	}
	d := &Daemon{}

	first := d.reconcilePolicySchedulerLocked(cfg)
	if d.scheduler.Load() == nil {
		t.Fatal("scheduler was not created")
	}
	sched := d.scheduler.Load()
	epoch := d.policySchedulerEpoch.Load()

	second := d.reconcilePolicySchedulerLocked(&config.Config{
		Schedulers: map[string]*config.SchedulerConfig{
			"always": {Name: "always"},
		},
	})
	if d.scheduler.Load() != sched {
		t.Fatal("byte-identical scheduler config recreated the scheduler")
	}
	if got := d.policySchedulerEpoch.Load(); got != epoch {
		t.Fatalf("epoch = %d, want unchanged %d", got, epoch)
	}
	if first["always"] != second["always"] {
		t.Fatalf("active state changed across identical reconcile: first=%v second=%v", first, second)
	}
}

func TestCommittedTimeZoneReplacesSchedulerAndAgreesAcrossPeers10949(t *testing.T) {
	now := time.Date(2026, 2, 12, 12, 30, 0, 0, time.UTC) // 04:30 in Los Angeles
	makeConfig := func(zone string) *config.Config {
		return &config.Config{
			System: config.SystemConfig{TimeZone: zone},
			Schedulers: map[string]*config.SchedulerConfig{
				"workhours": {Name: "workhours", StartTime: "04:00:00", StopTime: "05:00:00"},
			},
		}
	}

	zoneA := makeConfig("UTC")
	zoneB := makeConfig("America/Los_Angeles")
	d := &Daemon{}
	if state := d.reconcilePolicySchedulerLockedAt(zoneA, now); state["workhours"] {
		t.Fatal("the scheduler must be inactive at 12:30 UTC under zone A (UTC)")
	}
	old := d.scheduler.Load()
	stateB := d.reconcilePolicySchedulerLockedAt(zoneB, now)
	if d.scheduler.Load() == old {
		t.Fatal("a committed system time-zone change must replace the scheduler generation")
	}
	if !stateB["workhours"] {
		t.Fatal("the new generation did not use zone B: 12:30 UTC is 04:30 in Los Angeles")
	}

	// A peer starting directly from the same committed configuration must
	// derive the same state rather than inherit its own process's TZ history.
	peer := &Daemon{}
	peerState := peer.reconcilePolicySchedulerLockedAt(zoneB, now)
	if !peerState["workhours"] || peerState["workhours"] != stateB["workhours"] {
		t.Fatalf("peer state=%v, zone-change state=%v; peers must agree for committed zone B",
			peerState, stateB)
	}
}

func TestUnsetTimeZoneEvaluatesInUTCAndAgreesAcrossPeers19336(t *testing.T) {
	nyLoc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatalf("LoadLocation(America/New_York): %v", err)
	}
	// Deterministic instants (no wall-clock dependency):
	//   at0930UTC: 04:30 EST in America/New_York (ACTIVE), 09:30 in UTC (INACTIVE)
	//   at0430UTC: 23:30 EST in America/New_York (INACTIVE), 04:30 in UTC (ACTIVE)
	at0930UTC := time.Date(2026, 2, 12, 9, 30, 0, 0, time.UTC)
	at0430UTC := time.Date(2026, 2, 12, 4, 30, 0, 0, time.UTC)
	makeConfig := func(zone string) *config.Config {
		return &config.Config{
			System: config.SystemConfig{TimeZone: zone},
			Schedulers: map[string]*config.SchedulerConfig{
				"workhours": {Name: "workhours", StartTime: "04:00:00", StopTime: "05:00:00"},
			},
		}
	}

	nyCfg := makeConfig("America/New_York")
	unsetCfg := makeConfig("")

	// Unset config must resolve deterministically to time.UTC regardless of
	// the caller's time.Location (simulating process-cached time.Local).
	if loc := policySchedulerLocation(unsetCfg, at0930UTC.In(nyLoc)); loc != time.UTC {
		t.Fatalf("policySchedulerLocation(unset, NY-local) = %v, want time.UTC", loc)
	}
	if loc := policySchedulerLocation(nil, at0930UTC.In(nyLoc)); loc != time.UTC {
		t.Fatalf("policySchedulerLocation(nil, NY-local) = %v, want time.UTC", loc)
	}
	// Whitespace-only is NOT unset: it must still fail closed (#19483/#13919).
	if loc := policySchedulerLocation(makeConfig("   "), at0930UTC.In(nyLoc)); loc != nil {
		t.Fatalf("policySchedulerLocation(whitespace) = %v, want nil (fail closed)", loc)
	}

	// Node 1: started under UTC (time.Local == UTC), commits America/New_York,
	// then deletes system time-zone.
	nodeUTC := &Daemon{}
	if state := nodeUTC.reconcilePolicySchedulerLockedAt(nyCfg, at0930UTC.In(time.UTC)); !state["workhours"] {
		t.Fatal("precondition: workhours must be active at 09:30 UTC (04:30 EST) under America/New_York")
	}
	prevUTC := nodeUTC.scheduler.Load()
	stagedUTC, fcUTC := nodeUTC.policySchedulerActiveStateAndFailClosedForApplyLocked(unsetCfg, at0930UTC.In(time.UTC))
	if fcUTC || stagedUTC["workhours"] {
		t.Fatalf("nodeUTC staged unset at 09:30 UTC = (%v, failClosed=%t), want (inactive, false)", stagedUTC, fcUTC)
	}
	stateUTC := nodeUTC.reconcilePolicySchedulerLockedAt(unsetCfg, at0930UTC.In(time.UTC))
	if nodeUTC.scheduler.Load() == prevUTC {
		t.Fatal("deleting system time-zone must replace the scheduler generation")
	}
	if stateUTC["workhours"] {
		t.Fatal("nodeUTC unset scheduler must be inactive at 09:30 UTC")
	}

	// Node 2: restarted daemon or HA peer whose process-cached time.Local was
	// initialized while /etc/localtime was America/New_York.
	nodeNY := &Daemon{}
	if state := nodeNY.reconcilePolicySchedulerLockedAt(nyCfg, at0930UTC.In(nyLoc)); !state["workhours"] {
		t.Fatal("precondition: nodeNY workhours must be active at 04:30 EST under America/New_York")
	}
	stagedNY, fcNY := nodeNY.policySchedulerActiveStateAndFailClosedForApplyLocked(unsetCfg, at0930UTC.In(nyLoc))
	if fcNY || stagedNY["workhours"] {
		t.Fatalf("nodeNY staged unset at 09:30 UTC (NY-local now) = (%v, failClosed=%t), want (inactive, false)", stagedNY, fcNY)
	}
	stateNY := nodeNY.reconcilePolicySchedulerLockedAt(unsetCfg, at0930UTC.In(nyLoc))
	if stateNY["workhours"] != stateUTC["workhours"] {
		t.Fatalf("HA/restart divergence on unset timezone at 09:30 UTC: nodeNY=%v nodeUTC=%v", stateNY, stateUTC)
	}

	// Fresh peer starting directly on unsetCfg with NY-local time.Now().
	freshNY := &Daemon{}
	freshState := freshNY.reconcilePolicySchedulerLockedAt(unsetCfg, at0930UTC.In(nyLoc))
	if freshState["workhours"] {
		t.Fatalf("fresh peer with NY-local now evaluated unset timezone as active at 09:30 UTC: %v", freshState)
	}

	// Reverse-window positive control at 04:30 UTC (23:30 EST previous day):
	// active in UTC, inactive in America/New_York. Proves both peers genuinely
	// evaluate in UTC rather than failing closed.
	peerUTCAt0430 := &Daemon{}
	peerNYAt0430 := &Daemon{}
	s1, fc1 := peerUTCAt0430.policySchedulerActiveStateAndFailClosedForApplyLocked(unsetCfg, at0430UTC.In(time.UTC))
	s2, fc2 := peerNYAt0430.policySchedulerActiveStateAndFailClosedForApplyLocked(unsetCfg, at0430UTC.In(nyLoc))
	if fc1 || fc2 || !s1["workhours"] || !s2["workhours"] {
		t.Fatalf("positive control staging at 04:30 UTC: utc=(%v,%t) ny=(%v,%t), want both (active, false)", s1, fc1, s2, fc2)
	}
	r1 := peerUTCAt0430.reconcilePolicySchedulerLockedAt(unsetCfg, at0430UTC.In(time.UTC))
	r2 := peerNYAt0430.reconcilePolicySchedulerLockedAt(unsetCfg, at0430UTC.In(nyLoc))
	if !r1["workhours"] || !r2["workhours"] {
		t.Fatalf("positive control reconcile at 04:30 UTC: utc=%v ny=%v, want both active in UTC", r1, r2)
	}

	// #13919 recovery control: deleting an invalid configured timezone recovers
	// from fail-closed into UTC evaluation.
	badCfg := makeConfig("America/Los_Angels")
	rec := &Daemon{}
	if state := rec.reconcilePolicySchedulerLockedAt(badCfg, at0430UTC.In(nyLoc)); state["workhours"] {
		t.Fatal("precondition: invalid timezone must fail closed")
	}
	recStaged, recFC := rec.policySchedulerActiveStateAndFailClosedForApplyLocked(unsetCfg, at0430UTC.In(nyLoc))
	if recFC || !recStaged["workhours"] {
		t.Fatalf("recovery from invalid timezone to unset staged=(%v, failClosed=%t), want (active, false)", recStaged, recFC)
	}
	recState := rec.reconcilePolicySchedulerLockedAt(unsetCfg, at0430UTC.In(nyLoc))
	if !recState["workhours"] {
		t.Fatalf("recovery from invalid timezone to unset reconcile=%v, want active in UTC", recState)
	}

	// Unset ("") -> explicit "UTC" transition stays consistent in UTC.
	utcCfg := makeConfig("UTC")
	utcStaged, utcFC := rec.policySchedulerActiveStateAndFailClosedForApplyLocked(utcCfg, at0430UTC.In(nyLoc))
	if utcFC || !utcStaged["workhours"] {
		t.Fatalf("unset -> UTC staged at 04:30 UTC = (%v, failClosed=%t), want (active, false)", utcStaged, utcFC)
	}
	utcState := rec.reconcilePolicySchedulerLockedAt(utcCfg, at0430UTC.In(nyLoc))
	if !utcState["workhours"] {
		t.Fatalf("unset -> UTC reconcile at 04:30 UTC = %v, want active in UTC", utcState)
	}
}

func TestReconcilePolicySchedulerCarriesFailedRecoveryState(t *testing.T) {
	now := time.Date(2026, 2, 12, 12, 0, 0, 0, time.UTC)
	oldCfg := &config.Config{
		Schedulers: map[string]*config.SchedulerConfig{
			"workhours": {Name: "workhours", StartTime: "09:00:00", StopTime: "17:00:00"},
		},
	}
	newCfg := &config.Config{
		Schedulers: map[string]*config.SchedulerConfig{
			"workhours": {Name: "workhours", AllDay: true},
		},
	}
	old, initial := scheduler.NewPrimed(oldCfg.Schedulers, func(context.Context, map[string]bool) error { return nil }, now)
	if !initial["workhours"] {
		t.Fatal("old scheduler must start with the permit active")
	}
	failErr := errors.New("republish unavailable")
	old.RecordRepublishResult(failErr, now.Add(-6*time.Minute))
	old.RecordRepublishResult(failErr, now)
	if !old.RepublishFailClosed() || !old.RepublishPending() {
		t.Fatal("test setup did not establish a five-minute fail-closed retry streak")
	}

	oldHash, _ := policySchedulerConfigHash(oldCfg)
	d := &Daemon{policySchedulerConfigHash: oldHash}
	d.setDataplane(&policySchedulerApplyTestDP{})
	d.scheduler.Store(old)
	d.recordSchedulerRepublishResult(failErr)

	activeState := d.reconcilePolicySchedulerLockedAt(newCfg, now)
	replacement := d.scheduler.Load()
	if replacement == nil || replacement == old {
		t.Fatal("changed scheduler config did not replace the scheduler")
	}
	if !replacement.RepublishPending() || !replacement.RepublishFailClosed() {
		t.Fatal("scheduler reconciliation cleared the failed recovery streak")
	}
	if activeState["workhours"] || replacement.ActiveState()["workhours"] {
		t.Fatal("scheduler reconciliation exposed an active permit after fail-closed inheritance")
	}
	if !d.SchedulerRepublishFailed() {
		t.Fatal("scheduler replacement cleared the stale-republish metric")
	}
	d.publishInitialPolicySchedulerStateLocked(newCfg, activeState, nil)
	if !replacement.RepublishPending() || !replacement.RepublishFailClosed() ||
		replacement.ActiveState()["workhours"] {
		t.Fatal("nil-result apply did not retain the inherited deny state and bounded retry")
	}
}

// #8660: the property is unchanged — a cancelled context must release a publish
// parked on the apply semaphore — but WHICH context now matters, and that is the
// whole of the fix.
//
// Before #8660 this cell cancelled `d.daemonCtx` and the publish read that
// field. It passed, and it was TRUE OF A CONFIGURATION PRODUCTION NEVER HAS:
// `d.daemonCtx` is the raw parent (`daemon_run.go` says so twice), never
// cancelled in production, and the nil branch fell back to
// `context.Background()`, which is uncancellable too. So the cell verified a
// release path that no running daemon could take, while the path a running
// daemon DID take was unreleasable — green, and silent about the thing that
// mattered.
//
// The publish now takes the scheduler's ctx as a parameter, so this passes the
// cancelled ctx as the TICK would, and the assertion is about the production
// path rather than beside it.
func TestPublishPolicyScheduleStateReleasesOnSuppliedContext8660(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d := &Daemon{
		// Deliberately left uncancelled, and it is the control: if the publish
		// ever reads this field again instead of its parameter, the acquire
		// becomes unreleasable and this cell times out.
		daemonCtx: context.Background(),
		applySem:  semaphore.NewWeighted(1),
	}
	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatalf("acquire semaphore: %v", err)
	}
	defer d.applySem.Release(1)

	done := make(chan struct{})
	go func() {
		d.publishPolicyScheduleState(ctx, 0, map[string]bool{"always": true})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("publishPolicyScheduleState blocked on the apply semaphore " +
			"after its SUPPLIED context was cancelled. The scheduler tick hands " +
			"it the scheduler's ctx precisely so schedulerCancel() releases a " +
			"parked publish; without that, stopPolicySchedulerLoop's " +
			"schedulerWg.Wait() blocks behind a wedged apply and shutdown never " +
			"reaches HA relinquish (#8660)")
	}
}

// #8660 THE OVER-REJECT CONTROL, and it exists because a mutation showed
// nothing else could see it.
//
// Every other #8660 cell asserts that something RELEASES or RETURNS. That
// family is satisfied by a publish which never does its work at all: mutating
// publishPolicyScheduleState to acquire with an already-cancelled context —
// so it always bails at the acquire and never reaches the update — reds NOTHING
// in this package. The cells were pinning "returns fast", not "returns
// correctly", which is the exact distinction between bounding a stall and
// silently dropping the publish.
//
// So this asserts the other direction: with a LIVE context, the publish must
// WAIT for the apply semaphore rather than skip past it. It is the mirror of
// TestPublishPolicyScheduleStateReleasesOnSuppliedContext8660 — that one says a
// cancelled ctx must not block, this one says a live ctx must not proceed
// without the semaphore.
func TestPublishPolicyScheduleStateWaitsWhenItsContextIsLive8660(t *testing.T) {
	d := &Daemon{
		daemonCtx: context.Background(),
		applySem:  semaphore.NewWeighted(1),
	}
	// A wedged apply holds the only permit.
	if err := d.applySem.Acquire(context.Background(), 1); err != nil {
		t.Fatalf("precondition acquire: %v", err)
	}

	done := make(chan struct{})
	go func() {
		// Epoch 1 against the daemon's zero value, so the publish returns at
		// the epoch check IMMEDIATELY after the acquire — which is the point:
		// it proves the acquire happened without needing a store, dataplane and
		// config fixture for work this cell is not about. A matching epoch
		// walks into d.store.ActiveConfig() and nil-derefs on a bare Daemon.
		d.publishPolicyScheduleState(context.Background(), 1, map[string]bool{"always": true})
		close(done)
	}()

	select {
	case <-done:
		t.Fatal("publishPolicyScheduleState returned while the apply semaphore was " +
			"held and its context was LIVE. It must wait for the permit — a " +
			"publish that skips the acquire has silently dropped the enforcement " +
			"snapshot, which is a worse failure than the stall #8660 removes and " +
			"is invisible to every cell that only asserts a prompt return (#8660)")
	case <-time.After(250 * time.Millisecond):
		// Still parked, which is correct. Release so the goroutine can finish.
	}
	d.applySem.Release(1)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("publishPolicyScheduleState did not proceed after the permit was released")
	}
}

// F2 repro: ApplyConfig stages policySchedulerActiveStateForApplyLocked before
// reconcilePolicySchedulerLockedAt carries the stale-republish latch into a
// replacement scheduler. A hash-changed, newly active scheduler must therefore
// still be staged inactive for the full snapshot, rather than enabling a
// scheduled permit while the carried latch is set.
func TestPolicySchedulerApplyStateCarriesFailClosedLatch12273(t *testing.T) {
	now := testPolicySchedulerApplyNow()
	oldCfg := &config.Config{Schedulers: map[string]*config.SchedulerConfig{
		"workhours": {Name: "workhours", StartTime: "09:00:00", StopTime: "17:00:00"},
		"night":     {Name: "night", StartTime: "09:00:00", StopTime: "10:00:00"},
	}}
	newCfg := &config.Config{Schedulers: map[string]*config.SchedulerConfig{
		"workhours": {Name: "workhours", AllDay: true},
		"night":     {Name: "night", StartTime: "09:00:00", StopTime: "10:00:00"},
	}}
	old, oldState := scheduler.NewPrimed(oldCfg.Schedulers,
		func(context.Context, map[string]bool) error { return nil }, now)
	if !oldState["workhours"] || oldState["night"] {
		t.Fatalf("precondition: old workhours should be active and night inactive at %s: %v", now, oldState)
	}
	failErr := errors.New("scheduler snapshot publish failed")
	old.RecordRepublishResult(failErr, now.Add(-6*time.Minute))
	old.RecordRepublishResult(failErr, now)
	if !old.RepublishFailClosed() {
		t.Fatal("precondition: old scheduler did not carry a fail-closed latch")
	}
	if old.ActiveState()["workhours"] {
		t.Fatal("latched old scheduler exposed its formerly active permit as active")
	}

	oldHash, _ := policySchedulerConfigHash(oldCfg)
	d := &Daemon{policySchedulerConfigHash: oldHash}
	d.scheduler.Store(old)

	// This map is staged before ApplyConfig, while the next call is the
	// post-apply scheduler reconciliation. The new all-day workhours schedule
	// would normally be active, but must remain inactive for the latched build.
	staged, failClosed := d.policySchedulerActiveStateAndFailClosedForApplyLocked(newCfg, now)
	if !failClosed {
		t.Fatal("F2 BYPASS: full apply did not stage the carried fail-closed latch")
	}
	if staged["workhours"] || staged["night"] {
		t.Fatalf("F2 BYPASS: full apply staged active scheduler state under carried latch: %v", staged)
	}

	reconciled := d.reconcilePolicySchedulerLockedAt(newCfg, now)
	replacement := d.scheduler.Load()
	if replacement == nil || replacement == old || !replacement.RepublishFailClosed() {
		t.Fatal("post-apply scheduler did not inherit the fail-closed latch")
	}
	if reconciled["workhours"] || reconciled["night"] {
		t.Fatalf("reconciled scheduler state escaped fail-closed posture: %v", reconciled)
	}
}
