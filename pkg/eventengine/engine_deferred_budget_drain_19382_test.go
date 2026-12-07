package eventengine

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/rpm"
)

// parsePolicyFromAuditDesc19382 extracts the policy name from
// remediationDescription ("event-options policy <name>: ...").
func parsePolicyFromAuditDesc19382(desc string) string {
	const prefix = "event-options policy "
	rest, ok := strings.CutPrefix(desc, prefix)
	if !ok {
		return desc
	}
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		return rest[:idx]
	}
	return rest
}

func testFailedEvent19382(testName string) rpm.Event {
	return rpm.Event{
		Name:      "ping_test_failed",
		TestOwner: "owner",
		TestName:  testName,
	}
}

func targetedHostPolicy19382(name, hostName string) *config.EventPolicy {
	return &config.EventPolicy{
		Name:            name,
		Events:          []string{"ping_test_failed"},
		AttributesMatch: []string{fmt.Sprintf("ping_test_failed.test-name matches ^%s$", name)},
		ThenCommands:    []string{"set system host-name " + hostName},
	}
}

func waitCooldownArmed19382(t *testing.T, e *Engine, name string) {
	t.Helper()
	waitFor(t, fmt.Sprintf("cooldown armed for %s", name), func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		rt := e.runtime[name]
		return rt != nil && !rt.lastTrigger().IsZero()
	})
}

func newRecordingEngine19382(t *testing.T, onBeforeCommit func(ctx context.Context, policy string)) (*Engine, *configstore.Store, *atomic.Int64, func() []string) {
	t.Helper()
	s := newStore(t)
	base := time.Unix(1_800_000_000, 0)
	var cur atomic.Int64
	var mu sync.Mutex
	var committed []string

	e := NewWithAuthority(s, func(ctx context.Context, auth configstore.CommitAuthority, comment string) (*config.Config, error) {
		pol := parsePolicyFromAuditDesc19382(comment)
		if onBeforeCommit != nil {
			onBeforeCommit(ctx, pol)
		}
		_, gen, err := s.CompileCandidateGen()
		if err != nil {
			return nil, err
		}
		compiled, err := s.CommitWithDescriptionGenAs(auth, comment, gen)
		if err == nil {
			mu.Lock()
			committed = append(committed, pol)
			mu.Unlock()
		}
		return compiled, err
	})
	t.Cleanup(func() { e.Close() })
	e.nowFn = func() time.Time { return base.Add(time.Duration(cur.Load()) * time.Second) }

	snapshot := func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), committed...)
	}
	return e, s, &cur, snapshot
}

// #19382: when 4 slots are staggered across the rolling minute and 3 additional
// edge-only ping_test_failed policies park in pending.budget, each slot expiry
// must release ONLY the newly freed slot (1 at a time), never dumping all
// parked policies into e.actions and permanently dropping the overflow.
func TestDeferredBudgetDrainStaggeredSlotsNoDrop19382(t *testing.T) {
	e, _, cur, commits := newRecordingEngine19382(t, nil)

	pols := make([]*config.EventPolicy, 0, 7)
	for i := range 7 {
		name := fmt.Sprintf("p%d", i)
		pols = append(pols, targetedHostPolicy19382(name, name))
	}
	applyPolicies9984(e, pols)

	// Fill 4 budget slots at staggered times: T=0, +10s, +20s, +30s.
	for i := range globalActionBudget {
		cur.Store(int64(i * 10))
		e.HandleEvent(testFailedEvent19382(fmt.Sprintf("p%d", i)))
		want := uint64(i + 1)
		waitFor(t, fmt.Sprintf("staggered initial commit %d", i), func() bool {
			return e.Stats().Committed >= want
		})
	}

	// At T=35s, 3 additional edge-only ping_test_failed policies arrive.
	cur.Store(35)
	for i := 4; i < 7; i++ {
		e.HandleEvent(testFailedEvent19382(fmt.Sprintf("p%d", i)))
	}
	waitFor(t, "3 policies parked", func() bool {
		st := e.Stats()
		return st.PendingDeferred == 3 && st.QueueDepth == 0
	})
	if st := e.Stats(); st.Committed != 4 || st.DroppedGlobalBudget != 0 {
		t.Fatalf("after parking: stats=%+v, want Committed=4 DroppedGlobalBudget=0", st)
	}

	// Slot 0 expires at T=60s -> ONLY p4 releases and commits; p5, p6 stay parked.
	cur.Store(60)
	waitFor(t, "p4 commits at T=60s", func() bool {
		return e.Stats().Committed == 5 && e.pending.budgetInFlight.Load() == 0
	})
	if st := e.Stats(); st.PendingDeferred != 2 || st.DroppedGlobalBudget != 0 {
		t.Fatalf("at T=60s: stats=%+v, want PendingDeferred=2 DroppedGlobalBudget=0", st)
	}

	// Slot 1 expires at T=70s -> ONLY p5 releases and commits; p6 stays parked.
	cur.Store(70)
	waitFor(t, "p5 commits at T=70s", func() bool {
		return e.Stats().Committed == 6 && e.pending.budgetInFlight.Load() == 0
	})
	if st := e.Stats(); st.PendingDeferred != 1 || st.DroppedGlobalBudget != 0 {
		t.Fatalf("at T=70s: stats=%+v, want PendingDeferred=1 DroppedGlobalBudget=0", st)
	}

	// Slot 2 expires at T=80s -> p6 releases and commits; queue & pending clear.
	cur.Store(80)
	waitFor(t, "p6 commits at T=80s", func() bool {
		return e.Stats().Committed == 7 && e.pending.budgetInFlight.Load() == 0 && e.Stats().PendingDeferred == 0
	})
	if st := e.Stats(); st.DroppedGlobalBudget != 0 {
		t.Fatalf("at T=80s: DroppedGlobalBudget=%d, want 0 (stats=%+v)", st.DroppedGlobalBudget, st)
	}
	waitFor(t, "wakeAt cleared after drain", func() bool { return e.wakeAtLocked().IsZero() })

	got := commits()
	want := []string{"p0", "p1", "p2", "p3", "p4", "p5", "p6"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("committed order = %v, want %v", got, want)
	}
}

// #19382: when all 4 budget slots expire simultaneously with 6 parked policies,
// wave 1 must release at most 4 (leaving 2 parked without timer spin while wave
// 1 commits), and wave 2 must commit the remaining 2 cleanly with zero drops.
func TestDeferredBudgetDrainSimultaneousWaveBounded19382(t *testing.T) {
	wave1Entered := make(chan struct{})
	wave1Release := make(chan struct{})
	var gateOnce sync.Once
	var releaseOnce sync.Once
	releaseWave1 := func() { releaseOnce.Do(func() { close(wave1Release) }) }
	var checkNum atomic.Int32

	e, _, cur, commits := newRecordingEngine19382(t, nil)
	// Registered AFTER newRecordingEngine19382's e.Close cleanup so LIFO
	// cleanup always unblocks wave1Release before e.Close waits on workers.
	t.Cleanup(releaseWave1)

	// Hold actionWorker inside applyOnce BEFORE reserveGlobalCommit runs on
	// wave 1's first action (attempt #5). That guarantees budgetCount == 0 and
	// budgetInFlight == 4 deterministically while asserting wakeAt == zero.
	e.beforeCandidateCheckFn = func() {
		if checkNum.Add(1) == 5 {
			gateOnce.Do(func() { close(wave1Entered) })
			select {
			case <-wave1Release:
			case <-e.stopCh:
			}
		}
	}

	pols := make([]*config.EventPolicy, 0, 10)
	for i := range 10 {
		name := fmt.Sprintf("p%d", i)
		pols = append(pols, &config.EventPolicy{
			Name:         name,
			Events:       []string{"ping_test_failed"},
			ThenCommands: []string{"set system host-name " + name},
		})
	}
	applyPolicies9984(e, pols)

	// Park worker while HandleEvent admits all 10 deterministically in order.
	e.SetPublishEnabled(false)
	e.HandleEvent(eventFor("ping_test_failed"))
	waitFor(t, "all 10 admitted", func() bool { return e.Stats().QueueDepth >= 9 })
	e.SetPublishEnabled(true)

	waitFor(t, "4 committed and 6 parked", func() bool {
		st := e.Stats()
		return st.Committed == 4 && st.PendingDeferred == 6 && st.QueueDepth == 0
	})
	if st := e.Stats(); st.DroppedGlobalBudget != 0 || st.DeferredBudget != 6 {
		t.Fatalf("initial stats=%+v, want DroppedGlobalBudget=0 DeferredBudget=6", st)
	}

	// All 4 slots expire simultaneously at T=60s.
	cur.Store(60)
	select {
	case <-wave1Entered:
	case <-time.After(waitForTimeout):
		t.Fatalf("timed out waiting for wave 1 action to start (stats=%+v)", e.Stats())
	}

	// While action #5 is held BEFORE reserveGlobalCommit: wave 1 must have
	// released ONLY 4 (leaving 2 parked), budgetCount is deterministically 0,
	// budgetInFlight equals 4, and deferredWorker parks with wakeAt == zero
	// (no zero-length timer spin while wave 1 commits).
	if st := e.Stats(); st.PendingDeferred != 2 {
		t.Fatalf("during wave 1: PendingDeferred=%d, want 2 (over-released parked policies)", st.PendingDeferred)
	}
	if inFlight := e.pending.budgetInFlight.Load(); inFlight != 4 {
		t.Fatalf("during wave 1: budgetInFlight=%d, want 4", inFlight)
	}
	waitFor(t, "deferredWorker parks without spin while wave 1 commits", func() bool {
		return e.wakeAtLocked().IsZero()
	})

	releaseWave1()

	// Wave 1 finishes: 8 committed, 2 still parked, 0 dropped, 0 re-parks.
	waitFor(t, "wave 1 finishes 4 commits", func() bool {
		return e.Stats().Committed == 8 && e.pending.budgetInFlight.Load() == 0
	})
	if st := e.Stats(); st.PendingDeferred != 2 || st.DroppedGlobalBudget != 0 || st.DeferredBudget != 6 {
		t.Fatalf("after wave 1: stats=%+v, want PendingDeferred=2 DroppedGlobalBudget=0 DeferredBudget=6", st)
	}

	// Wave 2 at T=120s: remaining 2 policies commit with zero drops and zero re-parks.
	cur.Store(120)
	waitFor(t, "wave 2 commits remaining 2", func() bool {
		return e.Stats().Committed == 10 && e.pending.budgetInFlight.Load() == 0 && e.Stats().PendingDeferred == 0
	})
	if st := e.Stats(); st.DroppedGlobalBudget != 0 || st.DeferredBudget != 6 {
		t.Fatalf("after wave 2: stats=%+v, want DroppedGlobalBudget=0 DeferredBudget=6", st)
	}
	waitFor(t, "wakeAt cleared after wave 2", func() bool { return e.wakeAtLocked().IsZero() })

	got := commits()
	want := []string{"p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("committed order = %v, want %v", got, want)
	}
}

// #19382: drainBudgetDeferred must rotate parked candidates from e.budgetCursor
// rather than raw policyOrder so lower-index policies cannot starve higher-index
// parked policies across refills.
func TestDeferredBudgetDrainRespectsBudgetCursorFairness19382(t *testing.T) {
	e, _, cur, commits := newRecordingEngine19382(t, nil)

	pols := make([]*config.EventPolicy, 0, 6)
	for i := range 6 {
		name := fmt.Sprintf("p%d", i)
		pols = append(pols, targetedHostPolicy19382(name, name))
	}
	applyPolicies9984(e, pols)

	// Commit p0..p3 at T=0, +10s, +20s, +30s -> budgetCursor == 4.
	// Wait for each policy's armCooldown anchor before advancing cur so p0/p1
	// stamp their exact T=0 / T=10s anchors and are guaranteed past cooldown at T=45s.
	for i := range globalActionBudget {
		name := fmt.Sprintf("p%d", i)
		cur.Store(int64(i * 10))
		e.HandleEvent(testFailedEvent19382(name))
		want := uint64(i + 1)
		waitFor(t, fmt.Sprintf("commit %s", name), func() bool { return e.Stats().Committed >= want })
		waitCooldownArmed19382(t, e, name)
	}

	// At T=45s, p0 and p1 are past their 30s cooldown. Park p0, p1 (low
	// policyOrder 0,1) AND p4, p5 (high policyOrder 4,5) together in pending.budget.
	cur.Store(45)
	for _, name := range []string{"p0", "p1", "p4", "p5"} {
		e.HandleEvent(testFailedEvent19382(name))
	}
	waitFor(t, "4 policies parked", func() bool {
		st := e.Stats()
		return st.PendingDeferred == 4 && st.QueueDepth == 0
	})
	if st := e.Stats(); st.CooldownSuppressed != 0 {
		t.Fatalf("at T=45s: CooldownSuppressed=%d, want 0 (all 4 must be budget-parked)", st.CooldownSuppressed)
	}

	// Release one slot at a time at T=60, 70, 80, 90. With budgetCursor==4,
	// p4 and p5 MUST drain before wrapping around to p0 and p1.
	for idx, sec := range []int64{60, 70, 80, 90} {
		cur.Store(sec)
		wantCommits := uint64(5 + idx)
		waitFor(t, fmt.Sprintf("refill commit at T=%ds", sec), func() bool {
			return e.Stats().Committed == wantCommits && e.pending.budgetInFlight.Load() == 0
		})
	}

	if st := e.Stats(); st.DroppedGlobalBudget != 0 || st.PendingDeferred != 0 {
		t.Fatalf("final stats=%+v, want DroppedGlobalBudget=0 PendingDeferred=0", st)
	}
	got := commits()
	want := []string{"p0", "p1", "p2", "p3", "p4", "p5", "p0", "p1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("fairness order = %v, want %v", got, want)
	}
}

// #19382: if a racing action (here a critical security policy that jumps ahead
// in e.actions) consumes the freed slot before a released budget replay runs,
// runAction must re-park the replay in pending.budget instead of permanently
// dropping it as DroppedGlobalBudget.
func TestDeferredBudgetReplayReParksWhenSlotStolen19382(t *testing.T) {
	e, _, cur, commits := newRecordingEngine19382(t, nil)

	pols := make([]*config.EventPolicy, 0, 7)
	for i := range 5 {
		name := fmt.Sprintf("p%d", i)
		pols = append(pols, targetedHostPolicy19382(name, name))
	}
	pols = append(pols, &config.EventPolicy{
		Name:            "sec-crit",
		Events:          []string{"ping_test_failed"},
		AttributesMatch: []string{"ping_test_failed.test-name matches ^sec-crit$"},
		ThenCommands:    []string{"set security zones security-zone trust description quarantine"},
	})
	blocker := targetedHostPolicy19382("blocker", "blocker")
	pols = append(pols, blocker)
	applyPolicies9984(e, pols)

	// Staggered p0..p3 at T=0, +10s, +20s, +30s.
	for i := range globalActionBudget {
		cur.Store(int64(i * 10))
		e.HandleEvent(testFailedEvent19382(fmt.Sprintf("p%d", i)))
		want := uint64(i + 1)
		waitFor(t, fmt.Sprintf("commit p%d", i), func() bool { return e.Stats().Committed >= want })
	}

	// Park p4 at T=35s.
	cur.Store(35)
	e.HandleEvent(testFailedEvent19382("p4"))
	waitFor(t, "p4 parked", func() bool {
		st := e.Stats()
		return st.PendingDeferred == 1 && st.QueueDepth == 0
	})

	// Park actionWorker inside waitForPublishEnabled on a disposable blocker
	// action so p4 stays inside e.actions when deferredWorker releases it.
	e.SetPublishEnabled(false)
	e.HandleEvent(testFailedEvent19382("blocker"))
	waitFor(t, "actionWorker parked on blocker", func() bool {
		return e.Stats().QueueDepth == 0
	})
	// Drop blocker from live policies so it exits stale (0 budget spent) on resume.
	applyPolicies9984(e, pols[:6])

	cur.Store(60)
	waitFor(t, "p4 released into queue", func() bool {
		return e.Stats().PendingDeferred == 0 && e.Stats().QueueDepth == 1
	})
	if got := e.pending.budgetInFlight.Load(); got != 1 {
		t.Fatalf("budgetInFlight after releasing p4 = %d, want 1", got)
	}

	// Enqueue a critical security action; supersede places it AHEAD of p4.
	e.HandleEvent(testFailedEvent19382("sec-crit"))
	waitFor(t, "sec-crit queued ahead of p4", func() bool {
		return e.Stats().QueueDepth == 2
	})

	// Reopen publication: blocker drops stale, sec-crit takes the single T=60
	// slot, and p4 hits pre-commit denial and MUST re-park rather than drop.
	e.SetPublishEnabled(true)
	waitFor(t, "sec-crit commits and p4 settles", func() bool {
		st := e.Stats()
		return st.Committed == 5 && e.pending.budgetInFlight.Load() == 0 && st.QueueDepth == 0 &&
			(st.PendingDeferred == 1 || st.DroppedGlobalBudget > 0)
	})
	if st := e.Stats(); st.DroppedGlobalBudget != 0 || st.PendingDeferred != 1 {
		t.Fatalf("p4 was dropped instead of re-parked: stats=%+v, want DroppedGlobalBudget=0 PendingDeferred=1", st)
	}

	// Next slot expires at T=70s -> re-parked p4 commits cleanly.
	cur.Store(70)
	waitFor(t, "re-parked p4 commits at T=70s", func() bool {
		return e.Stats().Committed == 6 && e.Stats().PendingDeferred == 0 && e.pending.budgetInFlight.Load() == 0
	})
	if got := e.Stats().DroppedGlobalBudget; got != 0 {
		t.Fatalf("final DroppedGlobalBudget=%d, want 0", got)
	}

	got := commits()
	want := []string{"p0", "p1", "p2", "p3", "sec-crit", "p4"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("committed order = %v, want %v", got, want)
	}
}

// #19382: when an in-flight budget replay completes WITHOUT consuming a budget
// slot (either dropped stale after policy removal or skipped via #15022
// no-change), finishBudgetReplays must immediately wake deferredWorker so the
// next parked policy claims the unspent slot at the same timestamp instead of
// stranding until a later expiry.
func TestDeferredBudgetRewakeWhenInFlightReplayConsumesNoSlot19382(t *testing.T) {
	t.Run("StaleRemoved", func(t *testing.T) {
		e, _, cur, commits := newRecordingEngine19382(t, nil)

		pols := make([]*config.EventPolicy, 0, 6)
		for i := range 6 {
			name := fmt.Sprintf("p%d", i)
			pols = append(pols, targetedHostPolicy19382(name, name))
		}
		applyPolicies9984(e, pols)

		for i := range globalActionBudget {
			cur.Store(int64(i * 10))
			e.HandleEvent(testFailedEvent19382(fmt.Sprintf("p%d", i)))
			want := uint64(i + 1)
			waitFor(t, fmt.Sprintf("commit p%d", i), func() bool { return e.Stats().Committed >= want })
		}

		// Park p4 and p5 at T=35s.
		cur.Store(35)
		e.HandleEvent(testFailedEvent19382("p4"))
		e.HandleEvent(testFailedEvent19382("p5"))
		waitFor(t, "p4 and p5 parked", func() bool {
			return e.Stats().PendingDeferred == 2 && e.Stats().QueueDepth == 0
		})

		// Release p4 at T=60s while worker is paused, then remove p4 via Apply.
		e.SetPublishEnabled(false)
		cur.Store(60)
		waitFor(t, "p4 released while p5 stays parked", func() bool {
			return e.Stats().PendingDeferred == 1 && e.pending.budgetInFlight.Load() == 1
		})

		// Keep p0..p3 and p5, drop p4.
		kept := []*config.EventPolicy{pols[0], pols[1], pols[2], pols[3], pols[5]}
		applyPolicies9984(e, kept)
		e.SetPublishEnabled(true)

		// Without advancing clock past T=60s, p4 drops stale and p5 must
		// immediately wake and commit in the unspent T=60s slot.
		waitFor(t, "p5 commits immediately at T=60s after p4 drops stale", func() bool {
			st := e.Stats()
			return st.DroppedStale == 1 && st.Committed == 5 && st.PendingDeferred == 0 && e.pending.budgetInFlight.Load() == 0
		})
		if got := e.Stats().DroppedGlobalBudget; got != 0 {
			t.Fatalf("DroppedGlobalBudget=%d, want 0", got)
		}
		got := commits()
		want := []string{"p0", "p1", "p2", "p3", "p5"}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("committed order = %v, want %v", got, want)
		}
	})

	t.Run("NoChangeSkip", func(t *testing.T) {
		e, s, cur, commits := newRecordingEngine19382(t, nil)

		pols := []*config.EventPolicy{
			targetedHostPolicy19382("p0", "p0"),
			targetedHostPolicy19382("p1", "p1"),
			targetedHostPolicy19382("p2", "p2"),
			targetedHostPolicy19382("p3", "p3"),
			// p4 sets host-name p3, already active after p3 commits -> #15022 no-change skip.
			targetedHostPolicy19382("p4", "p3"),
			targetedHostPolicy19382("p5", "p5"),
		}
		applyPolicies9984(e, pols)

		for i := range globalActionBudget {
			cur.Store(int64(i * 10))
			e.HandleEvent(testFailedEvent19382(fmt.Sprintf("p%d", i)))
			want := uint64(i + 1)
			waitFor(t, fmt.Sprintf("commit p%d", i), func() bool { return e.Stats().Committed >= want })
		}

		cur.Store(35)
		e.HandleEvent(testFailedEvent19382("p4"))
		e.HandleEvent(testFailedEvent19382("p5"))
		waitFor(t, "p4 and p5 parked", func() bool {
			return e.Stats().PendingDeferred == 2 && e.Stats().QueueDepth == 0
		})

		// At T=60s ONLY 1 slot expires. p4 skips commit (no-change, 0 slots
		// spent) and must wake deferredWorker so p5 immediately claims that
		// same T=60s slot without advancing the clock to T=70s.
		cur.Store(60)
		waitFor(t, "p4 skips no-change and p5 commits at T=60s", func() bool {
			st := e.Stats()
			return st.SkippedNoChange == 1 && st.Committed == 6 && st.PendingDeferred == 0 && e.pending.budgetInFlight.Load() == 0
		})
		if got := e.Stats().DroppedGlobalBudget; got != 0 {
			t.Fatalf("DroppedGlobalBudget=%d, want 0", got)
		}
		if got := s.ActiveConfig().System.HostName; got != "p5" {
			t.Fatalf("active host-name=%q, want p5", got)
		}
		// commitAuthFn only runs on real commits (p4 skipped no-change).
		got := commits()
		want := []string{"p0", "p1", "p2", "p3", "p5"}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("real commit order = %v, want %v", got, want)
		}
	})
}

// #19382: queue.go supersede (same-policy replacement and critical eviction)
// must preserve exact pending.budgetInFlight accounting so claims never leak.
func TestDeferredBudgetSupersedeAndEvictAccounting19382(t *testing.T) {
	t.Run("SamePolicySupersedeTransfersClaim", func(t *testing.T) {
		e, _, cur, _ := newRecordingEngine19382(t, nil)
		pols := make([]*config.EventPolicy, 0, 6)
		for i := range 5 {
			name := fmt.Sprintf("p%d", i)
			pols = append(pols, targetedHostPolicy19382(name, name))
		}
		pols = append(pols, targetedHostPolicy19382("blocker", "blocker"))
		applyPolicies9984(e, pols)

		for i := range globalActionBudget {
			cur.Store(int64(i * 10))
			e.HandleEvent(testFailedEvent19382(fmt.Sprintf("p%d", i)))
			want := uint64(i + 1)
			waitFor(t, fmt.Sprintf("commit p%d", i), func() bool { return e.Stats().Committed >= want })
		}

		cur.Store(35)
		e.HandleEvent(testFailedEvent19382("p4"))
		waitFor(t, "p4 parked", func() bool { return e.Stats().PendingDeferred == 1 && e.Stats().QueueDepth == 0 })

		// Park actionWorker on a disposable blocker so p4 stays in e.actions.
		e.SetPublishEnabled(false)
		e.HandleEvent(testFailedEvent19382("blocker"))
		waitFor(t, "actionWorker parked on blocker", func() bool {
			return e.Stats().QueueDepth == 0
		})
		applyPolicies9984(e, pols[:5])

		cur.Store(60)
		waitFor(t, "p4 released into queue", func() bool {
			return e.Stats().PendingDeferred == 0 && e.pending.budgetInFlight.Load() == 1 && e.Stats().QueueDepth == 1
		})

		// Trigger a fresh p4 while queued p4 is waiting -> supersede transfers
		// the in-flight claim without leaking or double-counting.
		e.HandleEvent(testFailedEvent19382("p4"))
		waitFor(t, "fresh p4 superseded queued replay", func() bool {
			return e.Stats().Superseded >= 1
		})
		if got := e.pending.budgetInFlight.Load(); got != 1 {
			t.Fatalf("budgetInFlight after supersede = %d, want 1", got)
		}

		e.SetPublishEnabled(true)
		waitFor(t, "superseded p4 commits and releases claim", func() bool {
			return e.Stats().Committed == 5 && e.pending.budgetInFlight.Load() == 0
		})
	})

	t.Run("DelayedBudgetReplayYieldsToFresherQueuedAction", func(t *testing.T) {
		e, s, cur, _ := newRecordingEngine19382(t, nil)
		polR1 := targetedHostPolicy19382("p4", "p4-r1")
		blocker := targetedHostPolicy19382("blocker", "blocker")
		applyPolicies9984(e, []*config.EventPolicy{polR1, blocker})

		opsR1, ok := e.classifyPlan(polR1)
		if !ok {
			t.Fatal("classifyPlan R1 failed")
		}
		e.mu.Lock()
		revR1 := e.semRev["p4"]
		e.mu.Unlock()

		// Park actionWorker on a disposable blocker so p4 stays in e.actions.
		cur.Store(0)
		e.SetPublishEnabled(false)
		e.HandleEvent(testFailedEvent19382("blocker"))
		waitFor(t, "actionWorker parked on blocker", func() bool {
			return e.Stats().QueueDepth == 0
		})

		// Redefine p4 to R2 (different host-name => new semRev) and drop blocker.
		polR2 := targetedHostPolicy19382("p4", "p4-r2")
		applyPolicies9984(e, []*config.EventPolicy{polR2})

		// Fresh R2 event enters e.actions first (budgetReplay == false).
		e.HandleEvent(testFailedEvent19382("p4"))
		waitFor(t, "fresh R2 queued", func() bool { return e.Stats().QueueDepth == 1 })

		// A delayed budgetReplay for predecessor R1 (already popped before
		// Apply ran) now calls enqueue: supersede must keep fresher R2 intact
		// and transfer the in-flight claim onto R2 without leaking.
		e.pending.budgetInFlight.Add(1)
		delayedR1 := plannedAction{
			policyName:   "p4",
			semRev:       revR1,
			plantClass:   config.EventPlantClassSuperuser,
			event:        "ping_test_failed",
			testOwner:    "owner",
			testName:     "p4",
			ops:          opsR1,
			budgetReplay: true,
		}
		if !e.enqueue(delayedR1) {
			t.Fatal("enqueue(delayedR1) returned false, want true (preserved fresher R2)")
		}
		if got := e.Stats().Superseded; got < 1 {
			t.Fatalf("Superseded=%d, want >= 1", got)
		}
		if got := e.pending.budgetInFlight.Load(); got != 1 {
			t.Fatalf("budgetInFlight=%d after delayed replay yielded to R2, want 1", got)
		}
		if got := e.Stats().QueueDepth; got != 1 {
			t.Fatalf("QueueDepth=%d, want 1", got)
		}

		// Resume worker: blocker drops stale, R2 commits (NOT R1!), claim releases.
		e.SetPublishEnabled(true)
		waitFor(t, "R2 commits and releases transferred claim", func() bool {
			return e.Stats().Committed == 1 && e.pending.budgetInFlight.Load() == 0
		})
		if got := s.ActiveConfig().System.HostName; got != "p4-r2" {
			t.Fatalf("active host-name=%q, want p4-r2 (delayed R1 overwrote fresher R2)", got)
		}
		if got := e.Stats().DroppedStale; got != 1 {
			t.Fatalf("DroppedStale=%d, want 1 (only blocker, not R2)", got)
		}
	})

	t.Run("DrainBudgetDiscardsStaleEntryBeforeClaimingSlot", func(t *testing.T) {
		e, s, cur, commits := newRecordingEngine19382(t, nil)
		pols := make([]*config.EventPolicy, 0, 5)
		for i := range 5 {
			name := fmt.Sprintf("p%d", i)
			pols = append(pols, targetedHostPolicy19382(name, name))
		}
		applyPolicies9984(e, pols)

		for i := range globalActionBudget {
			name := fmt.Sprintf("p%d", i)
			cur.Store(int64(i * 10))
			e.HandleEvent(testFailedEvent19382(name))
			want := uint64(i + 1)
			waitFor(t, fmt.Sprintf("commit %s", name), func() bool { return e.Stats().Committed >= want })
		}

		// Park valid p4 at T=35s, plus inject a stale lower-order entry
		// directly into pending.budget (modeling Apply's unlock-before-purge window).
		cur.Store(35)
		e.HandleEvent(testFailedEvent19382("p4"))
		waitFor(t, "p4 parked", func() bool { return e.Stats().PendingDeferred == 1 && e.Stats().QueueDepth == 0 })

		e.pendingMu.Lock()
		e.pending.budget["removed-pol"] = plannedAction{
			policyName:  "removed-pol",
			semRev:      "stale-rev",
			policyOrder: 0,
		}
		e.counters.pendingDeferred.Add(1)
		e.pendingMu.Unlock()

		// At T=60s (1 slot frees): drainBudgetDeferred must discard the stale
		// entry under pendingMu->e.mu before claiming a slot, releasing p4
		// into the single freed slot without wasting a round-trip.
		cur.Store(60)
		waitFor(t, "p4 commits immediately after stale discard", func() bool {
			return e.Stats().Committed == 5 && e.Stats().PendingDeferred == 0 && e.pending.budgetInFlight.Load() == 0
		})
		if st := e.Stats(); st.DroppedStale != 0 || st.DroppedGlobalBudget != 0 {
			t.Fatalf("stats=%+v, want DroppedStale=0 DroppedGlobalBudget=0", st)
		}
		if got := s.ActiveConfig().System.HostName; got != "p4" {
			t.Fatalf("active host-name=%q, want p4", got)
		}
		got := commits()
		want := []string{"p0", "p1", "p2", "p3", "p4"}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("commits=%v, want %v", got, want)
		}
	})

	t.Run("CriticalEvictionReleasesClaim", func(t *testing.T) {
		e := New(nil, nil)
		defer e.Close()

		// Fill all 64 queue slots with ordinary actions; the newest (last) is
		// an in-flight budget replay.
		for i := range actionQueueDepth - 1 {
			if !e.enqueue(plannedAction{policyName: fmt.Sprintf("ord-%d", i)}) {
				t.Fatalf("enqueue ord-%d failed", i)
			}
		}
		e.pending.budgetInFlight.Store(1)
		if !e.enqueue(plannedAction{policyName: "ord-replay", budgetReplay: true}) {
			t.Fatal("enqueue ord-replay failed")
		}

		// A critical action displaces the newest ordinary action (ord-replay)
		// and must release its in-flight budget claim immediately.
		crit := plannedAction{
			policyName: "crit",
			ops:        []plannedOp{{critical: true}},
		}
		if !e.enqueue(crit) {
			t.Fatal("enqueue critical failed")
		}
		if got := e.pending.budgetInFlight.Load(); got != 0 {
			t.Fatalf("budgetInFlight after critical eviction = %d, want 0 (leaked claim)", got)
		}
	})
}
