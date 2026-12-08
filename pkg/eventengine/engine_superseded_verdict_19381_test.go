package eventengine

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/rpm"
)

// syncLogBuffer19381 is a race-safe bytes.Buffer for slog capture under -race.
type syncLogBuffer19381 struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer19381) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer19381) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func captureLogs19381(t *testing.T) *syncLogBuffer19381 {
	t.Helper()
	buf := &syncLogBuffer19381{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

func hasStaticRoute19381(s *configstore.Store, dest string) bool {
	cfg := s.ActiveConfig()
	if cfg == nil {
		return false
	}
	for _, r := range cfg.RoutingOptions.StaticRoutes {
		if r != nil && r.Destination == dest {
			return true
		}
	}
	return false
}

func waitCooldownArmed19381(t *testing.T, e *Engine, name string) {
	t.Helper()
	waitFor(t, "cooldown armed for "+name, func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		rt := e.runtime[name]
		return rt != nil && !rt.lastTrigger().IsZero()
	})
}

func probeEvent19381(name, owner, test string) rpm.Event {
	return rpm.Event{
		Name:      name,
		TestOwner: owner,
		TestName:  test,
	}
}

// newEngineWithApplyCallback19381 wires NewWithAuthority so every real commit
// re-applies the active policies via apply(pols, compiled, false), mirroring
// the daemon's commitAndApply -> reconcileEventOptions -> ApplyWithConfig loop.
func newEngineWithApplyCallback19381(t *testing.T, pols []*config.EventPolicy) (*Engine, *configstore.Store, *atomic.Int64) {
	t.Helper()
	s := newStore(t)
	base := time.Unix(1_800_000_000, 0)
	var cur atomic.Int64
	var eng *Engine

	eng = NewWithAuthority(s, func(ctx context.Context, auth configstore.CommitAuthority, comment string) (*config.Config, error) {
		_, gen, err := s.CompileCandidateGen()
		if err != nil {
			return nil, err
		}
		compiled, err := s.CommitWithDescriptionGenAs(auth, comment, gen)
		if err != nil {
			return nil, err
		}
		// Mirror daemon reconcileEventOptions -> ApplyWithConfig on commit.
		eng.apply(pols, compiled, false)
		return compiled, nil
	})
	t.Cleanup(func() { eng.Close() })
	eng.nowFn = func() time.Time { return base.Add(time.Duration(cur.Load()) * time.Second) }
	eng.apply(pols, s.ActiveConfig(), false)
	return eng, s, &cur
}

// #19381 (RED-on-revert core): separate failover policy F (ping_test_failed ->
// set route) and restore policy R (ping_test_completed -> delete route, both
// no-within and trigger-until shapes):
//
//	t=0 : ping_test_completed -> R no-change skip, arms 30s cooldown
//	t=10: ping_test_completed -> parked in pending.cooldown["R\x00ping_test_completed"]
//	t=20: ping_test_failed    -> F commits failover route (+ Apply reload)
//	t=31: R's cooldown expires -> drainDeferred MUST drop R as superseded_verdict
//	      and leave the failover route active.
func TestCooldownParkedCompletedDroppedAfterFailure19381(t *testing.T) {
	cases := []struct {
		name          string
		withinClauses []*config.EventWithin
	}{
		{name: "NoWithin", withinClauses: nil},
		{name: "TriggerUntil", withinClauses: []*config.EventWithin{{Seconds: 60, TriggerUntil: 5}}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs19381(t)
			const routeDest = "10.99.0.0/24"
			failover := &config.EventPolicy{
				Name:         "failover-wan",
				Events:       []string{"ping_test_failed"},
				ThenCommands: []string{"set routing-options static route " + routeDest + " next-hop 192.0.2.1"},
			}
			restore := &config.EventPolicy{
				Name:          "restore-wan",
				Events:        []string{"ping_test_completed"},
				WithinClauses: tc.withinClauses,
				ThenCommands:  []string{"delete routing-options static route " + routeDest},
			}
			e, s, cur := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failover, restore})

			// t=0: healthy probe cycle -> R runs no-change skip and arms cooldown.
			cur.Store(0)
			e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
			waitFor(t, "R no-change skip", func() bool {
				return e.Stats().SkippedNoChange == 1 && e.Stats().Committed == 1
			})
			waitCooldownArmed19381(t, e, "restore-wan")

			// t=10: healthy probe cycle inside R's cooldown -> parked.
			cur.Store(10)
			e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
			waitFor(t, "R parked in cooldown", func() bool {
				return e.Stats().PendingDeferred == 1
			})

			// t=20: outage -> ping_test_failed triggers F -> commits failover route.
			cur.Store(20)
			e.HandleEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
			waitFor(t, "F commits failover route", func() bool {
				return e.Stats().Committed == 2 && hasStaticRoute19381(s, routeDest)
			})

			// t=31: R's cooldown expires -> drainDeferred MUST drop R as
			// superseded_verdict instead of reverting the live failover route.
			cur.Store(31)
			e.drainDeferred()
			waitFor(t, "R settled at drain", func() bool {
				st := e.Stats()
				return st.PendingDeferred == 0 && st.QueueDepth == 0 && (st.DroppedStale >= 1 || st.Committed > 2)
			})
			waitFor(t, "deferred wake cleared", func() bool { return e.wakeAtLocked().IsZero() })

			if !hasStaticRoute19381(s, routeDest) {
				t.Fatalf("failover route %s was reverted during live outage (stats=%+v)", routeDest, e.Stats())
			}
			if st := e.Stats(); st.Committed != 2 || st.DroppedStale != 1 {
				t.Fatalf("stats=%+v, want Committed=2 DroppedStale=1", st)
			}
			if !strings.Contains(logs.String(), "superseded_verdict") {
				t.Fatalf("expected superseded_verdict drop log, got:\n%s", logs.String())
			}
		})
	}
}

// #19381 positive controls:
//  1. Identical timeline WITHOUT a t=20 failure -> R replays and restores.
//  2. Timeline WITH t=20 failure followed by t=25 ping_test_completed recovery
//     while R is still in cooldown -> t=25 replaces the superseded t=10 park
//     and R replays at t=31 to restore.
func TestCooldownParkedCompletedPositiveControls19381(t *testing.T) {
	const routeDest = "10.99.1.0/24"

	t.Run("WithoutFailureReplaysNormally", func(t *testing.T) {
		restore := &config.EventPolicy{
			Name:         "restore-wan",
			Events:       []string{"ping_test_completed"},
			ThenCommands: []string{"delete routing-options static route " + routeDest},
		}
		e, s, cur := newEngineWithApplyCallback19381(t, []*config.EventPolicy{restore})

		// t=0: healthy cycle -> no-change skip + cooldown.
		cur.Store(0)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
		waitFor(t, "R no-change skip", func() bool {
			return e.Stats().SkippedNoChange == 1 && e.Stats().Committed == 1
		})
		waitCooldownArmed19381(t, e, "restore-wan")

		// Seed route before t=10 park so replay produces a real restore commit.
		if err := s.EnterConfigureSession("op"); err != nil {
			t.Fatalf("enter configure: %v", err)
		}
		if err := s.SetFromInputAs("op", "routing-options static route "+routeDest+" next-hop 192.0.2.1"); err != nil {
			t.Fatalf("seed route: %v", err)
		}
		if _, err := s.CommitWithDescriptionAs("op", "seed"); err != nil {
			t.Fatalf("commit route: %v", err)
		}
		s.ExitConfigureSession("op")
		if !hasStaticRoute19381(s, routeDest) {
			t.Fatalf("seeded route %s not active", routeDest)
		}

		cur.Store(10)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
		waitFor(t, "R parked", func() bool { return e.Stats().PendingDeferred == 1 })

		// t=31: NO failure arrived -> R replays and removes the route.
		cur.Store(31)
		e.drainDeferred()
		waitFor(t, "R replays and restores", func() bool {
			return e.Stats().Committed == 2 && !hasStaticRoute19381(s, routeDest)
		})
		if st := e.Stats(); st.DroppedStale != 0 || st.PendingDeferred != 0 {
			t.Fatalf("stats=%+v, want DroppedStale=0 PendingDeferred=0", st)
		}
	})

	t.Run("RecoveryAfterFailureReplacesSupersededParkAndRestores", func(t *testing.T) {
		failover := &config.EventPolicy{
			Name:         "failover-wan",
			Events:       []string{"ping_test_failed"},
			ThenCommands: []string{"set routing-options static route " + routeDest + " next-hop 192.0.2.1"},
		}
		restore := &config.EventPolicy{
			Name:         "restore-wan",
			Events:       []string{"ping_test_completed"},
			ThenCommands: []string{"delete routing-options static route " + routeDest},
		}
		e, s, cur := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failover, restore})

		cur.Store(0)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
		waitFor(t, "R no-change skip", func() bool {
			return e.Stats().SkippedNoChange == 1 && e.Stats().Committed == 1
		})
		waitCooldownArmed19381(t, e, "restore-wan")

		cur.Store(10)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
		waitFor(t, "t=10 R parked", func() bool { return e.Stats().PendingDeferred == 1 })

		cur.Store(20)
		e.HandleEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
		waitFor(t, "F commits failover route", func() bool {
			return e.Stats().Committed == 2 && hasStaticRoute19381(s, routeDest)
		})

		// t=25: probe recovers while R is still in cooldown -> replaces the
		// superseded t=10 park with a fresh post-recovery park (PendingDeferred stays 1).
		cur.Store(25)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
		if got := e.Stats().PendingDeferred; got != 1 {
			t.Fatalf("PendingDeferred=%d after post-failure recovery park, want 1", got)
		}

		// t=31: cooldown expires -> fresh t=25 recovery replays and restores!
		cur.Store(31)
		e.drainDeferred()
		waitFor(t, "R replays post-recovery and deletes failover route", func() bool {
			return e.Stats().Committed == 3 && !hasStaticRoute19381(s, routeDest) && e.Stats().PendingDeferred == 0
		})
	})
}

// #19381 cross-probe isolation: a ping_test_failed on probe B must NOT suppress
// a parked ping_test_completed for probe A (across distinct test-owners, across
// distinct test-names under the same test-owner, and for a wildcard policy
// without attributes-match).
func TestCrossProbeIsolation19381(t *testing.T) {
	cases := []struct {
		name   string
		ownerA string
		testA  string
		ownerB string
		testB  string
		matchA string
		matchB string
	}{
		{
			name:   "DistinctOwners",
			ownerA: "isp-a", testA: "icmp",
			ownerB: "isp-b", testB: "icmp",
			matchA: "test-owner matches ^isp-a$",
			matchB: "test-owner matches ^isp-b$",
		},
		{
			name:   "SameOwnerDistinctTestNames",
			ownerA: "wan", testA: "isp-a",
			ownerB: "wan", testB: "isp-b",
			matchA: "test-name matches ^isp-a$",
			matchB: "test-name matches ^isp-b$",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const routeA = "10.99.10.0/24"
			const routeB = "10.99.20.0/24"
			pols := []*config.EventPolicy{
				{
					Name:            "restore-a",
					Events:          []string{"ping_test_completed"},
					AttributesMatch: []string{"ping_test_completed." + tc.matchA},
					ThenCommands:    []string{"delete routing-options static route " + routeA},
				},
				{
					Name:            "failover-b",
					Events:          []string{"ping_test_failed"},
					AttributesMatch: []string{"ping_test_failed." + tc.matchB},
					ThenCommands:    []string{"set routing-options static route " + routeB + " next-hop 192.0.2.2"},
				},
				{
					Name:            "restore-b",
					Events:          []string{"ping_test_completed"},
					AttributesMatch: []string{"ping_test_completed." + tc.matchB},
					ThenCommands:    []string{"delete routing-options static route " + routeB},
				},
			}
			e, s, cur := newEngineWithApplyCallback19381(t, pols)

			// t=0: both probes healthy -> restore-a and restore-b skip+cooldown.
			cur.Store(0)
			e.HandleEvent(probeEvent19381("ping_test_completed", tc.ownerA, tc.testA))
			e.HandleEvent(probeEvent19381("ping_test_completed", tc.ownerB, tc.testB))
			waitFor(t, "both restore policies skip+cooldown", func() bool {
				return e.Stats().SkippedNoChange == 2 && e.Stats().Committed == 2
			})
			waitCooldownArmed19381(t, e, "restore-a")
			waitCooldownArmed19381(t, e, "restore-b")

			// Seed routeA so restore-a has an observable config change to commit at t=31.
			if err := s.EnterConfigureSession("op"); err != nil {
				t.Fatalf("enter configure: %v", err)
			}
			if err := s.SetFromInputAs("op", "routing-options static route "+routeA+" next-hop 192.0.2.1"); err != nil {
				t.Fatalf("seed routeA: %v", err)
			}
			if _, err := s.CommitWithDescriptionAs("op", "seed"); err != nil {
				t.Fatalf("commit routeA: %v", err)
			}
			s.ExitConfigureSession("op")

			// t=10: both restore-a and restore-b park ping_test_completed.
			cur.Store(10)
			e.HandleEvent(probeEvent19381("ping_test_completed", tc.ownerA, tc.testA))
			e.HandleEvent(probeEvent19381("ping_test_completed", tc.ownerB, tc.testB))
			waitFor(t, "both restore policies parked", func() bool {
				return e.Stats().PendingDeferred == 2
			})

			// t=20: ONLY probe B fails -> failover-b installs routeB.
			cur.Store(20)
			e.HandleEvent(probeEvent19381("ping_test_failed", tc.ownerB, tc.testB))
			waitFor(t, "failover-b commits routeB", func() bool {
				return e.Stats().Committed == 3 && hasStaticRoute19381(s, routeB)
			})

			// t=31: drainDeferred -> restore-b MUST be dropped as superseded,
			// while restore-a MUST replay and delete routeA!
			cur.Store(31)
			e.drainDeferred()
			waitFor(t, "drain settles", func() bool {
				st := e.Stats()
				return st.PendingDeferred == 0 && st.QueueDepth == 0 && (st.Committed >= 4 || st.DroppedStale >= 1)
			})
			waitFor(t, "restore-a commits and restore-b drops stale", func() bool {
				st := e.Stats()
				return st.Committed >= 4 && (!hasStaticRoute19381(s, routeA)) && (st.DroppedStale >= 1 || st.Committed >= 5)
			})
			if st := e.Stats(); st.Committed != 4 || st.DroppedStale != 1 {
				t.Fatalf("stats=%+v, want Committed=4 DroppedStale=1", st)
			}
			if !hasStaticRoute19381(s, routeB) {
				t.Fatalf("routeB was reverted despite probe B still failed")
			}
		})
	}

	t.Run("WildcardPolicyScopedByParkedProbeIdentity", func(t *testing.T) {
		const routeDest = "10.99.30.0/24"
		restore := &config.EventPolicy{
			Name:         "restore-any",
			Events:       []string{"ping_test_completed"},
			ThenCommands: []string{"delete routing-options static route " + routeDest},
		}
		e, s, cur := newEngineWithApplyCallback19381(t, []*config.EventPolicy{restore})

		cur.Store(0)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
		waitFor(t, "wildcard R no-change skip", func() bool {
			return e.Stats().SkippedNoChange == 1 && e.Stats().Committed == 1
		})
		waitCooldownArmed19381(t, e, "restore-any")

		if err := s.EnterConfigureSession("op"); err != nil {
			t.Fatalf("enter configure: %v", err)
		}
		if err := s.SetFromInputAs("op", "routing-options static route "+routeDest+" next-hop 192.0.2.1"); err != nil {
			t.Fatalf("seed route: %v", err)
		}
		if _, err := s.CommitWithDescriptionAs("op", "seed"); err != nil {
			t.Fatalf("commit route: %v", err)
		}
		s.ExitConfigureSession("op")

		// t=10: wildcard R parks probe isp-a/icmp.
		cur.Store(10)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
		waitFor(t, "wildcard R parked for isp-a", func() bool { return e.Stats().PendingDeferred == 1 })

		// t=20: DIFFERENT probe isp-b/icmp fails -> must NOT supersede isp-a's parked edge!
		cur.Store(20)
		e.HandleEvent(probeEvent19381("ping_test_failed", "isp-b", "icmp"))

		cur.Store(31)
		e.drainDeferred()
		waitFor(t, "wildcard R replays for unaffected isp-a", func() bool {
			return e.Stats().Committed == 2 && !hasStaticRoute19381(s, routeDest)
		})
		if st := e.Stats(); st.DroppedStale != 0 {
			t.Fatalf("DroppedStale=%d, want 0 (isp-b failure must not suppress isp-a)", st.DroppedStale)
		}
	})
}

// #19381 reverse direction: a cooldown-parked ping_test_failed superseded by a
// newer ping_test_completed for the same probe MUST be dropped as
// superseded_verdict so failover is NOT applied after recovery.
func TestReverseDirectionParkedFailureSupersededByCompleted19381(t *testing.T) {
	logs := captureLogs19381(t)
	const routeDest = "10.99.2.0/24"
	failover := &config.EventPolicy{
		Name:         "failover-wan",
		Events:       []string{"ping_test_failed"},
		ThenCommands: []string{"set routing-options static route " + routeDest + " next-hop 192.0.2.1"},
	}
	restore := &config.EventPolicy{
		Name:         "restore-wan",
		Events:       []string{"ping_test_completed"},
		ThenCommands: []string{"delete routing-options static route " + routeDest},
	}
	e, s, cur := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failover, restore})

	// t=0: first failure commits failover route and arms F's 30s cooldown.
	cur.Store(0)
	e.HandleEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
	waitFor(t, "initial failover commits", func() bool {
		return e.Stats().Committed == 1 && hasStaticRoute19381(s, routeDest)
	})
	waitCooldownArmed19381(t, e, "failover-wan")

	// t=10: second failure inside F's cooldown -> parks in pending.cooldown.
	cur.Store(10)
	e.HandleEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
	waitFor(t, "F parked in cooldown", func() bool {
		return e.Stats().PendingDeferred == 1
	})

	// t=20: probe recovers -> R commits and deletes failover route.
	cur.Store(20)
	e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
	waitFor(t, "R deletes failover route", func() bool {
		return e.Stats().Committed == 2 && !hasStaticRoute19381(s, routeDest)
	})

	// t=31: F's cooldown expires -> parked failure from t=10 MUST drop as
	// superseded_verdict instead of re-installing failover on a healthy link.
	cur.Store(31)
	e.drainDeferred()
	waitFor(t, "F settled at drain", func() bool {
		st := e.Stats()
		return st.PendingDeferred == 0 && st.QueueDepth == 0 && (st.DroppedStale >= 1 || st.Committed > 2)
	})
	waitFor(t, "deferred wake cleared", func() bool { return e.wakeAtLocked().IsZero() })

	if hasStaticRoute19381(s, routeDest) {
		t.Fatalf("failover route %s was wrongly re-installed after recovery", routeDest)
	}
	if st := e.Stats(); st.Committed != 2 || st.DroppedStale != 1 {
		t.Fatalf("stats=%+v, want Committed=2 DroppedStale=1", st)
	}
	if !strings.Contains(logs.String(), "superseded_verdict") {
		t.Fatalf("expected superseded_verdict drop log, got:\n%s", logs.String())
	}
}

// #19381 sibling hold paths (#3750 contract): queued (config-lock retrying),
// budget-deferred (pending.budget + in-flight replay), and HA standby-held
// (waitForPublishEnabled) actions MUST all drop as superseded_verdict when an
// opposing probe verdict arrives before commit.
func TestSiblingHoldPathsDropSupersededVerdict19381(t *testing.T) {
	t.Run("QueuedLockWaiting", func(t *testing.T) {
		logs := captureLogs19381(t)
		const routeDest = "10.99.3.0/24"
		restore := &config.EventPolicy{
			Name:         "restore-wan",
			Events:       []string{"ping_test_completed"},
			ThenCommands: []string{"delete routing-options static route " + routeDest},
		}
		e, s, cur := newEngineWithApplyCallback19381(t, []*config.EventPolicy{restore})
		fastRetry(e)

		// Seed active failover route and keep the operator holding the config lock.
		if err := s.EnterConfigureSession("operator"); err != nil {
			t.Fatalf("enter configure: %v", err)
		}
		if err := s.SetFromInputAs("operator", "routing-options static route "+routeDest+" next-hop 192.0.2.1"); err != nil {
			t.Fatalf("seed route: %v", err)
		}
		if _, err := s.CommitWithDescriptionAs("operator", "seed"); err != nil {
			t.Fatalf("commit route: %v", err)
		}

		// Trigger restore -> worker dequeues and retries on ErrConfigLocked.
		cur.Store(0)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
		waitFor(t, "worker retrying under held config lock", func() bool {
			return e.Stats().Retried >= 1
		})

		// While restore is retrying on the held lock, the probe fails!
		cur.Store(5)
		e.HandleEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))

		// Release operator lock -> staleReason must drop restore as superseded_verdict.
		if !s.ExitConfigureSession("operator") {
			t.Fatal("failed to release operator lock")
		}
		waitFor(t, "queued restore settled after lock release", func() bool {
			st := e.Stats()
			return st.QueueDepth == 0 && (st.DroppedStale >= 1 || st.Committed > 0)
		})
		if st := e.Stats(); st.Committed != 0 || st.DroppedStale != 1 {
			t.Fatalf("stats=%+v, want Committed=0 DroppedStale=1", st)
		}
		if !hasStaticRoute19381(s, routeDest) {
			t.Fatalf("failover route %s was deleted by superseded lock-waiting restore", routeDest)
		}
		if !strings.Contains(logs.String(), "superseded_verdict") {
			t.Fatalf("expected superseded_verdict log, got:\n%s", logs.String())
		}
	})

	t.Run("BudgetDeferred", func(t *testing.T) {
		logs := captureLogs19381(t)
		pols := make([]*config.EventPolicy, 0, 6)
		for i := range 4 {
			name := "fill-" + string(rune('a'+i))
			pols = append(pols, &config.EventPolicy{
				Name:            name,
				Events:          []string{"ping_test_failed"},
				AttributesMatch: []string{"ping_test_failed.test-name matches ^" + name + "$"},
				ThenCommands:    []string{"set system host-name " + name},
			})
		}
		pols = append(pols,
			&config.EventPolicy{
				Name:            "fail-superseded",
				Events:          []string{"ping_test_failed"},
				AttributesMatch: []string{"ping_test_failed.test-name matches ^isp-a$"},
				ThenCommands:    []string{"set routing-options static route 10.99.4.0/24 next-hop 192.0.2.1"},
			},
			&config.EventPolicy{
				Name:            "fail-valid",
				Events:          []string{"ping_test_failed"},
				AttributesMatch: []string{"ping_test_failed.test-name matches ^isp-b$"},
				ThenCommands:    []string{"set routing-options static route 10.99.5.0/24 next-hop 192.0.2.2"},
			},
		)
		e, s, cur := newEngineWithApplyCallback19381(t, pols)

		// Fill all 4 global budget slots staggered at T=0, 10, 20, 30.
		for i := range globalActionBudget {
			cur.Store(int64(i * 10))
			name := "fill-" + string(rune('a'+i))
			e.HandleEvent(probeEvent19381("ping_test_failed", "owner", name))
			want := uint64(i + 1)
			waitFor(t, "fill commit "+name, func() bool { return e.Stats().Committed >= want })
		}

		// T=35: both fail-superseded (isp-a) and fail-valid (isp-b) park in pending.budget.
		cur.Store(35)
		e.HandleEvent(probeEvent19381("ping_test_failed", "owner", "isp-a"))
		e.HandleEvent(probeEvent19381("ping_test_failed", "owner", "isp-b"))
		waitFor(t, "both policies budget-parked", func() bool {
			return e.Stats().PendingDeferred == 2 && e.Stats().QueueDepth == 0
		})

		// T=40: isp-a recovers while parked in pending.budget.
		cur.Store(40)
		e.HandleEvent(probeEvent19381("ping_test_completed", "owner", "isp-a"))

		// T=60: single slot expires -> drainBudgetDeferred MUST drop
		// fail-superseded as superseded_verdict WITHOUT spending the slot,
		// so fail-valid immediately claims the T=60 slot and commits!
		cur.Store(60)
		waitFor(t, "T=60 budget drain settles", func() bool {
			st := e.Stats()
			return st.Committed >= 5 && e.pending.budgetInFlight.Load() == 0
		})
		if st := e.Stats(); st.DroppedStale != 1 || st.Committed != 5 || st.PendingDeferred != 0 {
			t.Fatalf("stats=%+v, want DroppedStale=1 Committed=5 PendingDeferred=0", st)
		}
		if hasStaticRoute19381(s, "10.99.4.0/24") {
			t.Fatal("superseded budget-deferred failover route 10.99.4.0/24 must not commit")
		}
		if !hasStaticRoute19381(s, "10.99.5.0/24") {
			t.Fatal("non-superseded fail-valid route 10.99.5.0/24 did not commit in freed slot")
		}
		if !strings.Contains(logs.String(), "superseded_verdict") {
			t.Fatalf("expected superseded_verdict log, got:\n%s", logs.String())
		}
	})

	t.Run("BudgetReplayInFlightSuperseded", func(t *testing.T) {
		logs := captureLogs19381(t)
		pols := make([]*config.EventPolicy, 0, 6)
		for i := range 4 {
			name := "fill-" + string(rune('a'+i))
			pols = append(pols, &config.EventPolicy{
				Name:            name,
				Events:          []string{"ping_test_failed"},
				AttributesMatch: []string{"ping_test_failed.test-name matches ^" + name + "$"},
				ThenCommands:    []string{"set system host-name " + name},
			})
		}
		pols = append(pols,
			&config.EventPolicy{
				Name:            "fail-inflight",
				Events:          []string{"ping_test_failed"},
				AttributesMatch: []string{"ping_test_failed.test-name matches ^isp-a$"},
				ThenCommands:    []string{"set routing-options static route 10.99.7.0/24 next-hop 192.0.2.1"},
			},
			&config.EventPolicy{
				Name:            "fail-next",
				Events:          []string{"ping_test_failed"},
				AttributesMatch: []string{"ping_test_failed.test-name matches ^isp-b$"},
				ThenCommands:    []string{"set routing-options static route 10.99.8.0/24 next-hop 192.0.2.2"},
			},
		)
		e, s, cur := newEngineWithApplyCallback19381(t, pols)

		for i := range globalActionBudget {
			cur.Store(int64(i * 10))
			name := "fill-" + string(rune('a'+i))
			e.HandleEvent(probeEvent19381("ping_test_failed", "owner", name))
			want := uint64(i + 1)
			waitFor(t, "fill commit "+name, func() bool { return e.Stats().Committed >= want })
		}

		cur.Store(35)
		e.HandleEvent(probeEvent19381("ping_test_failed", "owner", "isp-a"))
		e.HandleEvent(probeEvent19381("ping_test_failed", "owner", "isp-b"))
		waitFor(t, "both parked", func() bool {
			return e.Stats().PendingDeferred == 2 && e.Stats().QueueDepth == 0
		})

		// Pause actionWorker before T=60 so fail-inflight is released from
		// pending.budget into e.actions (budgetInFlight == 1) while fail-next
		// stays parked.
		e.SetPublishEnabled(false)
		cur.Store(60)
		waitFor(t, "fail-inflight released into worker", func() bool {
			return e.Stats().PendingDeferred == 1 && e.pending.budgetInFlight.Load() == 1
		})

		// Now isp-a recovers AFTER fail-inflight was already released from pending.budget!
		e.HandleEvent(probeEvent19381("ping_test_completed", "owner", "isp-a"))
		e.SetPublishEnabled(true)

		// fail-inflight drops as superseded_verdict, finishBudgetReplays wakes
		// deferredWorker, and fail-next claims the unspent T=60 slot immediately!
		waitFor(t, "in-flight replay settled", func() bool {
			st := e.Stats()
			return st.Committed >= 5 && e.pending.budgetInFlight.Load() == 0
		})
		if st := e.Stats(); st.DroppedStale != 1 || st.Committed != 5 || st.PendingDeferred != 0 {
			t.Fatalf("stats=%+v, want DroppedStale=1 Committed=5 PendingDeferred=0", st)
		}
		if hasStaticRoute19381(s, "10.99.7.0/24") {
			t.Fatal("superseded in-flight budget replay 10.99.7.0/24 must not commit")
		}
		if !hasStaticRoute19381(s, "10.99.8.0/24") {
			t.Fatal("fail-next 10.99.8.0/24 did not claim the unspent T=60 slot")
		}
		if !strings.Contains(logs.String(), "superseded_verdict") {
			t.Fatalf("expected superseded_verdict log, got:\n%s", logs.String())
		}
	})

	t.Run("HAStandbyHeld", func(t *testing.T) {
		logs := captureLogs19381(t)
		const routeDest = "10.99.6.0/24"
		failover := &config.EventPolicy{
			Name:         "failover-wan",
			Events:       []string{"ping_test_failed"},
			ThenCommands: []string{"set routing-options static route " + routeDest + " next-hop 192.0.2.1"},
		}
		e, s, cur := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failover})

		// Close HA publication gate (standby) before failure edge arrives.
		e.SetPublishEnabled(false)
		cur.Store(0)
		e.HandleEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
		waitFor(t, "action dequeued into HA standby wait", func() bool {
			return e.Stats().QueueDepth == 0
		})

		// While held on standby, the probe recovers.
		cur.Store(10)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))

		// RG0 promotion reopens publication -> held failover MUST drop as
		// superseded_verdict instead of failing over a healthy link.
		e.SetPublishEnabled(true)
		waitFor(t, "HA-held action settled on promotion", func() bool {
			st := e.Stats()
			return st.DroppedStale >= 1 || st.Committed > 0
		})
		if st := e.Stats(); st.Committed != 0 || st.DroppedStale != 1 {
			t.Fatalf("stats=%+v, want Committed=0 DroppedStale=1", st)
		}
		if hasStaticRoute19381(s, routeDest) {
			t.Fatalf("HA-held superseded failover route %s was applied on promotion", routeDest)
		}
		if !strings.Contains(logs.String(), "superseded_verdict") {
			t.Fatalf("expected superseded_verdict log, got:\n%s", logs.String())
		}
	})
}

// #19381: ping_probe_failed is a per-probe loss signal, NOT a test-level health
// verdict (a single lost probe below successive-loss threshold leaves the test
// healthy). It must NOT supersede a parked ping_test_completed edge.
func TestProbeFailedDoesNotSupersedeCompleted19381(t *testing.T) {
	const routeDest = "10.99.9.0/24"
	restore := &config.EventPolicy{
		Name:         "restore-wan",
		Events:       []string{"ping_test_completed"},
		ThenCommands: []string{"delete routing-options static route " + routeDest},
	}
	e, s, cur := newEngineWithApplyCallback19381(t, []*config.EventPolicy{restore})

	cur.Store(0)
	e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
	waitFor(t, "R no-change skip", func() bool {
		return e.Stats().SkippedNoChange == 1 && e.Stats().Committed == 1
	})
	waitCooldownArmed19381(t, e, "restore-wan")

	if err := s.EnterConfigureSession("op"); err != nil {
		t.Fatalf("enter configure: %v", err)
	}
	if err := s.SetFromInputAs("op", "routing-options static route "+routeDest+" next-hop 192.0.2.1"); err != nil {
		t.Fatalf("seed route: %v", err)
	}
	if _, err := s.CommitWithDescriptionAs("op", "seed"); err != nil {
		t.Fatalf("commit route: %v", err)
	}
	s.ExitConfigureSession("op")

	cur.Store(10)
	e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
	waitFor(t, "R parked", func() bool { return e.Stats().PendingDeferred == 1 })

	// Single probe loss below threshold must NOT supersede ping_test_completed.
	cur.Store(20)
	e.HandleEvent(probeEvent19381("ping_probe_failed", "isp-a", "icmp"))

	cur.Store(31)
	e.drainDeferred()
	waitFor(t, "R replays after single ping_probe_failed", func() bool {
		return e.Stats().Committed == 2 && !hasStaticRoute19381(s, routeDest)
	})
	if st := e.Stats(); st.DroppedStale != 0 {
		t.Fatalf("DroppedStale=%d, want 0 (ping_probe_failed must not supersede ping_test_completed)", st.DroppedStale)
	}
}

// #19381: when a budget-parked ping_test_failed entry is superseded by
// ping_test_completed and a second ping_test_failed arrives while budget is
// still exhausted, deferBudget must replace the superseded entry cleanly
// (zero DroppedGlobalBudget) so the live outage still commits at slot expiry.
func TestBudgetDeferredReplacedByFreshVerdictAfterSupersede19381(t *testing.T) {
	pols := make([]*config.EventPolicy, 0, 5)
	for i := range 4 {
		name := "fill-" + string(rune('a'+i))
		pols = append(pols, &config.EventPolicy{
			Name:            name,
			Events:          []string{"ping_test_failed"},
			AttributesMatch: []string{"ping_test_failed.test-name matches ^" + name + "$"},
			ThenCommands:    []string{"set system host-name " + name},
		})
	}
	pols = append(pols, &config.EventPolicy{
		Name:            "fail-flap",
		Events:          []string{"ping_test_failed"},
		AttributesMatch: []string{"ping_test_failed.test-name matches ^isp-a$"},
		ThenCommands:    []string{"set routing-options static route 10.99.11.0/24 next-hop 192.0.2.1"},
	})
	e, s, cur := newEngineWithApplyCallback19381(t, pols)

	for i := range globalActionBudget {
		cur.Store(int64(i * 10))
		name := "fill-" + string(rune('a'+i))
		e.HandleEvent(probeEvent19381("ping_test_failed", "owner", name))
		want := uint64(i + 1)
		waitFor(t, "fill commit "+name, func() bool { return e.Stats().Committed >= want })
	}

	// T=35: first outage parks fail-flap in pending.budget.
	cur.Store(35)
	e.HandleEvent(probeEvent19381("ping_test_failed", "owner", "isp-a"))
	waitFor(t, "first outage parked", func() bool {
		return e.Stats().PendingDeferred == 1 && e.Stats().DeferredBudget == 1 && e.Stats().QueueDepth == 0
	})

	// T=40: recovery supersedes the T=35 parked entry.
	cur.Store(40)
	e.HandleEvent(probeEvent19381("ping_test_completed", "owner", "isp-a"))

	// T=45: second outage arrives while budget is still full -> must replace
	// the superseded T=35 entry instead of dropping as DroppedGlobalBudget.
	cur.Store(45)
	e.HandleEvent(probeEvent19381("ping_test_failed", "owner", "isp-a"))
	waitFor(t, "second outage replaced superseded park", func() bool {
		st := e.Stats()
		return st.DeferredBudget == 2 && st.DroppedStale == 1 && st.PendingDeferred == 1 && st.QueueDepth == 0
	})
	if got := e.Stats().DroppedGlobalBudget; got != 0 {
		t.Fatalf("DroppedGlobalBudget=%d, want 0 (fresh outage after supersede must replace dead park)", got)
	}

	// T=60: slot expires -> the fresh T=45 outage commits!
	cur.Store(60)
	waitFor(t, "fresh outage commits at T=60", func() bool {
		return e.Stats().Committed == 5 && hasStaticRoute19381(s, "10.99.11.0/24") && e.Stats().PendingDeferred == 0
	})
}

// #19381: staleReason must directly return "superseded_verdict" for both
// opposing directions on the same probe and return "" for unaffected probes.
func TestStaleReasonReportsSupersededVerdict19381(t *testing.T) {
	failover := &config.EventPolicy{
		Name:         "failover",
		Events:       []string{"ping_test_failed"},
		ThenCommands: []string{"set system host-name fail"},
	}
	restore := &config.EventPolicy{
		Name:         "restore",
		Events:       []string{"ping_test_completed"},
		ThenCommands: []string{"set system host-name base"},
	}
	e := New(nil, nil)
	defer e.Close()
	applyPolicies9984(e, []*config.EventPolicy{failover, restore})

	tpCompleted := e.evaluateEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
	if len(tpCompleted) != 1 {
		t.Fatalf("expected 1 triggered restore policy, got %d", len(tpCompleted))
	}
	completedAction := plannedAction{
		policyName: "restore",
		semRev:     tpCompleted[0].semRev,
		event:      "ping_test_completed",
		testOwner:  "isp-a",
		testName:   "icmp",
		verdictSeq: tpCompleted[0].verdictSeq,
	}
	if reason := e.staleReason(completedAction); reason != "" {
		t.Fatalf("staleReason before opposing verdict = %q, want empty", reason)
	}

	// Opposing verdict on DIFFERENT probe must not supersede isp-a.
	e.evaluateEvent(probeEvent19381("ping_test_failed", "isp-b", "icmp"))
	if reason := e.staleReason(completedAction); reason != "" {
		t.Fatalf("staleReason after isp-b failure = %q, want empty", reason)
	}

	// Opposing verdict on SAME probe supersedes completedAction.
	tpFailed := e.evaluateEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
	if len(tpFailed) != 1 {
		t.Fatalf("expected 1 triggered failover policy, got %d", len(tpFailed))
	}
	if reason := e.staleReason(completedAction); reason != "superseded_verdict" {
		t.Fatalf("staleReason(completedAction after failure) = %q, want %q", reason, "superseded_verdict")
	}

	// Reverse direction: failedAction is valid until a newer completed arrives.
	failedAction := plannedAction{
		policyName: "failover",
		semRev:     tpFailed[0].semRev,
		event:      "ping_test_failed",
		testOwner:  "isp-a",
		testName:   "icmp",
		verdictSeq: tpFailed[0].verdictSeq,
	}
	if reason := e.staleReason(failedAction); reason != "" {
		t.Fatalf("staleReason(failedAction before recovery) = %q, want empty", reason)
	}
	e.evaluateEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
	if reason := e.staleReason(failedAction); reason != "superseded_verdict" {
		t.Fatalf("staleReason(failedAction after recovery) = %q, want %q", reason, "superseded_verdict")
	}
}

// #19381 R2 (TriggerOn uncommitted-latch supersession + ABA guard):
// On a `within 60 { trigger on 1 }` policy, if ping_test_failed (seq A) arms
// onLatched and parks in pending.budget / HA standby wait / config-lock retry,
// then ping_test_completed (seq B) supersedes seq A, then a fresh live
// ping_test_failed (seq C) arrives BEFORE seq A wakes up:
//  1. evaluateEventLocked must clear the superseded uncommitted latch before
//     withinMatches so seq C triggers instead of being silently suppressed.
//  2. When seq A later wakes up and drops as superseded_verdict, its
//     releaseEdgeLatch must NOT clear seq C's active or committed edge latch.
func TestTriggerOnSupersededUncommittedLatchAllowsRefire19381(t *testing.T) {
	t.Run("BudgetDeferred", func(t *testing.T) {
		pols := make([]*config.EventPolicy, 0, 5)
		for i := range 4 {
			name := "fill-" + string(rune('a'+i))
			pols = append(pols, &config.EventPolicy{
				Name:            name,
				Events:          []string{"ping_test_failed"},
				AttributesMatch: []string{"ping_test_failed.test-name matches ^" + name + "$"},
				ThenCommands:    []string{"set system host-name " + name},
			})
		}
		pols = append(pols, &config.EventPolicy{
			Name:            "fail-on1",
			Events:          []string{"ping_test_failed"},
			AttributesMatch: []string{"ping_test_failed.test-name matches ^isp-a$"},
			WithinClauses:   []*config.EventWithin{{Seconds: 60, TriggerOn: 1}},
			ThenCommands:    []string{"set routing-options static route 10.99.21.0/24 next-hop 192.0.2.1"},
		})
		e, s, cur := newEngineWithApplyCallback19381(t, pols)

		for i := range globalActionBudget {
			cur.Store(int64(i * 10))
			name := "fill-" + string(rune('a'+i))
			e.HandleEvent(probeEvent19381("ping_test_failed", "owner", name))
			want := uint64(i + 1)
			waitFor(t, "fill commit "+name, func() bool { return e.Stats().Committed >= want })
		}

		// T=35: seq A parks fail-on1 in pending.budget with onLatched armed.
		cur.Store(35)
		e.HandleEvent(probeEvent19381("ping_test_failed", "owner", "isp-a"))
		waitFor(t, "seq A budget-parked", func() bool {
			return e.Stats().PendingDeferred == 1 && e.Stats().DeferredBudget == 1 && e.Stats().QueueDepth == 0
		})

		// T=40: recovery supersedes seq A while it is still parked.
		cur.Store(40)
		e.HandleEvent(probeEvent19381("ping_test_completed", "owner", "isp-a"))

		// T=45: second outage arrives within the 60s window BEFORE seq A wakes!
		// Must clear seq A's superseded uncommitted latch, trigger, and replace
		// the parked budget entry.
		cur.Store(45)
		e.HandleEvent(probeEvent19381("ping_test_failed", "owner", "isp-a"))
		waitFor(t, "seq C replaced superseded budget entry", func() bool {
			st := e.Stats()
			return st.DeferredBudget == 2 && st.DroppedStale == 1 && st.PendingDeferred == 1 && st.QueueDepth == 0
		})

		// T=60: slot expires -> seq C commits failover route and keeps committed latch armed.
		cur.Store(60)
		waitFor(t, "seq C commits at T=60", func() bool {
			return e.Stats().Committed == 5 && hasStaticRoute19381(s, "10.99.21.0/24") && e.Stats().PendingDeferred == 0
		})
		waitCooldownArmed19381(t, e, "fail-on1")
		e.mu.Lock()
		latched := e.runtime["fail-on1"].onLatched["ping_test_failed"]
		_, hasPending := e.runtime["fail-on1"].pendingLatch["ping_test_failed"]
		e.mu.Unlock()
		if !latched || hasPending {
			t.Fatalf("post-commit latch state: onLatched=%v hasPending=%v, want true/false", latched, hasPending)
		}
	})

	t.Run("HAStandbyHeld", func(t *testing.T) {
		const routeDest = "10.99.22.0/24"
		failover := &config.EventPolicy{
			Name:          "fail-on1",
			Events:        []string{"ping_test_failed"},
			WithinClauses: []*config.EventWithin{{Seconds: 60, TriggerOn: 1}},
			ThenCommands:  []string{"set routing-options static route " + routeDest + " next-hop 192.0.2.1"},
		}
		e, s, cur := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failover})

		// Standby holds seq A inside waitForPublishEnabled with onLatched armed.
		e.SetPublishEnabled(false)
		cur.Store(0)
		e.HandleEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
		waitFor(t, "seq A held in HA standby wait", func() bool { return e.Stats().QueueDepth == 0 })

		// Recovery supersedes seq A, then second outage (seq C) arrives within 60s.
		cur.Store(10)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
		cur.Store(20)
		e.HandleEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
		waitFor(t, "seq C queued behind HA-held seq A", func() bool { return e.Stats().QueueDepth == 1 })

		// Promotion: seq A drops as superseded_verdict (must NOT wipe seq C's
		// latch), and seq C commits the live failover route!
		e.SetPublishEnabled(true)
		waitFor(t, "seq A dropped stale and seq C commits", func() bool {
			st := e.Stats()
			return st.DroppedStale == 1 && st.Committed == 1 && hasStaticRoute19381(s, routeDest)
		})
		waitCooldownArmed19381(t, e, "fail-on1")
		e.mu.Lock()
		latched := e.runtime["fail-on1"].onLatched["ping_test_failed"]
		_, hasPending := e.runtime["fail-on1"].pendingLatch["ping_test_failed"]
		e.mu.Unlock()
		if !latched || hasPending {
			t.Fatalf("post-commit latch state: onLatched=%v hasPending=%v, want true/false", latched, hasPending)
		}
	})

	t.Run("QueuedLockWaiting", func(t *testing.T) {
		const routeDest = "10.99.23.0/24"
		failover := &config.EventPolicy{
			Name:          "fail-on1",
			Events:        []string{"ping_test_failed"},
			WithinClauses: []*config.EventWithin{{Seconds: 60, TriggerOn: 1}},
			ThenCommands:  []string{"set routing-options static route " + routeDest + " next-hop 192.0.2.1"},
		}
		e, s, cur := newEngineWithApplyCallback19381(t, []*config.EventPolicy{failover})
		fastRetry(e)

		if err := s.EnterConfigureSession("operator"); err != nil {
			t.Fatalf("hold lock: %v", err)
		}

		// seq A retries on held config lock with onLatched armed.
		cur.Store(0)
		e.HandleEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
		waitFor(t, "seq A retrying under held lock", func() bool { return e.Stats().Retried >= 1 })

		// Recovery supersedes seq A, then second outage (seq C) arrives within
		// fastRetry's 10s lock-retry deadline and within the 60s window.
		cur.Store(3)
		e.HandleEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
		cur.Store(6)
		e.HandleEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
		waitFor(t, "seq C queued behind lock-retrying seq A", func() bool {
			st := e.Stats()
			return st.QueueDepth == 1 || st.DroppedStale >= 1
		})

		if !s.ExitConfigureSession("operator") {
			t.Fatal("release lock")
		}
		waitFor(t, "seq A dropped stale and seq C commits", func() bool {
			st := e.Stats()
			return st.DroppedStale == 1 && st.Committed == 1 && hasStaticRoute19381(s, routeDest)
		})
		waitCooldownArmed19381(t, e, "fail-on1")
		e.mu.Lock()
		latched := e.runtime["fail-on1"].onLatched["ping_test_failed"]
		_, hasPending := e.runtime["fail-on1"].pendingLatch["ping_test_failed"]
		e.mu.Unlock()
		if !latched || hasPending {
			t.Fatalf("post-commit latch state: onLatched=%v hasPending=%v, want true/false", latched, hasPending)
		}
	})
}

// #19381 R2: supersede verdictSeq ordering must keep the strictly newer
// same-revision verdict in BOTH directions while conserving budgetInFlight:
//  1. An older delayed replay (verdictSeq 2) must not overwrite a fresher
//     queued action (verdictSeq 5).
//  2. A fresher budgetReplay (verdictSeq 7) must replace an older non-replay
//     queued action (verdictSeq 5) instead of letting the older entry win.
func TestSupersedeVerdictSeqOrdering19381(t *testing.T) {
	t.Run("OlderReplayYieldsToFresherQueued", func(t *testing.T) {
		e := New(nil, nil)
		defer e.Close()

		fresher := plannedAction{
			policyName: "p",
			semRev:     "rev-1",
			event:      "ping_test_failed",
			verdictSeq: 5,
		}
		if !e.enqueue(fresher) {
			t.Fatal("enqueue(fresher) failed")
		}

		older := plannedAction{
			policyName: "p",
			semRev:     "rev-1",
			event:      "ping_test_failed",
			verdictSeq: 2,
		}
		if !e.enqueue(older) {
			t.Fatal("enqueue(older) failed")
		}
		got := <-e.actions
		if got.verdictSeq != 5 {
			t.Fatalf("queued verdictSeq=%d, want 5 (older replay clobbered fresher action)", got.verdictSeq)
		}
	})

	t.Run("NewerBudgetReplayReplacesOlderQueuedAndConservesClaim", func(t *testing.T) {
		e := New(nil, nil)
		defer e.Close()

		older := plannedAction{
			policyName: "p",
			semRev:     "rev-1",
			event:      "ping_test_failed",
			verdictSeq: 5,
		}
		if !e.enqueue(older) {
			t.Fatal("enqueue(older) failed")
		}

		e.pending.budgetInFlight.Store(1)
		newerBudget := plannedAction{
			policyName:   "p",
			semRev:       "rev-1",
			event:        "ping_test_failed",
			verdictSeq:   7,
			budgetReplay: true,
		}
		if !e.enqueue(newerBudget) {
			t.Fatal("enqueue(newerBudget) failed")
		}
		if got := e.pending.budgetInFlight.Load(); got != 1 {
			t.Fatalf("budgetInFlight=%d, want 1", got)
		}
		got := <-e.actions
		if got.verdictSeq != 7 || !got.budgetReplay {
			t.Fatalf("queued action = {verdictSeq:%d budgetReplay:%v}, want {7 true}", got.verdictSeq, got.budgetReplay)
		}
	})
}

// #19381 R2: on a multi-event policy with `trigger on`, replacing a superseded
// pending.budget entry for event A with a fresh entry for event B in
// deferBudget must release event A's uncommitted edge latch.
func TestDeferBudgetMultiEventReplacementReleasesOldLatch19381(t *testing.T) {
	pol := &config.EventPolicy{
		Name:          "multi",
		Events:        []string{"ping_test_failed", "ping_test_completed"},
		WithinClauses: []*config.EventWithin{{Seconds: 60, TriggerOn: 1}},
		ThenCommands:  []string{"set system host-name multi"},
	}
	e := New(nil, nil)
	defer e.Close()
	// Hold deferredWorker off the empty global budget so it cannot drain the
	// parked entries before the replacement assertions below run.
	e.budgetSlotAvailableFn = func() bool { return false }
	e.budgetWakeAtFn = func(now time.Time) time.Time { return now.Add(time.Hour) }
	applyPolicies9984(e, []*config.EventPolicy{pol})

	// Evaluate ping_test_failed -> arms onLatched["ping_test_failed"] + pendingLatch.
	tpFail := e.evaluateEvent(probeEvent19381("ping_test_failed", "isp-a", "icmp"))
	if len(tpFail) != 1 {
		t.Fatalf("expected 1 trigger for failed, got %d", len(tpFail))
	}
	ops, ok := e.classifyPlan(pol)
	if !ok {
		t.Fatal("classifyPlan failed")
	}
	failAct := plannedAction{
		policyName: pol.Name,
		semRev:     tpFail[0].semRev,
		event:      "ping_test_failed",
		testOwner:  "isp-a",
		testName:   "icmp",
		verdictSeq: tpFail[0].verdictSeq,
		ops:        ops,
	}
	if !e.deferBudget(failAct) {
		t.Fatal("deferBudget(failAct) returned false")
	}

	// Evaluate ping_test_completed -> supersedes failAct and arms completed latch.
	tpComp := e.evaluateEvent(probeEvent19381("ping_test_completed", "isp-a", "icmp"))
	if len(tpComp) != 1 {
		t.Fatalf("expected 1 trigger for completed, got %d", len(tpComp))
	}
	compAct := plannedAction{
		policyName: pol.Name,
		semRev:     tpComp[0].semRev,
		event:      "ping_test_completed",
		testOwner:  "isp-a",
		testName:   "icmp",
		verdictSeq: tpComp[0].verdictSeq,
		ops:        ops,
	}
	if !e.deferBudget(compAct) {
		t.Fatal("deferBudget(compAct) returned false; should replace superseded failAct")
	}

	e.mu.Lock()
	failLatched := e.runtime["multi"].onLatched["ping_test_failed"]
	compLatched := e.runtime["multi"].onLatched["ping_test_completed"]
	e.mu.Unlock()
	if failLatched {
		t.Fatal("replaced superseded event ping_test_failed leaked onLatched=true")
	}
	if !compLatched {
		t.Fatal("replacement event ping_test_completed lost onLatched=true")
	}
	if st := e.Stats(); st.PendingDeferred != 1 || st.DroppedStale != 1 {
		t.Fatalf("stats=%+v, want PendingDeferred=1 DroppedStale=1", st)
	}
}

// #19381 R2: probeVerdictTracker caps byProbe at maxTrackedProbeVerdicts and
// evicts the least-recently-updated probe entry when inserting past the cap.
func TestVerdictTrackerEvictsOldestAtCapacity19381(t *testing.T) {
	e := New(nil, nil)
	defer e.Close()

	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range maxTrackedProbeVerdicts {
		e.recordProbeVerdictLocked(rpm.Event{
			Name:      "ping_test_completed",
			TestOwner: "owner",
			TestName:  "t-" + string(rune('A'+(i/1000))) + "-" + time.Duration(i).String(),
		})
	}
	if got := len(e.verdicts.byProbe); got != maxTrackedProbeVerdicts {
		t.Fatalf("len(byProbe)=%d, want %d", got, maxTrackedProbeVerdicts)
	}
	oldestKey := probeVerdictKey{owner: "owner", test: "t-A-" + time.Duration(0).String()}
	if _, ok := e.verdicts.byProbe[oldestKey]; !ok {
		t.Fatalf("expected oldest key %+v to exist at cap", oldestKey)
	}

	// Inserting one more distinct probe must evict the oldest (seq=1) entry
	// and keep len(byProbe) == maxTrackedProbeVerdicts.
	newestKey := probeVerdictKey{owner: "owner", test: "newest-probe"}
	e.recordProbeVerdictLocked(rpm.Event{
		Name:      "ping_test_failed",
		TestOwner: newestKey.owner,
		TestName:  newestKey.test,
	})
	if got := len(e.verdicts.byProbe); got != maxTrackedProbeVerdicts {
		t.Fatalf("len(byProbe) after eviction = %d, want %d", got, maxTrackedProbeVerdicts)
	}
	if _, ok := e.verdicts.byProbe[oldestKey]; ok {
		t.Fatalf("oldest key %+v was not evicted past cap", oldestKey)
	}
	if _, ok := e.verdicts.byProbe[newestKey]; !ok {
		t.Fatalf("newest key %+v missing after insert", newestKey)
	}
}
