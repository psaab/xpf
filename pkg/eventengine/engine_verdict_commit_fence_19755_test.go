package eventengine

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestOpposingVerdictDuringCandidateValidationAbortsCommit19755(t *testing.T) {
	newFailoverPolicy := func() *config.EventPolicy {
		return &config.EventPolicy{
			Name:   "failover-wan1",
			Events: []string{"ping_test_failed"},
			AttributesMatch: []string{
				"ping_test_failed.test-owner matches ^wan$",
				"ping_test_failed.test-name matches ^primary$",
			},
			ThenCommands: []string{"set routing-options static route 198.51.100.0/24 next-hop 192.0.2.2"},
		}
	}

	t.Run("RecoveryAtBeforeCandidateCheckAbortsCommitCooldownAndBudget", func(t *testing.T) {
		e, s, _ := newEngineWithApplyCallback19381(t, []*config.EventPolicy{newFailoverPolicy()})
		defer e.Close()

		e.beforeCandidateCheckFn = func() {
			// Inject recovery after CommitCheckAs succeeds; no recovery policy
			// exists — verdict supersession alone must stop the failover commit.
			e.HandleEvent(probeEvent19381("ping_test_completed", "wan", "primary"))
		}

		e.HandleEvent(probeEvent19381("ping_test_failed", "wan", "primary"))

		waitFor(t, "stale failover dropped after post-check recovery", func() bool {
			return e.Stats().DroppedStale >= 1
		})
		if st := e.Stats(); st.Committed != 0 || st.SkippedNoChange != 0 || st.Rejected != 0 {
			t.Fatalf("unexpected stats after post-check recovery: %+v", st)
		}
		if hasStaticRoute19381(s, "198.51.100.0/24") {
			t.Fatal("obsolete failover route committed despite opposing recovery during CommitCheck")
		}
		// Cooldown must NOT be armed and global commit budget must NOT be consumed.
		e.mu.Lock()
		rt := e.runtime["failover-wan1"]
		lastTrig := rt.lastTrigger()
		e.mu.Unlock()
		if !lastTrig.IsZero() {
			t.Fatalf("cooldown armed (%v) despite stale abort", lastTrig)
		}
		e.budgetMu.Lock()
		used := e.budgetCount
		e.budgetMu.Unlock()
		if used != 0 {
			t.Fatalf("budgetCount = %d, want 0", used)
		}
	})

	t.Run("RecoveryAtBeforePromoteRefundsBudgetAndAbortsCommit", func(t *testing.T) {
		e, s, _ := newEngineWithApplyCallback19381(t, []*config.EventPolicy{newFailoverPolicy()})
		defer e.Close()

		e.beforePromoteFn = func() {
			// Inject recovery after reserveGlobalCommit + AuthorizeSystemCommitAs.
			e.HandleEvent(probeEvent19381("ping_test_completed", "wan", "primary"))
		}

		e.HandleEvent(probeEvent19381("ping_test_failed", "wan", "primary"))

		waitFor(t, "stale failover dropped at promotion fence", func() bool {
			return e.Stats().DroppedStale >= 1
		})
		if st := e.Stats(); st.Committed != 0 || st.Rejected != 0 {
			t.Fatalf("unexpected stats after promotion-fence recovery: %+v", st)
		}
		if hasStaticRoute19381(s, "198.51.100.0/24") {
			t.Fatal("obsolete failover route committed despite recovery before promote")
		}
		e.budgetMu.Lock()
		used := e.budgetCount
		e.budgetMu.Unlock()
		if used != 0 {
			t.Fatalf("global commit budget not refunded on promotion-fence abort: count=%d", used)
		}
	})

	t.Run("UnchangedVerdictControlCommitsNormally", func(t *testing.T) {
		e, s, _ := newEngineWithApplyCallback19381(t, []*config.EventPolicy{newFailoverPolicy()})
		defer e.Close()

		calledCheck := false
		calledPromote := false
		e.beforeCandidateCheckFn = func() { calledCheck = true }
		e.beforePromoteFn = func() { calledPromote = true }

		e.HandleEvent(probeEvent19381("ping_test_failed", "wan", "primary"))

		waitFor(t, "control failover committed", func() bool {
			return e.Stats().Committed >= 1
		})
		if !calledCheck || !calledPromote {
			t.Fatalf("expected both seams visited: check=%v promote=%v", calledCheck, calledPromote)
		}
		if !hasStaticRoute19381(s, "198.51.100.0/24") {
			t.Fatal("control failover route missing after commit")
		}
	})
}
