package ipmon

import (
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/rpm"
)

// TestHandleTransitionConsumesCompactVerdictsAndGenerationOrdering_19936
// verifies #19936 on the ip-monitoring consumer side: HandleTransition consumes
// compact rpm.Transition.Verdicts (with Results == nil) while preserving
// out-of-order generation rejection and full-table authoritative replacement.
func TestHandleTransitionConsumesCompactVerdictsAndGenerationOrdering_19936(t *testing.T) {
	e, _ := newTestEngine(nil)
	e.Apply(testPolicyConfig(), passResults())

	// Newer generation (2) arrives first with fail verdict via compact Verdicts.
	e.HandleTransition(rpm.Transition{
		ProbeName:  "WAN",
		TestName:   "wan-a",
		Status:     "fail",
		Generation: 2,
		Verdicts: []rpm.ProbeVerdict{
			{ProbeName: "WAN", TestName: "wan-a", LastStatus: "fail"},
			{ProbeName: "WAN", TestName: "wan-b", LastStatus: "pass"},
		},
	})
	st := e.Status()
	if len(st) != 1 || !st[0].Failed || st[0].Transitions != 1 {
		t.Fatalf("after gen 2 fail: status = %+v", st)
	}

	// Out-of-order older generation (1) with pass must be ignored.
	e.HandleTransition(rpm.Transition{
		ProbeName:  "WAN",
		TestName:   "wan-a",
		Status:     "pass",
		Generation: 1,
		Verdicts: []rpm.ProbeVerdict{
			{ProbeName: "WAN", TestName: "wan-a", LastStatus: "pass"},
			{ProbeName: "WAN", TestName: "wan-b", LastStatus: "pass"},
		},
	})
	st = e.Status()
	if len(st) != 1 || !st[0].Failed || st[0].Transitions != 1 {
		t.Fatalf("stale gen 1 transition overwrote gen 2 fail: status = %+v", st)
	}

	// Authoritative empty non-nil Verdicts at gen 3 clears all known verdicts.
	e.HandleTransition(rpm.Transition{
		ProbeName:  "WAN",
		TestName:   "wan-a",
		Status:     "pass",
		Generation: 3,
		Verdicts:   []rpm.ProbeVerdict{},
	})
	st = e.Status()
	if len(st) != 1 || st[0].Failed || st[0].Transitions != 2 {
		t.Fatalf("after gen 3 recovery: status = %+v", st)
	}
}

// TestRPMApplyWithCarriedFailDoesNotFlapIPMonPolicy_19934 verifies the
// ip-monitoring side of #19934: when a fast sibling reaches PASS in a complete
// gen-2 transition snapshot that carries an unchanged FAIL sibling, the policy
// stays FAILED with unchanged transition count and Since timestamp.
func TestRPMApplyWithCarriedFailDoesNotFlapIPMonPolicy_19934(t *testing.T) {
	now := time.Date(2026, 12, 15, 6, 0, 0, 0, time.UTC)
	e, _ := newTestEngine(nil)
	e.now = func() time.Time { return now }
	e.Apply(testPolicyConfig(), nil)

	e.HandleTransition(rpm.Transition{
		ProbeName:  "WAN",
		TestName:   "wan-a",
		Status:     "fail",
		Generation: 1,
		Verdicts: []rpm.ProbeVerdict{
			{ProbeName: "WAN", TestName: "wan-a", LastStatus: "fail"},
		},
	})
	before := e.Status()[0]
	if !before.Failed || before.Transitions != 1 || !before.Since.Equal(now) {
		t.Fatalf("setup: unexpected status %+v", before)
	}

	now = now.Add(30 * time.Second)
	e.HandleTransition(rpm.Transition{
		ProbeName:  "WAN",
		TestName:   "wan-b",
		Status:     "pass",
		Generation: 2,
		Verdicts: []rpm.ProbeVerdict{
			{ProbeName: "WAN", TestName: "wan-a", LastStatus: "fail"},
			{ProbeName: "WAN", TestName: "wan-b", LastStatus: "pass"},
		},
	})

	after := e.Status()[0]
	if !after.Failed {
		t.Fatalf("policy recovered despite carried failing sibling: %+v", after)
	}
	if after.Transitions != before.Transitions {
		t.Fatalf("policy transitions bumped %d -> %d (spurious flap, #19934)", before.Transitions, after.Transitions)
	}
	if !after.Since.Equal(before.Since) {
		t.Fatalf("policy Since timestamp shifted %v -> %v", before.Since, after.Since)
	}
}
