package rpm

import (
	"fmt"
	"testing"
)

// TestPrepareTransitionCompactVerdictsAndStableResults_19936 pins #19936:
//   - prepareTransition emits a compact complete-table Verdicts slice in a
//     single contiguous allocation (O(1) allocations regardless of test count)
//     and does NOT populate full telemetry Results or sort under m.mu.
//   - Generation strictly increments with each transition.
//   - Results() and ResultsVersioned() still return deterministically sorted
//     full ProbeResult snapshots.
func TestPrepareTransitionCompactVerdictsAndStableResults_19936(t *testing.T) {
	m := New()
	m.SetTransitionCallback(func(Transition) {})

	const n = 100
	m.mu.Lock()
	for i := n - 1; i >= 0; i-- {
		pName := fmt.Sprintf("probe-%02d", i%10)
		tName := fmt.Sprintf("test-%03d", i)
		key := pName + "/" + tName
		m.results[key] = &ProbeResult{
			ProbeName:  pName,
			TestName:   tName,
			ProbeType:  "icmp-ping",
			Target:     "198.51.100.1",
			LastStatus: "pass",
		}
	}
	m.mu.Unlock()

	tr, fn := m.prepareTransition("probe-00", "test-000", "fail")
	if fn == nil {
		t.Fatal("expected non-nil transition callback")
	}
	if tr.Generation != 1 {
		t.Fatalf("Generation = %d, want 1", tr.Generation)
	}
	if tr.Results != nil {
		t.Fatalf("prepareTransition should not copy full ProbeResult rows; got len(Results)=%d (#19936)", len(tr.Results))
	}
	if len(tr.Verdicts) != n {
		t.Fatalf("len(Verdicts) = %d, want %d", len(tr.Verdicts), n)
	}
	foundUpdated := false
	for _, v := range tr.Verdicts {
		if v.ProbeName == "probe-00" && v.TestName == "test-000" {
			if v.LastStatus != "fail" {
				t.Fatalf("updated row status = %q, want fail", v.LastStatus)
			}
			foundUpdated = true
		}
	}
	if !foundUpdated {
		t.Fatal("updated row missing from Verdicts snapshot")
	}

	// Allocation bound: prepareTransition must allocate O(1) objects (the single
	// []ProbeVerdict backing array) rather than N+1 per-row ProbeResult structs.
	allocs := testing.AllocsPerRun(50, func() {
		_, _ = m.prepareTransition("probe-00", "test-000", "fail")
	})
	if allocs > 2 {
		t.Fatalf("prepareTransition allocs/op at N=%d = %.1f, want <= 2 (no per-row heap copies or sort under lock, #19936)", n, allocs)
	}

	// Results() and ResultsVersioned() must still return deterministically
	// sorted full snapshots after moving sort outside m.mu.
	res, gen := m.ResultsVersioned()
	if len(res) != n {
		t.Fatalf("ResultsVersioned len = %d, want %d", len(res), n)
	}
	if gen == 0 {
		t.Fatal("ResultsVersioned returned generation 0")
	}
	for i := 1; i < len(res); i++ {
		prev, cur := res[i-1], res[i]
		if prev.ProbeName > cur.ProbeName || (prev.ProbeName == cur.ProbeName && prev.TestName >= cur.TestName) {
			t.Fatalf("ResultsVersioned not sorted at %d: (%s/%s) before (%s/%s)",
				i, prev.ProbeName, prev.TestName, cur.ProbeName, cur.TestName)
		}
	}
}
