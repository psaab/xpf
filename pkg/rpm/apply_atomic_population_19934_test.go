package rpm

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestApplyPublishesCompletePopulationBeforeStartingProbes_19934 reproduces
// #19934: when Apply carries a failed sibling and adds a fast new test, the
// complete replacement results table must be published BEFORE any probe loop
// starts, so even an immediate transition on the new test always carries the
// failed sibling in its transition snapshot.
func TestApplyPublishesCompletePopulationBeforeStartingProbes_19934(t *testing.T) {
	m := New()
	defer m.StopAll()

	var (
		mu         sync.Mutex
		snapshots  [][]ProbeVerdict
		probeReady = make(chan struct{})
	)
	m.SetTransitionCallback(func(tr Transition) {
		mu.Lock()
		snapshots = append(snapshots, append([]ProbeVerdict(nil), tr.Verdicts...))
		mu.Unlock()
	})

	// Seed an initial failing probe/test "WAN/fail-sibling".
	failErr := errors.New("simulated probe timeout")
	m.probeFn = func(ctx context.Context, test *config.RPMTest, key string) (time.Duration, error) {
		if test.Name == "fail-sibling" {
			return 0, failErr
		}
		return time.Millisecond, nil
	}

	cfg1 := &config.RPMConfig{
		Probes: map[string]*config.RPMProbe{
			"WAN": {
				Name: "WAN",
				Tests: map[string]*config.RPMTest{
					"fail-sibling": {
						Name:                "fail-sibling",
						ProbeType:           "icmp-ping",
						Target:              "198.51.100.1",
						ProbeCount:          1,
						ProbeInterval:       1,
						TestInterval:        60,
						ThresholdSuccessive: 1,
					},
				},
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Apply(ctx, cfg1)

	// Wait until fail-sibling has transitioned to fail.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if res := m.Results(); len(res) == 1 && res[0].LastStatus == "fail" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if res := m.Results(); len(res) != 1 || res[0].LastStatus != "fail" {
		t.Fatalf("setup: expected fail-sibling=fail, got %+v", res)
	}

	// Reset recorded snapshots and reapply with 20 fast-passing siblings PLUS
	// the unchanged carried failed sibling. Any fast test transitioning on its
	// very first probe MUST see fail-sibling="fail" in its Verdicts snapshot.
	mu.Lock()
	snapshots = nil
	mu.Unlock()

	var fastOnce sync.Once
	m.probeFn = func(ctx context.Context, test *config.RPMTest, key string) (time.Duration, error) {
		if test.Name == "fail-sibling" {
			// Hold the failed sibling so its carried verdict must come from
			// the pre-published table, not a fresh probe cycle.
			<-ctx.Done()
			return 0, ctx.Err()
		}
		fastOnce.Do(func() { close(probeReady) })
		return time.Millisecond, nil
	}

	tests := map[string]*config.RPMTest{
		"fail-sibling": cfg1.Probes["WAN"].Tests["fail-sibling"],
	}
	for i := 0; i < 20; i++ {
		name := "fast-" + string(rune('a'+i))
		tests[name] = &config.RPMTest{
			Name:                name,
			ProbeType:           "icmp-ping",
			Target:              "198.51.100.2",
			ProbeCount:          1,
			ProbeInterval:       1,
			TestInterval:        60,
			ThresholdSuccessive: 1,
		}
	}
	cfg2 := &config.RPMConfig{
		Probes: map[string]*config.RPMProbe{
			"WAN": {Name: "WAN", Tests: tests},
		},
	}

	m.Apply(ctx, cfg2)
	select {
	case <-probeReady:
	case <-time.After(2 * time.Second):
		t.Fatal("fast sibling never ran")
	}

	// Wait until all 20 fast siblings have emitted their pass transition.
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(snapshots)
		mu.Unlock()
		if n >= 20 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	mu.Lock()
	gotSnaps := append([][]ProbeVerdict(nil), snapshots...)
	mu.Unlock()
	if len(gotSnaps) == 0 {
		t.Fatal("no transitions recorded after reapply")
	}
	for idx, snap := range gotSnaps {
		if len(snap) != len(tests) {
			t.Fatalf("transition %d published partial population: len=%d, want %d (#19934)", idx, len(snap), len(tests))
		}
		foundFail := false
		for _, v := range snap {
			if v.ProbeName == "WAN" && v.TestName == "fail-sibling" && v.LastStatus == "fail" {
				foundFail = true
				break
			}
		}
		if !foundFail {
			t.Fatalf("transition %d omitted carried FAIL sibling from snapshot: %+v (#19934)", idx, snap)
		}
	}
}
