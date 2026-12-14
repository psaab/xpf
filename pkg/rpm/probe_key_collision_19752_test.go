package rpm

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

func TestSlashContainingProbeAndTestNamesDoNotCollide19752(t *testing.T) {
	rpmCfg := &config.RPMConfig{
		Probes: map[string]*config.RPMProbe{
			"west/core": {
				Name: "west/core",
				Tests: map[string]*config.RPMTest{
					"http": {
						Name:                 "http",
						ProbeType:            "icmp-ping",
						Target:               "198.51.100.1",
						NextHop:              "192.0.2.1",
						DestinationInterface: "ge-0/0/0.0",
						ProbeCount:           1,
						TestInterval:         60,
						ProbeInterval:        1,
						ThresholdSuccessive:  1,
					},
				},
			},
			"west": {
				Name: "west",
				Tests: map[string]*config.RPMTest{
					"core/http": {
						Name:                 "core/http",
						ProbeType:            "icmp-ping",
						Target:               "198.51.100.2",
						NextHop:              "192.0.2.2",
						DestinationInterface: "ge-0/0/1.0",
						ProbeCount:           1,
						TestInterval:         60,
						ProbeInterval:        1,
						ThresholdSuccessive:  1,
					},
				},
			},
		},
	}

	m := New()
	var (
		mu          sync.Mutex
		transitions []Transition
	)
	m.SetTransitionCallback(func(tr Transition) {
		mu.Lock()
		transitions = append(transitions, tr)
		mu.Unlock()
	})
	m.probeFn = func(_ context.Context, test *config.RPMTest, _ string) (time.Duration, error) {
		// Opposite outcomes: ("west/core", "http") fails, ("west", "core/http") passes.
		if test.Target == "198.51.100.1" {
			return 0, errors.New("timeout")
		}
		return 5 * time.Millisecond, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		m.StopAll()
	}()
	m.Apply(ctx, rpmCfg)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(transitions)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	results := m.Results()
	if len(results) != 2 {
		t.Fatalf("Results() returned %d rows, want 2 (no collision): %+v", len(results), results)
	}

	byTuple := make(map[[2]string]*ProbeResult, len(results))
	for _, r := range results {
		byTuple[[2]string{r.ProbeName, r.TestName}] = r
	}
	rFail := byTuple[[2]string{"west/core", "http"}]
	rPass := byTuple[[2]string{"west", "core/http"}]
	if rFail == nil || rPass == nil {
		t.Fatalf("missing expected result tuple: rFail=%v rPass=%v", rFail, rPass)
	}
	if rFail.LastStatus != "fail" || rFail.TotalSent != 1 || rFail.TotalRecv != 0 {
		t.Errorf("(\"west/core\",\"http\") = %+v, want fail with sent=1 recv=0", rFail)
	}
	if rPass.LastStatus != "pass" || rPass.TotalSent != 1 || rPass.TotalRecv != 1 {
		t.Errorf("(\"west\",\"core/http\") = %+v, want pass with sent=1 recv=1", rPass)
	}

	// Verify distinct marks and independent pin failure holds.
	kFail := routing.ProbeTestKey("west/core", "http")
	kPass := routing.ProbeTestKey("west", "core/http")
	if kFail == kPass {
		t.Fatalf("keys collided: %q", kFail)
	}
	m.mu.RLock()
	markFail := m.marks[kFail]
	markPass := m.marks[kPass]
	m.mu.RUnlock()
	if markFail == 0 || markPass == 0 || markFail == markPass {
		t.Fatalf("expected two distinct non-zero marks, got markFail=%d markPass=%d", markFail, markPass)
	}

	m.SetPinInstallResults(map[string]error{kFail: errors.New("egress missing")})
	if err := m.pinInstallError(rpmCfg.Probes["west/core"].Tests["http"], kFail); !errors.Is(err, ErrProbeSetup) {
		t.Errorf("held pin error = %v, want ErrProbeSetup", err)
	}
	if err := m.pinInstallError(rpmCfg.Probes["west"].Tests["core/http"], kPass); err != nil {
		t.Errorf("unheld sibling pin unexpectedly blocked: %v", err)
	}
}
