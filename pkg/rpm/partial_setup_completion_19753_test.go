package rpm

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
)

func TestPartialSetupHoldSuppressesPingTestCompleted19753(t *testing.T) {
	setupErr := fmt.Errorf("%w: probe pin held during reprogram", ErrProbeSetup)
	pathErr := errors.New("probe timeout")

	cases := []struct {
		name          string
		outcomes      []error
		wantCompleted int
		wantProbeFail int
	}{
		{
			name:          "success_then_setup_hold",
			outcomes:      []error{nil, setupErr},
			wantCompleted: 0,
			wantProbeFail: 0,
		},
		{
			name:          "setup_hold_then_success",
			outcomes:      []error{setupErr, nil},
			wantCompleted: 0,
			wantProbeFail: 0,
		},
		{
			name:          "all_setup_hold",
			outcomes:      []error{setupErr, setupErr},
			wantCompleted: 0,
			wantProbeFail: 0,
		},
		{
			name:          "all_success_control",
			outcomes:      []error{nil, nil},
			wantCompleted: 1,
			wantProbeFail: 0,
		},
		{
			name:          "success_then_path_failure",
			outcomes:      []error{nil, pathErr},
			wantCompleted: 0,
			wantProbeFail: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			key := routing.ProbeTestKey("WAN", "t")
			m.results[key] = &ProbeResult{
				ProbeName:  "WAN",
				TestName:   "t",
				ProbeType:  "icmp-ping",
				LastStatus: "fail",
			}

			var (
				mu     sync.Mutex
				events []Event
				idx    int
			)
			m.SetEventCallback(func(ev Event) {
				mu.Lock()
				events = append(events, ev)
				mu.Unlock()
			})
			m.probeFn = func(_ context.Context, _ *config.RPMTest, _ string) (time.Duration, error) {
				err := tc.outcomes[idx]
				idx++
				if err != nil {
					return 0, err
				}
				return 2 * time.Millisecond, nil
			}

			test := &config.RPMTest{
				Name:                "t",
				ProbeType:           "icmp-ping",
				Target:              "198.51.100.1",
				ProbeCount:          len(tc.outcomes),
				ThresholdSuccessive: 1,
			}
			m.runSingleTest(context.Background(), "WAN", test, key, len(tc.outcomes), 0, 1)

			var gotCompleted, gotProbeFail int
			for _, ev := range events {
				switch ev.Name {
				case "ping_test_completed":
					gotCompleted++
				case "ping_probe_failed":
					gotProbeFail++
				}
			}
			if gotCompleted != tc.wantCompleted {
				t.Errorf("ping_test_completed count = %d, want %d (events=%+v)", gotCompleted, tc.wantCompleted, events)
			}
			if gotProbeFail != tc.wantProbeFail {
				t.Errorf("ping_probe_failed count = %d, want %d (events=%+v)", gotProbeFail, tc.wantProbeFail, events)
			}
		})
	}
}
