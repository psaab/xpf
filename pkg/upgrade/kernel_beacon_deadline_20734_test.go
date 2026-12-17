package upgrade

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type beaconRecordingKernelSys20734 struct {
	*fakeKernelSystem
	beaconDeadlines []time.Duration
}

func (s *beaconRecordingKernelSys20734) ForwardBeacon(d time.Duration) (bool, error) {
	s.beaconDeadlines = append(s.beaconDeadlines, d)
	return s.fakeKernelSystem.ForwardBeacon(d)
}

func TestNewKernelRunnerRejectsNegativeBeaconDeadline20734(t *testing.T) {
	for _, neg := range []time.Duration{-1 * time.Nanosecond, -500 * time.Millisecond, -5 * time.Second} {
		t.Run(neg.String(), func(t *testing.T) {
			sys := &beaconRecordingKernelSys20734{fakeKernelSystem: newFakeKernelSystem()}
			r, err := NewKernelRunner(KernelConfig{
				JournalPath:     filepath.Join(t.TempDir(), "kernel.state"),
				KernelFloorPath: filepath.Join(t.TempDir(), "kernel.floor"),
				BeaconDeadline:  neg,
				Sys:             sys,
			})
			if err == nil || !strings.Contains(err.Error(), "negative") {
				t.Fatalf("NewKernelRunner(BeaconDeadline=%s) = (%v, %v), want negative-deadline error", neg, r, err)
			}
			if r != nil {
				t.Fatalf("NewKernelRunner(BeaconDeadline=%s) returned non-nil runner on error", neg)
			}
			if len(sys.calls) != 0 || len(sys.beaconDeadlines) != 0 || sys.rebooted || sys.bootOrderFrontWrites != 0 || sys.lastRollWrites != 0 {
				t.Fatalf("rejected NewKernelRunner mutated kernel system state: calls=%v beacons=%v rebooted=%v",
					sys.calls, sys.beaconDeadlines, sys.rebooted)
			}
		})
	}
}

func TestNewKernelRunnerBeaconDeadlineDefaultsAndPositiveReachBeacon20734(t *testing.T) {
	cases := []struct {
		name  string
		input time.Duration
		want  time.Duration
	}{
		{name: "zero_defaults_to_20s", input: 0, want: 20 * time.Second},
		{name: "positive_preserved", input: 5 * time.Second, want: 5 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sys := &beaconRecordingKernelSys20734{fakeKernelSystem: newFakeKernelSystem()}
			dir := t.TempDir()
			journal := filepath.Join(dir, "kernel.state")
			withBootGateJournal(t, journal)
			r, err := NewKernelRunner(KernelConfig{
				JournalPath:     journal,
				KernelFloorPath: filepath.Join(dir, "kernel.floor"),
				BeaconDeadline:  tc.input,
				Sys:             sys,
			})
			if err != nil {
				t.Fatalf("NewKernelRunner(BeaconDeadline=%s) unexpected error: %v", tc.input, err)
			}
			if err := r.Arm("6.18.5-12-generic"); err != nil {
				t.Fatalf("Arm: %v", err)
			}
			sys.running = "6.18.5-12-generic"
			sys.bootCurrent = "0004"
			sys.verifyPass = true
			sys.beaconPass = true

			outcome, err := r.Promote()
			if err != nil {
				t.Fatalf("Promote: %v", err)
			}
			if outcome.Outcome != RollOutcomePromoted {
				t.Fatalf("Promote outcome = %q, want %q", outcome.Outcome, RollOutcomePromoted)
			}
			if len(sys.beaconDeadlines) != 1 || sys.beaconDeadlines[0] != tc.want {
				t.Fatalf("ForwardBeacon deadlines = %v, want [%s]", sys.beaconDeadlines, tc.want)
			}
		})
	}
}
