package hostinbound

import (
	"testing"
	"time"
)

func TestAppliedStateLabelOrder(t *testing.T) {
	cases := []struct {
		name        string
		in          Applied
		wantLabel   string
		wantCurrent bool
	}{
		{
			name:        "never established",
			in:          Applied{Known: true},
			wantLabel:   StateNotEstablished,
			wantCurrent: false,
		},
		{
			name:        "never established with failed first apply",
			in:          Applied{Known: true, LastApplyFailed: true},
			wantLabel:   StateNotEstablished,
			wantCurrent: false,
		},
		{
			name:        "established but latest apply failed is stale",
			in:          Applied{Established: true, LastApplyFailed: true, Generation: 3},
			wantLabel:   StateStale,
			wantCurrent: false,
		},
		{
			name:        "established and current",
			in:          Applied{Known: true, Established: true, Generation: 4},
			wantLabel:   StateCurrent,
			wantCurrent: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.in.StateLabel(); got != tc.wantLabel {
				t.Errorf("StateLabel() = %q, want %q", got, tc.wantLabel)
			}
			if got := tc.in.Current(); got != tc.wantCurrent {
				t.Errorf("Current() = %v, want %v", got, tc.wantCurrent)
			}
		})
	}
}

func TestAppliedIsKnownAndLastFailureUnixSec(t *testing.T) {
	var zero Applied
	if zero.IsKnown() {
		t.Fatal("zero Applied must report IsKnown() == false")
	}
	if zero.LastFailureUnixSec() != 0 {
		t.Fatalf("zero LastFailureUnixSec() = %d, want 0", zero.LastFailureUnixSec())
	}

	ts := time.Unix(1690000000, 0)
	// Every populated field arm must individually satisfy IsKnown().
	arms := []struct {
		name string
		in   Applied
	}{
		{name: "Known", in: Applied{Known: true}},
		{name: "Established", in: Applied{Established: true}},
		{name: "Generation", in: Applied{Generation: 1}},
		{name: "LastApplyFailed", in: Applied{LastApplyFailed: true}},
		{name: "LastFailureAt", in: Applied{LastFailureAt: ts}},
		{name: "GapFenceActive", in: Applied{GapFenceActive: true}},
		{name: "BarrierRetained", in: Applied{BarrierRetained: true}},
		{name: "BarrierPendingDetail", in: Applied{BarrierPendingDetail: "untrust/ge-0-0-0.0 inet6"}},
	}
	for _, tc := range arms {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.in.IsKnown() {
				t.Fatalf("Applied{%s} must report IsKnown() == true", tc.name)
			}
		})
	}

	staleLiteral := Applied{Established: true, LastApplyFailed: true, Generation: 3}
	if !staleLiteral.IsKnown() {
		t.Fatal("populated Applied literal must report IsKnown() == true")
	}

	withTS := Applied{LastFailureAt: ts}
	if got := withTS.LastFailureUnixSec(); got != 1690000000 {
		t.Fatalf("LastFailureUnixSec() = %d, want 1690000000", got)
	}
}
