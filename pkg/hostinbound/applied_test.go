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

	cold := Applied{Known: true}
	if !cold.IsKnown() {
		t.Fatal("cold-boot Known:true must report IsKnown() == true")
	}

	staleLiteral := Applied{Established: true, LastApplyFailed: true, Generation: 3}
	if !staleLiteral.IsKnown() {
		t.Fatal("populated Applied literal must report IsKnown() == true")
	}

	ts := time.Unix(1690000000, 0)
	withTS := Applied{LastFailureAt: ts}
	if got := withTS.LastFailureUnixSec(); got != 1690000000 {
		t.Fatalf("LastFailureUnixSec() = %d, want 1690000000", got)
	}
}
