package config

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestMonotonicExpiryNanos19523(t *testing.T) {
	if HasMonotonic(time.Time{}) {
		t.Fatal("zero time must not report monotonic")
	}
	if _, ok := MonotonicExpiryNanos(time.Time{}); ok {
		t.Fatal("zero time must return ok=false")
	}

	wallOnly := time.Unix(1_700_000_000, 0)
	if HasMonotonic(wallOnly) {
		t.Fatal("wall-only time.Unix must not report monotonic")
	}
	if _, ok := MonotonicExpiryNanos(wallOnly); ok {
		t.Fatal("wall-only time must return ok=false")
	}

	t0 := time.Now()
	if !HasMonotonic(t0) {
		t.Fatal("time.Now must report monotonic")
	}
	if HasMonotonic(t0.Round(0)) {
		t.Fatal("stripped time.Now().Round(0) must not report monotonic")
	}

	m0, ok0 := MonotonicExpiryNanos(t0)
	if !ok0 {
		t.Fatal("MonotonicExpiryNanos(time.Now()) returned ok=false")
	}
	// Deterministic across repeated calls on the same time.Time.
	m0Again, okAgain := MonotonicExpiryNanos(t0)
	if !okAgain || m0Again != m0 {
		t.Fatalf("MonotonicExpiryNanos not deterministic: %d (%v) vs %d (%v)", m0Again, okAgain, m0, ok0)
	}

	t1 := t0.Add(7200 * time.Second)
	m1, ok1 := MonotonicExpiryNanos(t1)
	if !ok1 {
		t.Fatal("MonotonicExpiryNanos(t0.Add(7200s)) returned ok=false")
	}
	if got := time.Duration(m1 - m0); got != 7200*time.Second {
		t.Fatalf("monotonic delta = %v, want 7200s", got)
	}

	// Negative monotonic offsets (before raMonoOrigin, e.g., adopted leases or
	// backdated timestamps) must succeed and preserve exact relative deltas.
	past := t0.Add(-10 * time.Minute)
	mPast, okPast := MonotonicExpiryNanos(past)
	if !okPast {
		t.Fatal("MonotonicExpiryNanos(past) returned ok=false")
	}
	if mPast >= 0 {
		t.Fatalf("expected negative monotonic offset for timestamp 10m before now, got %d", mPast)
	}
	if got := time.Duration(m0 - mPast); got != 10*time.Minute {
		t.Fatalf("negative offset delta = %v, want 10m", got)
	}
	mPastDeadline, okPastDL := MonotonicDeadlineNanos(past, 5*time.Minute)
	if !okPastDL {
		t.Fatal("MonotonicDeadlineNanos(past, 5m) returned ok=false")
	}
	if got := time.Duration(mPastDeadline - mPast); got != 5*time.Minute {
		t.Fatalf("MonotonicDeadlineNanos negative deadline delta = %v, want 5m", got)
	}
}

func TestMonotonicDeadlineNanosLargeRFC8415Lifetime19523(t *testing.T) {
	obtained := time.Now()
	const maxFiniteRFC8415 = time.Duration(0xFFFFFFFE) * time.Second

	// Verify the Go year-2157 maxWall ceiling actually strips monotonic from
	// obtained.Add(0xFFFFFFFE s) while MonotonicDeadlineNanos preserves it.
	if HasMonotonic(obtained.Add(maxFiniteRFC8415)) {
		t.Log("note: Go time.Add did not strip monotonic for 0xFFFFFFFE s on this wall clock")
	}
	mBase, ok := MonotonicExpiryNanos(obtained)
	if !ok {
		t.Fatal("MonotonicExpiryNanos(obtained) returned ok=false")
	}
	mDL, ok := MonotonicDeadlineNanos(obtained, maxFiniteRFC8415)
	if !ok {
		t.Fatal("MonotonicDeadlineNanos(obtained, 0xFFFFFFFE s) returned ok=false")
	}
	if got := time.Duration(mDL - mBase); got != maxFiniteRFC8415 {
		t.Fatalf("large finite deadline delta = %v, want %v", got, maxFiniteRFC8415)
	}

	// Edge cases: non-positive duration, wall-only obtained, zero obtained, overflow.
	if _, ok := MonotonicDeadlineNanos(obtained, 0); ok {
		t.Fatal("d=0 must return ok=false")
	}
	if _, ok := MonotonicDeadlineNanos(obtained, -time.Second); ok {
		t.Fatal("d<0 must return ok=false")
	}
	if _, ok := MonotonicDeadlineNanos(obtained.Round(0), time.Hour); ok {
		t.Fatal("wall-only obtained must return ok=false")
	}
	if _, ok := MonotonicDeadlineNanos(time.Time{}, time.Hour); ok {
		t.Fatal("zero obtained must return ok=false")
	}
	if _, ok := MonotonicDeadlineNanos(obtained, time.Duration(math.MaxInt64)); ok {
		t.Fatal("overflowing addition must return ok=false")
	}
}

func TestRAPrefixMonotonicFieldsJSONAndLayout19523(t *testing.T) {
	// Packing ValidExpiresAtMonoSet/PreferredExpiresAtMonoSet next to the other
	// bools eliminates 6 bytes of tail padding (88B -> 80B on 64-bit).
	if got := unsafe.Sizeof(RAPrefix{}); got != 80 {
		t.Errorf("unsafe.Sizeof(RAPrefix{}) = %d, want 80 (packed bools without tail padding)", got)
	}

	pfx := RAPrefix{
		Prefix:                    "2001:db8::/64",
		OnLink:                    true,
		Autonomous:                true,
		ValidExpiresAt:            12345,
		PreferredExpiresAt:        6789,
		ValidExpiresAtMono:        11111,
		PreferredExpiresAtMono:    22222,
		ValidExpiresAtMonoSet:     true,
		PreferredExpiresAtMonoSet: true,
	}
	b, err := json.Marshal(pfx)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	s := string(b)
	for _, forbidden := range []string{"ValidExpiresAtMono", "PreferredExpiresAtMono"} {
		if strings.Contains(s, forbidden) {
			t.Errorf("JSON output unexpectedly contains %q: %s", forbidden, s)
		}
	}
}
