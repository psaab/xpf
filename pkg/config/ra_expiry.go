package config

import (
	"math"
	"time"
)

// raMonoOrigin is the process-wide monotonic reference captured once at init.
// Go's time.Now embeds CLOCK_MONOTONIC relative to process start, so
// t.Sub(raMonoOrigin) extracts the exact monotonic nanosecond offset of any
// time.Time carrying a monotonic reading — deterministic across calls and
// invariant across wall-clock steps (#19523).
var raMonoOrigin = time.Now()

// HasMonotonic reports whether t carries a Go monotonic clock reading.
// Per the standard library time package documentation, t.Round(0) strips any
// monotonic reading while leaving wall-only values identical.
func HasMonotonic(t time.Time) bool {
	return !t.IsZero() && t != t.Round(0)
}

// MonotonicExpiryNanos returns t's monotonic reading as nanoseconds relative to
// raMonoOrigin, or (0, false) if either t or raMonoOrigin lacks a monotonic
// clock reading or the delta saturates time.Duration.
func MonotonicExpiryNanos(t time.Time) (int64, bool) {
	if !HasMonotonic(t) || !HasMonotonic(raMonoOrigin) {
		return 0, false
	}
	d := t.Sub(raMonoOrigin)
	if d == math.MaxInt64 || d == math.MinInt64 {
		return 0, false
	}
	return int64(d), true
}

// MonotonicDeadlineNanos returns the monotonic nanosecond deadline for
// obtained+d relative to raMonoOrigin without round-tripping through
// obtained.Add(d). That avoids Go's year-2157 maxWall ceiling, which strips
// the monotonic reading from time.Time.Add for large finite RFC 8415
// lifetimes (> ~130.3y up to 0xFFFFFFFE seconds / ~136.2y) (#19523).
// Returns (0, false) if obtained lacks a monotonic reading, d <= 0, or the
// addition would overflow signed int64.
func MonotonicDeadlineNanos(obtained time.Time, d time.Duration) (int64, bool) {
	if d <= 0 {
		return 0, false
	}
	base, ok := MonotonicExpiryNanos(obtained)
	if !ok {
		return 0, false
	}
	delta := int64(d)
	if base > math.MaxInt64-delta {
		return 0, false
	}
	return base + delta, true
}
