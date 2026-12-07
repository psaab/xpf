package denyaudit

import (
	"math"
	"testing"
	"time"
)

func TestDenyAuditSurvivesBackwardClockStep19401(t *testing.T) {
	t.Run("production_clock_is_monotonic_offset", func(t *testing.T) {
		a := nowNanos()
		b := nowNanos()
		if b < a {
			t.Fatalf("#19401: production nowNanos went backward: %d -> %d", a, b)
		}
		// Monotonic elapsed since process start is far below a 2020+ Unix epoch
		// nanosecond timestamp (~1.5e18); catching a revert back to UnixNano.
		const unix2020Nanos = int64(1577836800) * int64(time.Second)
		if a >= unix2020Nanos {
			t.Fatalf("#19401: production nowNanos = %d looks like wall-clock UnixNano instead of monotonic offset", a)
		}
	})

	t.Run("backward_clock_step_unblocks_and_reanchors", func(t *testing.T) {
		resetForTest()
		now := int64(10 * time.Hour)
		withClock(t, &now)

		emit, sup := Note(SurfaceFabricAuth, "peer:19401")
		if !emit || sup != 0 {
			t.Fatalf("initial Note = (%v, %d), want (true, 0)", emit, sup)
		}

		// Within Interval: must suppress.
		now += int64(Interval / 2)
		if emit, _ := Note(SurfaceFabricAuth, "peer:19401"); emit {
			t.Fatal("control: denial inside Interval must be suppressed")
		}

		// Backward step: must emit, flush suppressed count, and re-anchor window.
		now -= int64(2 * time.Hour)
		emit, sup = Note(SurfaceFabricAuth, "peer:19401")
		if !emit || sup != 1 {
			t.Fatalf("#19401: Note after backward clock step = (%v, %d), want (true, 1)", emit, sup)
		}

		// Subsequent call within Interval of re-anchored timestamp must suppress.
		now += int64(time.Second)
		if emit, _ := Note(SurfaceFabricAuth, "peer:19401"); emit {
			t.Fatal("control: denial inside Interval after re-anchor must be suppressed")
		}

		// Past Interval after re-anchor: must emit with suppressed=1.
		now += int64(Interval)
		emit, sup = Note(SurfaceFabricAuth, "peer:19401")
		if !emit || sup != 1 {
			t.Fatalf("control: Note after Interval post-reanchor = (%v, %d), want (true, 1)", emit, sup)
		}
	})

	t.Run("signed_extreme_forward_jump_no_overflow", func(t *testing.T) {
		resetForTest()
		// Start negative and jump past MaxInt64-10 so now >= b.lastNanos holds
		// while signed (now - b.lastNanos) wraps negative (< int64(Interval)).
		// Unsigned subtraction must recognize the full elapsed distance and emit.
		now := int64(-100)
		withClock(t, &now)

		if emit, _ := Note(SurfaceRESTAPIAuthFail, "edge:19401"); !emit {
			t.Fatal("initial Note must emit")
		}
		now = math.MaxInt64 - 10
		if emit, _ := Note(SurfaceRESTAPIAuthFail, "edge:19401"); !emit {
			t.Fatal("#19401: extreme forward jump wrapped signed subtraction and falsely suppressed")
		}
		// Backward jump back to -100 must also emit and re-anchor cleanly.
		now = -100
		if emit, _ := Note(SurfaceRESTAPIAuthFail, "edge:19401"); !emit {
			t.Fatal("#19401: extreme backward step must emit and re-anchor")
		}
		now = -99
		if emit, _ := Note(SurfaceRESTAPIAuthFail, "edge:19401"); emit {
			t.Fatal("control: call inside Interval after re-anchor must suppress")
		}
	})
}
