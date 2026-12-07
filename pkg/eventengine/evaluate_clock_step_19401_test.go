package eventengine

import (
	"context"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"
)

type countingWarnHandler19401 struct {
	warns atomic.Int64
}

func (h *countingWarnHandler19401) Enabled(context.Context, slog.Level) bool { return true }
func (h *countingWarnHandler19401) Handle(_ context.Context, r slog.Record) error {
	if r.Level == slog.LevelWarn {
		h.warns.Add(1)
	}
	return nil
}
func (h *countingWarnHandler19401) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h *countingWarnHandler19401) WithGroup(string) slog.Handler      { return h }

func TestEventEngineInvalidAttrWarnSurvivesBackwardClockStep19401(t *testing.T) {
	handler := &countingWarnHandler19401{}
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	e := &Engine{nowFn: func() time.Time { return now }}

	// First invalid match warns immediately.
	e.flagAttributesInvalid("pol-19401", "bad-attr", "malformed")
	if got := handler.warns.Load(); got != 1 {
		t.Fatalf("initial warn count = %d, want 1", got)
	}

	// Within 10s: suppressed.
	now = now.Add(5 * time.Second)
	e.flagAttributesInvalid("pol-19401", "bad-attr", "malformed")
	if got := handler.warns.Load(); got != 1 {
		t.Fatalf("control: warn count inside 10s = %d, want 1", got)
	}

	// Backward wall-clock step (-1h): must warn and re-anchor the throttle.
	now = now.Add(-time.Hour)
	e.flagAttributesInvalid("pol-19401", "bad-attr", "malformed")
	if got := handler.warns.Load(); got != 2 {
		t.Fatalf("#19401: backward wall-clock step pinned invalid-attribute warn throttle (warns = %d, want 2)", got)
	}

	// Inside 10s after re-anchor: suppressed again.
	now = now.Add(5 * time.Second)
	e.flagAttributesInvalid("pol-19401", "bad-attr", "malformed")
	if got := handler.warns.Load(); got != 2 {
		t.Fatalf("control: warn count inside 10s after re-anchor = %d, want 2", got)
	}

	// Past 10s after re-anchor: warns again.
	now = now.Add(5 * time.Second)
	e.flagAttributesInvalid("pol-19401", "bad-attr", "malformed")
	if got := handler.warns.Load(); got != 3 {
		t.Fatalf("control: warn count after 10s post-reanchor = %d, want 3", got)
	}
}
