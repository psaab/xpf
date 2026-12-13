package trafficgen

import (
	"context"
	"time"
)

// pacer meters a stream to a target rate of units per second (packets/sec or
// bytes/sec) using a fixed-origin deadline schedule with no cumulative drift.
// Waiting is context-cancelable so a low-PPS run stops promptly on shutdown.
type pacer struct {
	rate     float64
	now      func() time.Time
	sleepCtx func(context.Context, time.Duration) bool
	started  bool
	start    time.Time
	units    float64
}

func newPacer(rate float64) *pacer {
	return &pacer{
		rate:     rate,
		now:      time.Now,
		sleepCtx: sleepWithContext,
	}
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// reserve accounts for n units and waits until due or ctx cancellation.
// Returns false if ctx was cancelled before the deadline elapsed.
func (p *pacer) reserve(ctx context.Context, n float64) bool {
	if p.rate <= 0 {
		return ctx.Err() == nil
	}
	t := p.now()
	if !p.started {
		p.start, p.started = t, true
	}
	p.units += n
	dueNs := p.units / p.rate * float64(time.Second)
	target := p.start.Add(time.Duration(dueNs))
	if d := target.Sub(t); d > 0 {
		return p.sleepCtx(ctx, d)
	}
	return ctx.Err() == nil
}
