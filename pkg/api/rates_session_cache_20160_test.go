package api

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/dataplane"
)

type countingSessionDP20160 struct {
	*dataplane.Manager
	calls      atomic.Int64
	unloaded   atomic.Bool
	v4         int
	v6         int
	gate       chan struct{}
	entered    chan struct{}
	walkFinish chan struct{}
}

func (d *countingSessionDP20160) IsLoaded() bool { return !d.unloaded.Load() }

func (d *countingSessionDP20160) SessionCountContext(ctx context.Context) (int, int, error) {
	d.calls.Add(1)
	if d.entered != nil {
		select {
		case <-d.entered:
		default:
			close(d.entered)
		}
	}
	if d.gate != nil {
		select {
		case <-d.gate:
		case <-ctx.Done():
			return 0, 0, ctx.Err()
		}
	}
	if d.walkFinish != nil {
		select {
		case <-d.walkFinish:
		default:
			close(d.walkFinish)
		}
	}
	return d.v4, d.v6, nil
}

// TestRateSamplerCachesSessionWalksAndCompletesSlowLargeTables20160 pins #20160:
//  1. With no rates reader, 1s rate ticks do NOT walk the session table every
//     second (at most once per idle cache window).
//  2. With an active rates reader, walks remain bounded to at most once per
//     sessionGaugeTTL (3s), never once per 1s tick.
//  3. A slow large-table walk exceeding the per-tick wait budget is NOT aborted
//     and discarded every second; it finishes asynchronously in a single walk
//     and publishes the live session count on the subsequent tick.
func TestRateSamplerCachesSessionWalksAndCompletesSlowLargeTables20160(t *testing.T) {
	t0 := time.Unix(1_730_000_080, 0)

	// 1. Idle (no rates reader): 10 consecutive 1s ticks call SessionCountContext at most once.
	dpIdle := &countingSessionDP20160{Manager: dataplane.New(), v4: 120, v6: 30}
	srvIdle := &Server{dp: dpIdle, rateHistory: NewRateHistory()}
	for sec := 0; sec < 10; sec++ {
		srvIdle.sampleRatesTick(context.Background(), t0.Add(time.Duration(sec)*time.Second))
	}
	if got := dpIdle.calls.Load(); got != 1 {
		t.Fatalf("idle 10s ticks invoked SessionCountContext %d times, want 1", got)
	}
	resIdle := srvIdle.rateHistory.Query(10*time.Minute, "")
	if len(resIdle.Total) != 9 {
		t.Fatalf("expected 9 Total samples across 10 ticks, got %d", len(resIdle.Total))
	}
	if last := resIdle.Total[len(resIdle.Total)-1]; last.ActiveSessions != 150 || last.ActiveSessionsUnavailable {
		t.Fatalf("idle cached Total = %+v, want ActiveSessions=150 available", last)
	}

	// 2. Active reader querying every tick: 10 consecutive 1s ticks call
	// SessionCountContext at most once per sessionGaugeTTL (3s) => <= 4 calls.
	dpActive := &countingSessionDP20160{Manager: dataplane.New(), v4: 200, v6: 50}
	srvActive := &Server{dp: dpActive, rateHistory: NewRateHistory()}
	for sec := 0; sec < 10; sec++ {
		now := t0.Add(time.Duration(sec) * time.Second)
		_ = srvActive.rateHistory.QueryAt(now, 10*time.Minute, "")
		srvActive.sampleRatesTick(context.Background(), now)
	}
	if got := dpActive.calls.Load(); got > 4 || got < 3 {
		t.Fatalf("active-reader 10s ticks invoked SessionCountContext %d times, want 3..4 (at most 1 per %v)", got, sessionGaugeTTL)
	}

	// 3. Large table walk slower than per-tick wait budget: must NOT be killed
	// at waitBudget; subsequent tick receives the completed live session count
	// with zero overlapping duplicate walks.
	gate := make(chan struct{})
	entered := make(chan struct{})
	walkFinish := make(chan struct{})
	dpSlow := &countingSessionDP20160{
		Manager:    dataplane.New(),
		v4:         400000,
		v6:         100000,
		gate:       gate,
		entered:    entered,
		walkFinish: walkFinish,
	}
	hSlow := NewRateHistory()
	hSlow.sessionCache.waitBudget = 15 * time.Millisecond
	hSlow.sessionCache.slowTimeout = 2 * time.Second
	srvSlow := &Server{dp: dpSlow, rateHistory: hSlow}

	// Prime baseline tick so subsequent ticks emit Total samples.
	hSlow.Observe(t0, nil, 0)

	// Tick 1: starts slow walk, stops waiting at 15ms without cancelling it.
	srvSlow.sampleRatesTick(context.Background(), t0.Add(1*time.Second))
	<-entered
	// Tick 2 while walk is still running: must NOT start a second walk.
	srvSlow.sampleRatesTick(context.Background(), t0.Add(2*time.Second))
	if got := dpSlow.calls.Load(); got != 1 {
		close(gate)
		t.Fatalf("overlapping ticks started %d walks, want 1", got)
	}

	// Complete the slow walk and wait for cache publication.
	close(gate)
	<-walkFinish
	srvSlow.Wait()

	// Tick 3: observes the completed cached count (500,000) without re-walking.
	srvSlow.sampleRatesTick(context.Background(), t0.Add(3*time.Second))
	if got := dpSlow.calls.Load(); got != 1 {
		t.Fatalf("post-completion tick triggered extra walk: calls=%d, want 1", got)
	}
	resSlow := hSlow.Query(10*time.Minute, "")
	if len(resSlow.Total) == 0 {
		t.Fatal("expected Total samples after slow walk completed")
	}
	last := resSlow.Total[len(resSlow.Total)-1]
	if last.ActiveSessionsUnavailable || last.ActiveSessions != 500000 {
		t.Fatalf("slow large-table Total = %+v, want ActiveSessions=500000 available", last)
	}

	// 4. Slow timeout failure must stamp retryAfter from walk completion time
	// (now + dur) and back off across subsequent ticks instead of retrying
	// back-to-back on every tick.
	dpTimeout := &countingSessionDP20160{
		Manager: dataplane.New(),
		gate:    make(chan struct{}), // never closed -> times out at slowTimeout
	}
	hTimeout := NewRateHistory()
	hTimeout.sessionCache.waitBudget = 15 * time.Millisecond
	hTimeout.sessionCache.slowTimeout = 40 * time.Millisecond
	srvTimeout := &Server{dp: dpTimeout, rateHistory: hTimeout}

	// Active reader querying at t0 so active TTL (3s) applies after completion.
	_ = hTimeout.QueryAt(t0, 10*time.Minute, "")
	srvTimeout.sampleRatesTick(context.Background(), t0)
	// Wait for the background slowTimeout walk to finish and stamp retryAfter.
	srvTimeout.Wait()
	if got := dpTimeout.calls.Load(); got != 1 {
		t.Fatalf("initial timeout walk calls = %d, want 1", got)
	}
	// Ticks at +1s and +2s after t0 fall inside [completedAt, retryAfter): must NOT re-walk!
	srvTimeout.sampleRatesTick(context.Background(), t0.Add(1*time.Second))
	srvTimeout.sampleRatesTick(context.Background(), t0.Add(2*time.Second))
	if got := dpTimeout.calls.Load(); got != 1 {
		t.Fatalf("timeout backoff failed to suppress immediate retries: calls=%d, want 1", got)
	}
	// Verify retryAfter is anchored strictly after completion (completedAt + TTL).
	hTimeout.sessionCache.mu.Lock()
	lastErrAt := hTimeout.sessionCache.lastErrAt
	retryAfter := hTimeout.sessionCache.retryAfter
	hTimeout.sessionCache.mu.Unlock()
	if !lastErrAt.After(t0) || retryAfter.Sub(lastErrAt) < rateSessionCountActiveTTL {
		t.Fatalf("retryAfter not anchored to completion: t0=%v lastErrAt=%v retryAfter=%v", t0, lastErrAt, retryAfter)
	}

	// 5. Unloading dataplane must clear stale cached session count so reload
	// fetches fresh counts rather than serving pre-unload values.
	dpReload := &countingSessionDP20160{Manager: dataplane.New(), v4: 70, v6: 5}
	srvReload := &Server{dp: dpReload, rateHistory: NewRateHistory()}
	srvReload.sampleRatesTick(context.Background(), t0)
	if dpReload.calls.Load() != 1 {
		t.Fatalf("initial load walk calls = %d, want 1", dpReload.calls.Load())
	}
	dpReload.unloaded.Store(true)
	srvReload.sampleRatesTick(context.Background(), t0.Add(1*time.Second))
	dpReload.v4 = 12
	dpReload.v6 = 3
	dpReload.unloaded.Store(false)
	srvReload.sampleRatesTick(context.Background(), t0.Add(2*time.Second))
	if dpReload.calls.Load() != 2 {
		t.Fatalf("reload after unload served stale cache instead of re-walking: calls=%d, want 2", dpReload.calls.Load())
	}
	resReload := srvReload.rateHistory.Query(10*time.Minute, "")
	if got := resReload.Total[len(resReload.Total)-1].ActiveSessions; got != 15 {
		t.Fatalf("post-reload ActiveSessions = %d, want 15", got)
	}
}
