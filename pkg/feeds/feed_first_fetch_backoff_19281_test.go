package feeds

import (
	"context"
	"crypto/x509"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestFirstFetchBackoffScheduleMath19281 pins the production default
// exponential backoff progression and its min(maxBackoff, interval) / overflow
// clamping (#19281). Five retries land within 62s — well inside the #9615
// 2-minute confirm-rollback preflight deferral window — before settling at 60s.
func TestFirstFetchBackoffScheduleMath19281(t *testing.T) {
	m := New(nil)
	runSchedule := func(mgr *Manager, interval time.Duration, steps int) []time.Duration {
		initial, maxDelay := mgr.firstFetchRetryBounds(interval)
		got := make([]time.Duration, 0, steps)
		var prev time.Duration
		for range steps {
			prev = nextFirstFetchRetryDelay(prev, initial, maxDelay)
			got = append(got, prev)
		}
		return got
	}

	gotDefault := runSchedule(m, time.Hour, 7)
	wantDefault := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		32 * time.Second,
		60 * time.Second,
		60 * time.Second,
	}
	if !reflect.DeepEqual(gotDefault, wantDefault) {
		t.Fatalf("default 1h backoff schedule = %v, want %v", gotDefault, wantDefault)
	}
	var elapsed time.Duration
	for _, d := range gotDefault[:5] {
		elapsed += d
	}
	if elapsed >= 2*time.Minute {
		t.Fatalf("first 5 retries took %v; must fit comfortably inside #9615 2m preflight window", elapsed)
	}

	gotShortInterval := runSchedule(m, 10*time.Second, 5)
	wantShortInterval := []time.Duration{
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		10 * time.Second,
		10 * time.Second,
	}
	if !reflect.DeepEqual(gotShortInterval, wantShortInterval) {
		t.Fatalf("10s-interval backoff schedule = %v, want %v", gotShortInterval, wantShortInterval)
	}

	gotTinyInterval := runSchedule(m, time.Second, 3)
	wantTinyInterval := []time.Duration{time.Second, time.Second, time.Second}
	if !reflect.DeepEqual(gotTinyInterval, wantTinyInterval) {
		t.Fatalf("1s-interval backoff schedule = %v, want %v", gotTinyInterval, wantTinyInterval)
	}

	// Zero-value Manager falls back to production defaults.
	zeroMgr := &Manager{}
	if got := runSchedule(zeroMgr, time.Hour, 3); !reflect.DeepEqual(got, wantDefault[:3]) {
		t.Fatalf("zero Manager schedule = %v, want %v", got, wantDefault[:3])
	}

	// Overflow guard: doubling near MaxInt64 clamps to maxDelay without wrapping negative.
	const huge = time.Duration(math.MaxInt64 - 1)
	if got := nextFirstFetchRetryDelay(huge/2+1, time.Second, huge); got != huge {
		t.Fatalf("overflow check: got %v, want %v", got, huge)
	}
}

// TestFailedFirstFetchRecoversWithExponentialBackoffAndPublishes19281 is the
// core #19281 fail-on-revert regression test: a feed with UpdateInterval=3600s
// whose initial fetch fails must NOT wait an hour — it must retry with bounded
// exponential backoff, recover as soon as the upstream comes up, publish its
// prefixes through SnapshotForBindings and onUpdate, and then stop retrying.
func TestFailedFirstFetchRecoversWithExponentialBackoffAndPublishes19281(t *testing.T) {
	var requests, updates atomic.Int32
	var mu sync.Mutex
	var delays []time.Duration

	m := newLabManager10177(func() error {
		updates.Add(1)
		return nil
	})
	m.firstFetchRetryInitial = 5 * time.Millisecond
	m.firstFetchRetryMax = 25 * time.Millisecond
	m.onFirstFetchRetryScheduled = func(_ string, delay time.Duration) {
		mu.Lock()
		delays = append(delays, delay)
		mu.Unlock()
	}

	ts := newLabTLSServer(m, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) <= 3 {
			http.Error(w, "upstream boot transient", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("203.0.113.0/24\n198.51.100.0/24\n"))
	}))
	defer ts.Close()

	const feedName = "threat"
	daCfg := denyBindingCfg(feedName, ts.URL) // UpdateInterval = 3600s
	m.Apply(context.Background(), daCfg)
	defer m.StopAll()

	// Must recover within milliseconds — never waiting the 3600s UpdateInterval.
	wantPrefixes := []string{"198.51.100.0/24", "203.0.113.0/24"}
	waitFor(t, 2*time.Second, func() bool {
		return reflect.DeepEqual(m.SnapshotForBindings(daCfg)["denylist"], wantPrefixes)
	}, "failed first fetch did not recover via exponential backoff")

	waitFor(t, 2*time.Second, func() bool {
		info := m.AllFeeds()[feedName]
		return updates.Load() == 1 && info.HasPublished && !info.PublicationDebt && info.LastError == ""
	}, "recovered first fetch did not confirm publication")

	mu.Lock()
	gotDelays := append([]time.Duration(nil), delays...)
	mu.Unlock()
	wantDelays := []time.Duration{
		5 * time.Millisecond,
		10 * time.Millisecond,
		20 * time.Millisecond,
	}
	if !reflect.DeepEqual(gotDelays, wantDelays) {
		t.Fatalf("scheduled first-fetch retry delays = %v, want %v", gotDelays, wantDelays)
	}

	// Once the first fetch has succeeded, backoff must stop and steady-state
	// 3600s interval must govern — no more fetches in the next 100ms (>4x maxDelay).
	time.Sleep(100 * time.Millisecond)
	if got := requests.Load(); got != 4 {
		t.Fatalf("requests after recovery = %d, want 4 (first-fetch retry did not stop)", got)
	}
	if got := updates.Load(); got != 1 {
		t.Fatalf("onUpdate calls after recovery = %d, want 1", got)
	}
	mu.Lock()
	afterDelays := len(delays)
	mu.Unlock()
	if afterDelays != len(wantDelays) {
		t.Fatalf("additional retry delays scheduled after recovery: got %d, want %d", afterDelays, len(wantDelays))
	}
}

// TestFirstFetchBackoffCapsAtMinMaxAndInterval19281 verifies live refreshLoop
// backoff capping against both firstFetchRetryMax and a shorter update-interval,
// without double-fetching from a competing steady-state ticker.
func TestFirstFetchBackoffCapsAtMinMaxAndInterval19281(t *testing.T) {
	cases := []struct {
		name     string
		initial  time.Duration
		maxDelay time.Duration
		interval time.Duration
		want     []time.Duration
	}{
		{
			name:     "caps at maxDelay when interval is larger",
			initial:  5 * time.Millisecond,
			maxDelay: 15 * time.Millisecond,
			interval: time.Hour,
			want: []time.Duration{
				5 * time.Millisecond,
				10 * time.Millisecond,
				15 * time.Millisecond,
				15 * time.Millisecond,
				15 * time.Millisecond,
			},
		},
		{
			name:     "caps at interval when interval is shorter than maxDelay",
			initial:  5 * time.Millisecond,
			maxDelay: 100 * time.Millisecond,
			interval: 12 * time.Millisecond,
			want: []time.Duration{
				5 * time.Millisecond,
				10 * time.Millisecond,
				12 * time.Millisecond,
				12 * time.Millisecond,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				http.Error(w, "down", http.StatusServiceUnavailable)
			}))
			defer srv.Close()

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var mu sync.Mutex
			var got []time.Duration
			reached := make(chan struct{})
			var reachedOnce sync.Once

			m := New(nil)
			m.firstFetchRetryInitial = tc.initial
			m.firstFetchRetryMax = tc.maxDelay
			m.onFirstFetchRetryScheduled = func(_ string, delay time.Duration) {
				mu.Lock()
				got = append(got, delay)
				n := len(got)
				mu.Unlock()
				if n >= len(tc.want) {
					cancel()
					reachedOnce.Do(func() { close(reached) })
				}
			}

			fs := m.newFeed("capped", srv.URL, retainForever)
			fs.done = make(chan struct{})
			go m.refreshLoop(ctx, fs, tc.interval)

			select {
			case <-reached:
			case <-time.After(3 * time.Second):
				t.Fatalf("did not observe %d scheduled retries in time", len(tc.want))
			}
			select {
			case <-fs.done:
			case <-time.After(2 * time.Second):
				t.Fatal("refreshLoop did not exit after cancel")
			}

			mu.Lock()
			gotCopy := append([]time.Duration(nil), got...)
			mu.Unlock()
			if len(gotCopy) < len(tc.want) || !reflect.DeepEqual(gotCopy[:len(tc.want)], tc.want) {
				t.Fatalf("scheduled delays = %v, want prefix %v", gotCopy, tc.want)
			}
			// Each scheduled retry follows exactly one failed fetch (no double-fetch from ticker).
			if gotReqs := int(requests.Load()); gotReqs != len(gotCopy) {
				t.Fatalf("requests = %d, scheduled retries = %d (want equal; no competing ticker fetch)",
					gotReqs, len(gotCopy))
			}
		})
	}
}

// TestSteadyStateFailureAfterFirstFetchDoesNotFastRetry19281 proves that once
// a feed's first fetch succeeds, subsequent steady-state failures and
// hold-interval drops do NOT re-enter first-fetch exponential backoff — they
// preserve the normal update-interval and hold-expiry semantics.
func TestSteadyStateFailureAfterFirstFetchDoesNotFastRetry19281(t *testing.T) {
	var requests, updates atomic.Int32
	var mu sync.Mutex
	var delays []time.Duration

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch requests.Add(1) {
		case 1:
			// Initial fetch fails -> triggers one fast first-fetch retry.
			http.Error(w, "transient startup error", http.StatusServiceUnavailable)
		case 2:
			// First-fetch retry succeeds -> installs snapshot.
			_, _ = w.Write([]byte("192.0.2.0/24\n"))
		default:
			// Steady-state outage.
			http.Error(w, "steady-state outage", http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	m := New(func() error {
		updates.Add(1)
		return nil
	})
	m.firstFetchRetryInitial = 5 * time.Millisecond
	m.firstFetchRetryMax = 15 * time.Millisecond
	m.onFirstFetchRetryScheduled = func(_ string, delay time.Duration) {
		mu.Lock()
		delays = append(delays, delay)
		mu.Unlock()
	}

	const hold = 40 * time.Millisecond
	const interval = 250 * time.Millisecond
	fs := m.newFeed("steady", srv.URL, hold)
	fs.done = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go m.refreshLoop(ctx, fs, interval)
	defer func() {
		cancel()
		<-fs.done
	}()

	// Wait for initial recovery (attempt 2), first steady-state failure
	// (attempt 3), wall-clock hold-interval drop (holdDropped=true,
	// hasSnapshot=false), AND one subsequent failing steady-state tick
	// (attempt 4) so scheduleNextFetch() runs while holdDropped==true.
	waitFor(t, 3*time.Second, func() bool {
		info := m.AllFeeds()["steady"]
		return info.HoldDropped && updates.Load() == 2 && requests.Load() >= 4
	}, "steady-state outage did not expire hold-interval and run post-drop tick")

	// Wait well past firstFetchRetryMax (15ms) while staying well under the
	// next 250ms steady-state tick to prove deleting && !fs.holdDropped from
	// needsFirstFetchRetry would arm a fast retry here and turn this RED.
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	gotDelays := append([]time.Duration(nil), delays...)
	mu.Unlock()
	wantDelays := []time.Duration{5 * time.Millisecond}
	if !reflect.DeepEqual(gotDelays, wantDelays) {
		t.Fatalf("first-fetch retry delays = %v, want only initial %v (steady-state/hold-drop must not fast-retry)",
			gotDelays, wantDelays)
	}
	if got := requests.Load(); got != 4 {
		t.Fatalf("requests = %d, want 4 (1 initial fail + 1 first-fetch recovery + 1 pre-drop steady fail + 1 post-drop steady fail)", got)
	}
}

// TestFirstFetchBackoffCancelAndApplyReplacementCleanShutdown19281 verifies
// that context cancellation, StopAll, Apply hot-reload replacement, and Apply
// feed removal cleanly stop retry timers and exit goroutines without leaks or
// races, and that Apply replacement resets backoff cleanly.
func TestFirstFetchBackoffCancelAndApplyReplacementCleanShutdown19281(t *testing.T) {
	t.Run("context cancel stops retry loop cleanly", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			http.Error(w, "down", http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		scheduled := make(chan time.Duration, 4)
		m := New(nil)
		m.firstFetchRetryInitial = 50 * time.Millisecond
		m.firstFetchRetryMax = 200 * time.Millisecond
		m.onFirstFetchRetryScheduled = func(_ string, d time.Duration) {
			select {
			case scheduled <- d:
			default:
			}
		}

		fs := m.newFeed("cancel-me", srv.URL, retainForever)
		fs.done = make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		go m.refreshLoop(ctx, fs, time.Hour)
		defer func() {
			cancel()
			<-fs.done
		}()

		select {
		case <-scheduled:
		case <-time.After(2 * time.Second):
			t.Fatal("first retry was never armed")
		}
		cancel()
		select {
		case <-fs.done:
		case <-time.After(2 * time.Second):
			t.Fatal("refreshLoop did not exit promptly when ctx cancelled during retry wait")
		}
		afterCancel := requests.Load()
		time.Sleep(80 * time.Millisecond)
		if got := requests.Load(); got != afterCancel {
			t.Fatalf("requests increased after cancel: %d -> %d", afterCancel, got)
		}
	})

	t.Run("StopAll joins feed parked in retry backoff", func(t *testing.T) {
		var requests atomic.Int32
		m := newLabManager10177(func() error { return nil })
		m.firstFetchRetryInitial = 50 * time.Millisecond
		m.firstFetchRetryMax = 200 * time.Millisecond
		scheduled := make(chan struct{}, 1)
		m.onFirstFetchRetryScheduled = func(_ string, _ time.Duration) {
			select {
			case scheduled <- struct{}{}:
			default:
			}
		}

		ts := newLabTLSServer(m, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			http.Error(w, "down", http.StatusServiceUnavailable)
		}))
		defer ts.Close()

		m.Apply(context.Background(), denyBindingCfg("stop-me", ts.URL))
		defer m.StopAll()
		select {
		case <-scheduled:
		case <-time.After(2 * time.Second):
			t.Fatal("first retry was never armed")
		}

		m.mu.RLock()
		fs := m.feeds["stop-me"]
		m.mu.RUnlock()
		m.StopAll()

		select {
		case <-fs.done:
		default:
			t.Fatal("StopAll returned before retry-parked refreshLoop exited")
		}
		afterStop := requests.Load()
		time.Sleep(80 * time.Millisecond)
		if got := requests.Load(); got != afterStop {
			t.Fatalf("requests increased after StopAll: %d -> %d", afterStop, got)
		}
	})

	t.Run("Apply replacement stops old retry timer, resets backoff, and publishes", func(t *testing.T) {
		var mu sync.Mutex
		var delays []time.Duration
		secondArmed := make(chan struct{}, 1)

		m := newLabManager10177(func() error { return nil })
		m.firstFetchRetryInitial = 5 * time.Millisecond
		m.firstFetchRetryMax = 50 * time.Millisecond
		m.onFirstFetchRetryScheduled = func(_ string, d time.Duration) {
			mu.Lock()
			delays = append(delays, d)
			n := len(delays)
			mu.Unlock()
			if n >= 2 {
				select {
				case secondArmed <- struct{}{}:
				default:
				}
			}
		}

		var downReqs atomic.Int32
		downTS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if downReqs.Add(1) <= 2 {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			// Hold any 3rd attempt until Apply cancels oldFS so oldFS cannot
			// race a 3rd retry callback after secondArmed closes.
			<-r.Context().Done()
		}))
		defer downTS.Close()

		downTS2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "still down", http.StatusServiceUnavailable)
		}))
		defer downTS2.Close()

		goodTS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("198.51.100.0/24\n"))
		}))
		defer goodTS.Close()

		// Trust all three test servers up front before Apply starts any worker
		// so SetLabFeedTLSRoots never mutates TLSClientConfig concurrently with
		// an active retry loop, and LIFO defer order runs StopAll before Close.
		pool := x509.NewCertPool()
		pool.AddCert(downTS.Certificate())
		pool.AddCert(downTS2.Certificate())
		pool.AddCert(goodTS.Certificate())
		m.SetLabFeedTLSRoots(pool)

		const feedName = "swap-me"
		m.Apply(context.Background(), denyBindingCfg(feedName, downTS.URL))
		defer m.StopAll()

		// Wait until backoff has escalated (5ms, 10ms).
		select {
		case <-secondArmed:
		case <-time.After(2 * time.Second):
			t.Fatal("old producer did not escalate backoff before Apply replacement")
		}
		m.mu.RLock()
		oldFS := m.feeds[feedName]
		m.mu.RUnlock()

		// Hot-reload to another failing server first to confirm backoff resets to 5ms.
		mu.Lock()
		delays = nil
		mu.Unlock()
		m.Apply(context.Background(), denyBindingCfg(feedName, downTS2.URL))

		select {
		case <-oldFS.done:
		case <-time.After(2 * time.Second):
			t.Fatal("replaced failing producer did not exit")
		}
		waitFor(t, 2*time.Second, func() bool {
			mu.Lock()
			defer mu.Unlock()
			return len(delays) >= 1
		}, "replacement failing producer did not arm fresh retry")
		mu.Lock()
		firstAfterSwap := delays[0]
		mu.Unlock()
		if firstAfterSwap != 5*time.Millisecond {
			t.Fatalf("first retry delay after Apply replacement = %v, want reset 5ms", firstAfterSwap)
		}

		m.mu.RLock()
		midFS := m.feeds[feedName]
		m.mu.RUnlock()

		// Now hot-reload to the healthy server -> publishes immediately, old producer exits.
		goodCfg := denyBindingCfg(feedName, goodTS.URL)
		m.Apply(context.Background(), goodCfg)
		select {
		case <-midFS.done:
		case <-time.After(2 * time.Second):
			t.Fatal("second replaced producer did not exit")
		}
		waitFor(t, 2*time.Second, func() bool {
			got := m.SnapshotForBindings(goodCfg)["denylist"]
			return len(got) == 1 && got[0] == "198.51.100.0/24"
		}, "Apply replacement to healthy server did not publish prefixes")

		// Finally, remove the feed via Apply -> producer exits cleanly.
		m.mu.RLock()
		goodFS := m.feeds[feedName]
		m.mu.RUnlock()
		m.Apply(context.Background(), &config.DynamicAddressConfig{})
		select {
		case <-goodFS.done:
		case <-time.After(2 * time.Second):
			t.Fatal("removed feed producer did not exit")
		}
	})
}

// TestFirstFetchRecoveryWithPublicationDebt19281 verifies that if the first
// fetch fails, recovers on backoff retry, and its onUpdate apply is rejected
// (#5646 publication debt), the snapshot installs, first-fetch backoff stops,
// and the steady-state interval ticker retries and clears the publication debt.
func TestFirstFetchRecoveryWithPublicationDebt19281(t *testing.T) {
	var requests, updates atomic.Int32
	var rejectApply atomic.Bool
	rejectApply.Store(true)

	var mu sync.Mutex
	var delays []time.Duration

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			http.Error(w, "boot failure", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("203.0.113.0/24\n"))
	}))
	defer srv.Close()

	m := New(func() error {
		updates.Add(1)
		if rejectApply.Load() {
			return errors.New("dataplane preflight rejected")
		}
		return nil
	})
	m.firstFetchRetryInitial = 5 * time.Millisecond
	m.firstFetchRetryMax = 15 * time.Millisecond
	m.onFirstFetchRetryScheduled = func(_ string, d time.Duration) {
		mu.Lock()
		delays = append(delays, d)
		mu.Unlock()
	}

	const interval = 350 * time.Millisecond
	fs := m.newFeed("debt", srv.URL, retainForever)
	fs.done = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go m.refreshLoop(ctx, fs, interval)
	defer func() {
		cancel()
		<-fs.done
	}()

	// Attempt 1 fails -> 5ms retry -> Attempt 2 installs snapshot with publication debt.
	waitFor(t, 2*time.Second, func() bool {
		info := m.AllFeeds()["debt"]
		return info.Prefixes == 1 && info.PublicationDebt && !info.HasPublished && updates.Load() == 1
	}, "recovered first fetch did not record publication debt on rejected apply")

	// Binding overlay is already populated because the snapshot installed.
	daCfg := denyBindingCfg("debt", srv.URL)
	if got := m.SnapshotForBindings(daCfg)["denylist"]; !reflect.DeepEqual(got, []string{"203.0.113.0/24"}) {
		t.Fatalf("SnapshotForBindings after install = %v, want [203.0.113.0/24]", got)
	}

	// First-fetch retry backoff must have stopped once the snapshot installed.
	time.Sleep(45 * time.Millisecond)
	if got := requests.Load(); got != 2 {
		t.Fatalf("requests during steady-state interval = %d, want 2 (backoff did not stop after snapshot install)", got)
	}

	// Unblock onUpdate; the normal steady-state ticker retries and clears debt.
	rejectApply.Store(false)
	waitFor(t, 2*time.Second, func() bool {
		info := m.AllFeeds()["debt"]
		return !info.PublicationDebt && info.HasPublished && updates.Load() == 2
	}, "steady-state ticker did not clear publication debt")

	mu.Lock()
	gotDelays := append([]time.Duration(nil), delays...)
	mu.Unlock()
	if !reflect.DeepEqual(gotDelays, []time.Duration{5 * time.Millisecond}) {
		t.Fatalf("first-fetch retry delays = %v, want only [5ms]", gotDelays)
	}
}
