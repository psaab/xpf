package feeds

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestParseRetryAfter_20380 pins RFC 9110 Retry-After delta-seconds, HTTP-date,
// clamping to maxFeedRetryAfter, and rejection of negative/malformed values.
func TestParseRetryAfter_20380(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	if d, ok := parseRetryAfter("3600", now); !ok || d != time.Hour {
		t.Fatalf("parseRetryAfter(3600) = (%v, %v), want (1h, true)", d, ok)
	}
	if d, ok := parseRetryAfter("999999999", now); !ok || d != maxFeedRetryAfter {
		t.Fatalf("parseRetryAfter(huge) = (%v, %v), want (%v, true)", d, ok, maxFeedRetryAfter)
	}
	future := now.Add(90 * time.Second).Format(http.TimeFormat)
	if d, ok := parseRetryAfter(future, now); !ok || d != 90*time.Second {
		t.Fatalf("parseRetryAfter(HTTP-date future) = (%v, %v), want (90s, true)", d, ok)
	}
	past := now.Add(-10 * time.Second).Format(http.TimeFormat)
	if _, ok := parseRetryAfter(past, now); ok {
		t.Fatal("parseRetryAfter(HTTP-date past) succeeded, want false")
	}
	for _, bad := range []string{"", "-5", "not-a-date"} {
		if _, ok := parseRetryAfter(bad, now); ok {
			t.Fatalf("parseRetryAfter(%q) succeeded, want false", bad)
		}
	}
}

// TestFirstFetchRetryClassifiesNonTransientAndHonorsRetryAfter_20380 pins #20380:
//  1. HTTP 429 with Retry-After: 3600 honors the 3600s delay instead of fast
//     polling (only 1 GET issued during observation window).
//  2. HTTP 429 without Retry-After, HTTP 404, HTTP 403, and zero-prefix/unparseable
//     200 bodies defer to steady-state update-interval (0 fast retries).
//  3. Remembered-baseline shrink refusals awaiting operator acknowledgement do
//     not trigger fast first-fetch polling.
//  4. HTTP 503 with Retry-After honors the server floor while plain 503 still
//     uses fast exponential backoff.
func TestFirstFetchRetryClassifiesNonTransientAndHonorsRetryAfter_20380(t *testing.T) {
	t.Run("429_with_retry_after", func(t *testing.T) {
		var reqs atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reqs.Add(1)
			w.Header().Set("Retry-After", "3600")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
		}))
		defer srv.Close()

		scheduled := make(chan time.Duration, 4)
		m := New(nil)
		m.firstFetchRetryInitial = 5 * time.Millisecond
		m.firstFetchRetryMax = 15 * time.Millisecond
		m.onFirstFetchRetryScheduled = func(_ string, delay time.Duration) {
			scheduled <- delay
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fs := m.newFeed("rl", srv.URL, retainForever)
		fs.done = make(chan struct{})
		go m.refreshLoop(ctx, fs, time.Hour)

		select {
		case got := <-scheduled:
			if got != time.Hour {
				t.Fatalf("429 Retry-After: 3600 scheduled %v, want 1h", got)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for 429 Retry-After schedule")
		}
		time.Sleep(80 * time.Millisecond)
		cancel()
		<-fs.done
		if got := reqs.Load(); got != 1 {
			t.Fatalf("429 Retry-After: 3600 issued %d GETs in 80ms, want 1", got)
		}
	})

	nonTransientCases := []struct {
		name   string
		status int
		body   string
	}{
		{name: "429_without_retry_after", status: http.StatusTooManyRequests, body: "slow down"},
		{name: "404_not_found", status: http.StatusNotFound, body: "missing"},
		{name: "403_forbidden", status: http.StatusForbidden, body: "denied"},
		{name: "200_unparseable_empty", status: http.StatusOK, body: "not-a-cidr\nstill-garbage\n"},
	}

	for _, tc := range nonTransientCases {
		t.Run(tc.name, func(t *testing.T) {
			var reqs atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				reqs.Add(1)
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()

			var retryCalls atomic.Int32
			m := New(nil)
			m.firstFetchRetryInitial = 5 * time.Millisecond
			m.firstFetchRetryMax = 15 * time.Millisecond
			m.onFirstFetchRetryScheduled = func(_ string, _ time.Duration) {
				retryCalls.Add(1)
			}

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			fs := m.newFeed(tc.name, srv.URL, retainForever)
			fs.done = make(chan struct{})
			go m.refreshLoop(ctx, fs, time.Hour)

			waitFor(t, 2*time.Second, func() bool {
				return reqs.Load() >= 1 && m.AllFeeds()[tc.name].LastError != ""
			}, "initial fetch did not complete")
			time.Sleep(80 * time.Millisecond)
			cancel()
			<-fs.done

			if got := retryCalls.Load(); got != 0 {
				t.Fatalf("%s scheduled %d fast retries, want 0 (defer to update-interval)", tc.name, got)
			}
			if got := reqs.Load(); got != 1 {
				t.Fatalf("%s issued %d GETs in 80ms, want 1", tc.name, got)
			}
		})
	}

	t.Run("shrink_refusal_does_not_fast_poll", func(t *testing.T) {
		// Serve a tiny 5-prefix feed against a remembered 100-prefix high-water
		// baseline so the initial fetch is shrink-refused awaiting ack.
		var reqs atomic.Int32
		smallBody := shrinkBody11059(5)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reqs.Add(1)
			_, _ = w.Write([]byte(smallBody))
		}))
		defer srv.Close()

		var retryCalls atomic.Int32
		m := New(nil)
		m.firstFetchRetryInitial = 5 * time.Millisecond
		m.firstFetchRetryMax = 15 * time.Millisecond
		m.onFirstFetchRetryScheduled = func(_ string, _ time.Duration) {
			retryCalls.Add(1)
		}
		baselineRes, err := parseFeed(strings.NewReader(shrinkBody11059(100)))
		if err != nil {
			t.Fatalf("parse baseline: %v", err)
		}
		m.RestoreShrinkHighWater([]ShrinkHighWater{
			{
				Name:      "shrunk",
				Count:     len(baselineRes.prefixes),
				Hash:      fmt.Sprintf("%x", baselineRes.hash),
				Prefixes:  baselineRes.prefixes,
				EpochHash: fmt.Sprintf("%x", baselineRes.hash),
			},
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fs := m.newFeed("shrunk", srv.URL, retainForever)
		fs.shrinkHighWaterCount = len(baselineRes.prefixes)
		fs.shrinkHighWaterHash = baselineRes.hash
		fs.epochContentPrefixes = append([]string(nil), baselineRes.prefixes...)
		fs.epochContentHash = baselineRes.hash
		fs.done = make(chan struct{})
		go m.refreshLoop(ctx, fs, time.Hour)

		waitFor(t, 2*time.Second, func() bool {
			return m.AllFeeds()["shrunk"].ShrinkRefused
		}, "remembered-baseline shrink refusal did not trigger")
		time.Sleep(80 * time.Millisecond)
		cancel()
		<-fs.done

		if got := retryCalls.Load(); got != 0 {
			t.Fatalf("shrink-refused feed scheduled %d fast retries, want 0", got)
		}
		if got := reqs.Load(); got != 1 {
			t.Fatalf("shrink-refused feed issued %d GETs in 80ms, want 1", got)
		}
	})

	t.Run("503_with_retry_after_honors_floor", func(t *testing.T) {
		var mu sync.Mutex
		var delays []time.Duration
		gotDelay := make(chan time.Duration, 2)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "30")
			http.Error(w, "busy", http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		m := New(nil)
		m.firstFetchRetryInitial = 5 * time.Millisecond
		m.firstFetchRetryMax = 15 * time.Millisecond
		m.onFirstFetchRetryScheduled = func(_ string, d time.Duration) {
			mu.Lock()
			delays = append(delays, d)
			mu.Unlock()
			select {
			case gotDelay <- d:
			default:
			}
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fs := m.newFeed("svc503", srv.URL, retainForever)
		fs.done = make(chan struct{})
		go m.refreshLoop(ctx, fs, time.Hour)

		select {
		case d := <-gotDelay:
			if d != 30*time.Second {
				t.Fatalf("503 Retry-After: 30 scheduled %v, want 30s", d)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for 503 Retry-After schedule")
		}
		cancel()
		<-fs.done
	})

	t.Run("429_small_retry_after_1s_floored_by_backoff", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
		}))
		defer srv.Close()

		gotDelay := make(chan time.Duration, 2)
		m := New(nil)
		// Use default production backoff bounds (initial=2s, max=60s): Retry-After: 1
		// must be floored at 2s (not 1s).
		m.onFirstFetchRetryScheduled = func(_ string, d time.Duration) {
			select {
			case gotDelay <- d:
			default:
			}
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		fs := m.newFeed("rl1s", srv.URL, retainForever)
		fs.done = make(chan struct{})
		go m.refreshLoop(ctx, fs, time.Hour)

		select {
		case d := <-gotDelay:
			if d < firstFetchRetryInitialDelay {
				t.Fatalf("429 Retry-After: 1 scheduled %v, want >= %v backoff floor", d, firstFetchRetryInitialDelay)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for 429 Retry-After: 1 schedule")
		}
		cancel()
		<-fs.done
	})

	t.Run("429_subsecond_http_date_backs_off_exponentially", func(t *testing.T) {
		fixedNow := time.Date(2026, 6, 1, 12, 0, 0, 900_000_000, time.UTC)
		// HTTP-date 100ms in the future (sub-second Retry-After).
		subSecDate := fixedNow.Add(100 * time.Millisecond).UTC().Format(http.TimeFormat)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Retry-After", subSecDate)
			http.Error(w, "rate limited", http.StatusTooManyRequests)
		}))
		defer srv.Close()

		var mu sync.Mutex
		var got []time.Duration
		reached := make(chan struct{})
		var once sync.Once
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		m := New(nil)
		m.now = func() time.Time { return fixedNow }
		m.firstFetchRetryInitial = 150 * time.Millisecond
		m.firstFetchRetryMax = 600 * time.Millisecond
		m.onFirstFetchRetryScheduled = func(_ string, d time.Duration) {
			mu.Lock()
			got = append(got, d)
			n := len(got)
			mu.Unlock()
			if n >= 3 {
				cancel()
				once.Do(func() { close(reached) })
			}
		}

		fs := m.newFeed("rlsub", srv.URL, retainForever)
		fs.done = make(chan struct{})
		go m.refreshLoop(ctx, fs, time.Hour)

		select {
		case <-reached:
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for 3 backed-off 429 retries")
		}
		<-fs.done

		mu.Lock()
		gotCopy := append([]time.Duration(nil), got...)
		mu.Unlock()
		if len(gotCopy) < 3 || gotCopy[0] != 150*time.Millisecond || gotCopy[1] != 300*time.Millisecond || gotCopy[2] != 600*time.Millisecond {
			t.Fatalf("sub-second 429 HTTP-date backoff = %v, want [150ms 300ms 600ms]", gotCopy)
		}
	})
}
