package feeds

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type failingAfterChunkReader struct {
	data []byte
	pos  int
	err  error
}

func (r *failingAfterChunkReader) Read(p []byte) (int, error) {
	if r.pos < len(r.data) {
		n := copy(p, r.data[r.pos:])
		r.pos += n
		return n, nil
	}
	return 0, r.err
}

func TestOverlongLineNonTransientVsMidStreamIOError20832(t *testing.T) {
	// 1. Overlong single line (> maxLineBytes) must classify as non-transient
	// and never install partial data.
	overlong := "192.0.2.0/24\n" + strings.Repeat("a", maxLineBytes+128) + "\n"
	_, err := parseFeed(strings.NewReader(overlong))
	if err == nil {
		t.Fatal("overlong line unexpectedly parsed")
	}
	cls, _, _ := classifyFeedFailure(err)
	if cls != feedFailureNonTransient {
		t.Fatalf("overlong line classified as %s, want non-transient", cls)
	}

	// Drive initial refreshLoop with an overlong response: must schedule steady
	// (0 fast retry callbacks) and leave no snapshot installed.
	var overlongReqs atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		overlongReqs.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(overlong))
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
	fs := m.newFeed("overlong", srv.URL, retainForever)
	fs.done = make(chan struct{})
	go m.refreshLoop(ctx, fs, time.Hour)

	time.Sleep(60 * time.Millisecond)
	cancel()
	<-fs.done

	if retryCalls.Load() != 0 {
		t.Fatalf("overlong initial response scheduled %d fast retries, want 0 (steady)", retryCalls.Load())
	}
	if overlongReqs.Load() != 1 {
		t.Fatalf("overlong initial response issued %d GETs, want 1", overlongReqs.Load())
	}
	if fs.hasSnapshot {
		t.Fatal("overlong response must not install a partial snapshot")
	}

	// 2. Control: a short read ending in a genuine I/O error stays transient
	// (fast backoff) and rejects partial data.
	ioErr := errors.New("connection reset by peer")
	_, err = parseFeed(&failingAfterChunkReader{
		data: []byte("198.51.100.0/24\n"),
		err:  ioErr,
	})
	if !errors.Is(err, ioErr) {
		t.Fatalf("mid-stream I/O error = %v, want wrapped %v", err, ioErr)
	}
	cls, _, _ = classifyFeedFailure(err)
	if cls != feedFailureTransient {
		t.Fatalf("mid-stream I/O error classified as %s, want transient", cls)
	}
	_ = io.EOF
}

func TestZeroRetryAfter429UsesPositiveBackoff20835(t *testing.T) {
	cases := []struct {
		name        string
		header      string
		hasHeader   bool
		wantMode    firstFetchRetryMode
		wantFloor   time.Duration
		expectDelay time.Duration // when >0, check scheduled timer
	}{
		{
			name:        "429_retry_after_zero",
			header:      "0",
			hasHeader:   true,
			wantMode:    firstFetchModeBackoffWithFloor,
			wantFloor:   0,
			expectDelay: 5 * time.Millisecond,
		},
		{
			name:        "429_retry_after_one_second",
			header:      "1",
			hasHeader:   true,
			wantMode:    firstFetchModeBackoffWithFloor,
			wantFloor:   time.Second,
			expectDelay: time.Second,
		},
		{
			name:        "429_retry_after_long",
			header:      "300",
			hasHeader:   true,
			wantMode:    firstFetchModeBackoffWithFloor,
			wantFloor:   300 * time.Second,
			expectDelay: 300 * time.Second,
		},
		{
			name:      "429_absent_header",
			hasHeader: false,
			wantMode:  firstFetchModeSteady,
			wantFloor: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.hasHeader {
					w.Header().Set("Retry-After", tc.header)
				}
				http.Error(w, "rate limited", http.StatusTooManyRequests)
			}))
			defer srv.Close()

			scheduled := make(chan time.Duration, 4)
			m := New(nil)
			m.firstFetchRetryInitial = 5 * time.Millisecond
			m.firstFetchRetryMax = 20 * time.Millisecond
			m.onFirstFetchRetryScheduled = func(_ string, delay time.Duration) {
				select {
				case scheduled <- delay:
				default:
				}
			}

			ctx, cancel := context.WithCancel(context.Background())
			fs := m.newFeed("rl-"+tc.name, srv.URL, retainForever)
			fs.done = make(chan struct{})
			go m.refreshLoop(ctx, fs, time.Hour)

			if tc.wantMode == firstFetchModeSteady {
				time.Sleep(60 * time.Millisecond)
				cancel()
				<-fs.done
				select {
				case got := <-scheduled:
					t.Fatalf("absent Retry-After scheduled fast retry %v, want steady interval", got)
				default:
				}
				mode, floor, cls := m.firstFetchRetryDecision(fs)
				if mode != tc.wantMode || floor != tc.wantFloor || cls != feedFailureRateLimited {
					t.Fatalf("decision = (%v, %v, %v), want (%v, %v, rate-limited)", mode, floor, cls, tc.wantMode, tc.wantFloor)
				}
				return
			}

			select {
			case got := <-scheduled:
				if got != tc.expectDelay {
					cancel()
					<-fs.done
					t.Fatalf("scheduled delay = %v, want %v", got, tc.expectDelay)
				}
			case <-time.After(2 * time.Second):
				cancel()
				<-fs.done
				t.Fatalf("timed out waiting for scheduled retry on %s", tc.name)
			}
			mode, floor, cls := m.firstFetchRetryDecision(fs)
			cancel()
			<-fs.done
			if mode != tc.wantMode || floor != tc.wantFloor || cls != feedFailureRateLimited {
				t.Fatalf("decision = (%v, %v, %v), want (%v, %v, rate-limited)", mode, floor, cls, tc.wantMode, tc.wantFloor)
			}
		})
	}
}
